// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Capacitive multi-touch panel on I2C (Goodix GT9xx, FocalTech FT5x06) published as an evdev device
//! `/dev/input/event<N>` (N after the virtio-input devices) with EV_ABS multitouch protocol B, plus `/proc/touch`.
//!
//! The protocol, tracking and transform logic lives in the `touch-proto` crate; this file is the thin kernel part:
//! command line / device tree selection, the polling thread, the evdev face.
//!
//! Selection: `touch=goodix,i2c1,0x5d,irq=gpio27,swap,invx,invy,size=800x480` / `touch=ft5x06,i2c1,0x38` (see touch-proto's spec.rs),
//! or the first Goodix / FocalTech child node of an I2C controller of the device tree.  `touch.mock=goodix|ft5x06` instead
//! attaches a TEST-ONLY scripted controller (banner "MOCK") on an extra adapter and offers `/proc/touch_inject`.
//!
//! Boot: `probe` reads the command line and the platform tables only.  The controller is probed in a kernel thread started
//! after init (`start`); the thread polls at 100 Hz while fingers are down and at 20 Hz when idle.  The GPIO interrupt line
//! (`irq=gpioN`) is parsed and reported but NOT used: there is no GPIO driver, so a real panel is polled and a first touch
//! has up to 50 ms latency; the mock wakes the thread directly.

use crate::errno::*;
use crate::fs::{File, FileOps, POLLIN, POLLOUT, POLL_WQ, S_IFCHR, Stat};
use crate::i2c::{self, Adapter};
use crate::platform::Platform;
use crate::sched::WaitQueue;
use crate::sync::Spinlock;
use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use i2c_core::{I2cBus, I2cError, Msg};
use touch_proto::ft5x06::Ft5x06;
use touch_proto::goodix::Goodix;
use touch_proto::mock::{FtSim, GoodixSim, Sim};
use touch_proto::panel::{Activity, Panel};
use touch_proto::spec::{self, Kind, Spec};
use touch_proto::tracker::Ev;
use touch_proto::Controller;

const ACTIVE_MS: u64 = 10;
const IDLE_MS: u64 = 50;
/// Polls without a finger before the slow rate.
const IDLE_AFTER: u32 = 50;
const RING_MAX: usize = 4096;

struct Touch {
    spec: Spec,
    adapter: Arc<Adapter>,
    sim: Option<Arc<Spinlock<Sim>>>,
    probe_us: u64,
    inner: Spinlock<Inner>,
}

struct Inner {
    state: &'static str,
    info: Option<touch_proto::Info>,
    out_max: (i32, i32),
    nslots: usize,
    stats: touch_proto::panel::Stats,
    attempts: u32,
    last_probe_err: Option<String>,
    period_ms: u64,
    probed_at_ms: u64,
}

static TOUCH: Spinlock<Option<Arc<Touch>>> = Spinlock::new(None);
static RING: Spinlock<VecDeque<[u8; 24]>> = Spinlock::new(VecDeque::new());
static OPEN: AtomicU32 = AtomicU32::new(0);
static DROPPED: AtomicU64 = AtomicU64::new(0);
static BUSY_NS: AtomicU64 = AtomicU64::new(0);
static STARTED_NS: AtomicU64 = AtomicU64::new(0);
static WAKE: AtomicBool = AtomicBool::new(false);
static TWQ: WaitQueue = WaitQueue::new();

fn now_ms() -> u64 {
    crate::sched::now_ns() / 1_000_000
}

pub fn present() -> bool {
    TOUCH.lock().is_some()
}

pub fn mock_active() -> bool {
    TOUCH.lock().as_ref().is_some_and(|t| t.sim.is_some())
}

// ---- the mock bus -------------------------------------------------------------------------------------------------

struct MockBus(Arc<Spinlock<Sim>>);

impl I2cBus for MockBus {
    fn transfer(&mut self, msgs: &mut [Msg]) -> Result<(), I2cError> {
        self.0.lock().transfer(msgs)
    }
    fn speed_hz(&self) -> u32 {
        400_000
    }
    fn name(&self) -> &str {
        "MOCK i2c bus (test only)"
    }
}

// ---- boot: select the panel ---------------------------------------------------------------------------------------------

/// Called once before /dev is populated.  Reads the command line and the platform tables; no hardware access, no waiting.
pub fn probe(p: &Platform) {
    let t0 = crate::timer::now();
    let parsed = spec::parse_cmdline(&crate::platform::CMDLINE.lock());
    let spec = match parsed {
        Some(Ok(s)) => Some(s),
        Some(Err(e)) => {
            crate::println!("touch: bad kernel argument: {}", e);
            return;
        }
        None => {
            // device tree: the first client we know
            let c = crate::i2c::CLIENTS.lock().first().copied();
            let _ = p;
            c.map(|(bus, addr, kind)| Spec {
                kind: if kind == 1 { Kind::Goodix } else { Kind::Ft5x06 },
                bus: bus as u32,
                addr,
                irq_gpio: None,
                swap: false,
                invx: false,
                invy: false,
                size: None,
                raw: None,
                cal: None,
                mock: false,
            })
        }
    };
    let Some(spec) = spec else { return };
    let (adapter, sim) = if spec.mock {
        let (rx, ry) = spec.raw.map_or((799u16, 479u16), |r| (r.0.saturating_sub(1).min(65535) as u16, r.1.saturating_sub(1).min(65535) as u16));
        let sim = Arc::new(Spinlock::new(match spec.kind {
            Kind::Goodix => Sim::Goodix(GoodixSim::new(spec.addr, rx, ry, 5)),
            Kind::Ft5x06 => Sim::Ft(FtSim::new(spec.addr)),
        }));
        let a = i2c::register_bus(if spec.kind == Kind::Goodix { "mock-goodix" } else { "mock-ft5x06" }, Box::new(MockBus(sim.clone())), "mock");
        crate::println!("touch: MOCK controller {:?} at i2c-{} address {:#04x}: test-only scripted device, NOT real hardware", spec.kind, a.id, spec.addr);
        (a, Some(sim))
    } else {
        match i2c::get(spec.bus as usize) {
            Some(a) => (a, None),
            None => {
                crate::println!("touch: no I2C adapter i2c-{} (have {})", spec.bus, i2c::list().len());
                return;
            }
        }
    };
    adapter.claim(spec.addr, "touch");
    let probe_us = (crate::timer::now() - t0) * 1_000_000 / crate::timer::frequency().max(1);
    let t = Arc::new(Touch {
        spec: spec.clone(),
        adapter,
        sim,
        probe_us,
        inner: Spinlock::new(Inner {
            state: "waiting for the probe thread",
            info: None,
            out_max: spec.size.map_or((0, 0), |s| (s.0 as i32 - 1, s.1 as i32 - 1)),
            nslots: 5,
            stats: Default::default(),
            attempts: 0,
            last_probe_err: None,
            period_ms: IDLE_MS,
            probed_at_ms: 0,
        }),
    });
    crate::println!("touch: [{} ms] {:?} on i2c-{} address {:#04x}{}: selected in {} us, probing in a thread after init", now_ms(), spec.kind, t.adapter.id, spec.addr, spec.irq_gpio.map_or(String::new(), |g| alloc::format!(" (irq gpio{g} not used: polling)")), probe_us);
    *TOUCH.lock() = Some(t);
}

/// After init was spawned: start the thread that probes and polls the controller.
pub fn start() {
    if present() && crate::task::spawn_kthread(touch_thread).is_err() {
        crate::println!("touch: cannot start the touch thread");
    }
}

// ---- the polling thread -------------------------------------------------------------------------------------------------

fn sleep_ms(ms: u64) {
    let deadline = crate::timer::deadline_ms(ms);
    let _ = TWQ.wait_until(Some(deadline), || if WAKE.swap(false, Ordering::AcqRel) { Some(()) } else { None });
}

fn push_events(evs: &[Ev]) {
    if evs.is_empty() {
        return;
    }
    if OPEN.load(Ordering::Relaxed) > 0 {
        let ns = crate::time::realtime_ns();
        let mut r = RING.lock();
        for e in evs {
            let mut b = [0u8; 24];
            b[0..8].copy_from_slice(&(ns / 1_000_000_000).to_le_bytes());
            b[8..16].copy_from_slice(&((ns % 1_000_000_000) / 1000).to_le_bytes());
            b[16..18].copy_from_slice(&e.ty.to_le_bytes());
            b[18..20].copy_from_slice(&e.code.to_le_bytes());
            b[20..24].copy_from_slice(&e.value.to_le_bytes());
            if r.len() >= RING_MAX {
                r.pop_front();
                DROPPED.fetch_add(1, Ordering::Relaxed);
            }
            r.push_back(b);
        }
        drop(r);
        crate::fs::notify();
    }
}

extern "C" fn touch_thread() -> ! {
    let Some(t) = TOUCH.lock().clone() else {
        loop {
            let _ = crate::sched::sleep_until(crate::timer::now() + crate::sched::ns_to_cnt(1_000_000_000));
        }
    };
    STARTED_NS.store(crate::sched::now_ns(), Ordering::Relaxed);
    // 1. probe, with back-off; a missing / NACKing controller never ends the thread
    let mut panel = loop {
        t.inner.lock().attempts += 1;
        t.inner.lock().state = "probing";
        let t0 = crate::sched::now_ns();
        let mut ctl: Box<dyn Controller + Send> = match t.spec.kind {
            Kind::Goodix => Box::new(Goodix::new(t.spec.addr)),
            Kind::Ft5x06 => {
                let (rx, ry) = t.spec.raw.map_or((800, 480), |r| (r.0 as u16, r.1 as u16));
                Box::new(Ft5x06::new(t.spec.addr, rx, ry))
            }
        };
        let mut bus = AdapterBus(&t.adapter);
        match ctl.probe(&mut bus) {
            Ok(info) => {
                let (rx, ry) = (t.spec.raw.map_or(info.x_max as u32, |r| r.0.saturating_sub(1)), t.spec.raw.map_or(info.y_max as u32, |r| r.1.saturating_sub(1)));
                let xf = t.spec.transform(rx, ry);
                let nslots = (info.max_touches as usize).clamp(1, 10);
                let out_max = xf.out_max();
                crate::println!(
                    "touch: [{} ms] {} fw {:#06x} {}x{} {} touches, probed in {} us (attempt {}); cfg checksum {:?}",
                    now_ms(),
                    info.controller,
                    info.fw_version,
                    info.x_max,
                    info.y_max,
                    info.max_touches,
                    (crate::sched::now_ns() - t0) / 1000,
                    t.inner.lock().attempts,
                    info.cfg_checksum_ok
                );
                {
                    let mut g = t.inner.lock();
                    g.info = Some(info.clone());
                    g.out_max = out_max;
                    g.nslots = nslots;
                    g.state = "running";
                    g.probed_at_ms = now_ms();
                }
                break Panel::new(ctl, info, xf, nslots);
            }
            Err(e) => {
                let n = t.inner.lock().attempts;
                if n <= 3 || n % 20 == 0 {
                    crate::println!("touch: probe attempt {} failed: {:?}", n, e);
                }
                let mut g = t.inner.lock();
                g.last_probe_err = Some(alloc::format!("{:?}", e));
                g.state = "probe failed, retrying";
                drop(g);
                sleep_ms(match n {
                    1 => 100,
                    2 => 500,
                    _ => 5000,
                });
            }
        }
    };
    // 2. poll
    let mut out: Vec<Ev> = Vec::new();
    let mut idle = 0u32;
    loop {
        out.clear();
        let t0 = crate::sched::now_ns();
        let mut bus = AdapterBus(&t.adapter);
        let act = panel.poll_once(&mut bus, &mut out);
        BUSY_NS.fetch_add(crate::sched::now_ns() - t0, Ordering::Relaxed);
        push_events(&out);
        idle = if act == Activity::Active || panel.stats.consecutive_errors > 0 { 0 } else { idle.saturating_add(1) };
        let period = if idle >= IDLE_AFTER { IDLE_MS } else { ACTIVE_MS };
        {
            let mut g = t.inner.lock();
            g.stats = panel.stats.clone();
            g.period_ms = period;
        }
        sleep_ms(period);
    }
}

/// The controller drivers talk to a `dyn I2cBus`: this one goes through the adapter (statistics, bus ownership, retries).
struct AdapterBus<'a>(&'a Arc<Adapter>);

impl I2cBus for AdapterBus<'_> {
    fn transfer(&mut self, msgs: &mut [Msg]) -> Result<(), I2cError> {
        match self.0.transfer(msgs, 1) {
            Ok(()) => Ok(()),
            Err(i2c::XErr::Bus(e)) => Err(e),
            Err(i2c::XErr::Intr) => Err(I2cError::Bus),
        }
    }
    fn speed_hz(&self) -> u32 {
        self.0.speed.load(Ordering::Relaxed)
    }
    fn name(&self) -> &str {
        "adapter"
    }
}

// ---- /proc/touch, /proc/touch_inject ------------------------------------------------------------------------------------

pub fn proc_text() -> String {
    use core::fmt::Write;
    let mut s = String::new();
    let Some(t) = TOUCH.lock().clone() else {
        return String::from("state: none (no touch= argument, no touch controller in the device tree)\n");
    };
    let g = t.inner.lock();
    let _ = writeln!(s, "state: {}", g.state);
    if t.sim.is_some() {
        let _ = writeln!(s, "MOCK: test-only scripted controller, not real hardware (touch.mock)");
    }
    let _ = writeln!(s, "selected: {:?} on i2c-{} address {:#04x} irq {}", t.spec.kind, t.adapter.id, t.spec.addr, t.spec.irq_gpio.map_or(String::from("none (polling)"), |g| alloc::format!("gpio{g} (not used)")));
    if let Some(i) = &g.info {
        let _ = writeln!(s, "controller: {}", i.controller);
        let _ = writeln!(s, "product_id: {}", i.product_id);
        let _ = writeln!(s, "fw_version: {:#06x}", i.fw_version);
        let _ = writeln!(s, "raw_resolution: {}x{}", i.x_max, i.y_max);
        let _ = writeln!(s, "max_touches: {}", i.max_touches);
        if let Some(ok) = i.cfg_checksum_ok {
            let _ = writeln!(s, "config_checksum: {}", if ok { "ok" } else { "BAD" });
        }
    }
    let _ = writeln!(s, "output_range: 0..{} x 0..{}", g.out_max.0, g.out_max.1);
    let _ = writeln!(s, "transform: swap_xy {} invert_x {} invert_y {} calibration {}", t.spec.swap, t.spec.invx, t.spec.invy, t.spec.cal.is_some());
    let st = &g.stats;
    let _ = writeln!(s, "polls: {}\nframes: {}\nevents: {}\nbus_errors: {}\nbad_frames: {}\nconsecutive_errors: {}", st.polls, st.frames, st.events, st.bus_errors, st.bad_frames, st.consecutive_errors);
    let _ = writeln!(s, "poll_period_ms: {}", g.period_ms);
    let _ = writeln!(s, "probe_attempts: {}", g.attempts);
    let _ = writeln!(s, "events_dropped: {}", DROPPED.load(Ordering::Relaxed));
    let up = crate::sched::now_ns().saturating_sub(STARTED_NS.load(Ordering::Relaxed)).max(1);
    let busy = BUSY_NS.load(Ordering::Relaxed);
    let _ = writeln!(s, "thread_busy_ppm: {}", (busy as u128 * 1_000_000 / up as u128) as u64);
    let _ = writeln!(s, "boot_cost_us: {}", t.probe_us);
    let _ = writeln!(s, "last_error: {}", st.last_error.as_deref().or(g.last_probe_err.as_deref()).unwrap_or("none"));
    s
}

pub fn inject_inode() -> Arc<crate::fs::Inode> {
    crate::fs::Inode::new_ctl(
        0o200,
        || Vec::new(),
        |data| {
            // forged touches: root only
            crate::cred::require_for(crate::cred::Cap::SysRawio, "touch-inject")?;
            let t = TOUCH.lock().clone().ok_or(ENODEV)?;
            let sim = t.sim.as_ref().ok_or(ENODEV)?;
            let text = core::str::from_utf8(data).map_err(|_| EINVAL)?;
            for line in text.lines().filter(|l| !l.trim().is_empty()) {
                sim.lock().inject_line(line).map_err(|_| EINVAL)?;
            }
            WAKE.store(true, Ordering::Release);
            TWQ.wake_all();
            Ok(())
        },
    )
}

// ---- the evdev face --------------------------------------------------------------------------------------------------------

pub fn open() -> Result<Box<dyn FileOps>, Errno> {
    // touch coordinates are user input (they can reveal what is typed on a soft keyboard): root only
    crate::cred::require_for(crate::cred::Cap::SysRawio, "touch-open").map_err(|_| EACCES)?;
    if !present() {
        return Err(ENODEV);
    }
    if OPEN.fetch_add(1, Ordering::AcqRel) == 0 {
        RING.lock().clear();
    }
    Ok(Box::new(TouchFile))
}

pub struct TouchFile;

impl Drop for TouchFile {
    fn drop(&mut self) {
        OPEN.fetch_sub(1, Ordering::AcqRel);
    }
}

fn take(max: usize, out: &mut Vec<u8>) -> usize {
    let mut r = RING.lock();
    let mut n = 0;
    while n < max {
        match r.pop_front() {
            Some(e) => out.extend_from_slice(&e),
            None => break,
        }
        n += 1;
    }
    n
}

fn bits(list: &[u16], len: usize) -> Vec<u8> {
    let mut b = alloc::vec![0u8; len];
    for &c in list {
        if let Some(x) = b.get_mut(c as usize / 8) {
            *x |= 1 << (c % 8);
        }
    }
    b
}

impl FileOps for TouchFile {
    fn read(&self, f: &File, buf: &mut [u8], _off: u64) -> Result<usize, Errno> {
        let max = buf.len() / 24;
        if max == 0 {
            return Err(EINVAL);
        }
        let nb = f.nonblock();
        let r = POLL_WQ.wait_until(None, || {
            let mut v = Vec::new();
            if take(max, &mut v) > 0 {
                Some(Ok(v))
            } else if nb {
                Some(Err(EAGAIN))
            } else {
                None
            }
        });
        match r {
            Ok(Ok(v)) => {
                buf[..v.len()].copy_from_slice(&v);
                Ok(v.len())
            }
            Ok(Err(e)) => Err(e),
            Err(_) => Err(crate::signal::ERESTARTSYS),
        }
    }

    fn poll(&self, _f: &File) -> u32 {
        (if RING.lock().is_empty() { 0 } else { POLLIN }) | POLLOUT
    }

    fn ioctl(&self, _f: &File, req: u64, arg: u64) -> Result<u64, Errno> {
        use touch_proto::tracker::*;
        let t = TOUCH.lock().clone().ok_or(ENODEV)?;
        let mm = crate::sched::cur().proc.mm();
        if (req >> 8) & 0xff != b'E' as u64 {
            return Err(ENOTTY);
        }
        let (nr, len) = (req & 0xff, ((req >> 16) & 0x3fff) as usize);
        // snapshot under the lock: the user copies below may fault and sleep
        let (out_max, nslots, fw, cname) = {
            let g = t.inner.lock();
            (g.out_max, g.nslots, g.info.as_ref().map_or(0, |i| i.fw_version), g.info.as_ref().map_or(String::from("(probing)"), |i| i.controller.clone()))
        };
        match nr {
            0x01 => {
                mm.write(arg, &0x0001_0001u32.to_le_bytes())?;
                Ok(0)
            }
            0x02 => {
                // EVIOCGID: bustype I2C (0x18), vendor, product, version
                let mut b = [0u8; 8];
                b[0..2].copy_from_slice(&0x18u16.to_le_bytes());
                b[6..8].copy_from_slice(&fw.to_le_bytes());
                mm.write(arg, &b)?;
                Ok(0)
            }
            0x06 => {
                let mut n = alloc::format!("Pomelo touchscreen {}", cname).into_bytes();
                n.push(0);
                n.truncate(len);
                mm.write(arg, &n)?;
                Ok(n.len() as u64)
            }
            0x07 => {
                let mut n = alloc::format!("i2c-{}/{:#04x}", t.adapter.id, t.spec.addr).into_bytes();
                n.push(0);
                n.truncate(len);
                mm.write(arg, &n)?;
                Ok(n.len() as u64)
            }
            0x08 => Err(ENOENT),
            0x09 => {
                mm.write(arg, &bits(&[1], len))?; // INPUT_PROP_DIRECT: a touchscreen over the display
                Ok(len as u64)
            }
            0x18..=0x1b => {
                mm.write(arg, &alloc::vec![0u8; len])?;
                Ok(len as u64)
            }
            0x20..=0x3f => {
                let ev = (nr - 0x20) as u16;
                let b = match ev {
                    0 => bits(&[EV_SYN, EV_KEY, EV_ABS], len),
                    EV_KEY => bits(&[BTN_TOUCH], len),
                    EV_ABS => bits(&[ABS_X, ABS_Y, ABS_MT_SLOT, ABS_MT_TOUCH_MAJOR, ABS_MT_POSITION_X, ABS_MT_POSITION_Y, ABS_MT_TRACKING_ID, ABS_MT_PRESSURE], len),
                    _ => alloc::vec![0u8; len],
                };
                mm.write(arg, &b)?;
                Ok(len as u64)
            }
            0x40..=0x7f => {
                // EVIOCGABS: struct input_absinfo { value, min, max, fuzz, flat, resolution }
                let max = match (nr - 0x40) as u16 {
                    ABS_X | ABS_MT_POSITION_X => out_max.0,
                    ABS_Y | ABS_MT_POSITION_Y => out_max.1,
                    ABS_MT_SLOT => nslots as i32 - 1,
                    ABS_MT_TRACKING_ID => MAX_TRACKING_ID,
                    ABS_MT_TOUCH_MAJOR => 65535,
                    ABS_MT_PRESSURE => 255,
                    _ => return Err(EINVAL),
                };
                let mut b = [0u8; 24];
                b[8..12].copy_from_slice(&max.to_le_bytes());
                mm.write(arg, &b[..len.min(24)])?;
                Ok(0)
            }
            0x90 | 0xa0 => Ok(0),
            _ => Err(ENOTTY),
        }
    }

    fn stat(&self, _f: &File) -> Stat {
        Stat { dev: 5, mode: S_IFCHR | 0o600, nlink: 1, rdev: 13 << 8 | (64 + crate::drivers::input::devices().len() as u64), blksize: 1024, ..Stat::default() }
    }
    fn label(&self) -> &'static str {
        "touch"
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}
