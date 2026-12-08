// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Infrared receiver: `/dev/lirc0` (LIRC mode2) and a key input device (`/dev/input/eventN`, evdev) on top of a stream of
//! pulse/space durations.  The protocol decoding, the encoders and the keymap are the `ir-decode` crate (shared with the
//! other architectures); this file is the ring buffer, the queues, the device nodes and the test injection.
//!
//! Data path: edge interrupt (ir_gpio.rs) or `/proc/ir_inject` -> `RING` (LIRC mode2 words, filled with interrupts masked, no
//! allocation) -> `pump` (the worker kernel thread, and every read/poll/inject) -> LIRC queue + `ir_decode::Decoder` -> keymap -> evdev queue.
//! A quiet receiver (no edge for `TIMEOUT_US`) produces a LIRC timeout word, which also ends the frame in the decoder.
//!
//! Command line: `ir.gpio=<pin>` (else the `gpios` of a DT `gpio-ir-receiver` node), `ir.active=high` (default: the pin is low
//! while a carrier is seen, like a TSOP), `ir.inject` (create the devices without a pin: only /proc/ir_inject feeds them).

use crate::errno::*;
use crate::fs::{File, FileOps, Inode, POLLIN, S_IFCHR, Stat};
use crate::platform::Platform;
use crate::sync::Spinlock;
use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};
use ir_decode::{Decoder, Event, Keymap, encode};

pub const LIRC_MODE2_SPACE: u32 = 0;
pub const LIRC_MODE2_PULSE: u32 = 1 << 24;
pub const LIRC_MODE2_TIMEOUT: u32 = 3 << 24;
const LIRC_VALUE_MASK: u32 = 0x00ff_ffff;

const LIRC_GET_FEATURES: u64 = 0x8004_6900;
const LIRC_GET_SEND_MODE: u64 = 0x8004_6901;
const LIRC_GET_REC_MODE: u64 = 0x8004_6902;
const LIRC_GET_REC_RESOLUTION: u64 = 0x8004_6907;
const LIRC_SET_REC_MODE: u64 = 0x4004_6912;
const LIRC_MODE_MODE2: u32 = 4;
const LIRC_CAN_REC_MODE2: u32 = LIRC_MODE_MODE2 << 16;

const EV_SYN: u16 = 0;
const EV_KEY: u16 = 1;
const EV_MSC: u16 = 4;
const MSC_SCAN: u16 = 4;

/// No edge for this long: the frame is over.
const TIMEOUT_US: u64 = 12_000;
/// A key is released this long after the last frame (a NEC remote repeats every 108 ms).
const HOLD_US: u64 = 250_000;
const RING_CAP: usize = 1024;
const LIRC_CAP: usize = 4096;
const EV_CAP: usize = 512;
const MAX_INJECT: usize = 2048;

/// Edge count and counter value of the last edge, readable without the ring lock (the test driver spins on them with interrupts enabled).
static EDGES: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static LAST_EDGE: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

static PRESENT: AtomicBool = AtomicBool::new(false);

pub fn present() -> bool {
    PRESENT.load(Ordering::Relaxed)
}

fn freq() -> u64 {
    crate::timer::frequency().max(1000)
}

fn ticks_to_us(d: u64) -> u32 {
    let f = freq();
    if d >= f { LIRC_VALUE_MASK } else { ((d * 1_000_000 / f) as u32).min(LIRC_VALUE_MASK) }
}

fn us_to_ticks(us: u64) -> u64 {
    freq().saturating_mul(us) / 1_000_000
}

// ---------------------------------------------------------------------------------------------------------------------
// The ring the interrupt handler fills
// ---------------------------------------------------------------------------------------------------------------------

struct Ring {
    q: [u32; RING_CAP],
    head: usize,
    len: usize,
    /// The last edge: (counter, level that began there: true = pulse).
    last: Option<(u64, bool)>,
    /// A quiet period (space) began at this counter value and no timeout word was made for it yet.
    idle_since: Option<u64>,
    edges: u64,
    dropped: u64,
}

static RING: Spinlock<Ring> = Spinlock::new(Ring { q: [0; RING_CAP], head: 0, len: 0, last: None, idle_since: None, edges: 0, dropped: 0 });

impl Ring {
    fn push(&mut self, w: u32) {
        if self.len == RING_CAP {
            self.dropped += 1;
            return;
        }
        self.q[(self.head + self.len) % RING_CAP] = w;
        self.len += 1;
    }

    fn pop_into(&mut self, out: &mut [u32]) -> usize {
        let n = out.len().min(self.len);
        for o in out.iter_mut().take(n) {
            *o = self.q[self.head];
            self.head = (self.head + 1) % RING_CAP;
        }
        self.len -= n;
        n
    }

    /// A trailing space of `TIMEOUT_US`: make the timeout word and forget the edge (the next frame's first edge ends no space).
    fn check_timeout(&mut self, now: u64) {
        if let Some(t) = self.idle_since {
            if now.saturating_sub(t) >= us_to_ticks(TIMEOUT_US) {
                let us = ticks_to_us(now - t);
                self.push(LIRC_MODE2_TIMEOUT | us);
                self.idle_since = None;
                self.last = None;
            }
        }
    }
}

/// An edge (called from the interrupt handler of the GPIO): at counter value `now` the level became `pulse`.
pub fn gpio_edge(now: u64, pulse: bool) {
    let mut r = RING.lock();
    r.edges += 1;
    LAST_EDGE.store(now, Ordering::Relaxed);
    EDGES.store(r.edges, Ordering::Release);
    if let Some((t, was_pulse)) = r.last {
        if was_pulse == pulse {
            return; // two edges seen as one
        }
        let us = ticks_to_us(now.saturating_sub(t));
        r.push(if was_pulse { LIRC_MODE2_PULSE | us } else { LIRC_MODE2_SPACE | us });
    }
    r.last = Some((now, pulse));
    r.idle_since = if pulse { None } else { Some(now) };
    drop(r);
    wake_worker();
}

/// The worker sleeps while the receiver is quiet; an edge (or an injection) wakes it.  One waiter only: `wake_one` takes
/// it off the queue without allocating or freeing, so this is safe and cheap in the interrupt handler.
fn wake_worker() {
    WORKER_WQ.wake_one();
}

static WORKER_WQ: crate::sched::WaitQueue = crate::sched::WaitQueue::new();

fn busy() -> bool {
    let r = RING.lock();
    let b = r.len > 0 || r.idle_since.is_some() || r.last.is_some();
    drop(r);
    b || JOB.lock().is_some() || CORE.lock().down.is_some()
}

/// A pin-driving job for the worker (the write syscall runs with interrupts masked, so it cannot wait for the pin's
/// interrupt itself): the items, and the answer.
static JOB: Spinlock<Option<Vec<(bool, u32)>>> = Spinlock::new(None);
static DONE: Spinlock<Option<Result<(), Errno>>> = Spinlock::new(None);
static DONE_WQ: crate::sched::WaitQueue = crate::sched::WaitQueue::new();

extern "C" fn worker() -> ! {
    if let Some(c) = CFG.lock().take() {
        if let (Some(pin), Some(desc)) = (c.pin, c.desc) {
            match super::ir_gpio::setup(&desc, pin, c.active_low) {
                Ok(s) => crate::println!("ir: {s}"),
                Err(e) => crate::println!("ir: GPIO pin {pin}: {e}"),
            }
        } else if let Some(pin) = c.pin {
            crate::println!("ir: GPIO pin {pin} but no PL061/BCM2835 GPIO controller in the device tree: injection only");
        }
    }
    loop {
        let job = JOB.lock().take();
        if let Some(items) = job {
            *DONE.lock() = Some(drive(&items));
            DONE_WQ.wake_all();
        }
        if pump() {
            crate::fs::notify();
        }
        if busy() {
            let _ = crate::sched::sleep_until(crate::timer::now() + us_to_ticks(2_000));
        } else {
            let _ = WORKER_WQ.wait_until(None, || busy().then_some(()));
        }
    }
}

/// Start the decoder thread (after init was spawned: nothing of the receiver's set-up is on the boot path).
pub fn start() {
    if BOOTSTAT.load(Ordering::Relaxed) {
        crate::println!("ir: boot cost: init spawned at t={} us (counter since reset); probe took {} us; driver {}", crate::timer::now() * 1_000_000 / freq(), PROBE_US.load(Ordering::Relaxed), if present() { "present" } else { "absent" });
    }
    if present() && crate::task::spawn_kthread(worker).is_err() {
        crate::println!("ir: cannot start the decoder thread");
    }
}

static BOOTSTAT: AtomicBool = AtomicBool::new(false);
static PROBE_US: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Test injection: durations as if measured by the edge handler.
fn inject(items: &[(bool, u32)]) {
    let mut r = RING.lock();
    for &(pulse, us) in items {
        let us = us.min(LIRC_VALUE_MASK);
        r.push(if pulse { LIRC_MODE2_PULSE | us } else { LIRC_MODE2_SPACE | us });
    }
    r.last = None;
    r.idle_since = match items.last() {
        Some(&(false, us)) if us as u64 >= u64::from(ir_decode::decode::IDLE_US) => None,
        Some(_) => Some(crate::timer::now()),
        None => r.idle_since,
    };
    drop(r);
    wake_worker();
}

// ---------------------------------------------------------------------------------------------------------------------
// Decoder side
// ---------------------------------------------------------------------------------------------------------------------

struct Core {
    dec: Decoder,
    keymap: Keymap,
    lirc_q: VecDeque<u32>,
    lirc_open: u32,
    ev_q: VecDeque<[u8; 24]>,
    ev_open: u32,
    /// The key held and the counter value at which it is released.
    down: Option<(u16, u64)>,
    frames: u64,
    repeats: u64,
    last: Option<Event>,
}

static CORE: Spinlock<Core> = Spinlock::new(Core {
    dec: Decoder::new(),
    keymap: Keymap::new(),
    lirc_q: VecDeque::new(),
    lirc_open: 0,
    ev_q: VecDeque::new(),
    ev_open: 0,
    down: None,
    frames: 0,
    repeats: 0,
    last: None,
});

impl Core {
    fn load_keymap(&mut self) {
        if self.keymap.is_empty() {
            self.keymap = Keymap::default_media();
        }
    }

    fn emit(&mut self, ty: u16, code: u16, val: u32) {
        if self.ev_open == 0 {
            return;
        }
        let ns = crate::time::realtime_ns();
        let mut e = [0u8; 24];
        e[0..8].copy_from_slice(&(ns / 1_000_000_000).to_le_bytes());
        e[8..16].copy_from_slice(&((ns % 1_000_000_000) / 1000).to_le_bytes());
        e[16..18].copy_from_slice(&ty.to_le_bytes());
        e[18..20].copy_from_slice(&code.to_le_bytes());
        e[20..24].copy_from_slice(&val.to_le_bytes());
        if self.ev_q.len() >= EV_CAP {
            self.ev_q.pop_front();
        }
        self.ev_q.push_back(e);
    }

    fn key(&mut self, code: u16, val: u32) {
        self.emit(EV_KEY, code, val);
        self.emit(EV_SYN, 0, 0);
    }

    fn word(&mut self, w: u32) {
        if self.lirc_open > 0 {
            if self.lirc_q.len() >= LIRC_CAP {
                self.lirc_q.pop_front();
            }
            self.lirc_q.push_back(w);
        }
        let us = w & LIRC_VALUE_MASK;
        let ev = match w & !LIRC_VALUE_MASK {
            LIRC_MODE2_SPACE => self.dec.feed(false, us),
            LIRC_MODE2_PULSE => self.dec.feed(true, us),
            LIRC_MODE2_TIMEOUT => self.dec.timeout(us),
            _ => None,
        };
        if let Some(ev) = ev {
            self.event(ev);
        }
    }

    fn event(&mut self, ev: Event) {
        self.load_keymap();
        self.frames += 1;
        self.last = Some(ev);
        let deadline = crate::timer::now() + us_to_ticks(HOLD_US);
        let key = self.keymap.key_for(&ev);
        if ev.repeat {
            self.repeats += 1;
            if let (Some(k), Some((held, dl))) = (key, self.down.as_mut()) {
                if *held == k {
                    *dl = deadline;
                    self.key(k, 2);
                    return;
                }
            }
            if self.down.is_some() || key.is_none() {
                return; // a repeat of a key we did not press (or one without a mapping)
            }
        }
        if let Some((k, _)) = self.down.take() {
            self.key(k, 0);
        }
        self.emit(EV_MSC, MSC_SCAN, ev.scancode());
        if let Some(k) = key {
            self.down = Some((k, deadline));
            self.key(k, 1);
        } else {
            self.emit(EV_SYN, 0, 0);
        }
    }

    fn release_check(&mut self, now: u64) -> bool {
        match self.down {
            Some((k, dl)) if now >= dl => {
                self.down = None;
                self.key(k, 0);
                true
            }
            _ => false,
        }
    }
}

/// Move everything the interrupt handler collected through the decoder.  True when something new is ready for a reader.
pub fn pump() -> bool {
    let mut got = false;
    loop {
        let mut buf = [0u32; 64];
        let n = {
            let mut r = RING.lock();
            r.check_timeout(crate::timer::now());
            r.pop_into(&mut buf)
        };
        if n == 0 {
            break;
        }
        let mut c = CORE.lock();
        for &w in &buf[..n] {
            c.word(w);
        }
        got = true;
    }
    got | CORE.lock().release_check(crate::timer::now())
}

// ---------------------------------------------------------------------------------------------------------------------
// Probe
// ---------------------------------------------------------------------------------------------------------------------

struct Cfg {
    desc: Option<super::ir_gpio::GpioDesc>,
    pin: Option<u32>,
    active_low: bool,
}

static CFG: Spinlock<Option<Cfg>> = Spinlock::new(None);

/// Boot path: read the command line and the device tree's findings, register the device nodes.  Nothing is mapped or
/// programmed here and nothing waits: the worker thread does the GPIO set-up after init has been started.
pub fn probe(p: &Platform) {
    let t0 = crate::timer::now();
    let cmd = crate::platform::CMDLINE.lock();
    let arg = |name: &str| cmd.split_ascii_whitespace().find_map(|w| w.strip_prefix(name));
    let pin = arg("ir.gpio=").and_then(|v| v.parse::<u32>().ok()).or(p.ir_gpio_pin.map(|x| x.0));
    let active_low = match arg("ir.active=") {
        Some("high") => false,
        Some(_) => true,
        None => p.ir_gpio_pin.is_none_or(|x| x.1),
    };
    let inject_only = cmd.split_ascii_whitespace().any(|w| w == "ir.inject");
    BOOTSTAT.store(cmd.split_ascii_whitespace().any(|w| w == "ir.bootstat"), Ordering::Relaxed);
    drop(cmd);
    if pin.is_none() && !inject_only {
        return;
    }
    *CFG.lock() = Some(Cfg { desc: p.gpio, pin, active_low });
    PRESENT.store(true, Ordering::Relaxed);
    PROBE_US.store((crate::timer::now() - t0) * 1_000_000 / freq(), Ordering::Relaxed);
}

// ---------------------------------------------------------------------------------------------------------------------
// /dev/lirc0 and the key input device
// ---------------------------------------------------------------------------------------------------------------------

pub struct LircFile;
pub struct KeyFile;

pub fn open_lirc() -> Box<dyn FileOps> {
    let mut c = CORE.lock();
    if c.lirc_open == 0 {
        c.lirc_q.clear();
    }
    c.lirc_open += 1;
    Box::new(LircFile)
}

pub fn open_key() -> Box<dyn FileOps> {
    let mut c = CORE.lock();
    if c.ev_open == 0 {
        c.ev_q.clear();
    }
    c.ev_open += 1;
    c.load_keymap();
    Box::new(KeyFile)
}

impl Drop for LircFile {
    fn drop(&mut self) {
        let mut c = CORE.lock();
        c.lirc_open -= 1;
    }
}

impl Drop for KeyFile {
    fn drop(&mut self) {
        let mut c = CORE.lock();
        c.ev_open -= 1;
    }
}

/// Wait for data in a queue and move up to `max` items out.
fn wait_take<T>(f: &File, mut take: impl FnMut() -> Vec<T>) -> Result<Vec<T>, Errno> {
    let nb = f.nonblock();
    let r = crate::fs::POLL_WQ.wait_until(None, || {
        pump();
        let v = take();
        if !v.is_empty() {
            Some(Ok(v))
        } else if nb {
            Some(Err(EAGAIN))
        } else {
            None
        }
    });
    match r {
        Ok(r) => r,
        Err(_) => Err(crate::signal::ERESTARTSYS),
    }
}

impl FileOps for LircFile {
    fn read(&self, f: &File, buf: &mut [u8], _off: u64) -> Result<usize, Errno> {
        if buf.len() < 4 || buf.len() % 4 != 0 {
            return Err(EINVAL);
        }
        let max = buf.len() / 4;
        let v = wait_take(f, || {
            let mut c = CORE.lock();
            let n = max.min(c.lirc_q.len());
            c.lirc_q.drain(..n).collect()
        })?;
        for (i, w) in v.iter().enumerate() {
            buf[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
        }
        Ok(v.len() * 4)
    }
    fn write(&self, _f: &File, _buf: &[u8], _off: u64) -> Result<usize, Errno> {
        Err(EINVAL) // no transmitter (the encoders of ir-decode are not wired to hardware)
    }
    fn poll(&self, _f: &File) -> u32 {
        pump();
        if CORE.lock().lirc_q.is_empty() { 0 } else { POLLIN }
    }
    fn ioctl(&self, _f: &File, req: u64, arg: u64) -> Result<u64, Errno> {
        let mm = crate::sched::cur().proc.mm();
        match req {
            LIRC_GET_FEATURES => mm.write(arg, &LIRC_CAN_REC_MODE2.to_le_bytes())?,
            LIRC_GET_REC_MODE => mm.write(arg, &LIRC_MODE_MODE2.to_le_bytes())?,
            LIRC_GET_SEND_MODE => return Err(ENOTTY),
            LIRC_GET_REC_RESOLUTION => mm.write(arg, &1u32.to_le_bytes())?,
            LIRC_SET_REC_MODE => {
                let mut b = [0u8; 4];
                mm.read(arg, &mut b)?;
                if u32::from_le_bytes(b) != LIRC_MODE_MODE2 {
                    return Err(EINVAL);
                }
            }
            _ => return Err(ENOTTY),
        }
        Ok(0)
    }
    fn stat(&self, _f: &File) -> Stat {
        Stat { dev: 5, mode: S_IFCHR | 0o600, nlink: 1, rdev: 248 << 8, blksize: 4096, ..Stat::default() }
    }
    fn label(&self) -> &'static str {
        "lirc"
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

const KEY_NAME: &str = "gpio_ir_recv (Pomelo)";

impl FileOps for KeyFile {
    fn read(&self, f: &File, buf: &mut [u8], _off: u64) -> Result<usize, Errno> {
        let max = buf.len() / 24;
        if max == 0 {
            return Err(EINVAL);
        }
        let v = wait_take(f, || {
            let mut c = CORE.lock();
            let n = max.min(c.ev_q.len());
            c.ev_q.drain(..n).collect()
        })?;
        for (i, e) in v.iter().enumerate() {
            buf[i * 24..i * 24 + 24].copy_from_slice(e);
        }
        Ok(v.len() * 24)
    }
    fn poll(&self, _f: &File) -> u32 {
        pump();
        if CORE.lock().ev_q.is_empty() { 0 } else { POLLIN }
    }
    fn ioctl(&self, _f: &File, req: u64, arg: u64) -> Result<u64, Errno> {
        if (req >> 8) & 0xff != b'E' as u64 {
            return Err(ENOTTY);
        }
        let mm = crate::sched::cur().proc.mm();
        let (nr, len) = (req & 0xff, ((req >> 16) & 0x3fff) as usize);
        match nr {
            0x01 => mm.write(arg, &0x0001_0001u32.to_le_bytes())?, // EVIOCGVERSION
            0x02 => mm.write(arg, &[0x19, 0, 0, 0, 0, 0, 0, 0])?,  // EVIOCGID: BUS_HOST
            0x06 => {
                let mut n = KEY_NAME.as_bytes().to_vec();
                n.push(0);
                n.truncate(len);
                mm.write(arg, &n)?;
                return Ok(n.len() as u64);
            }
            0x07 | 0x08 => return Err(ENOENT),
            0x09 | 0x18..=0x1b => {
                mm.write(arg, &alloc::vec![0u8; len])?; // properties; keys held / LEDs / sounds / switches: none
                return Ok(len as u64);
            }
            0x20..=0x3f => {
                let mut b = alloc::vec![0u8; len];
                match (nr - 0x20) as u16 {
                    0 => b.iter_mut().take(1).for_each(|x| *x = 1 << EV_SYN | 1 << EV_KEY | 1 << EV_MSC),
                    EV_KEY => {
                        let mut c = CORE.lock();
                        c.load_keymap();
                        for k in c.keymap.keys() {
                            if let Some(x) = b.get_mut(k as usize / 8) {
                                *x |= 1 << (k % 8);
                            }
                        }
                    }
                    EV_MSC => b.iter_mut().take(1).for_each(|x| *x = 1 << MSC_SCAN),
                    _ => {}
                }
                mm.write(arg, &b)?;
                return Ok(len as u64);
            }
            0x90 | 0xa0 => {} // EVIOCGRAB, EVIOCSCLOCKID
            _ => return Err(ENOTTY),
        }
        Ok(0)
    }
    fn stat(&self, _f: &File) -> Stat {
        Stat { dev: 5, mode: S_IFCHR | 0o600, nlink: 1, rdev: 13 << 8 | 64, blksize: 1024, ..Stat::default() }
    }
    fn label(&self) -> &'static str {
        "input"
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// /proc/ir_inject: TEST INJECTION (not a hardware interface)
// ---------------------------------------------------------------------------------------------------------------------
//
// Write: `P 560 S 560 P 560 ...` (a letter sets the level of the numbers after it, which then alternate; microseconds) or
//        `E nec <addr> <cmd>`, `E nec32 <word>`, `E nec-repeat`, `E rc5 <addr> <cmd> <toggle>`, `E rc6 <addr> <cmd> <toggle>`,
//        `E sony12|sony15|sony20 <addr> <cmd>` (the ir-decode encoders; a 40 ms space follows the frame).
//        A leading `G` makes the decoder thread drive the same sequence on the real receiver pin through the GPIO controller
//        (a QEMU PL061 trick, see ir_gpio.rs), so that it goes through the interrupt handler instead of straight into the ring.
//        `R` alone resets the decoder.
// Read: counters.

fn num(s: Option<&str>) -> Result<u32, Errno> {
    let s = s.ok_or(EINVAL)?;
    match s.strip_prefix("0x") {
        Some(h) => u32::from_str_radix(h, 16),
        None => s.parse(),
    }
    .map_err(|_| EINVAL)
}

fn pairs(frame: Vec<u32>) -> Vec<(bool, u32)> {
    let mut v: Vec<(bool, u32)> = frame.iter().enumerate().map(|(i, &d)| (i % 2 == 0, d)).collect();
    v.push((false, 40_000));
    v
}

fn parse(s: &str) -> Result<(bool, Vec<(bool, u32)>), Errno> {
    let mut t = s.split_ascii_whitespace().peekable();
    let gpio = t.next_if(|w| w.eq_ignore_ascii_case("g")).is_some();
    if t.peek().is_some_and(|w| w.eq_ignore_ascii_case("e")) {
        t.next();
        let name = t.next().ok_or(EINVAL)?;
        let u8_ = |x: Option<&str>| num(x).and_then(|v| u8::try_from(v).map_err(|_| EINVAL));
        let frame = match name {
            "nec" => encode::nec(u8_(t.next())?, u8_(t.next())?),
            "nec32" => encode::nec32(num(t.next())?),
            "nec-repeat" => encode::nec_repeat(),
            "rc5" => encode::rc5(u8_(t.next())?, u8_(t.next())?, num(t.next())? != 0).ok_or(EINVAL)?,
            "rc6" => encode::rc6_mode0(u8_(t.next())?, u8_(t.next())?, num(t.next())? != 0),
            "sony12" | "sony15" | "sony20" => {
                let bits = name[4..].parse().map_err(|_| EINVAL)?;
                encode::sony(bits, num(t.next())?, num(t.next())?).ok_or(EINVAL)?
            }
            _ => return Err(EINVAL),
        };
        return Ok((gpio, pairs(frame)));
    }
    let mut out = Vec::new();
    let mut pulse = true;
    for w in t {
        match w {
            "P" | "p" => pulse = true,
            "S" | "s" => pulse = false,
            _ => {
                let us = num(Some(w))?;
                if us == 0 || us > LIRC_VALUE_MASK || out.len() >= MAX_INJECT {
                    return Err(EINVAL);
                }
                out.push((pulse, us));
                pulse = !pulse;
            }
        }
    }
    Ok((gpio, out))
}

/// Drive `items` on the real pin; each edge is awaited in the interrupt handler so the durations come out right.
fn drive(items: &[(bool, u32)]) -> Result<(), Errno> {
    // The waits below spin (bounded: 20 ms per edge, 2048 items at most) and need the pin's interrupt: run them with IRQs on.
    let was_enabled = crate::cpu::irqs_enabled();
    crate::cpu::irq_enable();
    let r = drive_inner(items);
    if !was_enabled {
        crate::cpu::irq_disable();
    }
    r
}

fn drive_inner(items: &[(bool, u32)]) -> Result<(), Errno> {
    if !super::ir_gpio::active() {
        return Err(ENODEV);
    }
    let wait_edge = |before: u64| -> bool {
        let end = crate::timer::now() + us_to_ticks(20_000);
        while EDGES.load(Ordering::Acquire) == before {
            if crate::timer::now() > end {
                return false;
            }
            core::hint::spin_loop();
        }
        true
    };
    let edges = || EDGES.load(Ordering::Acquire);
    // Start from a quiet line and let the timeout word settle.
    let e0 = edges();
    super::ir_gpio::drive(false);
    wait_edge(e0);
    let settle = crate::timer::now() + us_to_ticks(30_000);
    while crate::timer::now() < settle {
        core::hint::spin_loop();
    }
    let mut items = items;
    while let Some((&(false, us), rest)) = items.split_last() {
        if us as u64 >= u64::from(ir_decode::decode::IDLE_US) {
            items = rest; // the quiet period after the frame: the timeout does that on this path
        } else {
            break;
        }
    }
    for &(pulse, us) in items {
        let e = edges();
        super::ir_gpio::drive(pulse);
        if !wait_edge(e) {
            return Err(EIO); // the interrupt did not come
        }
        let t0 = LAST_EDGE.load(Ordering::Relaxed);
        let until = t0 + us_to_ticks(us as u64);
        while crate::timer::now() < until {
            core::hint::spin_loop();
        }
    }
    if let Some(&(true, _)) = items.last() {
        let e = edges();
        super::ir_gpio::drive(false); // the last pulse ends
        wait_edge(e);
    }
    Ok(())
}

fn inject_cmd(b: &[u8]) -> Result<(), Errno> {
    // injection forges key presses: root only (the node is 0600 as well)
    crate::cred::require_for(crate::cred::Cap::SysRawio, "ir-inject")?;
    if b.len() > 64 * 1024 {
        return Err(EINVAL);
    }
    let s = core::str::from_utf8(b).map_err(|_| EINVAL)?;
    if s.trim().eq_ignore_ascii_case("r") {
        CORE.lock().dec.reset();
        return Ok(());
    }
    let (gpio, items) = parse(s)?;
    if gpio {
        if !super::ir_gpio::active() {
            return Err(ENODEV);
        }
        *DONE.lock() = None;
        *JOB.lock() = Some(items);
        wake_worker();
        let end = crate::timer::now() + us_to_ticks(5_000_000);
        DONE_WQ.wait_until(Some(end), || DONE.lock().take()).map_err(|_| EIO)??;
    } else {
        inject(&items);
    }
    if pump() {
        crate::fs::notify();
    }
    Ok(())
}

fn irq_ns(ticks: u64) -> u64 {
    ticks.saturating_mul(1_000_000_000) / freq()
}

fn status() -> Vec<u8> {
    pump();
    let (edges, dropped) = {
        let r = RING.lock();
        (r.edges, r.dropped)
    };
    let c = CORE.lock();
    let last = match c.last {
        Some(e) => alloc::format!("{} addr {:#x} cmd {:#x} repeat {} toggle {} scancode {:#x} key {:?}", e.protocol.name(), e.address, e.command, e.repeat as u8, e.toggle as u8, e.scancode(), c.keymap.key_for(&e)),
        None => String::from("-"),
    };
    alloc::format!(
        "gpio: {}\ngpio_irqs: {}\ngpio_irq_ns_avg: {}\ngpio_irq_ns_max: {}\nedges: {}\ndropped: {}\nframes: {}\nrepeats: {}\nlast: {}\nlirc_open: {}\nkey_open: {}\n",
        if super::ir_gpio::active() { "yes" } else { "no (injection only)" },
        super::ir_gpio::IRQS.load(Ordering::Relaxed),
        irq_ns(super::ir_gpio::IRQ_TICKS.load(Ordering::Relaxed) / super::ir_gpio::IRQS.load(Ordering::Relaxed).max(1)),
        irq_ns(super::ir_gpio::IRQ_MAX.load(Ordering::Relaxed)),
        edges,
        dropped,
        c.frames,
        c.repeats,
        last,
        c.lirc_open,
        c.ev_open
    )
    .into_bytes()
}

/// The /proc/ir_inject file.
pub fn proc_inode() -> Arc<Inode> {
    Inode::new_ctl(0o600, status, inject_cmd)
}
