// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Bluetooth HCI over a UART.  `bt-hci` (a standalone crate) holds the protocol and the initialisation state machine; this
//! is the glue: a transport (transport.rs), a kernel thread that initialises the controller (reset, version, optional
//! Broadcom patchram from /lib/firmware/brcm/BCM4345C0.hcd, event masks) and then moves the byte stream, `/dev/hci0`
//! (the raw H4 stream: read = events and ACL data, write = one command or data packet per write) and `/proc/bluetooth`.
//!
//! Boot arguments: `bt.uart=<hex phys addr>` (a PL011 to use; default on a Raspberry Pi 3/4: UART0 when it is not the
//! console), `bt.clk=<Hz>` (UART clock, default 48 MHz), `bt.baud=<n>` (rate to switch a Broadcom controller to once it is
//! initialised; default: keep 115200), `bt.fw=<path>` (patchram file), `bt=off`.

pub mod transport;

use crate::errno::*;
use crate::fs::{File, FileOps, POLLERR, POLLIN, POLLOUT, S_IFCHR, Stat};
use crate::platform::{Platform, Soc};
use crate::sched::WaitQueue;
use crate::sync::Spinlock;
use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use bt_hci::event::Event;
use bt_hci::h4::{Direction, Packet, PacketType, Reassembler};
use bt_hci::init::{Config, Fw, Init, InitError, Step};
use core::fmt::Write;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use transport::{HciTransport, Pl011, VirtioConsole};

const FW_PATH: &str = "/lib/firmware/brcm/BCM4345C0.hcd";
const MAX_FW: usize = 1 << 20;
/// Bytes of controller output kept for a user space reader that does not read.
const QUEUE_MAX: usize = 64 * 1024;
const CMD_TIMEOUT_MS: u64 = 2000;

#[derive(Default)]
struct Status {
    state: &'static str,
    transport: &'static str,
    info: bt_hci::init::Info,
    fw: &'static str,
    fw_bytes: usize,
    baud: u32,
    error: Option<InitError>,
}

struct Hci {
    tr: Spinlock<Box<dyn HciTransport>>,
    rx: Spinlock<Reassembler>,
    q: Spinlock<VecDeque<u8>>,
    wq: WaitQueue,
    st: Spinlock<Status>,
    ready: AtomicBool,
    opened: AtomicBool,
    cfg_baud: Option<u32>,
    fw_path: String,
    rx_packets: AtomicU64,
    tx_packets: AtomicU64,
    q_dropped: AtomicU64,
}

static HCI: Spinlock<Option<Arc<Hci>>> = Spinlock::new(None);

fn get() -> Option<Arc<Hci>> {
    HCI.lock().clone()
}

fn arg<'a>(p: &'a Platform, key: &str) -> Option<&'a str> {
    p.bootargs().split_ascii_whitespace().find_map(|w| w.strip_prefix(key)?.strip_prefix('='))
}

fn parse_num(s: &str) -> Option<u64> {
    match s.strip_prefix("0x") {
        Some(h) => u64::from_str_radix(h, 16).ok(),
        None => s.parse().ok(),
    }
}

/// Find the controller's transport: a virtio-console port (QEMU), or the Raspberry Pi's UART0 PL011.
pub fn probe(p: &Platform) {
    if p.has_arg("bt=off") {
        return;
    }
    let cfg_baud = arg(p, "bt.baud").and_then(parse_num).map(|b| b as u32);
    let (tr, baud): (Box<dyn HciTransport>, u32) = if let Some(v) = p.virtio_mmio.then(VirtioConsole::probe).flatten() {
        (Box::new(v), 0)
    } else {
        let addr = match (arg(p, "bt.uart").and_then(parse_num), p.soc) {
            (Some(a), _) => a,
            (None, Soc::Bcm283x) => 0x3f20_1000,
            (None, Soc::Bcm2711) => 0xfe20_1000,
            _ => return,
        };
        if addr == p.uart.start {
            return; // that is the console
        }
        let clk = arg(p, "bt.clk").and_then(parse_num).map_or(48_000_000, |c| c as u32);
        match Pl011::new(addr, clk, 115_200, true) {
            Ok(u) => (Box::new(u), 115_200),
            Err(e) => {
                crate::println!("bluetooth: PL011 at {:#x}: errno {}", addr, e.0);
                return;
            }
        }
    };
    let name = tr.name();
    let h = Arc::new(Hci {
        tr: Spinlock::new(tr),
        rx: Spinlock::new(Reassembler::new(Direction::FromController)),
        q: Spinlock::new(VecDeque::new()),
        wq: WaitQueue::new(),
        st: Spinlock::new(Status { state: "idle", transport: name, baud, fw: "none", ..Status::default() }),
        ready: AtomicBool::new(false),
        opened: AtomicBool::new(false),
        cfg_baud,
        fw_path: String::from(arg(p, "bt.fw").unwrap_or(FW_PATH)),
        rx_packets: AtomicU64::new(0),
        tx_packets: AtomicU64::new(0),
        q_dropped: AtomicU64::new(0),
    });
    crate::println!("bluetooth: HCI transport {} (controller is initialised by a kernel thread)", name);
    *HCI.lock() = Some(h);
}

/// Whether /dev/hci0 should exist.
pub fn present() -> bool {
    get().is_some()
}

/// Start the HCI thread (after the scheduler runs).
pub fn start() {
    if present() && crate::task::spawn_kthread(hci_thread).is_err() {
        crate::println!("bluetooth: cannot start the HCI thread");
    }
}

extern "C" fn hci_thread() -> ! {
    let Some(h) = get() else {
        loop {
            let _ = crate::sched::sleep_until(crate::timer::now() + crate::sched::ns_to_cnt(1_000_000_000));
        }
    };
    h.run_init();
    loop {
        h.pump(true);
        let _ = crate::sched::sleep_until(crate::timer::now() + crate::sched::ns_to_cnt(1_000_000));
    }
}

fn sleep_ms(ms: u64) {
    let _ = crate::sched::sleep_until(crate::timer::now() + crate::sched::ns_to_cnt(ms * 1_000_000));
}

fn read_firmware(path: &str) -> Option<Vec<u8>> {
    let f = crate::fs::open_at("/", path, crate::fs::O_RDONLY, 0, 0).ok()?;
    let mut v = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = f.read(&mut buf).ok()?;
        if n == 0 {
            return Some(v);
        }
        if v.len() + n > MAX_FW {
            return None;
        }
        v.extend_from_slice(&buf[..n]);
    }
}

impl Hci {
    /// Read what the transport has; complete packets are passed to the user queue (`deliver`) or returned.
    fn recv(&self, out: &mut Vec<Packet>) {
        let mut tr = self.tr.lock();
        let mut rx = self.rx.lock();
        let before = out.len();
        tr.poll_rx(&mut |b| rx.push(b, out));
        self.rx_packets.fetch_add((out.len() - before) as u64, Ordering::Relaxed);
    }

    fn pump(&self, deliver: bool) {
        let mut pk = Vec::new();
        self.recv(&mut pk);
        if pk.is_empty() {
            return;
        }
        if deliver && self.opened.load(Ordering::Acquire) {
            let mut q = self.q.lock();
            for p in &pk {
                if q.len() + p.bytes.len() + 1 > QUEUE_MAX {
                    self.q_dropped.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                q.push_back(p.kind as u8);
                q.extend(p.bytes.iter().copied());
            }
            drop(q);
            self.wq.wake_all();
            crate::fs::notify();
        }
    }

    fn set_state(&self, init: &Init) {
        let mut s = self.st.lock();
        s.state = init.state().name();
        s.info = init.info().clone();
        s.error = init.error();
        s.fw = match init.firmware() {
            Fw::Loaded => "loaded",
            Fw::Invalid => "invalid",
            Fw::NotUsed => s.fw,
        };
    }

    /// Wait for the answer to the command just sent: feed events to the state machine until it has a next step.
    fn wait_step(&self, init: &mut Init) -> Step {
        let end = crate::timer::now() + crate::sched::ns_to_cnt(CMD_TIMEOUT_MS * 1_000_000);
        loop {
            let mut pk = Vec::new();
            self.recv(&mut pk);
            for p in pk {
                if p.kind != PacketType::Event {
                    continue;
                }
                if let Ok(ev) = Event::parse(&p.bytes) {
                    let s = init.on_event(&ev);
                    if s != Step::Wait {
                        return s;
                    }
                }
            }
            if crate::timer::now() >= end {
                return init.on_timeout();
            }
            sleep_ms(1);
        }
    }

    fn run_init(&self) {
        let fw = read_firmware(&self.fw_path);
        {
            let mut s = self.st.lock();
            match &fw {
                Some(f) => {
                    s.fw_bytes = f.len();
                    s.fw = "found";
                }
                None => s.fw = "none",
            }
        }
        let cfg = Config { firmware: fw, baud: self.cfg_baud, ..Config::default() };
        let mut init = Init::new(cfg);
        let mut step = init.start();
        self.set_state(&init);
        loop {
            match step {
                Step::Send(pkt) => {
                    let r = self.tr.lock().write(&pkt);
                    self.tx_packets.fetch_add(1, Ordering::Relaxed);
                    step = if r.is_err() { init.on_timeout() } else { self.wait_step(&mut init) };
                }
                Step::Wait => step = self.wait_step(&mut init),
                Step::Delay(ms) => {
                    sleep_ms(ms as u64);
                    let mut junk = Vec::new();
                    self.recv(&mut junk); // whatever the controller said while it restarted
                    step = init.resume();
                }
                Step::SetBaud(b) => {
                    match self.tr.lock().set_baud(b) {
                        Ok(()) => self.st.lock().baud = b,
                        Err(e) => crate::println!("bluetooth: cannot switch the UART to {} baud: errno {}", b, e.0),
                    }
                    self.rx.lock().clear();
                    step = init.resume();
                }
                Step::Done => {
                    self.set_state(&init);
                    let (info, fw) = {
                        let s = self.st.lock();
                        (s.info.clone(), s.fw)
                    };
                    crate::println!(
                        "bluetooth: hci0 ready: bd_addr {} manufacturer {} firmware {}",
                        info.bd_addr.map_or(String::from("?"), |a| a.display()),
                        info.version.map_or(0, |v| v.manufacturer),
                        fw
                    );
                    self.ready.store(true, Ordering::Release);
                    crate::fs::notify();
                    return;
                }
                Step::Failed(e) => {
                    self.set_state(&init);
                    crate::println!("bluetooth: controller initialisation failed: {:?}", e);
                    return;
                }
            }
            self.set_state(&init);
        }
    }

    fn proc_text(&self) -> String {
        let s = self.st.lock();
        let mut t = String::new();
        let _ = writeln!(t, "state: {}", s.state);
        let _ = writeln!(t, "transport: {}", s.transport);
        let _ = writeln!(t, "baud: {}", s.baud);
        match s.info.bd_addr {
            Some(a) => {
                let _ = writeln!(t, "bd_addr: {}", a.display());
            }
            None => t.push_str("bd_addr: unknown\n"),
        }
        if let Some(v) = s.info.version {
            let _ = writeln!(t, "hci_version: {} (revision {:#06x})", v.hci_version, v.hci_revision);
            let _ = writeln!(t, "lmp_version: {} (subversion {:#06x})", v.lmp_version, v.lmp_subversion);
            let _ = writeln!(t, "manufacturer: {}", v.manufacturer);
        } else {
            t.push_str("version: unknown\n");
        }
        if let Some(f) = s.info.features {
            let _ = write!(t, "features:");
            for b in f {
                let _ = write!(t, " {:02x}", b);
            }
            t.push('\n');
        }
        let _ = writeln!(t, "firmware: {} ({} bytes)", s.fw, s.fw_bytes);
        if let Some(e) = s.error {
            let _ = writeln!(t, "error: {:?}", e);
        }
        let _ = writeln!(t, "rx_packets: {}", self.rx_packets.load(Ordering::Relaxed));
        let _ = writeln!(t, "tx_packets: {}", self.tx_packets.load(Ordering::Relaxed));
        let _ = writeln!(t, "rx_garbage_bytes: {}", self.rx.lock().dropped);
        let _ = writeln!(t, "rx_queue_dropped: {}", self.q_dropped.load(Ordering::Relaxed));
        let _ = writeln!(t, "uart_errors: {}", self.tr.lock().rx_errors());
        t
    }
}

/// The text of /proc/bluetooth.
pub fn proc_text() -> String {
    match get() {
        Some(h) => h.proc_text(),
        None => String::from("state: absent\n"),
    }
}

// ---- /dev/hci0 ----

struct HciFile {
    h: Arc<Hci>,
}

/// Open /dev/hci0 (one opener at a time; the queue starts empty).
pub fn open_dev() -> Result<Box<dyn FileOps>, Errno> {
    // the raw HCI stream carries every Bluetooth packet (and lets the writer drive the controller): root only
    crate::cred::require_for(crate::cred::Cap::NetAdmin, "bt-open").map_err(|_| EACCES)?;
    let h = get().ok_or(ENODEV)?;
    if h.opened.swap(true, Ordering::AcqRel) {
        return Err(EBUSY);
    }
    h.q.lock().clear();
    Ok(Box::new(HciFile { h }))
}

impl Drop for HciFile {
    fn drop(&mut self) {
        self.h.opened.store(false, Ordering::Release);
    }
}

impl FileOps for HciFile {
    fn read(&self, f: &File, buf: &mut [u8], _off: u64) -> Result<usize, Errno> {
        if buf.is_empty() {
            return Ok(0);
        }
        let mut take = || {
            let mut q = self.h.q.lock();
            if q.is_empty() {
                return None;
            }
            let n = buf.len().min(q.len());
            for b in buf.iter_mut().take(n) {
                *b = q.pop_front().unwrap_or(0);
            }
            Some(n)
        };
        if f.nonblock() { take().ok_or(EAGAIN) } else { self.h.wq.wait_until(None, &mut take) }
    }

    /// One complete H4 packet (command, ACL, SCO or ISO) per write; anything else is EINVAL.
    fn write(&self, _f: &File, buf: &[u8], _off: u64) -> Result<usize, Errno> {
        if !self.h.ready.load(Ordering::Acquire) {
            return Err(ENOTCONN);
        }
        let mut r = Reassembler::with_max_data(Direction::FromHost, 0xffff);
        let mut out = Vec::new();
        r.push(buf, &mut out);
        if out.len() != 1 || r.pending() != 0 || r.dropped != 0 {
            return Err(EINVAL);
        }
        self.h.tr.lock().write(buf)?;
        self.h.tx_packets.fetch_add(1, Ordering::Relaxed);
        Ok(buf.len())
    }

    fn poll(&self, _f: &File) -> u32 {
        let mut m = 0;
        if !self.h.q.lock().is_empty() {
            m |= POLLIN;
        }
        if self.h.ready.load(Ordering::Acquire) {
            m |= POLLOUT;
        } else if self.h.st.lock().error.is_some() {
            m |= POLLERR;
        }
        m
    }

    fn stat(&self, _f: &File) -> Stat {
        Stat { dev: 5, mode: S_IFCHR | 0o600, nlink: 1, rdev: (10 << 8) | 250, blksize: 1024, ..Stat::default() }
    }

    fn label(&self) -> &'static str {
        "hci"
    }

    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

