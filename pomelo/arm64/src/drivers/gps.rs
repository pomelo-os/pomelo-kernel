// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! UART-attached GPS receiver (NMEA 0183): `/dev/gps0` (raw stream) and `/proc/gps` (parsed fix).
//!
//! The UART is a PL011: the first PL011 of the device tree that is not the console (a Raspberry Pi: UART0 / ttyAMA0 on
//! GPIO14/15 when the console is on the mini UART; the pins are muxed by the firmware, e.g. `dtoverlay=uart0`), or, with
//! the kernel argument `gps.uart=console`, the console PL011 itself (its receiver is then taken away from the console tty:
//! for a board with one UART, and for the QEMU test, since QEMU `virt` has only one PL011).  `gps.baud=N` (default 9600) sets
//! the divisors of a UART we initialise (assuming the 48 MHz UART clock of the Raspberry Pi; QEMU ignores them).  `gps=off`
//! disables the driver.
//!
//! Receive is interrupt driven: RX FIFO threshold (1/4) and receive time-out interrupts on the GIC SPI given by the node's
//! `interrupts`; the handler drains the FIFO into a ring buffer and the NMEA parser (crate `nmea`).  The 100 Hz tick on
//! CPU 0 drains as well, so a tree without an interrupt (or an edge that was missed) loses nothing.  Output (`write`) is
//! polled.  Parsing and framing live in the `nmea` crate; this file is the driver and the wiring only.

use crate::errno::*;
use crate::fs::{File, FileOps, POLLIN, POLLOUT, POLL_WQ, S_IFCHR, Stat};
use crate::platform::Platform;
use crate::sync::Spinlock;
use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

const DR: u64 = 0x00;
const FR: u64 = 0x18;
const IBRD: u64 = 0x24;
const FBRD: u64 = 0x28;
const LCRH: u64 = 0x2c;
const CR: u64 = 0x30;
const IFLS: u64 = 0x34;
const IMSC: u64 = 0x38;
const ICR: u64 = 0x44;
const FR_RXFE: u32 = 1 << 4;
const FR_TXFF: u32 = 1 << 5;
const FR_BUSY: u32 = 1 << 3;
const INT_RX: u32 = 1 << 4;
const INT_RT: u32 = 1 << 6;
/// Framing, parity and break errors of a received character (bits 8..10 of DR); an overrun (bit 11) keeps the data.
const DR_ERR: u32 = 0x700;

/// Raw stream ring: the last `RING` bytes received (readers that fall behind skip ahead).
const RING: usize = 8192;
const UART_CLOCK: u32 = 48_000_000;

static BASE: AtomicU64 = AtomicU64::new(0);
static IRQ: AtomicU32 = AtomicU32::new(0);
static SHARED: AtomicBool = AtomicBool::new(false);
static BAUD: AtomicU32 = AtomicU32::new(0);
static IRQS: AtomicU64 = AtomicU64::new(0);
static TICK_BYTES: AtomicU64 = AtomicU64::new(0);
static IRQ_BYTES: AtomicU64 = AtomicU64::new(0);
static RX_ERRORS: AtomicU64 = AtomicU64::new(0);

struct State {
    ring: [u8; RING],
    /// Bytes received in total (the ring holds `head - RING..head`).
    head: u64,
    rx: nmea::Receiver,
    /// `sched::now_ns()` at the last merged sentence.
    last_ns: Option<u64>,
}

static STATE: Spinlock<Option<Box<State>>> = Spinlock::new(None);

fn rd(reg: u64) -> u32 {
    // SAFETY: BASE is a device mapping of the PL011 registers made by `probe`; `reg` is one of the offsets above.
    unsafe { core::ptr::read_volatile((BASE.load(Ordering::Relaxed) + reg) as *const u32) }
}

fn wr(reg: u64, v: u32) {
    // SAFETY: as in `rd`.
    unsafe { core::ptr::write_volatile((BASE.load(Ordering::Relaxed) + reg) as *mut u32, v) }
}

/// The GIC interrupt ID (0 = none) the driver wants dispatched to `irq()`.
pub fn irq_id() -> u32 {
    IRQ.load(Ordering::Relaxed)
}

fn arg_value<'a>(p: &'a Platform, key: &str) -> Option<&'a str> {
    p.bootargs().split_ascii_whitespace().find_map(|w| w.strip_prefix(key))
}

/// What `probe` found; `start` (a kernel thread, after init is spawned) brings the UART up.
struct Config {
    start: u64,
    len: u64,
    irq: u32,
    shared: bool,
    baud: u32,
}

static CONFIG: Spinlock<Option<Config>> = Spinlock::new(None);
/// 0 = no GPS, 1 = configured (the UART comes up in the kernel thread), 2 = running, 3 = failed.
static PHASE: AtomicU32 = AtomicU32::new(0);
/// Counter value when the thread finished bringing the UART up (for the boot-cost report).
static UP_AT: AtomicU64 = AtomicU64::new(0);
/// Ticks since the last tick-side drain (see `tick`).
static TICKS: AtomicU32 = AtomicU32::new(0);

/// Boot path: only reads the platform description (device tree, kernel command line) and records it.  No device access, no
/// allocation of buffers, no waiting: the UART is brought up by `start`.  Called from `drivers::probe`.
pub fn probe(p: &Platform) {
    let t0 = crate::timer::now();
    if p.has_arg("gps=off") {
        return;
    }
    let shared = arg_value(p, "gps.uart=") == Some("console");
    let (region, irq) = if shared {
        if p.uart_kind != crate::platform::UartKind::Pl011 {
            crate::println!("gps: gps.uart=console needs a PL011 console");
            return;
        }
        (p.uart, p.uart_irq)
    } else if let Some((r, irq)) = p.gps_uart {
        (r, irq)
    } else {
        return; // no second PL011 in the tree: no GPS
    };
    let baud = arg_value(p, "gps.baud=").and_then(|v| v.parse::<u32>().ok()).filter(|&b| (300..=4_000_000).contains(&b)).unwrap_or(9600);
    *CONFIG.lock() = Some(Config { start: region.start, len: region.len, irq, shared, baud });
    PHASE.store(1, Ordering::Release);
    let us = (crate::timer::now() - t0) * 1_000_000 / crate::timer::frequency().max(1);
    crate::println!("gps: PL011 at {:#x} ({}) configured in {} us; the UART comes up after init starts", region.start, if shared { "shared with the console" } else { "device tree" }, us);
}

/// The device exists (device tree / arguments): /dev/gps0 and /proc/gps are created.
pub fn present() -> bool {
    PHASE.load(Ordering::Acquire) != 0
}

fn ready() -> bool {
    PHASE.load(Ordering::Acquire) == 2
}

/// After init is spawned (user::boot): start the kernel thread that brings the UART up.
pub fn start() {
    if PHASE.load(Ordering::Acquire) == 1 && crate::task::spawn_kthread(gps_thread).is_err() {
        PHASE.store(3, Ordering::Release);
        crate::println!("gps: cannot start the kernel thread");
    }
}

extern "C" fn gps_thread() -> ! {
    let boot_ns = crate::sched::now_ns();
    let ok = bring_up();
    if !ok {
        PHASE.store(3, Ordering::Release);
    }
    crate::fs::notify(); // openers waiting for the device
    if ok {
        crate::println!("gps: up {} ms after boot", boot_ns / 1_000_000);
    }
    loop {
        let _ = crate::sched::sleep_until(crate::timer::now() + crate::timer::frequency() * 3600);
    }
}

fn bring_up() -> bool {
    let Some(c) = CONFIG.lock().take() else { return false };
    let va = match crate::mm::paging::ioremap(c.start, c.len.min(0x1000)) {
        Ok(v) => v,
        Err(_) => {
            crate::println!("gps: cannot map the UART at {:#x}", c.start);
            return false;
        }
    };
    let mut st = Box::new(State { ring: [0; RING], head: 0, rx: nmea::Receiver::default(), last_ns: None });
    st.rx.fix.sats.reserve_exact(nmea::MAX_SATS); // the interrupt path never allocates
    *STATE.lock() = Some(st);
    BASE.store(va, Ordering::Release);
    BAUD.store(c.baud, Ordering::Relaxed);
    SHARED.store(c.shared, Ordering::Relaxed);
    if c.shared {
        // the console's PL011 is already running: take its receiver away from the tty
        crate::console::take_rx();
    } else {
        init_uart(c.baud);
    }
    wr(IFLS, 1 << 3); // receive FIFO trigger: 1/4 full
    wr(ICR, 0x7ff);
    if c.irq != 0 {
        IRQ.store(c.irq, Ordering::Release);
        if crate::gic::enable_spi(c.irq) {
            wr(IMSC, INT_RX | INT_RT);
        } else {
            IRQ.store(0, Ordering::Release);
        }
    }
    UP_AT.store(crate::timer::now(), Ordering::Relaxed);
    PHASE.store(2, Ordering::Release);
    crate::println!(
        "gps: /dev/gps0 and /proc/gps ready, {} baud, {}",
        c.baud,
        if irq_id() != 0 { format!("interrupt {} (tick only as a safety net, 1 Hz)", irq_id()) } else { String::from("no interrupt: polled from the 100 Hz tick") }
    );
    true
}

/// Program a UART nobody set up: 8N1, FIFOs, divisors for `baud`, receiver and transmitter on, interrupts off.
fn init_uart(baud: u32) {
    for _ in 0..100_000 {
        if rd(FR) & FR_BUSY == 0 {
            break;
        }
    }
    wr(CR, 0);
    let div64 = (UART_CLOCK as u64 * 4 + baud as u64 / 2) / baud as u64; // 64 * clock / (16 * baud), rounded
    wr(IBRD, (div64 >> 6) as u32 & 0xffff);
    wr(FBRD, (div64 & 63) as u32);
    wr(IMSC, 0);
    wr(ICR, 0x7ff);
    wr(LCRH, (3 << 5) | (1 << 4)); // 8 bits, FIFOs, no parity, 1 stop bit
    wr(CR, (1 << 0) | (1 << 8) | (1 << 9)); // UARTEN | TXE | RXE
}

/// Move what the receive FIFO holds into the ring and the parser.  CPU 0, interrupt context only (the IRQ handler and the tick).
fn drain(counter: &AtomicU64) {
    let mut buf = [0u8; 64];
    for _ in 0..8 {
        let mut n = 0;
        while n < buf.len() && rd(FR) & FR_RXFE == 0 {
            let d = rd(DR);
            if d & DR_ERR != 0 {
                RX_ERRORS.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            buf[n] = d as u8;
            n += 1;
        }
        if n == 0 {
            break;
        }
        counter.fetch_add(n as u64, Ordering::Relaxed);
        {
            let mut g = STATE.lock();
            let Some(st) = g.as_mut() else { return };
            for &b in &buf[..n] {
                st.ring[(st.head % RING as u64) as usize] = b;
                st.head += 1;
            }
            if st.rx.feed(&buf[..n]) > 0 {
                st.last_ns = Some(crate::sched::now_ns());
            }
        }
        crate::fs::notify();
        if n < buf.len() {
            break;
        }
    }
    wr(ICR, INT_RX | INT_RT);
}

/// GIC interrupt (`irq_id()`).
pub fn irq() {
    if !ready() {
        return;
    }
    IRQS.fetch_add(1, Ordering::Relaxed);
    drain(&IRQ_BYTES);
}

/// 100 Hz tick (sched::tick_hook): the fallback for a missing or lost interrupt.
pub fn tick() {
    if !ready() || crate::cpu::cpu_id() != 0 {
        return;
    }
    // With an interrupt the tick is only a safety net (a lost edge): once a second.  Without one it must keep up with the FIFO.
    if IRQ.load(Ordering::Relaxed) != 0 && !TICKS.fetch_add(1, Ordering::Relaxed).is_multiple_of(100) {
        return;
    }
    if rd(FR) & FR_RXFE == 0 {
        drain(&TICK_BYTES);
    }
}

/// The text of /proc/gps.
pub fn proc_text() -> String {
    if !ready() {
        return String::from("fix: no\ndevice: not up\n");
    }
    let (mut s, rx_total) = {
        let g = STATE.lock();
        match g.as_ref() {
            Some(st) => (st.rx.render(st.last_ns.map(|t| crate::sched::now_ns().saturating_sub(t) / 1_000_000)), st.head),
            None => return String::from("fix: no\ndevice: none\n"),
        }
    };
    s.push_str(&format!(
        "device: pl011 {} baud, irq {}{}\nrx_bytes: {}\nrx_irqs: {}\nrx_bytes_irq: {}\nrx_bytes_tick: {}\nrx_errors: {}\n",
        BAUD.load(Ordering::Relaxed),
        irq_id(),
        if SHARED.load(Ordering::Relaxed) { " (shared with the console)" } else { "" },
        rx_total,
        IRQS.load(Ordering::Relaxed),
        IRQ_BYTES.load(Ordering::Relaxed),
        TICK_BYTES.load(Ordering::Relaxed),
        RX_ERRORS.load(Ordering::Relaxed)
    ));
    s
}

/// Send up to 256 bytes to the receiver: as many as the transmit FIFO takes, then sleep a millisecond and go on (no interrupts
/// masked, no spinning).  Interleaving with another writer (or with the console, when it is shared) is possible.
fn transmit(data: &[u8], nonblock: bool) -> Result<usize, Errno> {
    let data = &data[..data.len().min(256)];
    let mut done = 0;
    let mut idle = 0;
    while done < data.len() {
        let mut room = false;
        while done < data.len() && rd(FR) & FR_TXFF == 0 {
            wr(DR, data[done] as u32);
            done += 1;
            room = true;
        }
        if done == data.len() {
            break;
        }
        if nonblock {
            return if done > 0 { Ok(done) } else { Err(EAGAIN) };
        }
        idle = if room { 0 } else { idle + 1 };
        if idle > 5000 {
            return if done > 0 { Ok(done) } else { Err(EIO) }; // the transmitter is stuck
        }
        crate::sched::sleep_until(crate::timer::now() + crate::timer::frequency() / 1000).map_err(|_| crate::signal::ERESTARTSYS)?;
    }
    Ok(done)
}

/// An open `/dev/gps0`: its own position in the raw stream, starting at "now".
pub struct GpsFile {
    pos: AtomicU64,
}

pub fn open() -> Result<Box<dyn FileOps>, Errno> {
    // the position is private data (and writes reach the receiver): root only
    crate::cred::require_for(crate::cred::Cap::SysRawio, "gps-open").map_err(|_| crate::errno::EACCES)?;
    // /dev/gps0 exists from boot; the UART comes up in a kernel thread right after init starts: wait for it.
    match crate::fs::POLL_WQ.wait_until(None, || (PHASE.load(Ordering::Acquire) != 1).then_some(())) {
        Ok(()) if ready() => {}
        Ok(()) => return Err(ENODEV),
        Err(_) => return Err(crate::signal::ERESTARTSYS),
    }
    let head = STATE.lock().as_ref().map_or(0, |s| s.head);
    Ok(Box::new(GpsFile { pos: AtomicU64::new(head) }))
}

impl GpsFile {
    /// Copy what is available; None = nothing new.
    fn take(&self, out: &mut [u8]) -> Option<usize> {
        let g = STATE.lock();
        let st = g.as_ref()?;
        let mut pos = self.pos.load(Ordering::Relaxed);
        if st.head - pos > RING as u64 {
            pos = st.head - RING as u64; // overwritten while we were away
        }
        let avail = (st.head - pos) as usize;
        if avail == 0 {
            self.pos.store(pos, Ordering::Relaxed);
            return None;
        }
        let n = avail.min(out.len());
        for (i, o) in out[..n].iter_mut().enumerate() {
            *o = st.ring[((pos + i as u64) % RING as u64) as usize];
        }
        self.pos.store(pos + n as u64, Ordering::Relaxed);
        Some(n)
    }

    fn has_data(&self) -> bool {
        STATE.lock().as_ref().is_some_and(|s| s.head > self.pos.load(Ordering::Relaxed))
    }
}

impl FileOps for GpsFile {
    fn read(&self, f: &File, buf: &mut [u8], _off: u64) -> Result<usize, Errno> {
        if buf.is_empty() {
            return Ok(0);
        }
        let nb = f.nonblock();
        let r = POLL_WQ.wait_until(None, || match self.take(buf) {
            Some(n) => Some(Ok(n)),
            None if nb => Some(Err(EAGAIN)),
            None => None,
        });
        match r {
            Ok(v) => v,
            Err(_) => Err(crate::signal::ERESTARTSYS),
        }
    }

    fn write(&self, f: &File, buf: &[u8], _off: u64) -> Result<usize, Errno> {
        if buf.is_empty() { Ok(0) } else { transmit(buf, f.nonblock()) }
    }

    fn poll(&self, _f: &File) -> u32 {
        POLLOUT | if self.has_data() { POLLIN } else { 0 }
    }

    fn stat(&self, _f: &File) -> Stat {
        Stat { dev: 5, mode: S_IFCHR | 0o600, nlink: 1, rdev: 248 << 8, blksize: 1024, ..Stat::default() }
    }

    fn label(&self) -> &'static str {
        "gps"
    }

    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}
