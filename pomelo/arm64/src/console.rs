// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Serial console: ARM PL011 (PrimeCell UART) or the BCM2835 auxiliary "mini" UART (Raspberry Pi), polled.
//!
//! The line settings are programmed (8N1, FIFOs on) but not the baud rate divisors: those need the UART clock
//! from the device tree's `clocks`, which phase 1 does not read.  QEMU ignores the divisors; on real hardware
//! the firmware's setting would stay in effect.

use crate::sync::Spinlock;
use core::fmt::{self, Write};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

const DR: u64 = 0x00;
const FR: u64 = 0x18;
const LCRH: u64 = 0x2c;
const CR: u64 = 0x30;
const IMSC: u64 = 0x38;
const ICR: u64 = 0x44;
const IBRD: u64 = 0x24;
const FBRD: u64 = 0x28;
const FR_TXFF: u32 = 1 << 5;
const FR_BUSY: u32 = 1 << 3;
// BCM2835 mini UART (offsets from the node's `reg`, i.e. from AUX base + 0x40).
const AUX_IO: u64 = 0x00;
const AUX_IER: u64 = 0x04;
const AUX_LCR: u64 = 0x0c;
const AUX_LSR: u64 = 0x14;
const AUX_CNTL: u64 = 0x20;
const AUX_BAUD: u64 = 0x28;
const LSR_RX: u32 = 1 << 0;
const LSR_TXE: u32 = 1 << 5;
/// 1 = the console is a mini UART (set by `init_aux`).
static AUX: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Virtual address of the registers (0 = no console yet: output is dropped).
static BASE: AtomicU64 = AtomicU64::new(0);
/// `arm64.boot_time` on the command line: every kernel message gets a `[seconds.microseconds]` prefix (counter since reset).
pub static BOOT_TIME: AtomicBool = AtomicBool::new(false);
static LOCK: Spinlock<()> = Spinlock::new(());

fn rd(base: u64, reg: u64) -> u32 {
    unsafe { core::ptr::read_volatile((base + reg) as *const u32) }
}

fn wr(base: u64, reg: u64, v: u32) {
    unsafe { core::ptr::write_volatile((base + reg) as *mut u32, v) }
}

/// `base`: the registers, already mapped as device memory.
pub fn init(base: u64) {
    // Let a character in flight finish (bounded), then reprogram.
    for _ in 0..100_000 {
        if rd(base, FR) & FR_BUSY == 0 {
            break;
        }
    }
    wr(base, CR, 0);
    // Firmware that left the divisors at zero (nothing was printed before us): 115200 baud from the 48 MHz UART clock
    // of the Raspberry Pi SoCs.  Anything the firmware or boot loader programmed is kept (and QEMU ignores it).
    if rd(base, IBRD) == 0 && rd(base, FBRD) == 0 {
        wr(base, IBRD, 26);
        wr(base, FBRD, 3);
    }
    wr(base, IMSC, 0);
    wr(base, ICR, 0x7ff);
    wr(base, LCRH, (3 << 5) | (1 << 4)); // 8 bits, FIFOs enabled, no parity, one stop bit
    wr(base, CR, (1 << 0) | (1 << 8) | (1 << 9)); // UARTEN | TXE | RXE
    BASE.store(base, Ordering::Release);
}

/// The BCM2835 mini UART.  The firmware (`enable_uart=1`) has enabled and programmed it (`skip-init` in the tree);
/// when its baud register is still zero, set 115200 for `clock_hz` (the core clock: 250 MHz on a Pi 3, 500 MHz on a
/// Pi 4 with `enable_uart=1`; divisor = clock / (8 * baud) - 1).
pub fn init_aux(base: u64, clock_hz: u32) {
    if rd(base, AUX_BAUD) & 0xffff == 0 {
        let div = (clock_hz / (8 * 115_200)).saturating_sub(1);
        wr(base, AUX_CNTL, 0);
        wr(base, AUX_IER, 0);
        wr(base, AUX_LCR, 3); // 8 bits
        wr(base, AUX_BAUD, div);
    }
    wr(base, AUX_CNTL, 3); // receiver and transmitter on
    AUX.store(true, Ordering::Release);
    BASE.store(base, Ordering::Release);
}

fn putc(base: u64, c: u8) {
    if AUX.load(Ordering::Relaxed) {
        while rd(base, AUX_LSR) & LSR_TXE == 0 {
            core::hint::spin_loop();
        }
        wr(base, AUX_IO, c as u32);
        return;
    }
    while rd(base, FR) & FR_TXFF != 0 {
        core::hint::spin_loop();
    }
    wr(base, DR, c as u32);
}

struct Writer(u64);

impl Write for Writer {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for &b in s.as_bytes() {
            if b == b'\n' {
                putc(self.0, b'\r');
            }
            putc(self.0, b);
            crate::drivers::vcfb::put(b);
        }
        Ok(())
    }
}

pub fn print(args: fmt::Arguments) {
    let base = BASE.load(Ordering::Acquire);
    // Kernel messages (not tty output) are kept in the ring for /proc/kmsg and syslog(2), also before the UART exists.
    struct RingW;
    impl Write for RingW {
        fn write_str(&mut self, s: &str) -> fmt::Result {
            ring_push(s.as_bytes());
            Ok(())
        }
    }
    let _ = RingW.write_fmt(args);
    if base == 0 {
        return;
    }
    let _g = LOCK.lock();
    if BOOT_TIME.load(Ordering::Relaxed) {
        let us = crate::timer::now() / (crate::timer::frequency() / 1_000_000).max(1);
        let _ = write!(Writer(base), "[{:3}.{:06}] ", us / 1_000_000, us % 1_000_000);
    }
    let _ = Writer(base).write_fmt(args);
}

// ---- the kernel log ring: what `dmesg` (syslog(2) / klogctl) and /proc/kmsg return (port of src/console.rs KMSG) ----
const KMSG_SIZE: usize = 128 * 1024;
struct Ring {
    data: [u8; KMSG_SIZE],
    /// Total bytes ever written (the write position is `head % KMSG_SIZE`).
    head: usize,
}
static KMSG: Spinlock<Ring> = Spinlock::new(Ring { data: [0; KMSG_SIZE], head: 0 });

fn ring_push(bytes: &[u8]) {
    let mut r = KMSG.lock();
    for &b in bytes {
        let at = r.head % KMSG_SIZE;
        r.data[at] = b;
        r.head += 1;
    }
}

/// The last `max` bytes of the kernel log (all of it if shorter), oldest first.
pub fn kmsg(max: usize) -> alloc::vec::Vec<u8> {
    let r = KMSG.lock();
    let n = r.head.min(KMSG_SIZE).min(max);
    let start = r.head - n;
    (start..r.head).map(|i| r.data[i % KMSG_SIZE]).collect()
}

/// Hand every byte of the kernel log so far to `f` (oldest first, no allocation): the HDMI console shows what was printed before it existed.
pub fn replay(mut f: impl FnMut(u8)) {
    let r = KMSG.lock();
    let n = r.head.min(KMSG_SIZE);
    for i in (r.head - n)..r.head {
        f(r.data[i % KMSG_SIZE]);
    }
}

/// # Safety
/// For the panic path only: the lock holder (if any) will not continue.
pub unsafe fn force_unlock() {
    unsafe { LOCK.force_unlock() }
}

pub fn ready() -> bool {
    BASE.load(Ordering::Acquire) != 0
}

#[macro_export]
macro_rules! print {
    ($($arg:tt)*) => { $crate::console::print(format_args!($($arg)*)) };
}

#[macro_export]
macro_rules! println {
    () => { $crate::print!("\n") };
    ($($arg:tt)*) => { $crate::console::print(format_args!("{}\n", format_args!($($arg)*))) };
}

/// Write raw bytes (tty output: `\n` becomes `\r\n`).
pub fn write_bytes(b: &[u8]) {
    let base = BASE.load(Ordering::Acquire);
    if base == 0 {
        return;
    }
    let _g = LOCK.lock();
    for &c in b {
        if c == b'\n' {
            putc(base, b'\r');
        }
        putc(base, c);
        crate::drivers::vcfb::put(c);
    }
}

/// 1 = the receiver belongs to another driver (the GPS on the console UART, drivers/gps.rs): the tty sees no input.
static RX_TAKEN: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

pub fn take_rx() {
    RX_TAKEN.store(true, Ordering::Release);
}

/// Bytes typed on another input device (the USB keyboard, drivers/usb.rs): read before the UART's own.
static KBD: crate::sync::Spinlock<([u8; 256], usize, usize)> = crate::sync::Spinlock::new(([0; 256], 0, 0));

/// Queue a byte typed on a keyboard for the tty (dropped when 256 bytes are waiting).
pub fn push_rx(b: u8) {
    let mut k = KBD.lock();
    let (h, t) = (k.1, k.2);
    if (t + 1) % 256 != h {
        k.0[t] = b;
        k.2 = (t + 1) % 256;
    }
}

fn kbd_pending() -> bool {
    let k = KBD.lock();
    k.1 != k.2
}

fn kbd_pop() -> Option<u8> {
    let mut k = KBD.lock();
    if k.1 == k.2 {
        return None;
    }
    let b = k.0[k.1];
    k.1 = (k.1 + 1) % 256;
    Some(b)
}

/// One received byte, if any (the keyboard queue, then the PL011 receive FIFO, polled).
pub fn getc() -> Option<u8> {
    if let Some(b) = kbd_pop() {
        return Some(b);
    }
    let base = BASE.load(Ordering::Acquire);
    if base == 0 || RX_TAKEN.load(Ordering::Relaxed) {
        return None;
    }
    if AUX.load(Ordering::Relaxed) {
        return (rd(base, AUX_LSR) & LSR_RX != 0).then(|| rd(base, AUX_IO) as u8);
    }
    if rd(base, FR) & (1 << 4) != 0 {
        return None;
    }
    Some(rd(base, DR) as u8)
}

/// 0 = nothing received yet; 1 = the first byte was seen by the timer tick (which woke poll()); 2 = by a task.
static FIRST_RX: AtomicU64 = AtomicU64::new(0);
static TICK_WOKE: AtomicU64 = AtomicU64::new(0);

/// Receive is polled, never interrupt driven (no GIC SPI is used, so GIC routing cannot break input).  The 100 Hz
/// tick on CPU 0 wakes poll()/select()/epoll sleepers when the UART has input, since nothing else would: a task
/// sleeping in poll() on the tty would otherwise never see a typed character.
pub fn tick() {
    if crate::cpu::cpu_id() == 0 && rx_ready() {
        TICK_WOKE.store(1, Ordering::Relaxed);
        crate::fs::dev::tick();
        crate::fs::notify();
    }
}

pub fn rx_mode() -> &'static str {
    "console RX: polled (no UART interrupt / GIC SPI; read() polls every 5 ms, poll() is woken by the 100 Hz tick)"
}

/// Called with the first received byte: say once which path got it.
pub fn first_rx() {
    if FIRST_RX.load(Ordering::Relaxed) == 0 {
        let via = if TICK_WOKE.load(Ordering::Relaxed) != 0 { 1 } else { 2 };
        FIRST_RX.store(via, Ordering::Relaxed);
        crate::println!("console: first RX byte arrived ({})", if via == 1 { "seen by the timer tick, poll() woken" } else { "read by a task" });
    }
}

pub fn rx_ready() -> bool {
    if kbd_pending() {
        return true;
    }
    let base = BASE.load(Ordering::Acquire);
    if AUX.load(Ordering::Relaxed) {
        return base != 0 && !RX_TAKEN.load(Ordering::Relaxed) && rd(base, AUX_LSR) & LSR_RX != 0;
    }
    base != 0 && !RX_TAKEN.load(Ordering::Relaxed) && rd(base, FR) & (1 << 4) == 0
}
