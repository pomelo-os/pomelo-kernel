// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Serial console: ARM PL011 (PrimeCell UART), transmit only, polled.
//!
//! The line settings are programmed (8N1, FIFOs on) but not the baud rate divisors: those need the UART clock
//! from the device tree's `clocks`, which phase 1 does not read.  QEMU ignores the divisors; on real hardware
//! the firmware's setting would stay in effect.

use crate::sync::Spinlock;
use core::fmt::{self, Write};
use core::sync::atomic::{AtomicU64, Ordering};

const DR: u64 = 0x00;
const FR: u64 = 0x18;
const LCRH: u64 = 0x2c;
const CR: u64 = 0x30;
const IMSC: u64 = 0x38;
const ICR: u64 = 0x44;
const FR_TXFF: u32 = 1 << 5;
const FR_BUSY: u32 = 1 << 3;

/// Virtual address of the registers (0 = no console yet: output is dropped).
static BASE: AtomicU64 = AtomicU64::new(0);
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
    wr(base, IMSC, 0);
    wr(base, ICR, 0x7ff);
    wr(base, LCRH, (3 << 5) | (1 << 4)); // 8 bits, FIFOs enabled, no parity, one stop bit
    wr(base, CR, (1 << 0) | (1 << 8) | (1 << 9)); // UARTEN | TXE | RXE
    BASE.store(base, Ordering::Release);
}

fn putc(base: u64, c: u8) {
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
        }
        Ok(())
    }
}

pub fn print(args: fmt::Arguments) {
    let base = BASE.load(Ordering::Acquire);
    if base == 0 {
        return;
    }
    let _g = LOCK.lock();
    let _ = Writer(base).write_fmt(args);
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
