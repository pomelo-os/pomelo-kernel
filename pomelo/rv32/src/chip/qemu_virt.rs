// SPDX-License-Identifier: GPL-2.0-only
//! QEMU `virt` (RV32): UART16550 at 0x1000_0000, CLINT at 0x0200_0000 (mtime 10 MHz), test finisher at 0x10_0000.
use core::ptr::{read_volatile, write_volatile};

pub const NAME: &str = "qemu-virt";
pub const TIMEBASE_HZ: u64 = 10_000_000;
pub const NUM_HARTS: usize = 1;
pub const PMP_ENTRIES: usize = 16;

const UART: usize = 0x1000_0000;
const CLINT: usize = 0x0200_0000;
const MTIMECMP: usize = CLINT + 0x4000;
const MTIME: usize = CLINT + 0xBFF8;
const FINISHER: usize = 0x10_0000;

pub fn console_init() {
    // SAFETY: fixed MMIO of the virt machine.  8N1, FIFO on; QEMU ignores the divisor.
    unsafe {
        write_volatile((UART + 1) as *mut u8, 0); // IER: no UART interrupts (console input is polled)
        write_volatile((UART + 2) as *mut u8, 1); // FCR: FIFO enable
        write_volatile((UART + 3) as *mut u8, 3); // LCR: 8N1
    }
}

#[inline]
pub fn console_putc(c: u8) {
    // SAFETY: MMIO; wait for THR empty (LSR bit 5).
    unsafe {
        while read_volatile((UART + 5) as *const u8) & 0x20 == 0 {}
        write_volatile(UART as *mut u8, c);
    }
}

pub fn console_getc() -> Option<u8> {
    // SAFETY: MMIO; LSR bit 0 = data ready.
    unsafe { if read_volatile((UART + 5) as *const u8) & 1 != 0 { Some(read_volatile(UART as *const u8)) } else { None } }
}

pub fn timer_now() -> u64 {
    // SAFETY: MMIO; hi/lo/hi loop for a torn-free read on RV32.
    unsafe {
        loop {
            let hi = read_volatile((MTIME + 4) as *const u32);
            let lo = read_volatile(MTIME as *const u32);
            if read_volatile((MTIME + 4) as *const u32) == hi {
                return (hi as u64) << 32 | lo as u64;
            }
        }
    }
}

pub fn timer_arm(deadline: u64) {
    // SAFETY: MMIO; write hi = MAX first so that no spurious compare match happens while the halves differ.
    unsafe {
        write_volatile((MTIMECMP + 4) as *mut u32, u32::MAX);
        write_volatile(MTIMECMP as *mut u32, deadline as u32);
        write_volatile((MTIMECMP + 4) as *mut u32, (deadline >> 32) as u32);
    }
}

/// Retired-instruction and cycle counters (32-bit, wrapping).  Not every ESP core has the standard mcycle/minstret CSRs (the C3 has
/// its own performance counter CSRs): the chip port supplies whatever exists and must NOT trap; a timer-based value is acceptable.
pub fn instret() -> u32 {
    crate::csr::minstret()
}
pub fn cycles() -> u32 {
    crate::csr::mcycle()
}

/// Enable the tick interrupt source in the core's interrupt controller (QEMU/CLINT: mie.MTIE).
pub fn irq_init() {
    // SAFETY: sets mie.MTIE (bit 7).
    unsafe { core::arch::asm!("csrs mie, {0}", in(reg) 1usize << 7) };
}
/// Is `mcause` (interrupt bit stripped) the tick interrupt?  (ESP: a line number of the interrupt matrix.)
pub fn is_tick(code: usize) -> bool {
    code == 7
}

pub fn hw_random() -> Option<u32> {
    None // QEMU virt has no entropy device on the bus we use; ESP32 chips have an RNG register
}

pub fn poweroff(code: u32) -> ! {
    // SAFETY: sifive_test finisher: 0x5555 = pass, (code << 16) | 0x3333 = fail.
    unsafe {
        write_volatile(FINISHER as *mut u32, if code == 0 { 0x5555 } else { (code << 16) | 0x3333 });
    }
    loop {
        crate::csr::wfi();
    }
}
