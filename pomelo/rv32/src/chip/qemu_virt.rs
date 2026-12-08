// SPDX-License-Identifier: GPL-2.0-only
//! QEMU `virt` (RV32): UART16550 at 0x1000_0000, CLINT at 0x0200_0000 (mtime 10 MHz), test finisher at 0x10_0000.
//! Console, tick and interrupts go through the chip traits (`uart`, `timer`, `intc`) so that the same kernel code runs on the P4
//! backends.  Feature `smp` = two harts (run QEMU with `-smp 2`); feature `psram-sim` = a second RAM region plays PSRAM.
use super::intc::{ClintIntc, IntCtrl};
use super::timer::{Clint, TickTimer};
use super::uart::{Ns16550, Uart};
use core::ptr::write_volatile;

pub const NAME: &str = "qemu-virt";
pub const TIMEBASE_HZ: u64 = Clint::HZ;
pub const NUM_HARTS: usize = if cfg!(feature = "smp") { 2 } else { 1 };
pub const PMP_ENTRIES: usize = 16;

const CLINT: usize = 0x0200_0000;
const FINISHER: usize = 0x10_0000;
static UART: Ns16550 = Ns16550 { base: 0x1000_0000 };
static TIMER: Clint = Clint { base: CLINT };
static INTC: ClintIntc = ClintIntc { clint: CLINT };

pub fn console_init() {
    UART.init();
}
#[inline]
pub fn console_putc(c: u8) {
    UART.putc(c)
}
pub fn console_getc() -> Option<u8> {
    UART.getc()
}

pub fn timer_now() -> u64 {
    TIMER.now()
}
/// Arm the calling hart's tick compare.
pub fn timer_arm(deadline: u64) {
    TIMER.arm(crate::csr::hartid(), deadline)
}
pub fn timer_ack() {
    TIMER.ack(crate::csr::hartid())
}

/// Retired-instruction and cycle counters (32-bit, wrapping).  Not every ESP core has the standard mcycle/minstret CSRs (the C3 has
/// its own performance counter CSRs): the chip port supplies whatever exists and must NOT trap; a timer-based value is acceptable.
pub fn instret() -> u32 {
    crate::csr::minstret()
}
pub fn cycles() -> u32 {
    crate::csr::mcycle()
}

/// Enable the tick (and, with several harts, the IPI) interrupt source of the calling hart.
pub fn irq_init() {
    let h = crate::csr::hartid();
    INTC.enable_tick(h);
    if NUM_HARTS > 1 {
        INTC.enable_ipi(h);
    }
}
/// Is `mcause` (interrupt bit stripped) the tick interrupt?  (ESP: a line number of the interrupt matrix.)
pub fn is_tick(code: usize) -> bool {
    INTC.is_tick(code)
}
pub fn is_ipi(code: usize) -> bool {
    INTC.is_ipi(code)
}
pub fn ipi_send(to: usize) {
    INTC.send_ipi(to)
}
pub fn ipi_clear() {
    INTC.clear_ipi(crate::csr::hartid())
}
/// Let hart `h` leave its parking loop: on virt every hart starts at once and parks in boot.S waiting for the go flag + an IPI.
pub fn start_hart(h: usize) {
    INTC.send_ipi(h);
}

pub fn hw_random() -> Option<u32> {
    None // QEMU virt has no entropy device on the bus we use; ESP32 chips have an RNG register
}

/// Second RAM region used as PSRAM stand-in (map: `chips/qemu-virt.x`, region PSRAM).  None unless built with `psram-sim`.
pub fn psram() -> Option<(usize, usize)> {
    #[cfg(feature = "psram-sim")]
    {
        unsafe extern "C" {
            static __psram_start: u8;
            static __psram_end: u8;
        }
        return Some((core::ptr::addr_of!(__psram_start) as usize, core::ptr::addr_of!(__psram_end) as usize));
    }
    #[allow(unreachable_code)]
    None
}

/// Does the hart have an FPU the kernel can use (info for the banner)?
pub const HAS_FPU: bool = cfg!(pomelo_fpu);

pub fn poweroff(code: u32) -> ! {
    // SAFETY: sifive_test finisher: 0x5555 = pass, (code << 16) | 0x3333 = fail.
    unsafe {
        write_volatile(FINISHER as *mut u32, if code == 0 { 0x5555 } else { (code << 16) | 0x3333 });
    }
    loop {
        crate::csr::wfi();
    }
}
