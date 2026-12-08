// SPDX-License-Identifier: GPL-2.0-only
//! ESP32-P4 chip file.  *** UNVERIFIED, COMPILE-ONLY: nothing in here ever ran on a P4 or on any emulator. ***
//! Every constant marked UNVERIFIED comes from the author's memory of Espressif material; the full list with confidence levels is
//! `esp32/docs/ESP-UNVERIFIED.md` section 6 ("Kernel chip file P4/Kernel*").  Peripheral bases that already exist in `esp32/esp-regs`
//! (UART0, SYSTIMER, TIMG0) are the same numbers on purpose; the rest is new and weaker (Guess).
use super::intc::{IntCtrl, P4Intc};
use super::timer::TickTimer;
use super::timer_systimer::SysTimer;
use super::uart::{EspUart, Uart};
use core::ptr::{read_volatile, write_volatile};

pub const NAME: &str = "esp32-p4";
pub const TIMEBASE_HZ: u64 = SysTimer::HZ; // 16 MHz, UNVERIFIED
pub const NUM_HARTS: usize = 2;
pub const PMP_ENTRIES: usize = 16; // UNVERIFIED (the code probes and only assumes 16 elsewhere)
pub const HAS_FPU: bool = cfg!(pomelo_fpu);

/// UNVERIFIED (Low): HP peripherals at 0x500x_xxxx per esp-regs P4/Uart0.
const UART0_BASE: usize = 0x500C_A000;
/// UNVERIFIED (Low): esp-regs P4/SysTimer.
const SYSTIMER_BASE: usize = 0x500D_E000;
/// UNVERIFIED (Low): esp-regs P4/Timg0 (its watchdog is running when the ROM hands over).
const TIMG0_BASE: usize = 0x500C_2000;
/// UNVERIFIED (Guess): interrupt matrix and CLIC bases, and the core-1 clock/reset control block.  Not in esp-regs.
const INTMTX_BASE: usize = 0x500D_6000;
const CLIC_BASE: usize = 0x2080_0000;
const HP_SYS_CLKRST_BASE: usize = 0x500E_6000;
/// UNVERIFIED (Guess): clock-enable / reset bits of core 1 inside HP_SYS_CLKRST (register offset 0x20, bits 0 and 1).
const CORE1_CTRL_OFF: usize = 0x20;
const CORE1_CLK_EN: u32 = 1 << 0;
const CORE1_RESET: u32 = 1 << 1;
/// UNVERIFIED (Guess): PSRAM window as the cache/MMU is assumed to map it (see chips/p4.x).
const PSRAM_BASE: usize = 0x4800_0000;
const PSRAM_SIZE: usize = 32 << 20;

static UART: EspUart = EspUart { base: UART0_BASE };
static TIMER: SysTimer = SysTimer { base: SYSTIMER_BASE };
static INTC: P4Intc = P4Intc { intmtx: INTMTX_BASE, clic: CLIC_BASE };

/// First thing in rust_main: stop the main system watchdog of timer group 0 (the bootloader may have left it running).
/// UNVERIFIED: write-protect key 0x50D83AA1 at +0x64 and WDTCONFIG0 at +0x48 are High-confidence memory for the C3 and assumed identical.
pub fn early_init() {
    // SAFETY: MMIO (UNVERIFIED addresses): unlock, clear WDTCONFIG0 (EN = 0), relock.
    unsafe {
        write_volatile((TIMG0_BASE + 0x64) as *mut u32, 0x50D8_3AA1);
        write_volatile((TIMG0_BASE + 0x48) as *mut u32, 0);
        write_volatile((TIMG0_BASE + 0x64) as *mut u32, 0);
    }
}

pub fn console_init() {
    UART.init();
}
pub fn console_putc(c: u8) {
    UART.putc(c)
}
pub fn console_getc() -> Option<u8> {
    UART.getc()
}

pub fn timer_now() -> u64 {
    TIMER.now()
}
pub fn timer_arm(deadline: u64) {
    TIMER.arm(crate::csr::hartid(), deadline)
}
pub fn timer_ack() {
    TIMER.ack(crate::csr::hartid())
}

/// The P4 core's standard mcycle/minstret availability is UNVERIFIED (Espressif cores use custom performance-counter CSRs): the counters are
/// derived from the system timer so that nothing can trap.  Not instruction counts; only used for the boot measurement printout.
pub fn instret() -> u32 {
    TIMER.now() as u32
}
pub fn cycles() -> u32 {
    TIMER.now() as u32
}

/// Per hart: start the system timer unit once (hart 0), route + enable tick and IPI lines.  UNVERIFIED (see intc.rs).
pub fn irq_init() {
    let h = crate::csr::hartid();
    if h == 0 {
        TIMER.init();
    }
    INTC.enable_tick(h);
    INTC.enable_ipi(h);
}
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

/// Release core 1 from reset (UNVERIFIED registers).  It then runs the reset vector like core 0 and parks in boot.S until `smp::go`.
/// Whether the ROM lets core 1 jump to our `_start` or needs a boot-address register is UNKNOWN (docs/P4.md bring-up item).
pub fn start_hart(h: usize) {
    if h != 1 {
        return;
    }
    // SAFETY: MMIO (UNVERIFIED address): enable core 1's clock, release its reset, and poke it with an IPI in case it is already parked.
    unsafe {
        let r = (HP_SYS_CLKRST_BASE + CORE1_CTRL_OFF) as *mut u32;
        let v = read_volatile(r);
        write_volatile(r, (v | CORE1_CLK_EN) & !CORE1_RESET);
    }
    INTC.send_ipi(h);
}

pub fn hw_random() -> Option<u32> {
    None // P4 RNG register not provided in esp-regs (Unknown); the kernel PRNG then only has timer/cycle jitter: NOT cryptographic
}

/// PSRAM as a second heap arena.  The kernel does NOT configure the PSRAM controller, the MMU or the cache (UNVERIFIED: that is the
/// bootloader's job, or a future driver).  It only checks that the assumed window answers: a pattern written and read back at the start
/// and at the end, with access faults tolerated.  Returns None (SRAM-only system) if either probe fails.
pub fn psram() -> Option<(usize, usize)> {
    let (a, b) = (PSRAM_BASE, PSRAM_BASE + PSRAM_SIZE - 4);
    if crate::pmp::probe_word(a, 0xA5A5_5A5A) && crate::pmp::probe_word(b, 0x5A5A_A5A5) {
        Some((PSRAM_BASE, PSRAM_BASE + PSRAM_SIZE))
    } else {
        None
    }
}

/// Reset/poweroff register unknown (UNVERIFIED): stop all interrupts and halt in wfi.  A watchdog reset would be the likely way out.
pub fn poweroff(code: u32) -> ! {
    let _ = code;
    crate::csr::irq_save();
    loop {
        crate::csr::wfi();
    }
}
