// SPDX-License-Identifier: GPL-2.0-only
//! Interrupt-controller abstraction: how a hart enables its tick and software (inter-processor) interrupts, how the trap handler
//! recognises them from `mcause`, and how one hart interrupts another.
//! * `ClintIntc`: QEMU virt (machine timer = mcause 7, machine software = mcause 3 via CLINT msip).  Verified in QEMU only.
//! * `P4Intc`: ESP32-P4 (INTMTX routing + CLIC-style per-line enables).  UNVERIFIED, never executed: see docs/P4.md section
//!   "interrupts".  It only encodes the author's belief of the structure and is compiled for the chip-p4 build.
use core::ptr::write_volatile;

pub trait IntCtrl {
    /// Enable the tick interrupt of the calling hart.
    fn enable_tick(&self, hart: usize);
    /// Enable the inter-processor interrupt of the calling hart.
    fn enable_ipi(&self, hart: usize);
    /// `mcause` code (interrupt bit stripped) of the tick / IPI?
    fn is_tick(&self, code: usize) -> bool;
    fn is_ipi(&self, code: usize) -> bool;
    /// Raise the IPI of hart `to`.
    fn send_ipi(&self, to: usize);
    /// Clear the pending IPI of the calling hart.
    fn clear_ipi(&self, hart: usize);
}

pub struct ClintIntc {
    pub clint: usize,
}
impl IntCtrl for ClintIntc {
    fn enable_tick(&self, _hart: usize) {
        // SAFETY: sets mie.MTIE (bit 7) of this hart.
        unsafe { core::arch::asm!("csrs mie, {0}", in(reg) 1usize << 7) };
    }
    fn enable_ipi(&self, _hart: usize) {
        // SAFETY: sets mie.MSIE (bit 3) of this hart.
        unsafe { core::arch::asm!("csrs mie, {0}", in(reg) 1usize << 3) };
    }
    fn is_tick(&self, code: usize) -> bool {
        code == 7
    }
    fn is_ipi(&self, code: usize) -> bool {
        code == 3
    }
    fn send_ipi(&self, to: usize) {
        // SAFETY: MMIO msip[to] = 1.
        unsafe { write_volatile((self.clint + 4 * to) as *mut u32, 1) };
    }
    fn clear_ipi(&self, hart: usize) {
        // SAFETY: MMIO msip[hart] = 0.
        unsafe { write_volatile((self.clint + 4 * hart) as *mut u32, 0) };
    }
}

/// ESP32-P4 interrupt wiring (UNVERIFIED).  Belief: peripherals (SYSTIMER alarms, CPU-to-CPU software interrupts) raise
/// "sources"; the interrupt matrix (INTMTX) maps each source to a CPU interrupt line; the core's CLIC enables/prioritises the
/// line and delivers it as machine interrupt `mcause = 16 + line` (CLIC mode) or through `mtvec` vectored mode.  This kernel
/// would use fixed lines: `TICK_LINE` and `IPI_LINE`.  Every register address below is a guess and is listed in ESP-UNVERIFIED.md.
pub struct P4Intc {
    pub intmtx: usize,
    pub clic: usize,
}
impl P4Intc {
    pub const TICK_LINE: usize = 20; // UNVERIFIED: any free line works if the matrix maps it
    pub const IPI_LINE: usize = 21; // UNVERIFIED
    pub const SRC_SYSTIMER_T0: usize = 57; // UNVERIFIED source numbers (hart 0 alarm)
    pub const SRC_SYSTIMER_T1: usize = 58; // UNVERIFIED (hart 1 alarm)
    pub const SRC_CPU_FROM_CPU_0: usize = 77; // UNVERIFIED: software interrupt source raised by the other core
    pub const SRC_CPU_FROM_CPU_1: usize = 78; // UNVERIFIED
    pub const MAP_BASE: usize = 0x0; // UNVERIFIED: INTMTX map register of source n is intmtx + MAP_BASE + 4*n
    pub const CLIC_INTIE: usize = 0x1001; // UNVERIFIED: clicintie[line] at clic + 0x1000 + 4*line + 1
    pub const FROM_CPU_REG: usize = 0x0; // UNVERIFIED: HP_SYS "CPU_INTR_FROM_CPU_n" registers, written 1 to raise
    pub const FROM_CPU_BASE: usize = 0x500E_5000; // UNVERIFIED (placeholder in the HP_SYS block)
    fn map(&self, src: usize, line: usize) {
        // SAFETY: MMIO (UNVERIFIED address).
        unsafe { write_volatile((self.intmtx + Self::MAP_BASE + 4 * src) as *mut u32, line as u32) };
    }
    fn line_enable(&self, line: usize) {
        // SAFETY: MMIO (UNVERIFIED address).
        unsafe { write_volatile((self.clic + 0x1000 + 4 * line + 1) as *mut u8, 1) };
    }
}
impl IntCtrl for P4Intc {
    fn enable_tick(&self, hart: usize) {
        self.map(if hart == 0 { Self::SRC_SYSTIMER_T0 } else { Self::SRC_SYSTIMER_T1 }, Self::TICK_LINE);
        self.line_enable(Self::TICK_LINE);
        // SAFETY: mie.MTIE is not what the ESP CLIC uses (UNVERIFIED); in CLIC mode lines are enabled through clicintie only.
    }
    fn enable_ipi(&self, hart: usize) {
        self.map(if hart == 0 { Self::SRC_CPU_FROM_CPU_0 } else { Self::SRC_CPU_FROM_CPU_1 }, Self::IPI_LINE);
        self.line_enable(Self::IPI_LINE);
    }
    fn is_tick(&self, code: usize) -> bool {
        code == 16 + Self::TICK_LINE // UNVERIFIED: CLIC delivers line n as mcause code 16+n
    }
    fn is_ipi(&self, code: usize) -> bool {
        code == 16 + Self::IPI_LINE
    }
    fn send_ipi(&self, to: usize) {
        // SAFETY: MMIO (UNVERIFIED address): write 1 to CPU_INTR_FROM_CPU_<to>.
        unsafe { write_volatile((Self::FROM_CPU_BASE + Self::FROM_CPU_REG + 4 * to) as *mut u32, 1) };
    }
    fn clear_ipi(&self, hart: usize) {
        // SAFETY: MMIO (UNVERIFIED address): write 0 to CPU_INTR_FROM_CPU_<hart>.
        unsafe { write_volatile((Self::FROM_CPU_BASE + Self::FROM_CPU_REG + 4 * hart) as *mut u32, 0) };
    }
}
