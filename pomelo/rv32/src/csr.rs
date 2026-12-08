// SPDX-License-Identifier: GPL-2.0-only
//! CSR helpers and the interrupt-masking primitive.
use core::arch::asm;

pub const MSTATUS_MIE: usize = 1 << 3;
pub const MSTATUS_MPIE: usize = 1 << 7;
pub const MSTATUS_MPP: usize = 3 << 11;
pub const MSTATUS_MPRV: usize = 1 << 17;

macro_rules! csr_read {
    ($n:literal) => {{
        let v: usize;
        // SAFETY: reading a CSR has no memory effects.
        unsafe { core::arch::asm!(concat!("csrr {0}, ", $n), out(reg) v, options(nomem, nostack)) };
        v
    }};
}
macro_rules! csr_write {
    ($n:literal, $v:expr) => {
        // SAFETY: caller supplies a value valid for this CSR; the kernel owns M-mode CSRs.
        unsafe { core::arch::asm!(concat!("csrw ", $n, ", {0}"), in(reg) $v, options(nostack)) }
    };
}
pub(crate) use {csr_read, csr_write};

#[inline]
pub fn wfi() {
    // SAFETY: wfi is a hint.
    unsafe { asm!("wfi", options(nomem, nostack)) }
}
#[inline]
pub fn mcycle() -> u32 {
    csr_read!("mcycle") as u32
}
/// Retired instructions (low 32 bits): the deterministic cost metric used by the benchmarks (QEMU TCG: 1 instruction = 1 count).
#[inline]
pub fn minstret() -> u32 {
    csr_read!("minstret") as u32
}
#[inline]
pub fn hartid() -> usize {
    csr_read!("mhartid")
}

/// Disable machine interrupts, returning the previous MIE bit (for `irq_restore`).
#[inline]
pub fn irq_save() -> usize {
    let old: usize;
    // SAFETY: clears mstatus.MIE only.
    unsafe { asm!("csrrci {0}, mstatus, 8", out(reg) old, options(nostack)) };
    old & MSTATUS_MIE
}
#[inline]
pub fn irq_restore(saved: usize) {
    if saved != 0 {
        // SAFETY: re-enables MIE that was enabled when saved.
        unsafe { asm!("csrsi mstatus, 8", options(nostack)) }
    }
}
#[inline]
pub fn irq_enable() {
    // SAFETY: caller is in a state where taking the timer interrupt is fine.
    unsafe { asm!("csrsi mstatus, 8", options(nostack)) }
}
