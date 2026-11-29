// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! System register access and per-CPU identity.

use core::arch::asm;

/// Read a system register by name.
#[macro_export]
macro_rules! sysreg_read {
    ($name:literal) => {{
        let v: u64;
        unsafe { core::arch::asm!(concat!("mrs {}, ", $name), out(reg) v, options(nomem, nostack, preserves_flags)) };
        v
    }};
}

/// Write a system register by name (followed by an ISB).
#[macro_export]
macro_rules! sysreg_write {
    ($name:literal, $val:expr) => {{
        let v: u64 = $val;
        unsafe { core::arch::asm!(concat!("msr ", $name, ", {}"), "isb", in(reg) v, options(nomem, nostack, preserves_flags)) };
    }};
}

/// Index of the running CPU (0 = boot CPU), kept in TPIDR_EL1.
#[inline]
pub fn cpu_id() -> usize {
    sysreg_read!("tpidr_el1") as usize
}

pub fn set_cpu_id(id: usize) {
    sysreg_write!("tpidr_el1", id as u64);
}

/// MPIDR affinity fields (Aff3..Aff0) as the device tree's cpu `reg` and PSCI use them.
pub fn mpidr() -> u64 {
    sysreg_read!("mpidr_el1") & 0xff_00ff_ffff
}

pub fn current_el() -> u64 {
    (sysreg_read!("CurrentEL") >> 2) & 3
}

/// Mask IRQs; returns the previous DAIF for `irq_restore`.
#[inline]
pub fn irq_save() -> u64 {
    let daif = sysreg_read!("daif");
    unsafe { asm!("msr daifset, #2", options(nomem, nostack, preserves_flags)) };
    daif
}

#[inline]
pub fn irq_restore(daif: u64) {
    unsafe { asm!("msr daif, {}", in(reg) daif, options(nomem, nostack, preserves_flags)) };
}

pub fn irq_enable() {
    unsafe { asm!("msr daifclr, #2", options(nomem, nostack, preserves_flags)) };
}

pub fn irq_disable() {
    unsafe { asm!("msr daifset, #2", options(nomem, nostack, preserves_flags)) };
}

pub fn irqs_enabled() -> bool {
    sysreg_read!("daif") & (1 << 7) == 0
}

/// Wait for an interrupt.
pub fn wfi() {
    unsafe { asm!("wfi", options(nomem, nostack, preserves_flags)) };
}

/// Stop this CPU for good.
pub fn park() -> ! {
    irq_disable();
    loop {
        unsafe { asm!("wfe", options(nomem, nostack, preserves_flags)) };
    }
}
