// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! ARM generic timer: the EL1 virtual timer (CNTV_*) as a periodic tick on every CPU.
//!
//! The virtual timer is the one an EL1 kernel may always use, whether it was started at EL1 (under a
//! hypervisor or QEMU) or at EL2 (boot.S then zeroes CNTVOFF_EL2, so virtual time equals physical time).

use crate::platform::MAX_CPUS;
use core::sync::atomic::{AtomicU64, Ordering};

pub const HZ: u64 = 100;

pub static TICKS: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
/// Counter ticks per timer interrupt.
static INTERVAL: AtomicU64 = AtomicU64::new(0);

/// Counter frequency in Hz (CNTFRQ_EL0, set by firmware / QEMU).
pub fn frequency() -> u64 {
    crate::sysreg_read!("cntfrq_el0") & 0xffff_ffff
}

/// The virtual counter.
pub fn now() -> u64 {
    crate::sysreg_read!("cntvct_el0")
}

/// Counter value `ms` milliseconds from now.
pub fn deadline_ms(ms: u64) -> u64 {
    now() + frequency() / 1000 * ms
}

/// Start the periodic tick on this CPU (its timer interrupt must be enabled in the GIC).
pub fn init_cpu() -> Result<(), &'static str> {
    let freq = frequency();
    if freq < 1000 {
        return Err("CNTFRQ_EL0 is not set");
    }
    INTERVAL.store(freq / HZ, Ordering::Relaxed);
    crate::sysreg_write!("cntv_cval_el0", now() + freq / HZ);
    crate::sysreg_write!("cntv_ctl_el0", 1); // ENABLE, not masked
    Ok(())
}

/// Timer interrupt: count, and move the compare value one period on (no drift; catches up if late).
pub fn tick() {
    TICKS[crate::cpu::cpu_id()].fetch_add(1, Ordering::Relaxed);
    let interval = INTERVAL.load(Ordering::Relaxed);
    let mut next = crate::sysreg_read!("cntv_cval_el0") + interval;
    let now = now();
    if next <= now {
        next = now + interval;
    }
    crate::sysreg_write!("cntv_cval_el0", next);
}

pub fn ticks(cpu: usize) -> u64 {
    TICKS[cpu].load(Ordering::Relaxed)
}
