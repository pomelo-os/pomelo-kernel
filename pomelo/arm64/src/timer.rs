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

/// `clock-frequency` of the device tree's timer node, used when the firmware left CNTFRQ_EL0 at zero.
static FALLBACK_HZ: AtomicU64 = AtomicU64::new(0);

pub fn set_fallback_frequency(hz: u32) {
    FALLBACK_HZ.store(hz as u64, Ordering::Relaxed);
}

/// Counter frequency in Hz (CNTFRQ_EL0, set by firmware / QEMU).
pub fn frequency() -> u64 {
    let f = crate::sysreg_read!("cntfrq_el0") & 0xffff_ffff;
    if f >= 1000 { f } else { FALLBACK_HZ.load(Ordering::Relaxed) }
}

/// The virtual counter.
pub fn now() -> u64 {
    crate::sysreg_read!("cntvct_el0")
}

/// Counter value `ms` milliseconds from now.
pub fn deadline_ms(ms: u64) -> u64 {
    now() + frequency() / 1000 * ms
}

/// Counter value when the periodic tick was started on CPU 0.
static STARTED: AtomicU64 = AtomicU64::new(0);

pub fn started() -> u64 {
    STARTED.load(Ordering::Relaxed)
}

static NEXT_TICK: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
/// Earliest one-shot deadline asked for on each CPU (`arm_at`), u64::MAX = none.
static HR: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(u64::MAX) }; MAX_CPUS];

fn program(cpu: usize) {
    let next = NEXT_TICK[cpu].load(Ordering::Relaxed).min(HR[cpu].load(Ordering::Relaxed));
    crate::sysreg_write!("cntv_cval_el0", next);
}

/// Start the periodic tick on this CPU (its timer interrupt must be enabled in the GIC).
pub fn init_cpu() -> Result<(), &'static str> {
    let freq = frequency();
    if freq < 1000 {
        return Err("CNTFRQ_EL0 is not set");
    }
    INTERVAL.store(freq / HZ, Ordering::Relaxed);
    let cpu = crate::cpu::cpu_id();
    if cpu == 0 {
        STARTED.store(now(), Ordering::Relaxed);
    }
    NEXT_TICK[cpu].store(now() + freq / HZ, Ordering::Relaxed);
    program(cpu);
    crate::sysreg_write!("cntv_ctl_el0", 1); // ENABLE, not masked
    crate::sysreg_write!("cntkctl_el1", 0x3); // EL0PCTEN | EL0VCTEN: user space reads the counters itself (libhwy, mpv, ffmpeg time with cntvct_el0)
    Ok(())
}

/// Timer interrupt: count a tick when one is due (no drift; catches up if late), serve one-shot deadlines.
/// Returns true when the interrupt was (also) a periodic tick or a deadline: the scheduler runs its timers.
pub fn tick() {
    let cpu = crate::cpu::cpu_id();
    let now = now();
    let interval = INTERVAL.load(Ordering::Relaxed);
    if now >= NEXT_TICK[cpu].load(Ordering::Relaxed) {
        TICKS[cpu].fetch_add(1, Ordering::Relaxed);
        // Consecutive ticks are at least one period apart (a late tick does not make the next one early),
        // which is what "no more ticks than the elapsed time allows" in the self-test relies on.
        NEXT_TICK[cpu].store(now + interval, Ordering::Relaxed);
    }
    if now >= HR[cpu].load(Ordering::Relaxed) {
        HR[cpu].store(u64::MAX, Ordering::Relaxed);
    }
    program(cpu);
}

/// Ask for an interrupt on this CPU at counter value `deadline` (in addition to the periodic tick).
pub fn arm_at(deadline: u64) {
    let cpu = crate::cpu::cpu_id();
    let prev = crate::cpu::irq_save();
    if deadline < HR[cpu].load(Ordering::Relaxed) {
        HR[cpu].store(deadline, Ordering::Relaxed);
        program(cpu);
    }
    crate::cpu::irq_restore(prev);
}

pub fn ticks(cpu: usize) -> u64 {
    TICKS[cpu].load(Ordering::Relaxed)
}
