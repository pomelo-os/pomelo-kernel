// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Weighted fair scheduling: nice levels, weights, virtual runtime, per-CPU time statistics (docs/scheduler.md).
//!
//! Every thread has a *virtual runtime* `vr`: the CPU time (TSC cycles) it has used, scaled by 1024 / weight, where
//! the weight comes from the Linux nice table (1024 at nice 0, about 1.25 per step).  The global run queue is ordered
//! by `vr`; the CPU takes the smallest one.  A thread that wakes up gets `max(own vr, MIN_VR - bonus)`: it is ahead
//! of the CPU hogs (it runs soon) but cannot bank more than `bonus` of credit while it sleeps.  All state is
//! atomic; the run queue itself is protected by the big kernel lock and its own spinlock (docs/SMP.md).

use crate::arch::acpi::MAX_CPUS;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

pub const SCHED_OTHER: u32 = 0;
pub const SCHED_FIFO: u32 = 1;
pub const SCHED_RR: u32 = 2;
pub const SCHED_BATCH: u32 = 3;
pub const SCHED_IDLE: u32 = 5;
pub const SCHED_DEADLINE: u32 = 6;
/// `SCHED_RESET_ON_FORK`, or-ed into the policy argument.
pub const RESET_ON_FORK: u32 = 0x4000_0000;

/// Linux `sched_prio_to_weight`: index nice + 20.
pub const WEIGHTS: [u32; 40] = [
    88761, 71755, 56483, 46273, 36291, 29154, 23254, 18705, 14949, 11916, 9548, 7620, 6100, 4904, 3906, 3121, 2501, 1991, 1586, 1277, 1024,
    820, 655, 526, 423, 335, 272, 215, 172, 137, 110, 87, 70, 56, 45, 36, 29, 23, 18, 15,
];
/// Weight of a SCHED_IDLE thread (Linux WEIGHT_IDLEPRIO).
pub const WEIGHT_IDLE: u64 = 3;

/// `sched=rr` on the kernel command line turns this off: the run queue is then strictly first-in first-out and nice is ignored.
pub static FAIR: AtomicBool = AtomicBool::new(true);

#[inline]
pub fn fair() -> bool {
    FAIR.load(Ordering::Relaxed)
}

/// Weight of a thread with this nice value and policy.
pub fn weight(nice: i32, policy: u32) -> u64 {
    if policy == SCHED_IDLE {
        WEIGHT_IDLE
    } else {
        WEIGHTS[(nice.clamp(-20, 19) + 20) as usize] as u64
    }
}

/// Virtual-runtime charge of `cycles` of CPU time at `weight`.
#[inline]
pub fn charge(cycles: u64, weight: u64) -> u64 {
    // cycles is clamped by the caller (< 2^40), so the product fits.
    cycles * 1024 / weight.max(1)
}

/// The smallest virtual runtime among the queued threads, as seen by the last pick; only ever grows.
pub static MIN_VR: AtomicU64 = AtomicU64::new(0);

pub fn note_min_vr(v: u64) {
    MIN_VR.fetch_max(v, Ordering::Relaxed);
}

/// Sleeper credit (3 ms) and wake-up preemption granularity (1 ms) in TSC cycles.
fn cycles_ms(ms: u64) -> u64 {
    crate::drivers::tsc_hz() / 1000 * ms
}

pub fn wake_bonus() -> u64 {
    cycles_ms(3)
}

pub fn wake_gran() -> u64 {
    cycles_ms(1)
}

/// Longest slice (TSC cycles) that is believed: guards the virtual runtime against a TSC that restarted (system sleep).
pub fn max_slice() -> u64 {
    crate::drivers::tsc_hz().max(1_000_000) * 2
}

/// What a CPU does, for the statistics (`/proc/stat`) and the wake-up preemption decision.  One cache line per CPU;
/// the CPU's own scheduler writes it, others only read.
#[repr(align(64))]
pub struct CpuStat {
    /// TSC cycles spent running threads (finished slices).
    pub busy: AtomicU64,
    /// Timer ticks that hit user code of a nice <= 0 thread / of a nice > 0 thread.
    pub user: AtomicU64,
    pub nice: AtomicU64,
    /// The thread running now: its virtual runtime and the TSC when that was current, and its weight (0 = idle).
    pub cur_vr: AtomicU64,
    pub cur_since: AtomicU64,
    pub cur_w: AtomicU64,
    /// Last values reported by `cpu_jiffies` (user, nice, system, idle): they only grow.
    pub rep: [AtomicU64; 4],
}

impl CpuStat {
    const fn new() -> CpuStat {
        CpuStat {
            busy: AtomicU64::new(0),
            user: AtomicU64::new(0),
            nice: AtomicU64::new(0),
            cur_vr: AtomicU64::new(0),
            cur_since: AtomicU64::new(0),
            cur_w: AtomicU64::new(0),
            rep: [const { AtomicU64::new(0) }; 4],
        }
    }
}

pub static CPUS: [CpuStat; MAX_CPUS] = [const { CpuStat::new() }; MAX_CPUS];

/// A thread starts running on `cpu` with virtual runtime `vr`.
pub fn cpu_enter(cpu: usize, vr: u64, w: u64, now: u64) {
    let s = &CPUS[cpu];
    s.cur_vr.store(vr, Ordering::Relaxed);
    s.cur_since.store(now, Ordering::Relaxed);
    s.cur_w.store(w, Ordering::Release);
}

/// `cpu` has nothing to run.
pub fn cpu_idle(cpu: usize) {
    CPUS[cpu].cur_w.store(0, Ordering::Release);
}

/// Virtual runtime of what runs on `cpu` as of the start of its slice (a lower bound; None = idle).
pub fn cpu_start_vr(cpu: usize) -> Option<u64> {
    let s = &CPUS[cpu];
    if s.cur_w.load(Ordering::Acquire) == 0 { None } else { Some(s.cur_vr.load(Ordering::Relaxed)) }
}

/// Estimated virtual runtime of what runs on `cpu` right now (None = idle).
pub fn cpu_cur_vr(cpu: usize, now: u64) -> Option<u64> {
    let s = &CPUS[cpu];
    let w = s.cur_w.load(Ordering::Acquire);
    if w == 0 {
        return None;
    }
    let ran = now.wrapping_sub(s.cur_since.load(Ordering::Relaxed)).min(max_slice());
    Some(s.cur_vr.load(Ordering::Relaxed).saturating_add(charge(ran, w)))
}

/// Jiffies (USER_HZ = 100) of the per-CPU statistics: (user, nice, system, idle).  Each value never decreases between two
/// calls (procps discards the whole line when one counter goes backwards).
pub fn cpu_jiffies(cpu: usize, uptime_ticks: u64) -> (u64, u64, u64, u64) {
    let s = &CPUS[cpu];
    let khz = (crate::drivers::tsc_hz() / 1000).max(1);
    // Slices are charged at every timer tick that hits user code and when a thread leaves the CPU: at most a tick behind.
    let busy = s.busy.load(Ordering::Relaxed) / khz / 10;
    let (u, n) = (s.user.load(Ordering::Relaxed), s.nice.load(Ordering::Relaxed));
    let busy = busy.max(u + n);
    let sys = busy - u - n;
    let idle = uptime_ticks.saturating_sub(busy);
    let seen = |slot: &AtomicU64, v: u64| slot.fetch_max(v, Ordering::Relaxed).max(v);
    (seen(&s.rep[0], u), seen(&s.rep[1], n), seen(&s.rep[2], sys), seen(&s.rep[3], idle))
}

/// Load averages in fixed point (11 fractional bits), updated every 5 seconds (as Linux does).
pub static LOAD: [AtomicU64; 3] = [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)];

pub fn update_load(running: u64) {
    const FIXED_1: u64 = 1 << 11;
    const EXP: [u64; 3] = [1884, 2014, 2037];
    for (i, e) in EXP.iter().enumerate() {
        let old = LOAD[i].load(Ordering::Relaxed);
        let new = (old * e + running * FIXED_1 * (FIXED_1 - e)) >> 11;
        LOAD[i].store(new, Ordering::Relaxed);
    }
}

/// "0.00 0.01 0.05" as /proc/loadavg prints it.
pub fn load_text() -> alloc::string::String {
    use core::fmt::Write;
    let mut s = alloc::string::String::new();
    for (i, l) in LOAD.iter().enumerate() {
        let v = l.load(Ordering::Relaxed);
        let _ = write!(s, "{}{}.{:02}", if i > 0 { " " } else { "" }, v >> 11, ((v & 2047) * 100) >> 11);
    }
    s
}
