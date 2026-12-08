// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! High-resolution wake-up of timed sleepers (futex timeouts, nanosleep, poll/epoll/select timeouts).
//!
//! The scheduler tick is 100 Hz, so a deadline counted in ticks is honoured at 10 ms granularity (a 1 ms futex
//! timeout took about 20 ms).  Deadlines with `pic::FINE` set are absolute nanoseconds instead; the boot CPU (whose
//! local APIC timer is otherwise unused: it takes the PIT tick) runs its timer in TSC-deadline mode and fires at the
//! earliest such deadline.  The handler wakes every due sleeper and re-arms for the next one.  Other CPUs that block
//! with an earlier deadline send the boot CPU an IPI so that it re-arms.
//!
//! Without a TSC-deadline timer (or a local APIC) `available()` is false and deadlines stay tick based, as before.
//! The tick still checks fine deadlines too, so a lost interrupt costs at most one tick.

use crate::arch::{apic, gdt, pic, smp};
use core::sync::atomic::{AtomicU8, AtomicU64, Ordering};

/// Interrupt vector of the one-shot timer (and of the "re-arm" IPI from other CPUs).
pub const VECTOR: u8 = 244;

/// Earliest deadline (ns since boot) the timer is armed for; `u64::MAX` = nothing armed.
static NEXT: AtomicU64 = AtomicU64::new(u64::MAX);
/// 0 = not decided yet, 1 = available, 2 = not available.
static STATE: AtomicU8 = AtomicU8::new(0);

/// Is the one-shot timer usable (local APIC and TSC-deadline mode, TSC clock running)?  Decided once the TSC clock runs.
pub fn available() -> bool {
    match STATE.load(Ordering::Relaxed) {
        1 => true,
        2 => false,
        _ => {
            if !pic::clock_started() {
                return false;
            }
            let ok = apic::active() && apic::tsc_deadline_supported() && crate::drivers::tsc_hz() > 0;
            if ok {
                apic::register(VECTOR, irq);
            }
            STATE.store(if ok { 1 } else { 2 }, Ordering::Relaxed);
            ok
        }
    }
}

/// Ask for an interrupt at `deadline_ns` (nanoseconds since boot) unless one at least as early is armed.  Called by a
/// thread that is about to block, with the big kernel lock held.
pub fn arm(deadline_ns: u64) {
    if NEXT.fetch_min(deadline_ns, Ordering::AcqRel) <= deadline_ns {
        return;
    }
    if gdt::cpu_id() == 0 {
        apic::arm_tsc_deadline(VECTOR, pic::ns_to_tsc(deadline_ns));
    } else {
        smp::send_vector(0, VECTOR);
    }
}

/// The timer fired (or another CPU asked for a re-arm): boot CPU, big kernel lock held.
fn irq() {
    let now = pic::now_ns();
    let next = super::hr_expire(now);
    NEXT.store(next, Ordering::Release);
    if next != u64::MAX {
        apic::arm_tsc_deadline(VECTOR, pic::ns_to_tsc(next));
    }
}
