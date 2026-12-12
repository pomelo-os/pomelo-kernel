// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Big-kernel-lock profiler (`--features bklprof`; docs/BKL-PROFILE.md).  Not part of the default build.
//!
//! Every entry into the kernel that takes the big lock is accounted to a key: 0..511 = system call number,
//! 512 + v = trap / interrupt vector v (512 + 255 = idle loop, scheduler and anything else that is not announced,
//! 512 + 254 = return to user mode of a lock-free system call that had to take the lock).  Per key:
//!
//! * `calls`     times the lock was released after being held for this key,
//! * `hold`/`hold_max`   TSC cycles the lock was held (sum, longest single hold),
//! * `wait`/`wait_max`   TSC cycles spent between asking for the lock and getting it,
//! * `contended` acquisitions that had to spin at all,
//! * `spins`     iterations of the waiting loop.
//!
//! The key a CPU waits under is announced before the lock is taken (`pend`); from the moment the lock is held the
//! key follows `bkl::note` (the same value `/proc/pomelo_syscalls` uses).  Recursive acquisitions are not counted.
//! All counters are written only by the CPU that owns the lock, so plain load/store is enough (no atomic RMW).
//! `/proc/pomelo_bklprof` shows the non-zero rows; take two snapshots and subtract to measure a window.

use crate::arch::acpi::MAX_CPUS;
use crate::sync::CacheAligned;
use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

pub const NKEY: usize = 768;
pub const KEY_NONE: usize = 512 + 255;
pub const KEY_FAST_RETURN: usize = 512 + 254;

const FIELDS: usize = 7;
const CALLS: usize = 0;
const HOLD: usize = 1;
const HOLD_MAX: usize = 2;
const WAIT: usize = 3;
const WAIT_MAX: usize = 4;
const CONTENDED: usize = 5;
const SPINS: usize = 6;

static STAT: [[AtomicU64; FIELDS]; NKEY] = [const { [const { AtomicU64::new(0) }; FIELDS] }; NKEY];
/// Key announced by each CPU before it asks for the lock.
static PEND: [CacheAligned<AtomicU64>; MAX_CPUS] = [const { CacheAligned(AtomicU64::new(KEY_NONE as u64)) }; MAX_CPUS];
/// Owner-only state: key and acquisition time of the current hold.
static HKEY: AtomicU64 = AtomicU64::new(KEY_NONE as u64);
static SINCE: AtomicU64 = AtomicU64::new(0);
static FIRST: AtomicU64 = AtomicU64::new(0);

#[inline]
fn add(k: usize, f: usize, v: u64) {
    let c = &STAT[k][f];
    c.store(c.load(Relaxed).wrapping_add(v), Relaxed);
}

#[inline]
fn max(k: usize, f: usize, v: u64) {
    let c = &STAT[k][f];
    if v > c.load(Relaxed) {
        c.store(v, Relaxed);
    }
}

/// Key of a `bkl::note` value (system call number | tid << 16, or 0x1000 + vector).
fn key_of(what: u64) -> usize {
    if what >> 16 == 0 && what >= 0x1000 { 512 + ((what - 0x1000) as usize).min(255) } else { ((what & 0xffff) as usize).min(511) }
}

/// Account a section that is not under the big lock (the address-space lock of the lock-free memory calls): `wait` = cycles until the
/// lock was held, `hold` = cycles it was held.  Atomic adds: several CPUs may report the same key.
pub fn account(key: usize, wait: u64, hold: u64) {
    STAT[key][CALLS].fetch_add(1, Relaxed);
    STAT[key][WAIT].fetch_add(wait, Relaxed);
    STAT[key][HOLD].fetch_add(hold, Relaxed);
    if hold > STAT[key][HOLD_MAX].load(Relaxed) {
        STAT[key][HOLD_MAX].store(hold, Relaxed);
    }
    if wait > STAT[key][WAIT_MAX].load(Relaxed) {
        STAT[key][WAIT_MAX].store(wait, Relaxed);
    }
}

/// Announce what this CPU is about to take the lock for.
#[inline]
pub fn pend(key: usize) {
    PEND[crate::arch::gdt::cpu_id()].0.store(key.min(NKEY - 1) as u64, Relaxed);
}

#[inline]
pub fn pend_key(key: u64) {
    PEND[crate::arch::gdt::cpu_id()].0.store(key, Relaxed);
}

#[inline]
pub fn hold_key() -> u64 {
    HKEY.load(Relaxed)
}

/// `bkl::note` while holding the lock: the hold is accounted to the new key from now on.
#[inline]
pub fn set_hold_key(what: u64) {
    HKEY.store(key_of(what) as u64, Relaxed);
}

/// The lock was just acquired (not recursively) by `cpu`; `t0` = TSC when it asked, `spins` = loop iterations.
#[inline]
pub fn acquired(cpu: usize, t0: u64, spins: u64) {
    let now = crate::arch::cpu::rdtsc();
    let cell = &PEND[cpu].0;
    let k = cell.load(Relaxed) as usize;
    cell.store(KEY_NONE as u64, Relaxed);
    let wait = now.wrapping_sub(t0);
    add(k, WAIT, wait);
    max(k, WAIT_MAX, wait);
    if spins != 0 {
        add(k, CONTENDED, 1);
        add(k, SPINS, spins);
    }
    HKEY.store(k as u64, Relaxed);
    SINCE.store(now, Relaxed);
    if FIRST.load(Relaxed) == 0 {
        FIRST.store(now, Relaxed);
    }
}

/// The owner is about to release the lock.
#[inline]
pub fn released() {
    let held = crate::arch::cpu::rdtsc().wrapping_sub(SINCE.load(Relaxed));
    let k = HKEY.load(Relaxed) as usize;
    add(k, CALLS, 1);
    add(k, HOLD, held);
    max(k, HOLD_MAX, held);
}

/// Text of `/proc/pomelo_bklprof`.
pub fn text() -> alloc::string::String {
    use core::fmt::Write;
    let mut s = alloc::string::String::new();
    let _ = writeln!(
        s,
        "bklprof v1 tsc_khz {} now {} first {} cpus {}",
        crate::arch::cpuinfo::tsc_khz(),
        crate::arch::cpu::rdtsc(),
        FIRST.load(Relaxed),
        crate::arch::smp::online()
    );
    let _ = writeln!(s, "key calls hold hold_max wait wait_max contended spins   (key < 512: system call, else 512 + vector; cycles = TSC)");
    for k in 0..NKEY {
        let r: [u64; FIELDS] = core::array::from_fn(|f| STAT[k][f].load(Relaxed));
        if r[CALLS] | r[WAIT] != 0 {
            let _ = writeln!(s, "{k} {} {} {} {} {} {} {}", r[0], r[1], r[2], r[3], r[4], r[5], r[6]);
        }
    }
    let _ = writeln!(s, "# tick_quiet {}", crate::task::TICK_QUIET_N.load(Relaxed));
    let _ = writeln!(s, "# shootdowns {} max_inflight {}", crate::mm::tlb::SHOOTDOWNS.load(Relaxed), crate::mm::tlb::MAX_INFLIGHT.load(Relaxed));
    s
}
