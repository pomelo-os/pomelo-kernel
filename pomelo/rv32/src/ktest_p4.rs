// SPDX-License-Identifier: GPL-2.0-only
//! Kernel self-tests for the P4 work: atomics/spinlock selection, PSRAM arena policy, SMP (two harts).  Called from `ktest::thread`.
//! Output lines are `ktest NAME: ok|FAIL|SKIP detail`; the harness decides per mode which names must be `ok` (SKIP is never counted as a pass).
use crate::chip::NUM_HARTS;
use crate::sched;
use crate::smp::rmw;
use crate::sync::Spinlock;
use alloc::alloc::Layout;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

pub static FAILS: AtomicU32 = AtomicU32::new(0);
fn check(name: &str, ok: bool, extra: core::fmt::Arguments) {
    if !ok {
        FAILS.store(FAILS.load(Ordering::Relaxed) + 1, Ordering::Relaxed);
    }
    println!("ktest {name}: {} {extra}", if ok { "ok" } else { "FAIL" });
}
fn skip(name: &str, why: &str) {
    println!("ktest {name}: SKIP ({why})");
}

/// Entry from ktest::thread.  Returns the number of failures.
pub fn run() -> u32 {
    atomics_and_lock();
    psram();
    smp();
    FAILS.load(Ordering::Relaxed)
}

// ------------------------------------------------------------------ (3) atomics / spinlock selection
fn atomics_and_lock() {
    let l = Spinlock::new(5u32);
    let free0 = !l.is_locked();
    let held;
    {
        let mut g = l.lock();
        *g += 1;
        held = l.is_locked();
    }
    let free1 = !l.is_locked();
    check("spinlock-basic", free0 && held && free1 && *l.lock() == 6, format_args!("(lock word set while held, clear after; kind {})", crate::sync::LOCK_KIND));
    #[cfg(target_has_atomic = "32")]
    {
        let a = AtomicU32::new(10);
        let old = a.fetch_add(5, Ordering::SeqCst);
        let cas_ok = a.compare_exchange(15, 99, Ordering::SeqCst, Ordering::SeqCst).is_ok();
        let cas_bad = a.compare_exchange(15, 1, Ordering::SeqCst, Ordering::SeqCst).is_err();
        let sw = a.swap(7, Ordering::SeqCst);
        check("atomics", old == 10 && cas_ok && cas_bad && sw == 99 && a.load(Ordering::SeqCst) == 7 && crate::sync::LOCK_KIND == "amo-spinlock", format_args!("(amoadd/lr-sc CAS/amoswap executed; Spinlock is {})", crate::sync::LOCK_KIND));
    }
    #[cfg(not(target_has_atomic = "32"))]
    check("atomics", crate::sync::LOCK_KIND == "irq-mask-flag", format_args!("(no A extension: no RMW atomics compiled; Spinlock is {})", crate::sync::LOCK_KIND));
}

// ------------------------------------------------------------------ (5) PSRAM arena
fn psram() {
    let h = &crate::heap::HEAP;
    let Some((u0, _, total, _)) = h.psram_stats() else {
        skip("psram-regions", "no PSRAM arena in this configuration");
        return;
    };
    // 1. kernel allocations never leave SRAM, even when asked for more than SRAM has
    let v: Vec<u8> = Vec::with_capacity(4096);
    let in_sram = h.region_of(v.as_ptr() as usize) == Some(0);
    drop(v);
    let big = Layout::from_size_align(total / 2, 16).unwrap(); // > SRAM free, < PSRAM
    // SAFETY: GlobalAlloc::alloc via the kernel allocator; a null result is expected and nothing is dereferenced.
    let p = unsafe { alloc::alloc::alloc(big) };
    let no_spill = p.is_null() && h.psram_stats().unwrap().0 == u0;
    if !p.is_null() {
        // SAFETY: allocated just above.
        unsafe { alloc::alloc::dealloc(p, big) };
    }
    // 2. task blocks: PSRAM first, filled and checked for overlap, then the fallback to SRAM when PSRAM is full, then full release
    const BLK: usize = 64 * 1024;
    let l = Layout::from_size_align(BLK, 16).unwrap();
    let mut blocks: Vec<usize> = Vec::new();
    let (mut n_ps, mut n_sram) = (0, 0);
    for i in 0..(total / BLK + 2) {
        let p = h.alloc_task_block(l, true);
        if p.is_null() {
            break;
        }
        match h.region_of(p as usize) {
            Some(1) => n_ps += 1,
            Some(0) => n_sram += 1,
            _ => {}
        }
        // SAFETY: fresh zeroed block of BLK bytes: pattern fill (also touches its first and last word).
        unsafe {
            let w = p as *mut u32;
            for k in 0..BLK / 4 {
                w.add(k).write(0x5000_0000 + (i as u32) * 0x1_0000 + k as u32);
            }
        }
        blocks.push(p as usize);
    }
    let mut intact = true;
    for (i, &p) in blocks.iter().enumerate() {
        // SAFETY: the blocks are still allocated.
        unsafe {
            let w = p as *const u32;
            for k in (0..BLK / 4).step_by(61).chain([BLK / 4 - 1]) {
                intact &= w.add(k).read() == 0x5000_0000 + (i as u32) * 0x1_0000 + k as u32;
            }
        }
    }
    let used_mid = h.psram_stats().unwrap().0;
    for &p in &blocks {
        // SAFETY: allocated by alloc_task_block with layout `l`.
        unsafe { alloc::alloc::dealloc(p as *mut u8, l) };
    }
    let (u1, _, _, _) = h.psram_stats().unwrap();
    // coalescing: one block of almost the whole arena fits again
    let whole = Layout::from_size_align(total - 64, 16).unwrap();
    let w = h.alloc_task_block(whole, true);
    let coalesced = !w.is_null() && h.region_of(w as usize) == Some(1);
    if !w.is_null() {
        // SAFETY: allocated above.
        unsafe { alloc::alloc::dealloc(w, whole) };
    }
    let sram_free_ok = h.free_bytes() > 0;
    check(
        "psram-regions",
        in_sram && no_spill && n_ps >= 8 && n_sram >= 1 && intact && used_mid >= n_ps * BLK && u1 == u0 && coalesced && sram_free_ok,
        format_args!("(PSRAM {} KiB: {n_ps} blocks in PSRAM then {n_sram} fell back to SRAM, patterns intact, kernel allocs stay in SRAM, all freed + coalesced)", total / 1024),
    );
}

// ------------------------------------------------------------------ (4) SMP
static IN_WINDOW: AtomicU32 = AtomicU32::new(0);
static BOTH_SEEN: AtomicU32 = AtomicU32::new(0);
static HARTS_SEEN: AtomicU32 = AtomicU32::new(0);
static DONE_N: AtomicU32 = AtomicU32::new(0);
static SHARED: AtomicU32 = AtomicU32::new(0);
static LOCKED: Spinlock<u32> = Spinlock::new(0);
static RACY: AtomicU32 = AtomicU32::new(0);
static START: AtomicU32 = AtomicU32::new(0);
const ITERS: u32 = 200_000;

static ARRIVED: AtomicU32 = AtomicU32::new(0);
static WANT: AtomicU32 = AtomicU32::new(2);
fn wait_start() {
    while START.load(Ordering::Acquire) == 0 {
        core::hint::spin_loop();
    }
    // barrier: the work starts only when all participants are running (on two harts they necessarily run at the same time: a thread
    // spinning here cannot let its partner pass the barrier unless the partner executes on the other hart or after a preemption, and
    // then the work phases would not overlap, which the per-hart bookkeeping of the tests catches)
    rmw::add(&ARRIVED, 1);
    rmw::or(&HARTS_SEEN, 1 << crate::csr::hart());
    let t0 = crate::chip::timer_now();
    while ARRIVED.load(Ordering::Acquire) < WANT.load(Ordering::Acquire) && crate::chip::timer_now() - t0 < crate::chip::TIMEBASE_HZ / 2 {
        core::hint::spin_loop();
    }
}

/// Both threads enter a window with interrupts masked and wait up to 100 ms for the other: only simultaneous execution on two harts can
/// make both see IN_WINDOW == 2 (a masked hart cannot be preempted, so on one hart the second thread could never enter).
extern "C" fn window(_: usize) {
    wait_start();
    let g = crate::csr::irq_save_local();
    rmw::add(&IN_WINDOW, 1);
    let t0 = crate::chip::timer_now();
    while crate::chip::timer_now() - t0 < crate::chip::TIMEBASE_HZ / 10 {
        if IN_WINDOW.load(Ordering::Acquire) == 2 {
            rmw::add(&BOTH_SEEN, 1);
            break;
        }
    }
    rmw::or(&HARTS_SEEN, 1 << crate::csr::hart());
    // stay until the partner is out of its wait loop too
    let t1 = crate::chip::timer_now();
    while BOTH_SEEN.load(Ordering::Acquire) < 2 && crate::chip::timer_now() - t1 < crate::chip::TIMEBASE_HZ / 10 {}
    rmw::sub(&IN_WINDOW, 1);
    crate::csr::irq_restore_local(g);
    rmw::add(&DONE_N, 1);
}

extern "C" fn counter(_: usize) {
    wait_start();
    for _ in 0..ITERS {
        rmw::add(&SHARED, 1);
    }
    rmw::or(&HARTS_SEEN, 1 << crate::csr::hart());
    rmw::add(&DONE_N, 1);
}

/// Read-modify-write of a plain value with a gap in the middle, under the Spinlock.
extern "C" fn locker(_: usize) {
    wait_start();
    for _ in 0..ITERS / 4 {
        let mut g = LOCKED.lock();
        let v = *g;
        for _ in 0..8 {
            core::hint::spin_loop();
        }
        *g = v + 1;
    }
    rmw::or(&HARTS_SEEN, 1 << crate::csr::hart());
    rmw::add(&DONE_N, 1);
}

/// The same gap-RMW without any lock (control experiment: shows the harts really race).
extern "C" fn racer(_: usize) {
    wait_start();
    for _ in 0..ITERS / 4 {
        let v = RACY.load(Ordering::Relaxed);
        for _ in 0..8 {
            core::hint::spin_loop();
        }
        RACY.store(v + 1, Ordering::Relaxed);
    }
    rmw::add(&DONE_N, 1);
}

fn run_pair(f: extern "C" fn(usize), name1: &str, name2: &str) -> bool {
    DONE_N.store(0, Ordering::Release);
    START.store(0, Ordering::Release);
    ARRIVED.store(0, Ordering::Release);
    WANT.store(2, Ordering::Release);
    let (a, b) = (sched::spawn_kernel(name1, f, 0), sched::spawn_kernel(name2, f, 0));
    sched::sleep_ms(10); // let both threads get onto a hart and park at the start flag
    START.store(1, Ordering::Release);
    let t0 = sched::ticks();
    while DONE_N.load(Ordering::Acquire) < 2 && sched::ticks() - t0 < 400 {
        sched::sleep_ms(10);
    }
    a.is_ok() && b.is_ok() && DONE_N.load(Ordering::Acquire) == 2
}

fn smp() {
    if NUM_HARTS < 2 {
        skip("smp-online", "single-hart build");
        return;
    }
    let on = crate::smp::online_mask();
    check("smp-online", on == (1 << NUM_HARTS) - 1, format_args!("(online mask {on:#b} of {NUM_HARTS} harts)"));
    // per-hart PMP: each hart programmed its own locked entries (text R-X shared, guard of its own stack) and the hardware refuses stores
    // SAFETY: written once at bring-up by each hart before it reported online.
    let ev = unsafe { *core::ptr::addr_of!(crate::smp::PMP_EVIDENCE) };
    let same_text = ev.iter().all(|e| e.cfg0 & 0x00ff_ffff == ev[0].cfg0 & 0x00ff_ffff && e.addr1 == ev[0].addr1 && e.addr2 == ev[0].addr2);
    let own_guard = ev[0].addr0 != ev[1].addr0;
    let refused = ev.iter().all(|e| e.guard_refused && e.text_refused);
    let mml = ev.iter().all(|e| e.mseccfg == ev[0].mseccfg);
    check(
        "smp-pmp-per-hart",
        same_text && own_guard && refused && mml,
        format_args!("(pmpcfg0 {:#x}/{:#x}, pmpaddr0 {:#x} vs {:#x} (own stack guard), pmpaddr1/2 equal={}, locked stores refused guard {}/{} text {}/{}, mseccfg {:#x}/{:#x})", ev[0].cfg0, ev[1].cfg0, ev[0].addr0, ev[1].addr0, same_text, ev[0].guard_refused, ev[1].guard_refused, ev[0].text_refused, ev[1].text_refused, ev[0].mseccfg, ev[1].mseccfg),
    );
    // truly concurrent execution (simultaneous masked windows)
    IN_WINDOW.store(0, Ordering::Release);
    BOTH_SEEN.store(0, Ordering::Release);
    HARTS_SEEN.store(0, Ordering::Release);
    let fin = run_pair(window, "winA", "winB");
    let seen = BOTH_SEEN.load(Ordering::Acquire);
    check("smp-concurrent", fin && seen == 2 && HARTS_SEEN.load(Ordering::Acquire) == 0b11, format_args!("(both threads were inside interrupt-masked windows at the same time: {seen}/2, harts {:#b})", HARTS_SEEN.load(Ordering::Acquire)));
    // atomic increments from two harts
    SHARED.store(0, Ordering::Release);
    HARTS_SEEN.store(0, Ordering::Release);
    let fin = run_pair(counter, "cntA", "cntB");
    let v = SHARED.load(Ordering::Acquire);
    check("smp-atomic-counter", fin && v == 2 * ITERS && HARTS_SEEN.load(Ordering::Acquire) == 0b11, format_args!("(2 x {ITERS} fetch_add -> {v}, ran on harts {:#b})", HARTS_SEEN.load(Ordering::Acquire)));
    // lock contention: gap-RMW under the Spinlock must not lose updates, and the lock must actually have been contended
    *LOCKED.lock() = 0;
    HARTS_SEEN.store(0, Ordering::Release);
    let c0 = crate::sync::contended();
    let fin = run_pair(locker, "lckA", "lckB");
    let v = *LOCKED.lock();
    let spins = crate::sync::contended() - c0;
    check("smp-spinlock-contention", fin && v == 2 * (ITERS / 4) && spins > 0 && HARTS_SEEN.load(Ordering::Acquire) == 0b11, format_args!("(2 x {} locked RMW -> {v}, {spins} contended spins, harts {:#b})", ITERS / 4, HARTS_SEEN.load(Ordering::Acquire)));
    // control: same RMW without the lock loses updates if (and only if) the harts overlap; informational, not a pass/fail case
    RACY.store(0, Ordering::Release);
    let _ = run_pair(racer, "racA", "racB");
    let r = RACY.load(Ordering::Relaxed);
    println!("smp control: unlocked gap-RMW {} of {} increments survived (lost updates show the harts race; informational)", r, 2 * (ITERS / 4));
    // global run queue: more runnable threads than harts all complete, IPIs were used to wake the idle hart
    let rx0 = crate::smp::IPIS_RX[1].load(Ordering::Relaxed) + crate::smp::IPIS_RX[0].load(Ordering::Relaxed);
    SHARED.store(0, Ordering::Release);
    HARTS_SEEN.store(0, Ordering::Release);
    DONE_N.store(0, Ordering::Release);
    ARRIVED.store(0, Ordering::Release);
    WANT.store(2, Ordering::Release); // two of the four must be running together; the others queue behind them
    START.store(1, Ordering::Release);
    let mut ok = true;
    for i in 0..4 {
        ok &= sched::spawn_kernel(["q0", "q1", "q2", "q3"][i], counter, 0).is_ok();
    }
    let t0 = sched::ticks();
    while DONE_N.load(Ordering::Acquire) < 4 && sched::ticks() - t0 < 600 {
        sched::sleep_ms(10);
    }
    let rx1 = crate::smp::IPIS_RX[1].load(Ordering::Relaxed) + crate::smp::IPIS_RX[0].load(Ordering::Relaxed);
    check("smp-global-runqueue", ok && DONE_N.load(Ordering::Acquire) == 4 && SHARED.load(Ordering::Acquire) == 4 * ITERS && HARTS_SEEN.load(Ordering::Acquire) == 0b11 && rx1 > rx0, format_args!("(4 threads on 2 harts via one run queue: {} increments, harts {:#b}, {} IPIs delivered)", SHARED.load(Ordering::Acquire), HARTS_SEEN.load(Ordering::Acquire), rx1 - rx0));
    START.store(0, Ordering::Release);
}
