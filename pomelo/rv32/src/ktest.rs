// SPDX-License-Identifier: GPL-2.0-only
//! Kernel self-tests: run in a kernel thread (M-mode, preemptible) next to the first user task.  Output lines `ktest NAME: ok|FAIL`.
use crate::errno::*;
use crate::pmp::{self, R, W, X};
use crate::sched::{self, WaitQueue};
use crate::task::Region;
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

static DONE: AtomicBool = AtomicBool::new(false);
pub fn done() -> bool {
    DONE.load(Ordering::Acquire)
}
static FAILS: AtomicU32 = AtomicU32::new(0);
fn check(name: &str, ok: bool, extra: core::fmt::Arguments) {
    if !ok {
        FAILS.store(FAILS.load(Ordering::Relaxed) + 1, Ordering::Relaxed); // no fetch_add on imc; one writer
    }
    println!("ktest {name}: {} {extra}", if ok { "ok" } else { "FAIL" });
}

static A: AtomicU32 = AtomicU32::new(0);
static B: AtomicU32 = AtomicU32::new(0);
static STOP: AtomicBool = AtomicBool::new(false);
extern "C" fn busy_a(_: usize) {
    while !STOP.load(Ordering::Relaxed) {
        A.store(A.load(Ordering::Relaxed) + 1, Ordering::Relaxed);
    }
}
extern "C" fn busy_b(_: usize) {
    while !STOP.load(Ordering::Relaxed) {
        B.store(B.load(Ordering::Relaxed) + 1, Ordering::Relaxed);
    }
}
extern "C" fn yielder(_: usize) {
    while !STOP.load(Ordering::Relaxed) {
        sched::yield_now();
    }
}
static WQ: WaitQueue = WaitQueue::new();
static FLAG: AtomicBool = AtomicBool::new(false);
extern "C" fn waker(_: usize) {
    sched::sleep_ms(30);
    FLAG.store(true, Ordering::Release);
    WQ.wake_all();
}

fn reg(base: usize, len: usize, perm: u8) -> Region {
    Region { base, end: base + len, perm, owned: false }
}

pub extern "C" fn thread(_: usize) {
    // ---- heap ----
    let (u0, _, total, _) = crate::heap::HEAP.stats();
    let mut v: Vec<Box<[u8; 100]>> = Vec::new();
    for i in 0..50 {
        v.push(Box::new([i as u8; 100]));
    }
    let mid = crate::heap::HEAP.stats().0;
    let ok = v.iter().enumerate().all(|(i, b)| b[0] == i as u8 && b[99] == i as u8);
    drop(v);
    let (u1, peak, _, _) = crate::heap::HEAP.stats();
    check("heap", ok && u1 == u0 && mid > u0 + 5000, format_args!("(used {u0}->{mid}->{u1}, peak {peak}, total {total})"));
    let big = Box::<[u8; 4096]>::new_uninit();
    drop(big);
    // ---- PMP image builder: budget, W^X, merging ----
    let b = 0x8100_0000usize;
    let six: Vec<Region> = (0..6).map(|i| reg(b + i * 0x1000, 0x100, R | W)).collect();
    let seven: Vec<Region> = (0..7).map(|i| reg(b + i * 0x1000, 0x100, R | W)).collect();
    let r6 = pmp::build(&six);
    let r7 = pmp::build(&seven);
    check(
        "pmp-budget",
        r6.as_ref().map(|i| i.used) == Ok(12) && r7.is_err_and(|e| e == ENOSPC),
        format_args!("(6 disjoint regions use 12 of {} entries, the 7th is ENOSPC)", pmp::TASK_BUDGET),
    );
    let adj = [reg(b, 0x100, R | W), reg(b + 0x100, 0x100, R | W), reg(b + 0x200, 0x100, R)];
    check("pmp-merge", pmp::build(&adj).map(|i| i.used) == Ok(3), format_args!("(3 adjacent regions: 1 base + 2 TOR entries)"));
    check("pmp-wx", pmp::build(&[reg(b, 0x100, R | W | X)]).is_err_and(|e| e == EPERM), format_args!("(a W+X region can not be built)"));
    // ---- locked entries: M-mode itself is refused ----
    unsafe extern "C" {
        static __ktext_start: u8;
        static __stack_guard: u8;
    }
    // SAFETY: only addresses are taken.
    let (ts, sg) = unsafe { (core::ptr::addr_of!(__ktext_start) as usize, core::ptr::addr_of!(__stack_guard) as usize) };
    let heapw = Box::new(0x1234_5678u32);
    let hp = &*heapw as *const u32 as usize;
    let (st_text, st_guard, st_heap) = (pmp::probe_store(ts), pmp::probe_store(sg), pmp::probe_store(hp));
    check("pmp-locked", !st_text && !st_guard && st_heap, format_args!("(M-mode store: kernel text refused={}, stack guard refused={}, heap ok={})", !st_text, !st_guard, st_heap));
    drop(heapw);
    // ---- preemption of two busy kernel threads ----
    STOP.store(false, Ordering::Relaxed);
    let p0 = sched::counters().0;
    let (ta, tb) = (sched::spawn_kernel("busyA", busy_a, 0), sched::spawn_kernel("busyB", busy_b, 0));
    sched::sleep_ms(100);
    let (a, bb) = (A.load(Ordering::Relaxed), B.load(Ordering::Relaxed));
    STOP.store(true, Ordering::Relaxed);
    sched::sleep_ms(30);
    let p1 = sched::counters().0;
    check("preempt", ta.is_ok() && tb.is_ok() && a > 0 && bb > 0 && p1 - p0 >= 4, format_args!("(A={a} B={bb} loops, {} timer preemptions in 100 ms)", p1 - p0));
    // ---- wait queue: wake and timeout ----
    FLAG.store(false, Ordering::Relaxed);
    let t0 = sched::ticks();
    let _ = sched::spawn_kernel("waker", waker, 0);
    let r = WQ.wait_until(Some(100), || FLAG.load(Ordering::Acquire).then_some(()));
    let dt = sched::ticks() - t0;
    check("waitqueue-wake", r.is_ok() && (3..=6).contains(&dt), format_args!("(woken after {dt} ticks)"));
    let t0 = sched::ticks();
    let r = WQ.wait_until::<()>(Some(5), || None);
    let dt = sched::ticks() - t0;
    check("waitqueue-timeout", r == Err(ETIMEDOUT) && (5..=7).contains(&dt), format_args!("(ETIMEDOUT after {dt} ticks)"));
    // ---- context-switch cost: kernel thread <-> kernel thread, voluntary ----
    STOP.store(false, Ordering::Relaxed);
    let _ = sched::spawn_kernel("yielder", yielder, 0);
    sched::sleep_ms(20);
    let (s0, i0) = (sched::counters().1, crate::chip::instret());
    let m0 = crate::chip::timer_now();
    for _ in 0..2000 {
        sched::yield_now();
    }
    let (s1, i1) = (sched::counters().1, crate::chip::instret());
    let m1 = crate::chip::timer_now();
    STOP.store(true, Ordering::Relaxed);
    let sw = (s1 - s0).max(1);
    println!(
        "bench ctxswitch-kernel: {} instructions/switch ({} switches, {} us wall under QEMU TCG)",
        (i1 - i0) / sw,
        sw,
        (m1 - m0) * 1_000_000 / crate::chip::TIMEBASE_HZ
    );
    sched::sleep_ms(20);
    // atomics/spinlock selection, PSRAM arena policy, SMP (ktest_p4.rs)
    FAILS.store(FAILS.load(Ordering::Relaxed) + crate::ktest_p4::run(), Ordering::Relaxed);
    // ---- storage (BEGIN) ----
    FAILS.store(FAILS.load(Ordering::Relaxed) + crate::stor_ktest::run(), Ordering::Relaxed);
    // ---- storage (END) ----
    let f = FAILS.load(Ordering::Relaxed);
    println!("ktest summary: {}", if f == 0 { "PASS" } else { "FAIL" });
    DONE.store(true, Ordering::Release);
}
