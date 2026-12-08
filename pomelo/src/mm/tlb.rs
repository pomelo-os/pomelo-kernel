// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! TLB shoot-down and the record of which address space each CPU runs on (docs/SMP.md, "Phase B log").
//!
//! Only the holder of the big kernel lock changes page tables, so at most one shoot-down is in flight: the
//! request lives in a few global words.  The sender flushes its own TLB, posts the request, sends an IPI to every
//! CPU that may cache the translations (CPUs whose loaded page-table root is the changed address space, or all
//! CPUs for kernel mappings) and waits until each has acknowledged.  A CPU that is spinning for the big kernel
//! lock with interrupts off answers from its spin loop (`poll`), so the sender never waits for a CPU that cannot
//! take the IPI.

use crate::arch::{cpu, gdt, smp};
use crate::arch::acpi::MAX_CPUS;
use crate::arch::cpumask::{AtomicCpuMask, CpuMask};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

pub const TLB_VECTOR: u8 = 242;
pub const HALT_VECTOR: u8 = 243;

/// The page-table root each CPU has loaded (0 before it runs a thread).
static ROOT: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
/// CPUs that still have to execute the posted request.
static PENDING: AtomicCpuMask = AtomicCpuMask::new(false);
static REQ_START: AtomicU64 = AtomicU64::new(0);
static REQ_END: AtomicU64 = AtomicU64::new(0);
/// CPUs that have stopped for good (shutdown), and the request to stop.
static HALTED: AtomicCpuMask = AtomicCpuMask::new(false);
static HALT_REQ: AtomicBool = AtomicBool::new(false);
/// The CPU (id + 1) that asked the others to stop: it keeps running, also through `poll()` (the shutdown path flushes the disks
/// with polled virtio waits, which call `poll()`; without this the initiator halted itself and the power-off hung).
static HALT_KEEP: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
/// Serialises senders: with the big kernel lock narrowed, several CPUs may change page tables at once.
static SEND_LOCK: AtomicBool = AtomicBool::new(false);
/// Shoot-downs sent (statistics).
pub static SHOOTDOWNS: AtomicU64 = AtomicU64::new(0);

/// Load `root` into CR3 on this CPU and record it.
pub fn load_root(root: u64) {
    ROOT[gdt::cpu_id()].store(root, Ordering::Relaxed);
    unsafe { cpu::write_cr3(root) };
}

fn flush_here(start: u64, end: u64) {
    if end == 0 || (end - start) / 4096 > 32 {
        unsafe { cpu::write_cr3(cpu::read_cr3()) };
    } else {
        let mut va = start & !0xfff;
        while va < end {
            unsafe { cpu::invlpg(va) };
            va += 4096;
        }
    }
}

/// Execute a posted request / the halt request if there is one for this CPU.  Safe with interrupts on or off
/// and without any lock.
pub fn poll() {
    if HALT_REQ.load(Ordering::Acquire) && HALT_KEEP.load(Ordering::Relaxed) != gdt::cpu_id() + 1 {
        halt_this_cpu();
    }
    let me = gdt::cpu_id();
    if PENDING.test(me) {
        flush_here(REQ_START.load(Ordering::Relaxed), REQ_END.load(Ordering::Relaxed));
        PENDING.clear(me);
    }
}

fn halt_this_cpu() -> ! {
    HALTED.set(gdt::cpu_id());
    cpu::halt_forever()
}

/// Handler of the TLB vector (runs without the big kernel lock).
pub fn ipi() {
    poll();
}

/// Handler of the halt vector.
pub fn halt_ipi() {
    halt_this_cpu()
}

fn send(mask: CpuMask, start: u64, end: u64) {
    let me = gdt::cpu_id();
    let mut mask = mask.and(&CpuMask::first(smp::online()));
    mask.clear(me);
    let mask = mask.and_not(&HALTED.load());
    if mask.is_empty() {
        return;
    }
    // One request slot: take turns, answering requests of other senders while waiting.
    let t_lock = cpu::rdtsc();
    while SEND_LOCK.compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
        poll();
        core::hint::spin_loop();
        if cpu::rdtsc().wrapping_sub(t_lock) > (1 << 34) {
            crate::sync::debug::dump_cpus("tlb send lock");
            panic!("tlb: cpu {me} cannot get the shoot-down slot");
        }
    }
    SHOOTDOWNS.fetch_add(1, Ordering::Relaxed);
    REQ_START.store(start, Ordering::Relaxed);
    REQ_END.store(end, Ordering::Relaxed);
    PENDING.store(&mask);
    for c in mask.iter() {
        smp::send_vector(c, TLB_VECTOR);
    }
    let t0 = cpu::rdtsc();
    while !PENDING.is_empty() {
        core::hint::spin_loop();
        if cpu::rdtsc().wrapping_sub(t0) > (1 << 33) {
            // A CPU that was halted meanwhile can never answer.
            for c in HALTED.load().iter() {
                PENDING.clear(c);
            }
            if cpu::rdtsc().wrapping_sub(t0) > (1 << 34) {
                crate::sync::debug::dump_cpus("tlb shoot-down");
                panic!(
                    "tlb: cpu {me} shoot-down not acknowledged (pending {:x?}, sent {:x?}, range {:#x}-{:#x}, what {:#x?})",
                    PENDING.load().0.iter().filter(|w| **w != 0).collect::<alloc::vec::Vec<_>>(),
                    mask.0.iter().filter(|w| **w != 0).collect::<alloc::vec::Vec<_>>(),
                    start,
                    end,
                    crate::sync::bkl::WHAT.iter().take(smp::online()).map(|w| w.load(Ordering::Relaxed)).collect::<alloc::vec::Vec<_>>()
                );
            }
        }
    }
    SEND_LOCK.store(false, Ordering::Release);
}

/// Make the page-table change in `[start, end)` of the address space with root `root` visible on every CPU:
/// flush this CPU and tell the other CPUs that run the address space.
pub fn flush_user(root: u64, start: u64, end: u64) {
    flush_here(start, end);
    if smp::online() == 1 {
        return;
    }
    // Pairs with the CR3 load of a CPU that starts running this address space: either it sees the page-table
    // change, or we see its root below.
    core::sync::atomic::fence(Ordering::SeqCst);
    let mut mask = CpuMask::EMPTY;
    for c in 0..smp::online() {
        if ROOT[c].load(Ordering::Relaxed) == root {
            mask.set(c);
        }
    }
    send(mask, start, end);
}

/// Does a CPU other than this one run the address space with root `root`?
pub fn others_use(root: u64) -> bool {
    core::sync::atomic::fence(Ordering::SeqCst);
    let me = gdt::cpu_id();
    (0..smp::online()).any(|c| c != me && ROOT[c].load(Ordering::Relaxed) == root)
}

/// A whole address space changed (fork made its private pages read-only).
pub fn flush_user_all(root: u64) {
    flush_user(root, 0, 0);
}

/// A kernel mapping in `[start, end)` was removed: every CPU may have it cached (kernel pages are global).
pub fn flush_kernel(start: u64, end: u64) {
    flush_here(start, end);
    if smp::online() == 1 {
        return;
    }
    send(CpuMask::ALL, start, end);
}

/// Stop every other CPU for good (shutdown path); returns once they have all stopped.
pub fn halt_others() {
    let online = smp::online();
    if online == 1 {
        return;
    }
    let me = gdt::cpu_id();
    HALT_KEEP.store(me + 1, Ordering::Relaxed);
    HALT_REQ.store(true, Ordering::Release);
    for c in (0..online).filter(|&c| c != me) {
        smp::send_vector(c, HALT_VECTOR);
    }
    let mut all = CpuMask::first(online);
    all.clear(me);
    let t0 = cpu::rdtsc();
    while all.and_not(&HALTED.load()) != CpuMask::EMPTY && cpu::rdtsc().wrapping_sub(t0) < (1 << 33) {
        core::hint::spin_loop();
    }
}

/// Stop every other CPU (system sleep): they halt with interrupts off until `unpark` and an INIT-SIPI restart.
/// Returns false if one did not stop.
pub fn park_others() -> bool {
    let me = gdt::cpu_id();
    HALT_KEEP.store(me + 1, Ordering::Relaxed);
    HALT_REQ.store(true, Ordering::Release);
    for c in (0..smp::online()).filter(|&c| c != me) {
        smp::send_vector(c, HALT_VECTOR);
    }
    let t0 = cpu::rdtsc();
    loop {
        let all = (0..smp::online()).filter(|&c| c != me).all(|c| HALTED.test(c));
        if all {
            return true;
        }
        if cpu::rdtsc().wrapping_sub(t0) > crate::drivers::tsc_hz() * 2 {
            return false;
        }
        core::hint::spin_loop();
    }
}

/// Forget the park request (the CPUs are started again with INIT-SIPI).
pub fn unpark_all() {
    HALT_REQ.store(false, Ordering::Release);
    HALT_KEEP.store(0, Ordering::Relaxed);
    for c in 0..smp::online().max(crate::arch::acpi::MAX_CPUS.min(64)) {
        HALTED.clear(c);
    }
}
