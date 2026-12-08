// SPDX-License-Identifier: GPL-2.0-only
//! Multi-hart support (ESP32-P4: two HP cores; QEMU `virt -smp 2` with feature `smp`).
//!
//! Model: **one big kernel lock** (BKL).  `csr::irq_save()` ("enter the kernel critical section") masks interrupts of the hart and, once
//! SMP is switched on, takes the BKL; every trap handler holds it from entry to exit.  The scheduler tables, the global run queue
//! (`Sched::ready`), wait queues, pipes, RAM fs, audit ring and rng are therefore touched by one hart at a time, exactly as on a single
//! hart, and none of that code changed.  User tasks (U-mode) and kernel threads that only use `sync::Spinlock`/atomics run truly in
//! parallel; only kernel entries serialise.  The BKL is recursive per hart (depth counter) and its depth travels with the *task* across a
//! context switch (`swap_depth`), so a task that parked inside the lock resumes inside the lock on whichever hart picked it up, and a
//! fresh task releases the depth it is created with (`finish_switch_first`).  This is the arm64 port's `lock_leak` idea with a counter.
//! Not a scalable design (documented in docs/P4.md); a per-hart run queue would be the next step.
//!
//! Hart bring-up: every hart starts at `_start`; hart != 0 parks in boot.S until `SMP_GO` != 0 and its msip/IPI arrives.  Hart 0 allocates
//! the secondary's stack, writes `SMP_SP[h]`, sets `SMP_GO`, calls `chip::start_hart(h)`.  The secondary then runs `secondary_main`.
//! With one hart (all C3/C5/C6 builds) this module compiles to nothing: `klock_*` are empty, `kick_*` are empty.
use crate::chip::{self, NUM_HARTS};
use crate::csr;
use core::sync::atomic::{AtomicU32, Ordering};

pub const SMP: bool = NUM_HARTS > 1;

/// Atomic read-modify-write helpers.  With the A extension they are real amo/LR-SC operations; without it (single-hart C3 builds,
/// where `SMP` is false and nothing runs concurrently with interrupts masked) they degrade to load+store.
pub mod rmw {
    use core::sync::atomic::{AtomicU32, Ordering};
    #[inline]
    pub fn add(a: &AtomicU32, v: u32) -> u32 {
        #[cfg(target_has_atomic = "32")]
        return a.fetch_add(v, Ordering::AcqRel);
        #[cfg(not(target_has_atomic = "32"))]
        {
            let o = a.load(Ordering::Relaxed);
            a.store(o.wrapping_add(v), Ordering::Relaxed);
            o
        }
    }
    #[inline]
    pub fn sub(a: &AtomicU32, v: u32) -> u32 {
        add(a, v.wrapping_neg())
    }
    #[inline]
    pub fn or(a: &AtomicU32, v: u32) -> u32 {
        #[cfg(target_has_atomic = "32")]
        return a.fetch_or(v, Ordering::AcqRel);
        #[cfg(not(target_has_atomic = "32"))]
        {
            let o = a.load(Ordering::Relaxed);
            a.store(o | v, Ordering::Relaxed);
            o
        }
    }
    #[inline]
    pub fn cas(a: &AtomicU32, old: u32, new: u32) -> bool {
        #[cfg(target_has_atomic = "32")]
        return a.compare_exchange(old, new, Ordering::Acquire, Ordering::Relaxed).is_ok();
        #[cfg(not(target_has_atomic = "32"))]
        {
            if a.load(Ordering::Relaxed) == old {
                a.store(new, Ordering::Relaxed);
                true
            } else {
                false
            }
        }
    }
}

/// Boot handshake, read by boot.S (plain words: they must exist on riscv32imc too).
#[unsafe(no_mangle)]
pub static mut SMP_GO: u32 = 0;
/// Initial sp of hart h (top of its boot/idle stack), written before SMP_GO.
#[unsafe(no_mangle)]
pub static mut SMP_SP: [usize; NUM_HARTS] = [0; NUM_HARTS];
/// Lowest address of the PMP stack-guard of hart h (hart 0: `__stack_guard`); boot.S's trap entry uses it to spot a boot-stack overflow.
#[unsafe(no_mangle)]
pub static mut SMP_GUARD: [usize; NUM_HARTS] = [0; NUM_HARTS];

pub const STACK_SIZE: usize = 4096;
pub const GUARD_SIZE: usize = 32;

/// Bitmask of harts that finished `secondary_main` initialisation (bit 0 is set by hart 0 itself).
static ONLINE: AtomicU32 = AtomicU32::new(0);
pub fn online_mask() -> u32 {
    ONLINE.load(Ordering::Acquire)
}
/// Per-hart evidence collected at bring-up for the self-test: (pmpcfg0, pmpaddr1, pmpaddr2, guard store refused, text store refused).
#[derive(Clone, Copy)]
pub struct PmpEvidence {
    pub cfg0: u32,
    pub addr0: u32,
    pub addr1: u32,
    pub addr2: u32,
    pub guard_refused: bool,
    pub text_refused: bool,
    pub mseccfg: u32,
}
pub static mut PMP_EVIDENCE: [PmpEvidence; NUM_HARTS] = [PmpEvidence { cfg0: 0, addr0: 0, addr1: 0, addr2: 0, guard_refused: false, text_refused: false, mseccfg: 0 }; NUM_HARTS];
pub static IPIS_RX: [AtomicU32; NUM_HARTS] = [const { AtomicU32::new(0) }; NUM_HARTS];
pub static IPIS_TX: AtomicU32 = AtomicU32::new(0);

// ---------------------------------------------------------------- the big kernel lock
static LOCK_ON: AtomicU32 = AtomicU32::new(0);
/// 0 = free, else hart + 1.
static OWNER: AtomicU32 = AtomicU32::new(0);
static DEPTH: [AtomicU32; NUM_HARTS] = [const { AtomicU32::new(0) }; NUM_HARTS];

/// Switch the BKL on.  Call on hart 0 with no `irq_save` outstanding (boot, before the secondary harts are released).
pub fn klock_enable() {
    if SMP {
        LOCK_ON.store(1, Ordering::Release);
    }
}

#[inline]
pub fn klock_enter() {
    if !SMP || LOCK_ON.load(Ordering::Relaxed) == 0 {
        return;
    }
    let h = csr::hartid();
    let d = DEPTH[h].load(Ordering::Relaxed);
    if d == 0 {
        let me = h as u32 + 1;
        while !rmw::cas(&OWNER, 0, me) {
            core::hint::spin_loop();
        }
    }
    DEPTH[h].store(d + 1, Ordering::Relaxed);
}

#[inline]
pub fn klock_leave() {
    if !SMP || LOCK_ON.load(Ordering::Relaxed) == 0 {
        return;
    }
    let h = csr::hartid();
    let d = DEPTH[h].load(Ordering::Relaxed);
    if d == 0 {
        return; // paired with an enter that happened before the lock was switched on
    }
    DEPTH[h].store(d - 1, Ordering::Relaxed);
    if d == 1 {
        OWNER.store(0, Ordering::Release);
    }
}

/// Context switch on this hart: remember the outgoing task's lock depth, adopt the incoming one's.
#[inline]
pub fn swap_depth(prev: &mut u32, next: u32) {
    if !SMP || LOCK_ON.load(Ordering::Relaxed) == 0 {
        return;
    }
    let h = csr::hartid();
    *prev = DEPTH[h].load(Ordering::Relaxed);
    DEPTH[h].store(next, Ordering::Relaxed);
}

/// Lock owner (hart + 1) or 0: for tests.
pub fn lock_owner() -> u32 {
    OWNER.load(Ordering::Acquire)
}

// ---------------------------------------------------------------- inter-processor interrupts
/// Wake every other online hart that is running its idle task, so a task that just became ready does not wait for that hart's tick.
#[inline]
pub fn kick_idle(curs: [usize; NUM_HARTS]) {
    if !SMP {
        return;
    }
    let me = csr::hartid();
    let on = ONLINE.load(Ordering::Acquire);
    for h in 0..NUM_HARTS {
        if h != me && on & (1 << h) != 0 && curs[h] == h {
            rmw::add(&IPIS_TX, 1);
            chip::ipi_send(h);
        }
    }
}
/// Interrupt every other online hart (kill request, tests).
pub fn kick_all_others() {
    if !SMP {
        return;
    }
    let me = csr::hartid();
    let on = ONLINE.load(Ordering::Acquire);
    for h in 0..NUM_HARTS {
        if h != me && on & (1 << h) != 0 {
            rmw::add(&IPIS_TX, 1);
            chip::ipi_send(h);
        }
    }
}
/// IPI trap on this hart.
pub fn on_ipi() {
    chip::ipi_clear();
    rmw::add(&IPIS_RX[csr::hartid()], 1);
    crate::sched::ipi();
}

// ---------------------------------------------------------------- bring-up
fn record_pmp(h: usize, guard: usize) {
    let (ts, _) = {
        unsafe extern "C" {
            static __ktext_start: u8;
        }
        (core::ptr::addr_of!(__ktext_start) as usize, 0)
    };
    let e = PmpEvidence {
        cfg0: csr::csr_read!("pmpcfg0") as u32,
        addr0: csr::csr_read!("pmpaddr0") as u32,
        addr1: csr::csr_read!("pmpaddr1") as u32,
        addr2: csr::csr_read!("pmpaddr2") as u32,
        guard_refused: !crate::pmp::probe_store(guard),
        text_refused: !crate::pmp::probe_store(ts),
        mseccfg: crate::pmp::mseccfg_read(),
    };
    // SAFETY: each hart writes only its own slot, before it reports online.
    unsafe { (*core::ptr::addr_of_mut!(PMP_EVIDENCE))[h] = e };
}

/// Hart 0: record its own PMP evidence, then start every other hart and wait (bounded) for it.  Returns the number of harts online.
pub fn bring_up() -> usize {
    unsafe extern "C" {
        static __stack_guard: u8;
    }
    let g0 = core::ptr::addr_of!(__stack_guard) as usize;
    // SAFETY: boot, only hart 0 runs the kernel; the secondaries are parked and read these words only after SMP_GO.
    unsafe {
        (*core::ptr::addr_of_mut!(SMP_GUARD))[0] = g0;
    }
    record_pmp(0, g0);
    ONLINE.store(1, Ordering::Release);
    if !SMP {
        return 1;
    }
    for h in 1..NUM_HARTS {
        let layout = core::alloc::Layout::from_size_align(GUARD_SIZE + STACK_SIZE, 32).unwrap();
        // SAFETY: non-zero layout; the block is never freed (idle stack of hart h).
        let base = unsafe { alloc::alloc::alloc_zeroed(layout) } as usize;
        assert!(base != 0, "no memory for the stack of hart {h}");
        // SAFETY: as above.
        unsafe {
            (*core::ptr::addr_of_mut!(SMP_GUARD))[h] = base;
            (*core::ptr::addr_of_mut!(SMP_SP))[h] = base + GUARD_SIZE + STACK_SIZE;
        }
    }
    klock_enable();
    core::sync::atomic::fence(Ordering::SeqCst);
    // SAFETY: release the parked harts: GO after the stacks are published.
    unsafe { core::ptr::write_volatile(core::ptr::addr_of_mut!(SMP_GO), 1) };
    core::sync::atomic::fence(Ordering::SeqCst);
    let t0 = chip::timer_now();
    for h in 1..NUM_HARTS {
        chip::start_hart(h);
    }
    let want = (1u32 << NUM_HARTS) - 1;
    while ONLINE.load(Ordering::Acquire) != want {
        if chip::timer_now() - t0 > chip::TIMEBASE_HZ / 2 {
            break; // 0.5 s
        }
        core::hint::spin_loop();
    }
    ONLINE.load(Ordering::Acquire).count_ones() as usize
}

/// Entry of a secondary hart (from boot.S, on its own stack, interrupts off, mtvec set).
#[unsafe(no_mangle)]
extern "C" fn secondary_main() -> ! {
    let h = csr::hartid();
    chip::ipi_clear();
    crate::fpu::boot_init();
    // SAFETY: published by hart 0 before SMP_GO.
    let (guard, top) = unsafe { ((*core::ptr::addr_of!(SMP_GUARD))[h], (*core::ptr::addr_of!(SMP_SP))[h]) };
    crate::pmp::init_secondary(guard);
    record_pmp(h, guard);
    klock_enter();
    crate::sched::init_secondary(guard + GUARD_SIZE);
    let _ = top;
    rmw::or(&ONLINE, 1 << h);
    klock_leave();
    csr::irq_enable();
    chip::irq_init();
    loop {
        csr::wfi();
    }
}
