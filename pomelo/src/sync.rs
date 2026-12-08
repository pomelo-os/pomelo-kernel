// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Synchronisation primitives.

use core::cell::UnsafeCell;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicU32, Ordering};

/// A value alone on its cache line: per-CPU slots that are written on every system call must not share a line.
#[repr(align(64))]
pub struct CacheAligned<T>(pub T);

impl<T> Deref for CacheAligned<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.0
    }
}

/// A spinlock that owns its data.
///
/// Kernel code runs with interrupts disabled (docs/SMP.md), so a lock never has to be IRQ-safe: it only has to be
/// SMP-safe.  Since the big kernel lock is being narrowed, locks *are* contended between CPUs now.  The waiting
/// loop therefore serves TLB shoot-down requests (the holder may be waiting for this CPU's acknowledgement), takes
/// the holder's CPU number for diagnostics, panics at once on re-entrancy by the same CPU, and after a few seconds
/// dumps every CPU's state (`debug::dump_cpus`) before panicking.
///
/// Lock hierarchy (outermost first; never take a lock while holding one that is later in the list):
/// `bkl` > process table (`TABLE`, `THREADS`) > `Process.mm` (RW) > `Process.files` > object locks (pipe, futex bucket,
/// waiters) > `RUNQ` / thread `state` > frame allocator / heap.  See docs/SMP.md section 5.
pub struct Spinlock<T> {
    /// 0 = free, otherwise (holder CPU + 1).
    locked: AtomicU32,
    data: UnsafeCell<T>,
}

unsafe impl<T: Send> Sync for Spinlock<T> {}
unsafe impl<T: Send> Send for Spinlock<T> {}

/// TSC cycles a lock may be waited for before the kernel declares a deadlock (a few seconds).
const LOCK_TIMEOUT: u64 = 1 << 34;

impl<T> Spinlock<T> {
    pub const fn new(value: T) -> Self {
        Self { locked: AtomicU32::new(0), data: UnsafeCell::new(value) }
    }

    #[inline]
    pub fn lock(&self) -> SpinGuard<'_, T> {
        let me = crate::arch::gdt::cpu_id() as u32 + 1;
        if self.locked.compare_exchange(0, me, Ordering::Acquire, Ordering::Relaxed).is_err() {
            self.lock_slow(me);
        }
        SpinGuard { lock: self }
    }

    /// Take the lock if it is free.
    pub fn try_lock(&self) -> Option<SpinGuard<'_, T>> {
        let me = crate::arch::gdt::cpu_id() as u32 + 1;
        self.locked.compare_exchange(0, me, Ordering::Acquire, Ordering::Relaxed).ok().map(|_| SpinGuard { lock: self })
    }

    #[cold]
    fn lock_slow(&self, me: u32) {
        let holder = self.locked.load(Ordering::Relaxed);
        if holder == me {
            panic!("spinlock: re-entrant lock {:p} on cpu {}", self, me - 1);
        }
        let mut spins = 0u32;
        let mut t0 = 0u64;
        loop {
            if self.locked.load(Ordering::Relaxed) == 0
                && self.locked.compare_exchange_weak(0, me, Ordering::Acquire, Ordering::Relaxed).is_ok()
            {
                return;
            }
            crate::mm::tlb::poll();
            core::hint::spin_loop();
            spins = spins.wrapping_add(1);
            if spins & 0x3fff == 0 {
                let now = crate::arch::cpu::rdtsc();
                if t0 == 0 {
                    t0 = now;
                } else if now.wrapping_sub(t0) > LOCK_TIMEOUT {
                    debug::dump_cpus("spinlock deadlock");
                    panic!(
                        "spinlock: deadlock detected on {:p}: cpu {} waits, holder cpu {}",
                        self,
                        me - 1,
                        self.locked.load(Ordering::Relaxed) as i64 - 1
                    );
                }
            }
        }
    }

    /// # Safety
    /// Only for the panic path, where the previous owner will never run again.
    pub unsafe fn force_unlock(&self) {
        self.locked.store(0, Ordering::Release);
    }
}

pub struct SpinGuard<'a, T> {
    lock: &'a Spinlock<T>,
}

impl<T> Deref for SpinGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        unsafe { &*self.lock.data.get() }
    }
}

impl<T> DerefMut for SpinGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        unsafe { &mut *self.lock.data.get() }
    }
}

impl<T> Drop for SpinGuard<'_, T> {
    #[inline]
    fn drop(&mut self) {
        self.lock.locked.store(0, Ordering::Release);
    }
}

/// A reader/writer spin lock (the per-address-space lock).  Many readers or one writer; a waiting writer keeps new
/// readers out.  `lock()` is the exclusive mode so that code written for a `Spinlock` keeps working unchanged.
pub struct RwSpinlock<T> {
    /// Bit 31 = writer holds it, bit 30 = a writer waits, bits 0..29 = number of readers.
    state: AtomicU32,
    data: UnsafeCell<T>,
}

unsafe impl<T: Send> Sync for RwSpinlock<T> {}
unsafe impl<T: Send> Send for RwSpinlock<T> {}

const RW_WRITER: u32 = 1 << 31;
const RW_WAITING: u32 = 1 << 30;

impl<T> RwSpinlock<T> {
    pub const fn new(value: T) -> Self {
        Self { state: AtomicU32::new(0), data: UnsafeCell::new(value) }
    }

    fn timeout(&self, t0: &mut u64, spins: u32, what: &str) {
        if spins & 0x3fff == 0 {
            let now = crate::arch::cpu::rdtsc();
            if *t0 == 0 {
                *t0 = now;
            } else if now.wrapping_sub(*t0) > LOCK_TIMEOUT {
                debug::dump_cpus("rwlock deadlock");
                panic!("rwlock: {what} deadlock detected on {:p} (state {:#x})", self, self.state.load(Ordering::Relaxed));
            }
        }
    }

    /// Shared access.
    pub fn read(&self) -> RwReadGuard<'_, T> {
        let mut spins = 0u32;
        let mut t0 = 0u64;
        loop {
            let s = self.state.load(Ordering::Relaxed);
            if s & (RW_WRITER | RW_WAITING) == 0
                && self.state.compare_exchange_weak(s, s + 1, Ordering::Acquire, Ordering::Relaxed).is_ok()
            {
                return RwReadGuard { lock: self };
            }
            crate::mm::tlb::poll();
            core::hint::spin_loop();
            spins = spins.wrapping_add(1);
            self.timeout(&mut t0, spins, "read");
        }
    }

    /// Exclusive access.
    pub fn lock(&self) -> RwWriteGuard<'_, T> {
        let mut spins = 0u32;
        let mut t0 = 0u64;
        loop {
            let s = self.state.load(Ordering::Relaxed);
            if s & !RW_WAITING == 0 {
                if self.state.compare_exchange_weak(s, RW_WRITER, Ordering::Acquire, Ordering::Relaxed).is_ok() {
                    return RwWriteGuard { lock: self };
                }
            } else if s & RW_WAITING == 0 {
                let _ = self.state.compare_exchange_weak(s, s | RW_WAITING, Ordering::Relaxed, Ordering::Relaxed);
            }
            crate::mm::tlb::poll();
            core::hint::spin_loop();
            spins = spins.wrapping_add(1);
            self.timeout(&mut t0, spins, "write");
        }
    }
}

pub struct RwReadGuard<'a, T> {
    lock: &'a RwSpinlock<T>,
}

impl<T> Deref for RwReadGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        unsafe { &*self.lock.data.get() }
    }
}

impl<T> Drop for RwReadGuard<'_, T> {
    fn drop(&mut self) {
        self.lock.state.fetch_sub(1, Ordering::Release);
    }
}

pub struct RwWriteGuard<'a, T> {
    lock: &'a RwSpinlock<T>,
}

impl<T> Deref for RwWriteGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        unsafe { &*self.lock.data.get() }
    }
}

impl<T> DerefMut for RwWriteGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        unsafe { &mut *self.lock.data.get() }
    }
}

impl<T> Drop for RwWriteGuard<'_, T> {
    fn drop(&mut self) {
        self.lock.state.store(0, Ordering::Release);
    }
}

/// Debug aids for the stuck-CPU watchdogs.
pub mod debug {
    use crate::arch::acpi::MAX_CPUS;
    use crate::arch::gdt;
    use core::sync::atomic::{AtomicU64, Ordering};

    /// What each CPU is doing in the kernel, written by the CPU itself without any lock:
    /// bits 0..15 last system call number (0xffff = none), bits 16..31 last trap vector, bits 32..63 tid.
    pub static LAST: [super::CacheAligned<AtomicU64>; MAX_CPUS] = [const { super::CacheAligned(AtomicU64::new(0)) }; MAX_CPUS];
    /// TSC at the last kernel entry of each CPU.
    pub static SINCE: [super::CacheAligned<AtomicU64>; MAX_CPUS] = [const { super::CacheAligned(AtomicU64::new(0)) }; MAX_CPUS];
    /// Is the CPU in the kernel without the big lock right now (bkl-free system call or fault)?
    pub static NOBKL: [super::CacheAligned<AtomicU64>; MAX_CPUS] = [const { super::CacheAligned(AtomicU64::new(0)) }; MAX_CPUS];

    /// System calls entered per CPU (progress counter of the stall detector).
    pub static NSYS: [super::CacheAligned<AtomicU64>; MAX_CPUS] = [const { super::CacheAligned(AtomicU64::new(0)) }; MAX_CPUS];

    pub fn enter(syscall: u64, vector: u64, tid: u32) {
        let c = gdt::cpu_id();
        if syscall != 0xffff {
            NSYS[c].store(NSYS[c].load(Ordering::Relaxed).wrapping_add(1), Ordering::Relaxed);
        }
        LAST[c].store(syscall & 0xffff | (vector & 0xffff) << 16 | (tid as u64) << 32, Ordering::Relaxed);
        SINCE[c].store(crate::arch::cpu::rdtsc(), Ordering::Relaxed);
    }


    /// The CPU that is reporting a fatal stall (only it prints; the others halt).
    static PANIC_CPU: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(usize::MAX);

    /// True for the first CPU to call (and for that CPU again, so that the panic handler can follow the watchdog's report).
    pub fn claim_panic() -> bool {
        let me = gdt::cpu_id();
        match PANIC_CPU.compare_exchange(usize::MAX, me, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => true,
            Err(o) => o == me,
        }
    }

    /// NMI snapshot requests and the answers: instruction pointer, stack pointer and the kernel text addresses found on
    /// the top of the stack (a poor man's backtrace; there is no symbol table in the image: resolve with
    /// `scripts/addr2sym.sh <addr>...`).
    pub static NMI_REQ: [core::sync::atomic::AtomicBool; MAX_CPUS] = [const { core::sync::atomic::AtomicBool::new(false) }; MAX_CPUS];
    static SNAP_DONE: [core::sync::atomic::AtomicBool; MAX_CPUS] = [const { core::sync::atomic::AtomicBool::new(false) }; MAX_CPUS];
    static SNAP_RIP: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
    static SNAP_RSP: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
    static SNAP_CS: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
    const SNAP_BT: usize = 12;
    static SNAP_STACK: [[AtomicU64; SNAP_BT]; MAX_CPUS] = [const { [const { AtomicU64::new(0) }; SNAP_BT] }; MAX_CPUS];

    unsafe extern "C" {
        static __text_start: u8;
        static __text_end: u8;
    }

    fn in_text(a: u64) -> bool {
        let (s, e) = (core::ptr::addr_of!(__text_start) as u64, core::ptr::addr_of!(__text_end) as u64);
        a >= s && a < e
    }

    /// Called from the NMI handler (own IST stack, no lock): answer a snapshot request.  True if the NMI was one.
    pub fn nmi_snapshot(rip: u64, rsp: u64, cs: u64) -> bool {
        let c = gdt::cpu_id();
        if !NMI_REQ[c].swap(false, Ordering::AcqRel) {
            return false;
        }
        SNAP_RIP[c].store(rip, Ordering::Relaxed);
        SNAP_RSP[c].store(rsp, Ordering::Relaxed);
        SNAP_CS[c].store(cs, Ordering::Relaxed);
        let mut n = 0;
        if cs & 3 == 0 && rsp >= 0xffff_8000_0000_0000 && rsp & 7 == 0 {
            // Stay inside the page the stack pointer is on: it is mapped.
            let end = (rsp | 0xfff) + 1;
            let mut p = rsp;
            while p < end && n < SNAP_BT {
                let v = unsafe { core::ptr::read_volatile(p as *const u64) };
                if in_text(v) {
                    SNAP_STACK[c][n].store(v, Ordering::Relaxed);
                    n += 1;
                }
                p += 8;
            }
        }
        for i in n..SNAP_BT {
            SNAP_STACK[c][i].store(0, Ordering::Relaxed);
        }
        SNAP_DONE[c].store(true, Ordering::Release);
        true
    }

    /// Interrupt `cpu` with an NMI and print where it was (the owner of a lock that is not coming back).
    pub fn snapshot_cpu(cpu: usize) {
        SNAP_DONE[cpu].store(false, Ordering::Relaxed);
        NMI_REQ[cpu].store(true, Ordering::Release);
        crate::arch::smp::send_nmi(cpu);
        let t0 = crate::arch::cpu::rdtsc();
        while !SNAP_DONE[cpu].load(Ordering::Acquire) {
            core::hint::spin_loop();
            if crate::arch::cpu::rdtsc().wrapping_sub(t0) > 1 << 30 {
                NMI_REQ[cpu].store(false, Ordering::Relaxed);
                crate::println!("bkl: cpu {cpu} did not answer the NMI (interrupts blocked in firmware/SMM, or the CPU is gone)");
                return;
            }
        }
        let rip = SNAP_RIP[cpu].load(Ordering::Relaxed);
        crate::println!(
            "bkl: owner cpu {cpu} NMI snapshot: rip {rip:#x}{} rsp {:#x} cs {:#x}",
            if in_text(rip) { " (kernel text)" } else { "" },
            SNAP_RSP[cpu].load(Ordering::Relaxed),
            SNAP_CS[cpu].load(Ordering::Relaxed)
        );
        for i in 0..SNAP_BT {
            let v = SNAP_STACK[cpu][i].load(Ordering::Relaxed);
            if v == 0 {
                break;
            }
            crate::println!("bkl:   stack text address {v:#x}");
        }
        crate::println!("bkl: kernel text {:#x}..{:#x} (nm -n the kernel ELF to name the addresses)", core::ptr::addr_of!(__text_start) as u64, core::ptr::addr_of!(__text_end) as u64);
    }

    /// Print the state of every CPU: last kernel entry, how long ago, who owns the big lock.
    pub fn dump_cpus(why: &str) {
        let now = crate::arch::cpu::rdtsc();
        crate::println!("--- {why}: cpu dump (me = cpu {}) ---", gdt::cpu_id());
        crate::println!("bkl owner {:?}, releases without holding {} (last at {:?})", super::bkl::owner(),
            super::bkl::BAD_RELEASES.load(Ordering::Relaxed), unsafe { super::bkl::BAD_SITE.load(Ordering::Relaxed).as_ref() });
        for c in 0..crate::arch::smp::online() {
            let l = LAST[c].load(Ordering::Relaxed);
            let since = now.wrapping_sub(SINCE[c].load(Ordering::Relaxed));
            crate::println!(
                "cpu {c}: last syscall {} vector {:#x} tid {} entered {} Mcycles ago, no-bkl section {}, bkl what {:#x}",
                l & 0xffff,
                (l >> 16) & 0xffff,
                l >> 32,
                since >> 20,
                NOBKL[c].load(Ordering::Relaxed),
                super::bkl::WHAT[c].load(Ordering::Relaxed)
            );
        }
    }
}

/// Interior-mutable static for data that is written only during single-threaded
/// boot and read-only (or CPU-owned) afterwards, e.g. the GDT and IDT.
pub struct RacyCell<T>(UnsafeCell<T>);

unsafe impl<T> Sync for RacyCell<T> {}

impl<T> RacyCell<T> {
    pub const fn new(value: T) -> Self {
        Self(UnsafeCell::new(value))
    }

    pub const fn get(&self) -> *mut T {
        self.0.get()
    }
}

/// The big kernel lock (docs/SMP.md, "Phase B log").
///
/// Exactly one CPU at a time executes kernel code: every entry from user mode (system call, exception, interrupt)
/// takes it and the return to user mode releases it, so all kernel data keeps its "single CPU" protection and
/// user code on the other CPUs runs in parallel.  It is a ticket lock (FIFO, so no CPU starves), recursive for
/// the owning CPU (an interrupt taken in kernel mode while the lock is held, as during boot code, must not
/// deadlock on itself), and it is released while a CPU idles.  Waiting happens with interrupts disabled; the
/// waiting loop services TLB shoot-down requests and the halt request so that the lock holder, which may be
/// waiting for those, can always make progress.
pub mod bkl {
    use crate::arch::gdt;
    use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

    const NONE: usize = usize::MAX;
    static NEXT: AtomicU32 = AtomicU32::new(0);
    static SERVING: AtomicU32 = AtomicU32::new(0);
    static OWNER: AtomicUsize = AtomicUsize::new(NONE);
    static DEPTH: AtomicU32 = AtomicU32::new(0);
    /// What each CPU entered the kernel for (system call number or 0x1000 + vector, tid in the high half): shown when
    /// the lock looks stuck.
    pub static WHAT: [core::sync::atomic::AtomicU64; crate::arch::acpi::MAX_CPUS] = [const { core::sync::atomic::AtomicU64::new(0) }; crate::arch::acpi::MAX_CPUS];

    /// Bumped whenever a driver starts a time-limited hardware wait (`drivers::Deadline::after_ms`): proof that the lock
    /// owner is still working through device requests, for the watchdog in `lock`.
    pub static PROGRESS: AtomicU32 = AtomicU32::new(0);

    pub fn note(what: u64) {
        WHAT[gdt::cpu_id()].store(what, Ordering::Relaxed);
        #[cfg(feature = "bklprof")]
        if OWNER.load(Ordering::Relaxed) == gdt::cpu_id() {
            crate::bklprof::set_hold_key(what);
        }
    }

    /// Take the lock (interrupts must be disabled).  Recursive for the owning CPU.
    pub fn lock() {
        let me = gdt::cpu_id();
        if OWNER.load(Ordering::Relaxed) == me {
            DEPTH.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let ticket = NEXT.fetch_add(1, Ordering::AcqRel);
        let t0 = crate::arch::cpu::rdtsc();
        let diag = crate::diag::on();
        let waited = diag && SERVING.load(Ordering::Acquire) != ticket;
        let mut spins = 0u32;
        #[cfg(feature = "bklprof")]
        let mut spin_total = 0u64;
        let (mut t_check, mut seen, mut extended) = (t0, PROGRESS.load(Ordering::Relaxed), 0u32);
        while SERVING.load(Ordering::Acquire) != ticket {
            crate::mm::tlb::poll();
            core::hint::spin_loop();
            spins = spins.wrapping_add(1);
            #[cfg(feature = "bklprof")]
            {
                spin_total += 1;
            }
            if spins & 0xfffff == 0 && crate::arch::cpu::rdtsc().wrapping_sub(t_check) > (1 << 36) {
                // The owner may legitimately sit in a long chain of device waits (a big write to a slow disk, e.g. an
                // emulated one on a loaded host: each request is bounded by its own time-out, `Deadline::after_ms`, but
                // a 4 MiB write is many of them).  Every new bounded wait counts as progress and restarts the clock, at
                // most 16 times (about 6 minutes); a real deadlock (nobody starts a wait) still panics after one period.
                let now = PROGRESS.load(Ordering::Relaxed);
                if now != seen && extended < 16 {
                    seen = now;
                    extended += 1;
                    t_check = crate::arch::cpu::rdtsc();
                    continue;
                }
                watchdog(me);
            }
        }
        if diag {
            let now = crate::arch::cpu::rdtsc();
            crate::diag::BKL_ACQ.fetch_add(1, Ordering::Relaxed);
            if waited {
                crate::diag::BKL_CONTENDED.fetch_add(1, Ordering::Relaxed);
                crate::diag::BKL_WAIT.fetch_add(now.wrapping_sub(t0), Ordering::Relaxed);
            }
            crate::diag::BKL_SINCE.store(now, Ordering::Relaxed);
        }
        OWNER.store(me, Ordering::Relaxed);
        DEPTH.store(1, Ordering::Relaxed);
        #[cfg(feature = "bklprof")]
        crate::bklprof::acquired(me, t0, spin_total);
        // Pairs with `busy()`: a lock-free waker either sees this CPU as the owner, or its data change is visible
        // to everything this CPU reads from now on.
        core::sync::atomic::fence(Ordering::SeqCst);
    }

    /// The wait for the lock timed out: the first CPU to get here reports (the others stay silent and halt, so six
    /// CPUs do not print over each other), asks the owner for a snapshot of where it is (NMI), prints it and panics.
    #[cold]
    fn watchdog(me: usize) -> ! {
        if !super::debug::claim_panic() {
            crate::arch::cpu::halt_forever();
        }
        let owner = OWNER.load(Ordering::Relaxed);
        let last = |c: usize| WHAT[c.min(crate::arch::acpi::MAX_CPUS - 1)].load(Ordering::Relaxed);
        crate::println!("bkl: cpu {me} stuck waiting for the big kernel lock for over {} Mcycles", (1u64 << 36) >> 20);
        crate::println!("bkl: owner cpu {owner:#x} (what {:#x}, 0x1000+vector = interrupt, 0x10fd = usb worker) depth {}", last(owner), DEPTH.load(Ordering::Relaxed));
        super::debug::dump_cpus("bkl stuck");
        crate::println!("{}", crate::diag::hold_text());
        crate::println!("{}", crate::drivers::usb::stats_text());
        if owner < crate::arch::smp::online() && owner != me {
            super::debug::snapshot_cpu(owner);
        }
        panic!("bkl: cpu {me} stuck waiting, owner cpu {owner} (what {:#x}) depth {}", last(owner), DEPTH.load(Ordering::Relaxed));
    }

    /// Is this CPU inside a hardware interrupt handler (vector 0x20..0xfc)?  Waiting loops must not give the lock up there.
    pub fn in_irq() -> bool {
        let w = WHAT[gdt::cpu_id()].load(Ordering::Relaxed);
        w >> 16 == 0 && (0x1020..0x10fd).contains(&(w & 0xffff))
    }

    /// Between two steps of long-running background work (the USB worker): let CPUs that queued for the lock go first.
    /// Never inside a hardware wait: the caller may hold spinlocks other CPUs (the tick included) need, and giving the big
    /// lock away then deadlocks (found in the first ISO test: execve on one CPU inside a USB bulk wait, tick on CPU 0 on the
    /// same spinlock).  So the work itself is cut into steps short enough for the watchdog instead.
    #[track_caller]
    pub fn step_boundary() {
        yield_now();
    }

    /// System sleep: the caller holds the lock and every other CPU is halted.  A CPU that was stopped while it waited for
    /// the lock took a ticket it will never use; forget all outstanding tickets so the lock works when they restart.
    pub fn pm_forget_waiters() {
        NEXT.store(SERVING.load(Ordering::Acquire).wrapping_add(1), Ordering::Release);
    }

    /// Is any CPU inside the big lock right now?  (Used by lock-free wakers, see `task::WaitQueue`.)
    pub fn busy() -> bool {
        core::sync::atomic::fence(Ordering::SeqCst);
        OWNER.load(Ordering::SeqCst) != NONE
    }

    /// The CPU that holds the lock, if any.
    pub fn owner() -> Option<usize> {
        match OWNER.load(Ordering::Relaxed) {
            NONE => None,
            c => Some(c),
        }
    }

    /// Does the calling CPU hold the lock?
    pub fn held() -> bool {
        OWNER.load(Ordering::Relaxed) == gdt::cpu_id()
    }

    /// Releases of a lock the calling CPU did not hold (a bug elsewhere; ignored so that the ticket counters stay
    /// consistent) and where the last one came from.
    pub static BAD_RELEASES: AtomicU32 = AtomicU32::new(0);
    pub static BAD_SITE: core::sync::atomic::AtomicPtr<core::panic::Location<'static>> =
        core::sync::atomic::AtomicPtr::new(core::ptr::null_mut());

    #[track_caller]
    fn release() {
        if OWNER.load(Ordering::Relaxed) != gdt::cpu_id() {
            BAD_RELEASES.fetch_add(1, Ordering::Relaxed);
            BAD_SITE.store(core::panic::Location::caller() as *const _ as *mut _, Ordering::Relaxed);
            return;
        }
        #[cfg(feature = "bklprof")]
        crate::bklprof::released();
        if crate::diag::on() {
            let since = crate::diag::BKL_SINCE.load(Ordering::Relaxed);
            let held = crate::arch::cpu::rdtsc().wrapping_sub(since);
            crate::diag::BKL_HOLD.fetch_add(held, Ordering::Relaxed);
            let what = WHAT[gdt::cpu_id()].load(Ordering::Relaxed);
            let idx = if what >> 16 == 0 && what >= 0x1000 { 512 + ((what - 0x1000) as usize).min(255) } else { ((what & 0xffff) as usize).min(511) };
            crate::diag::HOLD_BY[idx].fetch_add(held, Ordering::Relaxed);
            crate::diag::note_hold(what, held);
        }
        OWNER.store(NONE, Ordering::Relaxed);
        DEPTH.store(0, Ordering::Relaxed);
        SERVING.fetch_add(1, Ordering::Release);
    }

    /// Drop one level of the lock.
    #[track_caller]
    pub fn unlock() {
        debug_assert!(held());
        if DEPTH.load(Ordering::Relaxed) <= 1 {
            release();
        } else {
            DEPTH.fetch_sub(1, Ordering::Relaxed);
        }
    }

    /// Called right before returning to user mode: release the lock completely if this CPU holds it.
    #[unsafe(no_mangle)]
    pub extern "C" fn bkl_leave_user() {
        if held() {
            release();
        }
    }

    /// Let CPUs that are waiting for the lock go first (used by loops that wait for other threads).
    #[track_caller]
    pub fn yield_now() {
        if NEXT.load(Ordering::Relaxed).wrapping_sub(SERVING.load(Ordering::Relaxed)) > 1 {
            let depth = DEPTH.load(Ordering::Relaxed);
            #[cfg(feature = "bklprof")]
            let key = crate::bklprof::hold_key();
            release();
            for _ in 0..50 {
                core::hint::spin_loop();
            }
            #[cfg(feature = "bklprof")]
            crate::bklprof::pend_key(key);
            lock();
            DEPTH.store(depth, Ordering::Relaxed);
        }
    }
}
