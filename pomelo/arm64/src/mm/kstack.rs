// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Kernel stacks with guard pages.
//!
//! Every kernel stack (task stacks, secondary CPU stacks; the boot CPU's stack in .bss.early is laid out the same way by
//! boot.S) is a 64 KiB aligned *slot* of the stack region at `REGION`: the lower 32 KiB are never mapped (the guard), the upper
//! 32 KiB are eight frames taken one by one from the frame allocator (no physically contiguous allocation any more).  A stack that
//! grows into the guard takes a translation fault.  The exception vector of boot.S (`ventry_el1`) cannot push a frame on a stack
//! that has no memory left, so it tests the stack pointer before it touches it: `(sp - 288)` in the lower half of its slot means
//! overflow, and the handler runs on a small per-CPU emergency stack (`OVERFLOW_STACKS`) and ends in `kstack_overflow`:
//! a message with the CPU, task name, pid and tid, then PSCI SYSTEM_OFF.  (EL0 exceptions always arrive on an empty stack and
//! are not tested.)
//!
//! Up to `CACHE` (8) freed stacks stay mapped for the next task (cleared again on reuse); the rest are unmapped.
//! Freed slots keep their page tables and go on a free list; the pages are unmapped and invalidated in every CPU's TLB
//! (`tlbi vaale1is`) before the frames are returned, so a dangling pointer into a dead stack faults (not for the few cached ones).

use super::{paging, phys};
use crate::platform::MAX_CPUS;
use crate::sync::Spinlock;
use core::sync::atomic::{AtomicU64, Ordering};

pub const STACK_PAGES: usize = 8;
/// Slot size; the usable stack is the upper half.  boot.S uses the same constants.
pub const SLOT: u64 = 64 << 10;
pub const STACK_BYTES: u64 = STACK_PAGES as u64 * 4096;
/// 0xffff_5000_0000_0000: L0 entry 160, above the direct map (at most 64 TiB slid + RAM) and below the kernel image window.
pub const REGION: u64 = 0xffff_5000_0000_0000;
const REGION_SLOTS: u64 = 1 << 24; // 1 TiB

/// Stacks kept mapped (with their frames) for the next fork: unmapping, a TLB shoot-down and eight frame frees per task exit cost more
/// than 10 % of fork+exit+wait; a cached stack is only cleared again.  Bounded, so the memory it holds is (CACHE * 32 KiB) at most.
const CACHE: usize = 8;

struct Slots {
    cache: [u64; CACHE],
    ncache: usize,
    next: u64,
    free: [u32; 4096],
    nfree: usize,
}

static SLOTS: Spinlock<Slots> = Spinlock::new(Slots { cache: [0; CACHE], ncache: 0, next: 0, free: [0; 4096], nfree: 0 });
pub static STACKS_LIVE: AtomicU64 = AtomicU64::new(0);
pub static OVERFLOWS: AtomicU64 = AtomicU64::new(0);

/// The emergency stacks boot.S switches to when it finds the kernel stack pointer in a guard (16 KiB per CPU).
#[repr(C, align(4096))]
pub struct EmergencyStacks(pub [[u8; 16384]; MAX_CPUS]);
#[unsafe(no_mangle)]
pub static OVERFLOW_STACKS: crate::sync::RacyCell<EmergencyStacks> = crate::sync::RacyCell::new(EmergencyStacks([[0; 16384]; MAX_CPUS]));

pub fn in_region(va: u64) -> bool {
    va >= REGION && va < REGION + REGION_SLOTS * SLOT
}

unsafe extern "C" {
    static __boot_stack: u8;
}

/// True if `va` lies in the unmapped lower half of a stack slot (task and secondary CPU stacks, or the boot CPU's stack in the image).
pub fn is_guard(va: u64) -> bool {
    let boot = &raw const __boot_stack as u64;
    (in_region(va) && (va & (SLOT - 1)) < SLOT - STACK_BYTES) || (va >= boot && va < boot + (SLOT - STACK_BYTES))
}

/// A new stack: returns its top (virtual address, 64 KiB aligned: the first byte after the stack) or None when memory (beyond
/// the kernel's reserve, as for the old contiguous allocation) or address space is short.
pub fn alloc(pages: usize) -> Option<u64> {
    debug_assert!(pages <= STACK_PAGES);
    if pages == STACK_PAGES {
        let hit = {
            let mut s = SLOTS.lock();
            if s.ncache > 0 {
                s.ncache -= 1;
                Some(s.cache[s.ncache])
            } else {
                None
            }
        };
        if let Some(top) = hit {
            // frames are zeroed when handed out, stacks too
            unsafe { core::ptr::write_bytes((top - STACK_BYTES) as *mut u8, 0, STACK_BYTES as usize) };
            STACKS_LIVE.fetch_add(1, Ordering::Relaxed);
            return Some(top);
        }
    }
    let mut pas = [0u64; STACK_PAGES];
    for i in 0..pages {
        match phys::alloc_frame_user() {
            Some(pa) => pas[i] = pa,
            None => {
                pas[..i].iter().for_each(|&pa| phys::free_frame(pa));
                return None;
            }
        }
    }
    let mut s = SLOTS.lock();
    let idx = if s.nfree > 0 {
        s.nfree -= 1;
        s.free[s.nfree] as u64
    } else if s.next < REGION_SLOTS {
        s.next += 1;
        s.next - 1
    } else {
        drop(s);
        pas[..pages].iter().for_each(|&pa| phys::free_frame(pa));
        return None;
    };
    let top = REGION + (idx + 1) * SLOT;
    let base = top - pages as u64 * 4096;
    if paging::map_pages_rw(base, &pas[..pages]).is_err() {
        drop(s);
        pas[..pages].iter().for_each(|&pa| phys::free_frame(pa));
        return None;
    }
    drop(s);
    STACKS_LIVE.fetch_add(1, Ordering::Relaxed);
    Some(top)
}

/// Give a stack back (`top` as returned by `alloc`).  Safe to call from `finish_switch` (scheduler lock held, IRQs off).
pub fn free(top: u64, pages: usize) {
    if pages == STACK_PAGES {
        let mut s = SLOTS.lock();
        if s.ncache < CACHE {
            let n = s.ncache;
            s.cache[n] = top;
            s.ncache += 1;
            STACKS_LIVE.fetch_sub(1, Ordering::Relaxed);
            return;
        }
    }
    let base = top - pages as u64 * 4096;
    let mut pas = [0u64; STACK_PAGES];
    {
        let mut s = SLOTS.lock();
        paging::unmap_pages(base, &mut pas[..pages]);
        let idx = (top - REGION) / SLOT - 1;
        if s.nfree < s.free.len() {
            let n = s.nfree;
            s.free[n] = idx as u32;
            s.nfree += 1;
        }
    }
    for &pa in &pas[..pages] {
        if pa != 0 {
            phys::free_frame(pa);
        }
    }
    STACKS_LIVE.fetch_sub(1, Ordering::Relaxed);
}

/// `task "name" pid P tid T` of the running task (for a panic: the lock of the name may be held by the code that failed).
pub fn who() -> alloc::string::String {
    if crate::sched::have_current() {
        let me = crate::sched::cur();
        unsafe { me.proc.comm.force_unlock() };
        alloc::format!("task \"{}\" pid {} tid {}", me.name(), me.proc.pid, me.tid)
    } else {
        alloc::string::String::from("task \"(none)\" pid 0 tid 0")
    }
}

/// A load or store through a pointer (the stack pointer itself is fine) hit a guard page.  Like `kstack_overflow`, on any CPU: report
/// and power off (the generic panic handler would only park a CPU other than 0).
pub fn guard_hit(far: u64, elr: u64) -> ! {
    OVERFLOWS.fetch_add(1, Ordering::Relaxed);
    crate::cpu::irq_disable();
    unsafe { crate::console::force_unlock() };
    crate::println!("arm64: PANIC on cpu {}: kernel stack overflow: {} accessed its stack guard page at {:#x} (ELR {:#x})", crate::cpu::cpu_id(), who(), far, elr);
    crate::println!("arm64: phase 1 FAILED (panic: kernel stack overflow)");
    if crate::console::ready() {
        crate::psci::system_off()
    }
    crate::cpu::park()
}

/// Called by boot.S on the emergency stack: the kernel stack pointer `sp` was in a guard (or too close to the end of the stack to
/// push an exception frame).  Never returns.
#[unsafe(no_mangle)]
extern "C" fn kstack_overflow(sp: u64, esr: u64, far: u64, elr: u64, mut fp: u64) -> ! {
    OVERFLOWS.fetch_add(1, Ordering::Relaxed);
    crate::cpu::irq_disable();
    // The console, and the lock of the name, may be held by the code that overflowed.
    unsafe { crate::console::force_unlock() };
    crate::println!(
        "arm64: PANIC on cpu {}: kernel stack overflow: {} (sp {:#x} left its stack, ESR {:#x} FAR {:#x} ELR {:#x})",
        crate::cpu::cpu_id(), who(), sp, esr, far, elr
    );
    // Frame-pointer backtrace of the overflowing context (x29 was not touched by the vector).
    let slot = sp & !(SLOT - 1);
    for _ in 0..12 {
        // only frames inside the stack the overflowing context was on (its upper half)
        if fp < slot + (SLOT - STACK_BYTES) || fp >= slot + SLOT || fp & 15 != 0 {
            break;
        }
        let (next, ret) = unsafe { (*(fp as *const u64), *((fp + 8) as *const u64)) };
        crate::println!("arm64:   backtrace: {:#x}", ret);
        if next <= fp {
            break;
        }
        fp = next;
    }
    crate::println!("arm64: phase 1 FAILED (panic: kernel stack overflow)");
    if crate::console::ready() {
        crate::psci::system_off()
    }
    crate::cpu::park()
}

// ---------------------------------------------------------------------------------------------------------------
// Test hook (off by default): the boot argument `arm64.test_kstack` creates /proc/kstack_test (mode 0200, root); writing "recurse"
// or "array" to it overflows the writer's kernel stack on purpose, `arm64.test_kstack=boot` does it on the boot CPU's stack right
// after the self-test.  The expected result is the "kernel stack overflow" panic and a power off, nothing else.
// ---------------------------------------------------------------------------------------------------------------

static TEST_HOOK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

pub fn set_test_hook(on: bool) {
    TEST_HOOK.store(on, Ordering::Relaxed);
}

pub fn test_hook() -> bool {
    TEST_HOOK.load(Ordering::Relaxed)
}

/// Unbounded recursion with a real frame (a few hundred bytes) per level.
#[inline(never)]
fn burn(depth: u64) -> u64 {
    let mut pad = [0u8; 400];
    for (i, b) in pad.iter_mut().enumerate() {
        *b = (i as u64 ^ depth) as u8;
    }
    let x = core::hint::black_box(&pad)[(depth % 400) as usize] as u64;
    x + burn(depth + 1) + core::hint::black_box(1)
}

/// One frame larger than the guard's neighbour: the compiler's stack probes (or the first store) must still hit the guard.
#[inline(never)]
fn big_frame(n: usize) -> u64 {
    let mut pad = [0u8; 40000];
    pad[n % 40000] = 1;
    let s = core::hint::black_box(&pad).iter().map(|&b| b as u64).sum::<u64>();
    s + core::hint::black_box(0)
}

pub fn test_overflow(mode: &[u8]) {
    if !test_hook() {
        return;
    }
    crate::println!("arm64: kstack test hook: overflowing the kernel stack of cpu {} on purpose ({})", crate::cpu::cpu_id(), core::str::from_utf8(mode).unwrap_or("?"));
    let r = if mode.starts_with(b"array") {
        big_frame(core::hint::black_box(7))
    } else if mode.starts_with(b"ptr") {
        // The stack pointer stays on its stack; a pointer (here: into the guard just below it) runs off the end.
        let sp: u64;
        unsafe { core::arch::asm!("mov {}, sp", out(reg) sp) };
        let guard = (sp & !(SLOT - 1)) + 0x1000;
        unsafe { core::ptr::write_volatile(guard as *mut u8, 1) };
        0
    } else {
        burn(core::hint::black_box(0))
    };
    crate::println!("arm64: kstack test hook: returned {} (no overflow?)", r);
}

pub fn proc_node() -> alloc::sync::Arc<crate::fs::Inode> {
    crate::fs::Inode::new_ctl(0o200, || b"write recurse or array to overflow this task's kernel stack (test hook)\n".to_vec(), |buf| {
        let mode: alloc::vec::Vec<u8> = buf.iter().copied().take_while(|b| b.is_ascii_alphabetic()).collect();
        test_overflow(&mode);
        Ok(())
    })
}
