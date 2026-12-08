// SPDX-License-Identifier: GPL-2.0-only
//! Kernel heap: address-ordered first-fit free list with coalescing (the idea of the x86_64 kernel's mm/heap.rs without its
//! size-class caches, which cost RAM we do not have).  Blocks are 8-byte granular, free nodes live in the free memory itself,
//! so there is no per-allocation header.  Needs no atomics: the lock is the interrupt mask (sync.rs).
use crate::sync::Spinlock;
use core::alloc::{GlobalAlloc, Layout};
use core::ptr::null_mut;

#[repr(C)]
struct Node {
    size: usize,
    next: *mut Node,
}
const MIN: usize = core::mem::size_of::<Node>(); // 8

/// One contiguous RAM region with its own free list.
struct Arena {
    head: *mut Node,
    start: usize,
    end: usize,
    used: usize,
    peak: usize,
    fails: u32,
}
const ARENA0: Arena = Arena { head: null_mut(), start: 0, end: 0, used: 0, peak: 0, fails: 0 };

/// Region 0 = internal SRAM, region 1 = PSRAM (optional, docs/P4.md section 5).
/// Policy: the global allocator (`alloc::` = every kernel structure, kernel stack, queue, `Box`) serves region 0 ONLY; it never spills into
/// PSRAM, so the kernel keeps working with the PSRAM cache off or the part absent.  Task memory blocks (user stack + arena) may be placed
/// in PSRAM through `alloc_task_block`; `dealloc` finds the owning region by address.
struct Heap {
    a: [Arena; 2],
}

pub struct KernelHeap(Spinlock<Heap>);
// SAFETY: all access goes through the spinlock.
unsafe impl Sync for KernelHeap {}

#[global_allocator]
pub static HEAP: KernelHeap = KernelHeap(Spinlock::new(Heap { a: [ARENA0, ARENA0] }));

#[inline]
fn up(x: usize, a: usize) -> usize {
    (x + a - 1) & !(a - 1)
}

impl Arena {
    unsafe fn insert(&mut self, addr: usize, size: usize) {
        // Address-ordered insert with coalescing on both sides.
        let mut prev: *mut Node = null_mut();
        let mut cur = self.head;
        // SAFETY (whole fn): nodes are valid free blocks inside [start, end) that we own; `addr..addr+size` was handed back by the caller.
        unsafe {
            while !cur.is_null() && (cur as usize) < addr {
                prev = cur;
                cur = (*cur).next;
            }
            let mut node = addr as *mut Node;
            (*node).size = size;
            (*node).next = cur;
            if !cur.is_null() && addr + size == cur as usize {
                (*node).size += (*cur).size;
                (*node).next = (*cur).next;
            }
            if prev.is_null() {
                self.head = node;
            } else if prev as usize + (*prev).size == addr {
                (*prev).size += (*node).size;
                (*prev).next = (*node).next;
                node = prev;
            } else {
                (*prev).next = node;
            }
            let _ = node;
        }
    }

    fn alloc(&mut self, l: Layout) -> *mut u8 {
        let size = up(l.size().max(1), 8);
        let align = l.align().max(8);
        let mut prev: *mut Node = null_mut();
        let mut cur = self.head;
        // SAFETY: walking our own free list under the lock.
        unsafe {
            while !cur.is_null() {
                let cs = cur as usize;
                let ce = cs + (*cur).size;
                let start = up(cs, align);
                if start + size <= ce {
                    let next = (*cur).next;
                    let front = start - cs;
                    let tail = ce - (start + size);
                    // unlink cur, then re-link the (valid, >= MIN) remainders in order
                    if prev.is_null() { self.head = next } else { (*prev).next = next }
                    if front != 0 {
                        self.insert(cs, front);
                    }
                    if tail != 0 {
                        self.insert(start + size, tail);
                    }
                    self.used += size;
                    if self.used > self.peak {
                        self.peak = self.used;
                    }
                    return start as *mut u8;
                }
                prev = cur;
                cur = (*cur).next;
            }
        }
        self.fails += 1;
        null_mut()
    }
}

impl KernelHeap {
    /// Hand the SRAM region to the allocator.
    ///
    /// # Safety
    /// `[start, end)` is unused RAM, 8-byte aligned, and is never touched by anything else.
    pub unsafe fn init(&self, start: usize, end: usize) {
        let mut h = self.0.lock();
        let a = &mut h.a[0];
        a.start = start;
        a.end = end;
        // SAFETY: caller contract.
        unsafe { a.insert(start, end - start) };
    }
    /// Hand a PSRAM region to the allocator as the second arena (task blocks only, see `Heap`).
    ///
    /// # Safety
    /// As `init`; the memory must be accessible (mapped, cache set up) before this call.
    pub unsafe fn add_psram(&self, start: usize, end: usize) {
        let mut h = self.0.lock();
        let a = &mut h.a[1];
        a.start = start;
        a.end = end;
        // SAFETY: caller contract.
        unsafe { a.insert(start, end - start) };
    }
    /// (used, peak, total, failed allocations) of the SRAM arena (the kernel heap).
    pub fn stats(&self) -> (usize, usize, usize, u32) {
        let h = self.0.lock();
        let a = &h.a[0];
        (a.used, a.peak, a.end - a.start, a.fails)
    }
    /// Same for the PSRAM arena; None if there is none.
    pub fn psram_stats(&self) -> Option<(usize, usize, usize, u32)> {
        let h = self.0.lock();
        let a = &h.a[1];
        (a.end != 0).then(|| (a.used, a.peak, a.end - a.start, a.fails))
    }
    pub fn free_bytes(&self) -> usize {
        let h = self.0.lock();
        (h.a[0].end - h.a[0].start) - h.a[0].used
    }
    /// Which arena owns `addr`: 0 = SRAM, 1 = PSRAM, None = neither.
    pub fn region_of(&self, addr: usize) -> Option<usize> {
        let h = self.0.lock();
        (0..2).find(|&i| h.a[i].end != 0 && addr >= h.a[i].start && addr < h.a[i].end)
    }
    /// Zeroed block for a task (stack + arena).  PSRAM first when `prefer_psram` and an arena exists and has room, else SRAM.
    /// The caller frees it with `dealloc` (any layout-matching call; the region is found by address).
    pub fn alloc_task_block(&self, l: Layout, prefer_psram: bool) -> *mut u8 {
        let mut h = self.0.lock();
        let mut p = null_mut();
        if prefer_psram && h.a[1].end != 0 {
            p = h.a[1].alloc(l);
        }
        if p.is_null() {
            p = h.a[0].alloc(l);
        }
        if !p.is_null() {
            // SAFETY: fresh block of at least l.size() bytes.
            unsafe { core::ptr::write_bytes(p, 0, l.size()) };
        }
        p
    }
}

// SAFETY: standard allocator contract: returned blocks are disjoint, aligned, and owned until dealloc.
unsafe impl GlobalAlloc for KernelHeap {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        self.0.lock().a[0].alloc(l)
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        let size = up(l.size().max(1), 8);
        let mut h = self.0.lock();
        let i = if h.a[1].end != 0 && (p as usize) >= h.a[1].start && (p as usize) < h.a[1].end { 1 } else { 0 };
        h.a[i].used -= size;
        // SAFETY: p came from alloc with this layout.
        unsafe { h.a[i].insert(p as usize, size) };
    }
}
