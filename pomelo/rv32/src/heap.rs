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

struct Heap {
    head: *mut Node,
    start: usize,
    end: usize,
    used: usize,
    peak: usize,
    fails: u32,
}

pub struct KernelHeap(Spinlock<Heap>);
// SAFETY: all access goes through the spinlock.
unsafe impl Sync for KernelHeap {}

#[global_allocator]
pub static HEAP: KernelHeap = KernelHeap(Spinlock::new(Heap { head: null_mut(), start: 0, end: 0, used: 0, peak: 0, fails: 0 }));

#[inline]
fn up(x: usize, a: usize) -> usize {
    (x + a - 1) & !(a - 1)
}

impl Heap {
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
}

impl KernelHeap {
    /// Hand the region to the allocator.
    ///
    /// # Safety
    /// `[start, end)` is unused RAM, 8-byte aligned, and is never touched by anything else.
    pub unsafe fn init(&self, start: usize, end: usize) {
        let mut h = self.0.lock();
        h.start = start;
        h.end = end;
        // SAFETY: caller contract.
        unsafe { h.insert(start, end - start) };
    }
    /// (used, peak, total, failed allocations)
    pub fn stats(&self) -> (usize, usize, usize, u32) {
        let h = self.0.lock();
        (h.used, h.peak, h.end - h.start, h.fails)
    }
    pub fn free_bytes(&self) -> usize {
        let h = self.0.lock();
        (h.end - h.start) - h.used
    }
}

// SAFETY: standard allocator contract: returned blocks are disjoint, aligned, and owned until dealloc.
unsafe impl GlobalAlloc for KernelHeap {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let size = up(l.size().max(1), 8);
        let align = l.align().max(8);
        let mut h = self.0.lock();
        let mut prev: *mut Node = null_mut();
        let mut cur = h.head;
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
                    if prev.is_null() { h.head = next } else { (*prev).next = next }
                    if front != 0 {
                        h.insert(cs, front);
                    }
                    if tail != 0 {
                        h.insert(start + size, tail);
                    }
                    h.used += size;
                    if h.used > h.peak {
                        h.peak = h.used;
                    }
                    return start as *mut u8;
                }
                prev = cur;
                cur = (*cur).next;
            }
        }
        h.fails += 1;
        null_mut()
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        let size = up(l.size().max(1), 8);
        let mut h = self.0.lock();
        h.used -= size;
        // SAFETY: p came from alloc with this layout.
        unsafe { h.insert(p as usize, size) };
    }
}
