// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Kernel heap: an address-ordered first-fit free list with coalescing.
//!
//! Simple and auditable rather than fast.  In front of the list sit size-class
//! caches for small blocks (`SMALL_MAX` bytes or less, 16-byte alignment): freeing
//! and allocating them is O(1), where the list walk costs time proportional to the
//! number of free blocks and made every file-system operation slower the more
//! small objects were alive.  Cached blocks stay allocated as far as the list is
//! concerned (never coalesced) and are not counted by [`used`].  Invariant: every block address and size is a multiple
//! of `MIN_BLOCK`, so any remainder after a split is itself a valid block.

use super::paging::{PAGE_SIZE, phys_to_virt};
use super::phys;
use crate::sync::Spinlock;
use core::alloc::{GlobalAlloc, Layout};
use core::ptr::null_mut;

const MIN_BLOCK: usize = 16;

/// Medium blocks (above `SMALL_MAX`, up to `MEDIUM_MAX` = 4 KiB) are served from per-class caches too.  Without them every
/// request walked the address-ordered free list (about 1500 entries after a file-system benchmark): 3.6 of the 4.3 s of
/// a 20000-page random overwrite went into the list walk (the file system engine allocates 2-4 KiB vectors for every
/// B-tree node it touches).  Classes grow by a quarter per step (at most 25 % rounding waste; 4096 is a class of its own).
/// Bigger blocks stay on the list on purpose: with caches up to 32 or 256 KiB the 1 MiB write buffers of write-back moved
/// around in memory and sequential writes got 8-13 % slower (measured).  Cached blocks are never coalesced, except that
/// a failed list allocation after the heap could not grow first gives all medium caches back to the free list.
const MEDIUM_MAX: usize = 4096;
const MCLASSES: usize = 12;
const MEDIUM_SIZES: [usize; MCLASSES] = {
    let mut t = [0usize; MCLASSES];
    let mut i = 0;
    let mut p = 512;
    while p < MEDIUM_MAX {
        let mut k = 1;
        while k <= 4 {
            t[i] = p + k * p / 4;
            i += 1;
            k += 1;
        }
        p *= 2;
    }
    t
};
/// Bytes carved into medium blocks when a class cache runs dry.
const MREFILL: usize = 64 * 1024;

fn medium_class(size: usize) -> Option<usize> {
    if size <= 512 || size > MEDIUM_MAX {
        return None;
    }
    // First class that is at least `size` (table is sorted).
    let (mut lo, mut hi) = (0, MCLASSES);
    while lo < hi {
        let mid = (lo + hi) / 2;
        if MEDIUM_SIZES[mid] >= size {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    Some(lo)
}


#[repr(C)]
struct FreeBlock {
    size: usize,
    next: *mut FreeBlock,
}

/// Largest block served from a size-class cache.
const SMALL_MAX: usize = 512;
const CLASSES: usize = SMALL_MAX / MIN_BLOCK;
/// Bytes carved into one class's blocks when its cache runs dry.
const REFILL: usize = 4096;

struct Heap {
    head: *mut FreeBlock,
    /// Address ranges owned by the heap: the boot region first, then regions added by `grow`.
    regions: [(usize, usize); MAX_REGIONS],
    nregions: usize,
    /// Frames taken from the frame allocator after boot (never given back).
    grown_frames: usize,
    /// Bytes taken from the list (includes blocks sitting in the caches).
    used: usize,
    /// Per-class stacks of free small blocks (class = size / MIN_BLOCK - 1).
    cache: [*mut FreeBlock; CLASSES],
    /// Bytes currently sitting in the caches.
    cached: usize,
    /// Per-class stacks of free medium blocks (see `MEDIUM_SIZES`).
    mcache: [*mut FreeBlock; MCLASSES],
}

unsafe impl Send for Heap {}

/// The heap is not fixed in size: when the free list cannot serve a request it takes more frames from the frame
/// allocator, in chunks of at least `GROW_MIN` bytes, as separate regions (at most `MAX_REGIONS`).
const MAX_REGIONS: usize = 64;
const GROW_MIN: usize = 1 << 20;

static HEAP: Spinlock<Heap> = Spinlock::new(Heap {
    head: null_mut(),
    regions: [(0, 0); MAX_REGIONS],
    nregions: 0,
    grown_frames: 0,
    used: 0,
    cache: [null_mut(); CLASSES],
    cached: 0,
    mcache: [null_mut(); MCLASSES],
});

const fn align_up(v: usize, align: usize) -> usize {
    (v + align - 1) & !(align - 1)
}

fn block_layout(layout: Layout) -> Option<(usize, usize)> {
    let size = layout.size().max(MIN_BLOCK).checked_add(MIN_BLOCK - 1)? & !(MIN_BLOCK - 1);
    Some((size, layout.align().max(MIN_BLOCK)))
}

impl Heap {
    fn contains(&self, addr: usize, size: usize) -> bool {
        self.regions[..self.nregions].iter().any(|&(s, e)| addr >= s && addr + size <= e)
    }

    /// Add `size` bytes at `start` to the free list (address-ordered, coalescing with neighbours).
    unsafe fn add_region(&mut self, start: usize, size: usize) {
        // The free list coalesces blocks across region boundaries, so one allocation can span two regions
        // that touch.  Keep touching regions as ONE range, or `contains` would reject a pointer to such an
        // allocation when it is freed.
        let (mut lo, mut hi) = (start, start + size);
        loop {
            let mut merged = false;
            for i in 0..self.nregions {
                let (rs, re) = self.regions[i];
                if re == lo || hi == rs {
                    lo = lo.min(rs);
                    hi = hi.max(re);
                    self.nregions -= 1;
                    self.regions[i] = self.regions[self.nregions];
                    merged = true;
                    break;
                }
            }
            if !merged {
                break;
            }
        }
        self.regions[self.nregions] = (lo, hi);
        self.nregions += 1;
        self.used += size; // dealloc_list subtracts it again
        unsafe { self.dealloc_list_raw(start as *mut u8, size) };
    }

    /// Take more memory from the frame allocator so that a request of `size` bytes aligned to `align` can fit.
    fn grow(&mut self, size: usize, align: usize) -> bool {
        if self.nregions >= MAX_REGIONS {
            return false;
        }
        let need = align_up(size + align.max(MIN_BLOCK), PAGE_SIZE as usize);
        for bytes in [need.max(GROW_MIN), need] {
            if let Some(pa) = phys::alloc_contiguous_uninit(bytes / PAGE_SIZE as usize) {
                self.grown_frames += bytes / PAGE_SIZE as usize;
                unsafe { self.add_region(phys_to_virt(pa) as usize, bytes) };
                return true;
            }
            if bytes == need {
                break;
            }
        }
        false
    }

    unsafe fn alloc(&mut self, layout: Layout) -> *mut u8 {
        if let Some((size, align)) = block_layout(layout)
            && size <= SMALL_MAX
            && align == MIN_BLOCK
        {
            let class = size / MIN_BLOCK - 1;
            unsafe {
                let head = self.cache[class];
                if !head.is_null() {
                    self.cache[class] = (*head).next;
                    self.cached -= size;
                    return head as *mut u8;
                }
                // Refill: carve a chunk from the list, hand out its first block.
                let chunk = self.alloc_list(Layout::from_size_align_unchecked(REFILL, MIN_BLOCK));
                if chunk.is_null() {
                    return self.alloc_list(layout);
                }
                let count = REFILL / size;
                for i in (1..count).rev() {
                    let b = chunk.add(i * size) as *mut FreeBlock;
                    (*b).next = self.cache[class];
                    self.cache[class] = b;
                }
                self.cached += (count - 1) * size;
                // The chunk size is not a multiple of `size`: keep the tail as one
                // smaller cached block rather than losing it.
                let rem = REFILL - count * size;
                if rem >= MIN_BLOCK {
                    let b = chunk.add(count * size) as *mut FreeBlock;
                    let rc = rem / MIN_BLOCK - 1;
                    (*b).next = self.cache[rc];
                    self.cache[rc] = b;
                    self.cached += rem;
                }
                return chunk;
            }
        }
        if let Some((size, align)) = block_layout(layout)
            && align == MIN_BLOCK
            && let Some(class) = medium_class(size)
        {
            let csize = MEDIUM_SIZES[class];
            unsafe {
                let head = self.mcache[class];
                if !head.is_null() {
                    self.mcache[class] = (*head).next;
                    self.cached -= csize;
                    return head as *mut u8;
                }
                let count = (MREFILL / csize).max(1);
                let chunk = self.alloc_list(Layout::from_size_align_unchecked(count * csize, MIN_BLOCK));
                if chunk.is_null() {
                    return self.alloc_list(Layout::from_size_align_unchecked(csize, MIN_BLOCK));
                }
                for i in (1..count).rev() {
                    let b = chunk.add(i * csize) as *mut FreeBlock;
                    (*b).next = self.mcache[class];
                    self.mcache[class] = b;
                }
                self.cached += (count - 1) * csize;
                return chunk;
            }
        }
        unsafe { self.alloc_list(layout) }
    }

    /// Give every cached medium block back to the free list (coalescing it with its neighbours).
    unsafe fn drain_medium(&mut self) {
        for class in 0..MCLASSES {
            let csize = MEDIUM_SIZES[class];
            let mut b = self.mcache[class];
            self.mcache[class] = null_mut();
            while !b.is_null() {
                unsafe {
                    let next = (*b).next;
                    self.cached -= csize;
                    self.dealloc_list_raw(b as *mut u8, csize);
                    b = next;
                }
            }
        }
    }

    unsafe fn dealloc(&mut self, ptr: *mut u8, layout: Layout) {
        if let Some((size, align)) = block_layout(layout)
            && size <= SMALL_MAX
            && align == MIN_BLOCK
        {
            let addr = ptr as usize;
            assert!(
                self.contains(addr, size) && addr % MIN_BLOCK == 0,
                "dealloc: pointer {addr:#x} outside the kernel heap"
            );
            let class = size / MIN_BLOCK - 1;
            let b = ptr as *mut FreeBlock;
            unsafe {
                (*b).next = self.cache[class];
            }
            self.cache[class] = b;
            self.cached += size;
            return;
        }
        if let Some((size, align)) = block_layout(layout)
            && align == MIN_BLOCK
            && let Some(class) = medium_class(size)
        {
            let addr = ptr as usize;
            let csize = MEDIUM_SIZES[class];
            assert!(self.contains(addr, csize) && addr % MIN_BLOCK == 0, "dealloc: pointer {addr:#x} outside the kernel heap");
            let b = ptr as *mut FreeBlock;
            unsafe {
                (*b).next = self.mcache[class];
            }
            self.mcache[class] = b;
            self.cached += csize;
            return;
        }
        unsafe { self.dealloc_list(ptr, layout) }
    }

    unsafe fn alloc_list(&mut self, layout: Layout) -> *mut u8 {
        let p = unsafe { self.alloc_list_once(layout) };
        if !p.is_null() {
            return p;
        }
        let Some((size, align)) = block_layout(layout) else { return null_mut() };
        if self.grow(size, align) {
            return unsafe { self.alloc_list_once(layout) };
        }
        // Out of frames: memory parked in the medium caches may be what is missing (rare, and slow: every block
        // is coalesced back into the list).
        if self.mcache.iter().any(|b| !b.is_null()) {
            unsafe { self.drain_medium() };
            return unsafe { self.alloc_list_once(layout) };
        }
        null_mut()
    }

    unsafe fn alloc_list_once(&mut self, layout: Layout) -> *mut u8 {
        let Some((size, align)) = block_layout(layout) else { return null_mut() };
        unsafe { self.alloc_list_walk(layout, size, align) }
    }

    unsafe fn alloc_list_walk(&mut self, _layout: Layout, size: usize, align: usize) -> *mut u8 {
        unsafe {
            let mut prev: *mut *mut FreeBlock = &mut self.head;
            let mut cur = self.head;
            while !cur.is_null() {
                let base = cur as usize;
                let block_end = base + (*cur).size;
                let start = align_up(base, align);
                if let Some(alloc_end) = start.checked_add(size)
                    && alloc_end <= block_end
                {
                    let next = (*cur).next;
                    let mut tail = next;
                    if block_end > alloc_end {
                        let back = alloc_end as *mut FreeBlock;
                        (*back).size = block_end - alloc_end;
                        (*back).next = next;
                        tail = back;
                    }
                    if start > base {
                        // Keep the leading fragment as a (smaller) free block.
                        (*cur).size = start - base;
                        (*cur).next = tail;
                    } else {
                        *prev = tail;
                    }
                    self.used += size;
                    return start as *mut u8;
                }
                prev = &mut (*cur).next;
                cur = (*cur).next;
            }
        }
        null_mut()
    }

    unsafe fn dealloc_list(&mut self, ptr: *mut u8, layout: Layout) {
        let (size, _) = block_layout(layout).expect("dealloc: invalid layout");
        let addr = ptr as usize;
        assert!(
            self.contains(addr, size) && addr % MIN_BLOCK == 0,
            "dealloc: pointer {addr:#x} outside the kernel heap"
        );
        unsafe { self.dealloc_list_raw(ptr, size) }
    }

    unsafe fn dealloc_list_raw(&mut self, ptr: *mut u8, size: usize) {
        let addr = ptr as usize;
        unsafe {
            // Find the neighbours in address order.
            let mut prev: *mut FreeBlock = null_mut();
            let mut cur = self.head;
            while !cur.is_null() && (cur as usize) < addr {
                prev = cur;
                cur = (*cur).next;
            }
            assert!(
                (prev.is_null() || prev as usize + (*prev).size <= addr)
                    && (cur.is_null() || addr + size <= cur as usize),
                "dealloc: double free or overlapping free at {addr:#x}"
            );
            let block = addr as *mut FreeBlock;
            (*block).size = size;
            (*block).next = cur;
            if prev.is_null() {
                self.head = block;
            } else {
                (*prev).next = block;
            }
            // Coalesce with the following block, then with the preceding one.
            if !cur.is_null() && addr + size == cur as usize {
                (*block).size += (*cur).size;
                (*block).next = (*cur).next;
            }
            if !prev.is_null() && prev as usize + (*prev).size == addr {
                (*prev).size += (*block).size;
                (*prev).next = (*block).next;
            }
        }
        self.used -= size;
    }
}

struct KernelAllocator;

unsafe impl GlobalAlloc for KernelAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { HEAP.lock().alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { HEAP.lock().dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: KernelAllocator = KernelAllocator;

/// Reserve `size` bytes (a multiple of the page size) and hand them to the allocator.
pub fn init(size: usize, zero: bool) {
    assert!(size % PAGE_SIZE as usize == 0);
    let pa = phys::alloc_contiguous_uninit(size / PAGE_SIZE as usize).expect("no memory for the kernel heap");
    let start = phys_to_virt(pa) as usize;
    if zero {
        // `heap.zero=1`: the old behaviour (the allocator itself never needs zeroed memory).
        unsafe { core::ptr::write_bytes(start as *mut u8, 0, size) };
    }
    let mut heap = HEAP.lock();
    unsafe { heap.add_region(start, size) };
}

/// Frames the heap has taken from the frame allocator since boot (they are in use, not leaked).
pub fn grown_frames() -> usize {
    HEAP.lock().grown_frames
}

/// Bytes currently allocated from the kernel heap.
pub fn used() -> usize {
    let h = HEAP.lock();
    h.used - h.cached
}
