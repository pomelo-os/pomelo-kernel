// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! The kernel heap is the x86_64 kernel's `src/mm/heap.rs`, compiled unchanged.  It asks its parent module
//! for `paging::{PAGE_SIZE, phys_to_virt}` and `phys::alloc_contiguous`, and the crate for `sync::Spinlock`.

pub use super::paging;

pub mod phys {
    /// Memory for a heap region, followed by one frame that stays allocated and unused.
    ///
    /// heap.rs keeps one address-ordered free list over all its regions and merges neighbouring free
    /// blocks, but checks every `dealloc` against a single region.  Two regions that happen to be
    /// physically adjacent (two consecutive `alloc_contiguous` calls usually are) therefore let an
    /// allocation span both, and freeing it panics ("pointer outside the kernel heap"); the phase 1
    /// self-test hit exactly that.  The gap frame makes adjacency impossible without touching the shared
    /// file.  The proper fix (merge adjacent regions in `Heap::add_region`) belongs in heap.rs and is
    /// described in docs/arm64.md; it is not applied here because this round must not change x86.
    pub fn alloc_contiguous(count: usize) -> Option<u64> {
        super::super::phys::alloc_contiguous(count.checked_add(1)?)
    }

    /// heap.rs (x86 side, round "heap.zero") asks for memory it does not need zeroed; the arm64 frame allocator hands out the same
    /// frames either way, so this is `alloc_contiguous`.
    pub fn alloc_contiguous_uninit(count: usize) -> Option<u64> {
        alloc_contiguous(count)
    }
}

#[allow(dead_code)]
#[path = "../../../../src/mm/heap.rs"]
pub mod heap;
