// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Physical frame allocator of the aarch64 port.
//!
//! Same design and the same guarantees as the x86_64 kernel's `src/mm/phys.rs` (a bitmap, one bit per 4 KiB
//! frame, set = free; frames are zeroed before they are handed out; a double free or a free outside the
//! managed range panics; the default state of a frame is "reserved").  That file itself is not shared
//! yet because it takes its input as E820 regions and reaches into x86 modules (per-CPU caches through the
//! GDT, the ACPI CPU count); see docs/arm64.md.  The function names and signatures match so that
//! `src/mm/heap.rs` builds against either.

use super::paging::{PAGE_SIZE, phys_to_virt};
use crate::platform::Region;
use crate::sync::Spinlock;

/// Upper bound of physical memory managed by the bitmap (RAM above it is ignored).
pub const MAX_PHYS: u64 = 64 << 30;
const MAX_FRAMES: usize = (MAX_PHYS / PAGE_SIZE) as usize;
const WORDS: usize = MAX_FRAMES / 64;

struct Bitmap {
    bits: [u64; WORDS],
    /// Lowest word that might contain a free frame.
    hint: usize,
    /// One past the highest word containing usable RAM.
    limit: usize,
    free: usize,
    total: usize,
}

// All-zero initial state keeps the 2 MiB bitmap in .bss.
static FRAMES: Spinlock<Bitmap> = Spinlock::new(Bitmap { bits: [0; WORDS], hint: 0, limit: 0, free: 0, total: 0 });

/// Register the RAM in `regions` except what `reserved` (physical start, end) covers and frame 0.
pub fn init(regions: &[Region], reserved: &[(u64, u64)]) {
    let mut b = FRAMES.lock();
    let mut max_phys = 0u64;
    let mut min_phys = MAX_PHYS;
    for r in regions {
        // Shrink to whole frames inside the region.
        let Some(start) = r.start.max(PAGE_SIZE).checked_add(PAGE_SIZE - 1) else { continue };
        let start = start & !(PAGE_SIZE - 1);
        let end = r.end().min(MAX_PHYS) & !(PAGE_SIZE - 1);
        let mut pa = start;
        while pa < end {
            let idx = (pa / PAGE_SIZE) as usize;
            if !reserved.iter().any(|&(s, e)| pa < e && pa + PAGE_SIZE > s) && b.bits[idx / 64] & (1 << (idx % 64)) == 0 {
                b.bits[idx / 64] |= 1 << (idx % 64);
                b.free += 1;
                b.total += 1;
            }
            pa += PAGE_SIZE;
        }
        if end > start {
            max_phys = max_phys.max(end);
            min_phys = min_phys.min(start);
        }
    }
    b.hint = (min_phys / PAGE_SIZE) as usize / 64;
    b.limit = ((max_phys / PAGE_SIZE) as usize).div_ceil(64).min(WORDS);
}

fn zero_frame(pa: u64) {
    unsafe { core::ptr::write_bytes(phys_to_virt(pa) as *mut u8, 0, PAGE_SIZE as usize) }
}

/// Allocate one zeroed frame.  Returns its physical address.
pub fn alloc_frame() -> Option<u64> {
    let pa = {
        let mut b = FRAMES.lock();
        let (start, limit) = (b.hint, b.limit);
        let w = (start..limit).find(|&w| b.bits[w] != 0)?;
        let bit = b.bits[w].trailing_zeros() as usize;
        b.bits[w] &= !(1 << bit);
        b.hint = w;
        b.free -= 1;
        ((w * 64 + bit) as u64) * PAGE_SIZE
    };
    zero_frame(pa);
    Some(pa)
}

/// Allocate `count` physically contiguous zeroed frames.
pub fn alloc_contiguous(count: usize) -> Option<u64> {
    assert!(count > 0);
    let first = {
        let mut b = FRAMES.lock();
        let end = b.limit * 64;
        let mut run = 0usize;
        let mut found = None;
        let mut i = b.hint * 64;
        while i < end {
            if b.bits[i / 64] == 0 {
                // Whole word allocated: skip it.
                run = 0;
                i = (i / 64 + 1) * 64;
                continue;
            }
            if b.bits[i / 64] & (1 << (i % 64)) != 0 {
                run += 1;
                if run == count {
                    found = Some(i + 1 - count);
                    break;
                }
            } else {
                run = 0;
            }
            i += 1;
        }
        let first = found?;
        for f in first..first + count {
            b.bits[f / 64] &= !(1 << (f % 64));
        }
        b.free -= count;
        first
    };
    for f in first..first + count {
        zero_frame(f as u64 * PAGE_SIZE);
    }
    Some(first as u64 * PAGE_SIZE)
}

/// Return a frame to the allocator.
pub fn free_frame(pa: u64) {
    assert!(pa % PAGE_SIZE == 0, "free_frame: unaligned address {pa:#x}");
    let idx = (pa / PAGE_SIZE) as usize;
    let mut b = FRAMES.lock();
    assert!(idx / 64 < b.limit && pa != 0, "free_frame: {pa:#x} is not managed RAM");
    assert!(b.bits[idx / 64] & (1 << (idx % 64)) == 0, "free_frame: double free of {pa:#x}");
    b.bits[idx / 64] |= 1 << (idx % 64);
    b.free += 1;
    if idx / 64 < b.hint {
        b.hint = idx / 64;
    }
}

/// Is `pa` a frame the allocator currently considers free?  (Self-test.)
pub fn is_free(pa: u64) -> bool {
    let idx = (pa / PAGE_SIZE) as usize;
    let b = FRAMES.lock();
    idx / 64 < b.limit && b.bits[idx / 64] & (1 << (idx % 64)) != 0
}

/// (free frames, total frames)
pub fn stats() -> (usize, usize) {
    let b = FRAMES.lock();
    (b.free, b.total)
}
