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
    /// Frames only the kernel itself may take (see `alloc_user`): what keeps the heap, page tables and stacks alive
    /// when user space has used up everything else.
    reserve: usize,
}

// All-zero initial state keeps the 2 MiB bitmap in .bss.
static FRAMES: Spinlock<Bitmap> = Spinlock::new(Bitmap { bits: [0; WORDS], hint: 0, limit: 0, free: 0, total: 0, reserve: 0 });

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
        // Frames in bulk: from `pa` up to the next reserved range (a frame is excluded when it overlaps one), a whole run is
        // set word by word.  (One frame at a time, with a scan of `reserved` each, took 3.6 ms of the boot under TCG.)
        let mut pa = start;
        while pa < end {
            if let Some(&(_, e)) = reserved.iter().find(|&&(s, e)| pa < e && pa + PAGE_SIZE > s) {
                pa = (e.saturating_add(PAGE_SIZE - 1) & !(PAGE_SIZE - 1)).max(pa + PAGE_SIZE);
                continue;
            }
            // No reserved range overlaps this frame: the run ends before the first frame that overlaps one.
            let mut run_end = end;
            for &(s, e) in reserved {
                if e > pa && s >= pa + PAGE_SIZE {
                    run_end = run_end.min(s & !(PAGE_SIZE - 1));
                }
            }
            let (i0, i1) = ((pa / PAGE_SIZE) as usize, (run_end / PAGE_SIZE) as usize);
            let mut i = i0;
            while i < i1 {
                let (w, bit) = (i / 64, i % 64);
                let n = (64 - bit).min(i1 - i);
                let mask = if n == 64 { u64::MAX } else { ((1u64 << n) - 1) << bit };
                let fresh = mask & !b.bits[w];
                b.bits[w] |= fresh;
                let c = fresh.count_ones() as usize;
                b.free += c;
                b.total += c;
                i += n;
            }
            pa = run_end;
        }
        if end > start {
            max_phys = max_phys.max(end);
            min_phys = min_phys.min(start);
        }
    }
    b.hint = (min_phys / PAGE_SIZE) as usize / 64;
    b.limit = ((max_phys / PAGE_SIZE) as usize).div_ceil(64).min(WORDS);
    // 1/32 of the RAM, between 1 MiB and 32 MiB.
    b.reserve = (b.total / 32).clamp(256, 8192).min(b.total / 4);
}

fn zero_frame(pa: u64) {
    unsafe { core::ptr::write_bytes(phys_to_virt(pa) as *mut u8, 0, PAGE_SIZE as usize) }
}

/// Allocate one zeroed frame.  Returns its physical address.
pub fn alloc_frame() -> Option<u64> {
    alloc_above(false)
}

/// Like `alloc_frame`, for memory that user space drives (anonymous pages, page cache, user page tables): refused
/// while only the kernel's reserve is left, so a process that eats all memory gets ENOMEM / the OOM killer instead of
/// taking the kernel's own allocations (which cannot fail gracefully) with it.
pub fn alloc_frame_user() -> Option<u64> {
    alloc_above(true)
}

fn alloc_above(user: bool) -> Option<u64> {
    let pa = {
        let mut b = FRAMES.lock();
        if user && b.free <= b.reserve {
            return None;
        }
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

/// `alloc_contiguous` for memory that user space can ask for in bulk (kernel stacks: one per fork / clone): refused while
/// the allocation would dig into the kernel's reserve, so a fork bomb ends in ENOMEM, not in a kernel that cannot allocate.
pub fn alloc_contiguous_user(count: usize) -> Option<u64> {
    {
        let b = FRAMES.lock();
        if b.free < count + b.reserve {
            return None;
        }
    }
    alloc_contiguous(count)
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

/// Frames kept back for the kernel (see `alloc_frame_user`).
pub fn reserve() -> usize {
    FRAMES.lock().reserve
}

/// (free frames, total frames)
pub fn stats() -> (usize, usize) {
    let b = FRAMES.lock();
    (b.free, b.total)
}

// ---------------------------------------------------------------------------------------------------------------
// Reference counts for frames that user mappings and the page cache share (copy-on-write, MAP_SHARED).
// Frames used by the kernel alone (page tables, stacks, heap) do not use them.
// ---------------------------------------------------------------------------------------------------------------
use core::sync::atomic::{AtomicU32, Ordering};

static REFS: crate::sync::RacyCell<(usize, usize)> = crate::sync::RacyCell::new((0, 0));

/// Allocate the table; call once after the heap exists.
pub fn refs_init() {
    let n = FRAMES.lock().limit * 64;
    let v = alloc::vec![0u32; n];
    let p = alloc::boxed::Box::leak(v.into_boxed_slice()).as_mut_ptr() as usize;
    unsafe { *REFS.get() = (p, n) };
}

fn refs(pa: u64) -> &'static AtomicU32 {
    let (p, n) = unsafe { *REFS.get() };
    let i = (pa / PAGE_SIZE) as usize;
    assert!(i < n, "frame refs: {pa:#x} out of range");
    unsafe { &*(p as *const AtomicU32).add(i) }
}

/// A zeroed frame with reference count 1 (user-driven: honours the kernel reserve).
pub fn alloc_ref() -> Option<u64> {
    let pa = alloc_frame_user()?;
    refs(pa).store(1, Ordering::Release);
    Some(pa)
}

pub fn get(pa: u64) {
    let old = refs(pa).fetch_add(1, Ordering::AcqRel);
    debug_assert!(old > 0, "frame get on a free frame {pa:#x}");
}

/// Drop one reference; the frame is freed at zero.
pub fn put(pa: u64) {
    let old = refs(pa).fetch_sub(1, Ordering::AcqRel);
    assert!(old > 0, "frame put: {pa:#x} has no references");
    if old == 1 {
        free_frame(pa);
    }
}

pub fn refcount(pa: u64) -> u32 {
    refs(pa).load(Ordering::Acquire)
}

/// Give a frame that did not come from `alloc_ref` (device memory such as the framebuffer) a permanent reference, so that
/// mapping it into a process (`get`) and unmapping it (`put`) never frees it.
pub fn hold(pa: u64) {
    refs(pa).store(1, Ordering::Release);
}
