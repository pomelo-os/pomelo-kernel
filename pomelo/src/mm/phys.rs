// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Physical frame allocator.
//!
//! A bitmap (1 bit per 4 KiB frame, set = free).  Properties we rely on:
//!
//! * frames are **always zeroed** before being handed out, so no data can leak
//!   between processes or from the kernel into user space;
//! * a double free or a free of a frame we never owned is detected and panics;
//! * the default state of a frame is "reserved": only memory the firmware
//!   reported as usable RAM is ever marked free.

use super::paging::{PAGE_SIZE, phys_to_virt};
use crate::arch::pvh::{E820_ACPI, E820_LOADER, E820_NVS, E820_RAM, MemRegion};
use crate::sync::{RacyCell, Spinlock};
use core::sync::atomic::{AtomicU32, Ordering};

/// Upper bound of physical memory managed by the bitmap.
const MAX_PHYS: u64 = 64 << 30;
const MAX_FRAMES: usize = (MAX_PHYS / PAGE_SIZE) as usize;
const WORDS: usize = MAX_FRAMES / 64;
/// Never hand out anything below 1 MiB (firmware data, legacy devices).
const LOW_RESERVED: u64 = 0x10_0000;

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
static FRAMES: Spinlock<Bitmap> =
    Spinlock::new(Bitmap { bits: [0; WORDS], hint: 0, limit: 0, free: 0, total: 0 });

unsafe extern "C" {
    static __kernel_phys_start: u8;
    static __kernel_end: u8;
}

/// Physical range occupied by the kernel image (page aligned).
pub fn kernel_phys_range() -> (u64, u64) {
    let delta = super::paging::kernel_virt_to_phys(super::paging::KERNEL_VMA);
    let start = &raw const __kernel_phys_start as u64 + delta;
    let end = super::paging::kernel_virt_to_phys(&raw const __kernel_end as u64);
    (start & !(PAGE_SIZE - 1), (end + PAGE_SIZE - 1) & !(PAGE_SIZE - 1))
}

/// Register usable RAM.  Returns how much physical address space the direct
/// map must cover: the end (exclusive) of the highest region holding RAM or
/// firmware tables.
pub fn init(regions: &[MemRegion]) -> u64 {
    let (kstart, kend) = kernel_phys_range();
    let mut b = FRAMES.lock();
    let mut max_phys = 0u64;
    for r in regions.iter().filter(|r| r.kind == E820_RAM) {
        let Some(end) = r.start.checked_add(r.len) else { continue };
        // Shrink to whole frames inside the region.
        let start = (r.start.max(LOW_RESERVED) + PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
        let end = end.min(MAX_PHYS) & !(PAGE_SIZE - 1);
        let mut pa = start;
        while pa < end {
            if pa < kstart || pa >= kend {
                let idx = (pa / PAGE_SIZE) as usize;
                if b.bits[idx / 64] & (1 << (idx % 64)) == 0 {
                    b.bits[idx / 64] |= 1 << (idx % 64);
                    b.free += 1;
                    b.total += 1;
                }
            }
            pa += PAGE_SIZE;
        }
        if end > start {
            max_phys = max_phys.max(end);
        }
    }
    b.hint = (LOW_RESERVED / PAGE_SIZE) as usize / 64;
    b.limit = ((max_phys / PAGE_SIZE) as usize).div_ceil(64).min(WORDS);
    // The direct map additionally covers the firmware's ACPI tables, which
    // usually sit just above the last usable byte, and the UEFI loader's
    // hand-off memory (read through the direct map during boot).
    regions
        .iter()
        .filter(|r| r.kind == E820_ACPI || r.kind == E820_NVS || r.kind == E820_LOADER)
        .filter_map(|r| r.start.checked_add(r.len))
        .filter(|&end| end <= MAX_PHYS)
        .fold(max_phys, u64::max)
}

fn zero_frame(pa: u64) {
    unsafe { core::ptr::write_bytes(phys_to_virt(pa) as *mut u8, 0, PAGE_SIZE as usize) }
}

/// Frames each CPU keeps for itself so that the common allocate/free pairs (page faults, pipe buffers, page
/// tables) do not touch the global bitmap lock.  A cached frame is "allocated" as far as the bitmap is concerned.
/// Only the owning CPU touches its cache, always with interrupts off (kernel code never runs with them on, and the
/// idle window does not allocate), so no lock is needed.  The counts are atomics for `stats()` and leak checks.
const CACHE_MAX: usize = 64;
const CACHE_BATCH: usize = 32;

struct FrameCache {
    frames: [u64; CACHE_MAX],
    len: usize,
}

static CACHES: [RacyCell<FrameCache>; crate::arch::acpi::MAX_CPUS] =
    [const { RacyCell::new(FrameCache { frames: [0; CACHE_MAX], len: 0 }) }; crate::arch::acpi::MAX_CPUS];
static CACHED: [AtomicU32; crate::arch::acpi::MAX_CPUS] = [const { AtomicU32::new(0) }; crate::arch::acpi::MAX_CPUS];
/// Set once the scheduler runs: before that only the boot CPU allocates and the cache would just hide frames from
/// early leak baselines.
static CACHE_ON: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

pub fn enable_cpu_caches() {
    CACHE_ON.store(true, Ordering::Release);
}

/// Pop one frame from the bitmap (no zeroing).
fn bitmap_alloc() -> Option<u64> {
    let mut b = FRAMES.lock();
    let (start, limit) = (b.hint, b.limit);
    let w = (start..limit).find(|&w| b.bits[w] != 0)?;
    let bit = b.bits[w].trailing_zeros() as usize;
    b.bits[w] &= !(1 << bit);
    b.hint = w;
    b.free -= 1;
    Some(((w * 64 + bit) as u64) * PAGE_SIZE)
}

fn bitmap_free(pa: u64) {
    assert!(pa % PAGE_SIZE == 0, "free_frame: unaligned address {pa:#x}");
    let idx = (pa / PAGE_SIZE) as usize;
    let mut b = FRAMES.lock();
    assert!(idx / 64 < b.limit && pa >= LOW_RESERVED, "free_frame: {pa:#x} is not managed RAM");
    assert!(b.bits[idx / 64] & (1 << (idx % 64)) == 0, "free_frame: double free of {pa:#x}");
    b.bits[idx / 64] |= 1 << (idx % 64);
    b.free += 1;
    if idx / 64 < b.hint {
        b.hint = idx / 64;
    }
}

/// Allocate one zeroed frame.  Returns its physical address.
pub fn alloc_frame() -> Option<u64> {
    if CACHE_ON.load(Ordering::Relaxed) {
        let cpu = crate::arch::gdt::cpu_id();
        let c = unsafe { &mut *CACHES[cpu].get() };
        if c.len == 0 {
            // Refill: take a batch from the bitmap under one lock acquisition.
            let mut b = FRAMES.lock();
            while c.len < CACHE_BATCH {
                let (start, limit) = (b.hint, b.limit);
                let Some(w) = (start..limit).find(|&w| b.bits[w] != 0) else { break };
                let bit = b.bits[w].trailing_zeros() as usize;
                b.bits[w] &= !(1 << bit);
                b.hint = w;
                b.free -= 1;
                c.frames[c.len] = ((w * 64 + bit) as u64) * PAGE_SIZE;
                c.len += 1;
            }
        }
        if c.len == 0 {
            return None;
        }
        c.len -= 1;
        CACHED[cpu].store(c.len as u32, Ordering::Relaxed);
        let pa = c.frames[c.len];
        zero_frame(pa);
        return Some(pa);
    }
    let pa = bitmap_alloc()?;
    zero_frame(pa);
    Some(pa)
}

/// Allocate `count` physically contiguous zeroed frames.
pub fn alloc_contiguous(count: usize) -> Option<u64> {
    let first = take_run(count)?;
    for f in first..first + count {
        zero_frame(f as u64 * PAGE_SIZE);
    }
    Some(first as u64 * PAGE_SIZE)
}

/// Allocate `count` physically contiguous frames for page-cache pages that the caller is about to overwrite completely
/// (a disk read straight into them): **not zeroed**, reference count 1 each.  The caller must write every byte before the
/// frames can be seen by anybody, or free them again.  `None` if memory is too fragmented (use the single-frame path).
pub fn alloc_user_frames_uninit(count: usize) -> Option<u64> {
    let first = take_run(count)?;
    for f in first..first + count {
        refcount(f as u64 * PAGE_SIZE).store(1, Ordering::Relaxed);
    }
    Some(first as u64 * PAGE_SIZE)
}

/// Take `count` consecutive free frames out of the bitmap; the index of the first.
fn take_run(count: usize) -> Option<usize> {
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
    Some(first)
}

/// Frames kept back at boot for a legacy ISA DMA buffer (an ISA Sound Blaster): 8 frames below 16 MiB starting
/// on a 64 KiB boundary, so that the buffer can neither cross a 64 KiB nor a 128 KiB DMA page.  By the time the
/// drivers start, that part of memory is long used up, so the run is reserved before anything else allocates.
/// `release_low_dma` gives it back when no ISA card is found.
pub const LOW_DMA_FRAMES: usize = 8;
static LOW_DMA: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Call right after `init`.
pub fn reserve_low_dma() {
    let mut b = FRAMES.lock();
    let hi = (16usize << 20) / PAGE_SIZE as usize;
    let mut s = ((LOW_RESERVED / PAGE_SIZE) as usize).next_multiple_of(16);
    while s + LOW_DMA_FRAMES <= hi.min(b.limit * 64) {
        if (s..s + LOW_DMA_FRAMES).all(|f| b.bits[f / 64] & (1 << (f % 64)) != 0) {
            for f in s..s + LOW_DMA_FRAMES {
                b.bits[f / 64] &= !(1 << (f % 64));
            }
            b.free -= LOW_DMA_FRAMES;
            LOW_DMA.store(s as u64 * PAGE_SIZE, Ordering::Relaxed);
            return;
        }
        s += 16;
    }
}

unsafe extern "C" {
    static __isadma_start: u8;
}
/// The 32 KiB the linker script sets aside inside the kernel image (see `.isadma`): usable when the image sits
/// below 16 MiB at a 64 KiB aligned address, as it does when it is loaded at 1 MiB.
static IMAGE_DMA_TAKEN: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
pub fn image_dma() -> Option<u64> {
    // the section lives in the boot segment, linked at its physical address
    let pa = super::paging::kernel_virt_to_phys(&raw const __isadma_start as u64 + super::paging::KERNEL_VMA);
    (pa % 65536 == 0 && pa + (LOW_DMA_FRAMES as u64 * PAGE_SIZE) <= 16 << 20).then_some(pa)
}

/// Take a buffer for ISA DMA (zeroed): the run reserved at boot, else the one inside the kernel image.
/// The second kind is never freed (`is_image_dma`).
pub fn take_low_dma() -> Option<(u64, bool)> {
    let pa = LOW_DMA.swap(0, Ordering::Relaxed);
    if pa == 0 {
        let pa = image_dma()?;
        if IMAGE_DMA_TAKEN.swap(true, Ordering::Relaxed) {
            return None;
        }
        for i in 0..LOW_DMA_FRAMES as u64 {
            zero_frame(pa + i * PAGE_SIZE);
        }
        return Some((pa, true));
    }
    for i in 0..LOW_DMA_FRAMES as u64 {
        zero_frame(pa + i * PAGE_SIZE);
    }
    Some((pa, false))
}

/// The buffer of the image is handed back by this.
pub fn give_back_image_dma() {
    IMAGE_DMA_TAKEN.store(false, Ordering::Relaxed);
}

/// Give the reserved run back to the allocator (no-op if it was taken or never reserved).
pub fn release_low_dma() {
    let pa = LOW_DMA.swap(0, Ordering::Relaxed);
    if pa != 0 {
        for i in 0..LOW_DMA_FRAMES as u64 {
            free_frame(pa + i * PAGE_SIZE);
        }
        LOW_DMA_RELEASED.fetch_add(LOW_DMA_FRAMES, Ordering::Relaxed);
    }
}
/// Frames `release_low_dma` has given back so far (the leak check compares against a baseline taken while they were held).
pub fn low_dma_released() -> usize {
    LOW_DMA_RELEASED.load(Ordering::Relaxed)
}
static LOW_DMA_RELEASED: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Return a frame to the allocator.
pub fn free_frame(pa: u64) {
    if CACHE_ON.load(Ordering::Relaxed) {
        assert!(pa % PAGE_SIZE == 0, "free_frame: unaligned address {pa:#x}");
        let cpu = crate::arch::gdt::cpu_id();
        let c = unsafe { &mut *CACHES[cpu].get() };
        assert!(!c.frames[..c.len].contains(&pa), "free_frame: double free of {pa:#x}");
        if c.len == CACHE_MAX {
            // Flush half of the cache back to the bitmap.
            while c.len > CACHE_MAX - CACHE_BATCH {
                c.len -= 1;
                bitmap_free(c.frames[c.len]);
            }
        }
        c.frames[c.len] = pa;
        c.len += 1;
        CACHED[cpu].store(c.len as u32, Ordering::Relaxed);
        return;
    }
    bitmap_free(pa);
}

/// Free frames in the global bitmap (without the few frames sitting in per-CPU caches): cheap enough for a check on
/// every read/write system call.
pub fn free_frames_approx() -> (usize, usize) {
    let b = FRAMES.lock();
    (b.free, b.total)
}

/// (free frames, total frames)
pub fn stats() -> (usize, usize) {
    let b = FRAMES.lock();
    let cached: usize = CACHED.iter().map(|c| c.load(Ordering::Relaxed) as usize).sum();
    (b.free + cached, b.total)
}

// ---------------------------------------------------------------------------
// Reference counts for user pages (copy-on-write sharing after fork).
// ---------------------------------------------------------------------------

/// (table, number of entries); written once during boot.
static REFS: RacyCell<(*const AtomicU32, usize)> = RacyCell::new((core::ptr::null(), 0));

/// Allocate the reference-count table covering `[0, max_phys)`.
pub fn init_refcounts(max_phys: u64) {
    let entries = (max_phys / PAGE_SIZE) as usize;
    let frames = (entries * 4).div_ceil(PAGE_SIZE as usize);
    let pa = alloc_contiguous(frames).expect("no memory for the frame reference counts");
    unsafe { *REFS.get() = (phys_to_virt(pa) as *const AtomicU32, entries) }
}

fn refcount(pa: u64) -> &'static AtomicU32 {
    let (table, entries) = unsafe { *REFS.get() };
    let idx = (pa / PAGE_SIZE) as usize;
    assert!(idx < entries, "refcount: {pa:#x} out of range");
    unsafe { &*table.add(idx) }
}

/// Allocate a zeroed frame for a user mapping, with a reference count of one.
pub fn alloc_user_frame() -> Option<u64> {
    let pa = alloc_frame()?;
    refcount(pa).store(1, Ordering::Relaxed);
    Some(pa)
}

/// Take an additional reference on a user frame.
pub fn frame_get(pa: u64) {
    let old = refcount(pa).fetch_add(1, Ordering::Relaxed);
    assert!(old > 0 && old < u32::MAX, "frame_get: bad reference count on {pa:#x}");
}

/// Drop a reference; the frame is freed when the last one goes away.
pub fn frame_put(pa: u64) {
    let old = refcount(pa).fetch_sub(1, Ordering::Relaxed);
    assert!(old > 0, "frame_put: {pa:#x} has no references");
    if old == 1 {
        free_frame(pa);
    }
}

pub fn frame_refs(pa: u64) -> u32 {
    refcount(pa).load(Ordering::Relaxed)
}
