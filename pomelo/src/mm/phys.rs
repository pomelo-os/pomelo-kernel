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

use super::framemap::{self, Bitmap, LOW_RESERVED};
use super::paging::{PAGE_SIZE, phys_to_virt};
use crate::arch::pvh::{E820_ACPI, E820_LOADER, E820_NVS, E820_RAM, MAX_REGIONS, MemRegion};
use crate::sync::{RacyCell, Spinlock};
use core::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};

/// Upper bound of physical memory the kernel manages: what the direct map has room for (`PHYS_OFFSET` up to
/// `KSTACK_BASE`, 64 TiB).  RAM above it is ignored (reported at boot).
pub const MAX_PHYS: u64 = super::paging::KSTACK_BASE - super::paging::PHYS_OFFSET;

/// Memory every boot path has mapped when the allocator starts (the PVH stub maps 1 GiB, the UEFI loader at least
/// 4 GiB): the first stage of the allocator, which serves the early boot (the real direct map, the bitmap), covers
/// exactly this much, in a small static bitmap.  The final bitmap is sized by the actual top of RAM and carved out
/// of RAM by `init_full`; on a small machine that is a few KiB.
pub const EARLY_WINDOW: u64 = 1 << 30;
const EARLY_WORDS: usize = (EARLY_WINDOW / PAGE_SIZE / 64) as usize;
static EARLY_BITS: RacyCell<[u64; EARLY_WORDS]> = RacyCell::new([0; EARLY_WORDS]);
static EARLY_SUM: RacyCell<[u64; EARLY_WORDS / 64]> = RacyCell::new([0; EARLY_WORDS / 64]);

static FRAMES: Spinlock<Bitmap> = Spinlock::new(Bitmap::empty());
/// Free / total frames, mirrored out of the lock for `free_frames_approx` (called on every read/write system call).
static FREE_MIRROR: AtomicUsize = AtomicUsize::new(0);
static TOTAL_MIRROR: AtomicUsize = AtomicUsize::new(0);
/// End of the highest managed RAM (after the clamp).
static TOP: AtomicU64 = AtomicU64::new(0);

fn publish(b: &Bitmap) {
    FREE_MIRROR.store(b.free, Ordering::Relaxed);
    TOTAL_MIRROR.store(b.total, Ordering::Relaxed);
}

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

/// The normalised RAM ranges of a memory map: (ranges, how many, top, whether RAM above `MAX_PHYS` was cut off).
fn ram_ranges(regions: &[MemRegion]) -> ([(u64, u64); MAX_REGIONS], usize, u64, bool) {
    let mut raw = [(0u64, 0u64); MAX_REGIONS];
    let mut n = 0;
    for r in regions.iter().filter(|r| r.kind == E820_RAM).take(MAX_REGIONS) {
        raw[n] = (r.start, r.len);
        n += 1;
    }
    let mut ram = [(0u64, 0u64); MAX_REGIONS];
    let (count, top, clamped) = framemap::collect_ram(&raw[..n], MAX_PHYS, &mut ram);
    (ram, count, top, clamped)
}

/// First stage: register usable RAM below `EARLY_WINDOW` in the static bitmap.  Returns how much physical address
/// space the direct map must cover: the end (exclusive) of the highest region holding RAM or firmware tables.
/// `init_full` finishes the job once the direct map exists.
pub fn init(regions: &[MemRegion]) -> u64 {
    let (kstart, kend) = kernel_phys_range();
    let (ram, n, top, clamped) = ram_ranges(regions);
    if clamped {
        println!("memory: RAM above {} TiB is not used (the direct map ends there)", MAX_PHYS >> 40);
    }
    let mut b = FRAMES.lock();
    // Safety: the statics are used by nobody else; they are all-zero.
    *b = unsafe { Bitmap::new(EARLY_BITS.get() as *mut u64, EARLY_SUM.get() as *mut u64, EARLY_WORDS) };
    framemap::early_fill(&mut b, &ram[..n], (kstart, kend), top, EARLY_WINDOW);
    publish(&b);
    TOP.store(top, Ordering::Relaxed);
    // The direct map additionally covers the firmware's ACPI tables, which
    // usually sit just above the last usable byte, and the UEFI loader's
    // hand-off memory (read through the direct map during boot).
    regions
        .iter()
        .filter(|r| r.kind == E820_ACPI || r.kind == E820_NVS || r.kind == E820_LOADER)
        .filter_map(|r| r.start.checked_add(r.len))
        .filter(|&end| end <= MAX_PHYS)
        .fold(top, u64::max)
}

/// Second stage, after `paging::init` (the direct map now reaches all RAM): the real bitmap and the reference counts,
/// sized by the top of RAM and carved from the top of the highest RAM range that has room (so the low memory stays
/// free for DMA).  The early bitmap's state (page tables and other early allocations) is carried over.
pub fn init_full(regions: &[MemRegion]) {
    let (kstart, kend) = kernel_phys_range();
    let (ram, n, top, _) = ram_ranges(regions);
    let ram = &ram[..n];
    let frames = top / PAGE_SIZE;
    let mut b = FRAMES.lock();
    let Some((bm_pa, refs_pa)) = framemap::plan(ram, (kstart, kend), top, EARLY_WINDOW, &b) else {
        panic!("no RAM range large enough for the frame bitmap and reference counts of {} MiB", top >> 20)
    };
    let bm_bytes = framemap::storage_bytes(frames);
    let refs_bytes = (frames * 4).div_ceil(PAGE_SIZE) * PAGE_SIZE;
    // Safety: both areas lie in RAM nobody uses (planned above), reached through the complete direct map.
    let mut new = unsafe {
        core::ptr::write_bytes(phys_to_virt(bm_pa) as *mut u8, 0, bm_bytes as usize);
        core::ptr::write_bytes(phys_to_virt(refs_pa) as *mut u8, 0, refs_bytes as usize);
        let words = framemap::words_for(frames);
        let bits = phys_to_virt(bm_pa) as *mut u64;
        Bitmap::new(bits, bits.add(words), words)
    };
    framemap::full_fill(
        &mut new,
        &b,
        ram,
        (kstart, kend),
        &[(bm_pa, bm_pa + bm_bytes), (refs_pa, refs_pa + refs_bytes)],
        top,
        EARLY_WINDOW,
    );
    *b = new;
    publish(&b);
    drop(b);
    unsafe { *REFS.get() = (phys_to_virt(refs_pa) as *const AtomicU32, frames as usize) };
    println!(
        "phys: {} MiB of RAM tracked up to {:#x}; frame bitmap {} KiB at {:#x}, reference counts {} KiB at {:#x}",
        (frames * PAGE_SIZE) >> 20,
        top,
        bm_bytes >> 10,
        bm_pa,
        refs_bytes >> 10,
        refs_pa
    );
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
    let idx = b.alloc_one()?;
    publish(&b);
    Some(idx as u64 * PAGE_SIZE)
}

fn bitmap_free(pa: u64) {
    assert!(pa % PAGE_SIZE == 0, "free_frame: unaligned address {pa:#x}");
    let idx = (pa / PAGE_SIZE) as usize;
    let mut b = FRAMES.lock();
    assert!(idx / 64 < b.limit && pa >= LOW_RESERVED, "free_frame: {pa:#x} is not managed RAM");
    assert!(b.free_one(idx), "free_frame: double free of {pa:#x}");
    publish(&b);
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
                let Some(idx) = b.alloc_one() else { break };
                c.frames[c.len] = idx as u64 * PAGE_SIZE;
                c.len += 1;
            }
            publish(&b);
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

/// `alloc_contiguous` without clearing the frames, for memory whose users never read before they write (the kernel heap).
/// Clearing 64 MiB of heap touched every page once: ~340 ms on VirtualBox (each first touch is a host page fault), 1 ms in
/// KVM where the host had the pages already.
pub fn alloc_contiguous_uninit(count: usize) -> Option<u64> {
    take_run(count).map(|first| first as u64 * PAGE_SIZE)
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

/// `count` physically contiguous, zeroed user frames with reference count 1 each (THP-lite); None if no such run is free.
pub fn alloc_user_frames_zeroed(count: usize) -> Option<u64> {
    let first = alloc_user_frames_uninit(count)?;
    for i in 0..count as u64 {
        zero_frame(first + i * PAGE_SIZE);
    }
    Some(first)
}

/// Take `count` consecutive free frames out of the bitmap; the index of the first.
fn take_run(count: usize) -> Option<usize> {
    let mut b = FRAMES.lock();
    let first = b.take_run(count)?;
    publish(&b);
    Some(first)
}

/// Where `alloc_dma` looks first: memory every DMA device reaches.
pub const DMA32_LIMIT: u64 = framemap::DMA32_LIMIT;

/// Allocate `count` physically contiguous zeroed frames that all lie below physical address `limit` (exclusive).
/// For devices with a narrow DMA mask (32-bit: `DMA32_LIMIT`) and the real-mode trampoline.  `None` if no such run is free.
pub fn alloc_contiguous_below(count: usize, limit: u64) -> Option<u64> {
    let first = {
        let mut b = FRAMES.lock();
        let first = b.take_run_below(count, (limit / PAGE_SIZE) as usize)?;
        publish(&b);
        first
    };
    for f in first..first + count {
        zero_frame(f as u64 * PAGE_SIZE);
    }
    Some(first as u64 * PAGE_SIZE)
}

/// One zeroed frame below `limit`.
pub fn alloc_frame_below(limit: u64) -> Option<u64> {
    alloc_contiguous_below(1, limit)
}

/// Memory for a DMA buffer: below 4 GiB if there is any (devices that cannot do 64-bit DMA, and every driver that
/// checks for it, depend on that), else anywhere below `limit` (the highest address the IOMMU can map; `u64::MAX`
/// without one).  The general allocator hands out memory above 4 GiB first when there is any, which keeps the low
/// memory available for this.
pub fn alloc_dma(count: usize, limit: u64) -> Option<u64> {
    alloc_contiguous_below(count, DMA32_LIMIT.min(limit)).or_else(|| {
        let first = {
            let mut b = FRAMES.lock();
            let max_end = (limit / PAGE_SIZE).min(usize::MAX as u64) as usize;
            let first = b.take_run_below(count, max_end)?;
            publish(&b);
            first
        };
        for f in first..first + count {
            zero_frame(f as u64 * PAGE_SIZE);
        }
        Some(first as u64 * PAGE_SIZE)
    })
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
        if (s..s + LOW_DMA_FRAMES).all(|f| b.is_free(f)) {
            b.reserve(s, s + LOW_DMA_FRAMES);
            publish(&b);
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
    (FREE_MIRROR.load(Ordering::Relaxed), TOTAL_MIRROR.load(Ordering::Relaxed))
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
