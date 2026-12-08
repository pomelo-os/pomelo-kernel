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

/// The heap proper is the x86 file, derived by build.rs (no global allocator attribute, hooks appended).
#[allow(dead_code)]
mod heap_raw {
    include!(concat!(env!("OUT_DIR"), "/heap_raw.rs"));
}

/// The kernel heap seen by the rest of the aarch64 kernel: a per-CPU cache of small free blocks in front of the x86 free list
/// (`heap_raw`, one global lock), behind this crate's global allocator.
///
/// Per CPU and per size class (16, 32 ... 512 bytes: the classes of the heap's own small-block caches) a stack of free blocks.  `alloc`
/// pops from the stack of the running CPU, `dealloc` pushes onto it; only when the stack is empty / full does the CPU take / give
/// a batch of blocks under ONE acquisition of the global heap lock.  Everything is touched with IRQs masked (the timer tick and
/// device interrupts allocate too; a task cannot be preempted or migrated inside): no lock, no atomic read-modify-write.
///
/// * a block freed on another CPU than it was allocated on joins the freeing CPU's stack; `used()` subtracts everything that sits in
///   the stacks, so leak accounting (heap::used before / after) is as exact as before;
/// * the stacks are bounded (`2 * batch` blocks per class, 2 KiB-4 KiB each, about 100 KiB per CPU in the worst case) and flushed
///   in one batch when a CPU has been idle for a tick (`flush_cpu`, called by the idle loop);
/// * contents are never touched except the first 8 bytes of a free block (the link), exactly like the heap's own caches: no
///   zeroing was done before and none is now (secrets are wiped by their owners, `secstat::wipe`);
/// * the sanity checks of the heap's `dealloc` remain: alignment and "inside a heap region" (against a lock-free copy of the region
///   list) on every free, plus an immediate double free (block already on top of the stack) is caught;
/// * blocks above 512 bytes, over-aligned blocks and everything while `heap.pcpu=0` is on the command line go straight to the heap.
pub mod heap {
    use super::heap_raw as raw;
    use crate::platform::MAX_CPUS;
    use core::alloc::{GlobalAlloc, Layout};
    use core::cell::UnsafeCell;
    use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering, compiler_fence};

    pub use raw::grown_frames;

    const MIN: usize = 16;
    const MAXB: usize = 512;
    const NCLASS: usize = MAXB / MIN;

    /// Blocks moved per refill / flush of a class: about 2 KiB worth, 4 to 16 blocks.
    const fn batch(class: usize) -> usize {
        let b = 2048 / ((class + 1) * MIN);
        if b < 4 {
            4
        } else if b > 16 {
            16
        } else {
            b
        }
    }

    /// One CPU's cache.  Written only by that CPU with IRQs masked; the counters are read by others for statistics.
    #[repr(align(128))]
    struct Mag {
        head: [*mut u8; NCLASS],
        cnt: [u16; NCLASS],
        busy: bool,
        bytes: AtomicUsize,
        allocs: AtomicU64,
        deallocs: AtomicU64,
        hits: AtomicU64,
        refills: AtomicU64,
        flushes: AtomicU64,
        /// Allocations the cache does not serve (over 512 bytes, over-aligned, cache off), by size: <=1K <=2K <=4K <=8K <=16K <=64K <=1M more.
        big: [AtomicU64; 8],
    }

    struct MagCell(UnsafeCell<Mag>);
    unsafe impl Sync for MagCell {}

    static MAGS: [MagCell; MAX_CPUS] = [const {
        MagCell(UnsafeCell::new(Mag {
            head: [core::ptr::null_mut(); NCLASS],
            cnt: [0; NCLASS],
            busy: false,
            bytes: AtomicUsize::new(0),
            allocs: AtomicU64::new(0),
            deallocs: AtomicU64::new(0),
            hits: AtomicU64::new(0),
            refills: AtomicU64::new(0),
            flushes: AtomicU64::new(0),
            big: [const { AtomicU64::new(0) }; 8],
        }))
    }; MAX_CPUS];

    /// `heap.pcpu=0` on the kernel command line switches the cache off (A/B measurements, bisecting).
    static ENABLED: AtomicBool = AtomicBool::new(true);

    pub fn set_enabled(on: bool) {
        ENABLED.store(on, Ordering::Relaxed);
    }

    #[derive(Clone, Copy, Default)]
    pub struct Stats {
        /// GlobalAlloc::alloc / dealloc calls.
        pub allocs: u64,
        pub deallocs: u64,
        /// Acquisitions of the global heap lock.
        pub locks: u64,
        /// Per-CPU cache: allocations served from it, refills / flushes (batches), bytes cached now, switched on.
        pub hits: u64,
        pub refills: u64,
        pub flushes: u64,
        pub cached_bytes: u64,
        pub enabled: bool,
        pub big: [u64; 8],
    }

    pub fn stats() -> Stats {
        let mut s = Stats::default();
        for c in MAGS.iter() {
            let m = unsafe { &*c.0.get() };
            s.allocs += m.allocs.load(Ordering::Relaxed);
            s.deallocs += m.deallocs.load(Ordering::Relaxed);
            s.hits += m.hits.load(Ordering::Relaxed);
            s.refills += m.refills.load(Ordering::Relaxed);
            s.flushes += m.flushes.load(Ordering::Relaxed);
            s.cached_bytes += m.bytes.load(Ordering::Relaxed) as u64;
            for (i, b) in m.big.iter().enumerate() {
                s.big[i] += b.load(Ordering::Relaxed);
            }
        }
        s.locks = raw::LOCKS.load(Ordering::Relaxed);
        s.enabled = ENABLED.load(Ordering::Relaxed);
        s
    }

    #[inline(always)]
    fn bump(c: &AtomicU64) {
        c.store(c.load(Ordering::Relaxed) + 1, Ordering::Relaxed);
    }

    /// Size class of a request the cache serves: at most 512 bytes (rounded up to 16) and alignment of at most 16.
    #[inline(always)]
    fn class_of(layout: &Layout) -> Option<usize> {
        let size = layout.size().max(MIN);
        if size > MAXB || layout.align() > MIN {
            return None;
        }
        Some((size + MIN - 1) / MIN - 1)
    }

    #[inline(always)]
    unsafe fn link(p: *mut u8, next: *mut u8) {
        unsafe { (p as *mut *mut u8).write(next) }
    }

    /// Take `batch` blocks of `class` from the heap (one lock acquisition); the first is returned, the others go on the stack.
    #[cold]
    #[inline(never)]
    unsafe fn refill(m: &mut Mag, class: usize) -> *mut u8 {
        let size = (class + 1) * MIN;
        let n = batch(class);
        let mut tmp = [core::ptr::null_mut::<u8>(); 16];
        let got = unsafe { raw::raw_alloc_batch(Layout::from_size_align_unchecked(size, MIN), &mut tmp[..n]) };
        if got == 0 {
            return core::ptr::null_mut();
        }
        bump(&m.refills);
        for &b in &tmp[1..got] {
            unsafe { link(b, m.head[class]) };
            m.head[class] = b;
        }
        m.cnt[class] += (got - 1) as u16;
        m.bytes.store(m.bytes.load(Ordering::Relaxed) + (got - 1) * size, Ordering::Relaxed);
        tmp[0]
    }

    /// Give `n` blocks of `class` (the top of its stack) back to the heap in one lock acquisition.
    #[cold]
    #[inline(never)]
    unsafe fn flush_class(m: &mut Mag, class: usize, n: usize) {
        let size = (class + 1) * MIN;
        let mut tmp = [(core::ptr::null_mut::<u8>(), 0usize); 16];
        let mut k = 0;
        while k < n && !m.head[class].is_null() {
            let b = m.head[class];
            m.head[class] = unsafe { (b as *const *mut u8).read() };
            tmp[k] = (b, size);
            k += 1;
        }
        m.cnt[class] -= k as u16;
        m.bytes.store(m.bytes.load(Ordering::Relaxed) - k * size, Ordering::Relaxed);
        bump(&m.flushes);
        unsafe { raw::raw_dealloc_many(&tmp[..k]) };
    }

    /// Return everything this CPU caches to the global heap (called by the idle loop after a tick without work).
    pub fn flush_cpu() {
        let daif = crate::cpu::irq_save();
        compiler_fence(Ordering::SeqCst);
        let id = crate::cpu::cpu_id();
        if id < MAX_CPUS {
            let m = unsafe { &mut *MAGS[id].0.get() };
            if !m.busy && m.bytes.load(Ordering::Relaxed) != 0 {
                m.busy = true;
                for class in 0..NCLASS {
                    while m.cnt[class] != 0 {
                        unsafe { flush_class(m, class, 16) };
                    }
                }
                m.busy = false;
            }
        }
        compiler_fence(Ordering::SeqCst);
        crate::cpu::irq_restore(daif);
    }

    struct KernelAllocator;

    unsafe impl GlobalAlloc for KernelAllocator {
        #[inline]
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            let daif = crate::cpu::irq_save();
            compiler_fence(Ordering::SeqCst);
            let id = crate::cpu::cpu_id();
            let mut p = core::ptr::null_mut();
            let mut done = false;
            if id < MAX_CPUS {
                let m = unsafe { &mut *MAGS[id].0.get() };
                bump(&m.allocs);
                if let Some(class) = class_of(&layout)
                    && !m.busy
                    && ENABLED.load(Ordering::Relaxed)
                {
                    m.busy = true;
                    let head = m.head[class];
                    if !head.is_null() {
                        m.head[class] = unsafe { (head as *const *mut u8).read() };
                        m.cnt[class] -= 1;
                        m.bytes.store(m.bytes.load(Ordering::Relaxed) - (class + 1) * MIN, Ordering::Relaxed);
                        bump(&m.hits);
                        p = head;
                    } else {
                        p = unsafe { refill(m, class) };
                    }
                    m.busy = false;
                    done = true;
                } else {
                    let n = layout.size();
                    let b = if n <= 1024 { 0 } else if n <= 2048 { 1 } else if n <= 4096 { 2 } else if n <= 8192 { 3 } else if n <= 16384 { 4 } else if n <= 65536 { 5 } else if n <= 1 << 20 { 6 } else { 7 };
                    bump(&m.big[b]);
                }
            }
            compiler_fence(Ordering::SeqCst);
            crate::cpu::irq_restore(daif);
            if done { p } else { unsafe { raw::raw_alloc(layout) } }
        }

        #[inline]
        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            let daif = crate::cpu::irq_save();
            compiler_fence(Ordering::SeqCst);
            let id = crate::cpu::cpu_id();
            let mut done = false;
            if id < MAX_CPUS {
                let m = unsafe { &mut *MAGS[id].0.get() };
                bump(&m.deallocs);
                if let Some(class) = class_of(&layout)
                    && !m.busy
                    && ENABLED.load(Ordering::Relaxed)
                {
                    let size = (class + 1) * MIN;
                    let addr = ptr as usize;
                    assert!(addr % MIN == 0 && raw::in_heap(addr, size), "dealloc: pointer {addr:#x} outside the kernel heap");
                    assert!(m.head[class] != ptr, "dealloc: double free at {addr:#x}");
                    m.busy = true;
                    unsafe { link(ptr, m.head[class]) };
                    m.head[class] = ptr;
                    m.cnt[class] += 1;
                    m.bytes.store(m.bytes.load(Ordering::Relaxed) + size, Ordering::Relaxed);
                    if m.cnt[class] as usize >= 2 * batch(class) {
                        unsafe { flush_class(m, class, batch(class)) };
                    }
                    m.busy = false;
                    done = true;
                }
            }
            compiler_fence(Ordering::SeqCst);
            crate::cpu::irq_restore(daif);
            if !done {
                unsafe { raw::raw_dealloc(ptr, layout) }
            }
        }
    }

    #[global_allocator]
    static ALLOCATOR: KernelAllocator = KernelAllocator;

    pub fn init(size: usize, zero: bool) {
        raw::init(size, zero);
        raw::publish_now();
    }

    /// Bytes currently allocated from the kernel heap (blocks parked in the per-CPU stacks are free).
    pub fn used() -> usize {
        let cached: usize = MAGS.iter().map(|c| unsafe { (*c.0.get()).bytes.load(Ordering::Relaxed) }).sum();
        raw::used().saturating_sub(cached)
    }
}
