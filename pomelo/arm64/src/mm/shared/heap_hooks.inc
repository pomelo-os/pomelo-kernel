
// ---------------------------------------------------------------------------------------------------------------
// Appended by build.rs from src/mm/shared/heap_hooks.inc (aarch64 only): entry points for the per-CPU block cache in
// mm/shared/mod.rs.  They live here because `HEAP` and `Heap` are private to this module.
// ---------------------------------------------------------------------------------------------------------------
use core::sync::atomic::{AtomicU64 as HkU64, AtomicUsize as HkUsize, Ordering as HkOrd, fence as hk_fence};

/// Times the HEAP lock was taken through the hooks (written only while the lock is held).
pub static LOCKS: HkU64 = HkU64::new(0);

/// Lock-free copy of `Heap.regions` for `in_heap`: seqlock, written under the HEAP lock after every locked operation
/// that changed the region list (`grow`, `init`).
static SNAP_SEQ: HkUsize = HkUsize::new(0);
static SNAP_N: HkUsize = HkUsize::new(0);
static SNAP_GROWN: HkUsize = HkUsize::new(usize::MAX);
static SNAP: [(HkUsize, HkUsize); MAX_REGIONS] = [const { (HkUsize::new(0), HkUsize::new(0)) }; MAX_REGIONS];

fn publish_regions(h: &Heap) {
    if SNAP_GROWN.load(HkOrd::Relaxed) == h.grown_frames && SNAP_N.load(HkOrd::Relaxed) == h.nregions {
        return;
    }
    let s = SNAP_SEQ.load(HkOrd::Relaxed);
    SNAP_SEQ.store(s + 1, HkOrd::Relaxed);
    hk_fence(HkOrd::Release);
    for i in 0..h.nregions {
        SNAP[i].0.store(h.regions[i].0, HkOrd::Relaxed);
        SNAP[i].1.store(h.regions[i].1, HkOrd::Relaxed);
    }
    SNAP_N.store(h.nregions, HkOrd::Relaxed);
    SNAP_GROWN.store(h.grown_frames, HkOrd::Relaxed);
    SNAP_SEQ.store(s + 2, HkOrd::Release);
}

/// `Heap::contains` without the lock.
pub fn in_heap(addr: usize, size: usize) -> bool {
    loop {
        let s1 = SNAP_SEQ.load(HkOrd::Acquire);
        if s1 & 1 != 0 {
            core::hint::spin_loop();
            continue;
        }
        let n = SNAP_N.load(HkOrd::Relaxed).min(MAX_REGIONS);
        let mut hit = false;
        for i in 0..n {
            let (st, e) = (SNAP[i].0.load(HkOrd::Relaxed), SNAP[i].1.load(HkOrd::Relaxed));
            if addr >= st && addr + size <= e {
                hit = true;
                break;
            }
        }
        hk_fence(HkOrd::Acquire);
        if SNAP_SEQ.load(HkOrd::Relaxed) == s1 {
            return hit;
        }
    }
}

#[inline]
fn with<R>(f: impl FnOnce(&mut Heap) -> R) -> R {
    let mut h = HEAP.lock();
    LOCKS.store(LOCKS.load(HkOrd::Relaxed) + 1, HkOrd::Relaxed);
    let r = f(&mut h);
    publish_regions(&h);
    r
}

/// Publish the region list (after `init`).
pub fn publish_now() {
    with(|_| ())
}

/// One allocation under one lock acquisition.
pub unsafe fn raw_alloc(layout: Layout) -> *mut u8 {
    with(|h| unsafe { h.alloc(layout) })
}

pub unsafe fn raw_dealloc(ptr: *mut u8, layout: Layout) {
    with(|h| unsafe { h.dealloc(ptr, layout) })
}

/// Up to `out.len()` blocks of `layout` under ONE lock acquisition; returns how many were obtained.
pub unsafe fn raw_alloc_batch(layout: Layout, out: &mut [*mut u8]) -> usize {
    with(|h| {
        let mut n = 0;
        for slot in out.iter_mut() {
            let p = unsafe { h.alloc(layout) };
            if p.is_null() {
                break;
            }
            *slot = p;
            n += 1;
        }
        n
    })
}

/// Give blocks back under ONE lock acquisition.
pub unsafe fn raw_dealloc_batch(blocks: &[*mut u8], layout: Layout) {
    with(|h| {
        for &p in blocks {
            unsafe { h.dealloc(p, layout) };
        }
    })
}

/// Give blocks of different sizes (multiples of 16, small classes) back under ONE lock acquisition.
pub unsafe fn raw_dealloc_many(blocks: &[(*mut u8, usize)]) {
    with(|h| {
        for &(p, size) in blocks {
            unsafe { h.dealloc(p, Layout::from_size_align_unchecked(size, MIN_BLOCK)) };
        }
    })
}
