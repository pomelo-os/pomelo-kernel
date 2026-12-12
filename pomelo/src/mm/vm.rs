// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! User address spaces.
//!
//! An [`AddressSpace`] is a set of non-overlapping mappings (VMAs) plus the
//! page-table tree that realises them.  A mapping is anonymous (zero-filled) or
//! backed by a file's page cache, and private (copy-on-write) or shared.
//! Pages are brought in lazily on first touch.
//!
//! Security properties enforced here, for every process:
//!
//! * **W^X** – a mapping can never be writable and executable at once;
//! * **no low mappings** – nothing below `USER_MIN`, so a kernel NULL
//!   dereference can never land in attacker-controlled memory;
//! * **the kernel never dereferences a user pointer** – all user memory access
//!   goes through [`AddressSpace::copy_in`]/[`AddressSpace::copy_out`], which
//!   check the VMA permissions and then copy through the kernel's own direct
//!   map.  SMAP therefore stays enabled permanently (there is no STAC anywhere).
//!
//! Copy-on-write invariant: in a *private* mapping a PTE has the writable bit
//! only if the frame's reference count is exactly one (page-cache frames always
//! carry the cache's own reference, so they are never written through a
//! private mapping).  Shared mappings write straight to the cache frame.  The VMA is the source of truth for what a
//! process is *allowed* to do; the PTE only caches it.

use super::paging::{
    self, PAGE_SIZE, PTE_ADDR, PTE_NX, PTE_P, PTE_U, PTE_W, page_down, page_up, phys_to_virt,
};
use super::phys;
use crate::arch::cpu;
use crate::errno::{EACCES, EFAULT, EINVAL, ENOMEM, ERANGE, Errno};
use crate::fs::ramfs::Inode;
use alloc::collections::BTreeMap;
use alloc::sync::Arc;

/// Lowest mappable user address.
pub const USER_MIN: u64 = 0x1_0000;
/// One past the highest user address (the last page before the canonical hole stays unmapped).
pub const USER_MAX: u64 = 0x0000_7fff_ffff_f000;
/// Upper bound on the number of mappings per process (bounds kernel memory use).
const MAX_VMAS: usize = 65530;
/// Upper bound on heap growth through `brk`.
const MAX_BRK: u64 = 4 << 30;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Prot(u8);

impl Prot {
    pub const RW: Prot = Prot(3);

    /// From Linux `PROT_*` bits.  Rejects unknown bits and W+X.
    pub fn from_linux(bits: u64) -> Result<Prot, Errno> {
        let p = Self::from_linux_wx(bits)?;
        if p.write() && p.exec() {
            return Err(EACCES);
        }
        Ok(p)
    }

    /// Like `from_linux`, but W+X is left for the caller to check against the address space's `allow_wx` opt-in
    /// ([`AddressSpace::map`] and [`AddressSpace::protect`] refuse it when the process did not opt in).
    pub fn from_linux_wx(bits: u64) -> Result<Prot, Errno> {
        if bits & !7 != 0 {
            return Err(EINVAL);
        }
        Ok(Prot(bits as u8))
    }

    pub fn read(self) -> bool {
        // x86 cannot express write-only or execute-only pages.
        self.0 != 0
    }
    pub fn write(self) -> bool {
        self.0 & 2 != 0
    }
    pub fn exec(self) -> bool {
        self.0 & 4 != 0
    }

    fn pte_flags(self) -> u64 {
        if self.0 == 0 {
            // PROT_NONE: keep the frame, but make it supervisor-only so user access faults.
            return PTE_P | PTE_NX;
        }
        let mut f = PTE_P | PTE_U;
        if self.write() {
            f |= PTE_W;
        }
        if !self.exec() {
            f |= PTE_NX;
        }
        f
    }
}

/// What a mapping's pages come from.
#[derive(Clone)]
pub enum Backing {
    /// Zero-filled private memory.
    Anon,
    /// Pages of `inode`; `offset` is the file offset of the mapping's first byte.
    File { inode: Arc<Inode>, offset: u64, shared: bool, name: Arc<str>, wmap: Option<Arc<crate::fs::ramfs::WritableMap>> },
    /// Device memory (e.g. a frame buffer) starting at physical address `base`,
    /// `len` bytes long.  Not RAM: these pages are never reference-counted,
    /// copied or freed.  `keep` pins the owner of RAM-backed device buffers
    /// (DRM buffer objects) for as long as the mapping exists.
    /// `hold` pins the owner of *uncached* register memory (a BAR handed to a driver
    /// host) so the function cannot be rebound while a mapping exists.
    ///
    /// `segs`: the buffer is NOT physically contiguous (a fragmented DRM buffer object, scatter-gather backing).  Then `base` is
    /// the byte offset of the mapping's first byte inside the buffer and `segs` lists the buffer's runs in order, as
    /// (physical address, length) pairs, each page aligned.  `None`: `base` is a physical address (the usual case).
    /// `cache`: page-table cache attribute of the mapping (`DevCache`); `None` keeps the old rule (write-back for RAM-backed
    /// buffers with `keep`, uncached for real device memory).
    Device { base: u64, len: u64, name: Arc<str>, keep: Option<Arc<dyn core::any::Any + Send + Sync>>, hold: Option<Arc<dyn core::any::Any + Send + Sync>>, segs: Option<Arc<alloc::vec::Vec<(u64, u64)>>>, cache: Option<DevCache> },
}

/// Cache attribute of a device mapping (virtio-gpu `map_info`, VIRTIO_GPU_MAP_CACHE_*).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DevCache {
    /// Write-back (normal RAM).
    Cached,
    /// Write-combining (PAT).
    WriteCombine,
    /// Uncached (UC).
    Uncached,
}

/// The physical address of byte `off` of a scatter-gather buffer (`None` past its end).
pub fn sg_phys(segs: &[(u64, u64)], mut off: u64) -> Option<u64> {
    for &(pa, len) in segs {
        if off < len {
            return Some(pa + off);
        }
        off -= len;
    }
    None
}

impl Backing {
    fn shared(&self) -> bool {
        matches!(self, Backing::File { shared: true, .. } | Backing::Device { .. })
    }
}

#[derive(Clone)]
struct Vma {
    end: u64,
    prot: Prot,
    backing: Backing,
    /// mlock(2): the pages are meant to stay resident.  (The page cache is never reclaimed and there is no swap, so this
    /// changes nothing yet; it is accounted for VmLck / RLIMIT_MEMLOCK and is where page reclaim will look later.)
    locked: bool,
    /// `madvise(MADV_HUGEPAGE)` = 1, `MADV_NOHUGEPAGE` = 2, default 0 (follow the system mode).
    thp: u8,
}

/// Transparent-huge-page mode (/sys/kernel/mm/transparent_hugepage/enabled): 0 never, 1 madvise (default), 2 always.
///
/// UNTESTED (no x86 emulator on the build host).  This is "THP-lite": an anonymous fault in a 2 MiB-aligned block that lies
/// wholly inside the VMA takes 512 *physically contiguous* frames at once and maps them as 512 ordinary 4 KiB PTEs.  That
/// removes 511 of 512 page faults on first touch and gives contiguous memory, but it does NOT give a 2 MiB TLB entry (a real PMD
/// mapping would need every page-table walker in the kernel taught about PS entries).  fork/COW/munmap/mprotect work per 4 KiB
/// page exactly as before, so there is nothing to "split".  Falls back to a single 4 KiB page when no contiguous run is free.
pub static THP_MODE: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(1);
/// 2 MiB blocks mapped by `fault_in`, and 4 KiB fall-backs because no contiguous run was free.
pub static THP_BATCHES: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
pub static THP_FALLBACKS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
const HUGE: u64 = 2 << 20;

/// What `fault_in` needs to know about the mapping containing an address.
struct Mapping {
    start: u64,
    prot: Prot,
    backing: Backing,
}

/// `faultaround=off` on the kernel command line: map only the faulting page of a file mapping (A/B measurements).
pub static FAULT_AROUND_OFF: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// One line of `/proc/<pid>/maps`.
pub struct Region {
    pub start: u64,
    pub end: u64,
    pub read: bool,
    pub write: bool,
    pub exec: bool,
    pub shared: bool,
    pub offset: u64,
    pub ino: u64,
    pub name: Arc<str>,
}

pub enum Fault {
    Handled,
    Segv,
    /// Access to a file mapping beyond the end of the file.
    Bus,
    OutOfMemory,
}

pub struct AddressSpace {
    root: u64,
    /// Keyed by start address.
    vmas: BTreeMap<u64, Vma>,
    brk_start: u64,
    brk: u64,
    /// Top of the area used for kernel-chosen `mmap` placements (grows down).
    mmap_base: u64,
    /// The initial thread's stack, for labelling in `/proc/<pid>/maps`.
    stack: (u64, u64),
    /// The process asked (`prctl(PR_POMELO_ALLOW_WX)`) to be allowed writable+executable anonymous mappings: JIT compilers
    /// (Mono, docs/DOTNET.md).  Off by default; inherited by fork and exec; everything else stays strictly W^X.
    pub allow_wx: bool,
    /// Resident set: present, reference-counted pages (device memory is not counted), and its high-water mark.
    /// Updated where page table entries are installed or released (one relaxed add per fault).
    rss: core::sync::atomic::AtomicI64,
    rss_peak: core::sync::atomic::AtomicI64,
    /// Total size of all mappings, and its high-water mark (VmSize / VmPeak).
    vsize: u64,
    vsize_peak: u64,
    /// Page faults that had to read the file from the disk (major faults).
    major_faults: u64,
    /// Sequential fault-around state: where the next window of a sequentially read file mapping starts, and the window (pages).
    fa_next: u64,
    fa_win: u64,
    /// mlockall(MCL_FUTURE): new mappings are locked.  Not inherited by fork, dropped by exec (a new address space).
    lock_future: bool,
    /// Mach-O dyld state (loaded images, export tries) of a dynamically linked Darwin program: `dlopen` / `dlsym`.
    pub dyld: Option<alloc::boxed::Box<crate::macho::DyldState>>,
}

/// Software PTE bit: the entry maps device memory, not a reference-counted frame.
const PTE_DEVICE: u64 = 1 << 9;

/// Drop the frame reference held by a PTE that is being removed.
fn release(pte: u64) {
    if pte & PTE_DEVICE == 0 {
        phys::frame_put(pte & PTE_ADDR);
    }
}

fn copy_frame(dst: u64, src: u64) {
    unsafe {
        core::ptr::copy_nonoverlapping(
            phys_to_virt(src) as *const u8,
            phys_to_virt(dst) as *mut u8,
            PAGE_SIZE as usize,
        )
    }
}

const ZAP_BATCH: usize = 512;

/// Page-table entries that were cleared but whose translations may still be cached and whose frames are still held.  `finish`
/// flushes the TLBs of the CPUs running the address space, then releases the frames (in that order).
pub struct Zapped {
    root: u64,
    ptes: [u64; ZAP_BATCH],
    n: usize,
    lo: u64,
    hi: u64,
}

impl Zapped {
    fn finish_batch(&mut self) {
        if self.n > 0 {
            crate::mm::tlb::flush_user(self.root, self.lo, self.hi);
            for &pte in &self.ptes[..self.n] {
                release(pte);
            }
        }
        self.n = 0;
        self.lo = u64::MAX;
        self.hi = 0;
    }

    pub fn finish(mut self) {
        self.finish_batch();
    }
}

impl Drop for Zapped {
    fn drop(&mut self) {
        self.finish_batch(); // never leak frames, whatever the caller did
    }
}

/// Work that is done after the address-space lock has been dropped: the shoot-down and frame release of an unmap or discard
/// (`z`), and/or the flush of a protection change (`flush`).  Filled in place (the page-table entries live in a 4 KiB array: it is
/// never moved), then `run` once the lock is gone.
pub struct Deferred {
    z: Zapped,
    flush: Option<(u64, u64, u64)>,
}

impl Deferred {
    pub fn new() -> Deferred {
        Deferred { z: Zapped { root: 0, ptes: [0u64; ZAP_BATCH], n: 0, lo: u64::MAX, hi: 0 }, flush: None }
    }

    pub fn run(&mut self) {
        if let Some((root, lo, hi)) = self.flush.take() {
            crate::mm::tlb::flush_user(root, lo, hi);
        }
        self.z.finish_batch();
    }
}

impl AddressSpace {
    pub fn new(mmap_base: u64) -> Result<Self, Errno> {
        let root = paging::new_user_root().ok_or(ENOMEM)?;
        Ok(Self {
            root,
            vmas: BTreeMap::new(),
            brk_start: 0,
            brk: 0,
            mmap_base,
            stack: (0, 0),
            allow_wx: false,
            rss: core::sync::atomic::AtomicI64::new(0),
            rss_peak: core::sync::atomic::AtomicI64::new(0),
            vsize: 0,
            vsize_peak: 0,
            major_faults: 0,
            fa_next: 0,
            fa_win: 16,
            lock_future: false,
            dyld: None,
        })
    }

    /// Physical address of the top-level page table (the CR3 value).
    pub fn root(&self) -> u64 {
        self.root
    }

    pub fn set_stack(&mut self, start: u64, end: u64) {
        self.stack = (start, end);
    }

    /// Is any mapping backed by a file of file system `dev`?
    pub fn uses_dev(&self, dev: u32) -> bool {
        self.vmas.values().any(|v| matches!(&v.backing, Backing::File { inode, .. } if inode.dev == dev))
    }

    /// Total size of all mappings.
    pub fn mapped_bytes(&self) -> u64 {
        self.vmas.iter().map(|(start, vma)| vma.end - start).sum()
    }

    /// Resident pages now, and the most there have been (for VmRSS / VmHWM / ru_maxrss).
    pub fn rss_pages(&self) -> (u64, u64) {
        use core::sync::atomic::Ordering::Relaxed;
        let now = self.rss.load(Relaxed).max(0);
        let peak = self.rss_peak.fetch_max(now, Relaxed).max(now);
        (now as u64, peak as u64)
    }

    /// Mapped bytes now and at most (VmSize / VmPeak).
    pub fn vsize_bytes(&self) -> (u64, u64) {
        (self.vsize, self.vsize_peak.max(self.vsize))
    }

    /// Bytes of writable private anonymous mappings outside the stack (VmData) and of the stack (VmStk).
    pub fn data_stack_bytes(&self) -> (u64, u64) {
        let (mut data, mut stack) = (0, 0);
        for (&start, vma) in self.vmas.iter() {
            if !matches!(vma.backing, Backing::Anon) || !vma.prot.write() {
                continue;
            }
            if start >= self.stack.0 && vma.end <= self.stack.1 {
                stack += vma.end - start;
            } else {
                data += vma.end - start;
            }
        }
        (data, stack)
    }

    /// Page faults that read from the disk.
    pub fn major_faults(&self) -> u64 {
        self.major_faults
    }

    /// Describe every mapping (for `/proc/<pid>/maps`).
    pub fn regions(&self) -> alloc::vec::Vec<Region> {
        self.vmas
            .iter()
            .map(|(&start, vma)| {
                let (shared, offset, ino, name): (bool, u64, u64, Arc<str>) = match &vma.backing {
                    Backing::File { inode, offset, shared, name, .. } => (*shared, *offset, inode.ino, name.clone()),
                    Backing::Device { name, .. } => (true, 0, 0, name.clone()),
                    Backing::Anon if start >= self.stack.0 && vma.end <= self.stack.1 => (false, 0, 0, "[stack]".into()),
                    Backing::Anon if self.brk > self.brk_start && start >= self.brk_start && start < self.brk => {
                        (false, 0, 0, "[heap]".into())
                    }
                    Backing::Anon => (false, 0, 0, "".into()),
                };
                Region {
                    start,
                    end: vma.end,
                    read: vma.prot.read(),
                    write: vma.prot.write(),
                    exec: vma.prot.exec(),
                    shared,
                    offset,
                    ino,
                    name,
                }
            })
            .collect()
    }

    pub fn set_brk_start(&mut self, addr: u64) {
        self.brk_start = addr;
        self.brk = addr;
    }

    /// Duplicate this address space for `fork`.  Every present page becomes
    /// shared and read-only in both; the first write on either side copies it.
    pub fn fork(&mut self) -> Result<AddressSpace, Errno> {
        crate::virt::mm_notify(self.root, 0, USER_MAX); // guest mappings of our pages must be re-established after the write-protect
        let mut child = AddressSpace::new(self.mmap_base)?;
        child.vmas = self.vmas.clone();
        for v in child.vmas.values_mut() {
            v.locked = false; // memory locks are not inherited
        }
        child.brk_start = self.brk_start;
        child.brk = self.brk;
        child.stack = self.stack;
        child.allow_wx = self.allow_wx;
        child.dyld = self.dyld.clone();
        child.vsize = self.vsize;
        child.vsize_peak = self.vsize;
        let (parent_root, child_root) = (self.root, child.root);
        let mut oom = false;
        let mut copied = 0i64;
        for (&start, vma) in self.vmas.iter() {
            let shared = vma.backing.shared();
            unsafe {
                paging::for_each_present(parent_root, start, vma.end, &mut |va, pte| {
                    if oom {
                        return;
                    }
                    let Some(child_pte) = paging::walk(child_root, va, Some(PTE_P | PTE_W | PTE_U)) else {
                        oom = true;
                        return;
                    };
                    if !shared {
                        *pte &= !PTE_W; // private: both sides copy on the next write
                    }
                    *child_pte = *pte;
                    if *pte & PTE_DEVICE == 0 {
                        phys::frame_get(*pte & PTE_ADDR);
                        copied += 1;
                    }
                });
            }
        }
        child.rss.store(copied, core::sync::atomic::Ordering::Relaxed);
        child.rss_peak.store(copied, core::sync::atomic::Ordering::Relaxed);
        // The writable TLB entries (on this CPU and on others running this address space) are stale now.
        crate::mm::tlb::flush_user_all(self.root);
        if oom {
            return Err(ENOMEM); // dropping `child` releases what was shared so far
        }
        Ok(child)
    }

    /// Validate a page-aligned user range and return `(start, end)`.
    fn check_range(start: u64, len: u64) -> Result<(u64, u64), Errno> {
        if start % PAGE_SIZE != 0 || len == 0 {
            return Err(EINVAL);
        }
        let len = page_up(len).ok_or(ENOMEM)?;
        let end = start.checked_add(len).ok_or(ENOMEM)?;
        if start < USER_MIN || end > USER_MAX {
            return Err(ENOMEM);
        }
        Ok((start, end))
    }

    fn find(&self, addr: u64) -> Option<(u64, &Vma)> {
        let (&start, vma) = self.vmas.range(..=addr).next_back()?;
        (addr < vma.end).then_some((start, vma))
    }

    fn mapping(&self, addr: u64) -> Option<Mapping> {
        let (start, vma) = self.find(addr)?;
        Some(Mapping { start, prot: vma.prot, backing: vma.backing.clone() })
    }

    pub fn range_is_free(&self, start: u64, end: u64) -> bool {
        match self.vmas.range(..end).next_back() {
            Some((_, vma)) => vma.end <= start,
            None => true,
        }
    }

    /// Ensure no VMA straddles `addr`.
    fn split(&mut self, addr: u64) {
        if let Some((&start, vma)) = self.vmas.range_mut(..addr).next_back()
            && vma.end > addr
        {
            let mut backing = vma.backing.clone();
            match &mut backing {
                Backing::File { offset, .. } => *offset += addr - start,
                Backing::Device { base, len, .. } => {
                    *base += addr - start;
                    *len = len.saturating_sub(addr - start);
                }
                Backing::Anon => {}
            }
            let tail = Vma { end: vma.end, prot: vma.prot, backing, locked: vma.locked, thp: vma.thp };
            vma.end = addr;
            self.vmas.insert(addr, tail);
        }
    }

    fn insert(&mut self, start: u64, end: u64, prot: Prot, backing: Backing) {
        // Adjacent anonymous mappings with equal protection are merged.
        if matches!(backing, Backing::Anon)
            && let Some((_, prev)) = self.vmas.range_mut(..start).next_back()
            && prev.end == start
            && prev.prot == prot
            && matches!(prev.backing, Backing::Anon)
            && !prev.locked
            && prev.thp == 0
        {
            prev.end = end;
            return;
        }
        self.vmas.insert(start, Vma { end, prot, backing, locked: false, thp: 0 });
    }

    /// Release every present page in `[start, end)`.
    ///
    /// Works in batches of up to 512 pages: the entries are cleared, the translations are flushed on every CPU that
    /// may have them (after the clear, so that a CPU that starts running this address space meanwhile sees the
    /// change or is found by the shoot-down), and only then are the frames released.  The pending frames live in a
    /// local array: several CPUs may unmap different address spaces at the same time.
    fn zap(&mut self, start: u64, end: u64) {
        let mut d = Deferred::new();
        self.zap_deferred(start, end, &mut d.z);
        d.run();
    }

    /// Like [`zap`], but the last batch (up to 512 pages: the usual case for the memory calls) is left to the caller: the entries are
    /// cleared here, under the address-space lock, and [`Zapped::finish`] does the shoot-down and releases the frames after the
    /// lock has been dropped, so that the lock is not held for the inter-processor interrupts (docs/lock-scaling/X86-BKL.md, section 17).
    fn zap_deferred(&mut self, start: u64, end: u64, z: &mut Zapped) {
        crate::virt::mm_notify(self.root, start, end);
        let root = self.root;
        z.root = root;
        let mut freed = 0i64;
        unsafe {
            paging::for_each_present(root, start, end, &mut |va, pte| {
                z.ptes[z.n] = *pte;
                z.n += 1;
                *pte = 0;
                z.lo = z.lo.min(va);
                z.hi = z.hi.max(va + PAGE_SIZE);
                if *&z.ptes[z.n - 1] & PTE_DEVICE == 0 {
                    freed += 1;
                }
                if z.n == ZAP_BATCH {
                    z.finish_batch();
                }
            });
        }
        if freed > 0 {
            // The peak can only be reached just before pages go away: record it here (see `rss_pages`).
            use core::sync::atomic::Ordering::Relaxed;
            self.rss_peak.fetch_max(self.rss.load(Relaxed), Relaxed);
            self.rss.fetch_sub(freed, Relaxed);
        }
    }

    /// Map anonymous memory at exactly `[start, start+len)`, replacing whatever was there.
    pub fn map_fixed(&mut self, start: u64, len: u64, prot: Prot) -> Result<u64, Errno> {
        self.map(start, len, prot, Backing::Anon)
    }

    /// Map `[start, start+len)` with the given backing, replacing whatever was there.
    pub fn map(&mut self, start: u64, len: u64, prot: Prot, backing: Backing) -> Result<u64, Errno> {
        let (start, end) = Self::check_range(start, len)?;
        if let Backing::File { offset, .. } = &backing
            && (offset % PAGE_SIZE != 0 || offset.checked_add(end - start).is_none())
        {
            return Err(EINVAL);
        }
        if prot.write() && prot.exec() && !(self.allow_wx && matches!(backing, Backing::Anon)) {
            return Err(EACCES);
        }
        if self.vmas.len() >= MAX_VMAS {
            return Err(ENOMEM);
        }
        if !self.range_is_free(start, end) {
            self.unmap(start, end - start)?;
        }
        self.insert(start, end, prot, backing);
        self.vsize += end - start;
        self.vsize_peak = self.vsize_peak.max(self.vsize);
        if self.lock_future {
            self.set_lock(start, end, true);
        }
        Ok(start)
    }

    /// Pick a free range of `len` bytes below `mmap_base` (top-down, like Linux).
    pub fn find_free(&self, len: u64) -> Option<u64> {
        self.find_free_below(len, self.mmap_base)
    }

    /// Like `find_free`, but the range ends at or below `limit` (MAP_32BIT: memory a 32-bit process can address).
    pub fn find_free_below(&self, len: u64, limit: u64) -> Option<u64> {
        let len = page_up(len)?;
        let limit = limit.min(self.mmap_base);
        let mut ceiling = limit;
        for (&start, vma) in self.vmas.range(..limit).rev() {
            if vma.end <= ceiling && ceiling - vma.end >= len {
                break;
            }
            ceiling = ceiling.min(start);
        }
        let start = ceiling.checked_sub(len)?;
        (start >= USER_MIN && self.range_is_free(start, ceiling)).then_some(start)
    }

    /// End of the shared file mapping that starts exactly at `start` (System V `shmdt`).
    pub fn shared_file_end(&self, start: u64) -> Option<u64> {
        let v = self.vmas.get(&start)?;
        matches!(v.backing, Backing::File { shared: true, .. }).then_some(v.end)
    }

    pub fn unmap(&mut self, start: u64, len: u64) -> Result<(), Errno> {
        let mut d = Deferred::new();
        self.unmap_deferred(start, len, &mut d)?;
        d.run();
        Ok(())
    }

    /// `unmap` whose shoot-down and frame release are left to the caller (`Deferred::run` after dropping the address-space lock).
    pub fn unmap_deferred(&mut self, start: u64, len: u64, d: &mut Deferred) -> Result<(), Errno> {
        let (start, end) = Self::check_range(start, len)?;
        self.split(start);
        self.split(end);
        while let Some((&key, _)) = self.vmas.range(start..end).next() {
            if let Some(v) = self.vmas.remove(&key) {
                self.vsize -= v.end - key;
            }
        }
        self.zap_deferred(start, end, &mut d.z);
        Ok(())
    }

    pub fn protect(&mut self, start: u64, len: u64, prot: Prot) -> Result<(), Errno> {
        let mut d = Deferred::new();
        self.protect_deferred(start, len, prot, &mut d)?;
        d.run();
        Ok(())
    }

    /// `protect` whose final TLB shoot-down is left to the caller (`Deferred::run` after dropping the address-space lock).
    pub fn protect_deferred(&mut self, start: u64, len: u64, prot: Prot, d: &mut Deferred) -> Result<(), Errno> {
        let (start, end) = Self::check_range(start, len)?;
        // The whole range must be mapped (and, for W+X, be anonymous memory of a process that opted in).
        let mut cursor = start;
        while cursor < end {
            let (_, vma) = self.find(cursor).ok_or(ENOMEM)?;
            if prot.write() && prot.exec() && !(self.allow_wx && matches!(vma.backing, Backing::Anon)) {
                return Err(EACCES);
            }
            cursor = vma.end;
        }
        crate::virt::mm_notify(self.root, start, end);
        self.split(start);
        self.split(end);
        for (_, vma) in self.vmas.range_mut(start..end) {
            vma.prot = prot;
        }
        let flags = prot.pte_flags();
        let root = self.root;
        // Other CPUs only need to hear about it when a permission was taken away (present, user, write, or execute allowed -> not): a
        // stale entry that is too strict just takes a spurious fault, which `arch::trap` repairs with `invlpg` (see
        // `access_already_allowed`).  Widening, e.g. an allocator's `mprotect(PROT_READ|PROT_WRITE)` over reserved memory, costs no IPI.
        let mut take_away = false;
        for (&vma_start, vma) in self.vmas.range(start..end) {
            let shared = vma.backing.shared();
            unsafe {
                paging::for_each_present(root, vma_start, vma.end, &mut |va, pte| {
                    let old = *pte;
                    let frame = old & PTE_ADDR;
                    // A private page whose frame is still shared stays read-only until copied.
                    let strip = if !shared && phys::frame_refs(frame) > 1 { PTE_W } else { 0 };
                    let new = frame | (flags & !strip) | (old & (PTE_DEVICE | paging::PTE_PCD | paging::PTE_PWT));
                    *pte = new;
                    if old != new {
                        take_away |= old & !new & (PTE_P | PTE_W | PTE_U) != 0 || new & PTE_NX != 0 && old & PTE_NX == 0;
                        cpu::invlpg(va);
                    }
                });
            }
        }
        if take_away {
            d.flush = Some((root, start, end));
        }
        Ok(())
    }

    /// `mremap(2)`: resize the mapping at `[old, old+old_len)`, moving it if
    /// necessary and allowed.  The range must lie within a single mapping.
    pub fn remap(&mut self, old: u64, old_len: u64, new_len: u64, may_move: bool) -> Result<u64, Errno> {
        let (old, old_end) = Self::check_range(old, old_len)?;
        crate::virt::mm_notify(self.root, old, old_end);
        let new_len = page_up(new_len).filter(|&l| l > 0).ok_or(EINVAL)?;
        let old_len = old_end - old;
        let (vma_start, vma) = self.find(old).ok_or(EFAULT)?;
        if vma.end < old_end {
            return Err(EFAULT);
        }
        let prot = vma.prot;
        let was_locked = vma.locked;
        let mut backing = vma.backing.clone();
        if matches!(backing, Backing::Device { .. }) {
            return Err(EINVAL);
        }
        if let Backing::File { offset, .. } = &mut backing {
            *offset += old - vma_start;
        }
        if new_len <= old_len {
            if new_len < old_len {
                self.unmap(old + new_len, old_len - new_len)?;
            }
            return Ok(old);
        }
        // Grow in place when the space right after the mapping is free.
        let grow_end = old.checked_add(new_len).filter(|&e| e <= USER_MAX).ok_or(ENOMEM)?;
        if self.range_is_free(old_end, grow_end) {
            let mut tail = backing.clone();
            if let Backing::File { offset, .. } = &mut tail {
                *offset += old_len;
            }
            self.map(old_end, new_len - old_len, prot, tail)?;
            if was_locked {
                self.set_lock(old_end, old + new_len, true);
            }
            return Ok(old);
        }
        if !may_move {
            return Err(ENOMEM);
        }
        // Move: create the new mapping, carry the existing pages over, drop the old one.
        let new = self.find_free(new_len).ok_or(ENOMEM)?;
        self.map(new, new_len, prot, backing)?;
        if was_locked {
            self.set_lock(new, new + new_len, true);
        }
        let root = self.root;
        let mut moved: alloc::vec::Vec<(u64, u64)> = alloc::vec::Vec::new();
        unsafe {
            paging::for_each_present(root, old, old_end, &mut |va, pte| {
                moved.push((va - old, *pte));
                *pte = 0;
            });
            crate::mm::tlb::flush_user(root, old, old_end);
            for (i, &(off, pte)) in moved.iter().enumerate() {
                match paging::walk(root, new + off, Some(PTE_P | PTE_W | PTE_U)) {
                    Some(slot) => *slot = pte,
                    None => {
                        // Out of memory for page tables: release what could not be placed.
                        for &(_, lost) in &moved[i..] {
                            release(lost);
                            if lost & PTE_DEVICE == 0 {
                                self.rss.fetch_sub(1, core::sync::atomic::Ordering::Relaxed);
                            }
                        }
                        break;
                    }
                }
            }
        }
        self.split(old);
        self.split(old_end);
        while let Some((&key, _)) = self.vmas.range(old..old_end).next() {
            if let Some(v) = self.vmas.remove(&key) {
                self.vsize -= v.end - key;
            }
        }
        Ok(new)
    }

    /// `madvise(MADV_DONTNEED)`: drop the pages; they are re-created on the next
    /// touch (zero-filled for anonymous memory, from the file otherwise).
    pub fn discard(&mut self, start: u64, len: u64) -> Result<(), Errno> {
        let mut d = Deferred::new();
        self.discard_deferred(start, len, &mut d)?;
        d.run();
        Ok(())
    }

    /// `discard` with the shoot-down and frame release left to the caller.
    pub fn discard_deferred(&mut self, start: u64, len: u64, d: &mut Deferred) -> Result<(), Errno> {
        let (start, end) = Self::check_range(start, len)?;
        if self.vmas.range(..end).rev().take_while(|(_, v)| v.end > start).any(|(_, v)| v.locked) {
            return Err(EINVAL); // like Linux: MADV_DONTNEED on locked memory
        }
        self.zap_deferred(start, end, &mut d.z);
        Ok(())
    }

    /// `madvise(MADV_HUGEPAGE / MADV_NOHUGEPAGE)`: `flag` 1 or 2 (0 clears).  Applies to anonymous mappings; the range must be mapped.
    pub fn set_thp(&mut self, start: u64, len: u64, flag: u8) -> Result<(), Errno> {
        let (start, end) = Self::check_range(start, len)?;
        if !self.range_is_mapped(start, end) {
            return Err(ENOMEM);
        }
        self.split(start);
        self.split(end);
        for (_, vma) in self.vmas.range_mut(start..end) {
            if matches!(vma.backing, Backing::Anon) {
                vma.thp = flag;
            }
        }
        Ok(())
    }

    /// Is every byte of `[start, end)` private anonymous memory (what `MADV_FREE` accepts)?
    /// Is every mapping that overlaps `[start, end)` anonymous (holes are fine)?  The range of a lock-free `munmap`.
    pub fn range_is_anon_or_free(&self, start: u64, end: u64) -> bool {
        self.vmas.range(..end).rev().take_while(|(_, v)| v.end > start).all(|(_, v)| matches!(v.backing, Backing::Anon))
    }

    pub fn range_is_anon(&self, start: u64, end: u64) -> bool {
        let mut c = start;
        while c < end {
            match self.find(c) {
                Some((_, v)) if matches!(v.backing, Backing::Anon) => c = v.end,
                _ => return false,
            }
        }
        true
    }

    /// Bytes of mappings with the huge-page hint (for /proc/<pid>/smaps-style reporting).
    pub fn thp_hinted_bytes(&self) -> u64 {
        self.vmas.iter().filter(|(_, v)| v.thp == 1).map(|(&s, v)| v.end - s).sum()
    }

    /// The 2 MiB block that a fault at `va` in anonymous VMA `vstart..vend` (flag `thp`) may be served with, if any.
    fn thp_block(va: u64, vstart: u64, vend: u64, thp: u8) -> Option<u64> {
        let mode = THP_MODE.load(core::sync::atomic::Ordering::Relaxed);
        let want = match mode {
            0 => false,
            1 => thp == 1,
            _ => thp != 2,
        };
        let b = va & !(HUGE - 1);
        (want && b >= vstart && b + HUGE <= vend).then_some(b)
    }

    // ---------------------------------------------------------------- memory locking and populating

    /// Bytes of locked mappings (VmLck).
    pub fn locked_bytes(&self) -> u64 {
        self.vmas.iter().filter(|(_, v)| v.locked).map(|(&s, v)| v.end - s).sum()
    }

    /// Bytes of `[start, end)` that are locked already.
    pub fn locked_bytes_in(&self, start: u64, end: u64) -> u64 {
        let mut n = 0;
        for (&s, v) in self.vmas.range(..end) {
            if v.locked && v.end > start {
                n += v.end.min(end) - s.max(start);
            }
        }
        n
    }

    pub fn lock_future(&self) -> bool {
        self.lock_future
    }

    pub fn set_lock_future(&mut self, on: bool) {
        self.lock_future = on;
    }

    /// Is the page containing `va` present (has a page-table entry with P set)?
    /// Physical address of the frame behind `va` if it is present (no fault is taken); for move_pages / numa_maps.
    pub fn page_phys(&self, va: u64) -> Option<u64> {
        let pte = unsafe { paging::walk(self.root, page_down(va), None) }.map(|p| unsafe { core::ptr::read_volatile(p) })?;
        (pte & PTE_P != 0 && pte & PTE_DEVICE == 0).then_some(pte & PTE_ADDR)
    }

    pub fn page_resident(&self, va: u64) -> bool {
        unsafe { paging::walk(self.root, page_down(va), None) }.is_some_and(|pte| unsafe { core::ptr::read_volatile(pte) } & PTE_P != 0)
    }

    /// Is every byte of `[start, end)` inside some mapping?
    pub fn range_is_mapped(&self, start: u64, end: u64) -> bool {
        let mut cursor = start;
        while cursor < end {
            match self.find(cursor) {
                Some((_, vma)) => cursor = vma.end,
                None => return false,
            }
        }
        true
    }

    /// Mark `[start, end)` (page aligned, inside mappings) locked or unlocked.
    pub fn set_lock(&mut self, start: u64, end: u64, on: bool) {
        self.split(start);
        self.split(end);
        for (_, vma) in self.vmas.range_mut(start..end) {
            vma.locked = on;
        }
    }

    /// Lock (or unlock) the whole address space, `mlockall` / `munlockall`.
    pub fn set_lock_all(&mut self, on: bool) {
        for vma in self.vmas.values_mut() {
            vma.locked = on;
        }
    }

    /// Total size of the mappings (for the `mlockall(MCL_CURRENT)` limit check).
    pub fn total_bytes(&self) -> u64 {
        self.vsize
    }

    /// File mappings inside `[start, end)`: (file, first page, page count), for reading them into the page cache without
    /// holding the address-space lock.
    pub fn file_ranges(&self, start: u64, end: u64) -> alloc::vec::Vec<(Arc<Inode>, u64, u64)> {
        let mut out = alloc::vec::Vec::new();
        for (&s, vma) in self.vmas.range(..end) {
            if vma.end <= start {
                continue;
            }
            let Backing::File { inode, offset, .. } = &vma.backing else { continue };
            let (lo, hi) = (s.max(start), vma.end.min(end));
            let first = (offset + (lo - s)) / PAGE_SIZE;
            let last = (offset + (hi - s)).div_ceil(PAGE_SIZE).min(inode.size().div_ceil(PAGE_SIZE));
            if last > first {
                out.push((inode.clone(), first, last - first));
            }
        }
        out
    }

    /// Make every page of `[start, end)` present now (`MAP_POPULATE`, `mlock`, `MADV_POPULATE_*`, `MADV_WILLNEED` on files):
    /// file pages come from the page cache (read from the disk if they are not there), anonymous pages are zero-filled.
    /// With `write`, private pages of writable mappings are made private copies.  Pages past the end of a file are skipped,
    /// device and PROT_NONE mappings too.  `Err(ENOMEM)`: a hole in the range, or out of memory.
    pub fn populate(&mut self, start: u64, end: u64, write: bool, anon: bool) -> Result<(), Errno> {
        let mut va = start;
        while va < end {
            let Some((_, vma)) = self.find(va) else { return Err(ENOMEM) };
            let vend = vma.end.min(end);
            let Some(m) = self.mapping(va) else { return Err(ENOMEM) };
            let skip = matches!(m.backing, Backing::Device { .. }) || (!anon && matches!(m.backing, Backing::Anon)) || !(m.prot.read() || m.prot.write() || m.prot.exec());
            let want_write = write && m.prot.write();
            while !skip && va < vend {
                let todo = unsafe {
                    match paging::walk(self.root, va, None) {
                        Some(pte) => {
                            let e = core::ptr::read_volatile(pte);
                            e & PTE_P == 0 || (want_write && e & PTE_W == 0)
                        }
                        None => true,
                    }
                };
                if todo {
                    match self.fault_in(va, &m, want_write) {
                        Ok(_) => {}
                        Err(e) if e == ENOMEM => return Err(ENOMEM),
                        Err(e) if e == ERANGE => break, // the rest of this mapping is past the end of the file
                        Err(_) => {}
                    }
                }
                va += PAGE_SIZE;
            }
            va = vend;
        }
        Ok(())
    }

    /// `brk(2)`: returns the (possibly unchanged) program break.
    pub fn set_brk(&mut self, new: u64) -> u64 {
        if new < self.brk_start || new - self.brk_start > MAX_BRK {
            return self.brk;
        }
        let (Some(old_end), Some(new_end)) = (page_up(self.brk), page_up(new)) else {
            return self.brk;
        };
        if new_end > old_end {
            if !self.range_is_free(old_end, new_end)
                || self.map_fixed(old_end, new_end - old_end, Prot::RW).is_err()
            {
                return self.brk;
            }
        } else if new_end < old_end && self.unmap(new_end, old_end - new_end).is_err() {
            return self.brk;
        }
        self.brk = new;
        self.brk
    }

    /// Make the page at `va` (page aligned, inside mapping `m`) present and
    /// return its frame.  With `for_write`, the returned frame is safe to
    /// modify: a private page still sharing its frame is copied first.
    fn fault_in(&mut self, va: u64, m: &Mapping, for_write: bool) -> Result<u64, Errno> {
        let flags = m.prot.pte_flags();
        let shared = m.backing.shared();
        unsafe {
            let pte = paging::walk(self.root, va, Some(PTE_P | PTE_W | PTE_U)).ok_or(ENOMEM)?;
            if *pte & PTE_P == 0 {
                let frame = match &m.backing {
                    Backing::Device { base, len, keep, segs, cache: dc, .. } => {
                        let off = va - m.start;
                        if off >= *len {
                            return Err(ERANGE);
                        }
                        // RAM-backed buffers are mapped write-back; real device memory uncached; a device may ask for write-combining.
                        let cache = match dc {
                            Some(DevCache::Cached) => 0,
                            Some(DevCache::WriteCombine) => paging::wc_flags(),
                            Some(DevCache::Uncached) => paging::PTE_PCD,
                            None if keep.is_some() => 0,
                            None => paging::PTE_PCD,
                        };
                        let pa = match segs {
                            Some(sg) => sg_phys(sg, base + off).ok_or(ERANGE)?,
                            None => base + off,
                        };
                        *pte = pa | flags | PTE_DEVICE | cache;
                        pa
                    }
                    Backing::Anon => {
                        if let Some(f) = self.thp_fault(va, flags) {
                            return Ok(f);
                        }
                        let frame = phys::alloc_user_frame().ok_or(ENOMEM)?;
                        *pte = frame | flags;
                        frame
                    }
                    Backing::File { inode, offset, .. } => {
                        let file_off = offset + (va - m.start);
                        // Whole pages past the end of the file do not exist (SIGBUS).
                        if file_off >= inode.size() {
                            return Err(ERANGE);
                        }
                        let fills = crate::fs::ramfs::source_fills();
                        let cached = inode.file_page_mmap(file_off / PAGE_SIZE).map_err(|_| EFAULT)?;
                        if crate::fs::ramfs::source_fills() != fills {
                            self.major_faults += 1; // the page cache had to read the disk (a concurrent read may mislabel)
                        }
                        if shared {
                            phys::frame_get(cached);
                            *pte = cached | flags;
                            cached
                        } else if for_write {
                            let copy = phys::alloc_user_frame().ok_or(ENOMEM)?;
                            copy_frame(copy, cached);
                            *pte = copy | flags;
                            copy
                        } else {
                            // Share the cache frame read-only until the first write.
                            phys::frame_get(cached);
                            *pte = cached | (flags & !PTE_W);
                            cached
                        }
                    }
                };
                if !matches!(m.backing, Backing::Device { .. }) {
                    self.rss.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                }
                return Ok(frame);
            }
            let frame = *pte & PTE_ADDR;
            if !for_write || *pte & PTE_W != 0 {
                return Ok(frame);
            }
            if shared || phys::frame_refs(frame) == 1 {
                if m.prot.write() {
                    *pte |= PTE_W; // sole owner (or shared mapping): no copy needed
                    cpu::invlpg(va);
                }
                return Ok(frame);
            }
            let copy = phys::alloc_user_frame().ok_or(ENOMEM)?;
            copy_frame(copy, frame);
            *pte = copy | flags;
            // Other CPUs running this address space must drop the old (read-only) translation before the old
            // frame can be reused.
            crate::mm::tlb::flush_user(self.root, va, va + PAGE_SIZE);
            phys::frame_put(frame);
            Ok(copy)
        }
    }

    /// THP-lite (see `THP_MODE`): map the whole 2 MiB block around `va` if the VMA allows it, no page of the block is present
    /// yet and 512 contiguous frames are free.  Returns the frame of `va`'s page, or None (use the 4 KiB path).
    fn thp_fault(&mut self, va: u64, flags: u64) -> Option<u64> {
        use core::sync::atomic::Ordering::Relaxed;
        let (vstart, vma) = self.find(va)?;
        let b = Self::thp_block(va, vstart, vma.end, vma.thp)?;
        unsafe {
            // Only an entirely empty block: a partly populated one (earlier 4 KiB faults, mprotect/munmap holes) stays 4 KiB.
            let mut p = b;
            while p < b + HUGE {
                match paging::walk(self.root, p, None) {
                    Some(pte) => {
                        // walk returns the leaf slot of the last-level table; the whole table is checked in one sweep below
                        let first = (p >> 12) & 511;
                        for i in first..512 {
                            if core::ptr::read_volatile(pte.add((i - first) as usize)) != 0 {
                                return None;
                            }
                        }
                        p = (p | (HUGE - 1)) + 1;
                    }
                    None => p = (p | 0x1f_ffff) + 1, // no table here yet: empty
                }
            }
            let Some(base) = phys::alloc_user_frames_zeroed(512) else {
                THP_FALLBACKS.fetch_add(1, Relaxed);
                return None;
            };
            for i in 0..512u64 {
                let Some(pte) = paging::walk(self.root, b + i * PAGE_SIZE, Some(PTE_P | PTE_W | PTE_U)) else {
                    // out of page-table memory: undo what was mapped and release the rest of the run
                    for j in 0..i {
                        if let Some(q) = paging::walk(self.root, b + j * PAGE_SIZE, None) {
                            *q = 0;
                        }
                    }
                    for j in 0..512u64 {
                        phys::frame_put(base + j * PAGE_SIZE);
                    }
                    crate::mm::tlb::flush_user(self.root, b, b + HUGE);
                    return None;
                };
                *pte = (base + i * PAGE_SIZE) | flags;
            }
            self.rss.fetch_add(512, Relaxed);
            THP_BATCHES.fetch_add(1, Relaxed);
            Some(base + ((va - b) & !(PAGE_SIZE - 1)))
        }
    }

    /// Fault-around (docs/BROWSER-SPEED.md): after a read or execute fault on a file mapping, also map the neighbouring pages of
    /// the same aligned 64 KiB window that are in the page cache already (never reads the disk for them).  Shared libraries
    /// are touched page by page in no particular order; this turns up to 16 faults into one.  The pages are mapped exactly as
    /// the read fault maps them (private: read-only, copied on the first write).
    fn fault_around(&mut self, va: u64) {
        // The window grows (16 -> 256 pages, 64 KiB -> 1 MiB) while faults arrive one window after the other, i.e. a sequential
        // scan of a mapped model file, and the next window is queued for the background reader.  Any other fault resets it.
        let seq = va >= self.fa_next && va < self.fa_next + 16 * PAGE_SIZE && self.fa_next != 0;
        let win_pages = if seq { (self.fa_win * 2).min(256) } else { 16 };
        self.fa_win = win_pages;
        let WINDOW: u64 = win_pages * PAGE_SIZE;
        let Some((vstart, vma)) = self.find(va) else { return };
        let Backing::File { inode, offset, .. } = &vma.backing else { return };
        let (inode, offset, vend, shared) = (inode.clone(), *offset, vma.end, vma.backing.shared());
        let flags = if shared { vma.prot.pte_flags() } else { vma.prot.pte_flags() & !PTE_W };
        let lo = (va & !(WINDOW - 1)).max(vstart);
        let hi = ((va & !(WINDOW - 1)) + WINDOW).min(vend);
        let mut p = lo;
        while p < hi {
            if p != va {
                let file_off = offset + (p - vstart);
                if file_off >= inode.size() {
                    break;
                }
                if let Some(cached) = inode.file_page_cached(file_off / PAGE_SIZE) {
                    unsafe {
                        let Some(pte) = paging::walk(self.root, p, Some(PTE_P | PTE_W | PTE_U)) else { return };
                        if *pte & PTE_P == 0 {
                            phys::frame_get(cached);
                            *pte = cached | flags;
                            self.rss.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                            crate::diag::mm(5, 1);
                        }
                    }
                }
            }
            p += PAGE_SIZE;
        }
        self.fa_next = hi;
        if win_pages >= 64 && hi < vend {
            // Sequential scan with a big window: have the next window read in the background so its faults find cached pages.
            let from = offset + (hi - vstart);
            crate::fs::prefetch::queue_range(&inode, from, (hi + WINDOW).min(vend) - hi);
        }
    }

    /// Does the page table already allow this access?  (The entry is present, user-accessible, writable for a write, and
    /// executable for an instruction fetch.)  A user-mode fault on such a page needs no repair: it is a stale TLB entry
    /// (another CPU copied or re-protected the page meanwhile) and goes away after `invlpg`; when it comes back at once
    /// something else is wrong, which `arch::trap` turns into SIGSEGV instead of retrying for ever.
    pub fn access_already_allowed(&self, addr: u64, write: bool, exec: bool) -> bool {
        // Kernel half (direct map: huge-page leaves under UEFI): never a stale user entry, and `walk` must not see it.
        if addr >= USER_MAX {
            return false;
        }
        unsafe {
            let Some(pte) = paging::walk(self.root, page_down(addr), None) else { return false };
            let e = core::ptr::read_volatile(pte);
            e & PTE_P != 0 && e & PTE_U != 0 && (!write || e & PTE_W != 0) && (!exec || e & PTE_NX == 0)
        }
    }

    /// Resolve a page fault taken in user mode.
    pub fn handle_fault(&mut self, addr: u64, write: bool, exec: bool) -> Fault {
        if addr >= USER_MAX {
            return Fault::Segv;
        }
        let Some(m) = self.mapping(addr) else { return Fault::Segv };
        let prot = m.prot;
        let allowed = if exec { prot.exec() } else if write { prot.write() } else { prot.read() };
        if !allowed {
            return Fault::Segv;
        }
        if crate::diag::on() {
            let present = unsafe { paging::walk(self.root, page_down(addr), None).is_some_and(|p| core::ptr::read_volatile(p) & PTE_P != 0) };
            let kind = match (&m.backing, present, write) {
                (Backing::Anon, false, _) => 0,
                (Backing::Anon, true, _) => 1,
                (Backing::File { .. }, _, false) => 2,
                (Backing::File { .. }, _, true) => 3,
                (Backing::Device { .. }, ..) => 4,
                #[allow(unreachable_patterns)]
                _ => 5,
            };
            crate::diag::PF_KIND[kind].fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        }
        let file_t0 = if matches!(m.backing, Backing::File { .. }) { crate::arch::cpu::rdtsc() } else { 0 };
        let res = self.fault_in(page_down(addr), &m, write);
        if file_t0 != 0 {
            crate::diag::mm(3, 1);
            crate::diag::mm(4, crate::arch::cpu::rdtsc().wrapping_sub(file_t0));
        }
        match res {
            Ok(_) => {
                unsafe { cpu::invlpg(page_down(addr)) };
                if !write && matches!(m.backing, Backing::File { .. }) && !FAULT_AROUND_OFF.load(core::sync::atomic::Ordering::Relaxed) {
                    self.fault_around(page_down(addr));
                }
                Fault::Handled
            }
            Err(e) if e == ENOMEM => Fault::OutOfMemory,
            Err(e) if e == ERANGE => Fault::Bus,
            Err(_) => Fault::Segv,
        }
    }

    /// Resolve a page fault on a *missing anonymous page* with only shared access to the address space (the lock
    /// is held for reading): the mapping tree cannot change, the page-table tree is extended and the entry filled
    /// with atomic operations.  Returns false when the fault needs the full path (file or device mapping,
    /// copy-on-write, permission error, no memory): nothing has been changed then.  Returns true when the page is
    /// present now (possibly mapped by another thread meanwhile); the access is retried by the hardware.
    pub fn fault_anon_shared(&self, addr: u64, write: bool, exec: bool) -> bool {
        use core::sync::atomic::AtomicU64;
        if addr >= USER_MAX {
            return false;
        }
        let Some((_, vma)) = self.find(addr) else { return false };
        if !matches!(vma.backing, Backing::Anon) {
            return false;
        }
        let allowed = if exec { vma.prot.exec() } else if write { vma.prot.write() } else { vma.prot.read() };
        if !allowed {
            return false;
        }
        let flags = vma.prot.pte_flags();
        let va = page_down(addr);
        if let Some((vs, v)) = self.find(addr)
            && Self::thp_block(va, vs, v.end, v.thp).is_some()
        {
            return false; // THP-lite needs the full path (exclusive lock)
        }
        unsafe {
            let Some(pte) = paging::walk(self.root, va, Some(PTE_P | PTE_W | PTE_U)) else { return false };
            let slot = AtomicU64::from_ptr(pte);
            if slot.load(core::sync::atomic::Ordering::Acquire) != 0 {
                return false;
            }
            let Some(frame) = phys::alloc_user_frame() else { return false };
            match slot.compare_exchange(0, frame | flags, core::sync::atomic::Ordering::AcqRel, core::sync::atomic::Ordering::Acquire) {
                Ok(_) => {
                    self.rss.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                }
                Err(_) => phys::frame_put(frame), // another thread was faster
            }
            cpu::invlpg(va);
        }
        true
    }

    /// Copy `buf` to user memory if every page is mapped writable and present already (no fault handling, so it
    /// works with shared access).  False = take the full path.
    pub fn copy_out_present(&self, uaddr: u64, buf: &[u8]) -> bool {
        self.access_present(uaddr, buf.len(), true, |dst, done, n| unsafe {
            core::ptr::copy_nonoverlapping(buf.as_ptr().add(done), dst, n)
        })
    }

    /// Copy user memory to `buf` if every page is present readable already.  False = take the full path.
    pub fn copy_in_present(&self, uaddr: u64, buf: &mut [u8]) -> bool {
        let dst = buf.as_mut_ptr();
        self.access_present(uaddr, buf.len(), false, |src, done, n| unsafe {
            core::ptr::copy_nonoverlapping(src, dst.add(done), n)
        })
    }

    /// Check (without changing anything) that `[uaddr, uaddr+len)` is present with the right access.
    pub fn present(&self, uaddr: u64, len: usize, write: bool) -> bool {
        self.access_present(uaddr, len, write, |_, _, _| {})
    }

    fn access_present(&self, uaddr: u64, len: usize, write: bool, mut f: impl FnMut(*mut u8, usize, usize)) -> bool {
        let Some(end) = uaddr.checked_add(len as u64) else { return false };
        if end > USER_MAX || (len > 0 && uaddr < USER_MIN) {
            return false;
        }
        // First check everything, then copy: nothing is touched if a page is missing.
        for pass in 0..2 {
            let mut done = 0usize;
            while done < len {
                let va = uaddr + done as u64;
                let Some((_, vma)) = self.find(va) else { return false };
                if !(if write { vma.prot.write() } else { vma.prot.read() }) || vma.prot.pte_flags() & PTE_U == 0 {
                    return false;
                }
                if matches!(vma.backing, Backing::Device { keep: None, .. }) {
                    return false;
                }
                let Some(pte) = (unsafe { paging::walk(self.root, page_down(va), None) }) else { return false };
                let pte = unsafe { core::ptr::read_volatile(pte) };
                // A write needs a writable entry: a private page still shared after fork must be copied first.
                if pte & PTE_P == 0 || pte & PTE_U == 0 || (write && pte & PTE_W == 0) {
                    return false;
                }
                let off = (va % PAGE_SIZE) as usize;
                let n = (PAGE_SIZE as usize - off).min(len - done);
                if pass == 1 {
                    f((phys_to_virt(pte & PTE_ADDR) as usize + off) as *mut u8, done, n);
                }
                done += n;
            }
        }
        true
    }

    /// Walk `[uaddr, uaddr+len)` page by page, checking permissions, and hand
    /// each chunk to `f` as a kernel pointer into the direct map.
    fn access(
        &mut self,
        uaddr: u64,
        len: usize,
        write: bool,
        mut f: impl FnMut(*mut u8, usize, usize),
    ) -> Result<(), Errno> {
        let end = uaddr.checked_add(len as u64).ok_or(EFAULT)?;
        if end > USER_MAX || (len > 0 && uaddr < USER_MIN) {
            return Err(EFAULT);
        }
        let mut done = 0usize;
        while done < len {
            let va = uaddr + done as u64;
            let m = self.mapping(va).ok_or(EFAULT)?;
            if !(if write { m.prot.write() } else { m.prot.read() }) {
                return Err(EFAULT);
            }
            if matches!(m.backing, Backing::Device { keep: None, .. }) {
                // Device memory is not in the kernel's direct map; system calls
                // cannot use it as a buffer.
                return Err(EFAULT);
            }
            let frame = self.fault_in(page_down(va), &m, write).map_err(|_| EFAULT)?;
            let off = (va % PAGE_SIZE) as usize;
            let n = (PAGE_SIZE as usize - off).min(len - done);
            f((phys_to_virt(frame) as usize + off) as *mut u8, done, n);
            done += n;
        }
        Ok(())
    }

    /// Copy from user memory into `buf`.
    pub fn copy_in(&mut self, uaddr: u64, buf: &mut [u8]) -> Result<(), Errno> {
        let dst = buf.as_mut_ptr();
        self.access(uaddr, buf.len(), false, |src, done, n| unsafe {
            core::ptr::copy_nonoverlapping(src, dst.add(done), n)
        })
    }

    /// Copy `buf` into user memory.
    pub fn copy_out(&mut self, uaddr: u64, buf: &[u8]) -> Result<(), Errno> {
        let src = buf.as_ptr();
        self.access(uaddr, buf.len(), true, |dst, done, n| unsafe {
            core::ptr::copy_nonoverlapping(src.add(done), dst, n)
        })
    }

    /// Loader-only: zero `[uaddr, uaddr+len)` regardless of the mapping's
    /// protection (the part of a segment's last file page that belongs to .bss).
    /// The affected pages become private copies.
    pub fn zero_forced(&mut self, uaddr: u64, len: u64) -> Result<(), Errno> {
        let mut done = 0u64;
        while done < len {
            let va = uaddr.checked_add(done).ok_or(EFAULT)?;
            let m = self.mapping(va).ok_or(EFAULT)?;
            if m.backing.shared() {
                return Err(EINVAL);
            }
            let frame = self.fault_in(page_down(va), &m, true)?;
            let off = va % PAGE_SIZE;
            let n = (PAGE_SIZE - off).min(len - done);
            unsafe { core::ptr::write_bytes((phys_to_virt(frame) + off) as *mut u8, 0, n as usize) };
            done += n;
        }
        Ok(())
    }

    /// Is the page at `uaddr` private to this address space (anonymous or private file mapping)?  A futex on such a
    /// page must be keyed by (address space, address): copy-on-write after `fork` moves it to another frame, so a
    /// frame-based key would lose wake-ups.
    pub fn is_private_mapping(&self, uaddr: u64) -> bool {
        self.find(uaddr).is_some_and(|(_, vma)| !vma.backing.shared())
    }

    /// Make the page at `uaddr` present and take a reference on its frame for a virtual machine's second-level
    /// page tables (src/virt).  With `want_write` and a writable mapping, a private page that still shares its
    /// frame is copied first, so the returned frame may be written through; the second value says whether it may.
    /// Device memory cannot be pinned.  The caller drops the reference with `phys::frame_put`.
    pub fn pin_user_page(&mut self, uaddr: u64, want_write: bool) -> Result<(u64, bool), Errno> {
        if !(USER_MIN..USER_MAX).contains(&uaddr) {
            return Err(EFAULT);
        }
        let m = self.mapping(uaddr).ok_or(EFAULT)?;
        if !m.prot.read() || matches!(m.backing, Backing::Device { .. }) {
            return Err(EFAULT);
        }
        let write = want_write && m.prot.write();
        let frame = self.fault_in(page_down(uaddr), &m, write).map_err(|e| if e == ENOMEM { ENOMEM } else { EFAULT })?;
        phys::frame_get(frame);
        Ok((frame, write))
    }

    /// Physical address behind a readable user address (shared futex keys).
    pub fn translate(&mut self, uaddr: u64) -> Result<u64, Errno> {
        if uaddr >= USER_MAX {
            return Err(EFAULT);
        }
        let m = self.mapping(uaddr).ok_or(EFAULT)?;
        if !m.prot.read() || matches!(m.backing, Backing::Device { keep: None, .. }) {
            return Err(EFAULT);
        }
        let frame = self.fault_in(page_down(uaddr), &m, false).map_err(|_| EFAULT)?;
        Ok(frame + uaddr % PAGE_SIZE)
    }
}

impl Drop for AddressSpace {
    fn drop(&mut self) {
        assert!(cpu::read_cr3() & PTE_ADDR != self.root, "dropping the active address space");
        self.zap(0, USER_MAX);
        unsafe { paging::free_user_tables(self.root) };
    }
}
