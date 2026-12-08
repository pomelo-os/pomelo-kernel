// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! User address spaces (phase 2): one TTBR0 translation tree per `Mm`, tagged with an ASID, plus the list of
//! mappings (VMAs) that decides what a page fault may do.
//!
//! * W^X: a mapping can be writable or executable, never both (`mmap`/`mprotect` return EACCES).  The page
//!   tables carry UXN for everything that is not PROT_EXEC and PXN everywhere (the kernel never runs user code).
//!   File memory has a second rule (`WxTag`, `wx_conflict`): one file (inode) or shared object may have MAP_SHARED + PROT_WRITE
//!   mappings or PROT_EXEC mappings (private or shared, ELF segments included), never both, in any process: the second mmap, or
//!   the mprotect that would create the pair, fails with EACCES (exec of a file that is mapped shared-writable: ETXTBSY).  A
//!   MAP_PRIVATE PROT_WRITE mapping is a copy-on-write copy and does not count.  Not covered: write(2) to a file that is mapped
//!   executable, and pages changed by a shared writable mapping that was made before the file became a program (it cannot be:
//!   the exec refuses).
//! * RLIMIT_DATA: private writable memory (anonymous and MAP_PRIVATE file mappings, heap, ELF data/bss; not the stack) checked
//!   in mmap, brk and mprotect.  RLIMIT_STACK: the stack is one fixed 8 MiB mapping; a lower soft limit makes the deep end
//!   unreachable (SIGSEGV), a higher one does not grow it.  Both defaults leave everything as before (unlimited / 8 MiB).
//! * Pages are created lazily by the fault handler (anonymous zero pages, page-cache pages of files) and are
//!   copy-on-write after `fork` and for private file mappings.  Frames shared between mappings or with the page
//!   cache are reference counted (`phys::alloc_ref`/`get`/`put`).
//! * The kernel never dereferences a user address: `copy_from_user`/`copy_to_user` walk the tables in software
//!   (`Mm::with_page`), fault the page in when it is missing and touch the frame through the direct map.  A bad
//!   pointer therefore returns EFAULT instead of faulting, and no exception table is needed.
//! * TLB maintenance uses the broadcast (inner shareable) forms with the ASID, so no shoot-down IPI exists.

use super::paging::{PAGE_SIZE, phys_to_virt};
use super::phys;
use crate::errno::*;
use crate::sync::Spinlock;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

pub const USER_TOP: u64 = 0x0000_8000_0000_0000;
pub const SIGPAGE: u64 = 0x0000_7fff_ffff_f000;
pub const STACK_TOP: u64 = 0x0000_7fff_ffe0_0000;
pub const STACK_SIZE: u64 = 8 << 20;
pub const MMAP_TOP: u64 = 0x0000_7fff_f000_0000;
pub const MMAP_MIN: u64 = 0x1_0000;
/// Most mappings one address space may have (Linux: vm.max_map_count).
pub const MAX_MAP_COUNT: usize = 65530;

pub const PROT_READ: u32 = 1;
pub const PROT_WRITE: u32 = 2;
pub const PROT_EXEC: u32 = 4;
pub const MAP_SHARED: u64 = 0x01;
pub const MAP_PRIVATE: u64 = 0x02;
pub const MAP_FIXED: u64 = 0x10;
pub const MAP_ANONYMOUS: u64 = 0x20;
pub const MAP_FIXED_NOREPLACE: u64 = 0x10_0000;

const VALID: u64 = 1;
const TABLE: u64 = 2;
const AP_EL0: u64 = 1 << 6;
const AP_RO: u64 = 1 << 7;
const SH_INNER: u64 = 3 << 8;
const AF: u64 = 1 << 10;
const NG: u64 = 1 << 11;
const PXN: u64 = 1 << 53;
const UXN: u64 = 1 << 54;
/// Guarded page (BTI): indirect branches into it must land on a BTI instruction.
const GP: u64 = 1 << 50;
const ADDR_MASK: u64 = 0x0000_ffff_ffff_f000;

/// Where the pages of a file mapping come from (the page cache of an inode, or a shared anonymous object).
pub trait Backing: Send + Sync {
    /// Physical address of page `index` of the object.  The cache keeps its own reference for as long as the
    /// object lives: the caller takes one more for the mapping.
    fn get_page(&self, index: u64) -> Result<u64, Errno>;
    /// `/proc/<pid>/maps` column: (device, inode, path).
    fn describe(&self) -> (u64, u64, String);
    /// W^X bookkeeping of the object: low 32 bits = MAP_SHARED PROT_WRITE mappings, high 32 bits = PROT_EXEC mappings (all
    /// address spaces).  `None` for objects that are not ordinary file memory (framebuffer, DRM).
    fn wx(&self) -> Option<&AtomicU64> {
        None
    }
}

/// Counted membership of a `Vma` in the W^X bookkeeping of its backing object (the `file` of the same `Vma`): cloning a VMA
/// (split, fork, mremap) counts, dropping it (munmap, exit) uncounts (`Clone` / `Drop for Vma`).  Two flags that sit in the
/// padding of `Vma`: a VMA without file counters (all anonymous private memory) pays nothing and `Vma` stays 72 bytes (a bigger
/// one made every B-tree insert shift more bytes: the mmap+munmap hot path was 10 % slower with a 24-byte tag).
#[derive(Clone, Copy)]
pub struct WxTag {
    w: bool,
    x: bool,
}

impl WxTag {
    pub const fn none() -> WxTag {
        WxTag { w: false, x: false }
    }
    fn delta(self) -> u64 {
        self.w as u64 | (self.x as u64) << 32
    }
}

impl Vma {
    /// Make `self.tag` match the rights now (counts the new ones, uncounts the old ones).
    fn retag(&mut self) {
        self.untag();
        let t = WxTag { w: self.shared && self.prot & PROT_WRITE != 0, x: self.prot & PROT_EXEC != 0 };
        if t.w || t.x {
            if let Some(c) = self.file.as_ref().and_then(|b| b.wx()) {
                c.fetch_add(t.delta(), Ordering::AcqRel);
                self.tag = t;
            }
        }
    }
    fn untag(&mut self) {
        let t = core::mem::replace(&mut self.tag, WxTag::none());
        if t.w || t.x {
            if let Some(c) = self.file.as_ref().and_then(|b| b.wx()) {
                c.fetch_sub(t.delta(), Ordering::AcqRel);
            }
        }
    }
}

impl Clone for Vma {
    fn clone(&self) -> Vma {
        if self.tag.w || self.tag.x {
            if let Some(c) = self.file.as_ref().and_then(|b| b.wx()) {
                c.fetch_add(self.tag.delta(), Ordering::AcqRel);
            }
        }
        Vma { start: self.start, end: self.end, prot: self.prot, shared: self.shared, file: self.file.clone(), tag: self.tag, off: self.off, file_len: self.file_len, name: self.name }
    }
}

impl Drop for Vma {
    fn drop(&mut self) {
        if self.tag.w || self.tag.x {
            self.untag();
        }
    }
}

/// Serialises check + insert of file mappings that carry W or X (the counters themselves are atomic).  Lock order: an
/// address space's lock, then this one.
static WX_LOCK: Spinlock<()> = Spinlock::new(());

/// Would a new mapping with these rights make `obj` reachable both writable and executable?  The W^X rule for file memory:
/// the pages of one file (inode, memfd) may be mapped MAP_SHARED + PROT_WRITE or PROT_EXEC, never both, in any process
/// (a MAP_PRIVATE writable mapping is a copy-on-write copy and does not count).
fn wx_conflict(obj: &Arc<dyn Backing>, w: bool, x: bool) -> bool {
    let Some(c) = obj.wx() else { return false };
    let v = c.load(Ordering::Acquire);
    (w && v >> 32 != 0) || (x && v & 0xffff_ffff != 0)
}

pub struct Vma {
    pub start: u64,
    pub end: u64,
    pub prot: u32,
    pub shared: bool,
    pub file: Option<Arc<dyn Backing>>,
    /// W^X accounting of `file` (see `WxTag`); `Mm::map_fixed` / `mmap` / `mprotect` set it.
    pub tag: WxTag,
    /// File offset of `start` (bytes, page aligned).
    pub off: u64,
    /// Bytes at the start of the mapping that come from the file; the rest (bss) is zero.
    pub file_len: u64,
    pub name: &'static str,
}

impl Vma {
    fn anon(start: u64, end: u64, prot: u32, name: &'static str) -> Vma {
        Vma { start, end, prot, shared: false, file: None, tag: WxTag::none(), off: 0, file_len: 0, name }
    }
}

pub struct MmInner {
    pub vmas: BTreeMap<u64, Vma>,
    pub brk_start: u64,
    pub brk: u64,
    /// Bumped by every change of the mapping list (the fault handler re-checks it after sleeping).
    gen_: u64,
    pub stack_top: u64,
    /// Top of the area `mmap` searches downwards from (randomised per address space, see `hardening::aslr_*`).
    pub mmap_top: u64,
    /// Search cursor of `find_gap`: everything between it and `mmap_top` was occupied (or too small) when it was set, so
    /// the next top-down search starts here (without it every mmap walked all existing mappings: quadratic).  Any unmap
    /// resets it to `mmap_top`.
    gap: u64,
}

pub struct Mm {
    pub inner: Spinlock<MmInner>,
    /// Physical address of the level-0 table.
    pub root: u64,
    pub asid: u16,
    /// Pointer authentication keys of this address space (zero when the CPU has none; see hardening::pac_switch).
    pub pac: [u64; 10],
}

// -------------------------------------------------------------------------------------------------------------
// ASIDs
// -------------------------------------------------------------------------------------------------------------

static ASIDS: Spinlock<AsidMap> = Spinlock::new(AsidMap { bits: [0; 1024], next: 1, max: 255 });
static ASID_BITS: AtomicU64 = AtomicU64::new(8);

struct AsidMap {
    bits: [u64; 1024],
    next: usize,
    max: usize,
}

/// 16-bit ASIDs if the CPU has them (TCR_EL1.AS), else 8 bits.  Called by every CPU; the first one decides.
pub fn init_cpu() {
    let mmfr0 = crate::sysreg_read!("id_aa64mmfr0_el1");
    let wide = (mmfr0 >> 4) & 0xf == 2;
    let tcr = crate::sysreg_read!("tcr_el1");
    // TTBR0 walks on (EPD0 = 0), ASID from TTBR0 (A1 = 0), 16-bit ASIDs if present.
    let mut tcr = tcr & !((1 << 7) | (1 << 22));
    if wide {
        tcr |= 1 << 36;
    }
    crate::sysreg_write!("tcr_el1", tcr);
    if ASID_BITS.load(Ordering::Relaxed) == 8 && wide {
        let mut a = ASIDS.lock();
        a.max = 65535;
        ASID_BITS.store(16, Ordering::Relaxed);
    }
    unsafe { core::arch::asm!("tlbi vmalle1", "dsb nsh", "isb", options(nostack)) };
    crate::hardening::init_cpu();
}

fn asid_alloc() -> Option<u16> {
    let mut a = ASIDS.lock();
    let max = a.max;
    for _ in 0..max {
        let i = a.next;
        a.next = if i >= max { 1 } else { i + 1 };
        if a.bits[i / 64] & (1 << (i % 64)) == 0 {
            a.bits[i / 64] |= 1 << (i % 64);
            return Some(i as u16);
        }
    }
    None
}

fn asid_free(asid: u16) {
    let i = asid as usize;
    // Invalidate before the number can be handed out again.
    unsafe {
        core::arch::asm!("dsb ishst", "tlbi aside1is, {}", "dsb ish", "isb", in(reg) (asid as u64) << 48, options(nostack))
    };
    let mut a = ASIDS.lock();
    a.bits[i / 64] &= !(1 << (i % 64));
}

// -------------------------------------------------------------------------------------------------------------
// Page tables
// -------------------------------------------------------------------------------------------------------------

fn tbl(pa: u64) -> *mut u64 {
    phys_to_virt(pa) as *mut u64
}

fn idx(va: u64, level: usize) -> usize {
    ((va >> (39 - 9 * level)) & 0x1ff) as usize
}

/// Pointer to the level-3 entry of `va`; creates missing tables if `create`.
#[inline]
fn pte_ptr(root: u64, va: u64, create: bool) -> Option<*mut u64> {
    let mut t = root;
    for level in 0..3 {
        let e = unsafe { tbl(t).add(idx(va, level)) };
        let v = unsafe { *e };
        if v & VALID == 0 {
            if !create {
                return None;
            }
            let new = phys::alloc_frame_user()?;
            unsafe { *e = new | TABLE | VALID };
            t = new;
        } else {
            t = v & ADDR_MASK;
        }
    }
    Some(unsafe { tbl(t).add(idx(va, 3)) })
}

fn flush_va(asid: u16, va: u64) {
    unsafe {
        core::arch::asm!("dsb ishst", "tlbi vae1is, {}", "dsb ish", "isb", in(reg) ((asid as u64) << 48) | (va >> 12), options(nostack))
    };
}

fn flush_asid(asid: u16) {
    unsafe {
        core::arch::asm!("dsb ishst", "tlbi aside1is, {}", "dsb ish", "isb", in(reg) (asid as u64) << 48, options(nostack))
    };
}

/// Make instruction fetches see data written through the direct map (needed before a page is executed).
fn sync_icache(pa: u64) {
    let va = phys_to_virt(pa);
    // Cortex-A53 r0p0 - r0p2 (errata 819472 / 824069): DC CVAU must be DC CIVAC (cpu::errata)
    let civac = crate::cpu::CLEAN_CACHE_WORKAROUND.load(core::sync::atomic::Ordering::Relaxed);
    unsafe {
        let mut p = va;
        while p < va + PAGE_SIZE {
            if civac {
                core::arch::asm!("dc civac, {}", in(reg) p, options(nostack));
            } else {
                core::arch::asm!("dc cvau, {}", in(reg) p, options(nostack));
            }
            p += 64;
        }
        core::arch::asm!("dsb ish", "ic ialluis", "dsb ish", "isb", options(nostack));
    }
}

/// Descriptor bits for a user page.  `writable`: the PTE itself allows stores (a private page that may still be
/// shared stays read-only until the copy-on-write fault).
fn pte_bits(prot: u32, writable: bool) -> u64 {
    let mut b = VALID | TABLE | AF | SH_INNER | NG | PXN;
    if prot & (PROT_READ | PROT_WRITE | PROT_EXEC) == 0 {
        return b | AP_RO | UXN; // PROT_NONE: kernel only
    }
    b |= AP_EL0;
    if !(writable && prot & PROT_WRITE != 0) {
        b |= AP_RO;
    }
    if prot & PROT_EXEC == 0 {
        b |= UXN;
    } else if prot & crate::hardening::PROT_BTI != 0 {
        b |= GP;
    }
    b
}

fn pte_prot_writable(e: u64) -> bool {
    e & AP_RO == 0
}

fn page_down(v: u64) -> u64 {
    v & !(PAGE_SIZE - 1)
}

/// Round up to a page; `None` instead of an overflow panic for lengths near 2^64 (they come straight from user space).
fn page_up_checked(v: u64) -> Option<u64> {
    v.checked_add(PAGE_SIZE - 1).map(|x| x & !(PAGE_SIZE - 1))
}

/// Round up to a page for values the kernel itself produced (never user-controlled).
fn page_up(v: u64) -> u64 {
    v.saturating_add(PAGE_SIZE - 1) & !(PAGE_SIZE - 1) // saturating: a huge user length must not overflow (panic); callers range-check
}

/// Would `extra` more bytes of address space exceed RLIMIT_AS of the calling process?  (Free when the limit is infinite.)
fn as_limit_exceeded(g: &MmInner, extra: u64) -> bool {
    let limit = crate::cred::as_limit(); // cached copy of RLIMIT_AS (one atomic load; kept current by cred::limits_changed)
    if limit == u64::MAX {
        return false;
    }
    let used: u64 = g.vmas.values().map(|v| v.end - v.start).sum();
    let over = used.saturating_add(extra) > limit;
    if over {
        crate::audit::deny("rlimit-as", limit);
    }
    over
}

/// Would `extra` more bytes of private writable memory (anonymous or file-backed MAP_PRIVATE PROT_WRITE mappings, the heap, the
/// ELF data and bss; not the stack) exceed RLIMIT_DATA of the calling process?  Free when the limit is infinite.
#[inline(always)]
fn data_limit_exceeded(g: &MmInner, extra: u64) -> bool {
    let limit = crate::cred::data_limit(); // cached copy (one atomic load)
    limit != u64::MAX && data_limit_check(g, extra, limit)
}

#[inline(never)]
fn data_limit_check(g: &MmInner, extra: u64, limit: u64) -> bool {
    let used: u64 = g.vmas.values().filter(|v| !v.shared && v.prot & PROT_WRITE != 0 && v.name != "[stack]").map(|v| v.end - v.start).sum();
    let over = used.saturating_add(extra) > limit;
    if over {
        crate::audit::deny("rlimit-data", limit);
        crate::secstat::DATA_REFUSED.fetch_add(1, Ordering::Relaxed);
    }
    over
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Access {
    Read,
    Write,
    Exec,
}

/// A shared anonymous object (MAP_SHARED|MAP_ANONYMOUS, memfd): pages are made on demand and kept.
pub struct SharedAnon {
    pages: Spinlock<BTreeMap<u64, u64>>,
    wx: AtomicU64,
}

impl SharedAnon {
    pub fn new() -> Arc<SharedAnon> {
        Arc::new(SharedAnon { pages: Spinlock::new(BTreeMap::new()), wx: AtomicU64::new(0) })
    }
}

impl Backing for SharedAnon {
    fn get_page(&self, index: u64) -> Result<u64, Errno> {
        let mut p = self.pages.lock();
        if let Some(&pa) = p.get(&index) {
            return Ok(pa);
        }
        let pa = phys::alloc_ref().ok_or(ENOMEM)?;
        p.insert(index, pa);
        Ok(pa)
    }
    fn describe(&self) -> (u64, u64, String) {
        (0, 0, String::from("/dev/zero (deleted)"))
    }
    fn wx(&self) -> Option<&AtomicU64> {
        Some(&self.wx)
    }
}

impl Drop for SharedAnon {
    fn drop(&mut self) {
        for (_, pa) in core::mem::take(&mut *self.pages.lock()) {
            phys::put(pa);
        }
    }
}

impl Mm {
    pub fn new() -> Result<Arc<Mm>, Errno> {
        Mm::new_with_keys(crate::hardening::new_pac_keys())
    }

    fn new_with_keys(pac: [u64; 10]) -> Result<Arc<Mm>, Errno> {
        let mmap_top = crate::hardening::aslr_mmap_top();
        let root = phys::alloc_frame_user().ok_or(ENOMEM)?;
        let asid = match asid_alloc() {
            Some(a) => a,
            None => {
                phys::free_frame(root);
                return Err(ENOMEM);
            }
        };
        let mm = Arc::new(Mm {
            inner: Spinlock::new(MmInner {
                vmas: BTreeMap::new(),
                brk_start: 0,
                brk: 0,
                gen_: 0,
                stack_top: crate::hardening::aslr_stack_top(),
                mmap_top,
                gap: mmap_top,
            }),
            root,
            asid,
            pac,
        });
        mm.map_sigpage()?;
        Ok(mm)
    }

    /// Where this address space's `mmap` starts searching (downwards).
    pub fn mmap_top(&self) -> u64 {
        self.inner.lock().mmap_top
    }

    /// Top of the user stack of this address space (randomised by `Mm::new`).
    pub fn stack_top(&self) -> u64 {
        self.inner.lock().stack_top
    }

    /// The value for TTBR0_EL1.
    pub fn ttbr0(&self) -> u64 {
        self.root | (self.asid as u64) << 48
    }

    fn map_sigpage(&self) -> Result<(), Errno> {
        let pa = crate::signal::sigpage_frame();
        phys::get(pa);
        let mut g = self.inner.lock();
        g.vmas.insert(SIGPAGE, Vma::anon(SIGPAGE, SIGPAGE + PAGE_SIZE, PROT_READ | PROT_EXEC, "[sigpage]"));
        self.install(SIGPAGE, pa, PROT_READ | PROT_EXEC, false) // (install drops the reference again when it fails)
    }

    /// Install a leaf (the caller holds the lock and the reference for the mapping).  Replaces an existing entry
    /// (break-before-make).
    fn install(&self, va: u64, pa: u64, prot: u32, writable: bool) -> Result<(), Errno> {
        let Some(p) = pte_ptr(self.root, va, true) else {
            phys::put(pa); // no page-table memory: the mapping's reference must not leak with the error
            return Err(ENOMEM);
        };
        let old = unsafe { *p };
        if old & VALID != 0 {
            unsafe { *p = 0 };
            flush_va(self.asid, va);
            let opa = old & ADDR_MASK;
            if opa != pa {
                phys::put(opa);
            } else {
                phys::put(opa); // the caller took a reference for this mapping; the old one is dropped
            }
        }
        if prot & PROT_EXEC != 0 {
            sync_icache(pa);
        }
        unsafe {
            *p = pa | pte_bits(prot, writable);
            core::arch::asm!("dsb ishst", "isb", options(nostack));
        }
        Ok(())
    }

    fn pte(&self, va: u64) -> u64 {
        pte_ptr(self.root, va, false).map_or(0, |p| unsafe { *p })
    }

    // ---------------------------------------------------------------------------------------------------------
    // The mapping list
    // ---------------------------------------------------------------------------------------------------------

    fn overlaps(g: &MmInner, s: u64, e: u64) -> bool {
        if let Some((_, v)) = g.vmas.range(..e).next_back() {
            return v.end > s;
        }
        false
    }

    /// Remove every mapping in [s, e): split VMAs at the edges, drop the pages.
    fn unmap_locked(&self, g: &mut MmInner, s: u64, e: u64) {
        g.gen_ += 1;
        g.gap = g.mmap_top; // space was freed: search from the top again
        let keys: Vec<u64> = g.vmas.range(..e).filter(|(_, v)| v.end > s).map(|(&k, _)| k).collect();
        for k in keys {
            let v = g.vmas.remove(&k).unwrap();
            if v.start < s {
                let mut left = v.clone();
                left.end = s;
                left.file_len = left.file_len.min(s - v.start);
                g.vmas.insert(left.start, left);
            }
            if v.end > e {
                let mut right = v.clone();
                right.start = e;
                let d = e - v.start;
                right.off = v.off + d;
                right.file_len = v.file_len.saturating_sub(d);
                g.vmas.insert(right.start, right);
            }
            let (us, ue) = (v.start.max(s), v.end.min(e));
            self.zap(us, ue);
        }
    }

    /// Drop the page-table entries of [s, e).  The frames are released only after the TLB entries that could still
    /// reach them (threads of this process on other CPUs) are gone: a frame that is freed and handed to another process
    /// while a stale writable translation exists would be a cross-process write/read primitive.
    fn zap(&self, s: u64, e: u64) {
        use core::mem::MaybeUninit;
        const WINDOW: usize = 64;
        let mut va = s;
        // Not zero-initialised (that cost two 512-byte memsets on every munmap); only the first `n` slots are ever read.
        let mut pas = [const { MaybeUninit::<u64>::uninit() }; WINDOW];
        let mut vas = [const { MaybeUninit::<u64>::uninit() }; WINDOW];
        let mut n = 0usize;
        // SAFETY (both closures' uses below): slots 0..n of each array were written before the slice is made.
        let batch = |pas: &[MaybeUninit<u64>; WINDOW], vas: &[MaybeUninit<u64>; WINDOW], n: usize| unsafe {
            Self::release(self.asid, core::slice::from_raw_parts(pas.as_ptr() as *const u64, n), core::slice::from_raw_parts(vas.as_ptr() as *const u64, n));
        };
        while va < e {
            // Skip whole missing tables quickly.
            if let Some(p) = pte_ptr(self.root, va, false) {
                let old = unsafe { *p };
                if old & VALID != 0 {
                    unsafe { *p = 0 };
                    pas[n].write(old & ADDR_MASK);
                    vas[n].write(va);
                    n += 1;
                    if n == WINDOW {
                        batch(&pas, &vas, n);
                        n = 0;
                    }
                }
                va += PAGE_SIZE;
            } else {
                va = (va + (1 << 21)) & !((1 << 21) - 1);
            }
        }
        if n > 0 {
            batch(&pas, &vas, n);
        }
    }

    /// Flush the translations of `vas`, then drop the references on `pas`.
    fn release(asid: u16, pas: &[u64], vas: &[u64]) {
        if pas.len() > 16 {
            flush_asid(asid);
        } else {
            for &va in vas {
                flush_va(asid, va);
            }
        }
        for &pa in pas {
            phys::put(pa);
        }
    }

    pub fn munmap(&self, addr: u64, len: u64) -> Result<(), Errno> {
        if addr & (PAGE_SIZE - 1) != 0 || len == 0 {
            return Err(EINVAL);
        }
        let e = page_up_checked(len).and_then(|l| addr.checked_add(l)).filter(|&e| e <= USER_TOP).ok_or(EINVAL)?;
        let mut g = self.inner.lock();
        self.unmap_locked(&mut g, addr, e);
        Ok(())
    }

    /// First free gap of `len` bytes below MMAP_TOP (top-down), or the hint if it is free.
    fn find_gap(g: &MmInner, hint: u64, len: u64) -> Option<u64> {
        if hint != 0 {
            let h = page_down(hint);
            if h >= MMAP_MIN && h.checked_add(len).is_some_and(|e| e <= MMAP_TOP) && !Self::overlaps(g, h, h + len) {
                return Some(h);
            }
        }
        let mut top = g.gap.min(g.mmap_top);
        loop {
            let cand = top.checked_sub(len)?;
            if cand < MMAP_MIN {
                return None;
            }
            match g.vmas.range(..top).next_back() {
                Some((_, v)) if v.end > cand => top = v.start,
                _ => return Some(cand),
            }
        }
    }

    /// Create a mapping.  `file`: (object, offset).  Returns the address.
    pub fn mmap(
        &self,
        addr: u64,
        len: u64,
        prot: u32,
        flags: u64,
        file: Option<(Arc<dyn Backing>, u64)>,
        file_len_limit: u64,
        name: &'static str,
    ) -> Result<u64, Errno> {
        if len == 0 {
            return Err(EINVAL);
        }
        if prot & PROT_WRITE != 0 && prot & PROT_EXEC != 0 {
            return Err(EACCES); // W^X
        }
        let len = page_up_checked(len).filter(|&l| l <= USER_TOP).ok_or(ENOMEM)?;
        let shared = flags & MAP_SHARED != 0;
        if shared == (flags & MAP_PRIVATE != 0) {
            return Err(EINVAL);
        }
        if let Some((_, o)) = &file {
            // The offset arithmetic of the fault handler (`off + page offset`) must never overflow.
            if o & (PAGE_SIZE - 1) != 0 {
                return Err(EINVAL);
            }
            if o.checked_add(len).is_none_or(|e| e > i64::MAX as u64) {
                return Err(Errno(75)) // EOVERFLOW;
            }
        }
        let mut g = self.inner.lock();
        if g.vmas.len() >= MAX_MAP_COUNT {
            return Err(ENOMEM); // every VMA costs kernel heap: bound it like vm.max_map_count
        }
        if as_limit_exceeded(&g, len) {
            return Err(ENOMEM);
        }
        if !shared && prot & PROT_WRITE != 0 && data_limit_exceeded(&g, len) {
            return Err(ENOMEM); // RLIMIT_DATA
        }
        // W^X for file memory: refuse before anything is unmapped; the guard is held until the new VMA carries its tag.
        let mut _wx_guard = None;
        let (nw, nx) = (shared && prot & PROT_WRITE != 0, prot & PROT_EXEC != 0);
        if let Some((b, _)) = &file {
            if nw || nx {
                _wx_guard = Some(WX_LOCK.lock());
                if wx_conflict(b, nw, nx) {
                    crate::secstat::WX_FILE_REFUSED.fetch_add(1, Ordering::Relaxed);
                    crate::audit::deny("wx-file", prot as u64);
                    return Err(EACCES);
                }
            }
        }
        let fixed = flags & (MAP_FIXED | MAP_FIXED_NOREPLACE) != 0;
        let start = if fixed {
            if addr & (PAGE_SIZE - 1) != 0 || addr < MMAP_MIN.min(0x1000) || addr.checked_add(len).is_none_or(|e| e > USER_TOP) {
                return Err(EINVAL);
            }
            if flags & MAP_FIXED_NOREPLACE != 0 && flags & MAP_FIXED == 0 && Self::overlaps(&g, addr, addr + len) {
                return Err(EEXIST);
            }
            self.unmap_locked(&mut g, addr, addr + len);
            addr
        } else {
            let a = Self::find_gap(&g, addr, len).ok_or(ENOMEM)?;
            if a < g.gap {
                g.gap = a;
            }
            a
        };
        let (backing, off) = match file {
            Some((b, o)) => (Some(b), o),
            None => (None, 0),
        };
        let backing = if backing.is_none() && shared { Some(SharedAnon::new() as Arc<dyn Backing>) } else { backing };
        let file_len = if backing.is_some() { len.min(file_len_limit) } else { 0 };
        g.gen_ += 1;
        let mut vma = Vma { start, end: start + len, prot, shared, file: backing, tag: WxTag::none(), off, file_len, name };
        if vma.file.is_some() {
            vma.retag(); // anonymous private memory (the common case) has no file counters
        }
        g.vmas.insert(start, vma);
        Ok(start)
    }

    /// Add a mapping with exact placement (ELF loader, stack); replaces what is there.
    pub fn map_fixed(&self, mut v: Vma) -> Result<(), Errno> {
        let mut g = self.inner.lock();
        let _wx = WX_LOCK.lock();
        if let Some(b) = &v.file {
            if wx_conflict(b, v.shared && v.prot & PROT_WRITE != 0, v.prot & PROT_EXEC != 0) {
                crate::secstat::WX_FILE_REFUSED.fetch_add(1, Ordering::Relaxed);
                crate::audit::deny("wx-file", v.prot as u64);
                return Err(Errno(26)); // ETXTBSY: a program file that is mapped writable somewhere
            }
        }
        self.unmap_locked(&mut g, v.start, v.end);
        v.retag();
        g.gen_ += 1;
        g.vmas.insert(v.start, v);
        Ok(())
    }

    pub fn mprotect(&self, addr: u64, len: u64, prot: u32) -> Result<(), Errno> {
        if addr & (PAGE_SIZE - 1) != 0 {
            return Err(EINVAL);
        }
        if len == 0 {
            return Ok(());
        }
        if prot & PROT_WRITE != 0 && prot & PROT_EXEC != 0 {
            return Err(EACCES);
        }
        let e = page_up_checked(len).and_then(|l| addr.checked_add(l)).filter(|&e| e <= USER_TOP).ok_or(ENOMEM)?;
        let mut g = self.inner.lock();
        // Every byte must be mapped.
        let mut cur = addr;
        while cur < e {
            match g.vmas.range(..=cur).next_back() {
                Some((_, v)) if v.end > cur => cur = v.end,
                _ => return Err(ENOMEM),
            }
        }
        if prot & PROT_WRITE != 0 {
            let adds: u64 = g.vmas.range(..e).filter(|(_, v)| v.end > addr && !v.shared && v.prot & PROT_WRITE == 0 && v.name != "[stack]").map(|(_, v)| v.end.min(e) - v.start.max(addr)).sum();
            if adds > 0 && data_limit_exceeded(&g, adds) {
                return Err(ENOMEM); // RLIMIT_DATA: private memory becoming writable
            }
        }
        // W^X for file memory: work out the counters after the change (a split keeps the outer parts as they are) and refuse
        // when one object would have both a MAP_SHARED PROT_WRITE and a PROT_EXEC mapping.
        let mut _wx_guard = None;
        {
            let mut deltas: Vec<(*const AtomicU64, i64, i64)> = Vec::new();
            let (nw, nx) = (prot & PROT_WRITE != 0, prot & PROT_EXEC != 0);
            for (_, v) in g.vmas.range(..e).filter(|(_, v)| v.end > addr) {
                let Some(c) = v.file.as_ref().and_then(|b| b.wx()) else { continue };
                let (ow, ox) = ((v.shared && v.prot & PROT_WRITE != 0) as i64, (v.prot & PROT_EXEC != 0) as i64);
                let (s, t) = (v.start.max(addr), v.end.min(e));
                let outer = (v.start < s) as i64 + (v.end > t) as i64;
                let (dw, dx) = (-ow + ow * outer + (v.shared && nw) as i64, -ox + ox * outer + nx as i64);
                match deltas.iter_mut().find(|d| core::ptr::eq(d.0, c)) {
                    Some(d) => {
                        d.1 += dw;
                        d.2 += dx;
                    }
                    None => deltas.push((c as *const AtomicU64, dw, dx)),
                }
            }
            if !deltas.is_empty() {
                _wx_guard = Some(WX_LOCK.lock());
                for (c, dw, dx) in deltas {
                    let cur = unsafe { &*c }.load(Ordering::Acquire);
                    let (w, x) = ((cur & 0xffff_ffff) as i64 + dw, (cur >> 32) as i64 + dx);
                    if w > 0 && x > 0 && (dw > 0 || dx > 0) {
                        crate::secstat::WX_FILE_REFUSED.fetch_add(1, Ordering::Relaxed);
                        crate::audit::deny("wx-file", prot as u64);
                        return Err(EACCES);
                    }
                }
            }
        }
        g.gen_ += 1;
        let keys: Vec<u64> = g.vmas.range(..e).filter(|(_, v)| v.end > addr).map(|(&k, _)| k).collect();
        for k in keys {
            let v = g.vmas.remove(&k).unwrap();
            let (s, t) = (v.start.max(addr), v.end.min(e));
            if v.start < s {
                let mut l = v.clone();
                l.end = s;
                l.file_len = l.file_len.min(s - v.start);
                g.vmas.insert(l.start, l);
            }
            if v.end > t {
                let mut r = v.clone();
                r.start = t;
                r.off = v.off + (t - v.start);
                r.file_len = v.file_len.saturating_sub(t - v.start);
                g.vmas.insert(r.start, r);
            }
            let mut m = v.clone();
            m.start = s;
            m.end = t;
            m.off = v.off + (s - v.start);
            m.file_len = v.file_len.saturating_sub(s - v.start).min(t - s);
            m.prot = prot;
            m.retag(); // (uncounts the old rights)
            self.reprotect(&m, s, t);
            g.vmas.insert(s, m);
        }
        Ok(())
    }

    /// Bring the present PTEs of [s, e) in line with the new protection of `v`.
    fn reprotect(&self, v: &Vma, s: u64, e: u64) {
        let mut va = s;
        let mut downgraded = false;
        while va < e {
            let Some(p) = pte_ptr(self.root, va, false) else {
                va = (va + (1 << 21)) & !((1 << 21) - 1);
                continue;
            };
            let old = unsafe { *p };
            if old & VALID != 0 {
                let pa = old & ADDR_MASK;
                let writable = v.prot & PROT_WRITE != 0 && (v.shared || (phys::refcount(pa) == 1 && v.file.is_none()));
                let new = pa | pte_bits(v.prot, writable);
                if new != old {
                    // RW -> RO, or executable -> not: stale TLB entries must go.
                    if pte_prot_writable(old) && !pte_prot_writable(new) || (old & UXN == 0 && new & UXN != 0) || (old & AP_EL0 != 0 && new & AP_EL0 == 0) {
                        downgraded = true;
                    }
                    if v.prot & PROT_EXEC != 0 && old & UXN != 0 {
                        sync_icache(pa);
                    }
                    unsafe { *p = new };
                }
            }
            va += PAGE_SIZE;
        }
        unsafe { core::arch::asm!("dsb ishst", options(nostack)) };
        if downgraded || true {
            if (e - s) / PAGE_SIZE > 64 {
                flush_asid(self.asid);
            } else {
                let mut va = s;
                while va < e {
                    flush_va(self.asid, va);
                    va += PAGE_SIZE;
                }
            }
        }
    }

    pub fn madvise_dontneed(&self, addr: u64, len: u64) -> Result<(), Errno> {
        let e = page_up_checked(len).and_then(|l| addr.checked_add(l)).filter(|&e| e <= USER_TOP).ok_or(EINVAL)?;
        let g = self.inner.lock();
        // Only private anonymous memory loses its contents.
        let keys: Vec<(u64, u64)> = g
            .vmas
            .range(..e)
            .filter(|(_, v)| v.end > addr && v.file.is_none() && !v.shared && v.name != "[sigpage]")
            .map(|(_, v)| (v.start.max(addr), v.end.min(e)))
            .collect();
        for (s, t) in keys {
            self.zap(s, t);
        }
        Ok(())
    }

    pub fn mremap(&self, old: u64, old_len: u64, new_len: u64, flags: u64, new_addr: u64) -> Result<u64, Errno> {
        const MAYMOVE: u64 = 1;
        const FIXED: u64 = 2;
        if old & (PAGE_SIZE - 1) != 0 || new_len == 0 || flags & !(MAYMOVE | FIXED | 4) != 0 || flags & FIXED != 0 && flags & MAYMOVE == 0 {
            return Err(EINVAL);
        }
        // Every length and end address below comes from user space: no unchecked arithmetic.
        let old_len = page_up_checked(old_len).filter(|&l| l <= USER_TOP).ok_or(EINVAL)?;
        let new_len = page_up_checked(new_len).filter(|&l| l <= USER_TOP).ok_or(ENOMEM)?;
        let old_end = old.checked_add(old_len).filter(|&e| e <= USER_TOP).ok_or(EFAULT)?;
        let mut g = self.inner.lock();
        let v = match g.vmas.range(..=old).next_back() {
            Some((_, v)) if v.end >= old_end && v.start <= old && old_len > 0 => v.clone(),
            _ => return Err(EFAULT),
        };
        if new_len <= old_len && flags & FIXED == 0 {
            if new_len < old_len {
                self.unmap_locked(&mut g, old + new_len, old_end);
            }
            return Ok(old);
        }
        if as_limit_exceeded(&g, new_len.saturating_sub(old_len)) {
            return Err(ENOMEM);
        }
        // Grow in place if the next bytes are free and the VMA ends there.
        if flags & FIXED == 0 {
            let new_end = old.checked_add(new_len).filter(|&e| e <= STACK_TOP).ok_or(ENOMEM)?;
            if v.end == old_end && !Self::overlaps(&g, v.end, new_end) {
                g.gen_ += 1;
                let m = g.vmas.get_mut(&v.start).unwrap();
                m.end = new_end;
                return Ok(old);
            }
        }
        if flags & MAYMOVE == 0 {
            return Err(ENOMEM);
        }
        if g.vmas.len() >= MAX_MAP_COUNT {
            return Err(ENOMEM);
        }
        // Moving to a smaller size (MREMAP_FIXED): the tail is simply unmapped.
        let (old_len, old_end) = if new_len < old_len {
            self.unmap_locked(&mut g, old + new_len, old_end);
            (new_len, old + new_len)
        } else {
            (old_len, old_end)
        };
        let dest = if flags & FIXED != 0 {
            let dest_end = new_addr.checked_add(new_len).filter(|&e| e <= USER_TOP);
            let Some(dest_end) = dest_end else { return Err(EINVAL) };
            if new_addr & (PAGE_SIZE - 1) != 0 || new_addr < MMAP_MIN.min(0x1000) || (new_addr < old_end && dest_end > old) {
                return Err(EINVAL); // unaligned, null page, or overlapping the source
            }
            self.unmap_locked(&mut g, new_addr, dest_end);
            new_addr
        } else {
            let a = Self::find_gap(&g, 0, new_len).ok_or(ENOMEM)?;
            if a < g.gap {
                g.gap = a;
            }
            a
        };
        // Make sure the destination tables exist before anything moves: running out of page-table memory half way
        // through the move would lose pages.
        let mut o = 0;
        while o < old_len {
            if pte_ptr(self.root, old + o, false).is_some_and(|p| unsafe { *p } & VALID != 0) && pte_ptr(self.root, dest + o, true).is_none() {
                return Err(ENOMEM);
            }
            o += PAGE_SIZE;
        }
        // Move the PTEs, then the mapping.
        let mut nv = v.clone();
        nv.off = v.off + (old - v.start);
        nv.start = dest;
        nv.end = dest + new_len;
        nv.file_len = v.file_len.saturating_sub(old - v.start).min(old_len);
        g.gen_ += 1;
        g.vmas.insert(dest, nv);
        let mut o = 0;
        while o < old_len {
            if let Some(p) = pte_ptr(self.root, old + o, false) {
                let e = unsafe { *p };
                if e & VALID != 0 {
                    unsafe { *p = 0 };
                    // (cannot fail: created above)
                    if let Some(q) = pte_ptr(self.root, dest + o, true) {
                        unsafe { *q = e };
                    } else {
                        phys::put(e & ADDR_MASK);
                    }
                }
            }
            o += PAGE_SIZE;
        }
        flush_asid(self.asid);
        // Remove the old range's VMA part without touching pages (already moved).
        let keys: Vec<u64> = g.vmas.range(..old_end).filter(|(_, v)| v.end > old).map(|(&k, _)| k).collect();
        for k in keys {
            if k == dest {
                continue;
            }
            let ov = g.vmas.remove(&k).unwrap();
            if ov.start < old {
                let mut l = ov.clone();
                l.end = old;
                g.vmas.insert(l.start, l);
            }
            if ov.end > old_end {
                let mut r = ov.clone();
                r.start = old_end;
                r.off = ov.off + (r.start - ov.start);
                r.file_len = ov.file_len.saturating_sub(r.start - ov.start);
                g.vmas.insert(r.start, r);
            }
        }
        Ok(dest)
    }

    /// brk(2): returns the new break (or the old one when the request cannot be met).
    pub fn set_brk(&self, req: u64) -> u64 {
        let mut g = self.inner.lock();
        if req == 0 || req < g.brk_start {
            return g.brk;
        }
        let Some(new) = page_up_checked(req) else { return g.brk };
        let cur = page_up(g.brk);
        let start = g.brk_start;
        if new > cur {
            if new > MMAP_TOP - (1 << 30) || Self::overlaps(&g, cur, new) || as_limit_exceeded(&g, new - cur) || data_limit_exceeded(&g, new - cur) {
                return g.brk;
            }
            g.gen_ += 1;
            // Extend the heap mapping that ends at the old break; if there is none (nothing yet, or something else - a guard
            // page placed at the start of the heap by the C runtime - sits where the list expects it), start a new one at the
            // old break.  (The old code extended whatever VMA had the key `brk_start`, which could be that guard page.)
            let ext = g.vmas.range(..cur).next_back().filter(|(_, v)| v.name == "[heap]" && v.end == cur && v.prot == PROT_READ | PROT_WRITE).map(|(&k, _)| k);
            match ext {
                Some(k) => g.vmas.get_mut(&k).unwrap().end = new,
                None => {
                    g.vmas.insert(cur, Vma::anon(cur, new, PROT_READ | PROT_WRITE, "[heap]"));
                }
            }
        } else if new < cur {
            if new <= start {
                self.unmap_locked(&mut g, start, cur);
            } else {
                self.unmap_locked(&mut g, new, cur);
            }
        }
        g.brk = req;
        req
    }

    pub fn init_brk(&self, at: u64) {
        let mut g = self.inner.lock();
        let at = page_up(at);
        g.brk_start = at;
        g.brk = at;
    }

    // ---------------------------------------------------------------------------------------------------------
    // Faults
    // ---------------------------------------------------------------------------------------------------------

    /// Resolve a fault at `va`.  Ok: retry the access.  Err(EFAULT): no mapping or no permission.
    pub fn fault(&self, va: u64, acc: Access) -> Result<(), Errno> {
        if va >= USER_TOP {
            return Err(EFAULT);
        }
        loop {
            let mut g = self.inner.lock();
            let v = match g.vmas.range(..=va).next_back() {
                Some((_, v)) if v.end > va => v.clone(),
                _ => return Err(EFAULT),
            };
            if v.name == "[stack]" && g.stack_top.wrapping_sub(va) > crate::cred::stack_limit() {
                // RLIMIT_STACK: the stack is one fixed 8 MiB mapping; a lower soft limit makes its deep end unreachable
                crate::audit::deny("rlimit-stack", va);
                crate::secstat::STACK_REFUSED.fetch_add(1, Ordering::Relaxed);
                return Err(EFAULT);
            }
            let need = match acc {
                Access::Read => PROT_READ,
                Access::Write => PROT_WRITE,
                Access::Exec => PROT_EXEC,
            };
            if v.prot & need == 0 || (acc == Access::Exec && v.prot & PROT_READ == 0 && false) {
                return Err(EFAULT);
            }
            if acc == Access::Read && v.prot & (PROT_READ | PROT_EXEC) == 0 {
                return Err(EFAULT);
            }
            let page = page_down(va);
            let pte = self.pte(page);
            let idx = (page - v.start + v.off) / PAGE_SIZE;
            let in_file = v.file.is_some() && page - v.start < v.file_len;
            if pte & VALID != 0 {
                if acc == Access::Write && !pte_prot_writable(pte) || pte & AP_EL0 == 0 {
                    // Permission fault on a mapped page: copy-on-write, or a mprotect upgrade.
                    let pa = pte & ADDR_MASK;
                    if v.prot & PROT_WRITE == 0 {
                        return Err(EFAULT);
                    }
                    if v.shared {
                        // Shared mapping that became writable: just allow it.
                        let p = pte_ptr(self.root, page, false).unwrap();
                        unsafe { *p = pa | pte_bits(v.prot, true) };
                        flush_va(self.asid, page);
                        return Ok(());
                    }
                    if phys::refcount(pa) == 1 && !in_file_backed_cache(&v) {
                        let p = pte_ptr(self.root, page, false).unwrap();
                        unsafe { *p = pa | pte_bits(v.prot, true) };
                        flush_va(self.asid, page);
                        return Ok(());
                    }
                    let new = phys::alloc_ref().ok_or(ENOMEM)?;
                    unsafe { core::ptr::copy_nonoverlapping(phys_to_virt(pa) as *const u8, phys_to_virt(new) as *mut u8, 4096) };
                    // `install` drops the old frame's reference (the mapping's), the new one is ours.
                    self.install(page, new, v.prot, true)?;
                    return Ok(());
                }
                return Ok(()); // somebody else resolved it
            }
            // Not present.
            if !in_file {
                match &v.file {
                    Some(_) if v.shared => {} // falls to the backing below (shared anonymous pages beyond file_len cannot happen)
                    _ => {
                        let pa = phys::alloc_ref().ok_or(ENOMEM)?;
                        self.install(page, pa, v.prot, true)?;
                        return Ok(());
                    }
                }
            }
            let backing = v.file.clone().unwrap();
            let gen_ = g.gen_;
            drop(g);
            let src = backing.get_page(idx)?;
            let g = self.inner.lock();
            if g.gen_ != gen_ {
                continue; // the mapping list changed while we waited: look again
            }
            if self.pte(page) & VALID != 0 {
                continue;
            }
            if v.shared {
                phys::get(src);
                self.install(page, src, v.prot, true)?;
                return Ok(());
            }
            // Private file page: map the cache page read-only, or copy it right away on a write fault (or
            // when the tail of the page lies beyond the end of the file data and must read as zeros).
            let tail = page + PAGE_SIZE > v.start + v.file_len;
            if acc == Access::Write || tail {
                let new = phys::alloc_ref().ok_or(ENOMEM)?;
                unsafe { core::ptr::copy_nonoverlapping(phys_to_virt(src) as *const u8, phys_to_virt(new) as *mut u8, 4096) };
                if tail {
                    let keep = (v.start + v.file_len - page) as usize;
                    unsafe { core::ptr::write_bytes((phys_to_virt(new) as *mut u8).add(keep), 0, 4096 - keep) };
                }
                self.install(page, new, v.prot, true)?;
            } else {
                phys::get(src);
                self.install(page, src, v.prot, false)?;
            }
            return Ok(());
        }
    }

    /// `va` lies in a private mapping, anonymous or file-backed (the ELF data/bss, brk heap, stacks): its frame can change by
    /// copy-on-write (after a fork), so a futex there is keyed by (mm, address), not by the frame.
    /// (A file-backed private page was left out once: a musl lock in .bss/.data was waited on under its old frame, the unlocker's
    /// write copied the page and woke the new frame's key: a lost wakeup, m5-net hung ~15% of the runs under host load.)
    pub fn is_private_anon(&self, va: u64) -> bool {
        let g = self.inner.lock();
        g.vmas.range(..=va).next_back().is_some_and(|(_, v)| va < v.end && !v.shared)
    }

    /// Run `f(kernel pointer, bytes available in this page)` on the frame behind `va`, faulting it in first.
    pub fn with_page<R>(&self, va: u64, write: bool, f: impl FnOnce(*mut u8, usize) -> R) -> Result<R, Errno> {
        if va >= USER_TOP {
            return Err(EFAULT);
        }
        let mut f = Some(f);
        for _ in 0..4 {
            {
                let _g = self.inner.lock();
                let e = self.pte(va);
                if e & VALID != 0 && e & AP_EL0 != 0 && (!write || pte_prot_writable(e)) {
                    let off = (va & (PAGE_SIZE - 1)) as usize;
                    let p = (phys_to_virt(e & ADDR_MASK) + off as u64) as *mut u8;
                    return Ok((f.take().unwrap())(p, PAGE_SIZE as usize - off));
                }
            }
            self.fault(va, if write { Access::Write } else { Access::Read })?;
        }
        Err(EFAULT)
    }

    pub fn read(&self, mut va: u64, mut buf: &mut [u8]) -> Result<(), Errno> {
        while !buf.is_empty() {
            let n = self.with_page(va, false, |p, avail| {
                let n = avail.min(buf.len());
                unsafe { core::ptr::copy_nonoverlapping(p, buf.as_mut_ptr(), n) };
                n
            })?;
            va += n as u64;
            buf = &mut buf[n..];
        }
        Ok(())
    }

    pub fn write(&self, mut va: u64, mut buf: &[u8]) -> Result<(), Errno> {
        while !buf.is_empty() {
            let n = self.with_page(va, true, |p, avail| {
                let n = avail.min(buf.len());
                unsafe { core::ptr::copy_nonoverlapping(buf.as_ptr(), p, n) };
                n
            })?;
            va += n as u64;
            buf = &buf[n..];
        }
        Ok(())
    }

    /// Run `f` on the frame holding a 4-byte aligned user word (futex).
    pub fn with_word<R>(&self, va: u64, write: bool, f: impl FnOnce(&core::sync::atomic::AtomicU32) -> R) -> Result<R, Errno> {
        if va & 3 != 0 {
            return Err(EINVAL);
        }
        self.with_page(va, write, |p, _| f(unsafe { &*(p as *const core::sync::atomic::AtomicU32) }))
    }

    /// Does `va` currently have a page-table entry? (mincore)
    pub fn present(&self, va: u64) -> bool {
        let _g = self.inner.lock();
        self.pte(page_down(va)) & VALID != 0
    }

    /// The mapping that contains `va`, if any.
    pub fn find(&self, va: u64) -> Option<Vma> {
        let g = self.inner.lock();
        g.vmas.range(..=va).next_back().filter(|(_, v)| v.end > va).map(|(_, v)| v.clone())
    }

    /// Is [s, e) entirely inside mappings?
    pub fn covered(&self, s: u64, e: u64) -> bool {
        let g = self.inner.lock();
        let mut cur = s;
        while cur < e {
            match g.vmas.range(..=cur).next_back() {
                Some((_, v)) if v.end > cur => cur = v.end,
                _ => return false,
            }
        }
        true
    }

    // ---------------------------------------------------------------------------------------------------------
    // fork
    // ---------------------------------------------------------------------------------------------------------

    pub fn fork(&self) -> Result<Arc<Mm>, Errno> {
        let child = Mm::new_with_keys(self.pac)?; // fork keeps the pointer authentication keys, exec makes new ones
        let g = self.inner.lock();
        let mut c = child.inner.lock();
        c.vmas = g.vmas.clone();
        c.brk = g.brk;
        c.brk_start = g.brk_start;
        c.stack_top = g.stack_top;
        c.mmap_top = g.mmap_top;
        c.gap = g.mmap_top;
        let mut downgraded = false;
        let mut err = None;
        'outer: for v in g.vmas.values() {
            if v.name == "[sigpage]" {
                continue;
            }
            let mut va = v.start;
            while va < v.end {
                let Some(p0) = pte_ptr(self.root, va, false) else {
                    va = (va + (1 << 21)) & !((1 << 21) - 1);
                    continue;
                };
                // The rest of this last-level table (or of the VMA): the entries are consecutive, no need to walk from the root for each page.
                let chunk_end = v.end.min((va | ((1 << 21) - 1)) + 1);
                let n = ((chunk_end - va) / PAGE_SIZE) as usize;
                let mut qbase: Option<(*mut u64, usize)> = None; // child's entry for page `i0` of this chunk
                for i in 0..n {
                    let p = unsafe { p0.add(i) };
                    let e = unsafe { *p };
                    if e & VALID == 0 {
                        continue;
                    }
                    let pa = e & ADDR_MASK;
                    // The child's table first: when it cannot be made nothing has been referenced or downgraded for this page.
                    let q = match qbase {
                        Some((qb, i0)) => unsafe { qb.add(i - i0) },
                        None => match pte_ptr(child.root, va + i as u64 * PAGE_SIZE, true) {
                            Some(q) => {
                                qbase = Some((q, i));
                                q
                            }
                            None => {
                                err = Some(ENOMEM);
                                break 'outer;
                            }
                        },
                    };
                    let mut ce = e;
                    if !v.shared && pte_prot_writable(e) && v.prot & PROT_WRITE != 0 {
                        // Copy-on-write: read-only in both.
                        ce |= AP_RO;
                        unsafe { *p = ce };
                        downgraded = true;
                    }
                    phys::get(pa);
                    unsafe { *q = ce };
                }
                va = chunk_end;
            }
        }
        drop(c);
        if downgraded {
            flush_asid(self.asid);
        }
        drop(g);
        match err {
            // The half-built child is dropped here: its Drop releases every reference it took and its tables.
            Some(e) => Err(e),
            None => Ok(child),
        }
    }

    /// Text of /proc/<pid>/maps.
    pub fn maps(&self) -> String {
        use core::fmt::Write;
        let g = self.inner.lock();
        let mut s = String::new();
        for v in g.vmas.values() {
            let (dev, ino, path) = match &v.file {
                Some(f) => f.describe(),
                None => (0, 0, String::new()),
            };
            let path = if path.is_empty() { String::from(v.name) } else { path };
            let _ = writeln!(
                s,
                "{:08x}-{:08x} {}{}{}{} {:08x} {:02x}:{:02x} {} {}",
                v.start,
                v.end,
                if v.prot & PROT_READ != 0 { 'r' } else { '-' },
                if v.prot & PROT_WRITE != 0 { 'w' } else { '-' },
                if v.prot & PROT_EXEC != 0 { 'x' } else { '-' },
                if v.shared { 's' } else { 'p' },
                v.off,
                dev >> 8,
                dev & 0xff,
                ino,
                path
            );
        }
        s
    }

    /// (total mapped bytes, brk start, brk, stack top) for /proc/PID/stat and status.
    pub fn vm_info(&self) -> (u64, u64, u64, u64) {
        let g = self.inner.lock();
        (g.vmas.values().map(|v| v.end - v.start).sum(), g.brk_start, g.brk, g.stack_top)
    }

    pub fn resident_pages(&self) -> u64 {
        let g = self.inner.lock();
        let mut n = 0;
        for v in g.vmas.values() {
            let mut va = v.start;
            while va < v.end {
                match pte_ptr(self.root, va, false) {
                    Some(p) => {
                        n += (unsafe { *p } & VALID) as u64;
                        va += PAGE_SIZE;
                    }
                    None => va = (va + (1 << 21)) & !((1 << 21) - 1),
                }
            }
        }
        n
    }
}

/// A private mapping whose page may be the page cache's own frame (refcount > 1 anyway), so refcount decides.
fn in_file_backed_cache(_v: &Vma) -> bool {
    false
}

impl Drop for Mm {
    fn drop(&mut self) {
        // Pages and then the tables themselves.
        fn free_tables(t: u64, level: usize) {
            let p = tbl(t);
            // Eight entries per step: most tables are nearly empty (with ASLR a process owns several tables with a few entries each),
            // and testing them one by one made exit the slowest part of fork+exit+wait.
            for g in 0..64 {
                let base = g * 8;
                let mut any = 0u64;
                for j in 0..8 {
                    any |= unsafe { *p.add(base + j) };
                }
                if any & VALID == 0 {
                    continue;
                }
                for j in 0..8 {
                    let e = unsafe { *p.add(base + j) };
                    if e & VALID == 0 {
                        continue;
                    }
                    if level == 3 {
                        phys::put(e & ADDR_MASK);
                    } else {
                        free_tables(e & ADDR_MASK, level + 1);
                    }
                }
            }
            phys::free_frame(t);
        }
        free_tables(self.root, 0);
        asid_free(self.asid);
    }
}
