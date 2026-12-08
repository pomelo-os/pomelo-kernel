// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! x86_64 4-level page tables.
//!
//! Kernel virtual address space
//!
//! | range                         | contents                                   |
//! |-------------------------------|--------------------------------------------|
//! | `PHYS_OFFSET` + phys          | direct map of all RAM, **never executable**|
//! | `KERNEL_VMA` + phys           | kernel image: text RX, rodata R, data RW   |
//!
//! Strict W^X holds for the kernel: no page is ever both writable and
//! executable, and the direct-map alias of kernel text/rodata is read-only.

use super::phys;
use crate::arch::cpu;
use core::sync::atomic::{AtomicU64, Ordering};

pub const PAGE_SIZE: u64 = 4096;
pub const PHYS_OFFSET: u64 = 0xffff_8000_0000_0000;
pub const KERNEL_VMA: u64 = 0xffff_ffff_8000_0000;
const HUGE_2M: u64 = 2 << 20;
const HUGE_1G: u64 = 1 << 30;
/// Region for per-process kernel stacks (each surrounded by unmapped guard pages).
pub const KSTACK_BASE: u64 = 0xffff_c000_0000_0000;
/// Region where device memory (PCI BARs) is mapped.
pub const MMIO_BASE: u64 = 0xffff_d000_0000_0000;
const MMIO_SIZE: u64 = 1 << 36;
pub const PTE_PWT: u64 = 1 << 3;
pub const PTE_PCD: u64 = 1 << 4;

pub const PTE_P: u64 = 1 << 0;
pub const PTE_W: u64 = 1 << 1;
pub const PTE_U: u64 = 1 << 2;
pub const PTE_PS: u64 = 1 << 7;
pub const PTE_G: u64 = 1 << 8;
pub const PTE_NX: u64 = 1 << 63;
pub const PTE_ADDR: u64 = 0x000f_ffff_ffff_f000;

static KERNEL_ROOT: AtomicU64 = AtomicU64::new(0);

/// How far the kernel image sits above the physical address it was linked
/// for (`__kernel_phys_start`).  Zero for PVH boots, which load an ELF at its
/// link address; a UEFI loader may place the image wherever it found memory,
/// because the kernel only depends on its virtual addresses.
static KERNEL_PHYS_DELTA: AtomicU64 = AtomicU64::new(0);

/// Record where the loader put the image.  Call before `phys::init`.
pub fn set_kernel_phys_delta(delta: u64) {
    KERNEL_PHYS_DELTA.store(delta, Ordering::Relaxed);
}

/// Physical address backing the kernel-image virtual address `va`.
pub fn kernel_virt_to_phys(va: u64) -> u64 {
    va - KERNEL_VMA + KERNEL_PHYS_DELTA.load(Ordering::Relaxed)
}
static KERNEL_TABLE_FRAMES: AtomicU64 = AtomicU64::new(0);
/// Page-table frames `walk` linked in, per CPU (so that a caller can count what its own walk created while other
/// CPUs allocate and free frames concurrently).
static TABLES_LINKED: [AtomicU64; crate::arch::acpi::MAX_CPUS] = [const { AtomicU64::new(0) }; crate::arch::acpi::MAX_CPUS];

fn tables_linked() -> u64 {
    TABLES_LINKED[crate::arch::gdt::cpu_id()].load(Ordering::Relaxed)
}

/// Frames permanently used by kernel page tables created after boot.
pub fn kernel_table_frames() -> usize {
    KERNEL_TABLE_FRAMES.load(Ordering::Relaxed) as usize
}

pub const fn page_down(v: u64) -> u64 {
    v & !(PAGE_SIZE - 1)
}

/// Round up to a page boundary; `None` on overflow.
pub const fn page_up(v: u64) -> Option<u64> {
    match v.checked_add(PAGE_SIZE - 1) {
        Some(x) => Some(x & !(PAGE_SIZE - 1)),
        None => None,
    }
}

/// End of the direct map (set by `init`).
static DIRECT_END: AtomicU64 = AtomicU64::new(0);

/// The physical address of `len` bytes at kernel address `va`, if that range
/// lies in the direct map (where consecutive addresses are consecutive in
/// physical memory): the heap and page-cache frames do, stacks and statics do not.
pub fn direct_phys(va: u64, len: usize) -> Option<u64> {
    let end = va.checked_add(len as u64)?;
    (va >= PHYS_OFFSET && end <= DIRECT_END.load(Ordering::Relaxed)).then(|| va - PHYS_OFFSET)
}

#[inline]
pub const fn phys_to_virt(pa: u64) -> u64 {
    PHYS_OFFSET + pa
}

/// Physical address of the kernel's own top-level table.
pub fn kernel_root() -> u64 {
    KERNEL_ROOT.load(Ordering::Relaxed)
}

/// # Safety
/// `pa` must be a page-table frame owned by the caller.
unsafe fn table<'a>(pa: u64) -> &'a mut [u64; 512] {
    unsafe { &mut *(phys_to_virt(pa) as *mut [u64; 512]) }
}

const fn index(va: u64, level: u32) -> usize {
    ((va >> (12 + 9 * level)) & 0x1ff) as usize
}

/// Find the leaf PTE slot for `va` in the tree rooted at `root`.
///
/// With `create = Some(flags)` missing intermediate tables are allocated and
/// linked with `flags`; `None` is then returned only when out of memory.
///
/// # Safety
/// `root` must be a valid top-level table that the caller has exclusive access to.
pub unsafe fn walk(root: u64, va: u64, create: Option<u64>) -> Option<*mut u64> {
    unsafe {
        let mut tbl = root;
        for level in (1..=3).rev() {
            // Intermediate tables are linked with a compare-and-swap: page faults of several threads of one
            // address space walk (and extend) the same tree concurrently under the shared lock.
            let entry = core::sync::atomic::AtomicU64::from_ptr(&mut table(tbl)[index(va, level)]);
            let mut e = entry.load(Ordering::Acquire);
            if e & PTE_P == 0 {
                let flags = create?;
                let new = phys::alloc_frame()? | flags;
                match entry.compare_exchange(e, new, Ordering::AcqRel, Ordering::Acquire) {
                    Ok(_) => {
                        e = new;
                        TABLES_LINKED[crate::arch::gdt::cpu_id()].fetch_add(1, Ordering::Relaxed);
                    }
                    Err(cur) => {
                        phys::free_frame(new & PTE_ADDR);
                        e = cur;
                    }
                }
            } else {
                assert!(e & PTE_PS == 0, "walk: unexpected huge page at {va:#x}");
            }
            tbl = e & PTE_ADDR;
        }
        Some(&mut table(tbl)[index(va, 0)] as *mut u64)
    }
}

/// Call `f(va, pte)` for every present leaf entry in `[start, end)`,
/// skipping unpopulated subtrees.
///
/// # Safety
/// Same requirements as [`walk`].
pub unsafe fn for_each_present(root: u64, start: u64, end: u64, f: &mut impl FnMut(u64, &mut u64)) {
    unsafe fn visit(tbl: u64, level: u32, base: u64, start: u64, end: u64, f: &mut impl FnMut(u64, &mut u64)) {
        let span = 1u64 << (12 + 9 * level);
        let first = if start > base { ((start - base) / span) as usize } else { 0 };
        for i in first..512 {
            let va = base + i as u64 * span;
            if va >= end {
                break;
            }
            let entry = unsafe { &mut table(tbl)[i] };
            if *entry & PTE_P == 0 {
                continue;
            }
            if level == 0 {
                f(va, entry);
            } else {
                unsafe { visit(*entry & PTE_ADDR, level - 1, va, start, end, f) };
            }
        }
    }
    unsafe { visit(root, 3, 0, start, end, f) }
}

/// Free every page-table frame reachable from the lower (user) half of `root`,
/// and `root` itself.  Leaf frames must already have been released.
///
/// # Safety
/// The tree must not be active on any CPU and must not be used afterwards.
pub unsafe fn free_user_tables(root: u64) {
    unsafe fn free_level(tbl: u64, level: u32, entries: usize) {
        for i in 0..entries {
            let entry = unsafe { table(tbl)[i] };
            if entry & PTE_P != 0 && level > 1 {
                unsafe { free_level(entry & PTE_ADDR, level - 1, 512) };
            }
            if entry & PTE_P != 0 {
                phys::free_frame(entry & PTE_ADDR);
            }
        }
    }
    unsafe {
        free_level(root, 3, 256);
        phys::free_frame(root);
    }
}

/// Allocate a top-level table for a new address space: empty user half,
/// kernel half shared with every other address space.
pub fn new_user_root() -> Option<u64> {
    let root = phys::alloc_frame()?;
    unsafe {
        let src = table(kernel_root());
        let dst = table(root);
        dst[256..].copy_from_slice(&src[256..]);
    }
    Some(root)
}

unsafe fn map_4k(root: u64, va: u64, pa: u64, flags: u64) {
    unsafe {
        let pte = walk(root, va, Some(PTE_P | PTE_W)).expect("out of memory building kernel page tables");
        *pte = pa | flags;
    }
}

unsafe fn map_2m(root: u64, va: u64, pa: u64, flags: u64) {
    unsafe {
        let mut tbl = root;
        for level in (2..=3).rev() {
            let entry = &mut table(tbl)[index(va, level)];
            if *entry & PTE_P == 0 {
                *entry = phys::alloc_frame().expect("out of memory building kernel page tables") | PTE_P | PTE_W;
            }
            tbl = *entry & PTE_ADDR;
        }
        table(tbl)[index(va, 1)] = pa | flags | PTE_PS;
    }
}

/// A 1 GiB mapping in the PDPT: one entry instead of a 4 KiB directory of 512 (a TiB of RAM needs 8 KiB of
/// tables instead of 8 MiB, and builds in microseconds instead of hundreds of milliseconds).
unsafe fn map_1g(root: u64, va: u64, pa: u64, flags: u64) {
    unsafe {
        let entry = &mut table(root)[index(va, 3)];
        if *entry & PTE_P == 0 {
            *entry = phys::alloc_frame().expect("out of memory building kernel page tables") | PTE_P | PTE_W;
        }
        table(*entry & PTE_ADDR)[index(va, 2)] = pa | flags | PTE_PS;
    }
}

unsafe extern "C" {
    static __text_start: u8;
    static __text_end: u8;
    static __rodata_start: u8;
    static __rodata_end: u8;
    static __data_start: u8;
    static __bss_end: u8;
    static __stack_guard: u8;
}

/// Build the final kernel page tables and switch to them.
///
/// # Safety
/// Call once during boot, after `phys::init`, while still on the boot tables.
pub unsafe fn init(max_phys: u64) {
    DIRECT_END.store(PHYS_OFFSET + max_phys, Ordering::Relaxed);
    cpu::enable_global_pages();
    let root = phys::alloc_frame().expect("no memory for kernel page tables");

    let text = (&raw const __text_start as u64, &raw const __text_end as u64);
    let rodata = (&raw const __rodata_start as u64, &raw const __rodata_end as u64);
    let data = (&raw const __data_start as u64, &raw const __bss_end as u64);
    let guard = &raw const __stack_guard as u64;
    let (kstart, kend) = phys::kernel_phys_range();
    // Physical range of text + rodata: read-only through the direct map too.
    let ro = (kernel_virt_to_phys(text.0), kernel_virt_to_phys(rodata.1));

    unsafe {
        // 1. Direct map: all RAM, read/write, never executable.
        // Where the CPU has 1 GiB pages (CPUID.80000001H:EDX[26]) every 1 GiB span that lies wholly inside the
        // range and does not hold the kernel image is one entry; the rest is 2 MiB pages (4 KiB around the image).
        let gb_pages = cpu::cpuid(0x8000_0000, 0).0 >= 0x8000_0001 && cpu::cpuid(0x8000_0001, 0).3 & (1 << 26) != 0;
        let mut pa = 0;
        while pa < max_phys {
            if gb_pages && pa % HUGE_1G == 0 && pa + HUGE_1G <= max_phys && (pa + HUGE_1G <= kstart || pa >= kend) {
                map_1g(root, PHYS_OFFSET + pa, pa, PTE_P | PTE_W | PTE_G | PTE_NX);
                pa += HUGE_1G;
                continue;
            }
            if pa + HUGE_2M > kstart && pa < kend {
                let mut p = pa;
                while p < pa + HUGE_2M {
                    let w = if p >= ro.0 && p < ro.1 { 0 } else { PTE_W };
                    map_4k(root, PHYS_OFFSET + p, p, PTE_P | w | PTE_G | PTE_NX);
                    p += PAGE_SIZE;
                }
            } else {
                map_2m(root, PHYS_OFFSET + pa, pa, PTE_P | PTE_W | PTE_G | PTE_NX);
            }
            pa += HUGE_2M;
        }

        // 2. Kernel image with per-section permissions.
        let map_range = |start: u64, end: u64, flags: u64| {
            let mut va = start;
            while va < end {
                if va != guard {
                    map_4k(root, va, kernel_virt_to_phys(va), flags);
                }
                va += PAGE_SIZE;
            }
        };
        map_range(text.0, text.1, PTE_P | PTE_G); // RX
        map_range(rodata.0, rodata.1, PTE_P | PTE_G | PTE_NX); // R
        map_range(data.0, data.1, PTE_P | PTE_W | PTE_G | PTE_NX); // RW

        // 3. Pre-create the top-level slot of the kernel stack region so every
        //    address space (they copy the kernel half at creation) shares it.
        table(root)[index(KSTACK_BASE, 3)] =
            phys::alloc_frame().expect("no memory for kernel page tables") | PTE_P | PTE_W;
        table(root)[index(MMIO_BASE, 3)] =
            phys::alloc_frame().expect("no memory for kernel page tables") | PTE_P | PTE_W;

        KERNEL_ROOT.store(root, Ordering::Relaxed);
        cpu::write_cr3(root);
    }
}

/// Map one kernel page (read/write, non-executable) in the shared kernel half.
/// Returns false when out of memory.
///
/// # Safety
/// `va` must lie in a kernel region whose top-level slot existed before any
/// user address space was created (currently: the kernel stack region).
pub unsafe fn kmap(va: u64, pa: u64) -> bool {
    unsafe {
        let before = tables_linked();
        let slot = walk(kernel_root(), va, Some(PTE_P | PTE_W));
        // Page-table frames for the kernel half are kept for the kernel's lifetime.
        KERNEL_TABLE_FRAMES.fetch_add(tables_linked() - before, Ordering::Relaxed);
        match slot {
            Some(pte) => {
                assert!(*pte & PTE_P == 0, "kmap: {va:#x} already mapped");
                *pte = pa | PTE_P | PTE_W | PTE_G | PTE_NX;
                true
            }
            None => false,
        }
    }
}

/// Unmap a kernel page and return the frame that backed it.
///
/// # Safety
/// Nothing may use `va` afterwards.
pub unsafe fn kunmap(va: u64) -> Option<u64> {
    unsafe {
        let pa = kunmap_noflush(va)?;
        crate::mm::tlb::flush_kernel(va, va + PAGE_SIZE);
        Some(pa)
    }
}

/// [`kunmap`] without any TLB invalidation: the caller must call `tlb::flush_kernel` for the range before the
/// frame is reused.
///
/// # Safety
/// As [`kunmap`].
pub unsafe fn kunmap_noflush(va: u64) -> Option<u64> {
    unsafe {
        let pte = walk(kernel_root(), va, None)?;
        if *pte & PTE_P == 0 {
            return None;
        }
        let pa = *pte & PTE_ADDR;
        *pte = 0;
        Some(pa)
    }
}

/// IA32_PAT entry 1 was reprogrammed to write-combining on the boot CPU; the other CPUs mirror it (`pat_sync`).
static PAT_WC: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static PAT_SEEN: [core::sync::atomic::AtomicBool; crate::arch::acpi::MAX_CPUS] =
    [const { core::sync::atomic::AtomicBool::new(false) }; crate::arch::acpi::MAX_CPUS];

/// Make this CPU's PAT match the boot CPU's (called on every context switch; a flag test when nothing changed).
pub fn pat_sync() {
    if PAT_WC.load(Ordering::Acquire) {
        let me = crate::arch::gdt::cpu_id();
        if !PAT_SEEN[me].swap(true, Ordering::Relaxed) {
            unsafe {
                let pat = cpu::rdmsr(0x277);
                cpu::wrmsr(0x277, (pat & !0xff00) | 0x0100);
            }
        }
    }
}

static MMIO_NEXT: AtomicU64 = AtomicU64::new(MMIO_BASE);

/// Map `len` bytes of device memory at physical address `pa` into the kernel
/// (read/write, non-executable, uncached) and return the virtual address.
/// Mappings are permanent.
///
/// # Safety
/// `[pa, pa+len)` must be device memory (e.g. a PCI BAR), not RAM.
pub unsafe fn ioremap(pa: u64, len: u64) -> Option<u64> {
    unsafe { ioremap_with(pa, len, PTE_PCD | PTE_PWT) }
}

/// `ioremap` for a frame buffer: write-combining where the CPU has PAT (an
/// uncached frame buffer is painfully slow on real hardware), uncached otherwise.
///
/// PAT entry 1 (selected by PWT alone, otherwise write-through) is
/// reprogrammed to write-combining; nothing else in the kernel uses
/// PWT without PCD.
///
/// # Safety
/// Same as [`ioremap`].
pub unsafe fn ioremap_wc(pa: u64, len: u64) -> Option<u64> {
    unsafe { ioremap_with(pa, len, wc_flags()) }
}

/// The page-table cache bits for a write-combining mapping (also of user space, DRM buffers with `map_info` WC): PAT entry 1
/// is made write-combining first (idempotent) and selected with PWT alone; without PAT the mapping is uncached (still correct, slower).
pub fn wc_flags() -> u64 {
    let has_pat = cpu::cpuid(1, 0).3 & (1 << 16) != 0;
    if has_pat {
        // Safety: IA32_PAT exists when CPUID reports PAT; entry 1 := WC (type 0x01).
        unsafe {
            let pat = cpu::rdmsr(0x277);
            cpu::wrmsr(0x277, (pat & !0xff00) | 0x0100);
        }
        PAT_WC.store(true, Ordering::Release);
        PTE_PWT
    } else {
        PTE_PCD
    }
}

unsafe fn ioremap_with(pa: u64, len: u64, cache_flags: u64) -> Option<u64> {
    let first = page_down(pa);
    let span = page_up(pa.checked_add(len)?)? - first;
    let va = MMIO_NEXT.fetch_add(span + PAGE_SIZE, Ordering::Relaxed); // one guard page between mappings
    if va + span > MMIO_BASE + MMIO_SIZE {
        return None;
    }
    let before = tables_linked();
    let mut off = 0;
    while off < span {
        let pte = unsafe { walk(kernel_root(), va + off, Some(PTE_P | PTE_W))? };
        unsafe { *pte = (first + off) | PTE_P | PTE_W | PTE_G | PTE_NX | cache_flags };
        off += PAGE_SIZE;
    }
    KERNEL_TABLE_FRAMES.fetch_add(tables_linked() - before, Ordering::Relaxed);
    Some(va + (pa - first))
}
