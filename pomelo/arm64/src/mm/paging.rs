// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Kernel address space of the aarch64 port: 4 KiB granule, 48-bit virtual addresses, four levels.
//!
//! ```text
//! TTBR1 (kernel half)
//!   0xffff_0000_0000_0000+ direct map: physical address + direct_base() (slid by up to 64 TiB per boot), RAM only, never executable
//!                          (the alias of the kernel's text and rodata is read-only)
//!   0xffff_ff00_0000_0000  device registers (`ioremap`): device memory, never executable
//!   0xffff_ffff_8000_0000  the kernel image: text RX, rodata R, data+bss RW  (4 KiB pages)
//! TTBR0 (user half): unused in phase 1.  boot.S keeps a read-only identity map of the image there for the
//!   moment the MMU is switched on and for `switch_ttbr1`; afterwards TCR_EL1.EPD0 disables the walk.
//! ```
//! SCTLR_EL1.WXN is set as well, so even a wrong descriptor could not make writable memory executable.

use super::phys;
use crate::platform::{Platform, Region};
use crate::sync::Spinlock;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

pub const PAGE_SIZE: u64 = 4096;
/// Link-time address of the image (what the image is mapped at with `arm64.noaslr`; otherwise boot.S moves it, kaslr.rs).
pub const KERNEL_VMA: u64 = 0xffff_ffff_8000_0000;
/// Where boot.S maps the 4 MiB around the device tree blob until the direct map exists: the 1 GiB slot after the image's.
pub fn early_fdt_va() -> u64 {
    kernel_layout().0 + (1 << 30) - (kernel_layout().0 & ((1 << 30) - 1))
}
/// Virtual address minus physical address of the image, read by boot.S for secondary CPUs (MMU off, so it is in memory).
#[unsafe(no_mangle)]
pub static KIMAGE_VOFFSET: AtomicU64 = AtomicU64::new(0);
/// Start of the direct-map window (TTBR1 base); the real base is `direct_base()`, slid by `randomize_direct_map`.
pub const DIRECT_BASE_MIN: u64 = 0xffff_0000_0000_0000;
static DIRECT_BASE: AtomicU64 = AtomicU64::new(DIRECT_BASE_MIN);

/// Virtual address of physical address 0 in the direct map.
pub fn direct_base() -> u64 {
    DIRECT_BASE.load(Ordering::Relaxed)
}

/// Slide the direct map by `slots` GiB (before `init` builds it; 16 bits of entropy: 0xffff_0000_0000_0000 up to 64 TiB above).
pub fn randomize_direct_map(slots: u64) {
    DIRECT_BASE.store(DIRECT_BASE_MIN + ((slots & 0xffff) << 30), Ordering::Relaxed);
}
pub const MMIO_BASE: u64 = 0xffff_ff00_0000_0000;
const MMIO_SIZE: u64 = 1 << 30;

const VALID: u64 = 1 << 0;
/// Level 0-2: next-level table; level 3: page.
const TABLE: u64 = 1 << 1;
const ATTR_DEVICE: u64 = 1 << 2; // AttrIndx 1 (MAIR set in boot.S)
const AP_EL0: u64 = 1 << 6;
const AP_RO: u64 = 1 << 7;
const SH_INNER: u64 = 3 << 8;
const AF: u64 = 1 << 10;
const PXN: u64 = 1 << 53;
const GP: u64 = 1 << 50;
const UXN: u64 = 1 << 54;
const ADDR_MASK: u64 = 0x0000_ffff_ffff_f000;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Prot {
    /// Kernel text: read + execute.
    Text,
    /// Kernel text on guarded pages (PTE.GP: BTI is enforced for indirect branches into it, see kprot.rs).
    TextGuarded,
    /// Read only.
    Ro,
    /// Read + write.
    Rw,
    /// Device registers: read + write, device-nGnRE.
    Device,
}

impl Prot {
    fn bits(self) -> u64 {
        match self {
            Prot::Text => AF | SH_INNER | AP_RO | UXN,
            Prot::TextGuarded => AF | SH_INNER | AP_RO | UXN | GP,
            Prot::Ro => AF | SH_INNER | AP_RO | UXN | PXN,
            Prot::Rw => AF | SH_INNER | UXN | PXN,
            Prot::Device => AF | ATTR_DEVICE | UXN | PXN,
        }
    }
}

unsafe extern "C" {
    static __kernel_start: u8;
    static __text_end: u8;
    static __rodata_end: u8;
    static __kernel_end: u8;
    static __boot_stack: u8;
    fn switch_ttbr1(ttbr: u64);
}

/// Virtual bounds of the image: (start, end of text, end of rodata, end).
pub fn kernel_layout() -> (u64, u64, u64, u64) {
    (
        &raw const __kernel_start as u64,
        &raw const __text_end as u64,
        &raw const __rodata_end as u64,
        &raw const __kernel_end as u64,
    )
}

static KERNEL_PHYS_BASE: AtomicU64 = AtomicU64::new(0);
/// Physical address of the kernel's top-level table; boot.S loads it into TTBR1 on secondary CPUs.
#[unsafe(no_mangle)]
pub static KERNEL_TTBR1: AtomicU64 = AtomicU64::new(0);

pub fn set_kernel_phys_base(pa: u64) {
    KERNEL_PHYS_BASE.store(pa, Ordering::Relaxed);
    KIMAGE_VOFFSET.store(kernel_layout().0.wrapping_sub(pa), Ordering::Relaxed);
}

pub fn kernel_virt_to_phys(va: u64) -> u64 {
    va - kernel_layout().0 + KERNEL_PHYS_BASE.load(Ordering::Relaxed)
}

/// Physical range of the image (page aligned by the linker script).
pub fn kernel_phys_range() -> (u64, u64) {
    let (start, _, _, end) = kernel_layout();
    (kernel_virt_to_phys(start), kernel_virt_to_phys(end))
}

/// Direct-map address of physical memory.  Only RAM that `init` mapped may be touched through it.
pub fn phys_to_virt(pa: u64) -> u64 {
    DIRECT_BASE.load(Ordering::Relaxed) + pa
}

// ---------------------------------------------------------------------------------------------------------------
// Page-table memory.
// ---------------------------------------------------------------------------------------------------------------

/// Tables for the first address space come from this pool in .bss: the frame allocator needs the direct map
/// to zero frames, and the direct map needs tables.
const POOL_PAGES: usize = 64;
#[repr(C, align(4096))]
struct Pool([[u64; 512]; POOL_PAGES]);
static POOL: crate::sync::RacyCell<Pool> = crate::sync::RacyCell::new(Pool([[0; 512]; POOL_PAGES]));
static POOL_USED: AtomicUsize = AtomicUsize::new(0);
/// Set once `phys::init` has run: tables then come from the frame allocator.
static FRAMES_READY: AtomicBool = AtomicBool::new(false);

pub fn frames_ready() {
    FRAMES_READY.store(true, Ordering::Release);
}

fn alloc_table() -> Option<u64> {
    if FRAMES_READY.load(Ordering::Acquire) {
        return phys::alloc_frame();
    }
    let i = POOL_USED.fetch_add(1, Ordering::Relaxed);
    if i >= POOL_PAGES {
        return None;
    }
    Some(kernel_virt_to_phys(POOL.get() as u64 + i as u64 * PAGE_SIZE))
}

/// A table by its physical address.  Tables inside the image (the pool) are reached through the image
/// mapping, which exists from the first instruction of Rust code; all others through the direct map.
fn table(pa: u64) -> *mut [u64; 512] {
    let (kstart, kend) = kernel_phys_range();
    if pa >= kstart && pa < kend {
        (pa - kstart + kernel_layout().0) as *mut _
    } else {
        phys_to_virt(pa) as *mut _
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MapError {
    /// Out of page-table memory.
    NoMemory,
    /// Something is already mapped there.
    Busy,
    /// Unaligned or non-canonical arguments.
    BadRange,
}

fn index(va: u64, level: usize) -> usize {
    ((va >> (39 - 9 * level)) & 0x1ff) as usize
}

/// Install one leaf of `1 << (39 - 9 * level)` bytes.
fn map_leaf(root: u64, va: u64, pa: u64, level: usize, prot: Prot) -> Result<(), MapError> {
    let mut t = table(root);
    for l in 0..level {
        let e = unsafe { &mut (*t)[index(va, l)] };
        if *e & VALID == 0 {
            let new = alloc_table().ok_or(MapError::NoMemory)?;
            *e = new | TABLE | VALID;
        } else if *e & TABLE == 0 {
            return Err(MapError::Busy); // a block: splitting is not needed in phase 1
        }
        t = table(*e & ADDR_MASK);
    }
    let e = unsafe { &mut (*t)[index(va, level)] };
    if *e & VALID != 0 {
        return Err(MapError::Busy);
    }
    *e = pa | prot.bits() | VALID | if level == 3 { TABLE } else { 0 };
    Ok(())
}

/// Map `[va, va + len)` to `[pa, pa + len)`; `blocks` allows 2 MiB and 1 GiB leaves where alignment permits.
pub fn map_range(root: u64, mut va: u64, mut pa: u64, len: u64, prot: Prot, blocks: bool) -> Result<(), MapError> {
    let mask = PAGE_SIZE - 1;
    let kernel_half = va >> 48 == 0xffff && va.checked_add(len).is_some();
    if (va | pa | len) & mask != 0 || !kernel_half || pa.checked_add(len).is_none_or(|e| e > ADDR_MASK + PAGE_SIZE) {
        return Err(MapError::BadRange);
    }
    let mut left = len;
    while left > 0 {
        let level = [1usize, 2].into_iter().find(|&l| {
            let size = 1u64 << (39 - 9 * l);
            blocks && (va | pa) & (size - 1) == 0 && left >= size
        });
        let level = level.unwrap_or(3);
        let size = 1u64 << (39 - 9 * level);
        map_leaf(root, va, pa, level, prot)?;
        va = va.wrapping_add(size);
        pa += size;
        left -= size;
    }
    Ok(())
}

fn page_down(v: u64) -> u64 {
    v & !(PAGE_SIZE - 1)
}

/// The part of `r` the kernel uses: whole pages, below `phys::MAX_PHYS`.
pub fn usable(r: &Region) -> Option<(u64, u64)> {
    let start = r.start.checked_add(PAGE_SIZE - 1)? & !(PAGE_SIZE - 1);
    let end = page_down(r.end().min(phys::MAX_PHYS));
    (start < end).then_some((start, end))
}

/// Build the kernel's address space and switch to it.  Runs on the early tables of boot.S.
/// Without a platform (the device tree is unusable) only the image is mapped: enough to `ioremap` a console
/// and say what is wrong.
pub fn init(platform: Option<&Platform>) -> Result<(), &'static str> {
    // Start from an empty pool (a failed first attempt may have used some of it).
    POOL_USED.store(0, Ordering::Relaxed);
    unsafe { core::ptr::write_bytes(POOL.get(), 0, 1) };
    let root = alloc_table().ok_or("out of early page tables")?;
    let (vstart, vtext_end, vro_end, vend) = kernel_layout();
    let (kstart, kend) = kernel_phys_range();
    let kro_end = kernel_virt_to_phys(vro_end);
    let err = |_| "cannot map the kernel image";
    // The hand-written entry code (boot.S .text.gp) on guarded pages when the CPU has BTI (bit 50 is RES0 without it).
    let (gp0, gp1) = if crate::kprot::bti_hw() { crate::kprot::guarded_range() } else { (vtext_end, vtext_end) };
    for (s, e, prot) in [(vstart, gp0, Prot::Text), (gp0, gp1, Prot::TextGuarded), (gp1, vtext_end, Prot::Text)] {
        if s < e {
            map_range(root, s, kstart + (s - vstart), e - s, prot, false).map_err(err)?;
        }
    }
    map_range(root, vtext_end, kernel_virt_to_phys(vtext_end), vro_end - vtext_end, Prot::Ro, false).map_err(err)?;
    // The lower half of the boot stack's 64 KiB slot (boot.S, mm/kstack.rs) stays unmapped: its guard.
    let (gs, ge) = (&raw const __boot_stack as u64, &raw const __boot_stack as u64 + (super::kstack::SLOT - super::kstack::STACK_BYTES));
    map_range(root, vro_end, kro_end, gs - vro_end, Prot::Rw, false).map_err(err)?;
    map_range(root, ge, kernel_virt_to_phys(ge), vend - ge, Prot::Rw, false).map_err(err)?;

    // Direct map of RAM.  The alias of the kernel's text and rodata is read-only.
    if let Some(platform) = platform {
        let mut image_in_ram = false;
        for r in platform.memory() {
            let Some((start, end)) = usable(r) else { continue };
            image_in_ram |= start <= kstart && kend <= end;
            let ro = (kstart.clamp(start, end), kro_end.clamp(start, end));
            for (s, e, prot) in [(start, ro.0, Prot::Rw), (ro.0, ro.1, Prot::Ro), (ro.1, end, Prot::Rw)] {
                if s < e {
                    map_range(root, phys_to_virt(s), s, e - s, prot, true).map_err(|_| "cannot build the direct map")?;
                }
            }
        }
        if !image_in_ram {
            return Err("the kernel image is not inside a memory region of the device tree");
        }
    }

    KERNEL_TTBR1.store(root, Ordering::Release);
    // Replace the translation from the identity mapping, not from the mapping that is being replaced.
    let switch: unsafe extern "C" fn(u64) =
        unsafe { core::mem::transmute(kernel_virt_to_phys(switch_ttbr1 as *const () as u64)) };
    unsafe { switch(root) };
    disable_ttbr0();
    Ok(())
}

/// No translation through TTBR0 from here on (each CPU, once it runs in the kernel half).
pub fn disable_ttbr0() {
    let tcr = crate::sysreg_read!("tcr_el1");
    crate::sysreg_write!("tcr_el1", tcr | (1 << 7)); // EPD0
    crate::sysreg_write!("ttbr0_el1", 0);
    unsafe { core::arch::asm!("tlbi vmalle1", "dsb nsh", "isb", options(nostack, preserves_flags)) };
}

static MMIO_NEXT: Spinlock<u64> = Spinlock::new(MMIO_BASE);

/// Map device registers; returns the virtual address of `pa`.
pub fn ioremap(pa: u64, len: u64) -> Result<u64, MapError> {
    let start = page_down(pa);
    let end = pa.checked_add(len).and_then(|e| e.checked_add(PAGE_SIZE - 1)).ok_or(MapError::BadRange)?;
    let size = page_down(end) - start;
    let mut next = MMIO_NEXT.lock();
    if size == 0 || size > MMIO_BASE + MMIO_SIZE - *next {
        return Err(MapError::BadRange);
    }
    let va = *next;
    map_range(KERNEL_TTBR1.load(Ordering::Acquire), va, start, size, Prot::Device, false)?;
    // One unmapped page between two devices.
    *next = va + size + PAGE_SIZE;
    // A new valid entry needs no TLB invalidation, only synchronisation.
    unsafe { core::arch::asm!("dsb ishst", "isb", options(nostack, preserves_flags)) };
    Ok(va + (pa - start))
}

// ---------------------------------------------------------------------------------------------------------------
// Inspection (self-test).
// ---------------------------------------------------------------------------------------------------------------

#[derive(Default, Debug, Clone, Copy)]
pub struct Audit {
    pub tables: usize,
    /// Leaves by size.
    pub pages_4k: usize,
    pub blocks_2m: usize,
    pub blocks_1g: usize,
    /// Leaves that are writable and executable at EL1 (must be 0).
    pub writable_exec: usize,
    /// Leaves executable at EL1, and how many of those lie outside the kernel text (must be 0).
    pub exec: usize,
    pub exec_outside_text: usize,
    /// Device leaves, and how many are executable (must be 0).
    pub device: usize,
    pub device_exec: usize,
    /// Leaves accessible from EL0 (must be 0).
    pub user: usize,
    /// Bytes mapped below MMIO_BASE (the direct map).
    pub direct_bytes: u64,
}

fn audit_table(pa: u64, level: usize, va: u64, a: &mut Audit) {
    a.tables += 1;
    let (vstart, vtext_end, _, _) = kernel_layout();
    for i in 0..512usize {
        let e = unsafe { (*table(pa))[i] };
        if e & VALID == 0 {
            continue;
        }
        let va = va | (i as u64) << (39 - 9 * level);
        if level < 3 && e & TABLE != 0 {
            audit_table(e & ADDR_MASK, level + 1, va, a);
            continue;
        }
        match level {
            1 => a.blocks_1g += 1,
            2 => a.blocks_2m += 1,
            _ => a.pages_4k += 1,
        }
        let exec = e & PXN == 0;
        let writable = e & AP_RO == 0;
        a.writable_exec += (exec && writable) as usize;
        a.exec += exec as usize;
        a.exec_outside_text += (exec && !(va >= vstart && va < vtext_end)) as usize;
        if e & (7 << 2) == ATTR_DEVICE {
            a.device += 1;
            a.device_exec += exec as usize;
        }
        a.user += (e & AP_EL0 != 0 || e & UXN == 0) as usize;
        if va < super::kstack::REGION /* below the stack region (and the image window above it): the direct map */ {
            a.direct_bytes += 1 << (39 - 9 * level);
        }
    }
}

/// Walk the live kernel tables.
pub fn audit() -> Audit {
    let mut a = Audit::default();
    audit_table(KERNEL_TTBR1.load(Ordering::Acquire), 0, 0xffff_0000_0000_0000, &mut a);
    a
}

/// The leaf descriptor that translates `va` in the kernel tables, with its level.
pub fn lookup(va: u64) -> Option<(u64, usize)> {
    let mut t = KERNEL_TTBR1.load(Ordering::Acquire);
    for level in 0..4 {
        let e = unsafe { (*table(t))[index(va, level)] };
        if e & VALID == 0 {
            return None;
        }
        if level == 3 || e & TABLE == 0 {
            return Some((e, level));
        }
        t = e & ADDR_MASK;
    }
    None
}

// ---------------------------------------------------------------------------------------------------------------
// Support for mm/kstack.rs (kernel stacks with guard pages): page-granular map / unmap in the live kernel tables.
// ---------------------------------------------------------------------------------------------------------------

/// The L3 table that covers `va` (its physical address), creating the levels above it.  `va` must be in the kernel half.
fn l3_table_for(va: u64) -> Result<u64, MapError> {
    let mut t = KERNEL_TTBR1.load(Ordering::Acquire);
    for l in 0..3 {
        let e = unsafe { &mut (*table(t))[index(va, l)] };
        if *e & VALID == 0 {
            let new = alloc_table().ok_or(MapError::NoMemory)?;
            *e = new | TABLE | VALID;
        } else if *e & TABLE == 0 {
            return Err(MapError::Busy);
        }
        t = *e & ADDR_MASK;
    }
    Ok(t)
}

/// Map `pas` as read-write, never executable pages at `va`, `va + 4096`, ...; all must lie in one L3 table and be unmapped.  The
/// caller serialises (mm/kstack.rs holds its lock).  A new valid entry needs no TLB invalidation, only synchronisation.
pub fn map_pages_rw(va: u64, pas: &[u64]) -> Result<(), MapError> {
    let l3 = l3_table_for(va)?;
    let first = index(va, 3);
    if va & (PAGE_SIZE - 1) != 0 || first + pas.len() > 512 {
        return Err(MapError::BadRange);
    }
    let t = unsafe { &mut *table(l3) };
    if t[first..first + pas.len()].iter().any(|&e| e & VALID != 0) {
        return Err(MapError::Busy);
    }
    for (i, &pa) in pas.iter().enumerate() {
        t[first + i] = pa | Prot::Rw.bits() | VALID | TABLE;
    }
    unsafe { core::arch::asm!("dsb ishst", "isb", options(nostack, preserves_flags)) };
    Ok(())
}

/// Unmap `out.len()` pages from `va` (mapped by `map_pages_rw`), invalidate them in every CPU's TLB, and return their physical
/// addresses in `out`.  Only after this returns may the frames be reused.
pub fn unmap_pages(va: u64, out: &mut [u64]) {
    let Ok(l3) = l3_table_for(va) else { return };
    let first = index(va, 3);
    let t = unsafe { &mut *table(l3) };
    for (i, o) in out.iter_mut().enumerate() {
        let e = t[first + i];
        *o = if e & VALID != 0 { e & ADDR_MASK } else { 0 };
        t[first + i] = 0;
    }
    unsafe {
        core::arch::asm!("dsb ishst", options(nostack, preserves_flags));
        for i in 0..out.len() as u64 {
            let page = (va >> 12) + i;
            core::arch::asm!("tlbi vaale1is, {0}", in(reg) page, options(nostack, preserves_flags));
        }
        core::arch::asm!("dsb ish", "isb", options(nostack, preserves_flags));
    }
}
