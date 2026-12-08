// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! DMA remapping with an Intel VT-d IOMMU (backend of [`super::iommu`]).
//!
//! Without an IOMMU any device that can do DMA can read and write all of
//! physical memory.  With it, a device's accesses go through page tables the
//! kernel controls, and a device that was not given a mapping cannot touch
//! memory at all.
//!
//! Policy implemented here:
//!
//! * A device is blocked until a driver enables bus mastering for it
//!   ([`attach`], called from `pci::Device::enable`).
//! * All kernel-driven devices share one domain whose page tables contain
//!   exactly the buffers handed out as DMA memory ([`map`] / [`unmap`], called
//!   when `Dma` buffers are created and destroyed), mapped 1:1.  So even a
//!   compromised or buggy device cannot reach kernel code, page tables, the
//!   heap, or any process's memory - only I/O buffers.
//!
//! * A device handed to a user-space driver host ([`create_domain`]) gets a
//!   translation domain of its own: its tables map only the buffers that host
//!   allocated, at I/O virtual addresses unrelated to physical ones.  All
//!   other devices stay in the shared kernel domain, unaffected.
//!
//! Interrupt remapping is not implemented (the AMD backend is in `amdvi`).

use super::pci;
use crate::arch::acpi;
use crate::mm::paging::{self, PAGE_SIZE, phys_to_virt};
use crate::mm::phys;
use crate::sync::Spinlock;
use alloc::vec::Vec;

// Register offsets.
const REG_CAP: u64 = 0x08;
const REG_ECAP: u64 = 0x10;
const REG_GCMD: u64 = 0x18;
const REG_GSTS: u64 = 0x1c;
const REG_RTADDR: u64 = 0x20;
const REG_CCMD: u64 = 0x28;
const REG_FSTS: u64 = 0x34;

const GCMD_TE: u32 = 1 << 31;
const GCMD_SRTP: u32 = 1 << 30;
const GCMD_WBF: u32 = 1 << 27;
const CCMD_ICC: u64 = 1 << 63;
const CCMD_GLOBAL: u64 = 1 << 61;
const IOTLB_IVT: u64 = 1 << 63;
const IOTLB_GLOBAL: u64 = 1 << 60;
const IOTLB_DRAIN: u64 = 3 << 48;
const FSTS_PENDING: u32 = 1 << 1;
const FSTS_OVERFLOW: u32 = 1 << 0;

const ENTRY_PRESENT: u64 = 1;
const PTE_READ: u64 = 1;
const PTE_WRITE: u64 = 2;
const ADDR_MASK: u64 = 0x000f_ffff_ffff_f000;
/// The one domain all kernel-driven devices share.
const KERNEL_DOMAIN: u64 = 1;
const MAX_FAULTS_LOGGED: u32 = 16;

struct Iommu {
    /// Kernel virtual address of the register block.
    regs: u64,
    /// Offsets (in bytes) of the IOTLB and fault-recording register groups.
    iotlb: u64,
    fault_base: u64,
    fault_count: u64,
    /// Page-table depth: 3 (39-bit) or 4 (48-bit).
    levels: u32,
    needs_write_buffer_flush: bool,
    root: u64,
    /// Second-level page table root of the kernel DMA domain.
    domain: u64,
    /// Every frame allocated for tables, for teardown.
    frames: Vec<u64>,
    faults_logged: u32,
    /// Number of domain ids the hardware supports (CAP.ND).
    domain_limit: u16,
    /// Per-device domains (see [`create_domain`]).
    domains: Vec<Domain>,
    /// Blocked DMA accesses seen so far, by requester id (bus/dev/fn).
    fault_counts: Vec<(u16, u64)>,
}

/// A translation domain private to one device.
struct Domain {
    id: u16,
    root: u64,
    /// Requester id of the one device attached.
    bdf: u16,
    /// Table frames of this domain (freed when it is destroyed).
    frames: Vec<u64>,
}

static IOMMU: Spinlock<Option<Iommu>> = Spinlock::new(None);

pub(super) fn active() -> bool {
    IOMMU.lock().is_some()
}

/// The leaf entry for `iova` in the tables rooted at `root`; new table frames
/// are recorded in `frames`.
fn leaf_in(root: u64, levels: u32, frames: &mut Vec<u64>, iova: u64, create: bool) -> Option<*mut u64> {
    let mut table = root;
    for level in (1..levels).rev() {
        let slot = entry(table, ((iova >> (12 + 9 * level)) & 0x1ff) as usize);
        // Safety: `table` is a table frame we allocated; `slot` is one of its 512 entries.
        let value = unsafe { slot.read() };
        table = if value & (PTE_READ | PTE_WRITE) != 0 {
            value & ADDR_MASK
        } else {
            if !create {
                return None;
            }
            let new = phys::alloc_frame()?; // zeroed
            frames.push(new);
            unsafe { slot.write(new | PTE_READ | PTE_WRITE) };
            new
        };
    }
    Some(entry(table, ((iova >> 12) & 0x1ff) as usize))
}

fn entry(table: u64, index: usize) -> *mut u64 {
    (phys_to_virt(table) + index as u64 * 8) as *mut u64
}

impl Iommu {
    fn read32(&self, reg: u64) -> u32 {
        // Safety: `regs` maps the unit's register page(s); offsets are within the mapped block.
        unsafe { ((self.regs + reg) as *const u32).read_volatile() }
    }

    fn write32(&self, reg: u64, v: u32) {
        unsafe { ((self.regs + reg) as *mut u32).write_volatile(v) }
    }

    fn read64(&self, reg: u64) -> u64 {
        unsafe { ((self.regs + reg) as *const u64).read_volatile() }
    }

    fn write64(&self, reg: u64, v: u64) {
        unsafe { ((self.regs + reg) as *mut u64).write_volatile(v) }
    }

    fn table(&mut self) -> Option<u64> {
        let frame = phys::alloc_frame()?; // zeroed: every entry "not present"
        self.frames.push(frame);
        Some(frame)
    }

    /// Issue a global command and wait for the matching status bit.
    fn command(&self, bit: u32, want_set: bool) -> bool {
        // One-shot commands (SRTP, WBF) are written together with the
        // persistent state (TE) currently in effect.
        let persistent = self.read32(REG_GSTS) & GCMD_TE;
        let value = if bit == GCMD_TE { if want_set { GCMD_TE } else { 0 } } else { persistent | bit };
        self.write32(REG_GCMD, value);
        let mut deadline = super::Deadline::after_ms(1000);
        loop {
            // WBF's status bit clears on completion; the others set.
            let status = self.read32(REG_GSTS) & bit != 0;
            if status == (want_set && bit != GCMD_WBF) {
                return true;
            }
            if deadline.expired() {
                return false;
            }
        }
    }

    /// Throw away everything the hardware has cached about translations.
    fn invalidate(&self) {
        if self.needs_write_buffer_flush {
            self.command(GCMD_WBF, true);
        }
        let mut deadline = super::Deadline::after_ms(1000);
        self.write64(REG_CCMD, CCMD_ICC | CCMD_GLOBAL);
        while self.read64(REG_CCMD) & CCMD_ICC != 0 && !deadline.expired() {}
        self.write64(self.iotlb + 8, IOTLB_IVT | IOTLB_GLOBAL | IOTLB_DRAIN);
        while self.read64(self.iotlb + 8) & IOTLB_IVT != 0 && !deadline.expired() {}
    }

    /// The leaf entry for I/O address `iova` in the kernel domain, creating
    /// intermediate tables as needed.
    fn leaf(&mut self, iova: u64, create: bool) -> Option<*mut u64> {
        let (root, levels) = (self.domain, self.levels);
        leaf_in(root, levels, &mut self.frames, iova, create)
    }

    fn log_faults(&mut self) {
        let status = self.read32(REG_FSTS);
        if status & (FSTS_PENDING | FSTS_OVERFLOW) == 0 {
            return;
        }
        for i in 0..self.fault_count {
            let reg = self.fault_base + i * 16;
            let high = self.read64(reg + 8);
            if high & (1 << 63) == 0 {
                continue;
            }
            let (address, source, reason) = (self.read64(reg) & !0xfff, high as u16, (high >> 32) as u8);
            if let Some((_, n)) = self.fault_counts.iter_mut().find(|(s, _)| *s == source) {
                *n += 1;
            } else if self.fault_counts.len() < 64 {
                self.fault_counts.push((source, 1));
            }
            if self.faults_logged < MAX_FAULTS_LOGGED {
                self.faults_logged += 1;
                println!(
                    "iommu: blocked DMA {} by {:02x}:{:02x}.{} at {:#x} (reason {:#x})",
                    if high & (1 << 62) != 0 { "read" } else { "write" },
                    source >> 8,
                    (source >> 3) & 0x1f,
                    source & 7,
                    address,
                    reason
                );
            }
            self.write64(reg + 8, 1 << 63); // write-1-to-clear the fault record
        }
        self.write32(REG_FSTS, status); // and the summary bits
    }
}

/// Find a VT-d unit and turn on DMA remapping.  Until drivers attach devices
/// and map buffers, all DMA is blocked.
pub(super) fn init() {
    let Some(info) = acpi::info() else { return };
    if info.nr_iommus == 0 {
        return;
    }
    // One unit is handled.  If it lists its devices instead of claiming all
    // of them (QEMU does this), devices it does not list are not translated
    // by anyone; with a single unit on a single segment that is the platform's
    // own choice and there is nothing more we could enforce.  Several units
    // (typical on real machines: one for the GPU, one for the rest) need the
    // device-scope matching that is not written yet.
    if info.nr_iommus > 1 || info.iommus[0].segment != 0 {
        println!("iommu: {} remapping units found; only a single unit is supported, DMA remapping stays off", info.nr_iommus);
        return;
    }
    // Safety: the address is the unit's register block as reported by the DMAR table.
    let Some(regs) = (unsafe { paging::ioremap(info.iommus[0].address, 0x1000) }) else { return };
    let mut unit = Iommu {
        regs,
        iotlb: 0,
        fault_base: 0,
        fault_count: 0,
        levels: 0,
        needs_write_buffer_flush: false,
        root: 0,
        domain: 0,
        frames: Vec::new(),
        faults_logged: 0,
        domain_limit: 0,
        domains: Vec::new(),
        fault_counts: Vec::new(),
    };
    let (cap, ecap) = (unit.read64(REG_CAP), unit.read64(REG_ECAP));
    // Supported adjusted guest address widths: bit 2 = 48-bit (4 levels), bit 1 = 39-bit (3 levels).
    let sagaw = (cap >> 8) & 0x1f;
    unit.levels = if sagaw & 0b100 != 0 {
        4
    } else if sagaw & 0b010 != 0 {
        3
    } else {
        println!("iommu: no supported page-table format (SAGAW {:#x})", sagaw);
        return;
    };
    unit.needs_write_buffer_flush = cap & (1 << 4) != 0;
    // CAP.ND: 0 -> 16 domains, 1 -> 64, 2 -> 256, ...; ids 0 and 1 are not handed out.
    unit.domain_limit = (1u32 << (4 + 2 * (cap & 7)).min(8)).min(256) as u16;
    unit.fault_base = ((cap >> 24) & 0x3ff) * 16;
    unit.fault_count = ((cap >> 40) & 0xff) + 1;
    unit.iotlb = ((ecap >> 8) & 0x3ff) * 16;
    // Both register groups must lie inside the page we mapped.
    if unit.fault_base + unit.fault_count * 16 > 0x1000 || unit.iotlb + 16 > 0x1000 {
        println!("iommu: register layout not supported");
        return;
    }
    let (Some(root), Some(domain)) = (unit.table(), unit.table()) else {
        release(&mut unit);
        return;
    };
    unit.root = root;
    unit.domain = domain;

    if unit.read32(REG_GSTS) & GCMD_TE != 0 {
        unit.command(GCMD_TE, false); // start from a known state
    }
    unit.write64(REG_RTADDR, root);
    if !unit.command(GCMD_SRTP, true) {
        println!("iommu: the unit did not accept the root table");
        release(&mut unit);
        return;
    }
    unit.invalidate();
    if !unit.command(GCMD_TE, true) {
        println!("iommu: translation could not be enabled");
        release(&mut unit);
        return;
    }
    println!(
        "iommu: Intel VT-d DMA remapping on ({}-level tables): devices are confined to their I/O buffers",
        unit.levels
    );
    *IOMMU.lock() = Some(unit);
}

fn release(unit: &mut Iommu) {
    for domain in core::mem::take(&mut unit.domains) {
        for frame in domain.frames {
            phys::free_frame(frame);
        }
        phys::free_frame(domain.root);
    }
    for frame in core::mem::take(&mut unit.frames) {
        phys::free_frame(frame);
    }
}

/// Allow `dev` to perform DMA, within the kernel DMA domain.
pub(super) fn attach(dev: &pci::Device) {
    let mut guard = IOMMU.lock();
    let Some(unit) = guard.as_mut() else { return };
    // Root table: one 16-byte entry per bus, pointing at that bus's context table.
    let root_slot = entry(unit.root, dev.bus as usize * 2);
    // Safety: the root table is a frame we own; index < 512.
    let mut context = unsafe { root_slot.read() };
    if context & ENTRY_PRESENT == 0 {
        let Some(table) = unit.table() else { return };
        context = table | ENTRY_PRESENT;
        unsafe { root_slot.write(context) };
    }
    // Context table: one 16-byte entry per device/function.
    let index = ((dev.dev as usize) << 3 | dev.func as usize) * 2;
    let slot = entry(context & ADDR_MASK, index);
    if unsafe { slot.read() } & ENTRY_PRESENT != 0 {
        return;
    }
    // High word: address width (1 = 3-level, 2 = 4-level) and the domain id.
    let width = if unit.levels == 4 { 2 } else { 1 };
    unsafe {
        entry(context & ADDR_MASK, index + 1).write(width | KERNEL_DOMAIN << 8);
        slot.write(unit.domain | ENTRY_PRESENT);
    }
    unit.invalidate();
}

fn update(pa: u64, pages: usize, present: bool) {
    let mut guard = IOMMU.lock();
    let Some(unit) = guard.as_mut() else { return };
    if present && super::iommu::withheld() {
        return;
    }
    // The tables index only `levels * 9 + 12` address bits: a higher address would alias a low one and overwrite
    // that page's entry.  `Dma::alloc` keeps buffers below `addr_limit`; refuse anything else.
    if pa + pages as u64 * PAGE_SIZE > 1u64 << (12 + 9 * unit.levels) {
        println!("iommu: {:#x} is beyond what the {}-level tables can map", pa, unit.levels);
        return;
    }
    for i in 0..pages as u64 {
        let addr = pa + i * PAGE_SIZE;
        match unit.leaf(addr, present) {
            // Safety: `leaf` returns an entry of a table frame we own.
            Some(slot) => unsafe { slot.write(if present { addr | PTE_READ | PTE_WRITE } else { 0 }) },
            None if present => {
                println!("iommu: out of memory mapping {:#x}; the device will fault", addr);
                break;
            }
            None => {}
        }
    }
    unit.invalidate();
}

/// One past the highest address the unit's page tables can map: 512 GiB with 3 levels, 256 TiB with 4.
pub(super) fn addr_limit() -> u64 {
    match IOMMU.lock().as_ref() {
        Some(u) => 1u64 << (12 + 9 * u.levels),
        None => u64::MAX,
    }
}

/// Make `pages` frames starting at `pa` reachable by attached devices (1:1).
pub(super) fn map(pa: u64, pages: usize) {
    update(pa, pages, true);
}

/// Revoke device access to the frames again (before they are freed).
pub(super) fn unmap(pa: u64, pages: usize) {
    update(pa, pages, false);
}

/// Report (and clear) recorded DMA faults.  Called periodically and by
/// drivers when a request fails.
pub(super) fn poll_faults() {
    if let Some(unit) = IOMMU.lock().as_mut() {
        unit.log_faults();
    }
}

/// Turn remapping off and free the tables (after every driver has shut down).
pub(super) fn shutdown() {
    let Some(mut unit) = IOMMU.lock().take() else { return };
    unit.log_faults();
    if !unit.command(GCMD_TE, false) {
        // The hardware may still walk the tables: keep them.
        println!("iommu: translation would not turn off, leaking its tables");
        unit.frames = Vec::new();
        return;
    }
    release(&mut unit);
}

// ---------------------------------------------------------------------------
// Per-device domains (user-space driver hosts).
// ---------------------------------------------------------------------------

/// The context-table slot (entry index) of `dev`, creating the context table.
fn context_slot(unit: &mut Iommu, bus: u8, dev: u8, func: u8) -> Option<(u64, usize)> {
    let root_slot = entry(unit.root, bus as usize * 2);
    // Safety: the root table is a frame we own; index < 512.
    let mut context = unsafe { root_slot.read() };
    if context & ENTRY_PRESENT == 0 {
        let table = unit.table()?;
        context = table | ENTRY_PRESENT;
        unsafe { root_slot.write(context) };
    }
    Some((context & ADDR_MASK, ((dev as usize) << 3 | func as usize) * 2))
}

fn requester(dev: &pci::Device) -> u16 {
    (dev.bus as u16) << 8 | (dev.dev as u16) << 3 | dev.func as u16
}

/// Give `dev` a translation domain of its own, initially empty: the device
/// can reach no memory at all until [`domain_map`] adds buffers.  Returns the
/// domain id, or `None` without an IOMMU (the caller must then refuse to hand
/// the device to user space) or when out of ids/memory.
pub(super) fn create_domain(dev: &pci::Device) -> Option<u16> {
    let mut guard = IOMMU.lock();
    let unit = guard.as_mut()?;
    let bdf = requester(dev);
    if unit.domains.iter().any(|d| d.bdf == bdf) {
        return None;
    }
    let id = (2..unit.domain_limit).find(|id| !unit.domains.iter().any(|d| d.id == *id))?;
    let root = phys::alloc_frame()?;
    let (context, index) = match context_slot(unit, dev.bus, dev.dev, dev.func) {
        Some(c) => c,
        None => {
            phys::free_frame(root);
            return None;
        }
    };
    let slot = entry(context, index);
    let width = if unit.levels == 4 { 2 } else { 1 };
    // Not-present first, so the unit never sees a half-written entry.
    unsafe {
        slot.write(0);
        entry(context, index + 1).write(width | (id as u64) << 8);
        slot.write(root | ENTRY_PRESENT);
    }
    unit.domains.push(Domain { id, root, bdf, frames: Vec::new() });
    unit.invalidate();
    Some(id)
}

/// Map `pages` frames at `pa` to I/O addresses starting at `iova` in domain `id`
/// (read and write).  Fails if any page of the range is already mapped.
pub(super) fn domain_map(id: u16, iova: u64, pa: u64, pages: usize) -> Result<(), crate::errno::Errno> {
    use crate::errno::*;
    let mut guard = IOMMU.lock();
    let unit = guard.as_mut().ok_or(ENODEV)?;
    let levels = unit.levels;
    let limit = 1u64 << (12 + 9 * (levels as u64 - 1) + 9).min(48);
    let end = iova.checked_add(pages as u64 * PAGE_SIZE).ok_or(EINVAL)?;
    if iova % PAGE_SIZE != 0 || pa % PAGE_SIZE != 0 || end > limit {
        return Err(EINVAL);
    }
    let domain = unit.domains.iter_mut().find(|d| d.id == id).ok_or(ENODEV)?;
    let root = domain.root;
    for i in 0..pages as u64 {
        let slot = leaf_in(root, levels, &mut domain.frames, iova + i * PAGE_SIZE, true);
        let ok = match slot {
            // Safety: `leaf_in` returns an entry of a table frame of this domain.
            Some(slot) if unsafe { slot.read() } == 0 => {
                unsafe { slot.write((pa + i * PAGE_SIZE) | PTE_READ | PTE_WRITE) };
                true
            }
            _ => false,
        };
        if !ok {
            // Undo what was mapped so far.
            for j in 0..i {
                if let Some(s) = leaf_in(root, levels, &mut domain.frames, iova + j * PAGE_SIZE, false) {
                    unsafe { s.write(0) };
                }
            }
            unit.invalidate();
            return Err(ENOMEM);
        }
    }
    unit.invalidate();
    Ok(())
}

/// Remove the mapping of `pages` pages at `iova` from domain `id` (no-op if the domain is gone).
pub(super) fn domain_unmap(id: u16, iova: u64, pages: usize) {
    let mut guard = IOMMU.lock();
    let Some(unit) = guard.as_mut() else { return };
    let levels = unit.levels;
    let Some(domain) = unit.domains.iter_mut().find(|d| d.id == id) else { return };
    let root = domain.root;
    for i in 0..pages as u64 {
        if let Some(s) = leaf_in(root, levels, &mut domain.frames, iova + i * PAGE_SIZE, false) {
            // Safety: entry of one of the domain's table frames.
            unsafe { s.write(0) };
        }
    }
    unit.invalidate();
}

/// Detach `dev` from its private domain and free the domain: the device is
/// blocked again (its context entry is no longer present).
pub(super) fn destroy_domain(id: u16) {
    let mut guard = IOMMU.lock();
    let Some(unit) = guard.as_mut() else { return };
    let Some(pos) = unit.domains.iter().position(|d| d.id == id) else { return };
    let domain = unit.domains.remove(pos);
    let (bus, dev, func) = ((domain.bdf >> 8) as u8, ((domain.bdf >> 3) & 0x1f) as u8, (domain.bdf & 7) as u8);
    if let Some((context, index)) = context_slot(unit, bus, dev, func) {
        // Safety: entries of a context table we own.
        unsafe {
            entry(context, index).write(0);
            entry(context, index + 1).write(0);
        }
    }
    // The hardware must stop using the tables before they are freed.
    unit.invalidate();
    for frame in domain.frames {
        phys::free_frame(frame);
    }
    phys::free_frame(domain.root);
}

/// Number of blocked DMA accesses recorded for the device with requester id `bdf`.
pub(super) fn fault_count(bus: u8, dev: u8, func: u8) -> u64 {
    let mut guard = IOMMU.lock();
    let Some(unit) = guard.as_mut() else { return 0 };
    unit.log_faults();
    let id = (bus as u16) << 8 | (dev as u16) << 3 | func as u16;
    unit.fault_counts.iter().find(|(s, _)| *s == id).map_or(0, |(_, n)| *n)
}

/// Text for `/proc/iommu`.
pub(super) fn proc_text() -> alloc::string::String {
    use core::fmt::Write;
    let mut t = alloc::string::String::new();
    if let Some(unit) = IOMMU.lock().as_ref() {
        let _ = writeln!(t, "backend: intel-vtd");
        let _ = writeln!(t, "levels: {}", unit.levels);
        let _ = writeln!(t, "private_domains: {}", unit.domains.len());
        let _ = writeln!(t, "table_frames: {}", unit.frames.len());
        for (id, n) in &unit.fault_counts {
            let _ = writeln!(t, "faults {:02x}:{:02x}.{}: {}", id >> 8, (id >> 3) & 0x1f, id & 7, n);
        }
    }
    t
}

/// After a system sleep the unit's registers are back at reset values: program the root table again, flush the
/// caches and turn translation on.  The tables themselves live in RAM and were kept.  `false`: the unit refused.
pub(super) fn pm_resume() -> bool {
    let g = IOMMU.lock();
    let Some(u) = g.as_ref() else { return true };
    if u.read32(REG_GSTS) & GCMD_TE != 0 {
        return true; // firmware or the chipset kept it on: nothing lost
    }
    u.write64(REG_RTADDR, u.root);
    if !u.command(GCMD_SRTP, true) {
        return false;
    }
    u.invalidate();
    let ok = u.command(GCMD_TE, true);
    println!("iommu: VT-d translation {} after the sleep", if ok { "re-enabled" } else { "could NOT be re-enabled" });
    ok
}
