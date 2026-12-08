// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! DMA remapping with an AMD IOMMU ("AMD-Vi"); backend of [`super::iommu`].
//!
//! Same policy as the VT-d backend:
//!
//! * Every entry of the device table is "blocked" (valid, translation not
//!   valid) from the moment translation is switched on, so a device can reach
//!   no memory until a driver enables bus mastering for it ([`attach`]).
//! * All kernel-driven devices share one domain whose page tables contain
//!   exactly the `Dma` buffers, mapped 1:1.
//! * A device handed to a driver host gets a domain of its own
//!   ([`create_domain`]); destroying it blocks the device again.
//!
//! The IOMMU's own memory (device table, command buffer, event log, page
//! tables) is never mapped in any domain, so devices cannot reach it.
//!
//! Interrupts are not remapped (as with VT-d here): the device-table entries
//! leave interrupt remapping off, MSI messages pass unchanged.  A device
//! confined by its DMA domain can therefore still raise any interrupt vector.
//!
//! The IOMMU's own interrupts are not used: the event log is polled from the
//! timer tick, commands are polled to completion with a time-out.  Peripheral
//! page requests, guest translation and the GA log are left off.
//!
//! Written from the AMD I/O Virtualization Technology (IOMMU) specification;
//! the register layout, command formats and the Linux driver's conventions
//! (drivers/iommu/amd, GPL-2.0) served as cross-reference.

use super::amdvi_ivrs::{self, Ivrs};
use super::pci;
use super::Deadline;
use crate::arch::acpi;
use crate::mm::paging::{self, PAGE_SIZE, phys_to_virt};
use crate::mm::phys;
use crate::sync::Spinlock;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;
use core::sync::atomic::{AtomicBool, Ordering};

// MMIO registers.
const MMIO_DEV_TABLE: u64 = 0x0000;
const MMIO_CMD_BUF: u64 = 0x0008;
const MMIO_EVT_BUF: u64 = 0x0010;
const MMIO_CONTROL: u64 = 0x0018;
const MMIO_EXCL_BASE: u64 = 0x0020;
const MMIO_EXCL_LIMIT: u64 = 0x0028;
const MMIO_EFR: u64 = 0x0030;
const MMIO_CMD_HEAD: u64 = 0x2000;
const MMIO_CMD_TAIL: u64 = 0x2008;
const MMIO_EVT_HEAD: u64 = 0x2010;
const MMIO_EVT_TAIL: u64 = 0x2018;
const MMIO_STATUS: u64 = 0x2020;
/// Bytes of the register block we map (everything we touch is below 0x2050).
const MMIO_SIZE: u64 = 0x4000;

// Control register bits.
const CTL_IOMMU_EN: u64 = 1 << 0;
const CTL_HT_TUN_EN: u64 = 1 << 1;
const CTL_EVT_LOG_EN: u64 = 1 << 2;
const CTL_PASSPW: u64 = 1 << 8;
const CTL_RESPASSPW: u64 = 1 << 9;
const CTL_COHERENT: u64 = 1 << 10;
const CTL_ISOC: u64 = 1 << 11;
const CTL_CMDBUF_EN: u64 = 1 << 12;
/// Invalidation time-out field (bits 7:5): 4 = 1 s.
const CTL_INV_TIMEOUT_1S: u64 = 4 << 5;

// Status register bits.
const ST_EVT_OVERFLOW: u64 = 1 << 0;
const ST_EVT_RUN: u64 = 1 << 3;
const ST_CMD_RUN: u64 = 1 << 4;

// Extended feature register bits.
const EFR_PPR: u64 = 1 << 1;
const EFR_XT: u64 = 1 << 2;
const EFR_IA: u64 = 1 << 6;
const EFR_GA: u64 = 1 << 7;

// Commands (opcode in bits 63:60 of the first quadword).
const CMD_COMPL_WAIT: u32 = 0x01;
const CMD_INV_DEVTAB: u32 = 0x02;
const CMD_INV_PAGES: u32 = 0x03;
const CMD_INV_ALL: u32 = 0x08;
const INV_ALL_PAGES: u64 = 0x7fff_ffff_ffff_f000;

/// Command and event ring: 512 entries of 16 bytes (length code 9).
const RING_PAGES: usize = 2;
const RING_BYTES: usize = RING_PAGES * PAGE_SIZE as usize;
const RING_LEN_CODE: u64 = 9 << 56;

// Device table entry: four quadwords.
const DTE_BYTES: u64 = 32;
const DEVICES: usize = 1 << 16;
const TABLE_PAGES: usize = DEVICES * DTE_BYTES as usize / PAGE_SIZE as usize;
const DTE_V: u64 = 1 << 0;
const DTE_TV: u64 = 1 << 1;
const DTE_IR: u64 = 1 << 61;
const DTE_IW: u64 = 1 << 62;
const DTE_MODE_4_LEVEL: u64 = 4 << 9;
const DTE_ROOT_MASK: u64 = 0x000f_ffff_ffff_f000;

// Page table entries (host/"v1" format).
const PTE_PR: u64 = 1;
const PTE_IR: u64 = 1 << 61;
const PTE_IW: u64 = 1 << 62;
const PTE_ADDR: u64 = 0x000f_ffff_ffff_f000;
const LEVELS: u32 = 4;
/// Highest I/O virtual address + 1 of a 4-level table.
const IOVA_LIMIT: u64 = 1 << 48;
/// Address ranges the hardware reserves: the HyperTransport window and the interrupt message window.
const HT_START: u64 = 0xfd_0000_0000;
const HT_END: u64 = 0x100_0000_0000;
const MSI_START: u64 = 0xfee0_0000;
const MSI_END: u64 = 0xfef0_0000;

/// The one domain all kernel-driven devices share.
const KERNEL_DOMAIN: u16 = 1;
/// Private domains get ids from 2 up to this (exclusive).
const DOMAIN_LIMIT: u16 = 4096;
const MAX_EVENTS_LOGGED: u32 = 16;
/// Largest unity-mapped range we are willing to build page tables for.
const MAX_UNITY_BYTES: u64 = 256 << 20;
/// Invalidating more pages than this one by one is slower than flushing the domain.
const FLUSH_ONE_BY_ONE: usize = 8;

pub static EXPERIMENT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static DEBUG: AtomicBool = AtomicBool::new(false);

/// `amd_iommu=debug`: log every command and event.
pub fn set_debug() {
    DEBUG.store(true, Ordering::Relaxed);
}

fn debug() -> bool {
    DEBUG.load(Ordering::Relaxed)
}

/// Physically contiguous frames owned by the driver.
struct Region {
    pa: u64,
    pages: usize,
}

impl Region {
    fn alloc(pages: usize) -> Option<Region> {
        Some(Region { pa: phys::alloc_contiguous(pages)?, pages })
    }

    fn va(&self) -> u64 {
        phys_to_virt(self.pa)
    }

}

impl Drop for Region {
    fn drop(&mut self) {
        for i in 0..self.pages as u64 {
            phys::free_frame(self.pa + i * PAGE_SIZE);
        }
    }
}

/// The device table of one PCI segment (shared by the units of the segment).
struct Segment {
    id: u16,
    table: Region,
    /// Unit (index into `AmdVi::units`) serving each device id, or 0xff.
    rlookup: Vec<u8>,
    /// Devices that send their requests under another requester id (IVRS ALIAS entries).
    aliases: BTreeMap<u16, u16>,
}

struct Unit {
    segment: usize,
    mmio_phys: u64,
    regs: u64,
    devid: u16,
    ivhd_type: u8,
    ivhd_flags: u8,
    efr_ivhd: u64,
    efr: u64,
    cmd: Region,
    cmd_tail: usize,
    evt: Region,
    evt_head: usize,
    /// Frame whose first quadword the completion-wait command stores to.
    sem: Region,
    sem_value: u64,
    /// Firmware's control/table registers when we found the unit.
    found_control: u64,
    found_table: u64,
    /// The command engine did not answer in time: the unit is not trusted any more.
    dead: bool,
    commands: u64,
    timeouts: u64,
    events: u64,
    overflows: u64,
}

struct Domain {
    id: u16,
    root: u64,
    /// The device and every extra requester id its entry was copied to.
    ids: Vec<u16>,
    frames: Vec<u64>,
}

struct AmdVi {
    units: Vec<Unit>,
    segments: Vec<Segment>,
    ivrs: Ivrs,
    kernel_root: u64,
    /// Table frames of the kernel domain.
    frames: Vec<u64>,
    domains: Vec<Domain>,
    /// Requester id -> domain id, for every device-table entry we have opened up.
    owners: BTreeMap<u16, u16>,
    /// Blocked DMA accesses seen, by requester id.
    counts: BTreeMap<u16, u64>,
    logged: u32,
    /// Devices that asked to DMA but no unit serves.
    unprotected: Vec<u16>,
    unity_pages: u64,
}

static STATE: Spinlock<Option<AmdVi>> = Spinlock::new(None);

fn bdf(bus: u8, dev: u8, func: u8) -> u16 {
    (bus as u16) << 8 | (dev as u16) << 3 | func as u16
}

fn fmt_bdf(id: u16) -> String {
    alloc::format!("{:02x}:{:02x}.{}", id >> 8, (id >> 3) & 0x1f, id & 7)
}

// ---------------------------------------------------------------------------
// Memory helpers.
// ---------------------------------------------------------------------------

fn entry(table: u64, index: usize) -> *mut u64 {
    (phys_to_virt(table) + index as u64 * 8) as *mut u64
}

/// A zeroed (every entry not present) page-table frame.
fn new_table(_level: u32) -> Option<u64> {
    phys::alloc_frame()
}

const fn not_present(_level: u32) -> u64 {
    0
}

/// The leaf entry for `iova` in the 4-level table at `root`; new table frames are recorded in `frames`.
fn leaf_in(root: u64, frames: &mut Vec<u64>, iova: u64, create: bool) -> Option<*mut u64> {
    let mut table = root;
    for level in (2..=LEVELS).rev() {
        let slot = entry(table, ((iova >> (12 + 9 * (level - 1))) & 0x1ff) as usize);
        // Safety: `table` is a table frame we allocated; `slot` is one of its 512 entries.
        let value = unsafe { slot.read() };
        table = if value & PTE_PR != 0 {
            value & PTE_ADDR
        } else {
            if !create {
                return None;
            }
            let new = new_table(level - 1)?;
            frames.push(new);
            // The entry names the level of the table it points to.
            unsafe { slot.write(new | PTE_PR | PTE_IR | PTE_IW | ((level as u64 - 1) << 9)) };
            new
        };
    }
    Some(entry(table, ((iova >> 12) & 0x1ff) as usize))
}

/// Atomically (as far as the IOMMU's 128-bit reads go) replace the first two quadwords of a device table entry.
///
/// # Safety
/// `p` must point to a 16-byte aligned device table entry.
unsafe fn store128(p: *mut u64, lo: u64, hi: u64) {
    // Safety: caller guarantees alignment; LOCK CMPXCHG16B loops until the store lands.
    unsafe {
        let mut old_lo = p.read_volatile();
        let mut old_hi = p.add(1).read_volatile();
        core::arch::asm!(
            "xchg {b}, rbx",
            "2:",
            "lock cmpxchg16b [{p}]",
            "jnz 2b",
            "xchg {b}, rbx",
            p = in(reg) p,
            b = inout(reg) lo => _,
            in("rcx") hi,
            inout("rax") old_lo,
            inout("rdx") old_hi,
            options(nostack),
        );
        let _ = (old_lo, old_hi);
    }
}

/// Bits of data[1]/data[2] that IVHD entry flags ask for (INIT/ExtInt/NMI/LINT0/LINT1 pass, system management).
fn persistent_bits(flags: u8) -> (u64, u64) {
    let mut d1 = 0u64;
    let mut d2 = 0u64;
    if flags & 0x10 != 0 {
        d1 |= 1 << 40;
    }
    if flags & 0x20 != 0 {
        d1 |= 1 << 41;
    }
    if flags & 0x01 != 0 {
        d2 |= 1 << 56;
    }
    if flags & 0x02 != 0 {
        d2 |= 1 << 57;
    }
    if flags & 0x04 != 0 {
        d2 |= 1 << 58;
    }
    if flags & 0x40 != 0 {
        d2 |= 1 << 62;
    }
    if flags & 0x80 != 0 {
        d2 |= 1 << 63;
    }
    (d1, d2)
}

// ---------------------------------------------------------------------------
// One IOMMU unit.
// ---------------------------------------------------------------------------

impl Unit {
    fn rd(&self, reg: u64) -> u64 {
        // Safety: `regs` maps the unit's register block (MMIO_SIZE bytes); all offsets used are below that.
        unsafe { ((self.regs + reg) as *const u64).read_volatile() }
    }

    fn wr(&self, reg: u64, v: u64) {
        unsafe { ((self.regs + reg) as *mut u64).write_volatile(v) }
    }

    fn wr32(&self, reg: u64, v: u32) {
        unsafe { ((self.regs + reg) as *mut u32).write_volatile(v) }
    }

    fn wait_status(&self, bit: u64, want_set: bool, ms: u64) -> bool {
        let mut deadline = Deadline::after_ms(ms);
        loop {
            if (self.rd(MMIO_STATUS) & bit != 0) == want_set {
                return true;
            }
            if deadline.expired() {
                return false;
            }
        }
    }

    fn ring_head(&self, reg: u64) -> usize {
        (self.rd(reg) & 0x7fff0) as usize % RING_BYTES
    }

    /// Write one command at the tail (the caller made sure there is room).
    fn put(&mut self, cmd: [u32; 4]) {
        if debug() {
            println!("amd-vi: cmd {:08x} {:08x} {:08x} {:08x}", cmd[0], cmd[1], cmd[2], cmd[3]);
        }
        let at = (self.cmd.va() + self.cmd_tail as u64) as *mut u32;
        for (i, w) in cmd.iter().enumerate() {
            // Safety: `cmd_tail` is below RING_BYTES and 16-byte aligned, inside the ring we own.
            unsafe { at.add(i).write_volatile(*w) };
        }
        self.cmd_tail = (self.cmd_tail + 16) % RING_BYTES;
        self.commands += 1;
    }

    /// Wait until the ring has room for two more entries.
    fn make_room(&mut self) -> bool {
        let mut deadline = Deadline::after_ms(1000);
        loop {
            let head = self.ring_head(MMIO_CMD_HEAD);
            let used = (self.cmd_tail + RING_BYTES - head) % RING_BYTES;
            if RING_BYTES - used > 48 {
                return true;
            }
            // Hand over what is queued so the unit can make progress.
            self.wr(MMIO_CMD_TAIL, self.cmd_tail as u64);
            if deadline.expired() {
                return false;
            }
        }
    }

    /// Queue `cmds`, then a completion-wait, and wait for the unit to get there.  False on time-out.
    fn run(&mut self, cmds: impl Iterator<Item = [u32; 4]>) -> bool {
        if self.dead {
            return false;
        }
        for cmd in cmds {
            if !self.make_room() {
                return self.fail("command ring is full");
            }
            self.put(cmd);
        }
        if !self.make_room() {
            return self.fail("command ring is full");
        }
        self.sem_value += 1;
        let (value, sem) = (self.sem_value, self.sem.pa);
        self.put([
            (sem as u32 & !7) | 1, // store the data to the address
            (sem >> 32) as u32 | CMD_COMPL_WAIT << 28,
            value as u32,
            (value >> 32) as u32,
        ]);
        core::sync::atomic::fence(Ordering::SeqCst);
        self.wr(MMIO_CMD_TAIL, self.cmd_tail as u64);
        let mut deadline = Deadline::after_ms(1000);
        let sem = self.sem.va() as *const u64;
        loop {
            // Safety: the semaphore frame is ours; the unit writes it with a 64-bit store.
            if unsafe { sem.read_volatile() } == value {
                return true;
            }
            if deadline.expired() {
                return self.fail("command did not complete");
            }
        }
    }

    fn fail(&mut self, why: &str) -> bool {
        self.timeouts += 1;
        if !self.dead {
            self.dead = true;
            println!("iommu: AMD-Vi unit at {:#x}: {} - no more invalidations will be attempted", self.mmio_phys, why);
        }
        false
    }

    /// Next event from the log, if any.
    fn next_event(&mut self) -> Option<[u32; 4]> {
        let tail = self.ring_head(MMIO_EVT_TAIL);
        if self.evt_head == tail {
            return None;
        }
        let at = (self.evt.va() + self.evt_head as u64) as *mut u32;
        let mut ev = [0u32; 4];
        // The tail may move before the unit finished writing the entry: wait (bounded) for its type field.
        for _ in 0..10_000 {
            // Safety: `evt_head` is inside the ring we own, 16-byte aligned.
            if unsafe { at.add(1).read_volatile() } >> 28 != 0 {
                break;
            }
            core::hint::spin_loop();
        }
        for (i, w) in ev.iter_mut().enumerate() {
            *w = unsafe { at.add(i).read_volatile() };
            unsafe { at.add(i).write_volatile(0) };
        }
        self.evt_head = (self.evt_head + 16) % RING_BYTES;
        self.wr(MMIO_EVT_HEAD, self.evt_head as u64);
        self.events += 1;
        Some(ev)
    }

    /// Stop translating and fetching commands; true once the unit reports itself disabled.
    fn disable(&self) -> bool {
        self.wr(MMIO_CONTROL, 0);
        self.wait_status(ST_CMD_RUN | ST_EVT_RUN, false, 100);
        self.rd(MMIO_CONTROL) & CTL_IOMMU_EN == 0
    }
}

fn cmd_inv_devtab(devid: u16) -> [u32; 4] {
    [devid as u32, CMD_INV_DEVTAB << 28, 0, 0]
}

/// Invalidate cached translations of `domain`: one page (or `pages` pages) at `iova`, or all.
fn cmd_inv_pages(domain: u16, iova: u64, all: bool) -> [u32; 4] {
    let (addr, size) = if all { (INV_ALL_PAGES, 1) } else { (iova & !0xfff, 0) };
    // PDE bit: also drop cached page-directory entries (tables may have been freed).
    [0, domain as u32 | CMD_INV_PAGES << 28, addr as u32 | size | 2, (addr >> 32) as u32]
}

// ---------------------------------------------------------------------------
// Bring-up.
// ---------------------------------------------------------------------------

/// Print the boot diagnostics block for a parsed table.
fn describe(ivrs: &Ivrs, out: &mut impl FnMut(String)) {
    out(alloc::format!(
        "IVRS: IVinfo {:#010x} (EFR {}, VA size {}), IVHD type {:#x} used, {} unit(s), {} special device(s), {} reserved range(s){}",
        ivrs.iv_info,
        if ivrs.iv_info & 1 != 0 { "advertised" } else { "not advertised" },
        (ivrs.iv_info >> 15) & 0x7f,
        ivrs.target_type,
        ivrs.units.len(),
        ivrs.specials.len(),
        ivrs.unity.len(),
        if ivrs.skipped != 0 { alloc::format!(", {} unknown block(s) skipped", ivrs.skipped) } else { String::new() }
    ));
    for (i, u) in ivrs.units.iter().enumerate() {
        let covered: u32 = u.ranges.iter().map(|r| r.end as u32 - r.start as u32 + 1).sum::<u32>().min(0x10000);
        out(alloc::format!(
            "  unit {i}: segment {} at {:#x}, own id {}, cap {:#x}, IVHD flags {:#04x} info {:#06x}, {} entries covering ~{} ids{}{}",
            u.segment,
            u.mmio,
            fmt_bdf(u.devid),
            u.cap_off,
            u.flags,
            u.info,
            u.ranges.len(),
            covered,
            if u.hid_entries != 0 { alloc::format!(", {} ACPI-HID entries (stay blocked)", u.hid_entries) } else { String::new() },
            if u.truncated { ", list truncated" } else { "" }
        ));
    }
    for s in &ivrs.specials {
        out(alloc::format!(
            "  special {} handle {} -> {} (segment {})",
            match s.kind {
                1 => "IOAPIC",
                2 => "HPET",
                _ => "device",
            },
            s.handle,
            fmt_bdf(s.devid),
            s.segment
        ));
    }
    for r in &ivrs.unity {
        out(alloc::format!(
            "  reserved range {:#x}..{:#x} for {} (devices {}..{}), flags {:#x}",
            r.start,
            r.start.saturating_add(r.len),
            match r.kind {
                0x20 => "all",
                0x21 => "one",
                _ => "a range of",
            },
            fmt_bdf(r.devid_start),
            fmt_bdf(r.devid_end),
            r.flags
        ));
    }
}

/// Everything allocated so far, freed (failed bring-up or shutdown).
fn release(mut v: AmdVi) {
    for d in core::mem::take(&mut v.domains) {
        for f in d.frames {
            phys::free_frame(f);
        }
        phys::free_frame(d.root);
    }
    for f in core::mem::take(&mut v.frames) {
        phys::free_frame(f);
    }
    if v.kernel_root != 0 {
        phys::free_frame(v.kernel_root);
    }
    // Units and segments free their rings and tables when dropped.
}

/// Describe every segment's device table and which unit serves which ids.
fn build_segments(ivrs: &Ivrs) -> Result<Vec<Segment>, String> {
    let mut segments: Vec<Segment> = Vec::new();
    for unit in &ivrs.units {
        if segments.iter().any(|s| s.id == unit.segment) {
            continue;
        }
        let table = Region::alloc(TABLE_PAGES).ok_or_else(|| String::from("no contiguous memory for the device table"))?;
        // Every entry starts blocked: valid, translation not valid.  (A zero entry would mean "not translated".)
        let blocked = DTE_V;
        let base = table.va() as *mut u64;
        for i in 0..DEVICES {
            // Safety: the table is TABLE_PAGES frames, DEVICES entries of 4 quadwords.
            unsafe { base.add(i * 4).write(blocked) };
        }
        segments.push(Segment { id: unit.segment, table, rlookup: alloc::vec![0xff; DEVICES], aliases: BTreeMap::new() });
    }
    for (ui, unit) in ivrs.units.iter().enumerate() {
        let Some(si) = segments.iter().position(|s| s.id == unit.segment) else { continue };
        let seg = &mut segments[si];
        let base = seg.table.va() as *mut u64;
        for r in &unit.ranges {
            let (d1, d2) = persistent_bits(r.flags);
            for id in r.start..=r.end {
                if seg.rlookup[id as usize] == 0xff {
                    seg.rlookup[id as usize] = ui as u8;
                }
                // Safety: id < DEVICES.
                unsafe {
                    let e = base.add(id as usize * 4);
                    e.add(1).write(e.add(1).read() | d1);
                    e.add(2).write(e.add(2).read() | d2);
                }
                if let Some(to) = r.alias_to {
                    seg.aliases.insert(id, to);
                }
            }
        }
    }
    Ok(segments)
}

fn bring_up(ivrs: Ivrs) -> Result<AmdVi, (String, Option<AmdVi>)> {
    let mut v = AmdVi {
        units: Vec::new(),
        segments: Vec::new(),
        ivrs,
        kernel_root: 0,
        frames: Vec::new(),
        domains: Vec::new(),
        owners: BTreeMap::new(),
        counts: BTreeMap::new(),
        logged: 0,
        unprotected: Vec::new(),
        unity_pages: 0,
    };
    macro_rules! bail {
        ($($arg:tt)*) => {{
            let msg = alloc::format!($($arg)*);
            return Err((msg, Some(v)));
        }};
    }
    match build_segments(&v.ivrs) {
        Ok(s) => v.segments = s,
        Err(e) => bail!("{}", e),
    }
    // Units, in IVRS order (the rlookup tables index into this order).
    let n = v.ivrs.units.len();
    for i in 0..n {
        let (mmio, segment, devid, ivhd_type, ivhd_flags, efr_ivhd) = {
            let u = &v.ivrs.units[i];
            (u.mmio, u.segment, u.devid, u.block_type, u.flags, u.efr)
        };
        // Safety: the address is the unit's register block as reported by the IVRS table.
        let Some(regs) = (unsafe { paging::ioremap(mmio, MMIO_SIZE) }) else { bail!("cannot map the registers of the unit at {:#x}", mmio) };
        let (Some(cmd), Some(evt), Some(sem)) = (Region::alloc(RING_PAGES), Region::alloc(RING_PAGES), Region::alloc(1)) else {
            bail!("out of memory for the command and event rings")
        };
        let si = v.segments.iter().position(|s| s.id == segment).unwrap_or(0);
        let mut unit = Unit {
            segment: si,
            mmio_phys: mmio,
            regs,
            devid,
            ivhd_type,
            ivhd_flags,
            efr_ivhd,
            efr: 0,
            cmd,
            cmd_tail: 0,
            evt,
            evt_head: 0,
            sem,
            sem_value: 0,
            found_control: 0,
            found_table: 0,
            dead: false,
            commands: 0,
            timeouts: 0,
            events: 0,
            overflows: 0,
        };
        unit.found_control = unit.rd(MMIO_CONTROL);
        unit.found_table = unit.rd(MMIO_DEV_TABLE);
        unit.efr = unit.rd(MMIO_EFR);
        v.units.push(unit);
        let unit = &mut v.units[i];
        if unit.found_control == u64::MAX || unit.found_table == u64::MAX {
            bail!("the unit at {:#x} does not answer (registers read as all ones)", mmio);
        }
        // Take over from firmware: stop whatever it left running, then program everything.
        if !unit.disable() {
            bail!("the unit at {:#x} would not turn off", mmio);
        }
        unit.wr(MMIO_DEV_TABLE, v.segments[unit.segment].table.pa | (TABLE_PAGES as u64 - 1));
        unit.wr(MMIO_CMD_BUF, unit.cmd.pa | RING_LEN_CODE);
        unit.wr32(MMIO_CMD_HEAD, 0);
        unit.wr32(MMIO_CMD_TAIL, 0);
        let exp = EXPERIMENT.load(Ordering::Relaxed);
        let code = if exp & 0xf != 0 { (exp & 0xf) << 56 } else { RING_LEN_CODE };
        unit.wr(MMIO_EVT_BUF, unit.evt.pa | code);
        unit.wr32(MMIO_EVT_HEAD, 0);
        unit.wr32(MMIO_EVT_TAIL, 0);
        // No exclusion range: reserved ranges are mapped like any other memory.
        unit.wr(MMIO_EXCL_BASE, 0);
        unit.wr(MMIO_EXCL_LIMIT, 0);
        let mut control = CTL_COHERENT | CTL_INV_TIMEOUT_1S;
        for (flag, bit) in [(0x01, CTL_HT_TUN_EN), (0x02, CTL_PASSPW), (0x04, CTL_RESPASSPW), (0x08, CTL_ISOC)] {
            if ivhd_flags & flag != 0 {
                control |= bit;
            }
        }
        unit.wr(MMIO_CONTROL, control | CTL_CMDBUF_EN | CTL_EVT_LOG_EN);
        unit.wr(MMIO_CONTROL, control | CTL_CMDBUF_EN | CTL_EVT_LOG_EN | CTL_IOMMU_EN);
        // Whatever the unit cached before (firmware's tables!) must go.
        let ok = if unit.efr & EFR_IA != 0 {
            unit.run(core::iter::once([0, CMD_INV_ALL << 28, 0, 0]))
        } else {
            let all = (0..=0xffffu32).map(|d| cmd_inv_devtab(d as u16));
            let pages = (0..=0xffffu32).map(|d| cmd_inv_pages(d as u16, 0, true));
            unit.run(all.chain(pages))
        };
        if !ok {
            bail!("the unit at {:#x} does not execute commands", mmio);
        }
    }
    match new_table(LEVELS) {
        Some(root) => v.kernel_root = root,
        None => bail!("out of memory for the page tables"),
    }
    Ok(v)
}

/// Find the AMD IOMMUs, take them over and turn on DMA remapping.  Until drivers
/// attach devices and map buffers, all DMA is blocked.  False: the system runs
/// without remapping (one line says why).
pub fn init() -> bool {
    let Some(table) = acpi::ivrs() else { return false };
    let ivrs = match amdvi_ivrs::parse(table) {
        Ok(i) => i,
        Err(e) => {
            println!("iommu: AMD-Vi not usable ({}), DMA remapping stays off", e);
            return false;
        }
    };
    describe(&ivrs, &mut |l| println!("iommu: {}", l));
    if debug() {
        let ok = amdvi_ivrs::fuzz(table, 2000);
        println!("amd-vi: IVRS parser survived 2000 damaged copies ({} still parsed)", ok);
    }
    match bring_up(ivrs) {
        Ok(v) => {
            let mut line = String::new();
            for (i, u) in v.units.iter().enumerate() {
                let _ = write!(
                    line,
                    "{}unit {} EFR {:#x}{}",
                    if i == 0 { "" } else { "; " },
                    i,
                    u.efr,
                    if u.found_control & CTL_IOMMU_EN != 0 { " (firmware had it on)" } else { "" }
                );
            }
            println!(
                "iommu: AMD-Vi DMA remapping on ({} unit(s), {}-level tables, no interrupt remapping): devices are confined to their I/O buffers [{}]",
                v.units.len(),
                LEVELS,
                line
            );
            *STATE.lock() = Some(v);
            true
        }
        Err((why, partial)) => {
            if let Some(v) = partial {
                // Leave no unit running with half-written state.
                let mut leaked = false;
                for u in &v.units {
                    leaked |= !u.disable();
                }
                if leaked {
                    core::mem::forget(v);
                } else {
                    release(v);
                }
            }
            println!("iommu: AMD-Vi could not be started ({}), DMA remapping stays off", why);
            false
        }
    }
}

// ---------------------------------------------------------------------------
// Device table updates and flushes.
// ---------------------------------------------------------------------------

impl AmdVi {
    fn seg0(&self) -> Option<usize> {
        self.segments.iter().position(|s| s.id == 0)
    }

    fn unit_of(&self, devid: u16) -> Option<usize> {
        let seg = &self.segments[self.seg0()?];
        match seg.rlookup[devid as usize] {
            0xff => None,
            i => Some(i as usize),
        }
    }

    fn dte(&self, devid: u16) -> Option<*mut u64> {
        let seg = &self.segments[self.seg0()?];
        Some((seg.table.va() + devid as u64 * DTE_BYTES) as *mut u64)
    }

    /// Open the entry of `devid` to `domain` (id and table root), or block it again.
    fn write_dte(&mut self, devid: u16, domain: Option<(u16, u64)>) {
        let Some(p) = self.dte(devid) else { return };
        // Safety: `p` is entry `devid` of the device table; the rest of the entry (interrupt handling bits) stays.
        unsafe {
            let keep1 = p.add(1).read_volatile() & !0xffff;
            match domain {
                Some((id, root)) => {
                    let d0 = DTE_V | DTE_TV | DTE_IR | DTE_IW | DTE_MODE_4_LEVEL | (root & DTE_ROOT_MASK);
                    store128(p, d0, keep1 | id as u64);
                }
                None => store128(p, DTE_V, keep1),
            }
        }
    }

    /// Make the units drop what they cache for these requester ids (and, if given, for the domain).
    fn flush_ids(&mut self, ids: &[u16], domain: Option<u16>) {
        let mut done: Vec<usize> = Vec::new();
        for &id in ids {
            let Some(u) = self.unit_of(id) else { continue };
            if done.contains(&u) {
                continue;
            }
            done.push(u);
            let cmds = ids.iter().filter(|i| self.unit_of(**i) == Some(u)).map(|i| cmd_inv_devtab(*i)).collect::<Vec<_>>();
            let pages = domain.map(|d| cmd_inv_pages(d, 0, true));
            self.units[u].run(cmds.into_iter().chain(pages));
        }
    }

    /// Flush `pages` pages at `iova` of `domain` on the given units.
    fn flush_range(&mut self, units: Option<usize>, domain: u16, iova: u64, pages: usize) {
        for (i, u) in self.units.iter_mut().enumerate() {
            if units.is_some_and(|x| x != i) {
                continue;
            }
            if pages > FLUSH_ONE_BY_ONE {
                u.run(core::iter::once(cmd_inv_pages(domain, 0, true)));
            } else {
                u.run((0..pages as u64).map(|p| cmd_inv_pages(domain, iova + p * PAGE_SIZE, false)));
            }
        }
    }

    fn map_pages(root: u64, frames: &mut Vec<u64>, iova: u64, pa: u64, pages: usize, read: bool, write: bool) -> bool {
        let perm = if read { PTE_IR } else { 0 } | if write { PTE_IW } else { 0 };
        for i in 0..pages as u64 {
            match leaf_in(root, frames, iova + i * PAGE_SIZE, true) {
                // Safety: `leaf_in` returns an entry of a table frame we own.
                Some(slot) => unsafe { slot.write((pa + i * PAGE_SIZE) | PTE_PR | perm) },
                None => return false,
            }
        }
        true
    }

    /// Reserved ranges the firmware demands for `devid`, identity-mapped into the given tables.
    fn map_unity(ivrs: &Ivrs, devid: u16, root: u64, frames: &mut Vec<u64>, pages_done: &mut u64) {
        for r in ivrs.unity.iter().filter(|r| r.covers(0, devid)) {
            let start = r.start & !0xfff;
            let end = (r.start + r.len + 0xfff) & !0xfff;
            if end > IOVA_LIMIT || (start < HT_END && end > HT_START) {
                println!("iommu: AMD-Vi: reserved range {:#x}..{:#x} is outside the translatable space, ignored", r.start, end);
                continue;
            }
            let len = (end - start).min(MAX_UNITY_BYTES);
            if len < end - start {
                println!("iommu: AMD-Vi: reserved range {:#x}..{:#x} is huge, mapping only its first {} MiB", start, end, len >> 20);
            }
            let pages = (len / PAGE_SIZE) as usize;
            if !Self::map_pages(root, frames, start, start, pages, r.read(), r.write()) {
                println!("iommu: AMD-Vi: out of memory mapping the reserved range at {:#x}", start);
            } else {
                *pages_done += pages as u64;
            }
        }
    }

    fn count_fault(&mut self, devid: u16) {
        *self.counts.entry(devid).or_insert(0) += 1;
    }

    /// Read the event logs; blocked accesses are counted and (a few) printed.
    fn poll_events(&mut self) {
        for ui in 0..self.units.len() {
            for _ in 0..4096 {
                let Some(ev) = self.units[ui].next_event() else { break };
                self.handle_event(ui, ev);
            }
            let u = &mut self.units[ui];
            let status = u.rd(MMIO_STATUS);
            if status & ST_EVT_OVERFLOW != 0 {
                u.overflows += 1;
                // Events were lost: acknowledge and restart the log (entries already read are consumed).
                let control = u.rd(MMIO_CONTROL);
                u.wr(MMIO_CONTROL, control & !CTL_EVT_LOG_EN);
                u.wr(MMIO_STATUS, ST_EVT_OVERFLOW);
                u.wr(MMIO_EVT_HEAD, 0);
                u.wr(MMIO_EVT_TAIL, 0);
                u.evt_head = 0;
                u.wr(MMIO_CONTROL, control | CTL_EVT_LOG_EN);
                if self.logged < MAX_EVENTS_LOGGED {
                    self.logged += 1;
                    println!("iommu: AMD-Vi event log overflowed, events were lost");
                }
            }
        }
    }

    fn handle_event(&mut self, ui: usize, ev: [u32; 4]) {
        let kind = ev[1] >> 28;
        let devid = ev[0] as u16;
        let domain = ev[1] as u16;
        let flags = (ev[1] >> 16) & 0xfff;
        let address = (ev[3] as u64) << 32 | ev[2] as u64;
        let name = match kind {
            1 => "ILLEGAL_DEV_TABLE_ENTRY",
            2 => "IO_PAGE_FAULT",
            3 => "DEV_TAB_HARDWARE_ERROR",
            4 => "PAGE_TAB_HARDWARE_ERROR",
            5 => "ILLEGAL_COMMAND_ERROR",
            6 => "COMMAND_HARDWARE_ERROR",
            7 => "IOTLB_INV_TIMEOUT",
            8 => "INVALID_DEVICE_REQUEST",
            _ => "UNKNOWN_EVENT",
        };
        if debug() {
            println!("amd-vi: event {:08x} {:08x} {:08x} {:08x} ({} unit {})", ev[0], ev[1], ev[2], ev[3], name, ui);
        }
        // Accesses that the unit refused on behalf of a device.
        if matches!(kind, 1 | 2 | 8) {
            self.count_fault(devid);
            if self.logged < MAX_EVENTS_LOGGED {
                self.logged += 1;
                println!(
                    "iommu: blocked DMA {} by {} at {:#x} ({}, domain {}, flags {:#x})",
                    if flags & 0x20 != 0 { "write" } else { "read" },
                    fmt_bdf(devid),
                    address,
                    name,
                    domain,
                    flags
                );
            }
        } else if self.logged < MAX_EVENTS_LOGGED {
            self.logged += 1;
            println!("iommu: AMD-Vi event {} (device {}, address {:#x}, raw {:08x} {:08x})", name, fmt_bdf(devid), address, ev[0], ev[1]);
        }
    }
}

// ---------------------------------------------------------------------------
// Public interface (called through `super::iommu`).
// ---------------------------------------------------------------------------

/// The requester ids `dev` may send DMA under: its own, the aliases IVRS declares, and those
/// that PCI bridges above it substitute (PCIe-to-PCI bridges use the secondary bus and slot 0;
/// conventional PCI bridges their own id).
fn requester_ids(v: &AmdVi, dev: &pci::Device) -> Vec<u16> {
    let own = bdf(dev.bus, dev.dev, dev.func);
    let mut ids = alloc::vec![own];
    if let Some(seg) = v.seg0().map(|s| &v.segments[s]) {
        if let Some(to) = seg.aliases.get(&own) {
            ids.push(*to);
        }
    }
    let bridges: Vec<pci::Device> = pci::devices().into_iter().filter(|d| d.header_type == 1).collect();
    let mut bus = dev.bus;
    for _ in 0..8 {
        let Some(br) = bridges.iter().find(|b| b.read8(0x19) == bus && b.bus != bus) else { break };
        let express = br.capabilities().find(|(id, _)| *id == 0x10).map(|(_, off)| (br.read16(off + 2) >> 4) & 0xf);
        let alias = match express {
            Some(0x7) => Some((bus as u16) << 8), // PCIe to PCI/PCI-X bridge: secondary bus, device 0
            Some(0x4..=0x6) => None,              // root/switch ports translate nothing
            _ => Some(bdf(br.bus, br.dev, br.func)),
        };
        if let Some(a) = alias {
            if !ids.contains(&a) {
                ids.push(a);
            }
        }
        bus = br.bus;
    }
    ids
}

/// Allow `dev` to perform DMA, within the kernel DMA domain.
pub fn attach(dev: &pci::Device) {
    let mut guard = STATE.lock();
    let Some(v) = guard.as_mut() else { return };
    let own = bdf(dev.bus, dev.dev, dev.func);
    if v.owners.contains_key(&own) {
        return;
    }
    if v.unit_of(own).is_none() {
        // No unit translates this device: the firmware says nobody confines it.
        if !v.unprotected.contains(&own) {
            v.unprotected.push(own);
            println!("iommu: AMD-Vi: {} is not behind any IOMMU unit; its DMA is not confined", fmt_bdf(own));
        }
        return;
    }
    let ids = requester_ids(v, dev);
    {
        let AmdVi { ivrs, kernel_root, frames, unity_pages, .. } = &mut *v;
        AmdVi::map_unity(ivrs, own, *kernel_root, frames, unity_pages);
    }
    let root = v.kernel_root;
    let mut opened = Vec::new();
    for id in ids {
        match v.owners.get(&id) {
            Some(d) if *d == KERNEL_DOMAIN => continue,
            Some(_) => println!("iommu: AMD-Vi: requester id {} of {} belongs to another domain, left alone", fmt_bdf(id), fmt_bdf(own)),
            None => {
                v.write_dte(id, Some((KERNEL_DOMAIN, root)));
                v.owners.insert(id, KERNEL_DOMAIN);
                opened.push(id);
            }
        }
    }
    v.flush_ids(&opened, Some(KERNEL_DOMAIN));
}

fn update(pa: u64, pages: usize, present: bool) {
    let mut guard = STATE.lock();
    let Some(v) = guard.as_mut() else { return };
    if present && super::iommu::withheld() {
        return;
    }
    for i in 0..pages as u64 {
        let addr = pa + i * PAGE_SIZE;
        if addr >= IOVA_LIMIT || (HT_START..HT_END).contains(&addr) {
            if present {
                println!("iommu: AMD-Vi cannot map {:#x} (outside the translatable space); the device will fault", addr);
            }
            continue;
        }
        let root = v.kernel_root;
        match leaf_in(root, &mut v.frames, addr, present) {
            // Safety: `leaf_in` returns an entry of a table frame we own.
            Some(slot) => unsafe { slot.write(if present { addr | PTE_PR | PTE_IR | PTE_IW } else { not_present(1) }) },
            None if present => {
                println!("iommu: out of memory mapping {:#x}; the device will fault", addr);
                break;
            }
            None => {}
        }
    }
    core::sync::atomic::fence(Ordering::SeqCst);
    v.flush_range(None, KERNEL_DOMAIN, pa, pages);
}

/// One past the highest address the 4-level tables map.
pub fn addr_limit() -> u64 {
    IOVA_LIMIT
}

/// Make `pages` frames starting at `pa` reachable by attached devices (1:1).
pub fn map(pa: u64, pages: usize) {
    update(pa, pages, true);
}

/// Revoke device access to the frames again (before they are freed).
pub fn unmap(pa: u64, pages: usize) {
    update(pa, pages, false);
}

/// Report (and clear) recorded DMA faults.  Called periodically and by drivers when a request fails.
pub fn poll_faults() {
    // Called from the timer tick: never wait for the lock.
    if let Some(mut guard) = STATE.try_lock() {
        if let Some(v) = guard.as_mut() {
            v.poll_events();
        }
    }
}

/// Turn remapping off and free the tables (after every driver has shut down).
pub fn shutdown() {
    let Some(mut v) = STATE.lock().take() else { return };
    v.poll_events();
    let mut stuck = false;
    for u in &v.units {
        stuck |= !u.disable();
    }
    if stuck {
        // The hardware may still walk the tables: keep them.
        println!("iommu: AMD-Vi would not turn off, leaking its tables");
        core::mem::forget(v);
        return;
    }
    release(v);
}

/// Give `dev` a translation domain of its own, initially empty.
pub fn create_domain(dev: &pci::Device) -> Option<u16> {
    let mut guard = STATE.lock();
    let v = guard.as_mut()?;
    let own = bdf(dev.bus, dev.dev, dev.func);
    v.unit_of(own)?;
    let ids = requester_ids(v, dev);
    // The extra requester ids must not be in use by anyone else.
    if ids.iter().skip(1).any(|id| v.owners.contains_key(id)) || v.domains.iter().any(|d| d.ids.contains(&own)) {
        return None;
    }
    let id = (2..DOMAIN_LIMIT).find(|id| !v.domains.iter().any(|d| d.id == *id))?;
    let root = new_table(LEVELS)?;
    let mut frames = Vec::new();
    let mut pages = 0;
    AmdVi::map_unity(&v.ivrs, own, root, &mut frames, &mut pages);
    v.unity_pages += pages;
    for &rid in &ids {
        v.write_dte(rid, Some((id, root)));
        v.owners.insert(rid, id);
    }
    v.flush_ids(&ids, Some(id));
    v.domains.push(Domain { id, root, ids, frames });
    Some(id)
}

/// Map `pages` frames at `pa` to I/O addresses starting at `iova` in domain `id` (read and write).
pub fn domain_map(id: u16, iova: u64, pa: u64, pages: usize) -> Result<(), crate::errno::Errno> {
    use crate::errno::*;
    let mut guard = STATE.lock();
    let v = guard.as_mut().ok_or(ENODEV)?;
    let end = iova.checked_add(pages as u64 * PAGE_SIZE).ok_or(EINVAL)?;
    if iova % PAGE_SIZE != 0 || pa % PAGE_SIZE != 0 || end > IOVA_LIMIT || pa >= IOVA_LIMIT {
        return Err(EINVAL);
    }
    if (iova < HT_END && end > HT_START) || (iova < MSI_END && end > MSI_START) {
        return Err(EINVAL);
    }
    let di = v.domains.iter().position(|d| d.id == id).ok_or(ENODEV)?;
    let unit = v.unit_of(v.domains[di].ids[0]);
    let domain = &mut v.domains[di];
    let root = domain.root;
    for i in 0..pages as u64 {
        let ok = match leaf_in(root, &mut domain.frames, iova + i * PAGE_SIZE, true) {
            // Safety: `leaf_in` returns an entry of a table frame of this domain.
            Some(slot) if unsafe { slot.read() } & PTE_PR == 0 => {
                unsafe { slot.write((pa + i * PAGE_SIZE) | PTE_PR | PTE_IR | PTE_IW) };
                true
            }
            _ => false,
        };
        if !ok {
            for j in 0..i {
                if let Some(s) = leaf_in(root, &mut domain.frames, iova + j * PAGE_SIZE, false) {
                    unsafe { s.write(not_present(1)) };
                }
            }
            core::sync::atomic::fence(Ordering::SeqCst);
            v.flush_range(unit, id, iova, i as usize);
            return Err(ENOMEM);
        }
    }
    core::sync::atomic::fence(Ordering::SeqCst);
    v.flush_range(unit, id, iova, pages);
    Ok(())
}

/// Remove the mapping of `pages` pages at `iova` from domain `id` (no-op if the domain is gone).
pub fn domain_unmap(id: u16, iova: u64, pages: usize) {
    let mut guard = STATE.lock();
    let Some(v) = guard.as_mut() else { return };
    let Some(di) = v.domains.iter().position(|d| d.id == id) else { return };
    let unit = v.unit_of(v.domains[di].ids[0]);
    let domain = &mut v.domains[di];
    let root = domain.root;
    for i in 0..pages as u64 {
        if let Some(s) = leaf_in(root, &mut domain.frames, iova + i * PAGE_SIZE, false) {
            // Safety: entry of one of the domain's table frames.
            unsafe { s.write(not_present(1)) };
        }
    }
    core::sync::atomic::fence(Ordering::SeqCst);
    v.flush_range(unit, id, iova, pages);
}

/// Detach the device from its private domain and free the domain: the device is blocked again.
pub fn destroy_domain(id: u16) {
    let mut guard = STATE.lock();
    let Some(v) = guard.as_mut() else { return };
    let Some(pos) = v.domains.iter().position(|d| d.id == id) else { return };
    let domain = v.domains.remove(pos);
    for &rid in &domain.ids {
        v.write_dte(rid, None);
        v.owners.remove(&rid);
    }
    // The units must stop using the tables before they are freed.
    v.flush_ids(&domain.ids, Some(id));
    for frame in domain.frames {
        phys::free_frame(frame);
    }
    phys::free_frame(domain.root);
}

/// Number of blocked DMA accesses recorded for the device with the given address.
pub fn fault_count(bus: u8, dev: u8, func: u8) -> u64 {
    let mut guard = STATE.lock();
    let Some(v) = guard.as_mut() else { return 0 };
    v.poll_events();
    let own = bdf(bus, dev, func);
    let mut total = v.counts.get(&own).copied().unwrap_or(0);
    // Requests of an aliased device are reported under the alias id.
    if let Some(d) = v.domains.iter().find(|d| d.ids.contains(&own)) {
        total += d.ids.iter().filter(|i| **i != own).map(|i| v.counts.get(i).copied().unwrap_or(0)).sum::<u64>();
    }
    total
}

/// Text for `/proc/iommu`: everything worth pasting from a real machine.
pub fn proc_text() -> String {
    let mut t = String::new();
    let guard = STATE.lock();
    let Some(v) = guard.as_ref() else { return t };
    let _ = writeln!(t, "backend: amd-vi");
    describe(&v.ivrs, &mut |l| {
        let _ = writeln!(t, "{}", l);
    });
    for (i, u) in v.units.iter().enumerate() {
        let seg = &v.segments[u.segment];
        let served = seg.rlookup.iter().filter(|x| **x == i as u8).count();
        let _ = writeln!(
            t,
            "unit {i}: segment {} mmio {:#x} ivhd {:#x} efr(mmio) {:#x} efr(ivhd) {:#x} [{}{}{}{}] control {:#x} status {:#x}",
            seg.id,
            u.mmio_phys,
            u.ivhd_type,
            u.efr,
            u.efr_ivhd,
            if u.efr & EFR_IA != 0 { "IA " } else { "" },
            if u.efr & EFR_XT != 0 { "XT " } else { "" },
            if u.efr & EFR_GA != 0 { "GA " } else { "" },
            if u.efr & EFR_PPR != 0 { "PPR" } else { "" },
            u.rd(MMIO_CONTROL),
            u.rd(MMIO_STATUS)
        );
        let _ = writeln!(
            t,
            "  found by the kernel: control {:#x} device-table {:#x}; serves {} device ids; {} commands, {} time-outs{}, {} events, {} overflows",
            u.found_control,
            u.found_table,
            served,
            u.commands,
            u.timeouts,
            if u.dead { " (DEAD)" } else { "" },
            u.events,
            u.overflows
        );
    }
    for s in &v.segments {
        let _ = writeln!(t, "segment {}: device table {} entries ({} KiB), {} alias(es)", s.id, DEVICES, DEVICES * 32 / 1024, s.aliases.len());
    }
    let _ = writeln!(t, "kernel domain: id {}, {} table frames, {} reserved-range pages", KERNEL_DOMAIN, v.frames.len() + 1, v.unity_pages);
    let _ = writeln!(t, "private domains: {}", v.domains.len());
    for d in &v.domains {
        let ids: Vec<String> = d.ids.iter().map(|i| fmt_bdf(*i)).collect();
        let _ = writeln!(t, "  domain {}: devices {}, {} table frames", d.id, ids.join(","), d.frames.len() + 1);
    }
    let attached: Vec<String> = v.owners.iter().filter(|(_, d)| **d == KERNEL_DOMAIN).map(|(i, _)| fmt_bdf(*i)).collect();
    let _ = writeln!(t, "kernel-domain devices: {}", attached.join(" "));
    if !v.unprotected.is_empty() {
        let l: Vec<String> = v.unprotected.iter().map(|i| fmt_bdf(*i)).collect();
        let _ = writeln!(t, "NOT behind any unit (unconfined): {}", l.join(" "));
    }
    for (id, n) in &v.counts {
        let _ = writeln!(t, "faults {}: {}", fmt_bdf(*id), n);
    }
    t
}
