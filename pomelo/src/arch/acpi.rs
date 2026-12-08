// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! ACPI table discovery.
//!
//! Only the static tables that describe hardware the kernel must find are
//! read: the MADT (processors and interrupt controllers), the DMAR (Intel
//! VT-d IOMMUs) and the MCFG (PCI Express configuration space).  No AML is
//! interpreted here.
//!
//! The tables come from firmware and are treated as untrusted: every length
//! is bounded, every table is checksummed, and parsing never reads outside
//! the table being examined.

use crate::mm::paging::phys_to_virt;
use crate::sync::RacyCell;

/// Largest table we are willing to look at.
const MAX_TABLE: usize = 1 << 20;
const MAX_ENTRIES: usize = 256;
pub const MAX_CPUS: usize = 256;

/// A local (x2)APIC NMI wiring from the MADT (types 4 and 10).
#[derive(Clone, Copy, Default)]
pub struct LapicNmi {
    /// ACPI processor uid; 0xffff_ffff = every processor.
    pub uid: u32,
    pub flags: u16,
    /// Local interrupt pin (0 = LINT0, 1 = LINT1).
    pub lint: u8,
}

#[derive(Clone, Copy, Default)]
pub struct IoApic {
    pub id: u8,
    pub address: u32,
    /// First global system interrupt this controller handles.
    pub gsi_base: u32,
}

/// An ISA interrupt wired to a different global system interrupt (or with
/// non-default polarity / trigger mode).
#[derive(Clone, Copy, Default)]
pub struct IrqOverride {
    pub source: u8,
    pub gsi: u32,
    pub flags: u16,
}

/// One DMA-remapping hardware unit (an IOMMU).
#[derive(Clone, Copy, Default)]
pub struct IommuUnit {
    /// Physical address of its register block.
    pub address: u64,
    pub segment: u16,
    /// The unit covers every PCI device of its segment not claimed by another unit.
    pub include_all: bool,
    /// Number of device scope entries (explicitly listed devices / bridges / I/O APICs).
    pub scopes: u8,
}

/// One MCFG allocation: the ECAM window of a PCI segment's bus range.
#[derive(Clone, Copy, Default)]
pub struct EcamRange {
    pub base: u64,
    pub segment: u16,
    pub start_bus: u8,
    pub end_bus: u8,
}

#[derive(Clone, Copy)]
pub struct Info {
    pub cpus: usize,
    /// Local APIC ids of the enabled processors, in MADT order (first `min(cpus, MAX_CPUS)` entries valid).
    pub apic_ids: [u32; MAX_CPUS],
    /// ACPI processor uids matching `apic_ids`.
    pub uids: [u32; MAX_CPUS],
    pub nmis: [LapicNmi; 8],
    pub nr_nmis: usize,
    pub lapic_address: u64,
    pub ioapics: [IoApic; 4],
    pub nr_ioapics: usize,
    pub overrides: [IrqOverride; 16],
    pub nr_overrides: usize,
    /// Legacy 8259 PICs are present (and must be masked before using the APICs).
    pub has_pic: bool,
    pub iommus: [IommuUnit; 4],
    pub nr_iommus: usize,
    /// Width of physical addresses the IOMMUs can handle, in bits (0 = no DMAR table).
    pub iommu_address_bits: u8,
    /// Base of the PCI Express memory-mapped configuration space (0 = none).
    pub ecam_base: u64,
    /// Every MCFG allocation (first `nr_ecam` valid).
    pub ecam: [EcamRange; 8],
    pub nr_ecam: usize,
}

static INFO: RacyCell<Option<Info>> = RacyCell::new(None);
/// The AMD I/O virtualization reporting structure (IVRS), checksummed, if the firmware has one.
static IVRS: RacyCell<Option<&'static [u8]>> = RacyCell::new(None);

/// The raw IVRS table (AMD-Vi), parsed by `drivers::amdvi_ivrs`.
pub fn ivrs() -> Option<&'static [u8]> {
    unsafe { *IVRS.get() }
}

/// What the tables said, if ACPI was found.
pub fn info() -> Option<Info> {
    unsafe { *INFO.get() }
}

/// A read-only view of physical memory with bounds-checked accessors.
struct Table {
    data: &'static [u8],
}

impl Table {
    /// # Safety
    /// `[pa, pa + len)` must be covered by the kernel's direct map.
    unsafe fn at(pa: u64, len: usize) -> Table {
        Table { data: unsafe { core::slice::from_raw_parts(phys_to_virt(pa) as *const u8, len) } }
    }

    fn u8(&self, off: usize) -> Option<u8> {
        self.data.get(off).copied()
    }

    fn u16(&self, off: usize) -> Option<u16> {
        Some(u16::from_le_bytes(self.data.get(off..off.checked_add(2)?)?.try_into().ok()?))
    }

    fn u32(&self, off: usize) -> Option<u32> {
        Some(u32::from_le_bytes(self.data.get(off..off.checked_add(4)?)?.try_into().ok()?))
    }

    fn u64(&self, off: usize) -> Option<u64> {
        Some(u64::from_le_bytes(self.data.get(off..off.checked_add(8)?)?.try_into().ok()?))
    }

    fn checksum_ok(&self) -> bool {
        self.data.iter().fold(0u8, |sum, b| sum.wrapping_add(*b)) == 0
    }
}

/// Map and validate the system description table at `pa`.  `limit` is the end
/// of the direct map: nothing beyond it can be read.
fn sdt(pa: u64, limit: u64) -> Option<Table> {
    if pa == 0 || pa.checked_add(36)? > limit {
        return None;
    }
    let len = unsafe { Table::at(pa, 36) }.u32(4)? as usize;
    if !(36..=MAX_TABLE).contains(&len) || pa.checked_add(len as u64)? > limit {
        return None;
    }
    let table = unsafe { Table::at(pa, len) };
    table.checksum_ok().then_some(table)
}

fn parse_madt(t: &Table, info: &mut Info) -> Option<()> {
    info.lapic_address = t.u32(36)? as u64;
    info.has_pic = t.u32(40)? & 1 != 0;
    let mut off = 44;
    while off + 2 <= t.data.len() {
        let (kind, len) = (t.u8(off)?, t.u8(off + 1)? as usize);
        if len < 2 || off + len > t.data.len() {
            break;
        }
        match kind {
            // Processor local APIC: flags bit 0 = enabled, bit 1 = online capable.  Id 0xff is the broadcast
            // address: such a processor is reachable only through a type 9 entry.
            0 if len >= 8 && t.u32(off + 4)? & 3 != 0 && t.u8(off + 3)? != 0xff => {
                if info.cpus < MAX_CPUS {
                    info.apic_ids[info.cpus] = t.u8(off + 3)? as u32;
                    info.uids[info.cpus] = t.u8(off + 2)? as u32;
                }
                info.cpus += 1
            }
            // Processor local x2APIC.
            9 if len >= 16 && t.u32(off + 8)? & 3 != 0 => {
                if info.cpus < MAX_CPUS {
                    info.apic_ids[info.cpus] = t.u32(off + 4)?;
                    info.uids[info.cpus] = t.u32(off + 12)?;
                }
                info.cpus += 1
            }
            // Local APIC NMI (uid 0xff = all) and local x2APIC NMI (uid 0xffffffff = all).
            4 if len >= 6 && info.nr_nmis < info.nmis.len() => {
                let uid = t.u8(off + 2)? as u32;
                info.nmis[info.nr_nmis] = LapicNmi {
                    uid: if uid == 0xff { u32::MAX } else { uid },
                    flags: t.u16(off + 3)?,
                    lint: t.u8(off + 5)?,
                };
                info.nr_nmis += 1;
            }
            10 if len >= 12 && info.nr_nmis < info.nmis.len() => {
                info.nmis[info.nr_nmis] = LapicNmi { uid: t.u32(off + 4)?, flags: t.u16(off + 2)?, lint: t.u8(off + 8)? };
                info.nr_nmis += 1;
            }
            1 if len >= 12 && info.nr_ioapics < info.ioapics.len() => {
                info.ioapics[info.nr_ioapics] =
                    IoApic { id: t.u8(off + 2)?, address: t.u32(off + 4)?, gsi_base: t.u32(off + 8)? };
                info.nr_ioapics += 1;
            }
            2 if len >= 10 && info.nr_overrides < info.overrides.len() => {
                info.overrides[info.nr_overrides] =
                    IrqOverride { source: t.u8(off + 3)?, gsi: t.u32(off + 4)?, flags: t.u16(off + 8)? };
                info.nr_overrides += 1;
            }
            // Local APIC address override (64-bit).
            5 if len >= 12 => info.lapic_address = t.u64(off + 4)?,
            _ => {}
        }
        off += len;
    }
    Some(())
}

fn parse_dmar(t: &Table, info: &mut Info) -> Option<()> {
    info.iommu_address_bits = t.u8(36)?.saturating_add(1);
    let mut off = 48;
    while off + 4 <= t.data.len() {
        let (kind, len) = (t.u16(off)?, t.u16(off + 2)? as usize);
        if len < 4 || off + len > t.data.len() {
            break;
        }
        // Type 0: DMA remapping hardware unit definition.
        if kind == 0 && len >= 16 && info.nr_iommus < info.iommus.len() {
            let mut scopes = 0u8;
            let mut scope = off + 16;
            while scope + 2 <= off + len {
                let scope_len = t.u8(scope + 1)? as usize;
                if scope_len < 6 || scope + scope_len > off + len {
                    break;
                }
                scopes = scopes.saturating_add(1);
                scope += scope_len;
            }
            info.iommus[info.nr_iommus] = IommuUnit {
                include_all: t.u8(off + 4)? & 1 != 0,
                segment: t.u16(off + 6)?,
                address: t.u64(off + 8)?,
                scopes,
            };
            info.nr_iommus += 1;
        }
        off += len;
    }
    Some(())
}

/// Find and read the ACPI tables.  `rsdp` is the physical address of the root
/// pointer as handed over by the boot loader; `limit` is the end of the
/// kernel's direct map.
///
/// # Safety
/// The direct map must cover `[0, limit)`.
pub unsafe fn init(rsdp: u64, limit: u64) -> Option<Info> {
    if rsdp == 0 || rsdp.checked_add(36)? > limit {
        return None;
    }
    let root = unsafe { Table::at(rsdp, 36) };
    if root.data.get(..8)? != b"RSD PTR " || !(Table { data: &root.data[..20] }).checksum_ok() {
        return None;
    }
    // Revision 2+ has a 64-bit XSDT; older firmware only the 32-bit RSDT.
    let revision = root.u8(15)?;
    let (list, entry_size) = match (revision >= 2).then(|| root.u64(24)).flatten().filter(|&x| x != 0) {
        Some(xsdt) => (sdt(xsdt, limit)?, 8),
        None => (sdt(root.u32(16)? as u64, limit)?, 4),
    };
    let mut info = Info {
        cpus: 0,
        apic_ids: [0; MAX_CPUS],
        uids: [0; MAX_CPUS],
        nmis: [LapicNmi::default(); 8],
        nr_nmis: 0,
        lapic_address: 0,
        ioapics: [IoApic::default(); 4],
        nr_ioapics: 0,
        overrides: [IrqOverride::default(); 16],
        nr_overrides: 0,
        has_pic: false,
        iommus: [IommuUnit::default(); 4],
        nr_iommus: 0,
        iommu_address_bits: 0,
        ecam_base: 0,
        ecam: [EcamRange::default(); 8],
        nr_ecam: 0,
    };
    let count = ((list.data.len() - 36) / entry_size).min(MAX_ENTRIES);
    for i in 0..count {
        let off = 36 + i * entry_size;
        let pa = if entry_size == 8 { list.u64(off)? } else { list.u32(off)? as u64 };
        let Some(table) = sdt(pa, limit) else { continue };
        match table.data.get(..4)? {
            b"APIC" => parse_madt(&table, &mut info)?,
            b"DMAR" => parse_dmar(&table, &mut info)?,
            // Kept raw: the AMD IOMMU driver reads it itself (the table is treated as untrusted there too).
            b"IVRS" => unsafe { *IVRS.get() = Some(table.data) },
            // First configuration-space allocation: base address at offset 44.
            b"MCFG" if table.data.len() >= 60 => {
                info.ecam_base = table.u64(44)?;
                // 16-byte allocation structures from offset 44; a truncated tail is ignored.
                let mut off = 44;
                while off + 16 <= table.data.len() && info.nr_ecam < info.ecam.len() {
                    info.ecam[info.nr_ecam] = EcamRange {
                        base: table.u64(off)?,
                        segment: table.u16(off + 8)?,
                        start_bus: table.u8(off + 10)?,
                        end_bus: table.u8(off + 11)?,
                    };
                    info.nr_ecam += 1;
                    off += 16;
                }
            }
            _ => {}
        }
    }
    unsafe { *INFO.get() = Some(info) };
    Some(info)
}
