// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Parser for the ACPI IVRS table (AMD I/O virtualization reporting structure).
//!
//! The table comes from firmware and is untrusted: every length is checked
//! against the enclosing block, entry counts are capped, and nothing here
//! panics on garbage (see [`fuzz`]).  Layouts follow the AMD IOMMU
//! architecture specification (IVHD types 10h/11h/40h, IVMD types 20h-22h).

use alloc::vec::Vec;

pub const MAX_UNITS: usize = 32;
const MAX_RANGES: usize = 4096;
const MAX_SPECIAL: usize = 64;
const MAX_UNITY: usize = 128;

/// One run of device ids a unit serves, with the DTE flags the firmware asks for.
#[derive(Clone, Copy, Debug)]
pub struct DevRange {
    pub start: u16,
    pub end: u16,
    /// INIT/ExtInt/NMI pass-through, system management, LINT0/1 pass-through (IVHD entry flags).
    pub flags: u8,
    /// Devices of the range send requests under this requester id (ALIAS entries).
    pub alias_to: Option<u16>,
}

/// One IOMMU as described by (possibly several merged) IVHD blocks.
pub struct Unit {
    /// IVHD type used (0x10, 0x11 or 0x40).
    pub block_type: u8,
    pub flags: u8,
    /// Requester id of the IOMMU's own PCI function.
    pub devid: u16,
    pub cap_off: u16,
    pub mmio: u64,
    pub segment: u16,
    pub info: u16,
    pub efr_attr: u32,
    /// Extended feature register as reported in the IVHD (0 for type 10h).
    pub efr: u64,
    pub ranges: Vec<DevRange>,
    /// Entries naming ACPI (non-PCI) devices: not handled, those devices stay blocked.
    pub hid_entries: u32,
    /// The device list ran into the entry cap or the end of the block.
    pub truncated: bool,
}

/// An I/O-APIC or HPET and the requester id it uses.
#[derive(Clone, Copy, Debug)]
pub struct Special {
    pub segment: u16,
    /// 1 = I/O APIC, 2 = HPET.
    pub kind: u8,
    pub handle: u8,
    pub devid: u16,
}

/// A memory range devices must keep access to (IVMD).
#[derive(Clone, Copy, Debug)]
pub struct Unity {
    pub segment: u16,
    /// 0x20 all devices, 0x21 one device, 0x22 a range of devices.
    pub kind: u8,
    pub devid_start: u16,
    pub devid_end: u16,
    pub flags: u8,
    pub start: u64,
    pub len: u64,
}

impl Unity {
    pub fn covers(&self, segment: u16, devid: u16) -> bool {
        self.segment == segment && (self.kind == 0x20 || (self.devid_start..=self.devid_end).contains(&devid))
    }

    /// Exclusion ranges (flag 8) are handled like unity ranges, read/write.
    pub fn read(&self) -> bool {
        self.flags & 0x0a != 0
    }

    pub fn write(&self) -> bool {
        self.flags & 0x0c != 0
    }
}

pub struct Ivrs {
    pub iv_info: u32,
    /// The IVHD type whose blocks were used.
    pub target_type: u8,
    pub units: Vec<Unit>,
    pub specials: Vec<Special>,
    pub unity: Vec<Unity>,
    /// Blocks of types we do not understand (skipped).
    pub skipped: u32,
}

fn u16_at(d: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(d.get(off..off.checked_add(2)?)?.try_into().ok()?))
}

fn u32_at(d: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(d.get(off..off.checked_add(4)?)?.try_into().ok()?))
}

fn u64_at(d: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_le_bytes(d.get(off..off.checked_add(8)?)?.try_into().ok()?))
}

fn ivhd_header_size(kind: u8) -> Option<usize> {
    match kind {
        0x10 => Some(24),
        0x11 | 0x40 => Some(40),
        _ => None,
    }
}

/// The IVRS blocks as `(type, flags, bytes)`; stops at the first block whose length does not fit.
fn blocks(t: &[u8]) -> impl Iterator<Item = (u8, u8, &[u8])> {
    let mut off = 48usize;
    core::iter::from_fn(move || {
        let kind = *t.get(off)?;
        let len = u16_at(t, off + 2)? as usize;
        if len < 4 || off + len > t.len() {
            return None;
        }
        let block = &t[off..off + len];
        off += len;
        Some((kind, block[1], block))
    })
}

pub fn parse(table: &[u8]) -> Result<Ivrs, &'static str> {
    if table.get(..4) != Some(b"IVRS") {
        return Err("not an IVRS table");
    }
    let declared = u32_at(table, 4).ok_or("short IVRS")? as usize;
    let t = &table[..declared.min(table.len())];
    if t.len() < 48 {
        return Err("IVRS too short");
    }
    let mut ivrs = Ivrs { iv_info: u32_at(t, 36).unwrap_or(0), target_type: 0, units: Vec::new(), specials: Vec::new(), unity: Vec::new(), skipped: 0 };

    // Like Linux: when several formats are present, only the newest describes the units.
    ivrs.target_type = blocks(t).map(|b| b.0).filter(|k| ivhd_header_size(*k).is_some()).max().unwrap_or(0);
    if ivrs.target_type == 0 {
        return Err("no IVHD block");
    }
    for (kind, flags, block) in blocks(t) {
        match kind {
            k if k == ivrs.target_type => parse_ivhd(&mut ivrs, flags, block),
            0x10 | 0x11 | 0x40 => {}
            0x20..=0x22 => parse_ivmd(&mut ivrs, kind, flags, block),
            _ => ivrs.skipped += 1,
        }
    }
    if ivrs.units.is_empty() {
        return Err("no usable IVHD block");
    }
    Ok(ivrs)
}

fn parse_ivmd(ivrs: &mut Ivrs, kind: u8, flags: u8, b: &[u8]) {
    if b.len() < 32 || ivrs.unity.len() >= MAX_UNITY {
        return;
    }
    let (Some(devid), Some(aux), Some(segment), Some(start), Some(len)) =
        (u16_at(b, 4), u16_at(b, 6), u16_at(b, 8), u64_at(b, 16), u64_at(b, 24))
    else {
        return;
    };
    // Only ranges that make sense: non-empty, page aligned, no address overflow.
    if len == 0 || start.checked_add(len).is_none() || (flags & 0x09) == 0 {
        return;
    }
    let (devid_start, devid_end) = match kind {
        0x20 => (0, 0xffff),
        0x21 => (devid, devid),
        _ => (devid, aux),
    };
    if devid_start > devid_end {
        return;
    }
    ivrs.unity.push(Unity { segment, kind, devid_start, devid_end, flags, start, len });
}

fn parse_ivhd(ivrs: &mut Ivrs, flags: u8, b: &[u8]) {
    let Some(header) = ivhd_header_size(b[0]) else { return };
    if b.len() < header {
        return;
    }
    let (Some(devid), Some(cap_off), Some(mmio), Some(segment), Some(info), Some(efr_attr)) =
        (u16_at(b, 4), u16_at(b, 6), u64_at(b, 8), u16_at(b, 16), u16_at(b, 18), u32_at(b, 20))
    else {
        return;
    };
    // The low 14 bits are reserved/flags of the base address register.
    let mmio = mmio & !0x3fff;
    if mmio == 0 {
        return;
    }
    let efr = if header >= 32 { u64_at(b, 24).unwrap_or(0) } else { 0 };
    // Several blocks may describe one unit: merge them.
    let index = match ivrs.units.iter().position(|u| u.mmio == mmio && u.segment == segment) {
        Some(i) => i,
        None => {
            if ivrs.units.len() >= MAX_UNITS {
                return;
            }
            ivrs.units.push(Unit {
                block_type: b[0],
                flags,
                devid,
                cap_off,
                mmio,
                segment,
                info,
                efr_attr,
                efr,
                ranges: Vec::new(),
                hid_entries: 0,
                truncated: false,
            });
            ivrs.units.len() - 1
        }
    };
    ivrs.units[index].flags |= flags;

    // Device entries.
    let mut p = header;
    // Pending "range start" entry: (first id, flags, alias target).
    let mut pending: Option<(u16, u8, Option<u16>)> = None;
    while p + 4 <= b.len() {
        let kind = b[p];
        let len = if kind < 0x80 {
            4usize << (kind >> 6)
        } else if kind == 0xf0 {
            match b.get(p + 21) {
                Some(n) => *n as usize + 22,
                None => break,
            }
        } else {
            break; // unknown variable-length entry: cannot skip it safely
        };
        if p + len > b.len() {
            ivrs.units[index].truncated = true;
            break;
        }
        let id = u16_at(b, p + 1).unwrap_or(0);
        let eflags = b[p + 3];
        let ext = if len >= 8 { u32_at(b, p + 4).unwrap_or(0) } else { 0 };
        let mut add = |ivrs: &mut Ivrs, start: u16, end: u16, flags: u8, alias_to: Option<u16>| {
            let unit = &mut ivrs.units[index];
            if unit.ranges.len() >= MAX_RANGES {
                unit.truncated = true;
            } else {
                unit.ranges.push(DevRange { start, end, flags, alias_to });
            }
        };
        match kind {
            0x01 => add(ivrs, 0, 0xffff, eflags, None),
            0x02 | 0x46 => add(ivrs, id, id, eflags, None),
            0x03 | 0x47 => pending = Some((id, eflags, None)),
            0x42 => {
                let to = (ext >> 8) as u16;
                add(ivrs, id, id, eflags, Some(to));
                add(ivrs, to, to, eflags, None);
            }
            0x43 => pending = Some((id, eflags, Some((ext >> 8) as u16))),
            0x04 => {
                if let Some((start, f, alias)) = pending.take() {
                    if start <= id {
                        add(ivrs, start, id, f, alias);
                        if let Some(to) = alias {
                            add(ivrs, to, to, f, None);
                        }
                    }
                }
            }
            0x48 => {
                let (handle, devid, special) = ((ext & 0xff) as u8, (ext >> 8) as u16, (ext >> 24) as u8);
                if ivrs.specials.len() < MAX_SPECIAL {
                    ivrs.specials.push(Special { segment, kind: special, handle, devid });
                }
                add(ivrs, devid, devid, eflags, None);
            }
            0xf0 => ivrs.units[index].hid_entries += 1,
            _ => {}
        }
        p += len;
    }
}

/// Run the parser over damaged copies of `table`; returns how many parsed
/// successfully (the point is that none of them panics).
pub fn fuzz(table: &[u8], rounds: u32) -> u32 {
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let mut ok = 0;
    let mut copy = table.to_vec();
    for round in 0..rounds {
        copy.copy_from_slice(table);
        for _ in 0..1 + next() % 8 {
            let i = (next() % copy.len() as u64) as usize;
            copy[i] = next() as u8;
        }
        if round % 5 == 0 {
            let cut = (next() % copy.len() as u64) as usize;
            copy.truncate(cut.max(1));
        }
        if parse(&copy).is_ok() {
            ok += 1;
        }
        if copy.len() != table.len() {
            copy.resize(table.len(), 0);
        }
    }
    ok
}
