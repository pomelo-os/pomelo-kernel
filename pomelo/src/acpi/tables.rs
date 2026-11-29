// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Copies of the firmware's ACPI tables (kept for the AML loader and /sys/firmware/acpi/tables)
//! and the decoded FADT.
//!
//! Firmware memory is untrusted: lengths are bounded, reads never leave the table, checksums are
//! reported but do not stop a table from being used (real firmware often has bad ones).

use super::hw::Gas;
use crate::mm::paging::{self, phys_to_virt};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

const MAX_TABLE: usize = 8 << 20;
const MAX_ENTRIES: usize = 512;

/// End of the kernel's direct map (set by `acpi::early`).
pub static DIRECT_LIMIT: AtomicU64 = AtomicU64::new(0);

pub struct TableRec {
    pub sig: [u8; 4],
    pub addr: u64,
    pub data: Arc<Vec<u8>>,
    pub checksum_ok: bool,
}

/// Copy `len` bytes at physical address `pa`: through the direct map when covered, else a
/// temporary device mapping.
fn copy_phys(pa: u64, len: usize) -> Option<Vec<u8>> {
    let end = pa.checked_add(len as u64)?;
    let va = if end <= DIRECT_LIMIT.load(Ordering::Relaxed) {
        phys_to_virt(pa)
    } else {
        // Safety: firmware table memory (ACPI reclaim/NVS), read only here.
        unsafe { paging::ioremap(pa, len as u64)? }
    };
    let mut v = Vec::new();
    v.try_reserve_exact(len).ok()?;
    // Safety: the mapping above covers [va, va+len).
    v.extend_from_slice(unsafe { core::slice::from_raw_parts(va as *const u8, len) });
    Some(v)
}

fn read_table(pa: u64) -> Option<TableRec> {
    if pa == 0 || pa > (1u64 << 48) {
        return None;
    }
    let head = copy_phys(pa, 36)?;
    let len = u32::from_le_bytes(head[4..8].try_into().ok()?) as usize;
    if !(36..=MAX_TABLE).contains(&len) {
        return None;
    }
    let data = if len == 36 { head } else { copy_phys(pa, len)? };
    let sig = [data[0], data[1], data[2], data[3]];
    if !sig.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_') {
        return None;
    }
    let checksum_ok = data.iter().fold(0u8, |a, b| a.wrapping_add(*b)) == 0;
    Some(TableRec { sig, addr: pa, data: Arc::new(data), checksum_ok })
}

fn u32at(b: &[u8], o: usize) -> u32 {
    b.get(o..o + 4).map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]])).unwrap_or(0)
}
fn u64at(b: &[u8], o: usize) -> u64 {
    b.get(o..o + 8).map(|s| u64::from_le_bytes(s.try_into().unwrap_or([0; 8]))).unwrap_or(0)
}

/// Every table reachable from the RSDP: XSDT (or RSDT) entries plus the DSDT named by the FADT.
pub fn collect(rsdp: u64) -> Vec<TableRec> {
    let mut out: Vec<TableRec> = Vec::new();
    let Some(root) = copy_phys(rsdp, 36) else { return out };
    if &root[..8] != b"RSD PTR " {
        return out;
    }
    let rev = root[15];
    let xsdt = u64at(&root, 24);
    let (list_pa, w) = if rev >= 2 && xsdt != 0 { (xsdt, 8) } else { (u32at(&root, 16) as u64, 4) };
    let Some(list) = read_table(list_pa) else { return out };
    let n = ((list.data.len() - 36) / w).min(MAX_ENTRIES);
    for i in 0..n {
        let pa = if w == 8 { u64at(&list.data, 36 + i * 8) } else { u32at(&list.data, 36 + i * 4) as u64 };
        if let Some(t) = read_table(pa) {
            out.push(t);
        }
    }
    // The DSDT is not in the root table; the FADT points at it.
    let dsdt = out.iter().find(|t| &t.sig == b"FACP").map(|f| {
        let x = u64at(&f.data, 140);
        if x != 0 && f.data.len() >= 148 { x } else { u32at(&f.data, 40) as u64 }
    });
    if let Some(pa) = dsdt.and_then(read_table) {
        out.insert(0, pa);
    }
    out
}

#[derive(Clone, Copy, Default, Debug)]
pub struct Fadt {
    pub sci_int: u16,
    pub smi_cmd: u32,
    pub acpi_enable: u8,
    pub acpi_disable: u8,
    pub pm1a_evt: Gas,
    pub pm1b_evt: Gas,
    pub pm1a_cnt: Gas,
    pub pm1b_cnt: Gas,
    pub pm1_evt_len: u8,
    pub gpe0: Gas,
    pub gpe0_len: u8,
    pub gpe1: Gas,
    pub gpe1_len: u8,
    pub gpe1_base: u8,
    pub flags: u32,
    pub reset: Gas,
    pub reset_val: u8,
    pub sleep_ctl: Gas,
    pub sleep_sts: Gas,
    pub revision: u8,
}

pub const FLAG_PWR_BUTTON_CTRL_METHOD: u32 = 1 << 4;
pub const FLAG_SLP_BUTTON_CTRL_METHOD: u32 = 1 << 5;
pub const FLAG_RESET_REG_SUP: u32 = 1 << 10;
pub const FLAG_HW_REDUCED: u32 = 1 << 20;

fn gas_at(b: &[u8], o: usize) -> Gas {
    match b.get(o..o + 12) {
        Some(s) => {
            let addr = u64::from_le_bytes(s[4..12].try_into().unwrap_or([0; 8]));
            Gas { space: s[0], addr }
        }
        None => Gas::default(),
    }
}

/// Prefer the extended (GAS) register when present and non-zero, else the legacy I/O port.
fn pick(b: &[u8], legacy: usize, ext: usize) -> Gas {
    let x = gas_at(b, ext);
    if x.addr != 0 && matches!(x.space, 0 | 1) {
        return x;
    }
    Gas { space: 1, addr: u32at(b, legacy) as u64 }
}

pub fn parse_fadt(b: &[u8]) -> Fadt {
    let byte = |o: usize| b.get(o).copied().unwrap_or(0);
    Fadt {
        revision: byte(8),
        sci_int: b.get(46..48).map(|s| u16::from_le_bytes([s[0], s[1]])).unwrap_or(0),
        smi_cmd: u32at(b, 48),
        acpi_enable: byte(52),
        acpi_disable: byte(53),
        pm1a_evt: pick(b, 56, 148),
        pm1b_evt: pick(b, 60, 160),
        pm1a_cnt: pick(b, 64, 172),
        pm1b_cnt: pick(b, 68, 184),
        pm1_evt_len: byte(88),
        gpe0: pick(b, 80, 220),
        gpe0_len: byte(92),
        gpe1: pick(b, 84, 232),
        gpe1_len: byte(93),
        gpe1_base: byte(94),
        flags: u32at(b, 112),
        reset: gas_at(b, 116),
        reset_val: byte(128),
        sleep_ctl: gas_at(b, 244),
        sleep_sts: gas_at(b, 256),
    }
}

/// `\_S5` found without an interpreter: scan the DSDT for `Name(_S5_, Package(){a, b, ...})`.
pub fn scan_s5(dsdt: &[u8]) -> Option<(u8, u8)> {
    let pat = b"_S5_";
    let mut i = 36;
    while i + 4 < dsdt.len() {
        if &dsdt[i..i + 4] == pat && (i == 0 || dsdt[i - 1] == 0x08 || dsdt[i - 1] == b'\\' ) {
            let mut p = i + 4;
            if dsdt.get(p) != Some(&0x12) {
                i += 1;
                continue;
            }
            p += 1;
            // PkgLength (1-4 bytes) then NumElements.
            let lead = *dsdt.get(p)?;
            p += 1 + (lead >> 6) as usize;
            p += 1; // NumElements
            let mut vals = [0u8; 2];
            for v in vals.iter_mut() {
                match *dsdt.get(p)? {
                    0x0a => {
                        *v = *dsdt.get(p + 1)?;
                        p += 2;
                    }
                    0x00 => p += 1,
                    0x01 => {
                        *v = 1;
                        p += 1;
                    }
                    _ => return None,
                }
            }
            return Some((vals[0], vals[1]));
        }
        i += 1;
    }
    None
}
