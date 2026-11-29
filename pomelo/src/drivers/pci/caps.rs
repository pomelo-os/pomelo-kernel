// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! PCI / PCIe capability decoding.
//!
//! Pure functions over a [`Cfg`] (anything that can read 32-bit configuration dwords), so the
//! walkers can be fuzzed on the host with random configuration spaces: see the tests at the end
//! (`rustc --test --edition 2021 src/drivers/pci/caps.rs && ./caps`).  A device is untrusted: every
//! pointer is bounds- and alignment-checked and every list walk has a hard budget and loop detection.

#![allow(dead_code)]

use core::fmt::{self, Write};

/// Read access to a 4 KiB configuration space; unimplemented/absent registers read as all ones.
pub trait Cfg {
    fn read32(&self, off: u16) -> u32;
    fn read16(&self, off: u16) -> u16 {
        (self.read32(off & !3) >> ((off & 2) * 8)) as u16
    }
    fn read8(&self, off: u16) -> u8 {
        (self.read32(off & !3) >> ((off & 3) * 8)) as u8
    }
}

// Standard capability ids.
pub const CAP_PM: u8 = 0x01;
pub const CAP_PCIX: u8 = 0x07;
pub const CAP_VENDOR: u8 = 0x09;
pub const CAP_HOTPLUG: u8 = 0x0c;
pub const CAP_SSVID: u8 = 0x0d;
pub const CAP_EXP: u8 = 0x10;
pub const CAP_MSI: u8 = 0x05;
pub const CAP_MSIX: u8 = 0x11;
pub const CAP_AF: u8 = 0x13;
// Extended capability ids.
pub const ECAP_AER: u16 = 0x0001;
pub const ECAP_VC: u16 = 0x0002;
pub const ECAP_DSN: u16 = 0x0003;
pub const ECAP_VSEC: u16 = 0x000b;
pub const ECAP_ACS: u16 = 0x000d;
pub const ECAP_ARI: u16 = 0x000e;
pub const ECAP_ATS: u16 = 0x000f;
pub const ECAP_SRIOV: u16 = 0x0010;
pub const ECAP_PRI: u16 = 0x0013;
pub const ECAP_LTR: u16 = 0x0018;
pub const ECAP_DPC: u16 = 0x001d;
pub const ECAP_L1SS: u16 = 0x001e;

const STATUS_CAP_LIST: u16 = 1 << 4;
/// Standard list: at most 48 entries fit in 0x40..0x100 (each is at least 4 bytes, 192 / 4).
const STD_BUDGET: usize = 48;
/// Extended list: at most (0x1000 - 0x100) / 4 entries.
const EXT_BUDGET: usize = 960;

/// Iterator over the standard capability list: `(id, offset)`.
pub struct Caps<'a, C: Cfg + ?Sized> {
    cfg: &'a C,
    next: u16,
    budget: usize,
    seen: [u64; 4],
}

pub fn caps<C: Cfg + ?Sized>(cfg: &C) -> Caps<'_, C> {
    let ok = cfg.read16(0x06) & STATUS_CAP_LIST != 0 && cfg.read16(0) != 0xffff;
    // Header type 2 (CardBus) keeps the pointer at 0x14; nobody here has one, treat as no list.
    let next = if ok && cfg.read8(0x0e) & 0x7f != 2 { (cfg.read8(0x34) & 0xfc) as u16 } else { 0 };
    Caps { cfg, next, budget: STD_BUDGET, seen: [0; 4] }
}

impl<C: Cfg + ?Sized> Iterator for Caps<'_, C> {
    type Item = (u8, u8);
    fn next(&mut self) -> Option<(u8, u8)> {
        if self.next < 0x40 || self.next > 0xfc || self.budget == 0 {
            return None;
        }
        let off = self.next;
        let (word, bit) = ((off >> 2) as usize / 64, (off >> 2) as u64 % 64);
        if self.seen[word] & (1 << bit) != 0 {
            return None; // loop
        }
        self.seen[word] |= 1 << bit;
        self.budget -= 1;
        let hdr = self.cfg.read16(off);
        let id = hdr as u8;
        if id == 0xff {
            return None; // device gone (all ones)
        }
        self.next = ((hdr >> 8) as u8 & 0xfc) as u16;
        Some((id, off as u8))
    }
}

pub fn find_cap<C: Cfg + ?Sized>(cfg: &C, id: u8) -> Option<u8> {
    caps(cfg).find(|c| c.0 == id).map(|c| c.1)
}

/// Iterator over the extended capability list: `(id, version, offset)`.
pub struct ExtCaps<'a, C: Cfg + ?Sized> {
    cfg: &'a C,
    next: u16,
    budget: usize,
    seen: [u64; 16],
}

pub fn ext_caps<C: Cfg + ?Sized>(cfg: &C) -> ExtCaps<'_, C> {
    // The first header lives at 0x100; an empty list reads as 0 (or all ones for a dead device).
    ExtCaps { cfg, next: 0x100, budget: EXT_BUDGET, seen: [0; 16] }
}

impl<C: Cfg + ?Sized> Iterator for ExtCaps<'_, C> {
    type Item = (u16, u8, u16);
    fn next(&mut self) -> Option<(u16, u8, u16)> {
        if self.next < 0x100 || self.next > 0xffc || self.next & 3 != 0 || self.budget == 0 {
            return None;
        }
        let off = self.next;
        let (word, bit) = ((off >> 2) as usize / 64, (off >> 2) as u64 % 64);
        if self.seen[word] & (1 << bit) != 0 {
            return None;
        }
        self.seen[word] |= 1 << bit;
        self.budget -= 1;
        let hdr = self.cfg.read32(off);
        if hdr == 0 || hdr == 0xffff_ffff {
            return None;
        }
        self.next = (hdr >> 20) as u16 & 0xffc;
        Some((hdr as u16, ((hdr >> 16) & 0xf) as u8, off))
    }
}

pub fn find_ext_cap<C: Cfg + ?Sized>(cfg: &C, id: u16) -> Option<u16> {
    ext_caps(cfg).find(|c| c.0 == id).map(|c| c.2)
}

// ---------------------------------------------------------------------------------------------
// PCI Express capability
// ---------------------------------------------------------------------------------------------

pub const PCIE_ENDPOINT: u8 = 0;
pub const PCIE_LEGACY_ENDPOINT: u8 = 1;
pub const PCIE_ROOT_PORT: u8 = 4;
pub const PCIE_UPSTREAM: u8 = 5;
pub const PCIE_DOWNSTREAM: u8 = 6;
pub const PCIE_TO_PCI: u8 = 7;
pub const PCI_TO_PCIE: u8 = 8;
pub const PCIE_RC_ENDPOINT: u8 = 9;
pub const PCIE_RC_EVENT: u8 = 10;

pub fn type_name(t: u8) -> &'static str {
    match t {
        0 => "endpoint",
        1 => "legacy endpoint",
        4 => "root port",
        5 => "upstream port",
        6 => "downstream port",
        7 => "PCIe-to-PCI bridge",
        8 => "PCI-to-PCIe bridge",
        9 => "RC integrated endpoint",
        10 => "RC event collector",
        _ => "unknown",
    }
}

/// Link speed code (1.. = 2.5, 5, 8, 16, 32, 64 GT/s) as text in the format of sysfs.
pub fn speed_name(code: u8) -> &'static str {
    match code {
        1 => "2.5 GT/s PCIe",
        2 => "5.0 GT/s PCIe",
        3 => "8.0 GT/s PCIe",
        4 => "16.0 GT/s PCIe",
        5 => "32.0 GT/s PCIe",
        6 => "64.0 GT/s PCIe",
        _ => "Unknown speed",
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Pcie {
    pub off: u8,
    pub version: u8,
    pub dev_type: u8,
    pub slot_implemented: bool,
    pub dev_cap: u32,
    pub dev_ctl: u16,
    /// Link registers exist for this device type.
    pub has_link: bool,
    pub link_cap: u32,
    pub link_ctl: u16,
    pub link_sta: u16,
    /// Slot registers exist (root/downstream port with a slot).
    pub has_slot: bool,
    pub slot_cap: u32,
    pub slot_ctl: u16,
    pub slot_sta: u16,
}

impl Pcie {
    pub fn max_speed(&self) -> u8 {
        (self.link_cap & 0xf) as u8
    }
    pub fn max_width(&self) -> u8 {
        ((self.link_cap >> 4) & 0x3f) as u8
    }
    pub fn cur_speed(&self) -> u8 {
        (self.link_sta & 0xf) as u8
    }
    pub fn cur_width(&self) -> u8 {
        ((self.link_sta >> 4) & 0x3f) as u8
    }
    /// Max payload size supported / in use, in bytes.
    pub fn mps_cap(&self) -> u32 {
        128 << (self.dev_cap & 7).min(5)
    }
    pub fn mps(&self) -> u32 {
        128 << ((self.dev_ctl >> 5) & 7).min(5)
    }
    pub fn mrrs(&self) -> u32 {
        128 << ((self.dev_ctl >> 12) & 7).min(5)
    }
    /// ASPM support (bit 0 L0s, bit 1 L1) and what is enabled.
    pub fn aspm_support(&self) -> u8 {
        ((self.link_cap >> 10) & 3) as u8
    }
    pub fn aspm_enabled(&self) -> u8 {
        (self.link_ctl & 3) as u8
    }
    pub fn hotplug_capable(&self) -> bool {
        self.has_slot && self.slot_cap & (1 << 6) != 0
    }
    pub fn link_active_reporting(&self) -> bool {
        self.has_link && self.link_cap & (1 << 20) != 0
    }
}

pub fn pcie<C: Cfg + ?Sized>(cfg: &C) -> Option<Pcie> {
    let off = find_cap(cfg, CAP_EXP)?;
    let o = off as u16;
    // The registers read below end at +0x1c; a pointer that would run past the standard
    // header registers is bogus.
    if o > 0xec {
        return None;
    }
    let flags = cfg.read16(o + 2);
    let dev_type = ((flags >> 4) & 0xf) as u8;
    let slot_implemented = flags & (1 << 8) != 0;
    let has_link = !matches!(dev_type, PCIE_RC_ENDPOINT | PCIE_RC_EVENT);
    let has_slot = matches!(dev_type, PCIE_ROOT_PORT | PCIE_DOWNSTREAM) && slot_implemented;
    let mut p = Pcie {
        off,
        version: (flags & 0xf) as u8,
        dev_type,
        slot_implemented,
        dev_cap: cfg.read32(o + 4),
        dev_ctl: cfg.read16(o + 8),
        has_link,
        has_slot,
        ..Pcie::default()
    };
    if has_link {
        p.link_cap = cfg.read32(o + 0xc);
        p.link_ctl = cfg.read16(o + 0x10);
        p.link_sta = cfg.read16(o + 0x12);
    }
    if has_slot {
        p.slot_cap = cfg.read32(o + 0x14);
        p.slot_ctl = cfg.read16(o + 0x18);
        p.slot_sta = cfg.read16(o + 0x1a);
    }
    Some(p)
}

// ---------------------------------------------------------------------------------------------
// Power management, MSI, MSI-X
// ---------------------------------------------------------------------------------------------

/// Current power state 0..=3 (D0..D3hot) from the PM capability.
pub fn pm_state<C: Cfg + ?Sized>(cfg: &C) -> Option<u8> {
    let off = find_cap(cfg, CAP_PM)? as u16;
    Some((cfg.read16(off + 4) & 3) as u8)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MsiCap {
    pub off: u8,
    pub is64: bool,
    pub per_vector_mask: bool,
    /// log2 of the number of vectors the function can request.
    pub max_log2: u8,
    pub enabled: bool,
}

pub fn msi<C: Cfg + ?Sized>(cfg: &C) -> Option<MsiCap> {
    let off = find_cap(cfg, CAP_MSI)?;
    if off > 0xe8 {
        return None; // would not fit its registers
    }
    let ctl = cfg.read16(off as u16 + 2);
    Some(MsiCap {
        off,
        is64: ctl & 0x80 != 0,
        per_vector_mask: ctl & 0x100 != 0,
        max_log2: ((ctl >> 1) & 7).min(5) as u8,
        enabled: ctl & 1 != 0,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MsixCap {
    pub off: u8,
    /// Table size (entries).
    pub size: u16,
    pub table_bir: u8,
    pub table_off: u32,
    pub pba_bir: u8,
    pub pba_off: u32,
    pub enabled: bool,
    pub masked: bool,
}

pub fn msix<C: Cfg + ?Sized>(cfg: &C) -> Option<MsixCap> {
    let off = find_cap(cfg, CAP_MSIX)?;
    if off > 0xf0 {
        return None;
    }
    let o = off as u16;
    let ctl = cfg.read16(o + 2);
    let table = cfg.read32(o + 4);
    let pba = cfg.read32(o + 8);
    Some(MsixCap {
        off,
        size: (ctl & 0x7ff) + 1,
        table_bir: (table & 7) as u8,
        table_off: table & !7,
        pba_bir: (pba & 7) as u8,
        pba_off: pba & !7,
        enabled: ctl & 0x8000 != 0,
        masked: ctl & 0x4000 != 0,
    })
}

pub fn ext_name(id: u16) -> &'static str {
    match id {
        ECAP_AER => "AER",
        ECAP_VC => "VC",
        ECAP_DSN => "DSN",
        4 => "PWRBDGT",
        5 => "RCLINK",
        6 => "RCILINK",
        7 => "RCEC",
        8 => "MFVC",
        9 => "VC9",
        ECAP_VSEC => "VSEC",
        0xc => "RCRB",
        ECAP_ACS => "ACS",
        ECAP_ARI => "ARI",
        ECAP_ATS => "ATS",
        ECAP_SRIOV => "SRIOV",
        0x11 => "MRIOV",
        0x12 => "MCAST",
        ECAP_PRI => "PRI",
        0x15 => "REBAR",
        0x16 => "DPA",
        ECAP_LTR => "LTR",
        0x19 => "SECPCI",
        0x1a => "PMUX",
        0x1b => "PASID",
        0x1c => "LNR",
        ECAP_DPC => "DPC",
        ECAP_L1SS => "L1SS",
        0x1f => "PTM",
        0x20 => "M_PCIE",
        0x21 => "FRS",
        0x23 => "DOE",
        0x25 => "DVSEC",
        _ => "?",
    }
}

pub fn cap_name(id: u8) -> &'static str {
    match id {
        CAP_PM => "PM",
        2 => "AGP",
        3 => "VPD",
        4 => "SLOTID",
        CAP_MSI => "MSI",
        6 => "CHSWP",
        CAP_PCIX => "PCI-X",
        8 => "HT",
        CAP_VENDOR => "VNDR",
        0xa => "DBG",
        0xb => "CCRC",
        CAP_HOTPLUG => "SHPC",
        CAP_SSVID => "SSVID",
        0xe => "AGP3",
        0xf => "SECDEV",
        CAP_EXP => "EXP",
        CAP_MSIX => "MSIX",
        0x12 => "SATA",
        CAP_AF => "AF",
        0x14 => "EA",
        _ => "?",
    }
}

/// `D0`..`D3hot` text of a power state.
pub fn power_name(state: u8) -> &'static str {
    ["D0", "D1", "D2", "D3hot"][(state & 3) as usize]
}

/// One-line summary of everything decoded (the `pci.verbose=1` boot log line and the lspci-like
/// text in the delivery notes).  Never fails on garbage.
pub fn summary<C: Cfg + ?Sized>(cfg: &C, out: &mut impl Write) -> fmt::Result {
    let mut n = 0;
    if let Some(p) = pcie(cfg) {
        write!(out, "pcie v{} {}", p.version, type_name(p.dev_type))?;
        if p.has_link {
            write!(
                out,
                " link x{}@{} (max x{}@{})",
                p.cur_width(),
                speed_name(p.cur_speed()).split(' ').next().unwrap_or("?"),
                p.max_width(),
                speed_name(p.max_speed()).split(' ').next().unwrap_or("?"),
            )?;
            write!(out, " aspm {:x}/{:x}", p.aspm_enabled(), p.aspm_support())?;
        }
        write!(out, " mps {}/{} mrrs {}", p.mps(), p.mps_cap(), p.mrrs())?;
        if p.hotplug_capable() {
            write!(out, " hotplug")?;
        }
        n += 1;
    }
    if let Some(m) = msi(cfg) {
        write!(out, "{}msi x{}{}{}", if n > 0 { "; " } else { "" }, 1u32 << m.max_log2, if m.is64 { " 64" } else { "" }, if m.enabled { " on" } else { "" })?;
        n += 1;
    }
    if let Some(m) = msix(cfg) {
        write!(out, "{}msix {} bar{}+{:#x}{}", if n > 0 { "; " } else { "" }, m.size, m.table_bir, m.table_off, if m.enabled { " on" } else { "" })?;
        n += 1;
    }
    if let Some(s) = pm_state(cfg) {
        write!(out, "{}pm {}", if n > 0 { "; " } else { "" }, power_name(s))?;
    }
    let mut first = true;
    for (id, ver, _off) in ext_caps(cfg) {
        write!(out, "{}{}{}", if first { "; ext " } else { " " }, ext_name(id), if ver > 1 { "" } else { "" })?;
        first = false;
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Host-side tests (fuzzing the walkers).
// ---------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    extern crate std;
    use std::string::String;

    struct Mem(std::vec::Vec<u8>);
    impl Cfg for Mem {
        fn read32(&self, off: u16) -> u32 {
            let o = (off & !3) as usize;
            if o + 4 > self.0.len() {
                return 0xffff_ffff;
            }
            u32::from_le_bytes(self.0[o..o + 4].try_into().unwrap())
        }
    }

    /// xorshift: no external crates.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
    }

    #[test]
    fn fuzz_walkers_never_panic_and_terminate() {
        let mut r = Rng(0x1234_5678_9abc_def1);
        for round in 0..20000 {
            let mut b = std::vec![0u8; 4096];
            // Mix of pure noise, sparse noise and all-ones / all-zeros pages.
            let mode = round % 5;
            for x in b.iter_mut() {
                *x = match mode {
                    0 => r.next() as u8,
                    1 => if r.next() % 8 == 0 { r.next() as u8 } else { 0 },
                    2 => 0xff,
                    3 => if r.next() % 3 == 0 { 0xff } else { r.next() as u8 },
                    _ => 0,
                };
            }
            if round % 2 == 0 {
                b[0] = 0x86;
                b[1] = 0x80;
                b[6] = 0x10; // capability list bit
            }
            let m = Mem(b);
            assert!(caps(&m).count() <= STD_BUDGET);
            assert!(ext_caps(&m).count() <= EXT_BUDGET);
            let mut s = String::new();
            summary(&m, &mut s).unwrap();
            let _ = (msi(&m), msix(&m), pm_state(&m), pcie(&m));
        }
    }

    #[test]
    fn loops_are_cut() {
        let mut b = std::vec![0u8; 4096];
        b[0] = 0x86;
        b[1] = 0x80;
        b[6] = 0x10;
        b[0x34] = 0x40;
        b[0x40] = 0x05;
        b[0x41] = 0x40; // points at itself
        assert_eq!(caps(&Mem(b.clone())).count(), 1);
        b[0x100..0x104].copy_from_slice(&(0x0001u32 | 1 << 16 | 0x100 << 20).to_le_bytes());
        assert_eq!(ext_caps(&Mem(b)).count(), 1);
    }

    #[test]
    fn decodes_pcie_cap() {
        let mut b = std::vec![0u8; 4096];
        b[0] = 0x86;
        b[1] = 0x80;
        b[6] = 0x10;
        b[0x34] = 0x40;
        b[0x40] = 0x10; // PCIe cap, last
        b[0x42] = 0x02 | 6 << 4; // v2 downstream port
        b[0x43] = 0x01; // slot implemented
        // link cap: speed 3, width 4
        b[0x4c] = 3 | 4 << 4;
        // link status: speed 2, width 2
        b[0x52] = 2 | 2 << 4;
        let p = pcie(&Mem(b)).unwrap();
        assert_eq!((p.dev_type, p.max_speed(), p.max_width(), p.cur_speed(), p.cur_width()), (6, 3, 4, 2, 2));
        assert!(p.has_slot);
    }
}
