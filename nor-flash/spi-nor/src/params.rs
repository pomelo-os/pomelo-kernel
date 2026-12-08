// SPDX-License-Identifier: GPL-2.0-only
//! Chip description shared by the SFDP parser, the fallback table and the driver.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EraseType {
    pub size: u32,
    pub opcode: u8,
    /// Worst-case erase time in microseconds (SFDP-derived or a default).
    pub max_us: u64,
}

/// A read instruction: opcode, dummy+mode clocks, lines of the address and of the data phase.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReadCmd {
    pub opcode: u8,
    pub dummy_clocks: u8,
    pub addr_lines: u8,
    pub data_lines: u8,
}

/// Read flavours, ordered from slowest to fastest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ReadKind {
    Slow,
    Fast,
    Dual112,
    Dual122,
    Quad114,
    Quad144,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Qe {
    /// No QE bit (quad always on, or not supported: see the read commands).
    None,
    /// QE = bit 1 of SR2; written with 0x01 and two data bytes (SR1, SR2).
    Sr2Bit1Wrsr,
    /// QE = bit 1 of SR2; written with 0x31 and one data byte.
    Sr2Bit1Cmd31,
    /// QE = bit 6 of SR1; written with 0x01.
    Sr1Bit6,
    /// A method the driver does not implement (0x3E/0x3F).  Quad reads are not used.
    Unsupported,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Enter4 {
    /// Cannot enter 4-byte mode (only 3-byte addressing is usable).
    None,
    /// 0xB7 without write enable.
    B7,
    /// 0x06 then 0xB7.
    WrenB7,
    /// The chip always uses 4-byte addresses.
    Always,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Suspend {
    pub erase_suspend: u8,
    pub erase_resume: u8,
    pub prog_suspend: u8,
    pub prog_resume: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeepPd {
    pub enter: u8,
    pub exit: u8,
    pub exit_delay_us: u32,
}

/// How the status register maps to the protected range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProtectModel {
    /// Number of BP bits starting at SR1 bit 2 (3 for Winbond/GigaDevice, 4 for Macronix).
    pub bp_bits: u8,
    /// SR1 mask of the TB (top/bottom) bit, 0 if the chip has none.
    pub tb_mask: u8,
    /// SR1 mask of the SEC bit (4 KB granularity table), 0 if none.  When set the driver assumes the whole chip is
    /// protected, because the SEC table differs between vendors.
    pub sec_mask: u8,
}

impl ProtectModel {
    pub const WINBOND: ProtectModel = ProtectModel { bp_bits: 3, tb_mask: 0x20, sec_mask: 0x40 };
    pub const MACRONIX: ProtectModel = ProtectModel { bp_bits: 4, tb_mask: 0, sec_mask: 0 };
    pub const GENERIC: ProtectModel = ProtectModel::WINBOND;

    pub fn bp_mask(&self) -> u8 {
        (((1u16 << self.bp_bits) - 1) as u8) << 2
    }

    /// Protected byte range `[start, end)` for status register 1 value `sr1`, or `None` when nothing is protected.
    pub fn range(&self, sr1: u8, cap: u32) -> Option<(u32, u32)> {
        let bp = (sr1 & self.bp_mask()) >> 2;
        if bp == 0 {
            return None;
        }
        if bp >= 7 || (self.sec_mask != 0 && sr1 & self.sec_mask != 0) {
            return Some((0, cap));
        }
        let size = cap >> (7 - bp);
        if self.tb_mask != 0 && sr1 & self.tb_mask != 0 {
            Some((0, size))
        } else {
            Some((cap - size, cap))
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Sfdp,
    Table,
    Generic,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
    pub source: Source,
    pub capacity: u32,
    pub page_size: u32,
    /// 0 = 3 bytes only, 1 = 3 or 4, 2 = 4 only (SFDP DWORD1 bits 18:17 semantics).
    pub addr_support: u8,
    pub erase: [Option<EraseType>; 4],
    pub dual112: Option<ReadCmd>,
    pub dual122: Option<ReadCmd>,
    pub quad114: Option<ReadCmd>,
    pub quad144: Option<ReadCmd>,
    pub qe: Qe,
    pub enter4: Enter4,
    pub exit4_wren: bool,
    pub exit4: bool,
    pub suspend: Option<Suspend>,
    pub deep_pd: Option<DeepPd>,
    pub protect: ProtectModel,
    /// The chip implements the flag status register (0x70/0x50) with program/erase error bits.
    pub flag_status: bool,
    pub page_prog_max_us: u64,
    pub chip_erase_max_us: u64,
    pub quad_program: bool,
}

impl Params {
    pub fn min_erase(&self) -> Option<EraseType> {
        self.erase.iter().flatten().min_by_key(|e| e.size).copied()
    }
    pub fn needs_4byte(&self) -> bool {
        self.capacity > 1 << 24 || self.addr_support == 2
    }
}

pub(crate) fn default_erase_us(size: u32) -> u64 {
    match size {
        0..=4096 => 500_000,
        4097..=32768 => 1_000_000,
        32769..=65536 => 2_000_000,
        _ => 4_000_000,
    }
}

pub(crate) const DEFAULT_PAGE_US: u64 = 5_000;
pub(crate) const DEFAULT_CHIP_ERASE_US: u64 = 400_000_000;
