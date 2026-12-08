// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! OCR, CID and CSD.  R2 words are in the RESPONSE register layout (see [`crate::Resp`]).
use crate::{Error, Resp};

/// Bits `hi..=lo` (spec numbering, 127..=8 valid) of a CID / CSD.
pub fn bits(r: &Resp, hi: u32, lo: u32) -> u64 {
    let (hi, lo) = (hi.max(8) - 8, lo.max(8) - 8);
    let mut v = 0u64;
    for b in (lo..=hi.min(119)).rev() {
        v = v << 1 | (r[(b / 32) as usize] >> (b % 32) & 1) as u64;
    }
    v
}

/// Inverse of [`bits`] (used by the mock card).
pub fn put_bits(r: &mut Resp, hi: u32, lo: u32, val: u64) {
    let n = hi - lo + 1;
    for i in 0..n {
        let b = lo - 8 + i;
        let w = (b / 32) as usize;
        r[w] = r[w] & !(1 << (b % 32)) | (((val >> i) & 1) as u32) << (b % 32);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ocr {
    pub busy_done: bool,
    /// true: sector addressing (> 2 GiB capable).
    pub sector_mode: bool,
    pub voltage_window: u32,
}

impl Ocr {
    pub fn parse(w: u32) -> Result<Ocr, Error> {
        let mode = w >> 29 & 3;
        let sector_mode = match mode {
            0 => false,
            2 => true,
            _ => return Err(Error::Invalid),
        };
        Ok(Ocr { busy_done: w >> 31 != 0, sector_mode, voltage_window: w & 0x00ff_ff80 })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cid {
    pub mid: u8,
    /// Device / BGA type.
    pub cbx: u8,
    pub oid: u8,
    /// Product name, 6 ASCII characters (padded with NUL or space).
    pub pnm: [u8; 6],
    pub prv: u8,
    pub psn: u32,
    /// Manufacturing date byte: month in the high nibble, year code in the low one.
    pub mdt: u8,
}

impl Cid {
    pub fn parse(r: &Resp) -> Cid {
        let mut pnm = [0u8; 6];
        let v = bits(r, 103, 56);
        for (i, c) in pnm.iter_mut().enumerate() {
            *c = (v >> (8 * (5 - i))) as u8;
        }
        Cid { mid: bits(r, 127, 120) as u8, cbx: bits(r, 113, 112) as u8, oid: bits(r, 111, 104) as u8, pnm, prv: bits(r, 55, 48) as u8, psn: bits(r, 47, 16) as u32, mdt: bits(r, 15, 8) as u8 }
    }
    pub fn manufacturer(&self) -> &'static str {
        match self.mid {
            0x02 => "SanDisk(0x02)",
            0x03 => "Toshiba(0x03)",
            0x11 => "Toshiba",
            0x13 => "Micron",
            0x15 => "Samsung",
            0x45 => "SanDisk",
            0x70 => "Kingston",
            0x90 => "SK Hynix",
            0xfe => "Micron(0xfe)",
            _ => "unknown",
        }
    }
    /// Product name with padding removed; non-printable bytes become '?'.
    pub fn product_name(&self) -> alloc::string::String {
        self.pnm.iter().take_while(|&&c| c != 0).map(|&c| if (0x20..0x7f).contains(&c) { c as char } else { '?' }).collect::<alloc::string::String>().trim_end().into()
    }
    /// (year, month) given the EXT_CSD revision (revision > 4 counts the year from 2013, older from 1997).
    pub fn date(&self, ext_csd_rev: u8) -> (u32, u32) {
        let month = (self.mdt >> 4) as u32;
        let mut year = (self.mdt & 15) as u32 + 1997;
        if ext_csd_rev > 4 && year <= 2010 {
            year += 16;
        }
        (year, month)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Csd {
    pub structure: u8,
    /// SPEC_VERS: 4 = MMC 4.x (has EXT_CSD) and later.
    pub spec_vers: u8,
    pub c_size: u32,
    pub c_size_mult: u8,
    pub read_bl_len: u8,
    pub tran_speed: u8,
    pub perm_write_protect: bool,
    pub tmp_write_protect: bool,
}

impl Csd {
    pub fn parse(r: &Resp) -> Result<Csd, Error> {
        let c = Csd {
            structure: bits(r, 127, 126) as u8,
            spec_vers: bits(r, 125, 122) as u8,
            c_size: bits(r, 73, 62) as u32,
            c_size_mult: bits(r, 49, 47) as u8,
            read_bl_len: bits(r, 83, 80) as u8,
            tran_speed: bits(r, 103, 96) as u8,
            perm_write_protect: bits(r, 13, 13) != 0,
            tmp_write_protect: bits(r, 12, 12) != 0,
        };
        // CSD_STRUCTURE 0..3 exist; SPEC_VERS above 4 is reserved; READ_BL_LEN is 9..=15 on every real card.
        if c.spec_vers > 4 || !(9..=15).contains(&c.read_bl_len) {
            return Err(Error::Invalid);
        }
        Ok(c)
    }
    /// Capacity in 512-byte sectors from C_SIZE (valid up to 2 GiB; C_SIZE == 0xfff means "see EXT_CSD").
    pub fn sectors(&self) -> u64 {
        (((self.c_size as u64 + 1) << (self.c_size_mult as u64 + 2)) << self.read_bl_len) / 512
    }
    pub fn needs_ext_csd_capacity(&self) -> bool {
        self.c_size == 0xfff
    }
}
