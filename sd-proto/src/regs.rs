// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Card registers: CID, CSD (v1 / v2 / v3), SCR, SD status.

use crate::bits::{be_bits, resp_bits};
use crate::types::{Error, Resp};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cid {
    pub manufacturer: u8,
    pub oem: [u8; 2],
    pub product: [u8; 5],
    pub revision: u8,
    pub serial: u32,
    /// Manufacturing year (2000 + n) and month 1..=12 (0 if the field is invalid).
    pub year: u16,
    pub month: u8,
}

impl Cid {
    pub fn parse(r: &Resp) -> Cid {
        let mut oem = [0u8; 2];
        let o = resp_bits(r, 119, 104);
        oem[0] = (o >> 8) as u8;
        oem[1] = o as u8;
        let mut product = [0u8; 5];
        for (i, p) in product.iter_mut().enumerate() {
            let hi = 103 - 8 * i as u32;
            *p = resp_bits(r, hi, hi - 7) as u8;
        }
        let mdt = resp_bits(r, 19, 8);
        let month = (mdt & 0xf) as u8;
        Cid {
            manufacturer: resp_bits(r, 127, 120) as u8,
            oem,
            product,
            revision: resp_bits(r, 63, 56) as u8,
            serial: resp_bits(r, 55, 24),
            year: 2000 + (mdt >> 4 & 0xff) as u16,
            month: if (1..=12).contains(&month) { month } else { 0 },
        }
    }
    /// Product name with every non-printable byte replaced by '?', never longer than 5 characters.
    pub fn product_name(&self) -> [u8; 5] {
        let mut o = self.product;
        for b in o.iter_mut() {
            if !(0x20..0x7f).contains(b) {
                *b = b'?';
            }
        }
        o
    }
    /// OEM id, printable bytes only.
    pub fn oem_name(&self) -> [u8; 2] {
        let mut o = self.oem;
        for b in o.iter_mut() {
            if !(0x20..0x7f).contains(b) {
                *b = b'?';
            }
        }
        o
    }
    /// Product revision as (major, minor): two BCD digits.
    pub fn revision_mn(&self) -> (u8, u8) {
        (self.revision >> 4, self.revision & 0xf)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Csd {
    /// CSD_STRUCTURE + 1: 1 = standard capacity, 2 = SDHC / SDXC, 3 = SDUC.
    pub version: u8,
    /// Capacity in 512-byte sectors.
    pub sectors: u64,
    pub read_bl_len: u8,
    pub write_bl_len: u8,
    /// TRAN_SPEED decoded: maximum clock in Hz.
    pub max_clock: u32,
    /// Card command classes (bit n = class n).
    pub ccc: u16,
    pub perm_write_protect: bool,
    pub tmp_write_protect: bool,
}

/// TRAN_SPEED byte (CSD [103:96]) in Hz; reserved values give 0.
pub fn tran_speed_hz(v: u8) -> u32 {
    let unit = match v & 7 {
        0 => 100_000,
        1 => 1_000_000,
        2 => 10_000_000,
        3 => 100_000_000,
        _ => return 0,
    };
    // time value x 10: 1.0 .. 8.0
    const TIME: [u32; 16] = [0, 10, 12, 13, 15, 20, 25, 30, 35, 40, 45, 50, 55, 60, 70, 80];
    let t = TIME[(v >> 3 & 15) as usize];
    unit / 10 * t
}

impl Csd {
    pub fn parse(r: &Resp) -> Result<Csd, Error> {
        let structure = resp_bits(r, 127, 126);
        let ccc = resp_bits(r, 95, 84) as u16;
        let read_bl_len = resp_bits(r, 83, 80) as u8;
        let write_bl_len = resp_bits(r, 25, 22) as u8;
        let max_clock = tran_speed_hz(resp_bits(r, 103, 96) as u8);
        let (version, sectors) = match structure {
            0 => {
                let c_size = resp_bits(r, 73, 62) as u64;
                let mult = resp_bits(r, 49, 47) as u64;
                // READ_BL_LEN 9, 10 or 11 only.
                if !(9..=11).contains(&read_bl_len) {
                    return Err(Error::Invalid);
                }
                let bytes = (c_size + 1) << (mult + 2) << read_bl_len;
                (1, bytes / 512)
            }
            1 => {
                // (C_SIZE + 1) * 512 KiB
                (2, (resp_bits(r, 69, 48) as u64 + 1) * 1024)
            }
            2 => (3, (resp_bits(r, 75, 48) as u64 + 1) * 1024),
            _ => return Err(Error::Invalid),
        };
        if sectors == 0 || max_clock == 0 {
            return Err(Error::Invalid);
        }
        Ok(Csd {
            version,
            sectors,
            read_bl_len,
            write_bl_len,
            max_clock,
            ccc,
            perm_write_protect: resp_bits(r, 13, 13) != 0,
            tmp_write_protect: resp_bits(r, 12, 12) != 0,
        })
    }
    pub fn bytes(&self) -> u64 {
        self.sectors * 512
    }
    /// The card supports the switch command class (class 10): CMD6 is allowed.
    pub fn has_switch_class(&self) -> bool {
        self.ccc & 1 << 10 != 0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Scr {
    pub structure: u8,
    /// Raw SD_SPEC (0 = 1.0x, 1 = 1.10, 2 = 2.00 / 3.0x ...).
    pub sd_spec: u8,
    pub spec3: bool,
    pub spec4: bool,
    pub spec_x: u8,
    /// Bit 0 = 1-bit supported, bit 2 = 4-bit supported.
    pub bus_widths: u8,
    pub security: u8,
    /// CMD_SUPPORT: bit 0 CMD20 (speed class control), bit 1 CMD23 (set block count), bit 2 CMD48/49, bit 3 CMD58/59.
    pub cmd_support: u8,
}

impl Scr {
    /// `data`: the 8 bytes of the SCR as received (big-endian bit order, MSB of byte 0 = bit 63).
    pub fn parse(data: &[u8]) -> Result<Scr, Error> {
        if data.len() != 8 {
            return Err(Error::Invalid);
        }
        let s = Scr {
            structure: be_bits(data, 63, 60) as u8,
            sd_spec: be_bits(data, 59, 56) as u8,
            security: be_bits(data, 54, 52) as u8,
            bus_widths: be_bits(data, 51, 48) as u8,
            spec3: be_bits(data, 47, 47) != 0,
            spec4: be_bits(data, 42, 42) != 0,
            spec_x: be_bits(data, 41, 38) as u8,
            cmd_support: be_bits(data, 35, 32) as u8,
        };
        // SCR_STRUCTURE 0 is the only defined value; every card must support the 1-bit bus.
        if s.structure != 0 || s.bus_widths & 1 == 0 {
            return Err(Error::Invalid);
        }
        Ok(s)
    }
    /// Physical layer specification version times 100 (100, 110, 200, 300, 400, 500+).
    pub fn spec_version(&self) -> u16 {
        match (self.sd_spec, self.spec3, self.spec4, self.spec_x) {
            (0, ..) => 100,
            (1, ..) => 110,
            (2, false, ..) => 200,
            (2, true, false, 0) => 300,
            (2, true, true, 0) => 400,
            (2, true, _, x) if x >= 1 => 500 + 100 * (x as u16 - 1),
            _ => 300,
        }
    }
    pub fn four_bit(&self) -> bool {
        self.bus_widths & 4 != 0
    }
    /// CMD23 (SET_BLOCK_COUNT) supported.
    pub fn cmd23(&self) -> bool {
        self.cmd_support & 2 != 0
    }
    pub fn cmd20(&self) -> bool {
        self.cmd_support & 1 != 0
    }
    /// The card implements CMD6 switch function (spec 1.10 or later; the CSD class bit is checked by the caller).
    pub fn has_cmd6(&self) -> bool {
        self.sd_spec >= 1
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct SdStatus {
    /// DAT_BUS_WIDTH as the card sees it: 0 = 1 bit, 2 = 4 bit.
    pub bus_width: u8,
    pub secured_mode: bool,
    pub card_type: u16,
    pub protected_area: u32,
    /// Speed class: 0, 2, 4, 6 or 10 (the coded value 0..=4 mapped); 0 also for reserved codes.
    pub speed_class: u8,
    /// UHS speed grade: 0 (none), 1 (U1, 10 MB/s), 3 (U3, 30 MB/s).
    pub uhs_grade: u8,
    /// Video speed class: 0 or 6, 10, 30, 60, 90.
    pub video_class: u8,
    pub performance_move: u8,
    /// Allocation unit in bytes (0 = not defined).
    pub au_size: u32,
    pub erase_size: u16,
    pub erase_timeout: u8,
    pub erase_offset: u8,
    /// Application performance class (A1 = 1, A2 = 2).
    pub app_perf_class: u8,
    pub discard: bool,
}

impl SdStatus {
    /// `data`: the 64 bytes of the SD status (ACMD13).
    pub fn parse(data: &[u8]) -> Result<SdStatus, Error> {
        if data.len() != 64 {
            return Err(Error::Invalid);
        }
        const AU: [u32; 16] = [0, 16, 32, 64, 128, 256, 512, 1024, 2048, 4096, 8192, 12288, 16384, 24576, 32768, 65536];
        let class = match be_bits(data, 447, 440) {
            1 => 2,
            2 => 4,
            3 => 6,
            4 => 10,
            _ => 0,
        };
        let vclass = match be_bits(data, 391, 384) {
            1 => 6,
            2 => 10,
            3 => 30,
            4 => 60,
            5 => 90,
            _ => 0,
        };
        Ok(SdStatus {
            bus_width: be_bits(data, 511, 510) as u8,
            secured_mode: be_bits(data, 509, 509) != 0,
            card_type: be_bits(data, 495, 480) as u16,
            protected_area: be_bits(data, 479, 448),
            speed_class: class,
            uhs_grade: be_bits(data, 399, 396) as u8,
            video_class: vclass,
            performance_move: be_bits(data, 439, 432) as u8,
            au_size: AU[be_bits(data, 431, 428) as usize] * 1024,
            erase_size: be_bits(data, 423, 408) as u16,
            erase_timeout: be_bits(data, 407, 402) as u8,
            erase_offset: be_bits(data, 401, 400) as u8,
            app_perf_class: be_bits(data, 339, 336) as u8,
            discard: be_bits(data, 313, 313) != 0,
        })
    }
}
