// SPDX-License-Identifier: GPL-2.0-only
//! SFDP (JESD216) parsing: header, parameter headers and the Basic Flash Parameter table.  The input is untrusted
//! (a chip, or fuzz data): every length is capped, all arithmetic is checked, bad data is `Err(BadSfdp)`.

use crate::params::*;
use nor_core::{Error, Result};

pub const MAX_DWORDS: usize = 32;
const MAX_PARAM_HEADERS: usize = 16;

fn bits(v: u32, hi: u32, lo: u32) -> u32 {
    (v >> lo) & (((1u64 << (hi - lo + 1)) - 1) as u32)
}

fn unit_us(unit: u32) -> u64 {
    match unit {
        0 => 1_000,
        1 => 16_000,
        2 => 128_000,
        _ => 1_000_000,
    }
}

fn read_cmd(dummy: u32, mode: u32, op: u32, al: u8, dl: u8) -> Option<ReadCmd> {
    if op == 0 || op == 0xFF {
        return None;
    }
    Some(ReadCmd { opcode: op as u8, dummy_clocks: (dummy + mode) as u8, addr_lines: al, data_lines: dl })
}

/// Parse SFDP through `read(addr, buf)`.  Returns the parameters it describes.  Unknown vendor bits are left at
/// conservative defaults (see the field docs of [`Params`]); `protect` is set to the generic model by the caller.
pub fn parse<R: FnMut(u32, &mut [u8]) -> Result<()>>(mut read: R) -> Result<Params> {
    let mut hdr = [0u8; 8];
    read(0, &mut hdr)?;
    if &hdr[0..4] != b"SFDP" || hdr[5] != 1 {
        return Err(Error::BadSfdp);
    }
    let nph = (hdr[6] as usize + 1).min(MAX_PARAM_HEADERS);
    let mut found: Option<(u32, usize)> = None;
    for i in 0..nph {
        let mut ph = [0u8; 8];
        read(8 + 8 * i as u32, &mut ph)?;
        let id = u16::from_le_bytes([ph[0], ph[7]]);
        if id == 0xFF00 && ph[2] == 1 {
            let len = ph[3] as usize;
            let ptr = u32::from_le_bytes([ph[4], ph[5], ph[6], 0]);
            found = Some((ptr, len));
            break;
        }
    }
    let (ptr, len) = found.ok_or(Error::BadSfdp)?;
    if len < 9 {
        return Err(Error::BadSfdp);
    }
    let len = len.min(MAX_DWORDS);
    let mut raw = [0u8; MAX_DWORDS * 4];
    read(ptr, &mut raw[..len * 4])?;
    let mut d = [0u32; MAX_DWORDS];
    for i in 0..len {
        d[i] = u32::from_le_bytes([raw[i * 4], raw[i * 4 + 1], raw[i * 4 + 2], raw[i * 4 + 3]]);
    }
    let have = |n: usize| len > n;

    // DWORD 1
    let d1 = d[0];
    let addr_support = bits(d1, 18, 17) as u8;
    if addr_support == 3 {
        return Err(Error::BadSfdp);
    }
    // DWORD 2: density
    let dens = d[1];
    let cap_bits: u64 = if dens & 0x8000_0000 != 0 {
        let n = dens & 0x7FFF_FFFF;
        if n >= 40 {
            return Err(Error::Unsupported);
        }
        1u64 << n
    } else {
        dens as u64 + 1
    };
    if cap_bits < 8 * 4096 || cap_bits % 8 != 0 {
        return Err(Error::BadSfdp);
    }
    let cap_bytes = cap_bits / 8;
    if cap_bytes > u32::MAX as u64 {
        return Err(Error::Unsupported);
    }
    let capacity = cap_bytes as u32;

    // multipliers and page size (DWORD 11), chip erase time
    let mut page_size = 256u32;
    let mut page_prog_max_us = DEFAULT_PAGE_US;
    let mut chip_erase_max_us = DEFAULT_CHIP_ERASE_US;
    if have(10) {
        let d11 = d[10];
        page_size = 1u32 << bits(d11, 7, 4);
        let mult10 = 2 * (bits(d11, 3, 0) as u64 + 1);
        let cnt = bits(d11, 12, 8) as u64 + 1;
        let unit = if bits(d11, 13, 13) == 1 { 64 } else { 8 };
        page_prog_max_us = page_prog_max_us.max(cnt * unit * mult10 * 2);
        let ccnt = bits(d11, 28, 24) as u64 + 1;
        let cu: u64 = match bits(d11, 30, 29) {
            0 => 16_000,
            1 => 256_000,
            2 => 4_000_000,
            _ => 64_000_000,
        };
        chip_erase_max_us = chip_erase_max_us.max(ccnt * cu * mult10 * 2);
    }
    if page_size == 0 || page_size > capacity || page_size > 1 << 15 {
        return Err(Error::BadSfdp);
    }

    // erase types
    let mut erase = [None; 4];
    let mut n_erase = 0;
    let d10 = if have(9) { d[9] } else { 0 };
    let mult_e = if have(9) { 2 * (bits(d10, 3, 0) as u64 + 1) } else { 2 };
    if have(8) {
        let pairs = [(d[7] & 0xFFFF, 0u32), (d[7] >> 16, 1), (d[8] & 0xFFFF, 2), (d[8] >> 16, 3)];
        for (v, idx) in pairs {
            let n = v & 0xFF;
            let op = (v >> 8) as u8;
            if n == 0 || n > 24 || op == 0 || op == 0xFF {
                continue;
            }
            let size = 1u32 << n;
            if size > capacity {
                continue;
            }
            let mut max_us = default_erase_us(size);
            if have(9) {
                let sh = 4 + 7 * idx;
                let cnt = bits(d10, sh + 4, sh) as u64 + 1;
                let unit = bits(d10, sh + 6, sh + 5);
                max_us = max_us.max(cnt * unit_us(unit) * mult_e * 2);
            }
            erase[n_erase] = Some(EraseType { size, opcode: op, max_us });
            n_erase += 1;
        }
    }
    if n_erase == 0 && bits(d1, 1, 0) == 1 && bits(d1, 15, 8) != 0 && bits(d1, 15, 8) != 0xFF {
        erase[0] = Some(EraseType { size: 4096, opcode: bits(d1, 15, 8) as u8, max_us: default_erase_us(4096) });
        n_erase = 1;
    }
    if n_erase == 0 {
        return Err(Error::BadSfdp);
    }
    // all erase sizes must divide the capacity and be multiples of the smallest, otherwise planning is unsafe
    let min = erase.iter().flatten().map(|e| e.size).min().unwrap_or(4096);
    for e in erase.iter_mut() {
        if let Some(t) = e {
            if t.size % min != 0 || capacity % t.size != 0 {
                *e = None;
            }
        }
    }

    // reads
    let dual112 = if bits(d1, 16, 16) == 1 { read_cmd(bits(d[3], 4, 0), bits(d[3], 7, 5), bits(d[3], 15, 8), 1, 2) } else { None };
    let dual122 = if bits(d1, 20, 20) == 1 { read_cmd(bits(d[3], 20, 16), bits(d[3], 23, 21), bits(d[3], 31, 24), 2, 2) } else { None };
    let quad144 = if bits(d1, 21, 21) == 1 { read_cmd(bits(d[2], 4, 0), bits(d[2], 7, 5), bits(d[2], 15, 8), 4, 4) } else { None };
    let quad114 = if bits(d1, 22, 22) == 1 { read_cmd(bits(d[2], 20, 16), bits(d[2], 23, 21), bits(d[2], 31, 24), 1, 4) } else { None };

    // suspend/resume
    let mut suspend = None;
    if have(12) && bits(d[11], 31, 31) == 0 {
        let v = d[12];
        let s = Suspend {
            prog_resume: bits(v, 7, 0) as u8,
            prog_suspend: bits(v, 15, 8) as u8,
            erase_resume: bits(v, 23, 16) as u8,
            erase_suspend: bits(v, 31, 24) as u8,
        };
        if s.erase_suspend != 0 && s.erase_suspend != 0xFF && s.erase_resume != 0 && s.erase_resume != 0xFF {
            suspend = Some(s);
        }
    }
    // deep power-down, polling method
    let mut deep_pd = None;
    let mut flag_status = false;
    if have(13) {
        let v = d[13];
        if bits(v, 31, 31) == 0 {
            let enter = bits(v, 30, 23) as u8;
            let exit = bits(v, 22, 15) as u8;
            if enter != 0 && enter != 0xFF && exit != 0 && exit != 0xFF {
                let unit_ns: u64 = [128, 1_000, 8_000, 64_000][bits(v, 14, 13) as usize];
                let cnt = bits(v, 12, 8) as u64 + 1;
                let us = (unit_ns * cnt).div_ceil(1000).max(1).min(100_000);
                deep_pd = Some(DeepPd { enter, exit, exit_delay_us: us as u32 });
            }
        }
        flag_status = bits(v, 3, 3) == 1;
    }
    // quad enable
    let qe = if have(14) {
        match bits(d[14], 22, 20) {
            0 => Qe::None,
            1 | 5 => Qe::Sr2Bit1Wrsr,
            2 => Qe::Sr1Bit6,
            4 => Qe::Sr2Bit1Cmd31,
            _ => Qe::Unsupported,
        }
    } else {
        Qe::Unsupported
    };
    // 4-byte address entry/exit
    let (mut enter4, mut exit4, mut exit4_wren) = (Enter4::None, false, false);
    if addr_support == 2 {
        enter4 = Enter4::Always;
    } else if have(15) {
        let en = bits(d[15], 31, 24);
        let ex = bits(d[15], 23, 14);
        if en & 1 != 0 {
            enter4 = Enter4::B7;
        } else if en & 2 != 0 {
            enter4 = Enter4::WrenB7;
        } else if en & 0x40 != 0 {
            enter4 = Enter4::Always;
        }
        if ex & 1 != 0 {
            exit4 = true;
        } else if ex & 2 != 0 {
            exit4 = true;
            exit4_wren = true;
        }
    }
    if erase.iter().all(|e| e.is_none()) {
        return Err(Error::BadSfdp);
    }
    Ok(Params {
        source: Source::Sfdp,
        capacity,
        page_size,
        addr_support,
        erase,
        dual112,
        dual122,
        quad114,
        quad144,
        qe,
        enter4,
        exit4_wren,
        exit4,
        suspend,
        deep_pd,
        protect: ProtectModel::GENERIC,
        flag_status,
        page_prog_max_us,
        chip_erase_max_us,
        quad_program: bits(d1, 22, 22) == 1,
    })
}
