// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Bit-field extraction from the register layouts of the SD specification.

use crate::types::Resp;

/// Bits `hi..=lo` (specification numbering, 127..8 valid, width <= 32) of a CSD / CID in the SDHCI `RESPONSE` layout.
/// Out-of-range arguments give 0.
pub fn resp_bits(r: &Resp, hi: u32, lo: u32) -> u32 {
    if hi > 127 || lo < 8 || lo > hi || hi - lo >= 32 {
        return 0;
    }
    let (hi, lo) = (hi - 8, lo - 8);
    let mut v = 0u64;
    for b in (lo..=hi).rev() {
        v = v << 1 | (r[(b / 32) as usize] >> (b % 32) & 1) as u64;
    }
    v as u32
}

/// Bits `hi..=lo` of a big-endian data block of `data.len() * 8` bits where bit (len*8 - 1) is the MSB of byte 0 (SCR,
/// SD status, switch-function status).  Width <= 32; out-of-range arguments give 0.
pub fn be_bits(data: &[u8], hi: u32, lo: u32) -> u32 {
    let total = data.len() as u32 * 8;
    if hi >= total || lo > hi || hi - lo >= 32 {
        return 0;
    }
    let mut v = 0u64;
    for b in (lo..=hi).rev() {
        let idx = (total - 1 - b) as usize;
        v = v << 1 | (data[idx / 8] >> (7 - idx % 8) & 1) as u64;
    }
    v as u32
}

/// Set bits `hi..=lo` of a response (inverse of [`resp_bits`]): used by the test models.
pub fn set_resp_bits(r: &mut Resp, hi: u32, lo: u32, v: u32) {
    if hi > 127 || lo < 8 || lo > hi || hi - lo >= 32 {
        return;
    }
    for b in lo..=hi {
        let (w, s) = (((b - 8) / 32) as usize, (b - 8) % 32);
        r[w] = r[w] & !(1 << s) | (v >> (b - lo) & 1) << s;
    }
}
