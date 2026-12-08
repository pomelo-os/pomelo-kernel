// SPDX-License-Identifier: GPL-2.0-only
//! CRC-32 (IEEE, same value as `nor_core::crc::crc32_le(0, ..)`), nibble table: 2 steps per byte instead of 8.
const T: [u32; 16] = {
    let mut t = [0u32; 16];
    let mut i = 0;
    while i < 16 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 4 {
            c = if c & 1 != 0 { (c >> 1) ^ 0xEDB8_8320 } else { c >> 1 };
            k += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
};
pub fn update(mut c: u32, data: &[u8]) -> u32 {
    for &b in data {
        c ^= b as u32;
        c = (c >> 4) ^ T[(c & 15) as usize];
        c = (c >> 4) ^ T[(c & 15) as usize];
    }
    c
}
pub fn crc32(data: &[u8]) -> u32 {
    !update(!0, data)
}
/// CRC-16/CCITT (XMODEM, poly 0x1021, init 0) as used for SD data blocks.
pub fn crc16(data: &[u8]) -> u16 {
    let mut c: u16 = 0;
    for &b in data {
        c ^= (b as u16) << 8;
        for _ in 0..8 {
            c = if c & 0x8000 != 0 { (c << 1) ^ 0x1021 } else { c << 1 };
        }
    }
    c
}
/// CRC-7 (poly 0x09) of an SD command frame's first 5 bytes, already shifted: returns `crc << 1 | 1`.
pub fn crc7_frame(data: &[u8]) -> u8 {
    let mut c: u8 = 0;
    for &b in data {
        for i in (0..8).rev() {
            let bit = (b >> i) & 1;
            let fb = ((c >> 6) & 1) ^ bit;
            c = (c << 1) & 0x7F;
            if fb != 0 {
                c ^= 0x09;
            }
        }
    }
    c << 1 | 1
}
