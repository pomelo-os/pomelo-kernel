// SPDX-License-Identifier: GPL-2.0-only
//! CRC-32 (IEEE 802.3, reflected, polynomial 0xEDB88320), bitwise (no tables: small code, no .rodata cost).

/// ROM-style `crc32_le(crc, buf)` as used by ESP-IDF: the value is complemented on entry and exit, so
/// `crc32_le(0, data)` is the ordinary CRC-32 and `crc32_le(u32::MAX, data)` is what ESP-IDF uses for otadata.
pub fn crc32_le(crc: u32, data: &[u8]) -> u32 {
    !update(!crc, data)
}

/// Raw update step (no complement).
pub fn update(mut c: u32, data: &[u8]) -> u32 {
    for &b in data {
        c ^= b as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 { (c >> 1) ^ 0xEDB8_8320 } else { c >> 1 };
        }
    }
    c
}

/// Incremental CRC-32 (standard result).
#[derive(Clone, Copy)]
pub struct Crc32(u32);

impl Crc32 {
    pub const fn new() -> Self {
        Crc32(!0)
    }
    pub fn feed(&mut self, d: &[u8]) {
        self.0 = update(self.0, d);
    }
    pub fn finish(&self) -> u32 {
        !self.0
    }
}

impl Default for Crc32 {
    fn default() -> Self {
        Self::new()
    }
}
