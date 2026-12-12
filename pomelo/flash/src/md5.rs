// SPDX-License-Identifier: GPL-2.0-only
//! MD5 (RFC 1321).  Only used to compare against the digest the ESP ROM bootloader computes over flash; not a security check.
const S: [u32; 64] = [7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21];
pub struct Md5 { h: [u32; 4], buf: Vec<u8>, len: u64, k: [u32; 64] }
impl Md5 {
    pub fn new() -> Self {
        let mut k = [0u32; 64];
        for i in 0..64 { k[i] = ((i as f64 + 1.0).sin().abs() * 4294967296.0) as u32; }
        Md5 { h: [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476], buf: Vec::new(), len: 0, k }
    }
    fn block(&mut self, b: &[u8]) {
        let m: Vec<u32> = (0..16).map(|i| u32::from_le_bytes([b[4 * i], b[4 * i + 1], b[4 * i + 2], b[4 * i + 3]])).collect();
        let [mut a, mut bb, mut c, mut d] = self.h;
        for i in 0..64 {
            let (f, g) = match i / 16 { 0 => ((bb & c) | (!bb & d), i), 1 => ((d & bb) | (!d & c), (5 * i + 1) % 16), 2 => (bb ^ c ^ d, (3 * i + 5) % 16), _ => (c ^ (bb | !d), (7 * i) % 16) };
            let t = d; d = c; c = bb;
            bb = bb.wrapping_add(a.wrapping_add(f).wrapping_add(self.k[i]).wrapping_add(m[g]).rotate_left(S[i]));
            a = t;
        }
        self.h = [self.h[0].wrapping_add(a), self.h[1].wrapping_add(bb), self.h[2].wrapping_add(c), self.h[3].wrapping_add(d)];
    }
    pub fn update(&mut self, d: &[u8]) {
        self.len += d.len() as u64; self.buf.extend_from_slice(d);
        let n = self.buf.len() / 64 * 64;
        let blocks: Vec<u8> = self.buf.drain(..n).collect();
        for c in blocks.chunks(64) { self.block(c); }
    }
    pub fn finish(mut self) -> [u8; 16] {
        let bits = self.len.wrapping_mul(8);
        let mut pad = vec![0x80u8];
        while (self.buf.len() + pad.len()) % 64 != 56 { pad.push(0); }
        pad.extend_from_slice(&bits.to_le_bytes());
        let len = self.len; self.update(&pad); self.len = len;
        let mut o = [0u8; 16];
        for i in 0..4 { o[4 * i..4 * i + 4].copy_from_slice(&self.h[i].to_le_bytes()); }
        o
    }
}
pub fn md5(d: &[u8]) -> [u8; 16] { let mut m = Md5::new(); m.update(d); m.finish() }
#[cfg(test)]
mod tests {
    use super::*;
    use crate::sha256::hex;
    #[test] fn vectors() {
        assert_eq!(hex(&md5(b"")), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(hex(&md5(b"abc")), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(hex(&md5(b"12345678901234567890123456789012345678901234567890123456789012345678901234567890")), "57edf4a22be3c955ac49da2e2107b67a");
    }
}
