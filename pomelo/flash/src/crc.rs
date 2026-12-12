// SPDX-License-Identifier: GPL-2.0-only
//! CRC-32 (IEEE, reflected), CRC-64 (ECMA-182, reflected, as used by xz) and a buffered byte input with a byte counter.
use std::io::{self, Read};

pub fn bad(msg: &str) -> io::Error { io::Error::new(io::ErrorKind::InvalidData, msg.to_string()) }

fn table32() -> &'static [u32; 256] {
    static T: std::sync::OnceLock<[u32; 256]> = std::sync::OnceLock::new();
    T.get_or_init(|| { let mut t = [0u32; 256]; for i in 0..256u32 { let mut c = i; for _ in 0..8 { c = if c & 1 != 0 { 0xedb8_8320 ^ (c >> 1) } else { c >> 1 }; } t[i as usize] = c; } t })
}
fn table64() -> &'static [u64; 256] {
    static T: std::sync::OnceLock<[u64; 256]> = std::sync::OnceLock::new();
    T.get_or_init(|| { let mut t = [0u64; 256]; for i in 0..256u64 { let mut c = i; for _ in 0..8 { c = if c & 1 != 0 { 0xc96c_5795_d787_0f42 ^ (c >> 1) } else { c >> 1 }; } t[i as usize] = c; } t })
}
#[derive(Clone, Copy)] pub struct Crc32(u32);
impl Crc32 { pub fn new() -> Self { Crc32(!0) } pub fn update(&mut self, d: &[u8]) { let t = table32(); let mut c = self.0; for &b in d { c = t[((c ^ b as u32) & 0xff) as usize] ^ (c >> 8); } self.0 = c; } pub fn finish(self) -> u32 { !self.0 } }
#[derive(Clone, Copy)] pub struct Crc64(u64);
impl Crc64 { pub fn new() -> Self { Crc64(!0) } pub fn update(&mut self, d: &[u8]) { let t = table64(); let mut c = self.0; for &b in d { c = t[((c ^ b as u64) & 0xff) as usize] ^ (c >> 8); } self.0 = c; } pub fn finish(self) -> u64 { !self.0 } }

pub struct Input<R: Read> { r: R, buf: Vec<u8>, pos: usize, len: usize, pub count: u64 }
impl<R: Read> Input<R> {
    pub fn new(r: R) -> Self { Input { r, buf: vec![0; 1 << 16], pos: 0, len: 0, count: 0 } }
    fn fill(&mut self) -> io::Result<bool> { if self.pos < self.len { return Ok(true); } self.len = self.r.read(&mut self.buf)?; self.pos = 0; Ok(self.len > 0) }
    /// Next byte, `None` at end of input.
    pub fn byte(&mut self) -> io::Result<Option<u8>> { if !self.fill()? { return Ok(None); } let b = self.buf[self.pos]; self.pos += 1; self.count += 1; Ok(Some(b)) }
    pub fn need(&mut self) -> io::Result<u8> { self.byte()?.ok_or_else(|| bad("unexpected end of compressed data")) }
    pub fn exact(&mut self, out: &mut [u8]) -> io::Result<()> {
        let mut done = 0;
        while done < out.len() {
            if !self.fill()? { return Err(bad("unexpected end of compressed data")); }
            let k = (self.len - self.pos).min(out.len() - done);
            out[done..done + k].copy_from_slice(&self.buf[self.pos..self.pos + k]);
            self.pos += k; done += k; self.count += k as u64;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn crc_check_values() {
        let mut a = Crc32::new(); a.update(b"123456789"); assert_eq!(a.finish(), 0xcbf4_3926);
        let mut b = Crc64::new(); b.update(b"123456789"); assert_eq!(b.finish(), 0x995d_c9bb_df19_39fa);
    }
}
