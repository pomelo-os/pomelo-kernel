//! Bounded zlib / DEFLATE decoder (RFC 1950/1951) for compressed Btrfs extents.

use crate::error::{Error, Result};
use alloc::vec::Vec;

struct Bits<'a> {
    d: &'a [u8],
    pos: usize,
    bit: u32,
    cnt: u32,
}

impl Bits<'_> {
    fn need(&mut self, n: u32) -> Result<u32> {
        while self.cnt < n {
            let b = *self.d.get(self.pos).ok_or(Error::Corrupt)?;
            self.pos += 1;
            self.bit |= (b as u32) << self.cnt;
            self.cnt += 8;
        }
        let v = self.bit & ((1u32 << n) - 1);
        self.bit >>= n;
        self.cnt -= n;
        Ok(v)
    }
}

struct Huff {
    count: [u16; 16],
    symbol: [u16; 288],
}

impl Huff {
    fn new(lengths: &[u8]) -> Result<Huff> {
        let mut h = Huff { count: [0; 16], symbol: [0; 288] };
        for &l in lengths {
            h.count[l as usize] += 1;
        }
        let mut left: i32 = 1;
        for len in 1..16 {
            left = (left << 1) - h.count[len] as i32;
            if left < 0 {
                return Err(Error::Corrupt); // over-subscribed
            }
        }
        let mut offs = [0u16; 16];
        for len in 1..15 {
            offs[len + 1] = offs[len] + h.count[len];
        }
        for (s, &l) in lengths.iter().enumerate() {
            if l != 0 {
                h.symbol[offs[l as usize] as usize] = s as u16;
                offs[l as usize] += 1;
            }
        }
        Ok(h)
    }

    fn decode(&self, b: &mut Bits) -> Result<u16> {
        let (mut code, mut first, mut index) = (0i32, 0i32, 0i32);
        for len in 1..16 {
            code |= b.need(1)? as i32;
            let count = self.count[len] as i32;
            if code - count < first {
                return Ok(self.symbol[(index + (code - first)) as usize]);
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err(Error::Corrupt)
    }
}

const LBASE: [u16; 29] = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
const LEXT: [u8; 29] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
const DBASE: [u16; 30] = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577];
const DEXT: [u8; 30] = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];

fn codes(b: &mut Bits, out: &mut Vec<u8>, limit: usize, lit: &Huff, dist: &Huff) -> Result<()> {
    loop {
        let s = lit.decode(b)? as usize;
        if s < 256 {
            if out.len() >= limit {
                return Err(Error::TooBig);
            }
            out.push(s as u8);
        } else if s == 256 {
            return Ok(());
        } else {
            let s = s - 257;
            if s >= 29 {
                return Err(Error::Corrupt);
            }
            let len = LBASE[s] as usize + b.need(LEXT[s] as u32)? as usize;
            let d = dist.decode(b)? as usize;
            if d >= 30 {
                return Err(Error::Corrupt);
            }
            let dist = DBASE[d] as usize + b.need(DEXT[d] as u32)? as usize;
            if dist > out.len() || out.len() + len > limit {
                return Err(Error::Corrupt);
            }
            for _ in 0..len {
                let c = out[out.len() - dist];
                out.push(c);
            }
        }
    }
}

/// Decompress a zlib stream (header skipped, Adler-32 not checked: the tree block checksum
/// already covers the metadata, and data checksums are not verified by this reader).
/// Output beyond `limit` bytes is an error.
pub fn zlib_decompress(data: &[u8], limit: usize) -> Result<Vec<u8>> {
    if data.len() < 2 || data[0] & 0x0f != 8 || (((data[0] as u32) << 8) | data[1] as u32) % 31 != 0 || data[1] & 0x20 != 0 {
        return Err(Error::Corrupt);
    }
    let mut b = Bits { d: &data[2..], pos: 0, bit: 0, cnt: 0 };
    let mut out = Vec::new();
    loop {
        let last = b.need(1)?;
        match b.need(2)? {
            0 => {
                b.bit = 0;
                b.cnt = 0;
                let p = b.pos;
                let h = b.d.get(p..p + 4).ok_or(Error::Corrupt)?;
                let len = u16::from_le_bytes([h[0], h[1]]) as usize;
                if len != (!u16::from_le_bytes([h[2], h[3]])) as usize {
                    return Err(Error::Corrupt);
                }
                let src = b.d.get(p + 4..p + 4 + len).ok_or(Error::Corrupt)?;
                if out.len() + len > limit {
                    return Err(Error::TooBig);
                }
                out.extend_from_slice(src);
                b.pos = p + 4 + len;
            }
            1 => {
                let mut l = [0u8; 288];
                for (i, v) in l.iter_mut().enumerate() {
                    *v = if i < 144 { 8 } else if i < 256 { 9 } else if i < 280 { 7 } else { 8 };
                }
                codes(&mut b, &mut out, limit, &Huff::new(&l)?, &Huff::new(&[5u8; 30])?)?;
            }
            2 => {
                let nlen = b.need(5)? as usize + 257;
                let ndist = b.need(5)? as usize + 1;
                let ncode = b.need(4)? as usize + 4;
                if nlen > 286 || ndist > 30 {
                    return Err(Error::Corrupt);
                }
                const ORDER: [usize; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];
                let mut cl = [0u8; 19];
                for &o in ORDER.iter().take(ncode) {
                    cl[o] = b.need(3)? as u8;
                }
                let ch = Huff::new(&cl)?;
                let mut lens = [0u8; 320];
                let mut i = 0;
                while i < nlen + ndist {
                    let s = ch.decode(&mut b)?;
                    if s < 16 {
                        lens[i] = s as u8;
                        i += 1;
                    } else {
                        let (v, rep) = match s {
                            16 => (*lens.get(i.wrapping_sub(1)).ok_or(Error::Corrupt)?, 3 + b.need(2)? as usize),
                            17 => (0, 3 + b.need(3)? as usize),
                            _ => (0, 11 + b.need(7)? as usize),
                        };
                        if i + rep > nlen + ndist {
                            return Err(Error::Corrupt);
                        }
                        for _ in 0..rep {
                            lens[i] = v;
                            i += 1;
                        }
                    }
                }
                codes(&mut b, &mut out, limit, &Huff::new(&lens[..nlen])?, &Huff::new(&lens[nlen..nlen + ndist])?)?;
            }
            _ => return Err(Error::Corrupt),
        }
        if last == 1 {
            return Ok(out);
        }
    }
}
