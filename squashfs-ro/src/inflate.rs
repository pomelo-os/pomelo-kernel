// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Bounded zlib / DEFLATE decoder (RFC 1950 / 1951) with a 10-bit lookup table in front of the canonical decoder.
//! Written from the RFCs.  Output beyond the caller's limit is an error; the Adler-32 is not checked.

use crate::error::{Error, Result};
use alloc::vec::Vec;

const FAST: u32 = 10;

struct Bits<'a> {
    d: &'a [u8],
    pos: usize,
    acc: u64,
    n: u32,
    /// zero bytes appended after the end of input (reading into them is an error)
    pad: u32,
}

impl Bits<'_> {
    #[inline]
    fn refill(&mut self) {
        if self.pos + 8 <= self.d.len() {
            let mut a = [0u8; 8];
            a.copy_from_slice(&self.d[self.pos..self.pos + 8]);
            self.acc |= u64::from_le_bytes(a) << self.n;
            let take = (63 - self.n) >> 3;
            self.pos += take as usize;
            self.n += take * 8;
        } else {
            while self.n <= 56 {
                match self.d.get(self.pos) {
                    Some(&b) => {
                        self.acc |= (b as u64) << self.n;
                        self.pos += 1;
                    }
                    None => {
                        if self.pad >= 16 {
                            break;
                        }
                        self.pad += 1;
                    }
                }
                self.n += 8;
            }
        }
    }
    /// consumed more bits than the input had
    #[inline]
    fn over(&self) -> bool {
        self.pad * 8 > self.n
    }
    #[inline]
    fn need(&mut self, k: u32) -> Result<u32> {
        if self.n < k {
            self.refill();
        }
        let v = (self.acc & ((1u64 << k) - 1)) as u32;
        self.acc >>= k;
        self.n = self.n.saturating_sub(k);
        if self.over() { Err(Error::Corrupt) } else { Ok(v) }
    }
}

struct Huff {
    count: [u16; 16],
    symbol: [u16; 288],
    /// sym | len << 9, 0 = longer than FAST bits
    fast: [u16; 1 << FAST],
}

impl Huff {
    fn new(lengths: &[u8]) -> Result<Huff> {
        let mut h = Huff { count: [0; 16], symbol: [0; 288], fast: [0; 1 << FAST] };
        for &l in lengths {
            h.count[l as usize] += 1;
        }
        h.count[0] = 0;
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
        let mut next_code = [0u32; 16];
        let mut code = 0u32;
        for len in 1..16 {
            code = (code + h.count[len - 1] as u32) << 1;
            next_code[len] = code;
        }
        for (s, &l) in lengths.iter().enumerate() {
            if l == 0 {
                continue;
            }
            h.symbol[offs[l as usize] as usize] = s as u16;
            offs[l as usize] += 1;
            let c = next_code[l as usize];
            next_code[l as usize] += 1;
            if l as u32 <= FAST {
                let rev = (c.reverse_bits() >> (32 - l as u32)) as usize;
                let mut i = rev;
                while i < 1 << FAST {
                    h.fast[i] = s as u16 | (l as u16) << 9;
                    i += 1 << l;
                }
            }
        }
        Ok(h)
    }

    #[inline]
    fn decode(&self, b: &mut Bits) -> Result<u16> {
        if b.n < 15 {
            b.refill();
        }
        let e = self.fast[(b.acc & ((1 << FAST) - 1)) as usize];
        if e != 0 {
            let l = (e >> 9) as u32;
            b.acc >>= l;
            b.n = b.n.saturating_sub(l);
            return if b.over() { Err(Error::Corrupt) } else { Ok(e & 0x1ff) };
        }
        // canonical bit-by-bit walk
        let (mut code, mut first, mut index) = (0i32, 0i32, 0i32);
        for len in 1..16 {
            code |= ((b.acc >> (len - 1)) & 1) as i32;
            let count = self.count[len] as i32;
            if code - count < first {
                b.acc >>= len;
                b.n = b.n.saturating_sub(len as u32);
                if b.over() {
                    return Err(Error::Corrupt);
                }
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
            let start = out.len() - dist;
            if dist >= len {
                out.extend_from_within(start..start + len);
            } else {
                for i in 0..len {
                    let c = out[start + i];
                    out.push(c);
                }
            }
        }
    }
}

/// Decompress a zlib stream into `out` (which must have its capacity reserved by the caller; nothing here allocates
/// for the output).  More than `limit` bytes of output is an error.
pub fn zlib_decompress(data: &[u8], limit: usize, out: &mut Vec<u8>) -> Result<()> {
    if data.len() < 2 || data[0] & 0x0f != 8 || (((data[0] as u32) << 8) | data[1] as u32) % 31 != 0 || data[1] & 0x20 != 0 {
        return Err(Error::Corrupt);
    }
    let mut b = Bits { d: &data[2..], pos: 0, acc: 0, n: 0, pad: 0 };
    loop {
        let last = b.need(1)?;
        match b.need(2)? {
            0 => {
                // drop the bits up to the byte boundary, then give back whole bytes still in the accumulator
                let drop = b.n % 8;
                b.acc >>= drop;
                b.n -= drop;
                let mut h = [0u8; 4];
                for x in h.iter_mut() {
                    *x = b.need(8)? as u8;
                }
                let len = u16::from_le_bytes([h[0], h[1]]) as usize;
                if len != (!u16::from_le_bytes([h[2], h[3]])) as usize {
                    return Err(Error::Corrupt);
                }
                if out.len() + len > limit {
                    return Err(Error::TooBig);
                }
                // bytes still buffered come first, the rest straight from the input
                let mut left = len;
                while left > 0 && b.n >= 8 {
                    out.push(b.need(8)? as u8);
                    left -= 1;
                }
                if left > 0 {
                    let src = b.d.get(b.pos..b.pos + left).ok_or(Error::Corrupt)?;
                    out.extend_from_slice(src);
                    b.pos += left;
                    b.acc = 0;
                    b.n = 0;
                }
            }
            1 => {
                let mut l = [0u8; 288];
                for (i, v) in l.iter_mut().enumerate() {
                    *v = if i < 144 { 8 } else if i < 256 { 9 } else if i < 280 { 7 } else { 8 };
                }
                codes(&mut b, out, limit, &Huff::new(&l)?, &Huff::new(&[5u8; 30])?)?;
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
                codes(&mut b, out, limit, &Huff::new(&lens[..nlen])?, &Huff::new(&lens[nlen..nlen + ndist])?)?;
            }
            _ => return Err(Error::Corrupt),
        }
        if last == 1 {
            return Ok(());
        }
    }
}
