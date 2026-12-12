// SPDX-License-Identifier: GPL-2.0-only
//! Streaming gzip (RFC 1952) / inflate (RFC 1951) reader.  Checks the CRC-32 and size of every member.
use crate::crc::{bad, Crc32, Input};
use std::io::{self, Read};

struct Huff { count: [u16; 16], symbol: Vec<u16> }
impl Huff {
    fn new(lengths: &[u8]) -> io::Result<Huff> {
        let mut count = [0u16; 16];
        for &l in lengths { count[l as usize] += 1; }
        let mut left = 1i32;
        for len in 1..16 { left <<= 1; left -= count[len] as i32; if left < 0 { return Err(bad("over-subscribed Huffman code")); } }
        let mut offs = [0u16; 16];
        for len in 1..15 { offs[len + 1] = offs[len] + count[len]; }
        let mut symbol = vec![0u16; lengths.len()];
        for (s, &l) in lengths.iter().enumerate() { if l != 0 { symbol[offs[l as usize] as usize] = s as u16; offs[l as usize] += 1; } }
        Ok(Huff { count, symbol })
    }
}

const LBASE: [u16; 29] = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
const LEXT: [u8; 29] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
const DBASE: [u16; 30] = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577];
const DEXT: [u8; 30] = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];

enum St { Header, Block, Stored(usize), Huff(Huff, Huff), Trailer, Done }

pub struct Gzip<R: Read> {
    inp: Input<R>, bits: u32, nbits: u32, st: St, last: bool,
    win: Vec<u8>, wpos: usize, out: Vec<u8>, opos: usize, counted: usize, crc: Crc32, size: u32,
}

impl<R: Read> Gzip<R> {
    pub fn new(r: R) -> Self {
        Gzip { inp: Input::new(r), bits: 0, nbits: 0, st: St::Header, last: false, win: vec![0; 32768], wpos: 0, out: Vec::new(), opos: 0, counted: 0, crc: Crc32::new(), size: 0 }
    }
    fn need(&mut self, n: u32) -> io::Result<u32> {
        while self.nbits < n { let b = self.inp.need()? as u32; self.bits |= b << self.nbits; self.nbits += 8; }
        let v = self.bits & ((1u32 << n) - 1);
        self.bits >>= n; self.nbits -= n;
        Ok(v)
    }
    fn align(&mut self) { self.bits = 0; self.nbits = 0; }
    fn emit(&mut self, b: u8) { self.win[self.wpos] = b; self.wpos = (self.wpos + 1) & 0x7fff; self.out.push(b); }
    fn decode(&mut self, h: &Huff) -> io::Result<usize> {
        let (mut code, mut first, mut index) = (0i32, 0i32, 0i32);
        for len in 1..16 {
            code |= self.need(1)? as i32;
            let count = h.count[len] as i32;
            if code - count < first { return Ok(h.symbol[(index + (code - first)) as usize] as usize); }
            index += count; first += count; first <<= 1; code <<= 1;
        }
        Err(bad("invalid Huffman code"))
    }
    fn header(&mut self) -> io::Result<bool> {
        let Some(m0) = self.inp.byte()? else { return Ok(false) };
        if m0 != 0x1f || self.inp.need()? != 0x8b { return Err(bad("not a gzip member")); }
        if self.inp.need()? != 8 { return Err(bad("unsupported gzip compression method")); }
        let flg = self.inp.need()?;
        let mut skip = [0u8; 6]; self.inp.exact(&mut skip)?; // mtime, xfl, os
        if flg & 4 != 0 { let l = self.inp.need()? as usize | (self.inp.need()? as usize) << 8; let mut v = vec![0; l]; self.inp.exact(&mut v)?; }
        for bit in [8u8, 16] { if flg & bit != 0 { while self.inp.need()? != 0 {} } }
        if flg & 2 != 0 { let mut v = [0u8; 2]; self.inp.exact(&mut v)?; }
        self.crc = Crc32::new(); self.size = 0; self.last = false; self.nbits = 0; self.bits = 0;
        Ok(true)
    }
    fn fill(&mut self) -> io::Result<()> {
        while self.out.len() < 32768 {
            match std::mem::replace(&mut self.st, St::Done) {
                St::Header => { if self.header()? { self.st = St::Block; } else { self.st = St::Done; return Ok(()); } }
                St::Block => {
                    if self.last { self.st = St::Trailer; continue; }
                    self.last = self.need(1)? == 1;
                    match self.need(2)? {
                        0 => {
                            self.align();
                            let mut h = [0u8; 4]; self.inp.exact(&mut h)?;
                            let len = u16::from_le_bytes([h[0], h[1]]); let nlen = u16::from_le_bytes([h[2], h[3]]);
                            if len != !nlen { return Err(bad("stored block length check failed")); }
                            self.st = St::Stored(len as usize);
                        }
                        1 => {
                            let mut l = [0u8; 288];
                            for (i, x) in l.iter_mut().enumerate() { *x = if i < 144 { 8 } else if i < 256 { 9 } else if i < 280 { 7 } else { 8 }; }
                            self.st = St::Huff(Huff::new(&l)?, Huff::new(&[5u8; 30])?);
                        }
                        2 => {
                            let nlen = self.need(5)? as usize + 257; let ndist = self.need(5)? as usize + 1; let ncode = self.need(4)? as usize + 4;
                            if nlen > 286 || ndist > 30 { return Err(bad("too many length or distance codes")); }
                            const ORDER: [usize; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];
                            let mut cl = [0u8; 19];
                            for &o in ORDER.iter().take(ncode) { cl[o] = self.need(3)? as u8; }
                            let ch = Huff::new(&cl)?;
                            let mut lens = vec![0u8; nlen + ndist];
                            let mut i = 0;
                            while i < nlen + ndist {
                                let s = self.decode(&ch)?;
                                if s < 16 { lens[i] = s as u8; i += 1; continue; }
                                let (prev, rep) = match s {
                                    16 => { if i == 0 { return Err(bad("repeat with no previous length")); } (lens[i - 1], 3 + self.need(2)? as usize) }
                                    17 => (0, 3 + self.need(3)? as usize),
                                    _ => (0, 11 + self.need(7)? as usize),
                                };
                                if i + rep > nlen + ndist { return Err(bad("too many code lengths")); }
                                for _ in 0..rep { lens[i] = prev; i += 1; }
                            }
                            if lens[256] == 0 { return Err(bad("no end-of-block code")); }
                            self.st = St::Huff(Huff::new(&lens[..nlen])?, Huff::new(&lens[nlen..])?);
                        }
                        _ => return Err(bad("invalid deflate block type")),
                    }
                }
                St::Stored(mut left) => {
                    while left > 0 && self.out.len() < 32768 { let b = self.inp.need()?; self.emit(b); left -= 1; }
                    self.st = if left > 0 { St::Stored(left) } else { St::Block };
                }
                St::Huff(lit, dist) => {
                    let mut ended = false;
                    while self.out.len() < 32768 {
                        let s = self.decode(&lit)?;
                        if s < 256 { self.emit(s as u8); }
                        else if s == 256 { ended = true; break; }
                        else {
                            let s = s - 257;
                            if s >= 29 { return Err(bad("invalid length code")); }
                            let len = LBASE[s] as usize + self.need(LEXT[s] as u32)? as usize;
                            let ds = self.decode(&dist)?;
                            if ds >= 30 { return Err(bad("invalid distance code")); }
                            let d = DBASE[ds] as usize + self.need(DEXT[ds] as u32)? as usize;
                            for _ in 0..len { let b = self.win[(self.wpos + 32768 - d) & 0x7fff]; self.emit(b); }
                        }
                    }
                    self.st = if ended { St::Block } else { St::Huff(lit, dist) };
                }
                St::Trailer => {
                    self.align();
                    let mut t = [0u8; 8]; self.inp.exact(&mut t)?;
                    // The CRC and size cover everything emitted so far; fold in what is still pending first.
                    self.crc_pending();
                    let want_crc = u32::from_le_bytes([t[0], t[1], t[2], t[3]]);
                    let want_size = u32::from_le_bytes([t[4], t[5], t[6], t[7]]);
                    if self.crc.finish() != want_crc { return Err(bad("gzip CRC-32 mismatch (corrupt image)")); }
                    if self.size != want_size { return Err(bad("gzip size mismatch (corrupt image)")); }
                    self.st = St::Header;
                }
                St::Done => return Ok(()),
            }
        }
        Ok(())
    }
    /// Folds the bytes in `out` that have not been counted yet into the CRC and size.
    fn crc_pending(&mut self) { let n = self.out.len(); let from = self.counted; if n > from { self.crc.update(&self.out[from..n]); self.size = self.size.wrapping_add((n - from) as u32); self.counted = n; } }
}

impl<R: Read> Read for Gzip<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            if self.opos < self.out.len() {
                let k = (self.out.len() - self.opos).min(buf.len());
                buf[..k].copy_from_slice(&self.out[self.opos..self.opos + k]);
                self.opos += k;
                return Ok(k);
            }
            if matches!(self.st, St::Done) { return Ok(0); }
            self.crc_pending();
            self.out.clear(); self.opos = 0; self.counted = 0;
            self.fill()?;
        }
    }
}
