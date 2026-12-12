// SPDX-License-Identifier: GPL-2.0-only
//! Streaming .xz reader: xz container + LZMA2 + LZMA, single filter.  Checks CRC32, CRC64 or SHA-256 of every block.
use crate::crc::{bad, Crc32, Crc64, Input};
use crate::sha256::Sha256;
use std::io::{self, Read};

struct Rc<'a> { d: &'a [u8], p: usize, range: u32, code: u32, over: bool }
impl<'a> Rc<'a> {
    fn new(d: &'a [u8]) -> io::Result<Rc<'a>> {
        if d.len() < 5 || d[0] != 0 { return Err(bad("bad LZMA range coder start")); }
        Ok(Rc { d, p: 5, range: 0xffff_ffff, code: u32::from_be_bytes([d[1], d[2], d[3], d[4]]), over: false })
    }
    #[inline] fn norm(&mut self) {
        if self.range < (1 << 24) {
            self.range <<= 8;
            let b = if self.p < self.d.len() { let b = self.d[self.p]; self.p += 1; b } else { self.over = true; 0 };
            self.code = (self.code << 8) | b as u32;
        }
    }
    #[inline] fn bit(&mut self, p: &mut u16) -> u32 {
        self.norm();
        let bound = (self.range >> 11) * (*p as u32);
        if self.code < bound { self.range = bound; *p += (2048 - *p) >> 5; 0 }
        else { self.range -= bound; self.code -= bound; *p -= *p >> 5; 1 }
    }
    fn direct(&mut self, n: u32) -> u32 {
        let mut r = 0u32;
        for _ in 0..n {
            self.norm();
            self.range >>= 1;
            self.code = self.code.wrapping_sub(self.range);
            let t = 0u32.wrapping_sub(self.code >> 31);
            self.code = self.code.wrapping_add(self.range & t);
            r = (r << 1).wrapping_add(t.wrapping_add(1));
        }
        r
    }
    fn tree(&mut self, probs: &mut [u16], bits: u32) -> u32 { let mut m = 1u32; for _ in 0..bits { m = (m << 1) + self.bit(&mut probs[m as usize]); } m - (1 << bits) }
    fn rtree(&mut self, probs: &mut [u16], base: isize, bits: u32) -> u32 {
        let (mut m, mut s) = (1u32, 0u32);
        for i in 0..bits { let b = self.bit(&mut probs[(base + m as isize) as usize]); m = (m << 1) + b; s |= b << i; }
        s
    }
}

struct LenDec { choice: u16, choice2: u16, low: [[u16; 8]; 16], mid: [[u16; 8]; 16], high: [u16; 256] }
impl LenDec {
    fn new() -> Self { LenDec { choice: 1024, choice2: 1024, low: [[1024; 8]; 16], mid: [[1024; 8]; 16], high: [1024; 256] } }
    fn decode(&mut self, rc: &mut Rc, ps: usize) -> usize {
        if rc.bit(&mut self.choice) == 0 { 2 + rc.tree(&mut self.low[ps], 3) as usize }
        else if rc.bit(&mut self.choice2) == 0 { 10 + rc.tree(&mut self.mid[ps], 3) as usize }
        else { 18 + rc.tree(&mut self.high, 8) as usize }
    }
}

struct Lzma {
    lc: u32, lp: u32, pb: u32, have_props: bool,
    state: usize, rep: [u32; 4],
    is_match: [[u16; 16]; 12], is_rep: [u16; 12], is_rep0: [u16; 12], is_rep1: [u16; 12], is_rep2: [u16; 12], is_rep0_long: [[u16; 16]; 12],
    slot: [[u16; 64]; 4], spec: [u16; 115], align: [u16; 16], mlen: LenDec, rlen: LenDec, lit: Vec<u16>,
    win: Vec<u8>, wpos: usize, filled: u64, // filled = bytes since the last dictionary reset (saturates at win.len() for validity checks)
    pos: u64, // position since the last dictionary reset, for pos_state / literal state
}

impl Lzma {
    fn new(dict: usize) -> Self {
        Lzma { lc: 0, lp: 0, pb: 0, have_props: false, state: 0, rep: [0; 4],
            is_match: [[1024; 16]; 12], is_rep: [1024; 12], is_rep0: [1024; 12], is_rep1: [1024; 12], is_rep2: [1024; 12], is_rep0_long: [[1024; 16]; 12],
            slot: [[1024; 64]; 4], spec: [1024; 115], align: [1024; 16], mlen: LenDec::new(), rlen: LenDec::new(), lit: Vec::new(),
            win: vec![0; dict.max(4096)], wpos: 0, filled: 0, pos: 0 }
    }
    fn reset_state(&mut self) {
        self.state = 0; self.rep = [0; 4];
        for r in self.is_match.iter_mut() { r.fill(1024); }
        for r in self.is_rep0_long.iter_mut() { r.fill(1024); }
        self.is_rep.fill(1024); self.is_rep0.fill(1024); self.is_rep1.fill(1024); self.is_rep2.fill(1024);
        for r in self.slot.iter_mut() { r.fill(1024); }
        self.spec.fill(1024); self.align.fill(1024); self.mlen = LenDec::new(); self.rlen = LenDec::new();
        self.lit.clear(); self.lit.resize(0x300 << (self.lc + self.lp), 1024);
    }
    fn set_props(&mut self, b: u8) -> io::Result<()> {
        let mut d = b as u32; if d >= 225 { return Err(bad("bad LZMA properties")); }
        self.pb = d / 45; d %= 45; self.lp = d / 9; self.lc = d % 9;
        if self.lc + self.lp > 4 { return Err(bad("unsupported lc+lp in LZMA2")); }
        self.have_props = true; Ok(())
    }
    fn dict_reset(&mut self) { self.wpos = 0; self.filled = 0; self.pos = 0; }
    #[inline] fn put(&mut self, b: u8, out: &mut Vec<u8>) { self.win[self.wpos] = b; self.wpos += 1; if self.wpos == self.win.len() { self.wpos = 0; } self.filled += 1; self.pos += 1; out.push(b); }
    #[inline] fn back(&self, dist: usize) -> u8 { let n = self.win.len(); self.win[(self.wpos + n - dist) % n] }

    /// Decodes one LZMA chunk: exactly `want` output bytes from `data`.
    fn chunk(&mut self, data: &[u8], want: usize, out: &mut Vec<u8>) -> io::Result<()> {
        let mut rc = Rc::new(data)?;
        let pbmask = (1usize << self.pb) - 1; let lpmask = (1usize << self.lp) - 1;
        let end = out.len() + want;
        while out.len() < end {
            if rc.over { return Err(bad("LZMA data truncated")); }
            let ps = (self.pos as usize) & pbmask;
            let st = self.state;
            if rc.bit(&mut self.is_match[st][ps]) == 0 {
                let prev = if self.filled > 0 { self.back(1) } else { 0 };
                let ls = (((self.pos as usize) & lpmask) << self.lc) + ((prev as usize) >> (8 - self.lc));
                let base = 0x300 * ls;
                let mut sym = 1usize;
                if st >= 7 {
                    let mut mb = self.back(self.rep[0] as usize + 1) as usize;
                    let mut off = 0x100usize;
                    while sym < 0x100 {
                        mb <<= 1; let mbit = mb & off;
                        let b = rc.bit(&mut self.lit[base + off + mbit + sym]) as usize;
                        sym = (sym << 1) + b;
                        if b == 1 { off &= mbit } else { off &= !mbit }
                    }
                } else { while sym < 0x100 { sym = (sym << 1) + rc.bit(&mut self.lit[base + sym]) as usize; } }
                self.put(sym as u8, out);
                self.state = if st < 4 { 0 } else if st < 10 { st - 3 } else { st - 6 };
                continue;
            }
            let len;
            if rc.bit(&mut self.is_rep[st]) == 0 {
                self.rep = [0, self.rep[0], self.rep[1], self.rep[2]];
                len = self.mlen.decode(&mut rc, ps);
                self.state = if st < 7 { 7 } else { 10 };
                let ds = (len - 2).min(3);
                let slot = rc.tree(&mut self.slot[ds], 6);
                if slot < 4 { self.rep[0] = slot; }
                else {
                    let limit = (slot >> 1) - 1;
                    let mut d = (2 | (slot & 1)) << limit;
                    if slot < 14 { d += rc.rtree(&mut self.spec, d as isize - slot as isize - 1, limit); }
                    else { d += rc.direct(limit - 4) << 4; d += rc.rtree(&mut self.align, 0, 4); }
                    self.rep[0] = d;
                    if d == 0xffff_ffff { return Err(bad("unexpected end marker in LZMA2 chunk")); }
                }
            } else {
                if self.filled == 0 { return Err(bad("repeat match with empty dictionary")); }
                if rc.bit(&mut self.is_rep0[st]) == 0 {
                    if rc.bit(&mut self.is_rep0_long[st][ps]) == 0 {
                        self.state = if st < 7 { 9 } else { 11 };
                        let b = self.back(self.rep[0] as usize + 1);
                        self.put(b, out);
                        continue;
                    }
                } else {
                    let d;
                    if rc.bit(&mut self.is_rep1[st]) == 0 { d = self.rep[1]; }
                    else {
                        if rc.bit(&mut self.is_rep2[st]) == 0 { d = self.rep[2]; } else { d = self.rep[3]; self.rep[3] = self.rep[2]; }
                        self.rep[2] = self.rep[1];
                    }
                    self.rep[1] = self.rep[0]; self.rep[0] = d;
                }
                len = self.rlen.decode(&mut rc, ps);
                self.state = if st < 7 { 8 } else { 11 };
            }
            let dist = self.rep[0] as usize + 1;
            if dist as u64 > self.filled.min(self.win.len() as u64) { return Err(bad("LZMA match distance beyond the dictionary")); }
            if out.len() + len > end { return Err(bad("LZMA match runs past the chunk")); }
            for _ in 0..len { let b = self.back(dist); self.put(b, out); }
        }
        // A well-formed chunk ends with the range coder fully drained: code == 0 and every compressed byte consumed.
        rc.norm();
        if rc.over || rc.code != 0 || rc.p != data.len() { return Err(bad("LZMA chunk is not cleanly terminated (corrupt image)")); }
        Ok(())
    }
}

enum Chk { None, C32(Crc32), C64(Crc64), S256(Sha256) }
impl Chk {
    fn new(kind: u8) -> io::Result<Chk> { Ok(match kind { 0 => Chk::None, 1 => Chk::C32(Crc32::new()), 4 => Chk::C64(Crc64::new()), 10 => Chk::S256(Sha256::new()), _ => return Err(bad("unsupported xz check type")) }) }
    fn update(&mut self, d: &[u8]) { match self { Chk::None => {} Chk::C32(c) => c.update(d), Chk::C64(c) => c.update(d), Chk::S256(c) => c.update(d) } }
    fn size(kind: u8) -> usize { match kind { 0 => 0, 1 => 4, 4 => 8, _ => 32 } }
    fn finish(self) -> Vec<u8> { match self { Chk::None => vec![], Chk::C32(c) => c.finish().to_le_bytes().to_vec(), Chk::C64(c) => c.finish().to_le_bytes().to_vec(), Chk::S256(c) => c.finish().to_vec() } }
}

enum St { Stream, Block, Done }

pub struct Xz<R: Read> {
    inp: Input<R>, st: St, check: u8, lz: Option<Lzma>, chk: Option<Chk>, block_start: u64, block_unc: u64, total_unc: u64, records: Vec<(u64, u64)>,
    out: Vec<u8>, opos: usize, counted: usize, in_block: bool,
}

fn varint<R: Read>(i: &mut Input<R>) -> io::Result<u64> {
    let (mut v, mut sh) = (0u64, 0);
    loop { let b = i.need()?; v |= ((b & 0x7f) as u64) << sh; if b & 0x80 == 0 { return Ok(v); } sh += 7; if sh > 56 { return Err(bad("xz varint too long")); } }
}
fn varint_slice(d: &[u8], p: &mut usize) -> io::Result<u64> {
    let (mut v, mut sh) = (0u64, 0);
    loop { let b = *d.get(*p).ok_or_else(|| bad("xz block header truncated"))?; *p += 1; v |= ((b & 0x7f) as u64) << sh; if b & 0x80 == 0 { return Ok(v); } sh += 7; if sh > 56 { return Err(bad("xz varint too long")); } }
}

impl<R: Read> Xz<R> {
    pub fn new(r: R) -> Self { Xz { inp: Input::new(r), st: St::Stream, check: 0, lz: None, chk: None, block_start: 0, block_unc: 0, total_unc: 0, records: Vec::new(), out: Vec::new(), opos: 0, counted: 0, in_block: false } }

    fn stream_header(&mut self) -> io::Result<bool> {
        // Stream padding (zero bytes, multiple of 4) may separate concatenated streams.
        let mut h = [0u8; 12];
        let Some(first) = self.inp.byte()? else { return Ok(false) };
        let mut b = first;
        let mut zeros = 0u64;
        while b == 0 { zeros += 1; match self.inp.byte()? { Some(x) => b = x, None => { if zeros % 4 == 0 { return Ok(false); } return Err(bad("bad xz stream padding")); } } }
        if zeros % 4 != 0 { return Err(bad("bad xz stream padding")); }
        h[0] = b; self.inp.exact(&mut h[1..])?;
        if h[..6] != [0xfd, b'7', b'z', b'X', b'Z', 0] { return Err(bad("not an xz stream")); }
        let mut c = Crc32::new(); c.update(&h[6..8]);
        if c.finish() != u32::from_le_bytes([h[8], h[9], h[10], h[11]]) { return Err(bad("xz stream header CRC mismatch")); }
        if h[6] != 0 || h[7] & 0xf0 != 0 { return Err(bad("unsupported xz stream flags")); }
        self.check = h[7] & 0x0f; Chk::new(self.check)?;
        self.records.clear(); self.total_unc = 0;
        Ok(true)
    }

    fn block_header(&mut self, first: u8) -> io::Result<()> {
        let hs = (first as usize + 1) * 4;
        let mut h = vec![0u8; hs]; h[0] = first; self.inp.exact(&mut h[1..])?;
        let mut c = Crc32::new(); c.update(&h[..hs - 4]);
        if c.finish() != u32::from_le_bytes([h[hs - 4], h[hs - 3], h[hs - 2], h[hs - 1]]) { return Err(bad("xz block header CRC mismatch")); }
        let flags = h[1]; let mut p = 2;
        if flags & 3 != 0 { return Err(bad("xz: only a single LZMA2 filter is supported")); }
        if flags & 0x3c != 0 { return Err(bad("unsupported xz block flags")); }
        if flags & 0x40 != 0 { varint_slice(&h[..hs - 4], &mut p)?; }
        if flags & 0x80 != 0 { varint_slice(&h[..hs - 4], &mut p)?; }
        if varint_slice(&h[..hs - 4], &mut p)? != 0x21 { return Err(bad("xz: filter is not LZMA2 (BCJ and delta filters are not supported)")); }
        if varint_slice(&h[..hs - 4], &mut p)? != 1 { return Err(bad("bad LZMA2 filter properties")); }
        let d = *h.get(p).ok_or_else(|| bad("xz block header truncated"))?;
        if d > 40 { return Err(bad("bad LZMA2 dictionary size")); }
        let dict: u64 = if d == 40 { 0xffff_ffff } else { (2 | (d as u64 & 1)) << (d / 2 + 11) };
        if dict > (1 << 30) { return Err(bad("xz dictionary larger than 1 GiB is not supported")); }
        self.lz = Some(Lzma::new(dict as usize));
        self.chk = Some(Chk::new(self.check)?);
        self.block_start = self.inp.count - hs as u64; self.block_unc = 0; self.in_block = true;
        Ok(())
    }

    fn lzma2_chunk(&mut self) -> io::Result<bool> {
        let ctl = self.inp.need()?;
        if ctl == 0 { return Ok(false); }
        let lz = self.lz.as_mut().unwrap();
        let before = self.out.len();
        if ctl < 0x80 {
            if ctl > 2 { return Err(bad("bad LZMA2 control byte")); }
            let n = (self.inp.need()? as usize) << 8 | self.inp.need()? as usize; let n = n + 1;
            if ctl == 1 { lz.dict_reset(); }
            let mut buf = vec![0u8; n]; self.inp.exact(&mut buf)?;
            for b in buf { lz.put(b, &mut self.out); }
        } else {
            let usize_ = (((ctl & 0x1f) as usize) << 16 | (self.inp.need()? as usize) << 8 | self.inp.need()? as usize) + 1;
            let csize = ((self.inp.need()? as usize) << 8 | self.inp.need()? as usize) + 1;
            let mode = (ctl >> 5) & 3;
            if mode == 3 { lz.dict_reset(); }
            if mode >= 2 { let p = self.inp.need()?; lz.set_props(p)?; }
            if !lz.have_props { return Err(bad("LZMA chunk without properties")); }
            if mode >= 1 { lz.reset_state(); }
            let mut buf = vec![0u8; csize]; self.inp.exact(&mut buf)?;
            lz.chunk(&buf, usize_, &mut self.out)?;
        }
        let new = &self.out[before..];
        self.block_unc += new.len() as u64;
        self.chk.as_mut().unwrap().update(new);
        Ok(true)
    }

    fn finish_block(&mut self) -> io::Result<()> {
        // Block padding to a multiple of 4 (counted from the block header start), then the check.
        // Unpadded size = block header + compressed data + check (no padding), as recorded in the index.
        let unpadded = self.inp.count - self.block_start + Chk::size(self.check) as u64;
        while (self.inp.count - self.block_start) % 4 != 0 { if self.inp.need()? != 0 { return Err(bad("nonzero xz block padding")); } }
        let mut got = vec![0u8; Chk::size(self.check)]; self.inp.exact(&mut got)?;
        let want = self.chk.take().unwrap().finish();
        if got != want { return Err(bad("xz integrity check failed (corrupt image)")); }
        self.records.push((unpadded, self.block_unc)); self.total_unc += self.block_unc;
        self.in_block = false; self.lz = None;
        Ok(())
    }

    fn index_and_footer(&mut self) -> io::Result<()> {
        let start = self.inp.count - 1; // the 0x00 index indicator was already consumed
        let n = varint(&mut self.inp)? as usize;
        if n != self.records.len() { return Err(bad("xz index record count mismatch")); }
        let mut c = Crc32::new(); c.update(&[0]);
        // Recompute the index bytes for the CRC from the parsed records.
        let mut enc = Vec::new();
        let put = |v: u64, e: &mut Vec<u8>| { let mut v = v; loop { let b = (v & 0x7f) as u8; v >>= 7; if v == 0 { e.push(b); break; } e.push(b | 0x80); } };
        put(n as u64, &mut enc);
        for &(u, d) in &self.records.clone() { let (a, b) = (varint(&mut self.inp)?, varint(&mut self.inp)?); if a != u || b != d { return Err(bad("xz index does not match the blocks")); } put(a, &mut enc); put(b, &mut enc); }
        while (self.inp.count - start) % 4 != 0 { if self.inp.need()? != 0 { return Err(bad("nonzero xz index padding")); } enc.push(0); }
        c.update(&enc);
        let mut crc = [0u8; 4]; self.inp.exact(&mut crc)?;
        if u32::from_le_bytes(crc) != c.finish() { return Err(bad("xz index CRC mismatch")); }
        let mut f = [0u8; 12]; self.inp.exact(&mut f)?;
        if &f[10..12] != b"YZ" { return Err(bad("bad xz footer")); }
        Ok(())
    }

    fn fill(&mut self) -> io::Result<()> {
        while self.out.len() < 1 << 16 {
            match self.st {
                St::Stream => { if self.stream_header()? { self.st = St::Block; } else { self.st = St::Done; return Ok(()); } }
                St::Block => {
                    if !self.in_block {
                        let b = self.inp.need()?;
                        if b == 0 { self.index_and_footer()?; self.st = St::Stream; continue; }
                        self.block_header(b)?;
                    }
                    if !self.lzma2_chunk()? { self.finish_block()?; }
                }
                St::Done => return Ok(()),
            }
        }
        Ok(())
    }
}

impl<R: Read> Read for Xz<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            if self.opos < self.out.len() {
                let k = (self.out.len() - self.opos).min(buf.len());
                buf[..k].copy_from_slice(&self.out[self.opos..self.opos + k]);
                self.opos += k;
                return Ok(k);
            }
            if matches!(self.st, St::Done) { return Ok(0); }
            self.out.clear(); self.opos = 0; self.counted = 0;
            self.fill()?;
        }
    }
}
