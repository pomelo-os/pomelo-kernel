// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Zstandard decoder (RFC 8878), written from the specification: one frame, whole output in memory, bounded by the
//! caller's limit.  No dictionaries, no skippable frames; the content checksum is skipped, not verified.

use crate::error::{Error, Result};
use alloc::vec::Vec;

const BLOCK_MAX: usize = 128 * 1024;

fn bad<T>() -> Result<T> {
    Err(Error::Corrupt)
}

/// Bits read from the end of the buffer towards its start (sentinel bit in the last byte).
struct Rev<'a> {
    d: &'a [u8],
    /// bits still unread
    pos: usize,
}

impl<'a> Rev<'a> {
    fn new(d: &'a [u8]) -> Result<Rev<'a>> {
        let last = *d.last().ok_or(Error::Corrupt)?;
        if last == 0 {
            return bad();
        }
        Ok(Rev { d, pos: (d.len() - 1) * 8 + (7 - last.leading_zeros() as usize) })
    }
    #[inline]
    fn word(&self, bit: usize) -> u64 {
        let b = bit >> 3;
        if let Some(s) = self.d.get(b..b + 8) {
            let mut a = [0u8; 8];
            a.copy_from_slice(s);
            u64::from_le_bytes(a)
        } else {
            let mut a = [0u8; 8];
            for (i, x) in a.iter_mut().enumerate() {
                *x = self.d.get(b + i).copied().unwrap_or(0);
            }
            u64::from_le_bytes(a)
        }
    }
    #[inline]
    fn read(&mut self, n: u32) -> Result<u32> {
        let n = n as usize;
        if n == 0 {
            return Ok(0);
        }
        if self.pos < n {
            return bad();
        }
        self.pos -= n;
        Ok(((self.word(self.pos) >> (self.pos & 7)) & ((1u64 << n) - 1)) as u32)
    }
    /// next `n` bits without consuming; missing bits below the start of the buffer read as zero
    #[inline]
    fn peek(&self, n: u32) -> u32 {
        let n = n as usize;
        if self.pos >= n {
            ((self.word(self.pos - n) >> ((self.pos - n) & 7)) & ((1u64 << n) - 1)) as u32
        } else {
            let v = self.word(0) & ((1u64 << self.pos) - 1);
            (v << (n - self.pos)) as u32
        }
    }
    #[inline]
    fn skip(&mut self, n: u32) -> Result<()> {
        if self.pos < n as usize {
            return bad();
        }
        self.pos -= n as usize;
        Ok(())
    }
}

/// Forward little-endian bit reader (FSE table descriptions).
struct Fwd<'a> {
    d: &'a [u8],
    pos: usize,
}

impl Fwd<'_> {
    fn peek(&self, n: u32) -> u32 {
        let b = self.pos >> 3;
        let mut a = [0u8; 8];
        for (i, x) in a.iter_mut().enumerate() {
            *x = self.d.get(b + i).copied().unwrap_or(0);
        }
        ((u64::from_le_bytes(a) >> (self.pos & 7)) & ((1u64 << n) - 1)) as u32
    }
    fn skip(&mut self, n: u32) -> Result<()> {
        self.pos += n as usize;
        if self.pos > self.d.len() * 8 { bad() } else { Ok(()) }
    }
    fn read(&mut self, n: u32) -> Result<u32> {
        let v = self.peek(n);
        self.skip(n)?;
        Ok(v)
    }
}

#[derive(Clone, Copy, Default)]
struct Ent {
    sym: u8,
    nb: u8,
    base: u16,
}

#[derive(Default)]
struct Fse {
    al: u8,
    t: Vec<Ent>,
}

const MAXSYM: usize = 64;

/// Read an FSE table description.  Returns (probabilities, symbol count, accuracy log, bytes used).
fn read_norm(src: &[u8], max_al: u32, max_sym: usize) -> Result<([i16; MAXSYM], usize, u32, usize)> {
    let mut br = Fwd { d: src, pos: 0 };
    let al = br.read(4)? + 5;
    if al > max_al {
        return bad();
    }
    let mut norm = [0i16; MAXSYM];
    let mut remaining = (1i32 << al) + 1;
    let mut threshold = 1i32 << al;
    let mut nbits = al + 1;
    let mut sym = 0usize;
    let mut prev0 = false;
    while remaining > 1 {
        if prev0 {
            loop {
                let r = br.read(2)? as usize;
                sym += r;
                if sym > max_sym {
                    return bad();
                }
                if r != 3 {
                    break;
                }
            }
        }
        if sym >= max_sym {
            return bad();
        }
        let max = 2 * threshold - 1 - remaining;
        let low = br.peek(nbits - 1) as i32;
        let c = if low < max {
            br.skip(nbits - 1)?;
            low
        } else {
            let full = br.peek(nbits) as i32;
            br.skip(nbits)?;
            if full >= threshold { full - max } else { full }
        } - 1;
        remaining -= if c < 0 { 1 } else { c as i32 };
        if remaining < 1 {
            return bad();
        }
        norm[sym] = c as i16;
        sym += 1;
        prev0 = c == 0;
        while remaining < threshold {
            nbits -= 1;
            threshold >>= 1;
        }
    }
    if remaining != 1 {
        return bad();
    }
    Ok((norm, sym, al, br.pos.div_ceil(8)))
}

fn build(norm: &[i16], al: u32, t: &mut Vec<Ent>) -> Result<()> {
    let size = 1usize << al;
    t.clear();
    t.resize(size, Ent::default());
    let mut next = [0u16; MAXSYM];
    let mut high = size as i32 - 1;
    for (s, &p) in norm.iter().enumerate() {
        if p == -1 {
            if high < 0 {
                return bad();
            }
            t[high as usize].sym = s as u8;
            high -= 1;
            next[s] = 1;
        } else {
            next[s] = p as u16;
        }
    }
    let step = (size >> 1) + (size >> 3) + 3;
    let mask = size - 1;
    let mut pos = 0usize;
    for (s, &p) in norm.iter().enumerate() {
        for _ in 0..p.max(0) {
            t[pos].sym = s as u8;
            pos = (pos + step) & mask;
            while pos as i32 > high {
                pos = (pos + step) & mask;
            }
        }
    }
    if pos != 0 {
        return bad();
    }
    for e in t.iter_mut() {
        let s = e.sym as usize;
        let ns = next[s] as u32;
        next[s] += 1;
        if ns == 0 {
            return bad();
        }
        let nb = al - (31 - ns.leading_zeros());
        e.nb = nb as u8;
        e.base = ((ns << nb) - size as u32) as u16;
    }
    Ok(())
}

impl Fse {
    fn rle(sym: u8) -> Fse {
        Fse { al: 0, t: alloc::vec![Ent { sym, nb: 0, base: 0 }] }
    }
    fn predefined(norm: &[i16], al: u32) -> Result<Fse> {
        let mut f = Fse::default();
        build(norm, al, &mut f.t)?;
        f.al = al as u8;
        Ok(f)
    }
}

const LL_NORM: [i16; 36] = [4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1, 1, 1, -1, -1, -1, -1];
const OF_NORM: [i16; 29] = [1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1];
const ML_NORM: [i16; 53] = [
    1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1, -1, -1,
];

const LL_BASE: [u32; 36] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 18, 20, 22, 24, 28, 32, 40, 48, 64, 128, 256, 512, 1024, 2048, 4096, 8192, 16384, 32768, 65536,
];
const LL_BITS: [u8; 36] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
const ML_BASE: [u32; 53] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 37, 39, 41, 43, 47, 51, 59, 67, 83, 99, 131, 259, 515, 1027, 2051,
    4099, 8195, 16387, 32771, 65539,
];
const ML_BITS: [u8; 53] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
];

/// Decoder state that lives across the blocks of one frame.
struct Dec {
    huff: Option<(Vec<u16>, u32)>,
    ll: Option<Fse>,
    of: Option<Fse>,
    ml: Option<Fse>,
    rep: [u32; 3],
    lits: Vec<u8>,
}

/// Decode `n` Huffman weights into a table.  Returns (entries `nb << 8 | sym`, max bits).
fn huff_table(wt: &[u8]) -> Result<(Vec<u16>, u32)> {
    // wt has the explicit weights; the last symbol's weight is implied
    let mut total = 0u32;
    for &w in wt {
        if w > 11 {
            return bad();
        }
        if w > 0 {
            total += 1 << (w - 1);
        }
    }
    if total == 0 {
        return bad();
    }
    let maxbits = 32 - total.leading_zeros();
    if maxbits > 11 {
        return bad();
    }
    let rest = (1u32 << maxbits) - total;
    if !rest.is_power_of_two() {
        return bad();
    }
    let last = rest.trailing_zeros() as u8 + 1;
    let mut weights = [0u8; 256];
    weights[..wt.len()].copy_from_slice(wt);
    weights[wt.len()] = last;
    let n = wt.len() + 1;
    let size = 1usize << maxbits;
    let mut t = Vec::new();
    t.try_reserve_exact(size).map_err(|_| Error::NoMem)?;
    for w in 1..=maxbits as u8 {
        for (s, &sw) in weights[..n].iter().enumerate() {
            if sw == w {
                let nb = maxbits as u16 + 1 - w as u16;
                for _ in 0..1usize << (w - 1) {
                    t.push(nb << 8 | s as u16);
                }
            }
        }
    }
    if t.len() != size {
        return bad();
    }
    Ok((t, maxbits))
}

fn huff_stream(src: &[u8], t: &[u16], maxbits: u32, count: usize, out: &mut Vec<u8>) -> Result<()> {
    let mut r = Rev::new(src)?;
    for _ in 0..count {
        let e = t[r.peek(maxbits) as usize];
        r.skip((e >> 8) as u32)?;
        out.push(e as u8);
    }
    if r.pos != 0 { bad() } else { Ok(()) }
}

impl Dec {
    /// Literals section.  Returns bytes used.
    fn literals(&mut self, src: &[u8]) -> Result<usize> {
        let b0 = *src.first().ok_or(Error::Corrupt)?;
        let ty = b0 & 3;
        let fmt = (b0 >> 2) & 3;
        self.lits.clear();
        if ty < 2 {
            let (hdr, size) = match fmt {
                0 | 2 => (1, (b0 >> 3) as usize),
                1 => {
                    let h = src.get(..2).ok_or(Error::Corrupt)?;
                    (2, (b0 >> 4) as usize | (h[1] as usize) << 4)
                }
                _ => {
                    let h = src.get(..3).ok_or(Error::Corrupt)?;
                    (3, (b0 >> 4) as usize | (h[1] as usize) << 4 | (h[2] as usize) << 12)
                }
            };
            if size > BLOCK_MAX {
                return bad();
            }
            if ty == 0 {
                self.lits.extend_from_slice(src.get(hdr..hdr + size).ok_or(Error::Corrupt)?);
                return Ok(hdr + size);
            }
            let &b = src.get(hdr).ok_or(Error::Corrupt)?;
            self.lits.try_reserve_exact(size).map_err(|_| Error::NoMem)?;
            self.lits.resize(size, b);
            return Ok(hdr + 1);
        }
        let (hdr, streams, bits) = match fmt {
            0 => (3, 1, 10),
            1 => (3, 4, 10),
            2 => (4, 4, 14),
            _ => (5, 4, 18),
        };
        let h = src.get(..hdr).ok_or(Error::Corrupt)?;
        let mut v = 0u64;
        for (i, &x) in h.iter().enumerate() {
            v |= (x as u64) << (8 * i);
        }
        let regen = ((v >> 4) & ((1 << bits) - 1)) as usize;
        let comp = ((v >> (4 + bits)) & ((1 << bits) - 1)) as usize;
        if regen > BLOCK_MAX {
            return bad();
        }
        let body = src.get(hdr..hdr + comp).ok_or(Error::Corrupt)?;
        let mut off = 0;
        if ty == 2 {
            off = self.read_tree(body)?;
        }
        let (t, maxbits) = self.huff.as_ref().ok_or(Error::Corrupt)?;
        let data = &body[off..];
        self.lits.try_reserve_exact(regen).map_err(|_| Error::NoMem)?;
        if streams == 1 {
            huff_stream(data, t, *maxbits, regen, &mut self.lits)?;
        } else {
            if data.len() < 6 {
                return bad();
            }
            let s1 = u16::from_le_bytes([data[0], data[1]]) as usize;
            let s2 = u16::from_le_bytes([data[2], data[3]]) as usize;
            let s3 = u16::from_le_bytes([data[4], data[5]]) as usize;
            let rest = &data[6..];
            let s4 = rest.len().checked_sub(s1 + s2 + s3).ok_or(Error::Corrupt)?;
            let per = regen.div_ceil(4);
            if per * 3 > regen {
                return bad();
            }
            let parts = [(0, s1, per), (s1, s2, per), (s1 + s2, s3, per), (s1 + s2 + s3, s4, regen - 3 * per)];
            for (o, l, c) in parts {
                huff_stream(&rest[o..o + l], t, *maxbits, c, &mut self.lits)?;
            }
        }
        Ok(hdr + comp)
    }

    /// Huffman tree description at the start of `src`; installs the table.  Returns bytes used.
    fn read_tree(&mut self, src: &[u8]) -> Result<usize> {
        let hb = *src.first().ok_or(Error::Corrupt)? as usize;
        let mut wt = [0u8; 256];
        let (n, used);
        if hb >= 128 {
            n = hb - 127;
            used = 1 + n.div_ceil(2);
            let p = src.get(1..used).ok_or(Error::Corrupt)?;
            for i in 0..n {
                wt[i] = if i % 2 == 0 { p[i / 2] >> 4 } else { p[i / 2] & 15 };
            }
        } else {
            used = 1 + hb;
            let comp = src.get(1..used).ok_or(Error::Corrupt)?;
            let (norm, nsym, al, hl) = read_norm(comp, 6, 13)?;
            let mut t = Vec::new();
            build(&norm[..nsym], al, &mut t)?;
            let mut r = Rev::new(comp.get(hl..).ok_or(Error::Corrupt)?)?;
            let (mut s1, mut s2) = (r.read(al)? as usize, r.read(al)? as usize);
            let mut cnt = 0;
            'dec: loop {
                for turn in 0..2 {
                    if cnt >= 254 {
                        return bad();
                    }
                    let (cur, other) = if turn == 0 { (s1, s2) } else { (s2, s1) };
                    let e = *t.get(cur).ok_or(Error::Corrupt)?;
                    wt[cnt] = e.sym;
                    cnt += 1;
                    if r.pos < e.nb as usize {
                        // out of bits: the other state's symbol is the last one
                        wt[cnt] = t.get(other).ok_or(Error::Corrupt)?.sym;
                        cnt += 1;
                        break 'dec;
                    }
                    let ns = e.base as usize + r.read(e.nb as u32)? as usize;
                    if turn == 0 {
                        s1 = ns
                    } else {
                        s2 = ns
                    }
                }
            }
            n = cnt;
        }
        if n == 0 || n > 255 {
            return bad();
        }
        self.huff = Some(huff_table(&wt[..n])?);
        Ok(used)
    }

    fn table(mode: u8, src: &[u8], slot: &mut Option<Fse>, norm: &[i16], pal: u32, max_al: u32, max_sym: usize, used: &mut usize) -> Result<()> {
        match mode {
            0 => *slot = Some(Fse::predefined(norm, pal)?),
            1 => {
                let &s = src.get(*used).ok_or(Error::Corrupt)?;
                if s as usize >= max_sym {
                    return bad();
                }
                *used += 1;
                *slot = Some(Fse::rle(s));
            }
            2 => {
                let (n, ns, al, l) = read_norm(src.get(*used..).ok_or(Error::Corrupt)?, max_al, max_sym)?;
                let mut f = Fse::default();
                build(&n[..ns], al, &mut f.t)?;
                f.al = al as u8;
                *used += l;
                *slot = Some(f);
            }
            _ => {
                if slot.is_none() {
                    return bad();
                }
            }
        }
        Ok(())
    }

    fn block(&mut self, src: &[u8], out: &mut Vec<u8>, limit: usize) -> Result<()> {
        let mut at = self.literals(src)?;
        let b0 = *src.get(at).ok_or(Error::Corrupt)? as usize;
        at += 1;
        let nseq = if b0 == 0 {
            0
        } else if b0 < 128 {
            b0
        } else if b0 < 255 {
            let b1 = *src.get(at).ok_or(Error::Corrupt)? as usize;
            at += 1;
            ((b0 - 128) << 8) + b1
        } else {
            let h = src.get(at..at + 2).ok_or(Error::Corrupt)?;
            at += 2;
            h[0] as usize + ((h[1] as usize) << 8) + 0x7F00
        };
        if nseq == 0 {
            if out.len() + self.lits.len() > limit {
                return Err(Error::TooBig);
            }
            out.extend_from_slice(&self.lits);
            return Ok(());
        }
        let modes = *src.get(at).ok_or(Error::Corrupt)?;
        at += 1;
        if modes & 3 != 0 {
            return bad();
        }
        Self::table(modes >> 6, src, &mut self.ll, &LL_NORM, 6, 9, 36, &mut at)?;
        Self::table((modes >> 4) & 3, src, &mut self.of, &OF_NORM, 5, 8, 32, &mut at)?;
        Self::table((modes >> 2) & 3, src, &mut self.ml, &ML_NORM, 6, 9, 53, &mut at)?;
        let (ll, of, ml) = (self.ll.as_ref().unwrap(), self.of.as_ref().unwrap(), self.ml.as_ref().unwrap());
        let mut r = Rev::new(src.get(at..).ok_or(Error::Corrupt)?)?;
        let mut sl = r.read(ll.al as u32)? as usize;
        let mut so = r.read(of.al as u32)? as usize;
        let mut sm = r.read(ml.al as u32)? as usize;
        let mut lit_at = 0usize;
        for i in 0..nseq {
            let (el, eo, em) = (*ll.t.get(sl).ok_or(Error::Corrupt)?, *of.t.get(so).ok_or(Error::Corrupt)?, *ml.t.get(sm).ok_or(Error::Corrupt)?);
            let (lc, oc, mc) = (el.sym as usize, eo.sym as u32, em.sym as usize);
            if lc >= 36 || mc >= 53 || oc > 31 {
                return bad();
            }
            let ofv = (1u32 << oc) + r.read(oc)?;
            let mlen = ML_BASE[mc] as usize + r.read(ML_BITS[mc] as u32)? as usize;
            let llen = LL_BASE[lc] as usize + r.read(LL_BITS[lc] as u32)? as usize;
            if i + 1 < nseq {
                sl = el.base as usize + r.read(el.nb as u32)? as usize;
                sm = em.base as usize + r.read(em.nb as u32)? as usize;
                so = eo.base as usize + r.read(eo.nb as u32)? as usize;
            }
            let offset = if ofv > 3 {
                let o = ofv - 3;
                self.rep = [o, self.rep[0], self.rep[1]];
                o
            } else {
                let idx = (ofv - 1) as usize + (llen == 0) as usize;
                let o = if idx == 3 {
                    self.rep[0].checked_sub(1).filter(|&x| x > 0).ok_or(Error::Corrupt)?
                } else {
                    self.rep[idx]
                };
                match idx {
                    0 => {}
                    1 => self.rep = [o, self.rep[0], self.rep[2]],
                    _ => self.rep = [o, self.rep[0], self.rep[1]],
                }
                o
            };
            let lit_end = lit_at.checked_add(llen).filter(|&e| e <= self.lits.len()).ok_or(Error::Corrupt)?;
            if out.len() + llen + mlen > limit {
                return Err(Error::TooBig);
            }
            out.extend_from_slice(&self.lits[lit_at..lit_end]);
            lit_at = lit_end;
            let offset = offset as usize;
            if offset == 0 || offset > out.len() {
                return bad();
            }
            let start = out.len() - offset;
            if offset >= mlen {
                out.extend_from_within(start..start + mlen);
            } else {
                for k in 0..mlen {
                    let c = out[start + k];
                    out.push(c);
                }
            }
        }
        if r.pos != 0 {
            return bad();
        }
        if out.len() + (self.lits.len() - lit_at) > limit {
            return Err(Error::TooBig);
        }
        out.extend_from_slice(&self.lits[lit_at..]);
        Ok(())
    }
}

/// Decompress one zstd frame into `out` (capacity reserved by the caller).  More than `limit` bytes is an error.
pub fn decompress(src: &[u8], limit: usize, out: &mut Vec<u8>) -> Result<()> {
    if src.len() < 5 || src[..4] != [0x28, 0xB5, 0x2F, 0xFD] {
        return bad();
    }
    let fd = src[4];
    if fd & 0x08 != 0 {
        return bad(); // reserved bit
    }
    let single = fd & 0x20 != 0;
    let fcs_len = match fd >> 6 {
        0 => single as usize,
        1 => 2,
        2 => 4,
        _ => 8,
    };
    let dict_len = [0usize, 1, 2, 4][(fd & 3) as usize];
    let mut at = 5 + (!single) as usize;
    let dict = src.get(at..at + dict_len).ok_or(Error::Corrupt)?;
    if dict.iter().any(|&b| b != 0) {
        return Err(Error::Unsupported);
    }
    at += dict_len;
    let f = src.get(at..at + fcs_len).ok_or(Error::Corrupt)?;
    let mut content = u64::MAX;
    if fcs_len > 0 {
        let mut v = 0u64;
        for (i, &x) in f.iter().enumerate() {
            v |= (x as u64) << (8 * i);
        }
        content = if fcs_len == 2 { v + 256 } else { v };
        if content > limit as u64 {
            return Err(Error::TooBig);
        }
    }
    at += fcs_len;
    let mut dec = Dec { huff: None, ll: None, of: None, ml: None, rep: [1, 4, 8], lits: Vec::new() };
    let base = out.len();
    loop {
        let h = src.get(at..at + 3).ok_or(Error::Corrupt)?;
        let hv = h[0] as usize | (h[1] as usize) << 8 | (h[2] as usize) << 16;
        at += 3;
        let (last, ty, size) = (hv & 1 != 0, (hv >> 1) & 3, hv >> 3);
        match ty {
            0 => {
                if size > BLOCK_MAX || out.len() + size > limit {
                    return Err(if size > BLOCK_MAX { Error::Corrupt } else { Error::TooBig });
                }
                out.extend_from_slice(src.get(at..at + size).ok_or(Error::Corrupt)?);
                at += size;
            }
            1 => {
                if size > BLOCK_MAX || out.len() + size > limit {
                    return Err(Error::TooBig);
                }
                let &b = src.get(at).ok_or(Error::Corrupt)?;
                out.resize(out.len() + size, b);
                at += 1;
            }
            2 => {
                if size > BLOCK_MAX {
                    return bad();
                }
                let body = src.get(at..at + size).ok_or(Error::Corrupt)?;
                dec.block(body, out, limit)?;
                at += size;
            }
            _ => return bad(),
        }
        if last {
            break;
        }
    }
    if content != u64::MAX && (out.len() - base) as u64 != content {
        return bad();
    }
    Ok(())
}
