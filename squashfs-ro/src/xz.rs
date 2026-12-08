// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! XZ container (first block only, LZMA2 filter only) and LZMA2 / LZMA decoder, written from the published format
//! descriptions.  The whole output stays in memory and doubles as the dictionary.  CRC / SHA checks of the stream
//! are not verified; BCJ and other filters, and more than one block, are `Error::Unsupported`.

use crate::error::{Error, Result};
use alloc::vec::Vec;

fn bad<T>() -> Result<T> {
    Err(Error::Corrupt)
}

struct Rc<'a> {
    d: &'a [u8],
    pos: usize,
    range: u32,
    code: u32,
}

impl<'a> Rc<'a> {
    fn new(d: &'a [u8]) -> Result<Rc<'a>> {
        if d.len() < 5 || d[0] != 0 {
            return bad();
        }
        Ok(Rc { d, pos: 5, range: 0xFFFF_FFFF, code: u32::from_be_bytes([d[1], d[2], d[3], d[4]]) })
    }
    #[inline]
    fn norm(&mut self) -> Result<()> {
        if self.range < 1 << 24 {
            let b = *self.d.get(self.pos).ok_or(Error::Corrupt)?;
            self.pos += 1;
            self.range <<= 8;
            self.code = self.code << 8 | b as u32;
        }
        Ok(())
    }
    #[inline]
    fn bit(&mut self, p: &mut u16) -> Result<u32> {
        self.norm()?;
        let bound = (self.range >> 11) * *p as u32;
        if self.code < bound {
            self.range = bound;
            *p += (2048 - *p) >> 5;
            Ok(0)
        } else {
            self.range -= bound;
            self.code -= bound;
            *p -= *p >> 5;
            Ok(1)
        }
    }
    fn direct(&mut self, n: u32) -> Result<u32> {
        let mut r = 0u32;
        for _ in 0..n {
            self.norm()?;
            self.range >>= 1;
            let t = 0u32.wrapping_sub(self.code.wrapping_sub(self.range) >> 31);
            self.code = self.code.wrapping_sub(self.range).wrapping_add(self.range & t);
            r = (r << 1).wrapping_add(t.wrapping_add(1));
        }
        Ok(r)
    }
    fn tree(&mut self, p: &mut [u16], bits: u32) -> Result<u32> {
        let mut m = 1usize;
        for _ in 0..bits {
            m = (m << 1) + self.bit(&mut p[m])? as usize;
        }
        Ok(m as u32 - (1 << bits))
    }
    fn rtree(&mut self, p: &mut [u16], bits: u32) -> Result<u32> {
        let (mut m, mut r) = (1usize, 0u32);
        for i in 0..bits {
            let b = self.bit(&mut p[m])?;
            m = (m << 1) + b as usize;
            r |= b << i;
        }
        Ok(r)
    }
}

// Probability model layout inside one flat table (all start at 1024 = 0.5).
const IS_MATCH: usize = 0; // [12][16]
const IS_REP: usize = 192;
const G0: usize = 204;
const G1: usize = 216;
const G2: usize = 228;
const REP0_LONG: usize = 240; // [12][16]
const SLOT: usize = 432; // [4][64]
const SPECIAL: usize = 688; // 115
const ALIGN: usize = 803; // 16
const LEN: usize = 819; // choice, choice2, low[16][8], mid[16][8], high[256]
const RLEN: usize = LEN + 514;
const LIT: usize = RLEN + 514;

fn len_decode(rc: &mut Rc, p: &mut [u16], base: usize, ps: usize) -> Result<u32> {
    if rc.bit(&mut p[base])? == 0 {
        return rc.tree(&mut p[base + 2 + ps * 8..], 3);
    }
    if rc.bit(&mut p[base + 1])? == 0 {
        return Ok(8 + rc.tree(&mut p[base + 130 + ps * 8..], 3)?);
    }
    Ok(16 + rc.tree(&mut p[base + 258..], 8)?)
}

struct Lzma {
    lc: u32,
    lp: u32,
    pb: u32,
    state: usize,
    reps: [u32; 4],
    p: Vec<u16>,
}

impl Lzma {
    fn new(lc: u32, lp: u32, pb: u32, mut p: Vec<u16>) -> Result<Lzma> {
        let n = LIT + (0x300usize << (lc + lp));
        p.clear();
        p.try_reserve_exact(n).map_err(|_| Error::NoMem)?;
        p.resize(n, 1024);
        Ok(Lzma { lc, lp, pb, state: 0, reps: [0; 4], p })
    }

    fn reset_state(&mut self) {
        self.p.fill(1024);
        self.state = 0;
        self.reps = [0; 4];
    }

    /// Decode one chunk of exactly `usize_` bytes appended to `out` (dictionary starts at `dict`).
    fn chunk(&mut self, src: &[u8], usize_: usize, out: &mut Vec<u8>, dict: usize, limit: usize) -> Result<()> {
        if out.len() + usize_ > limit {
            return Err(Error::TooBig);
        }
        let mut rc = Rc::new(src)?;
        let target = out.len() + usize_;
        let pmask = (1usize << self.pb) - 1;
        let lpmask = (1usize << self.lp) - 1;
        let p = &mut self.p[..];
        while out.len() < target {
            let pos = out.len() - dict;
            let ps = pos & pmask;
            if rc.bit(&mut p[IS_MATCH + self.state * 16 + ps])? == 0 {
                let prev = if pos > 0 { out[out.len() - 1] as usize } else { 0 };
                let base = LIT + 0x300 * (((pos & lpmask) << self.lc) + (prev >> (8 - self.lc)));
                let probs = &mut p[base..base + 0x300];
                let mut sym = 1usize;
                if self.state >= 7 {
                    let d = self.reps[0] as usize + 1;
                    if d > pos {
                        return bad();
                    }
                    let mut mb = out[out.len() - d] as usize;
                    while sym < 0x100 {
                        let mbit = (mb >> 7) & 1;
                        mb <<= 1;
                        let b = rc.bit(&mut probs[((1 + mbit) << 8) + sym])? as usize;
                        sym = (sym << 1) | b;
                        if mbit != b {
                            break;
                        }
                    }
                }
                while sym < 0x100 {
                    sym = (sym << 1) | rc.bit(&mut probs[sym])? as usize;
                }
                out.push(sym as u8);
                self.state = if self.state < 4 { 0 } else if self.state < 10 { self.state - 3 } else { self.state - 6 };
                continue;
            }
            let len;
            if rc.bit(&mut p[IS_REP + self.state])? == 0 {
                self.reps = [0, self.reps[0], self.reps[1], self.reps[2]];
                len = len_decode(&mut rc, p, LEN, ps)?;
                self.state = if self.state < 7 { 7 } else { 10 };
                let ls = len.min(3) as usize;
                let slot = rc.tree(&mut p[SLOT + ls * 64..], 6)?;
                let dist = if slot < 4 {
                    slot
                } else {
                    let nd = (slot >> 1) - 1;
                    let mut d = (2 | (slot & 1)) << nd;
                    if slot < 14 {
                        let base = SPECIAL + (d - slot) as usize;
                        d += rc.rtree(&mut p[base..], nd)?;
                    } else {
                        d = d.wrapping_add(rc.direct(nd - 4)? << 4);
                        d = d.wrapping_add(rc.rtree(&mut p[ALIGN..], 4)?);
                    }
                    d
                };
                if dist == 0xFFFF_FFFF {
                    return bad(); // end marker inside an LZMA2 chunk
                }
                self.reps[0] = dist;
            } else {
                if rc.bit(&mut p[G0 + self.state])? == 0 {
                    if rc.bit(&mut p[REP0_LONG + self.state * 16 + ps])? == 0 {
                        self.state = if self.state < 7 { 9 } else { 11 };
                        let d = self.reps[0] as usize + 1;
                        if d > pos {
                            return bad();
                        }
                        out.push(out[out.len() - d]);
                        continue;
                    }
                } else {
                    let dist;
                    if rc.bit(&mut p[G1 + self.state])? == 0 {
                        dist = self.reps[1];
                    } else {
                        if rc.bit(&mut p[G2 + self.state])? == 0 {
                            dist = self.reps[2];
                        } else {
                            dist = self.reps[3];
                            self.reps[3] = self.reps[2];
                        }
                        self.reps[2] = self.reps[1];
                    }
                    self.reps[1] = self.reps[0];
                    self.reps[0] = dist;
                }
                len = len_decode(&mut rc, p, RLEN, ps)?;
                self.state = if self.state < 7 { 8 } else { 11 };
            }
            let len = len as usize + 2;
            let d = self.reps[0] as usize + 1;
            if d > pos || out.len() + len > target {
                return bad();
            }
            let start = out.len() - d;
            if d >= len {
                out.extend_from_within(start..start + len);
            } else {
                for k in 0..len {
                    let c = out[start + k];
                    out.push(c);
                }
            }
        }
        rc.norm()?;
        if rc.pos != src.len() || rc.code != 0 {
            return bad();
        }
        Ok(())
    }
}

fn vli(d: &[u8], at: &mut usize) -> Result<u64> {
    let mut v = 0u64;
    for i in 0..9 {
        let b = *d.get(*at).ok_or(Error::Corrupt)?;
        *at += 1;
        v |= ((b & 0x7f) as u64) << (7 * i);
        if b & 0x80 == 0 {
            return Ok(v);
        }
    }
    bad()
}

/// Decompress an xz stream whose single block uses the LZMA2 filter alone.
pub fn decompress(src: &[u8], limit: usize, out: &mut Vec<u8>) -> Result<()> {
    if src.len() < 12 + 4 || src[..6] != [0xFD, b'7', b'z', b'X', b'Z', 0] || src[6] != 0 || src[7] & 0xF0 != 0 {
        return bad();
    }
    let hs = (src[12] as usize + 1) * 4;
    if src[12] == 0 {
        return Ok(()); // no blocks: empty stream
    }
    let hdr = src.get(12..12 + hs).ok_or(Error::Corrupt)?;
    let fl = hdr[1];
    let nf = (fl & 3) as usize + 1;
    let mut at = 2;
    if fl & 0x40 != 0 {
        vli(hdr, &mut at)?;
    }
    if fl & 0x80 != 0 {
        vli(hdr, &mut at)?;
    }
    for k in 0..nf {
        let id = vli(hdr, &mut at)?;
        let ps = vli(hdr, &mut at)? as usize;
        let props = hdr.get(at..at.checked_add(ps).ok_or(Error::Corrupt)?).ok_or(Error::Corrupt)?;
        at += ps;
        if id != 0x21 || k != nf - 1 || ps != 1 || props[0] > 40 {
            return Err(Error::Unsupported); // BCJ / delta filters, or an unknown one
        }
    }
    let mut d = &src[12 + hs..];
    let dict = out.len();
    let mut lz: Option<Lzma> = None;
    let mut need_dict_reset = true;
    loop {
        let c = *d.first().ok_or(Error::Corrupt)?;
        if c == 0 {
            return Ok(());
        }
        if c < 0x80 {
            if c > 2 {
                return bad();
            }
            let h = d.get(1..3).ok_or(Error::Corrupt)?;
            let n = (u16::from_be_bytes([h[0], h[1]]) as usize) + 1;
            if c == 1 {
                need_dict_reset = false;
            } else if need_dict_reset {
                return bad();
            }
            let body = d.get(3..3 + n).ok_or(Error::Corrupt)?;
            if out.len() + n > limit {
                return Err(Error::TooBig);
            }
            out.extend_from_slice(body);
            d = &d[3 + n..];
            continue;
        }
        let h = d.get(1..5).ok_or(Error::Corrupt)?;
        let un = ((c as usize & 0x1f) << 16 | (h[0] as usize) << 8 | h[1] as usize) + 1;
        let cn = (u16::from_be_bytes([h[2], h[3]]) as usize) + 1;
        let reset = (c >> 5) & 3;
        let mut at = 5;
        if reset >= 2 {
            let p = *d.get(at).ok_or(Error::Corrupt)? as u32;
            at += 1;
            let (pb, rest) = (p / 45, p % 45);
            let (lp, lc) = (rest / 9, rest % 9);
            if pb > 4 || lc + lp > 4 {
                return bad();
            }
            let old = lz.take().map(|l| l.p).unwrap_or_default();
            lz = Some(Lzma::new(lc, lp, pb, old)?);
        } else if reset == 1 {
            lz.as_mut().ok_or(Error::Corrupt)?.reset_state();
        }
        if reset == 3 {
            need_dict_reset = false;
        } else if need_dict_reset {
            return bad();
        }
        let l = lz.as_mut().ok_or(Error::Corrupt)?;
        let body = d.get(at..at + cn).ok_or(Error::Corrupt)?;
        l.chunk(body, un, out, dict, limit)?;
        d = &d[at + cn..];
    }
}
