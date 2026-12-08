//! LZMA decoder (decompression only) for the UDIF chunk type 0x80000008 ("ULMO").  Accepts an `.xz` container with
//! one or more blocks using the LZMA2 filter (what the chunks normally hold) and the 13-byte-header "LZMA alone"
//! stream.  Written from the public description of the LZMA bit-stream (adaptive binary range coder, literal /
//! match / rep-match coding, 11-bit probabilities, LZMA2 chunk framing and the xz container layout); no code of
//! another implementation was used.
//!
//! Safety: the output slice doubles as the dictionary (no separate window), so memory is bounded by the caller's
//! buffer plus the probability model (<= 0x300 << 4 + ~2 KiB u16 for LZMA2, <= 0x300 << 8 for LZMA alone).  Every
//! distance is checked against the bytes produced so far, every copy against the output end; every loop iteration
//! reads at least one bit from the bounded input or produces output, so decoding terminates.
//! Not checked: the integrity check field of the container (CRC32/CRC64/SHA-256) except CRC32 of headers.
use crate::{Error, Result};
use alloc::vec::Vec;

const NUM_STATES: usize = 12;
const POS_STATES_MAX: usize = 16;

// offsets into the single probability array
const IS_MATCH: usize = 0;
const IS_REP: usize = IS_MATCH + NUM_STATES * POS_STATES_MAX;
const IS_REP_G0: usize = IS_REP + NUM_STATES;
const IS_REP_G1: usize = IS_REP_G0 + NUM_STATES;
const IS_REP_G2: usize = IS_REP_G1 + NUM_STATES;
const IS_REP0_LONG: usize = IS_REP_G2 + NUM_STATES;
const POS_SLOT: usize = IS_REP0_LONG + NUM_STATES * POS_STATES_MAX;
const SPEC_POS: usize = POS_SLOT + 4 * 64;
const ALIGN: usize = SPEC_POS + 115;
const LEN_MATCH: usize = ALIGN + 16;
const LEN_SIZE: usize = 2 + 16 * 8 + 16 * 8 + 256;
const LEN_REP: usize = LEN_MATCH + LEN_SIZE;
const LITERAL: usize = LEN_REP + LEN_SIZE;

const PROB_INIT: u16 = 1024;

struct Lzma {
    p: Vec<u16>,
    lc: u32,
    lp: u32,
    pb: u32,
    state: usize,
    rep: [usize; 4],
}

struct Rc<'a> {
    src: &'a [u8],
    pos: usize,
    range: u32,
    code: u32,
}

impl<'a> Rc<'a> {
    fn new(src: &'a [u8]) -> Result<Rc<'a>> {
        if src.len() < 5 || src[0] != 0 {
            return Err(Error::Corrupt);
        }
        let code = u32::from_be_bytes([src[1], src[2], src[3], src[4]]);
        Ok(Rc { src, pos: 5, range: 0xffff_ffff, code })
    }
    fn norm(&mut self) -> Result<()> {
        if self.range < (1 << 24) {
            let b = *self.src.get(self.pos).ok_or(Error::Corrupt)?;
            self.pos += 1;
            self.range <<= 8;
            self.code = (self.code << 8) | b as u32;
        }
        Ok(())
    }
    fn bit(&mut self, p: &mut u16) -> Result<u32> {
        self.norm()?;
        let bound = (self.range >> 11) * (*p as u32);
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
            let b = if self.code >= self.range {
                self.code -= self.range;
                1
            } else {
                0
            };
            r = (r << 1) | b;
        }
        Ok(r)
    }
}

impl Lzma {
    fn new(lc: u32, lp: u32, pb: u32) -> Result<Lzma> {
        let mut l = Lzma { p: Vec::new(), lc: 0, lp: 0, pb: 0, state: 0, rep: [0; 4] };
        l.set_props(lc, lp, pb)?;
        Ok(l)
    }

    fn set_props(&mut self, lc: u32, lp: u32, pb: u32) -> Result<()> {
        if lc > 8 || lp > 4 || pb > 4 || lc + lp > 8 {
            return Err(Error::Corrupt);
        }
        self.lc = lc;
        self.lp = lp;
        self.pb = pb;
        let n = LITERAL + (0x300usize << (lc + lp));
        self.p.clear();
        self.p.try_reserve_exact(n).map_err(|_| Error::TooBig)?;
        self.p.resize(n, PROB_INIT);
        self.state = 0;
        self.rep = [0; 4];
        Ok(())
    }

    fn reset_state(&mut self) {
        self.p.fill(PROB_INIT);
        self.state = 0;
        self.rep = [0; 4];
    }

    fn tree(&mut self, rc: &mut Rc, base: usize, bits: u32) -> Result<usize> {
        let mut m = 1usize;
        for _ in 0..bits {
            let b = rc.bit(&mut self.p[base + m])? as usize;
            m = (m << 1) | b;
        }
        Ok(m - (1usize << bits))
    }

    fn rtree(&mut self, rc: &mut Rc, base: usize, bits: u32) -> Result<usize> {
        let mut m = 1usize;
        let mut r = 0usize;
        for i in 0..bits {
            let b = rc.bit(&mut self.p[base + m])? as usize;
            m = (m << 1) | b;
            r |= b << i;
        }
        Ok(r)
    }

    fn len(&mut self, rc: &mut Rc, base: usize, pos_state: usize) -> Result<usize> {
        if rc.bit(&mut self.p[base])? == 0 {
            return Ok(self.tree(rc, base + 2 + pos_state * 8, 3)?);
        }
        if rc.bit(&mut self.p[base + 1])? == 0 {
            return Ok(8 + self.tree(rc, base + 2 + 128 + pos_state * 8, 3)?);
        }
        Ok(16 + self.tree(rc, base + 2 + 256, 8)?)
    }

    /// Decode into `out[*op..limit]`; `dict_start` is where the dictionary begins (distances may not reach before it).
    /// Returns true when an end marker was found.
    fn run(&mut self, rc: &mut Rc, out: &mut [u8], op: &mut usize, limit: usize, dict_start: usize) -> Result<bool> {
        let pb_mask = (1usize << self.pb) - 1;
        let lp_mask = (1usize << self.lp) - 1;
        while *op < limit {
            let pos_state = (*op - dict_start) & pb_mask;
            let st = self.state;
            if rc.bit(&mut self.p[IS_MATCH + (st << 4) + pos_state])? == 0 {
                // literal
                let prev = if *op > dict_start { out[*op - 1] as usize } else { 0 };
                let base = LITERAL + 0x300 * ((((*op - dict_start) & lp_mask) << self.lc) + (prev >> (8 - self.lc)));
                let mut sym = 1usize;
                if st >= 7 {
                    let d = self.rep[0] + 1;
                    if d > *op - dict_start {
                        return Err(Error::Corrupt);
                    }
                    let mut mb = out[*op - d] as usize;
                    let mut offs = 0x100usize;
                    while sym < 0x100 {
                        mb <<= 1;
                        let mbit = mb & offs;
                        let b = rc.bit(&mut self.p[base + offs + mbit + sym])? as usize;
                        sym = (sym << 1) | b;
                        if b == 1 {
                            offs &= mbit;
                        } else {
                            offs &= !mbit;
                        }
                    }
                } else {
                    while sym < 0x100 {
                        let b = rc.bit(&mut self.p[base + sym])? as usize;
                        sym = (sym << 1) | b;
                    }
                }
                out[*op] = sym as u8;
                *op += 1;
                self.state = if st < 4 { 0 } else if st < 10 { st - 3 } else { st - 6 };
                continue;
            }
            let len;
            if rc.bit(&mut self.p[IS_REP + st])? == 0 {
                // simple match
                self.rep = [0, self.rep[0], self.rep[1], self.rep[2]];
                len = self.len(rc, LEN_MATCH, pos_state)?;
                self.state = if st < 7 { 7 } else { 10 };
                let ls = len.min(3);
                let slot = self.tree(rc, POS_SLOT + ls * 64, 6)?;
                let dist: u64 = if slot < 4 {
                    slot as u64
                } else {
                    let nd = (slot >> 1) as u32 - 1;
                    let mut d = ((2 | (slot & 1)) as u64) << nd;
                    if slot < 14 {
                        d += self.rtree(rc, SPEC_POS + (d as usize) - slot - 1, nd)? as u64;
                    } else {
                        d += (rc.direct(nd - 4)? as u64) << 4;
                        d += self.rtree(rc, ALIGN, 4)? as u64;
                    }
                    d
                };
                if dist == 0xffff_ffff {
                    return Ok(true);
                }
                self.rep[0] = dist as usize;
            } else {
                if *op == dict_start {
                    return Err(Error::Corrupt);
                }
                if rc.bit(&mut self.p[IS_REP_G0 + st])? == 0 {
                    if rc.bit(&mut self.p[IS_REP0_LONG + (st << 4) + pos_state])? == 0 {
                        // short rep: one byte
                        let d = self.rep[0] + 1;
                        if d > *op - dict_start {
                            return Err(Error::Corrupt);
                        }
                        out[*op] = out[*op - d];
                        *op += 1;
                        self.state = if st < 7 { 9 } else { 11 };
                        continue;
                    }
                } else {
                    let dist;
                    if rc.bit(&mut self.p[IS_REP_G1 + st])? == 0 {
                        dist = self.rep[1];
                    } else {
                        if rc.bit(&mut self.p[IS_REP_G2 + st])? == 0 {
                            dist = self.rep[2];
                        } else {
                            dist = self.rep[3];
                            self.rep[3] = self.rep[2];
                        }
                        self.rep[2] = self.rep[1];
                    }
                    self.rep[1] = self.rep[0];
                    self.rep[0] = dist;
                }
                len = self.len(rc, LEN_REP, pos_state)?;
                self.state = if st < 7 { 8 } else { 11 };
            }
            let n = len + 2;
            let d = self.rep[0] + 1;
            if d > *op - dict_start || n > limit - *op {
                return Err(Error::Corrupt);
            }
            for _ in 0..n {
                out[*op] = out[*op - d];
                *op += 1;
            }
        }
        Ok(false)
    }
}

fn props(b: u8) -> Result<(u32, u32, u32)> {
    if b >= 9 * 5 * 5 {
        return Err(Error::Corrupt);
    }
    let b = b as u32;
    Ok((b % 9, (b / 9) % 5, b / 45))
}

/// "LZMA alone" stream: properties byte, dictionary size (u32), uncompressed size (u64, all ones = unknown), data.
pub fn decompress_alone(src: &[u8], out: &mut [u8]) -> Result<usize> {
    if src.len() < 13 {
        return Err(Error::Corrupt);
    }
    let (lc, lp, pb) = props(src[0])?;
    let size = u64::from_le_bytes([src[5], src[6], src[7], src[8], src[9], src[10], src[11], src[12]]);
    if size != u64::MAX && size > out.len() as u64 {
        return Err(Error::TooBig);
    }
    let limit = if size == u64::MAX { out.len() } else { size as usize };
    let mut l = Lzma::new(lc, lp, pb)?;
    let mut rc = Rc::new(&src[13..])?;
    let mut op = 0usize;
    l.run(&mut rc, out, &mut op, limit, 0)?;
    Ok(op)
}

/// LZMA2 stream (as inside an xz block); returns the bytes written.
fn lzma2(src: &[u8], out: &mut [u8], op: &mut usize) -> Result<usize> {
    let mut i = 0usize;
    let mut l: Option<Lzma> = None;
    let mut need_dict = true;
    let mut need_props = true;
    let mut dict_start = *op;
    loop {
        let c = *src.get(i).ok_or(Error::Corrupt)?;
        i += 1;
        if c == 0 {
            return Ok(i);
        }
        if c == 1 || c == 2 {
            if c == 1 {
                dict_start = *op;
                need_dict = false;
            } else if need_dict {
                return Err(Error::Corrupt);
            }
            let h = src.get(i..i + 2).ok_or(Error::Corrupt)?;
            let n = ((h[0] as usize) << 8 | h[1] as usize) + 1;
            i += 2;
            let data = src.get(i..i + n).ok_or(Error::Corrupt)?;
            out.get_mut(*op..*op + n).ok_or(Error::TooBig)?.copy_from_slice(data);
            *op += n;
            i += n;
            continue;
        }
        if c < 0x80 {
            return Err(Error::Corrupt);
        }
        let h = src.get(i..i + 4).ok_or(Error::Corrupt)?;
        let usize_ = (((c & 0x1f) as usize) << 16 | (h[0] as usize) << 8 | h[1] as usize) + 1;
        let csize = ((h[2] as usize) << 8 | h[3] as usize) + 1;
        i += 4;
        let mode = (c >> 5) & 3;
        if mode == 3 {
            dict_start = *op;
            need_dict = false;
        } else if need_dict {
            return Err(Error::Corrupt);
        }
        if mode >= 2 {
            let pb = *src.get(i).ok_or(Error::Corrupt)?;
            i += 1;
            let (lc, lp, pbits) = props(pb)?;
            if lc + lp > 4 {
                return Err(Error::Corrupt);
            }
            match l.as_mut() {
                Some(x) => x.set_props(lc, lp, pbits)?,
                None => l = Some(Lzma::new(lc, lp, pbits)?),
            }
            need_props = false;
        } else if need_props {
            return Err(Error::Corrupt);
        }
        let lz = l.as_mut().ok_or(Error::Corrupt)?;
        if mode == 1 {
            lz.reset_state();
        }
        let comp = src.get(i..i + csize).ok_or(Error::Corrupt)?;
        i += csize;
        let end = op.checked_add(usize_).filter(|&e| e <= out.len()).ok_or(Error::TooBig)?;
        let mut rc = Rc::new(comp)?;
        let marker = lz.run(&mut rc, out, op, end, dict_start)?;
        if marker || *op != end {
            return Err(Error::Corrupt);
        }
    }
}

fn crc32(d: &[u8]) -> u32 {
    let mut c = !0u32;
    for &b in d {
        c ^= b as u32;
        for _ in 0..8 {
            c = (c >> 1) ^ (0xedb8_8320 & (0u32.wrapping_sub(c & 1)));
        }
    }
    !c
}

/// xz variable-length integer (<= 63 bits); returns (value, bytes used).
fn vli(b: &[u8]) -> Result<(u64, usize)> {
    let mut v = 0u64;
    for i in 0..9 {
        let x = *b.get(i).ok_or(Error::Corrupt)?;
        v |= ((x & 0x7f) as u64) << (7 * i);
        if x & 0x80 == 0 {
            if x == 0 && i > 0 {
                return Err(Error::Corrupt);
            }
            return Ok((v, i + 1));
        }
    }
    Err(Error::Corrupt)
}

/// `.xz` container: stream header, blocks with the LZMA2 filter, index marker.  Output must fill `out` exactly.
pub fn decompress_xz(src: &[u8], out: &mut [u8]) -> Result<usize> {
    if src.len() < 12 || src[..6] != [0xfd, b'7', b'z', b'X', b'Z', 0] {
        return Err(Error::Corrupt);
    }
    if crc32(&src[6..8]) != u32::from_le_bytes([src[8], src[9], src[10], src[11]]) || src[6] != 0 {
        return Err(Error::Corrupt);
    }
    let check = src[7] & 0x0f;
    if src[7] & 0xf0 != 0 {
        return Err(Error::Corrupt);
    }
    let check_len = match check {
        0 => 0,
        1..=3 => 4,
        4..=6 => 8,
        7..=9 => 16,
        10..=12 => 32,
        _ => 64,
    };
    let mut i = 12usize;
    let mut op = 0usize;
    for _blocks in 0..(1 << 16) {
        let hb = *src.get(i).ok_or(Error::Corrupt)?;
        if hb == 0 {
            return Ok(op); // index follows; not parsed
        }
        let hsize = (hb as usize + 1) * 4;
        let h = src.get(i..i + hsize).ok_or(Error::Corrupt)?;
        if crc32(&h[..hsize - 4]) != u32::from_le_bytes([h[hsize - 4], h[hsize - 3], h[hsize - 2], h[hsize - 1]]) {
            return Err(Error::Corrupt);
        }
        let flags = h[1];
        if flags & 0x3c != 0 || flags & 3 != 0 {
            return Err(Error::Unsupported("xz block with a filter chain other than a single LZMA2"));
        }
        let mut k = 2usize;
        let hend = hsize - 4;
        let mut csz = None;
        if flags & 0x40 != 0 {
            let (v, n) = vli(h.get(k..hend).ok_or(Error::Corrupt)?)?;
            csz = Some(v);
            k += n;
        }
        if flags & 0x80 != 0 {
            let (_, n) = vli(h.get(k..hend).ok_or(Error::Corrupt)?)?;
            k += n;
        }
        let (id, n) = vli(h.get(k..hend).ok_or(Error::Corrupt)?)?;
        k += n;
        let (psz, n) = vli(h.get(k..hend).ok_or(Error::Corrupt)?)?;
        k += n;
        if id != 0x21 {
            return Err(Error::Unsupported("xz block with a filter other than LZMA2"));
        }
        if psz != 1 || h.get(k).is_none_or(|&d| d > 40) {
            return Err(Error::Corrupt);
        }
        if h[k + 1..hend].iter().any(|&b| b != 0) {
            return Err(Error::Corrupt);
        }
        i += hsize;
        let used = lzma2(&src[i..], out, &mut op)?;
        if let Some(c) = csz {
            if c != used as u64 {
                return Err(Error::Corrupt);
            }
        }
        i += used;
        i += (4 - used % 4) % 4; // block padding
        i = i.checked_add(check_len).filter(|&e| e <= src.len()).ok_or(Error::Corrupt)?;
    }
    Err(Error::TooBig)
}

/// Decompress an xz container or an "LZMA alone" stream (chosen by the magic) into `out`; returns bytes written.
pub fn decompress(src: &[u8], out: &mut [u8]) -> Result<usize> {
    if src.len() >= 6 && src[..6] == [0xfd, b'7', b'z', b'X', b'Z', 0] {
        decompress_xz(src, out)
    } else {
        decompress_alone(src, out)
    }
}
