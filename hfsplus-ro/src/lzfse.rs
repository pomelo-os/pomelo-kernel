//! LZFSE stream reader (decompression only), for UDIF chunk type 0x80000007 and decmpfs types 11/12.
//!
//! A stream is a series of blocks, each starting with a four-byte magic:
//! `bvx$` (also accepted: `bvx-`) end of stream; `bvx1` uncompressed block (u32 length, data); `bvxn` LZVN block
//! (u32 raw length, u32 payload length, LZVN payload, see [`crate::lzvn`]); `bvx2` FSE-coded block.
//!
//! The `bvx2` layout below was derived EMPIRICALLY from real data (see docs/DMG.md, "How the bvx2 layout was
//! derived"): no source code of any LZFSE implementation was read.  Layout, all little endian:
//!
//! ```text
//!  0  "bvx2"
//!  4  u32 n_raw                 decoded bytes of this block
//!  8  u64 w0: n_literals:20 | n_literal_payload:20 | n_matches:20 | literal_bits+7: 4 (stored value, bias 7)
//! 16  u64 w1: literal_state[0..4]: 4 x 10 | n_lmd_payload:20 | lmd_bits+7: 4
//! 24  u64 w2: header_size:32 | l_state:10 | m_state:10 | d_state:10
//! 32  frequency table, 360 entries (20 L, 20 M, 64 D, 256 literal), bit packed LSB first (see `read_freqs`),
//!     the header ends at header_size
//!     literal payload (n_literal_payload bytes), then L/M/D payload (n_lmd_payload bytes)
//! ```
//! Both payloads are tANS/FSE bit streams that are read BACKWARDS from their last byte: the valid length in bits
//! is `8 * bytes + (stored - 7)`, a k-bit read takes the k bits just below the current position, the first bit read
//! being the most significant bit of the value.  Table sizes: literals 1024 states (256 symbols), L 64 (20),
//! M 64 (20), D 256 (64); the frequencies of each table add up to its state count.  The states of a symbol are
//! consecutive, symbols in increasing order; for the i-th state of a symbol with frequency f, `X = f + i`, the
//! state reads `nb` bits (smallest nb with `X << nb >= N`) and continues at `(X << nb) - N + bits`.  Literals use
//! four interleaved states (literal i uses state i mod 4).  Per match, in this order: for each of L, M, D: read the
//! new state of that field (with the entry of the OLD state), then read the field's extra bits.  L/M/D = base of
//! the symbol + extra bits; D == 0 repeats the previous distance (every entry sets it, also those with M == 0).  Matches may reach back into the output of
//! earlier blocks of the same stream.  A match entry with M == 0 only carries literals.
//!
//! Safety: input and output are slices; every bit read is bounds checked, every copy is clamped by `n_raw` and the
//! output length, the match loop runs at most `n_matches` (<= 2^20) times, each consuming input bits.
use crate::{lzvn, Error, Result};
use alloc::vec::Vec;

fn le32(b: &[u8], o: usize) -> Result<usize> {
    let s = b.get(o..o + 4).ok_or(Error::Corrupt)?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]) as usize)
}
fn le64(b: &[u8], o: usize) -> Result<u64> {
    let s = b.get(o..o + 8).ok_or(Error::Corrupt)?;
    let mut a = [0u8; 8];
    a.copy_from_slice(s);
    Ok(u64::from_le_bytes(a))
}

const NL: usize = 64; // L and M states
const ND: usize = 256;
const NLIT: usize = 1024;
const SYM_L: usize = 20;
const SYM_M: usize = 20;
const SYM_D: usize = 64;
const SYM_LIT: usize = 256;

const L_EXTRA: [u8; SYM_L] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 3, 5, 8];
const M_EXTRA: [u8; SYM_M] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3, 5, 8, 11];

/// base[i] = base[i-1] + 2^extra[i-1] (the symbol ranges are contiguous).
const fn bases<const N: usize>(extra: &[u8; N]) -> [u32; N] {
    let mut b = [0u32; N];
    let mut i = 1;
    while i < N {
        b[i] = b[i - 1] + (1u32 << extra[i - 1]);
        i += 1;
    }
    b
}
const fn d_extra() -> [u8; SYM_D] {
    let mut e = [0u8; SYM_D];
    let mut i = 0;
    while i < SYM_D {
        e[i] = (i / 4) as u8;
        i += 1;
    }
    e
}
const D_EXTRA: [u8; SYM_D] = d_extra();
const L_BASE: [u32; SYM_L] = bases(&L_EXTRA);
const M_BASE: [u32; SYM_M] = bases(&M_EXTRA);
const D_BASE: [u32; SYM_D] = bases(&D_EXTRA);

/// Backward bit reader over a payload.
struct Bits<'a> {
    b: &'a [u8],
    pos: usize, // bits still available (the next read takes bits [pos-k, pos))
}
impl<'a> Bits<'a> {
    fn new(b: &'a [u8], stored: u64) -> Result<Self> {
        if stored > 7 {
            return Err(Error::Corrupt);
        }
        let total = b.len() * 8;
        let unused = 7 - stored as usize;
        if unused > total {
            return Err(Error::Corrupt);
        }
        Ok(Bits { b, pos: total - unused })
    }
    /// Read k <= 16 bits.
    fn read(&mut self, k: u32) -> Result<u32> {
        if k == 0 {
            return Ok(0);
        }
        let k = k as usize;
        if k > self.pos {
            return Err(Error::Corrupt);
        }
        self.pos -= k;
        let lo = self.pos >> 3;
        let mut v = 0u32;
        for i in 0..4 {
            v |= (*self.b.get(lo + i).unwrap_or(&0) as u32) << (8 * i);
        }
        Ok((v >> (self.pos & 7)) & ((1u32 << k) - 1))
    }
}

/// Packed decode entry: symbol (8 bits), nb (8 bits), base (16 bits).
type Ent = u32;
fn ent(sym: usize, nb: u32, base: u32) -> Ent {
    sym as u32 | nb << 8 | base << 16
}

/// Decode tables of the four FSE alphabets: 1024 + 64 + 64 + 256 entries.
struct Tables {
    v: Vec<Ent>,
}
impl Tables {
    fn new() -> Result<Self> {
        let mut v = Vec::new();
        v.try_reserve_exact(NLIT + 2 * NL + ND).map_err(|_| Error::TooBig)?;
        v.resize(NLIT + 2 * NL + ND, 0);
        Ok(Tables { v })
    }
    fn l(&self) -> &[Ent] {
        &self.v[..NL]
    }
    fn m(&self) -> &[Ent] {
        &self.v[NL..2 * NL]
    }
    fn d(&self) -> &[Ent] {
        &self.v[2 * NL..2 * NL + ND]
    }
    fn lit(&self) -> &[Ent] {
        &self.v[2 * NL + ND..]
    }
}

/// Fill `t` (len = number of states N, a power of two) from the frequencies; they must add up to N.
fn build(t: &mut [Ent], freq: &[u16]) -> Result<()> {
    let n = t.len() as u32;
    let mut at = 0usize;
    for (sym, &f) in freq.iter().enumerate() {
        let f = f as u32;
        for i in 0..f {
            let x = f + i;
            let slot = t.get_mut(at).ok_or(Error::Corrupt)?;
            let mut nb = 0u32;
            while (x << nb) < n {
                nb += 1;
            }
            *slot = ent(sym, nb, (x << nb) - n);
            at += 1;
        }
    }
    if at != t.len() {
        return Err(Error::Corrupt);
    }
    Ok(())
}

/// Frequency table: 360 entries, bit packed LSB first.  Prefix on the low bits selects the form:
/// `0x`: 2 bits, value x (0..1); with b0 the first bit:
/// b0=0: 2 bits, value b1.  b0=1,b1=0: 3 bits, value 2+b2.  b0=b1=1,b2=0: 5 bits, value 4 + (b3,b4).
/// b0=b1=b2=1,b3=0: 8 bits, value 8 + 4 bits.  b0..b3=1: 14 bits, value 24 + 10 bits.
fn read_freqs(tab: &[u8], out: &mut [u16; SYM_L + SYM_M + SYM_D + SYM_LIT]) -> Result<()> {
    let total = tab.len() * 8;
    let mut p = 0usize;
    for o in out.iter_mut() {
        if p + 2 > total {
            return Err(Error::Corrupt);
        }
        let mut x = 0u32;
        for i in 0..4 {
            x |= (*tab.get((p >> 3) + i).unwrap_or(&0) as u32) << (8 * i);
        }
        let x = x >> (p & 7);
        // up to 14 bits are needed: 14 + 7 <= 32
        let (w, v) = if x & 1 == 0 {
            (2, (x >> 1) & 1)
        } else if x & 2 == 0 {
            (3, 2 + ((x >> 2) & 1))
        } else if x & 4 == 0 {
            (5, 4 + ((x >> 3) & 3))
        } else if x & 8 == 0 {
            (8, 8 + ((x >> 4) & 15))
        } else {
            (14, 24 + ((x >> 4) & 1023))
        };
        if p + w > total {
            return Err(Error::Corrupt);
        }
        p += w;
        *o = v as u16;
    }
    Ok(())
}

fn sum(f: &[u16]) -> u32 {
    f.iter().map(|&x| x as u32).sum()
}

/// Per-stream state that survives from block to block.
struct Stream {
    tabs: Tables,
    prev_d: usize,
}

/// Decode one `bvx2` block at `src[ip..]` into `out[op..op + n_raw]`; returns (bytes consumed, n_raw).
fn block2(st: &mut Stream, src: &[u8], ip: usize, out: &mut [u8], op: usize) -> Result<(usize, usize)> {
    let n_raw = le32(src, ip + 4)?;
    let w0 = le64(src, ip + 8)?;
    let w1 = le64(src, ip + 16)?;
    let w2 = le64(src, ip + 24)?;
    let n_lit = (w0 & 0xfffff) as usize;
    let n_litp = ((w0 >> 20) & 0xfffff) as usize;
    let n_match = ((w0 >> 40) & 0xfffff) as usize;
    let lit_bits = w0 >> 60;
    let mut lstate = [0usize; 4];
    for (i, s) in lstate.iter_mut().enumerate() {
        *s = ((w1 >> (10 * i)) & 1023) as usize;
    }
    let n_lmdp = ((w1 >> 40) & 0xfffff) as usize;
    let lmd_bits = w1 >> 60;
    let hdr = (w2 & 0xffff_ffff) as usize;
    let mut sl = ((w2 >> 32) & 1023) as usize;
    let mut sm = ((w2 >> 42) & 1023) as usize;
    let mut sd = ((w2 >> 52) & 1023) as usize;
    if hdr < 32 || sl >= NL || sm >= NL || sd >= ND || lstate.iter().any(|&s| s >= NLIT) {
        return Err(Error::Corrupt);
    }
    let tab = src.get(ip + 32..ip.checked_add(hdr).ok_or(Error::Corrupt)?).ok_or(Error::Corrupt)?;
    let lit_src = src.get(ip + hdr..(ip + hdr).checked_add(n_litp).ok_or(Error::Corrupt)?).ok_or(Error::Corrupt)?;
    let lmd_off = ip + hdr + n_litp;
    let lmd_src = src.get(lmd_off..lmd_off.checked_add(n_lmdp).ok_or(Error::Corrupt)?).ok_or(Error::Corrupt)?;
    let mut fr = [0u16; SYM_L + SYM_M + SYM_D + SYM_LIT];
    read_freqs(tab, &mut fr)?;
    let (fl, rest) = fr.split_at(SYM_L);
    let (fm, rest) = rest.split_at(SYM_M);
    let (fd, flit) = rest.split_at(SYM_D);
    if sum(fl) != NL as u32 || sum(fm) != NL as u32 || sum(fd) != ND as u32 || sum(flit) != NLIT as u32 {
        return Err(Error::Corrupt);
    }
    {
        let v = &mut st.tabs.v;
        build(&mut v[..NL], fl)?;
        build(&mut v[NL..2 * NL], fm)?;
        build(&mut v[2 * NL..2 * NL + ND], fd)?;
        build(&mut v[2 * NL + ND..], flit)?;
    }
    let end = op.checked_add(n_raw).ok_or(Error::TooBig)?;
    if end > out.len() {
        return Err(Error::TooBig);
    }
    let mut lb = Bits::new(lit_src, lit_bits)?;
    let mut mb = Bits::new(lmd_src, lmd_bits)?;
    let mut lit_used = 0usize; // literals consumed so far
    let mut o = op;
    let tl = st.tabs.l();
    let tm = st.tabs.m();
    let td = st.tabs.d();
    let tlit = st.tabs.lit();
    for _ in 0..n_match {
        let e = tl[sl];
        sl = (e >> 16) as usize + mb.read((e >> 8) & 0xff)? as usize;
        let l = L_BASE[(e & 0xff) as usize] as usize + mb.read(L_EXTRA[(e & 0xff) as usize] as u32)? as usize;
        let e = tm[sm];
        sm = (e >> 16) as usize + mb.read((e >> 8) & 0xff)? as usize;
        let m = M_BASE[(e & 0xff) as usize] as usize + mb.read(M_EXTRA[(e & 0xff) as usize] as u32)? as usize;
        let e = td[sd];
        sd = (e >> 16) as usize + mb.read((e >> 8) & 0xff)? as usize;
        let d = D_BASE[(e & 0xff) as usize] as usize + mb.read(D_EXTRA[(e & 0xff) as usize] as u32)? as usize;
        if l > end - o || lit_used + l > n_lit {
            return Err(Error::Corrupt);
        }
        for _ in 0..l {
            let k = lit_used & 3;
            let e = tlit[lstate[k]];
            lstate[k] = (e >> 16) as usize + lb.read((e >> 8) & 0xff)? as usize;
            out[o] = (e & 0xff) as u8;
            o += 1;
            lit_used += 1;
        }
        // D == 0 repeats the previous distance; entries without a match (M == 0) update it as well
        let d = if d == 0 { st.prev_d } else { d };
        st.prev_d = d;
        if m > 0 {
            if d == 0 || d > o || m > end - o {
                return Err(Error::Corrupt);
            }
            for _ in 0..m {
                out[o] = out[o - d];
                o += 1;
            }
        }
    }
    if o != end {
        return Err(Error::Corrupt);
    }
    Ok((hdr + n_litp + n_lmdp, n_raw))
}

/// Decompress a whole stream into `out`; returns the bytes written (input must end with `bvx$`/`bvx-` or exactly
/// at a block end).
pub fn decompress(src: &[u8], out: &mut [u8]) -> Result<usize> {
    let mut ip = 0usize;
    let mut op = 0usize;
    let mut st: Option<Stream> = None;
    while ip < src.len() {
        let magic = src.get(ip..ip + 4).ok_or(Error::Corrupt)?;
        match magic {
            b"bvx$" | b"bvx-" => return Ok(op),
            b"bvx1" => {
                let n = le32(src, ip + 4)?;
                let data = src.get(ip + 8..(ip + 8).saturating_add(n)).ok_or(Error::Corrupt)?;
                out.get_mut(op..op.saturating_add(n)).ok_or(Error::TooBig)?.copy_from_slice(data);
                op += n;
                ip += 8 + n; // n <= slice length here
            }
            b"bvxn" => {
                let raw = le32(src, ip + 4)?;
                let pay = le32(src, ip + 8)?;
                let data = src.get(ip + 12..(ip + 12).saturating_add(pay)).ok_or(Error::Corrupt)?;
                let dst = out.get_mut(op..op.saturating_add(raw)).ok_or(Error::TooBig)?;
                if lzvn::decompress(data, dst)? != raw {
                    return Err(Error::Corrupt);
                }
                op += raw;
                ip += 12 + pay;
            }
            b"bvx2" => {
                if st.is_none() {
                    st = Some(Stream { tabs: Tables::new()?, prev_d: 0 });
                }
                let s = st.as_mut().ok_or(Error::Corrupt)?;
                let (used, raw) = block2(s, src, ip, out, op)?;
                op += raw;
                ip = ip.checked_add(used).ok_or(Error::Corrupt)?; // header_size counts from the block start
            }
            _ => return Err(Error::Corrupt),
        }
    }
    Ok(op)
}
