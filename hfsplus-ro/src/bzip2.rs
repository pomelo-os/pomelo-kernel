//! bzip2 decompressor written from the published description of the format (Huffman + MTF/RLE2 + BWT + RLE1).
//! Output goes into a caller-provided buffer; memory is one `u32` per block symbol (<= 900 000).  Block CRCs are checked.
use crate::{Error, Result};
use alloc::vec::Vec;

struct Bits<'a> {
    src: &'a [u8],
    pos: usize,
    buf: u64,
    cnt: u32,
}

impl Bits<'_> {
    fn get(&mut self, n: u32) -> Result<u32> {
        // n <= 24
        while self.cnt < n {
            let b = *self.src.get(self.pos).ok_or(Error::Corrupt)?;
            self.pos += 1;
            self.buf = (self.buf << 8) | b as u64;
            self.cnt += 8;
        }
        self.cnt -= n;
        Ok(((self.buf >> self.cnt) & ((1u64 << n) - 1)) as u32)
    }
    fn bit(&mut self) -> Result<u32> {
        self.get(1)
    }
}

struct Table {
    limit: [i32; 23],
    base: [i32; 23],
    perm: [u16; 258],
    min: u32,
}

fn build_table(len: &[u8]) -> Table {
    let (mut min, mut max) = (32u8, 0u8);
    for &l in len {
        min = min.min(l);
        max = max.max(l);
    }
    let mut t = Table { limit: [-1; 23], base: [0; 23], perm: [0; 258], min: min as u32 };
    let mut pp = 0;
    for i in min..=max {
        for (j, &l) in len.iter().enumerate() {
            if l == i {
                t.perm[pp] = j as u16;
                pp += 1;
            }
        }
    }
    let mut cnt = [0i32; 23];
    for &l in len {
        cnt[l as usize + 1] += 1;
    }
    for i in 1..23 {
        cnt[i] += cnt[i - 1];
    }
    let mut vec = 0i32;
    for i in min as usize..=max as usize {
        vec += cnt[i + 1] - cnt[i];
        t.limit[i] = vec - 1;
        vec <<= 1;
    }
    for i in min as usize + 1..=max as usize {
        t.base[i] = ((t.limit[i - 1] + 1) << 1) - cnt[i];
    }
    t.base[min as usize] = 0 - cnt[min as usize];
    t
}

fn sym(b: &mut Bits, t: &Table) -> Result<usize> {
    let mut zn = t.min;
    let mut zvec = b.get(zn)? as i32;
    loop {
        if zn > 20 {
            return Err(Error::Corrupt);
        }
        if zvec <= t.limit[zn as usize] {
            break;
        }
        zn += 1;
        zvec = (zvec << 1) | b.bit()? as i32;
    }
    let idx = zvec - t.base[zn as usize];
    if !(0..258).contains(&idx) {
        return Err(Error::Corrupt);
    }
    Ok(t.perm[idx as usize] as usize)
}

fn crc_table() -> [u32; 256] {
    let mut t = [0u32; 256];
    for (i, e) in t.iter_mut().enumerate() {
        let mut c = (i as u32) << 24;
        for _ in 0..8 {
            c = if c & 0x8000_0000 != 0 { (c << 1) ^ 0x04c1_1db7 } else { c << 1 };
        }
        *e = c;
    }
    t
}

/// Decompress one bzip2 stream into `out`; returns the bytes written.  Output beyond `out` is `TooBig`.
pub fn decompress(src: &[u8], out: &mut [u8]) -> Result<usize> {
    if src.len() < 4 || &src[..3] != b"BZh" || !(b'1'..=b'9').contains(&src[3]) {
        return Err(Error::Corrupt);
    }
    let block_max = (src[3] - b'0') as usize * 100_000;
    let mut b = Bits { src, pos: 4, buf: 0, cnt: 0 };
    let crct = crc_table();
    let mut tt: Vec<u32> = Vec::new();
    tt.try_reserve_exact(block_max).map_err(|_| Error::TooBig)?;
    let mut o = 0usize;
    loop {
        let m1 = b.get(24)?;
        let m2 = b.get(24)?;
        if m1 == 0x177245 && m2 == 0x385090 {
            return Ok(o); // end of stream (the combined CRC is not checked: every block CRC is)
        }
        if m1 != 0x314159 || m2 != 0x265359 {
            return Err(Error::Corrupt);
        }
        let want_crc = (b.get(16)? << 16) | b.get(16)?;
        if b.bit()? != 0 {
            return Err(Error::Unsupported("bzip2 randomised block (obsolete)"));
        }
        let orig_ptr = b.get(24)? as usize;
        // symbol map
        let used16 = b.get(16)?;
        let mut seq = [0u8; 256];
        let mut n_in_use = 0usize;
        for i in 0..16 {
            if used16 & (0x8000 >> i) != 0 {
                let u = b.get(16)?;
                for j in 0..16 {
                    if u & (0x8000 >> j) != 0 {
                        seq[n_in_use] = (i * 16 + j) as u8;
                        n_in_use += 1;
                    }
                }
            }
        }
        if n_in_use == 0 {
            return Err(Error::Corrupt);
        }
        let alpha = n_in_use + 2;
        let n_groups = b.get(3)? as usize;
        if !(2..=6).contains(&n_groups) {
            return Err(Error::Corrupt);
        }
        let n_sel = b.get(15)? as usize;
        if n_sel == 0 {
            return Err(Error::Corrupt);
        }
        let mut mtf_sel: [u8; 6] = [0, 1, 2, 3, 4, 5];
        let mut selectors: Vec<u8> = Vec::new();
        selectors.try_reserve_exact(n_sel.min(18002)).map_err(|_| Error::TooBig)?;
        for _ in 0..n_sel {
            let mut j = 0usize;
            while b.bit()? == 1 {
                j += 1;
                if j >= n_groups {
                    return Err(Error::Corrupt);
                }
            }
            let v = mtf_sel[j];
            mtf_sel.copy_within(0..j, 1);
            mtf_sel[0] = v;
            if selectors.len() < 18002 {
                selectors.push(v);
            }
        }
        let mut tables: Vec<Table> = Vec::new();
        for _ in 0..n_groups {
            let mut len = [0u8; 258];
            let mut cur = b.get(5)? as i32;
            for l in len.iter_mut().take(alpha) {
                loop {
                    if !(1..=20).contains(&cur) {
                        return Err(Error::Corrupt);
                    }
                    if b.bit()? == 0 {
                        break;
                    }
                    if b.bit()? == 0 {
                        cur += 1;
                    } else {
                        cur -= 1;
                    }
                }
                *l = cur as u8;
            }
            tables.push(build_table(&len[..alpha]));
        }
        // MTF + RLE2 decode
        let eob = n_in_use + 1;
        let mut mtf = seq;
        let mut unz = [0u32; 256];
        tt.clear();
        let (mut run, mut run_n) = (0usize, 1usize);
        let (mut sel_i, mut left) = (0usize, 0usize);
        let mut table = &tables[0];
        loop {
            if left == 0 {
                let s = *selectors.get(sel_i).ok_or(Error::Corrupt)? as usize;
                table = tables.get(s).ok_or(Error::Corrupt)?;
                sel_i += 1;
                left = 50;
            }
            left -= 1;
            let s = sym(&mut b, table)?;
            if s <= 1 {
                if run_n > (1 << 21) {
                    return Err(Error::Corrupt);
                }
                run += run_n << s;
                run_n <<= 1;
                continue;
            }
            if run > 0 {
                if tt.len() + run > block_max {
                    return Err(Error::Corrupt);
                }
                let by = mtf[0];
                unz[by as usize] += run as u32;
                tt.resize(tt.len() + run, by as u32);
                run = 0;
                run_n = 1;
            }
            if s == eob {
                break;
            }
            let idx = s - 1;
            if idx >= n_in_use || tt.len() >= block_max {
                return Err(Error::Corrupt);
            }
            let by = mtf[idx];
            mtf.copy_within(0..idx, 1);
            mtf[0] = by;
            unz[by as usize] += 1;
            tt.push(by as u32);
        }
        let n = tt.len();
        if n == 0 || orig_ptr >= n {
            return Err(Error::Corrupt);
        }
        // inverse BWT
        let mut cf = [0u32; 257];
        for i in 0..256 {
            cf[i + 1] = cf[i] + unz[i];
        }
        for i in 0..n {
            let uc = (tt[i] & 0xff) as usize;
            let at = cf[uc] as usize;
            tt[at] |= (i as u32) << 8;
            cf[uc] += 1;
        }
        let mut tpos = (tt[orig_ptr] >> 8) as usize;
        // output with RLE1 decoding and CRC
        let mut crc = 0xffff_ffffu32;
        let (mut prev, mut rep) = (-1i32, 0u32);
        let mut emit = |by: u8, o: &mut usize| -> Result<()> {
            *out.get_mut(*o).ok_or(Error::TooBig)? = by;
            *o += 1;
            crc = (crc << 8) ^ crct[((crc >> 24) as u8 ^ by) as usize];
            Ok(())
        };
        for _ in 0..n {
            let e = *tt.get(tpos).ok_or(Error::Corrupt)?;
            tpos = (e >> 8) as usize;
            let ch = (e & 0xff) as u8;
            if rep == 4 {
                for _ in 0..ch {
                    emit(prev as u8, &mut o)?;
                }
                rep = 0;
                prev = -1;
                continue;
            }
            if ch as i32 == prev {
                rep += 1;
            } else {
                rep = 1;
                prev = ch as i32;
            }
            emit(ch, &mut o)?;
        }
        if !crc != want_crc {
            return Err(Error::Corrupt);
        }
    }
}
