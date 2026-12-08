//! zlib / raw deflate decoder written from RFC 1950/1951 (canonical Huffman codes decoded bit by bit: small, not fast),
//! into a caller-provided buffer: no allocation, output bounded by the buffer, every read bounds-checked.
use crate::{Error, Result};

const MAXBITS: usize = 15;

struct Huff {
    count: [u16; MAXBITS + 1],
    symbol: [u16; 288],
}

impl Huff {
    /// Build the decoding table; returns the table and the "left" value (<0 over-subscribed, >0 incomplete).
    fn new(lengths: &[u8]) -> (Huff, i32) {
        let mut h = Huff { count: [0; MAXBITS + 1], symbol: [0; 288] };
        for &l in lengths {
            h.count[l as usize] += 1;
        }
        if h.count[0] as usize == lengths.len() {
            return (h, 0);
        }
        let mut left: i32 = 1;
        for len in 1..=MAXBITS {
            left <<= 1;
            left -= h.count[len] as i32;
            if left < 0 {
                return (h, left);
            }
        }
        let mut offs = [0u16; MAXBITS + 2];
        for len in 1..=MAXBITS {
            offs[len + 1] = offs[len] + h.count[len];
        }
        for (sym, &l) in lengths.iter().enumerate() {
            if l != 0 {
                h.symbol[offs[l as usize] as usize] = sym as u16;
                offs[l as usize] += 1;
            }
        }
        (h, left)
    }
}

struct State<'a> {
    src: &'a [u8],
    pos: usize,
    bitbuf: u32,
    bitcnt: u32,
    out: &'a mut [u8],
    outpos: usize,
}

const LBASE: [u16; 29] = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
const LEXT: [u8; 29] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
const DBASE: [u16; 30] = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577];
const DEXT: [u8; 30] = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];

impl State<'_> {
    fn bits(&mut self, need: u32) -> Result<u32> {
        while self.bitcnt < need {
            let b = *self.src.get(self.pos).ok_or(Error::Corrupt)?;
            self.pos += 1;
            self.bitbuf |= (b as u32) << self.bitcnt;
            self.bitcnt += 8;
        }
        let v = self.bitbuf & ((1u32 << need) - 1);
        self.bitbuf >>= need;
        self.bitcnt -= need;
        Ok(v)
    }

    fn decode(&mut self, h: &Huff) -> Result<usize> {
        let (mut code, mut first, mut index) = (0i32, 0i32, 0i32);
        for len in 1..=MAXBITS {
            code |= self.bits(1)? as i32;
            let count = h.count[len] as i32;
            if code - count < first {
                return Ok(h.symbol[(index + (code - first)) as usize] as usize);
            }
            index += count;
            first += count;
            first <<= 1;
            code <<= 1;
        }
        Err(Error::Corrupt)
    }

    fn codes(&mut self, lencode: &Huff, distcode: &Huff) -> Result<()> {
        loop {
            let sym = self.decode(lencode)?;
            if sym < 256 {
                *self.out.get_mut(self.outpos).ok_or(Error::TooBig)? = sym as u8;
                self.outpos += 1;
            } else if sym == 256 {
                return Ok(());
            } else {
                let s = sym - 257;
                if s >= 29 {
                    return Err(Error::Corrupt);
                }
                let len = LBASE[s] as usize + self.bits(LEXT[s] as u32)? as usize;
                let ds = self.decode(distcode)?;
                if ds >= 30 {
                    return Err(Error::Corrupt);
                }
                let dist = DBASE[ds] as usize + self.bits(DEXT[ds] as u32)? as usize;
                if dist > self.outpos {
                    return Err(Error::Corrupt);
                }
                if self.outpos + len > self.out.len() {
                    return Err(Error::TooBig);
                }
                for _ in 0..len {
                    self.out[self.outpos] = self.out[self.outpos - dist];
                    self.outpos += 1;
                }
            }
        }
    }

    fn stored(&mut self) -> Result<()> {
        self.bitbuf = 0;
        self.bitcnt = 0;
        let h = self.src.get(self.pos..self.pos + 4).ok_or(Error::Corrupt)?;
        let len = u16::from_le_bytes([h[0], h[1]]) as usize;
        let nlen = u16::from_le_bytes([h[2], h[3]]);
        if len as u16 != !nlen {
            return Err(Error::Corrupt);
        }
        self.pos += 4;
        let data = self.src.get(self.pos..self.pos + len).ok_or(Error::Corrupt)?;
        let dst = self.out.get_mut(self.outpos..self.outpos + len).ok_or(Error::TooBig)?;
        dst.copy_from_slice(data);
        self.pos += len;
        self.outpos += len;
        Ok(())
    }

    fn fixed(&mut self) -> Result<()> {
        let mut l = [0u8; 288];
        for (i, v) in l.iter_mut().enumerate() {
            *v = if i < 144 { 8 } else if i < 256 { 9 } else if i < 280 { 7 } else { 8 };
        }
        let (lc, _) = Huff::new(&l);
        let (dc, _) = Huff::new(&[5u8; 30]);
        self.codes(&lc, &dc)
    }

    fn dynamic(&mut self) -> Result<()> {
        const ORDER: [usize; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];
        let nlen = self.bits(5)? as usize + 257;
        let ndist = self.bits(5)? as usize + 1;
        let ncode = self.bits(4)? as usize + 4;
        if nlen > 286 || ndist > 30 {
            return Err(Error::Corrupt);
        }
        let mut lengths = [0u8; 320];
        for &o in ORDER.iter().take(ncode) {
            lengths[o] = self.bits(3)? as u8;
        }
        let (lencode, left) = Huff::new(&lengths[..19]);
        if left != 0 {
            return Err(Error::Corrupt);
        }
        let mut lengths = [0u8; 320];
        let mut index = 0;
        while index < nlen + ndist {
            let sym = self.decode(&lencode)?;
            if sym < 16 {
                lengths[index] = sym as u8;
                index += 1;
            } else {
                let (len, rep) = match sym {
                    16 => {
                        if index == 0 {
                            return Err(Error::Corrupt);
                        }
                        (lengths[index - 1], 3 + self.bits(2)? as usize)
                    }
                    17 => (0, 3 + self.bits(3)? as usize),
                    _ => (0, 11 + self.bits(7)? as usize),
                };
                if index + rep > nlen + ndist {
                    return Err(Error::Corrupt);
                }
                for _ in 0..rep {
                    lengths[index] = len;
                    index += 1;
                }
            }
        }
        if lengths[256] == 0 {
            return Err(Error::Corrupt);
        }
        let (lc, left) = Huff::new(&lengths[..nlen]);
        if left < 0 || (left > 0 && nlen - lc.count[0] as usize != 1) {
            return Err(Error::Corrupt);
        }
        let (dc, left) = Huff::new(&lengths[nlen..nlen + ndist]);
        if left < 0 || (left > 0 && ndist - dc.count[0] as usize != 1) {
            return Err(Error::Corrupt);
        }
        self.codes(&lc, &dc)
    }
}

/// Inflate a raw deflate stream.  Returns (bytes written, bytes of `src` consumed).  Output larger than `out` is `TooBig`.
pub fn inflate(src: &[u8], out: &mut [u8]) -> Result<(usize, usize)> {
    let mut s = State { src, pos: 0, bitbuf: 0, bitcnt: 0, out, outpos: 0 };
    loop {
        let last = s.bits(1)?;
        match s.bits(2)? {
            0 => s.stored()?,
            1 => s.fixed()?,
            2 => s.dynamic()?,
            _ => return Err(Error::Corrupt),
        }
        if last == 1 {
            break;
        }
    }
    Ok((s.outpos, s.pos))
}

fn adler32(d: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for c in d.chunks(5552) {
        for &x in c {
            a += x as u32;
            b += a;
        }
        a %= 65521;
        b %= 65521;
    }
    (b << 16) | a
}

/// Decompress a zlib stream (header, deflate, Adler-32 checked when present) into `out`; returns the bytes written.
pub fn zlib_decompress(src: &[u8], out: &mut [u8]) -> Result<usize> {
    if src.len() < 2 {
        return Err(Error::Corrupt);
    }
    let (cmf, flg) = (src[0], src[1]);
    if cmf & 0x0f != 8 || (cmf >> 4) > 7 || ((cmf as u32) << 8 | flg as u32) % 31 != 0 {
        return Err(Error::Corrupt);
    }
    if flg & 0x20 != 0 {
        return Err(Error::Unsupported("zlib stream with a preset dictionary"));
    }
    let (n, used) = inflate(&src[2..], out)?;
    if let Some(t) = src.get(2 + used..2 + used + 4) {
        if u32::from_be_bytes([t[0], t[1], t[2], t[3]]) != adler32(&out[..n]) {
            return Err(Error::Corrupt);
        }
    }
    Ok(n)
}
