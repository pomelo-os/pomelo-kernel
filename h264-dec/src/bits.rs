//! RBSP bit reader.  Removes emulation-prevention bytes (00 00 03) on the fly, never panics, never reads out of bounds:
//! reading past the end yields zero bits and marks the reader as overrun, which callers turn into `Error::Truncated`.

use crate::Error;

pub struct Reader<'a> {
    d: &'a [u8],
    pos: usize,
    zeros: u8,
    cache: u32,
    n: u32,
    /// number of unescaped bytes handed to the cache (real + virtual)
    ubytes: usize,
    /// number of real unescaped payload bytes (trailing zero bytes stripped)
    ulen: usize,
    /// bit position of the rbsp_stop_one_bit (u32::MAX if the payload has none)
    stop: usize,
}

impl<'a> Reader<'a> {
    /// `d` is the NAL payload *after* the one-byte NAL header.
    pub fn new(d: &'a [u8]) -> Reader<'a> {
        let mut end = d.len();
        while end > 0 && d[end - 1] == 0 {
            end -= 1;
        }
        let d = &d[..end];
        let (mut zeros, mut removed) = (0u8, 0usize);
        for &b in d {
            if zeros >= 2 && b == 3 {
                removed += 1;
                zeros = 0;
                continue;
            }
            zeros = if b == 0 { zeros.saturating_add(1) } else { 0 };
        }
        let ulen = d.len() - removed;
        let mut stop = usize::MAX;
        // last unescaped byte: if it is the (non-removed) last raw byte it is d[end-1]; an escaped final 03 is removed so then
        // the last real byte is a zero and there is no stop bit.
        if let Some(&last) = d.last() {
            let last_removed = last == 3 && d.len() >= 3 && d[d.len() - 2] == 0 && d[d.len() - 3] == 0 && removed > 0 && {
                // verify by replay (cheap, only for this rare case)
                let mut z = 0u8;
                let mut lr = false;
                for &b in d {
                    lr = false;
                    if z >= 2 && b == 3 {
                        lr = true;
                        z = 0;
                        continue;
                    }
                    z = if b == 0 { z.saturating_add(1) } else { 0 };
                }
                lr
            };
            if !last_removed && last != 0 {
                stop = (ulen - 1) * 8 + 7 - last.trailing_zeros() as usize;
            }
        }
        Reader { d, pos: 0, zeros: 0, cache: 0, n: 0, ubytes: 0, ulen, stop }
    }

    fn next_byte(&mut self) -> u8 {
        self.ubytes += 1;
        if let Some(&b) = self.d.get(self.pos) {
            if self.zeros >= 2 && b == 3 {
                self.zeros = 0;
                self.pos += 1;
                if let Some(&b2) = self.d.get(self.pos) {
                    self.pos += 1;
                    self.zeros = if b2 == 0 { 1 } else { 0 };
                    return b2;
                }
                return 0;
            }
            self.pos += 1;
            self.zeros = if b == 0 { self.zeros.saturating_add(1) } else { 0 };
            b
        } else {
            0
        }
    }

    #[inline]
    fn refill(&mut self) {
        while self.n <= 24 {
            let b = self.next_byte() as u32;
            self.cache |= b << (24 - self.n);
            self.n += 8;
        }
    }

    /// Bits consumed so far.
    #[inline]
    pub fn consumed(&self) -> usize {
        self.ubytes * 8 - self.n as usize
    }

    /// True if more than the real payload has been consumed.
    #[inline]
    pub fn overrun(&self) -> bool {
        self.consumed() > self.ulen * 8
    }

    pub fn check(&self) -> Result<(), Error> {
        if self.overrun() { Err(Error::Truncated) } else { Ok(()) }
    }

    /// H.264 more_rbsp_data(): any data before the stop bit.
    pub fn more_rbsp_data(&self) -> bool {
        self.consumed() < self.stop
    }

    pub fn has_stop_bit(&self) -> bool {
        self.stop != usize::MAX
    }

    #[inline]
    pub fn peek16(&mut self) -> u32 {
        self.refill();
        self.cache >> 16
    }

    #[inline]
    pub fn skip(&mut self, k: u32) {
        debug_assert!(k <= 16);
        self.cache <<= k;
        self.n -= k;
    }

    /// Read `k` bits, 0..=32.
    pub fn bits(&mut self, k: u32) -> u32 {
        if k == 0 {
            return 0;
        }
        if k > 16 {
            let hi = self.bits(k - 16);
            return (hi << 16) | self.bits(16);
        }
        self.refill();
        let v = self.cache >> (32 - k);
        self.cache <<= k;
        self.n -= k;
        v
    }

    #[inline]
    pub fn bit(&mut self) -> bool {
        self.bits(1) != 0
    }

    pub fn ue(&mut self) -> Result<u32, Error> {
        self.refill();
        let lz = self.cache.leading_zeros();
        if lz <= 12 {
            let len = 2 * lz + 1;
            let v = (self.cache >> (32 - len)) - 1;
            self.cache <<= len;
            self.n -= len;
            return self.chk(v);
        }
        if lz > 31 && self.n >= 25 {
            // 25+ zero bits: only valid up to 31 leading zeros; find out if more than 31
            let mut z = 0;
            while z < 32 && !self.bit() {
                z += 1;
            }
            if z >= 32 {
                return Err(if self.overrun() { Error::Truncated } else { Error::Invalid });
            }
            let rest = self.bits(z);
            return self.chk(((1u32 << z) - 1).wrapping_add(rest));
        }
        let mut z = 0u32;
        while z < 32 && !self.bit() {
            z += 1;
        }
        if z >= 32 {
            return Err(if self.overrun() { Error::Truncated } else { Error::Invalid });
        }
        let rest = self.bits(z);
        self.chk(((1u32 << z) - 1).wrapping_add(rest))
    }

    #[inline]
    fn chk(&self, v: u32) -> Result<u32, Error> {
        if self.overrun() { Err(Error::Truncated) } else { Ok(v) }
    }

    pub fn se(&mut self) -> Result<i32, Error> {
        let k = self.ue()?;
        let v = ((k >> 1) as i64 + (k & 1) as i64) as i32; // ceil(k/2) fits: k <= 2^32-2
        Ok(if k & 1 == 1 { v } else { v.wrapping_neg() })
    }

    /// Skip to the next byte boundary (used before I_PCM samples).
    pub fn align(&mut self) {
        let k = self.n % 8;
        self.cache <<= k;
        self.n -= k;
    }
}
