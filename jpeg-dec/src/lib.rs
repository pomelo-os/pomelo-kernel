// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Baseline sequential JPEG decoder (SOF0, and SOF1 when 8-bit Huffman), 1 or 3 components, 4:4:4 / 4:2:0 / 4:2:2 / 4:4:0,
//! restart markers, JFIF/EXIF/any APPn skipped.  Integer arithmetic only (no F extension needed), `no_std`, **no alloc**,
//! `forbid(unsafe_code)`.  The decoder borrows the compressed bytes and writes one MCU row (8 or 16 pixel rows) at a time into
//! a caller-provided buffer, so a 1080p image needs only `width * bytes_per_pixel * 16` bytes of output buffer.
//!
//! Rejected with a specific [`Error`]: progressive (SOF2), lossless, arithmetic coding, 12-bit precision, DNL, non-interleaved
//! multi-scan baseline, 2/4 components (CMYK), unusual sampling factors, more than 2+2 Huffman tables, dimensions > [`MAX_DIM`].
//!
//! Memory: `size_of::<Decoder>()` (about 6.5 KiB, independent of the image) + about 1 KiB of stack in [`Decoder::next_rows`]
//! + the caller's output buffer.  No heap.  Work is bounded by the input length: every loop either advances over the input or
//! has a constant bound, and consuming bits past the end of the data is an error (so a tiny file claiming 16384x16384 pixels
//! stops at the first MCU that needs data).
//!
//! Chroma upsampling is replication (box), the IDCT is the libjpeg "islow" LLM integer algorithm; see docs/MEDIA.md for accuracy.
//! Arithmetic inside the IDCT wraps for coefficients no valid encoder can produce, so hostile input gives garbage pixels, never a panic.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::fmt;

/// Largest accepted width or height in pixels.
pub const MAX_DIM: usize = 16384;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Does not start with SOI.
    NotJpeg,
    /// Ran out of input (header, or entropy data consumed past the end).
    Truncated,
    /// Malformed marker segment / header field.
    BadHeader,
    /// Invalid Huffman table definition or an undefined code in the entropy data.
    BadHuffman,
    /// Invalid entropy-coded data (coefficient index overflow, bad DC size, missing restart marker).
    BadData,
    /// SOF2 (progressive) - deliberately not supported.
    Progressive,
    /// Arithmetic coding (SOF9..SOF15, DAC).
    Arithmetic,
    /// Valid JPEG feature this decoder does not implement (12 bit, lossless, CMYK, odd sampling, multi-scan, DNL ...).
    Unsupported,
    /// Width or height is 0 or above [`MAX_DIM`].
    BadDimensions,
    /// A scan refers to a quantisation or Huffman table that was never defined.
    MissingTable,
    /// The output buffer is smaller than needed.
    BufferTooSmall,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Error::NotJpeg => "not a JPEG (no SOI)",
            Error::Truncated => "truncated data",
            Error::BadHeader => "malformed header",
            Error::BadHuffman => "bad Huffman table or code",
            Error::BadData => "corrupt entropy data",
            Error::Progressive => "progressive JPEG is not supported",
            Error::Arithmetic => "arithmetic-coded JPEG is not supported",
            Error::Unsupported => "unsupported JPEG feature",
            Error::BadDimensions => "image dimensions out of range",
            Error::MissingTable => "scan uses an undefined table",
            Error::BufferTooSmall => "output buffer too small",
        })
    }
}

/// Output pixel format.  RGB565 is stored as little-endian u16 (`R5 G6 B5`, R in the top bits).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PixelFormat {
    Gray8,
    Rgb565,
    Rgb888,
}

impl PixelFormat {
    pub const fn bytes_per_pixel(self) -> usize {
        match self {
            PixelFormat::Gray8 => 1,
            PixelFormat::Rgb565 => 2,
            PixelFormat::Rgb888 => 3,
        }
    }
}

/// Image facts available after [`Decoder::new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Info {
    pub width: usize,
    pub height: usize,
    /// 1 (grey) or 3 (YCbCr).
    pub components: usize,
    /// Luma sampling factors (h, v): (1,1)=4:4:4, (2,1)=4:2:2, (2,2)=4:2:0, (1,2)=4:4:0.
    pub luma_sampling: (u8, u8),
    /// Restart interval in MCUs (0 = none).
    pub restart_interval: usize,
}

const ZIGZAG: [u8; 64] = [
    0, 1, 8, 16, 9, 2, 3, 10, 17, 24, 32, 25, 18, 11, 4, 5, 12, 19, 26, 33, 40, 48, 41, 34, 27, 20, 13, 6, 7, 14, 21, 28, 35, 42,
    49, 56, 57, 50, 43, 36, 29, 22, 15, 23, 30, 37, 44, 51, 58, 59, 52, 45, 38, 31, 39, 46, 53, 60, 61, 54, 47, 55, 62, 63,
];

const FAST_BITS: u32 = 9;

#[derive(Clone)]
struct Huff {
    present: bool,
    /// (len << 8) | symbol for codes of length <= FAST_BITS, else 0.
    fast: [u16; 1 << FAST_BITS],
    maxcode: [i32; 17],
    valptr: [i32; 17],
    vals: [u8; 256],
}

impl Huff {
    const fn empty() -> Huff {
        Huff { present: false, fast: [0; 1 << FAST_BITS], maxcode: [-1; 17], valptr: [0; 17], vals: [0; 256] }
    }
    /// Build in place (a by-value return would put two 1.4 KiB tables on the stack).
    fn build(h: &mut Huff, counts: &[u8; 16], vals: &[u8]) -> Result<(), Error> {
        let total: usize = counts.iter().map(|&c| c as usize).sum();
        if total == 0 || total > 256 || vals.len() < total {
            return Err(Error::BadHuffman);
        }
        h.fast.fill(0);
        h.maxcode = [-1; 17];
        h.valptr = [0; 17];
        h.present = false;
        h.vals[..total].copy_from_slice(&vals[..total]);
        let mut code: u32 = 0;
        let mut k: usize = 0;
        for l in 1..=16usize {
            let n = counts[l - 1] as usize;
            h.valptr[l] = k as i32 - code as i32;
            for _ in 0..n {
                if code >= (1u32 << l) {
                    return Err(Error::BadHuffman); // over-subscribed
                }
                if (l as u32) <= FAST_BITS {
                    let base = (code << (FAST_BITS - l as u32)) as usize;
                    let cnt = 1usize << (FAST_BITS - l as u32);
                    let e = ((l as u16) << 8) | h.vals[k] as u16;
                    for f in &mut h.fast[base..base + cnt] {
                        *f = e;
                    }
                }
                code += 1;
                k += 1;
            }
            h.maxcode[l] = if n > 0 { code as i32 - 1 } else { -1 };
            code <<= 1;
        }
        h.present = true;
        Ok(())
    }
}

/// MSB-first entropy bit reader with 0xFF00 unstuffing.  Past the end or at a marker it feeds zero bits and counts them in
/// `fake`; consuming any of them is `Truncated`/`BadData` (checked by `overrun`).
struct Bits<'a> {
    data: &'a [u8],
    pos: usize,
    buf: u32,
    n: u32,
    fake: u32,
}

impl<'a> Bits<'a> {
    fn refill(&mut self) {
        while self.n <= 24 {
            let mut b = 0u8;
            let mut real = false;
            if let Some(&x) = self.data.get(self.pos) {
                if x != 0xFF {
                    b = x;
                    self.pos += 1;
                    real = true;
                } else if self.data.get(self.pos + 1) == Some(&0) {
                    b = 0xFF;
                    self.pos += 2;
                    real = true;
                }
            }
            if !real {
                self.fake = self.fake.saturating_add(8);
            }
            self.buf |= (b as u32) << (24 - self.n);
            self.n += 8;
        }
    }
    #[inline]
    fn consume(&mut self, k: u32) {
        self.buf <<= k;
        self.n -= k;
    }
    #[inline]
    fn overrun(&self) -> bool {
        self.n < self.fake
    }
    fn get(&mut self, k: u32) -> u32 {
        if k == 0 {
            return 0;
        }
        self.refill();
        let v = self.buf >> (32 - k);
        self.consume(k);
        v
    }
    fn decode(&mut self, h: &Huff) -> Result<u8, Error> {
        self.refill();
        let e = h.fast[(self.buf >> (32 - FAST_BITS)) as usize];
        if e != 0 {
            self.consume((e >> 8) as u32);
            return Ok(e as u8);
        }
        for l in (FAST_BITS as usize + 1)..=16 {
            let code = (self.buf >> (32 - l as u32)) as i32;
            if h.maxcode[l] >= 0 && code <= h.maxcode[l] {
                let idx = (code + h.valptr[l]) as usize;
                self.consume(l as u32);
                return h.vals.get(idx).copied().ok_or(Error::BadHuffman);
            }
        }
        Err(Error::BadHuffman)
    }
    fn reset(&mut self) {
        self.buf = 0;
        self.n = 0;
        self.fake = 0;
    }
}

#[inline]
fn extend(v: u32, s: u32) -> i32 {
    // s in 1..=15
    if v < (1 << (s - 1)) { v as i32 - (1 << s) + 1 } else { v as i32 }
}

/// Streaming baseline JPEG decoder.  See the crate docs.
pub struct Decoder<'a> {
    bits: Bits<'a>,
    width: usize,
    height: usize,
    ncomp: usize,
    hy: usize,
    vy: usize,
    quant: [[u16; 64]; 4],
    quant_ok: [bool; 4],
    qsel: [u8; 3],
    cid: [u8; 3],
    dc: [Huff; 2],
    ac: [Huff; 2],
    dc_sel: [u8; 3],
    ac_sel: [u8; 3],
    restart: usize,
    mcus_w: usize,
    mcus_h: usize,
    next_mcu_row: usize,
    mcu_count: usize,
    pred: [i32; 3],
    failed: Option<Error>,
}

struct Seg<'a>(&'a [u8]);

impl<'a> Decoder<'a> {
    /// Parse headers up to and including SOS.  Never allocates; `data` must outlive the decoder.
    pub fn new(data: &'a [u8]) -> Result<Decoder<'a>, Error> {
        if data.len() < 2 || data[0] != 0xFF || data[1] != 0xD8 {
            return Err(Error::NotJpeg);
        }
        let mut d = Decoder {
            bits: Bits { data, pos: 0, buf: 0, n: 0, fake: 0 },
            width: 0,
            height: 0,
            ncomp: 0,
            hy: 1,
            vy: 1,
            quant: [[0; 64]; 4],
            quant_ok: [false; 4],
            qsel: [0; 3],
            cid: [0; 3],
            dc: [Huff::empty(), Huff::empty()],
            ac: [Huff::empty(), Huff::empty()],
            dc_sel: [0; 3],
            ac_sel: [0; 3],
            restart: 0,
            mcus_w: 0,
            mcus_h: 0,
            next_mcu_row: 0,
            mcu_count: 0,
            pred: [0; 3],
            failed: None,
        };
        let mut pos = 2usize;
        let mut have_sof = false;
        // every iteration advances pos by at least 2
        loop {
            // find next marker: 0xFF, skip fill 0xFF
            if *data.get(pos).ok_or(Error::Truncated)? != 0xFF {
                return Err(Error::BadHeader);
            }
            while *data.get(pos).ok_or(Error::Truncated)? == 0xFF {
                pos += 1;
            }
            let m = *data.get(pos).ok_or(Error::Truncated)?;
            pos += 1;
            match m {
                0x00 => return Err(Error::BadHeader),
                0x01 | 0xD0..=0xD7 => continue, // standalone
                0xD8 => return Err(Error::BadHeader),
                0xD9 => return Err(Error::Truncated), // EOI before SOS
                _ => {}
            }
            let lh = data.get(pos..pos + 2).ok_or(Error::Truncated)?;
            let len = ((lh[0] as usize) << 8) | lh[1] as usize;
            if len < 2 {
                return Err(Error::BadHeader);
            }
            let seg = Seg(data.get(pos + 2..pos + len).ok_or(Error::Truncated)?);
            pos += len;
            match m {
                0xC0 | 0xC1 => {
                    if have_sof {
                        return Err(Error::BadHeader);
                    }
                    d.parse_sof(seg.0)?;
                    have_sof = true;
                }
                0xC2 => return Err(Error::Progressive),
                0xC3 | 0xC5..=0xC8 => return Err(Error::Unsupported),
                0xC9..=0xCB | 0xCC..=0xCF => return Err(Error::Arithmetic),
                0xC4 => d.parse_dht(seg.0)?,
                0xDB => d.parse_dqt(seg.0)?,
                0xDD => {
                    if seg.0.len() != 2 {
                        return Err(Error::BadHeader);
                    }
                    d.restart = ((seg.0[0] as usize) << 8) | seg.0[1] as usize;
                }
                0xDA => {
                    if !have_sof {
                        return Err(Error::BadHeader);
                    }
                    d.parse_sos(seg.0)?;
                    d.bits.pos = pos;
                    return Ok(d);
                }
                0xDC => return Err(Error::Unsupported), // DNL
                _ => {}                                 // APPn, COM, others: skipped
            }
        }
    }

    fn parse_sof(&mut self, s: &[u8]) -> Result<(), Error> {
        if s.len() < 6 {
            return Err(Error::BadHeader);
        }
        if s[0] != 8 {
            return Err(Error::Unsupported);
        }
        let h = ((s[1] as usize) << 8) | s[2] as usize;
        let w = ((s[3] as usize) << 8) | s[4] as usize;
        let n = s[5] as usize;
        if w == 0 || h == 0 || w > MAX_DIM || h > MAX_DIM {
            return Err(Error::BadDimensions);
        }
        if n != 1 && n != 3 {
            return Err(Error::Unsupported);
        }
        if s.len() != 6 + 3 * n {
            return Err(Error::BadHeader);
        }
        let mut samp = [(0usize, 0usize); 3];
        for i in 0..n {
            let c = &s[6 + 3 * i..9 + 3 * i];
            let (hh, vv) = ((c[1] >> 4) as usize, (c[1] & 15) as usize);
            if hh == 0 || vv == 0 || hh > 4 || vv > 4 || c[2] > 3 {
                return Err(Error::BadHeader);
            }
            samp[i] = (hh, vv);
            self.qsel[i] = c[2];
            self.cid[i] = c[0];
        }
        if n == 3 {
            if samp[1] != (1, 1) || samp[2] != (1, 1) || samp[0].0 > 2 || samp[0].1 > 2 {
                return Err(Error::Unsupported);
            }
            self.hy = samp[0].0;
            self.vy = samp[0].1;
            if samp[1].0 != 1 {
                return Err(Error::Unsupported);
            }
        } else {
            self.hy = 1;
            self.vy = 1; // single component: MCU is one block whatever the declared factors
        }
        self.width = w;
        self.height = h;
        self.ncomp = n;
        self.mcus_w = w.div_ceil(8 * self.hy);
        self.mcus_h = h.div_ceil(8 * self.vy);
        Ok(())
    }

    fn parse_dqt(&mut self, mut s: &[u8]) -> Result<(), Error> {
        while !s.is_empty() {
            let pq = s[0] >> 4;
            let tq = (s[0] & 15) as usize;
            if pq > 1 || tq > 3 {
                return Err(Error::BadHeader);
            }
            let sz = if pq == 0 { 64 } else { 128 };
            if s.len() < 1 + sz {
                return Err(Error::BadHeader);
            }
            for i in 0..64 {
                let v = if pq == 0 { s[1 + i] as u16 } else { ((s[1 + 2 * i] as u16) << 8) | s[2 + 2 * i] as u16 };
                if v == 0 {
                    return Err(Error::BadHeader);
                }
                self.quant[tq][ZIGZAG[i] as usize] = v;
            }
            self.quant_ok[tq] = true;
            s = &s[1 + sz..];
        }
        Ok(())
    }

    fn parse_dht(&mut self, mut s: &[u8]) -> Result<(), Error> {
        while !s.is_empty() {
            if s.len() < 17 {
                return Err(Error::BadHeader);
            }
            let tc = s[0] >> 4;
            let th = (s[0] & 15) as usize;
            if tc > 1 || th > 3 {
                return Err(Error::BadHeader);
            }
            if th > 1 {
                return Err(Error::Unsupported);
            }
            let mut counts = [0u8; 16];
            counts.copy_from_slice(&s[1..17]);
            let total: usize = counts.iter().map(|&c| c as usize).sum();
            if total > 256 || s.len() < 17 + total {
                return Err(Error::BadHeader);
            }
            let h = if tc == 0 { &mut self.dc[th] } else { &mut self.ac[th] };
            Huff::build(h, &counts, &s[17..17 + total])?;
            s = &s[17 + total..];
        }
        Ok(())
    }

    fn parse_sos(&mut self, s: &[u8]) -> Result<(), Error> {
        if s.is_empty() || s[0] as usize != self.ncomp {
            return Err(if s.first().is_some_and(|&n| (n as usize) < self.ncomp && n >= 1) { Error::Unsupported } else { Error::BadHeader });
        }
        let n = self.ncomp;
        if s.len() != 1 + 2 * n + 3 {
            return Err(Error::BadHeader);
        }
        for i in 0..n {
            if s[1 + 2 * i] != self.cid[i] {
                return Err(Error::Unsupported); // scan component order differs from the frame's
            }
            let t = s[2 + 2 * i];
            let (td, ta) = ((t >> 4) as usize, (t & 15) as usize);
            if td > 1 || ta > 1 {
                return Err(Error::Unsupported);
            }
            if !self.dc[td].present || !self.ac[ta].present {
                return Err(Error::MissingTable);
            }
            if !self.quant_ok[self.qsel[i] as usize] {
                return Err(Error::MissingTable);
            }
            self.dc_sel[i] = td as u8;
            self.ac_sel[i] = ta as u8;
        }
        let t = &s[1 + 2 * n..];
        if t[0] != 0 || t[1] != 63 || t[2] != 0 {
            return Err(Error::Unsupported);
        }
        Ok(())
    }

    pub fn info(&self) -> Info {
        Info {
            width: self.width,
            height: self.height,
            components: self.ncomp,
            luma_sampling: (self.hy as u8, self.vy as u8),
            restart_interval: self.restart,
        }
    }

    /// Pixel rows produced per call of [`next_rows`](Self::next_rows) (8 or 16; the last call may give fewer).
    pub fn mcu_rows_height(&self) -> usize {
        8 * self.vy
    }

    /// Output buffer size needed for one `next_rows` call.
    pub fn row_buffer_len(&self, fmt: PixelFormat) -> usize {
        self.width * self.mcu_rows_height() * fmt.bytes_per_pixel()
    }

    /// Number of pixel rows already delivered.
    pub fn rows_done(&self) -> usize {
        (self.next_mcu_row * self.mcu_rows_height()).min(self.height)
    }

    /// Decode the next MCU row into `out` (tightly packed rows of `width * bpp` bytes).  Returns the number of pixel rows
    /// written (`mcu_rows_height()`, or fewer for the last strip) or `Ok(0)` when the image is complete.  After an error the
    /// decoder is poisoned and returns the same error.
    pub fn next_rows(&mut self, fmt: PixelFormat, out: &mut [u8]) -> Result<usize, Error> {
        if let Some(e) = self.failed {
            return Err(e);
        }
        if self.next_mcu_row >= self.mcus_h {
            return Ok(0);
        }
        let mh = self.mcu_rows_height();
        let rows = mh.min(self.height - self.next_mcu_row * mh);
        let bpp = fmt.bytes_per_pixel();
        if out.len() < rows * self.width * bpp {
            return Err(Error::BufferTooSmall);
        }
        match self.decode_row(fmt, out, rows) {
            Ok(()) => {
                self.next_mcu_row += 1;
                Ok(rows)
            }
            Err(e) => {
                self.failed = Some(e);
                Err(e)
            }
        }
    }

    /// Convenience: decode the whole image into `out` (`width * height * bpp` bytes, tightly packed).
    pub fn decode_to(&mut self, fmt: PixelFormat, out: &mut [u8]) -> Result<(), Error> {
        let stride = self.width.checked_mul(fmt.bytes_per_pixel()).ok_or(Error::BadDimensions)?;
        let total = stride.checked_mul(self.height).ok_or(Error::BadDimensions)?;
        if out.len() < total {
            return Err(Error::BufferTooSmall);
        }
        loop {
            let done = self.rows_done();
            let n = self.next_rows(fmt, &mut out[done * stride..total])?;
            if n == 0 {
                return Ok(());
            }
        }
    }

    fn restart_sync(&mut self) -> Result<(), Error> {
        self.bits.reset();
        let d = self.bits.data;
        let mut p = self.bits.pos;
        while p + 1 < d.len() {
            if d[p] == 0xFF && (0xD0..=0xD7).contains(&d[p + 1]) {
                self.bits.pos = p + 2;
                self.pred = [0; 3];
                return Ok(());
            }
            p += 1;
        }
        self.bits.pos = d.len();
        Err(Error::BadData)
    }

    fn decode_row(&mut self, fmt: PixelFormat, out: &mut [u8], rows: usize) -> Result<(), Error> {
        let (hy, vy) = (self.hy, self.vy);
        let (mw, mh) = (8 * hy, 8 * vy);
        let bpp = fmt.bytes_per_pixel();
        let stride = self.width * bpp;
        let mut ybuf = [0u8; 256];
        let mut cb = [0u8; 64];
        let mut cr = [0u8; 64];
        for mx in 0..self.mcus_w {
            if self.restart > 0 && self.mcu_count > 0 && self.mcu_count % self.restart == 0 {
                self.restart_sync()?;
            }
            self.mcu_count += 1;
            for by in 0..vy {
                for bx in 0..hy {
                    self.block(0, &mut ybuf[by * 8 * 16 + bx * 8..], 16)?;
                }
            }
            if self.ncomp == 3 {
                self.block(1, &mut cb, 8)?;
                self.block(2, &mut cr, 8)?;
            }
            // convert into the output rows
            let x0 = mx * mw;
            let cols = mw.min(self.width - x0);
            let (sx, sy) = (hy - 1, vy - 1);
            // chroma contributions computed once per chroma sample (shared by hy*vy pixels)
            let (mut rc, mut gc, mut bc) = ([0i16; 64], [0i16; 64], [0i16; 64]);
            if self.ncomp == 3 {
                for i in 0..64 {
                    let (b, r) = (cb[i] as i32 - 128, cr[i] as i32 - 128);
                    rc[i] = ((91881 * r + 32768) >> 16) as i16;
                    gc[i] = ((-22554 * b - 46802 * r + 32768) >> 16) as i16;
                    bc[i] = ((116130 * b + 32768) >> 16) as i16;
                }
            }
            let color = self.ncomp == 3;
            for py in 0..rows.min(mh) {
                let row = &mut out[py * stride + x0 * bpp..py * stride + (x0 + cols) * bpp];
                let yrow = &ybuf[py * 16..py * 16 + cols];
                let crow = (py >> sy) * 8;
                match fmt {
                    PixelFormat::Gray8 => row.copy_from_slice(yrow),
                    PixelFormat::Rgb888 => {
                        for (px, (o, &y)) in row.chunks_exact_mut(3).zip(yrow).enumerate() {
                            let y = y as i32;
                            if color {
                                let ci = crow + (px >> sx);
                                o[0] = clamp8(y + rc[ci] as i32);
                                o[1] = clamp8(y + gc[ci] as i32);
                                o[2] = clamp8(y + bc[ci] as i32);
                            } else {
                                o.fill(y as u8);
                            }
                        }
                    }
                    PixelFormat::Rgb565 => {
                        for (px, (o, &y)) in row.chunks_exact_mut(2).zip(yrow).enumerate() {
                            let y = y as i32;
                            let (r, g, b) = if color {
                                let ci = crow + (px >> sx);
                                (clamp8(y + rc[ci] as i32), clamp8(y + gc[ci] as i32), clamp8(y + bc[ci] as i32))
                            } else {
                                (y as u8, y as u8, y as u8)
                            };
                            let v = ((r as u16 & 0xF8) << 8) | ((g as u16 & 0xFC) << 3) | (b as u16 >> 3);
                            o[0] = v as u8;
                            o[1] = (v >> 8) as u8;
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Decode, dequantise and inverse-transform one block of component `c` into `out` (stride `stride`).
    fn block(&mut self, c: usize, out: &mut [u8], stride: usize) -> Result<(), Error> {
        let (dci, aci) = (self.dc_sel[c] as usize, self.ac_sel[c] as usize);
        let q = &self.quant[self.qsel[c] as usize];
        let bits = &mut self.bits;
        let mut coef = [0i32; 64];
        let s = bits.decode(&self.dc[dci])? as u32;
        if s > 11 {
            return Err(Error::BadData);
        }
        let v = bits.get(s);
        let diff = if s == 0 { 0 } else { extend(v, s) };
        self.pred[c] = (self.pred[c] + diff).clamp(-(1 << 20), 1 << 20);
        coef[0] = self.pred[c].saturating_mul(q[0] as i32).clamp(-32768, 32767);
        let mut last = 0usize;
        let mut k = 1usize;
        while k < 64 {
            let rs = bits.decode(&self.ac[aci])?;
            if bits.overrun() {
                return Err(Error::Truncated);
            }
            let (r, s) = ((rs >> 4) as usize, (rs & 15) as u32);
            if s == 0 {
                if r == 15 {
                    k += 16;
                    continue;
                }
                break;
            }
            k += r;
            if k > 63 || s > 14 {
                return Err(Error::BadData);
            }
            let v = bits.get(s);
            let z = ZIGZAG[k] as usize;
            coef[z] = (extend(v, s) * q[z] as i32).clamp(-32768, 32767);
            last = k;
            k += 1;
        }
        if bits.overrun() {
            return Err(Error::Truncated);
        }
        if last == 0 {
            let v = (((coef[0] + 4) >> 3) + 128).clamp(0, 255) as u8;
            for r in 0..8 {
                out[r * stride..r * stride + 8].fill(v);
            }
        } else {
            idct(&coef, out, stride);
        }
        Ok(())
    }
}

#[inline]
fn clamp8(v: i32) -> u8 {
    v.clamp(0, 255) as u8
}

const F_0_298: i32 = 2446;
const F_0_390: i32 = 3196;
const F_0_541: i32 = 4433;
const F_0_765: i32 = 6270;
const F_0_899: i32 = 7373;
const F_1_175: i32 = 9633;
const F_1_501: i32 = 12299;
const F_1_847: i32 = 15137;
const F_1_961: i32 = 16069;
const F_2_053: i32 = 16819;
const F_2_562: i32 = 20995;
const F_3_072: i32 = 25172;

/// One 1-D LLM pass over 8 values, returns the 8 outputs before descaling (scaled by 2^13).
#[inline]
fn pass(i: [i32; 8]) -> [i32; 8] {
    let w = |a: i32, b: i32| a.wrapping_mul(b);
    let ad = |a: i32, b: i32| a.wrapping_add(b);
    let sb = |a: i32, b: i32| a.wrapping_sub(b);
    let z1 = w(ad(i[2], i[6]), F_0_541);
    let t2 = ad(z1, w(i[6], -F_1_847));
    let t3 = ad(z1, w(i[2], F_0_765));
    let t0 = ad(i[0], i[4]) << 13;
    let t1 = sb(i[0], i[4]) << 13;
    let (t10, t13, t11, t12) = (ad(t0, t3), sb(t0, t3), ad(t1, t2), sb(t1, t2));
    let (a0, a1, a2, a3) = (i[7], i[5], i[3], i[1]);
    let z1 = ad(a0, a3);
    let z2 = ad(a1, a2);
    let z3 = ad(a0, a2);
    let z4 = ad(a1, a3);
    let z5 = w(ad(z3, z4), F_1_175);
    let (a0, a1, a2, a3) = (w(a0, F_0_298), w(a1, F_2_053), w(a2, F_3_072), w(a3, F_1_501));
    let z1 = w(z1, -F_0_899);
    let z2 = w(z2, -F_2_562);
    let z3 = ad(w(z3, -F_1_961), z5);
    let z4 = ad(w(z4, -F_0_390), z5);
    let a0 = ad(a0, ad(z1, z3));
    let a1 = ad(a1, ad(z2, z4));
    let a2 = ad(a2, ad(z2, z3));
    let a3 = ad(a3, ad(z1, z4));
    [ad(t10, a3), ad(t11, a2), ad(t12, a1), ad(t13, a0), sb(t13, a0), sb(t12, a1), sb(t11, a2), sb(t10, a3)]
}

/// libjpeg "islow" integer IDCT (LLM, 13 bit constants), output level-shifted and clamped to 0..=255.
pub fn idct(coef: &[i32; 64], out: &mut [u8], stride: usize) {
    let mut ws = [0i32; 64];
    for c in 0..8 {
        let col = [coef[c], coef[8 + c], coef[16 + c], coef[24 + c], coef[32 + c], coef[40 + c], coef[48 + c], coef[56 + c]];
        let o = pass(col);
        for r in 0..8 {
            ws[r * 8 + c] = o[r].wrapping_add(1 << 10) >> 11;
        }
    }
    for r in 0..8 {
        let row = [ws[r * 8], ws[r * 8 + 1], ws[r * 8 + 2], ws[r * 8 + 3], ws[r * 8 + 4], ws[r * 8 + 5], ws[r * 8 + 6], ws[r * 8 + 7]];
        let o = pass(row);
        for c in 0..8 {
            out[r * stride + c] = clamp8((o[c].wrapping_add(1 << 17) >> 18).wrapping_add(128));
        }
    }
}

#[cfg(test)]
mod unit {
    use super::*;

    #[test]
    fn zigzag_matches_generated() {
        // generate the zig-zag order independently (walk the anti-diagonals)
        let mut z = [0u8; 64];
        let (mut r, mut c, mut up) = (0i32, 0i32, true);
        for item in z.iter_mut() {
            *item = (r * 8 + c) as u8;
            if up {
                if c == 7 { r += 1; up = false } else if r == 0 { c += 1; up = false } else { r -= 1; c += 1 }
            } else if r == 7 { c += 1; up = true } else if c == 0 { r += 1; up = true } else { r += 1; c -= 1 }
        }
        assert_eq!(z, ZIGZAG);
    }

    #[test]
    fn huff_rejects_oversubscribed() {
        let mut c = [0u8; 16];
        c[0] = 3; // three 1-bit codes
        let mut h = Huff::empty();
        assert_eq!(Huff::build(&mut h, &c, &[0, 1, 2]).err(), Some(Error::BadHuffman));
        assert!(Huff::build(&mut h, &[0; 16], &[]).is_err());
    }

    #[test]
    fn extend_values() {
        assert_eq!(extend(0, 1), -1);
        assert_eq!(extend(1, 1), 1);
        assert_eq!(extend(0b011, 3), -4);
        assert_eq!(extend(0b100, 3), 4);
    }

    #[test]
    fn decoder_size_is_small() {
        println!("size_of::<Decoder>() = {}", core::mem::size_of::<Decoder>());
        assert!(core::mem::size_of::<Decoder>() < 8192, "{}", core::mem::size_of::<Decoder>());
    }
}
