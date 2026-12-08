// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! A subset of the Linux ALSA kernel interface: `/dev/snd/controlC0`,
//! `/dev/snd/pcmC0D0p` and `/dev/snd/pcmC0D0c`, enough for alsa-lib's `hw`
//! plugin (and so for plug, aplay-style programs) using read/write transfers.
//!
//! Not implemented: mmap of the buffer and of the status/control pages
//! (alsa-lib falls back to `SYNC_PTR`), `dmix`-style sharing, the timer
//! device, the sequencer, `/proc/asound`.
//!
//! The hardware stream is always 16-bit stereo, so that is the only format,
//! channel count and access type offered; alsa-lib's plug layer converts.
//! The structures below follow `<sound/asound.h>` (the offsets were checked
//! against the host's header).

use super::*;
use crate::errno::Errno;

pub const ST_OPEN: u32 = 0;
pub const ST_SETUP: u32 = 1;
pub const ST_PREPARED: u32 = 2;
pub const ST_RUNNING: u32 = 3;
pub const ST_XRUN: u32 = 4;
pub const ST_DRAINING: u32 = 5;
pub const ST_PAUSED: u32 = 6;

const EBADFD: Errno = Errno(77);
const EPIPE_: Errno = Errno(32);

/// Per-direction ALSA state.
pub struct St {
    pub state: u32,
    rate: u32,
    period: u32,
    pub buffer: u32,
    avail_min: u64,
    start_thr: u64,
    stop_thr: u64,
    boundary: u64,
    pub chans: u8,
    pub fmt: Fmt,
}

impl St {
    pub const fn new() -> St {
        St { state: ST_OPEN, rate: 0, period: 0, buffer: 0, avail_min: 1, start_thr: 1, stop_thr: 0, boundary: 0, chans: 2, fmt: Fmt::S16 }
    }
    /// Bytes per frame as user space sees it.
    pub fn user_fb(&self) -> usize {
        self.chans as usize * self.fmt.bytes()
    }
}

/// Sample formats offered.  HDA containers are 16 bit or 32 bit (left
/// justified); the 24-bit formats are converted on the way in and out.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Fmt {
    S16,
    /// 24 significant bits in the low three bytes of 32.
    S24,
    S24_3,
    S32,
}

impl Fmt {
    const ALL: [Fmt; 4] = [Fmt::S16, Fmt::S32, Fmt::S24, Fmt::S24_3];
    fn alsa(self) -> u32 {
        match self {
            Fmt::S16 => 2,
            Fmt::S24 => 6,
            Fmt::S32 => 10,
            Fmt::S24_3 => 32,
        }
    }
    /// Bytes per sample for the user.
    pub fn bytes(self) -> usize {
        match self {
            Fmt::S16 => 2,
            Fmt::S24_3 => 3,
            _ => 4,
        }
    }
    fn wide(self) -> bool {
        self != Fmt::S16
    }
    /// Does the buffer user space maps hold exactly this format?
    fn mmap_ok(self) -> bool {
        matches!(self, Fmt::S16 | Fmt::S32)
    }
    fn from_mask(m: &[u32; 8], order: &[Fmt]) -> Option<Fmt> {
        order.iter().copied().find(|f| m[(f.alsa() / 32) as usize] & (1 << (f.alsa() % 32)) != 0)
    }
}

/// User data to hardware container (`samples` samples).
fn to_hw(f: Fmt, src: &[u8], dst: &mut [u8], samples: usize) {
    match f {
        Fmt::S16 | Fmt::S32 => dst[..samples * f.bytes()].copy_from_slice(&src[..samples * f.bytes()]),
        Fmt::S24 | Fmt::S24_3 => {
            let b = f.bytes();
            for i in 0..samples {
                dst[i * 4] = 0;
                dst[i * 4 + 1..i * 4 + 4].copy_from_slice(&src[i * b..i * b + 3]);
            }
        }
    }
}

/// Hardware container to user data.
fn from_hw(f: Fmt, src: &[u8], dst: &mut [u8], samples: usize) {
    match f {
        Fmt::S16 | Fmt::S32 => dst[..samples * f.bytes()].copy_from_slice(&src[..samples * f.bytes()]),
        Fmt::S24 | Fmt::S24_3 => {
            let b = f.bytes();
            for i in 0..samples {
                dst[i * b..i * b + 3].copy_from_slice(&src[i * 4 + 1..i * 4 + 4]);
                if b == 4 {
                    dst[i * b + 3] = if src[i * 4 + 3] & 0x80 != 0 { 0xff } else { 0 };
                }
            }
        }
    }
}

// ---- ioctl numbers ---------------------------------------------------------

const fn ioc(dir: u32, ty: u8, nr: u8, size: u32) -> u32 {
    dir << 30 | size << 16 | (ty as u32) << 8 | nr as u32
}
const R_: u32 = 2;
const W_: u32 = 1;
const PCM_PVERSION: u32 = ioc(R_, b'A', 0x00, 4);
const PCM_INFO: u32 = ioc(R_, b'A', 0x01, 288);
const PCM_TSTAMP: u32 = ioc(W_, b'A', 0x02, 4);
const PCM_TTSTAMP: u32 = ioc(W_, b'A', 0x03, 4);
const PCM_USER_PVERSION: u32 = ioc(W_, b'A', 0x04, 4);
const PCM_HW_REFINE: u32 = ioc(R_ | W_, b'A', 0x10, 608);
const PCM_HW_PARAMS: u32 = ioc(R_ | W_, b'A', 0x11, 608);
const PCM_HW_FREE: u32 = ioc(0, b'A', 0x12, 0);
const PCM_SW_PARAMS: u32 = ioc(R_ | W_, b'A', 0x13, 136);
const PCM_STATUS: u32 = ioc(R_, b'A', 0x20, 152);
const PCM_DELAY: u32 = ioc(R_, b'A', 0x21, 8);
const PCM_HWSYNC: u32 = ioc(0, b'A', 0x22, 0);
const PCM_SYNC_PTR: u32 = ioc(R_ | W_, b'A', 0x23, 136);
const PCM_STATUS_EXT: u32 = ioc(R_ | W_, b'A', 0x24, 152);
const PCM_CHANNEL_INFO: u32 = ioc(R_, b'A', 0x32, 24);
const PCM_PREPARE: u32 = ioc(0, b'A', 0x40, 0);
const PCM_RESET: u32 = ioc(0, b'A', 0x41, 0);
const PCM_START: u32 = ioc(0, b'A', 0x42, 0);
const PCM_DROP: u32 = ioc(0, b'A', 0x43, 0);
const PCM_DRAIN: u32 = ioc(0, b'A', 0x44, 0);
const PCM_PAUSE: u32 = ioc(W_, b'A', 0x45, 4);
const PCM_RESUME: u32 = ioc(0, b'A', 0x47, 0);
const PCM_XRUN: u32 = ioc(0, b'A', 0x48, 0);
pub const PCM_WRITEI_FRAMES: u32 = ioc(W_, b'A', 0x50, 24);
pub const PCM_READI_FRAMES: u32 = ioc(R_, b'A', 0x51, 24);
const PCM_LINK: u32 = ioc(W_, b'A', 0x60, 4);
const PCM_UNLINK: u32 = ioc(0, b'A', 0x61, 0);

const CTL_PVERSION: u32 = ioc(R_, b'U', 0x00, 4);
const CTL_CARD_INFO: u32 = ioc(R_, b'U', 0x01, 376);
pub const CTL_ELEM_LIST: u32 = ioc(R_ | W_, b'U', 0x10, 80);
const CTL_ELEM_INFO: u32 = ioc(R_ | W_, b'U', 0x11, 272);
const CTL_ELEM_READ: u32 = ioc(R_ | W_, b'U', 0x12, 1224);
const CTL_ELEM_WRITE: u32 = ioc(R_ | W_, b'U', 0x13, 1224);
const CTL_SUBSCRIBE_EVENTS: u32 = ioc(R_ | W_, b'U', 0x16, 4);
const CTL_PCM_NEXT_DEVICE: u32 = ioc(R_, b'U', 0x30, 4);
const CTL_PCM_INFO: u32 = ioc(R_ | W_, b'U', 0x31, 288);
const CTL_PCM_PREFER_SUBDEVICE: u32 = ioc(W_, b'U', 0x32, 4);

/// Protocol version 2.0.15 (what current alsa-lib expects of a kernel with the SYNC_PTR ioctl).
const PROTOCOL_VERSION: i32 = 0x0002_000f;

fn le32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}
fn le64(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}
fn put32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}
fn put64(b: &mut [u8], at: usize, v: u64) {
    b[at..at + 8].copy_from_slice(&v.to_le_bytes());
}
fn put_str(b: &mut [u8], at: usize, max: usize, s: &str) {
    let n = s.len().min(max - 1);
    b[at..at + max].fill(0);
    b[at..at + n].copy_from_slice(&s.as_bytes()[..n]);
}

// ---- hardware parameter negotiation ----------------------------------------

const P_ACCESS: usize = 0;
const P_FORMAT: usize = 1;
const P_SUBFORMAT: usize = 2;
// intervals are numbered from SNDRV_PCM_HW_PARAM_SAMPLE_BITS (8)
const I_SAMPLE_BITS: usize = 0;
const I_FRAME_BITS: usize = 1;
const I_CHANNELS: usize = 2;
const I_RATE: usize = 3;
const I_PERIOD_TIME: usize = 4;
const I_PERIOD_SIZE: usize = 5;
const I_PERIOD_BYTES: usize = 6;
const I_PERIODS: usize = 7;
const I_BUFFER_TIME: usize = 8;
const I_BUFFER_SIZE: usize = 9;
const I_BUFFER_BYTES: usize = 10;
const MASKS_AT: usize = 4;
const INTERVALS_AT: usize = 260;

#[derive(Clone, Copy, PartialEq)]
struct Iv {
    min: u64,
    max: u64,
    empty: bool,
}

impl Iv {
    fn cap(&mut self, lo: u64, hi: u64) {
        self.min = self.min.max(lo);
        self.max = self.max.min(hi);
    }
    fn fixed(&self) -> bool {
        self.min == self.max
    }
}

struct Params {
    masks: [[u32; 8]; 3],
    iv: [Iv; 12],
}

impl Params {
    fn parse(b: &[u8]) -> Params {
        let mut p = Params { masks: [[0; 8]; 3], iv: [Iv { min: 0, max: 0, empty: false }; 12] };
        for (m, mask) in p.masks.iter_mut().enumerate() {
            for (w, word) in mask.iter_mut().enumerate() {
                *word = le32(b, MASKS_AT + m * 32 + w * 4);
            }
        }
        for (i, iv) in p.iv.iter_mut().enumerate() {
            let at = INTERVALS_AT + i * 12;
            let flags = le32(b, at + 8);
            let (mut min, mut max) = (le32(b, at) as u64, le32(b, at + 4) as u64);
            // bit 0 openmin, bit 1 openmax; all our quantities are integers
            if flags & 1 != 0 {
                min += 1;
            }
            if flags & 2 != 0 {
                if max == 0 {
                    iv.empty = true;
                } else {
                    max -= 1;
                }
            }
            iv.min = min;
            iv.max = max;
            iv.empty |= flags & 8 != 0;
        }
        p
    }

    fn write(&self, b: &mut [u8]) {
        for (m, mask) in self.masks.iter().enumerate() {
            for (w, word) in mask.iter().enumerate() {
                put32(b, MASKS_AT + m * 32 + w * 4, *word);
            }
        }
        for (i, iv) in self.iv.iter().enumerate() {
            let at = INTERVALS_AT + i * 12;
            put32(b, at, iv.min.min(u32::MAX as u64) as u32);
            put32(b, at + 4, iv.max.min(u32::MAX as u64) as u32);
            put32(b, at + 8, 4 | if iv.empty || iv.min > iv.max { 8 } else { 0 }); // integer (+ empty)
        }
    }
}

/// What the hardware offers in one direction.
struct HwCaps {
    rates: Vec<u32>,
    /// `Hda::formats`: bit 0 = 16 bit, bit 1 = 24 bit, bit 2 = 32 bit samples.
    sizes: u32,
    min_ch: u8,
    max_ch: u8,
    /// The ring is the hardware's buffer: memory-mapped access works.
    mmap: bool,
}

impl HwCaps {
    fn fmt_ok(&self, f: Fmt) -> bool {
        match f {
            Fmt::S16 => self.sizes & 1 != 0,
            _ => self.sizes & 6 != 0,
        }
    }
}

/// Narrow `p` to what the hardware can do.  Returns false if nothing is left.
fn refine(p: &mut Params, hw: &HwCaps) -> bool {
    p.masks[P_ACCESS][0] &= 1 | 1 << 3; // MMAP_INTERLEAVED, RW_INTERLEAVED
    p.masks[P_ACCESS][1..].fill(0);
    let allowed = Fmt::ALL.iter().filter(|&&f| hw.fmt_ok(f)).fold([0u32; 8], |mut m, f| {
        m[(f.alsa() / 32) as usize] |= 1 << (f.alsa() % 32);
        m
    });
    for w in 0..8 {
        p.masks[P_FORMAT][w] &= allowed[w];
    }
    p.masks[P_SUBFORMAT][0] &= 1;
    p.masks[P_SUBFORMAT][1..].fill(0);
    if p.masks.iter().any(|m| m.iter().all(|&w| w == 0)) {
        return false;
    }
    for _ in 0..8 {
        let before = p.iv;
        // Formats whose width is outside the sample-bits interval go; the interval follows the rest.
        let (sb_min, sb_max) = (p.iv[I_SAMPLE_BITS].min, p.iv[I_SAMPLE_BITS].max);
        for f in Fmt::ALL {
            let width = f.bytes() as u64 * 8;
            if width < sb_min || width > sb_max {
                p.masks[P_FORMAT][(f.alsa() / 32) as usize] &= !(1 << (f.alsa() % 32));
            }
        }
        let left: Vec<u64> = Fmt::ALL.iter().filter(|f| Fmt::from_mask(&p.masks[P_FORMAT], &[**f]).is_some()).map(|f| f.bytes() as u64 * 8).collect();
        let (Some(&lo), Some(&hi)) = (left.iter().min(), left.iter().max()) else { return false };
        // Memory-mapped access is only possible if the buffer holds the user's format as is.
        if !hw.mmap || Fmt::ALL.iter().all(|f| Fmt::from_mask(&p.masks[P_FORMAT], &[*f]).is_none() || !f.mmap_ok()) {
            p.masks[P_ACCESS][0] &= !1;
        }
        if p.masks[P_ACCESS][0] == 0 {
            return false;
        }
        let iv = &mut p.iv;
        iv[I_SAMPLE_BITS].cap(lo, hi);
        iv[I_CHANNELS].cap(hw.min_ch as u64, hw.max_ch as u64);
        let (sbmin, sbmax) = (iv[I_SAMPLE_BITS].min, iv[I_SAMPLE_BITS].max);
        let (cmin, cmax) = (iv[I_CHANNELS].min, iv[I_CHANNELS].max);
        iv[I_FRAME_BITS].cap(sbmin * cmin, sbmax * cmax);
        let (fmin, fmax) = (iv[I_FRAME_BITS].min, iv[I_FRAME_BITS].max);
        iv[I_CHANNELS].cap(fmin.div_ceil(sbmax.max(1)), fmax / sbmin.max(1));
        // The rate must be one the codec supports: snap both ends inwards.
        let lo = hw.rates.iter().copied().find(|&r| r as u64 >= iv[I_RATE].min);
        let hi = hw.rates.iter().copied().rev().find(|&r| r as u64 <= iv[I_RATE].max);
        match (lo, hi) {
            (Some(lo), Some(hi)) if lo <= hi => iv[I_RATE].cap(lo as u64, hi as u64),
            _ => return false,
        }
        iv[I_PERIOD_SIZE].cap(16, 16384);
        iv[I_PERIODS].cap(2, 1024);
        let (fmin, fmax) = (iv[I_FRAME_BITS].min.max(8), iv[I_FRAME_BITS].max.max(8));
        iv[I_BUFFER_BYTES].cap(0, hda::MAX_RING_BYTES as u64);
        iv[I_BUFFER_SIZE].cap(32, hda::MAX_RING_BYTES as u64 * 8 / fmin);
        let (rmin, rmax) = (iv[I_RATE].min.max(1), iv[I_RATE].max.max(1));
        for (size, bytes, time) in [(I_PERIOD_SIZE, I_PERIOD_BYTES, I_PERIOD_TIME), (I_BUFFER_SIZE, I_BUFFER_BYTES, I_BUFFER_TIME)] {
            // bytes = size * frame_bits / 8
            let (smin, smax) = (iv[size].min, iv[size].max);
            iv[bytes].cap(smin * fmin / 8, smax * fmax / 8);
            let (bmin, bmax) = (iv[bytes].min, iv[bytes].max);
            iv[size].cap((bmin * 8).div_ceil(fmax), bmax * 8 / fmin);
            // time (microseconds) = size * 1e6 / rate
            let (smin, smax) = (iv[size].min, iv[size].max);
            // Rounded outwards: the exact value is rarely an integer.
            iv[time].cap(smin * 1_000_000 / rmax, (smax * 1_000_000).div_ceil(rmin));
            let (tmin, tmax) = (iv[time].min, iv[time].max);
            // The time bounds user space hands back were themselves rounded to whole microseconds
            // (alsa-lib turns 4000 frames at 48 kHz into 83334 us), so allow one microsecond of slack
            // on each side; otherwise every size whose duration is not a whole number of
            // microseconds (ffmpeg's -f alsa asks for such sizes) ends in EINVAL.
            iv[size].cap((tmin.saturating_sub(1) * rmin).div_ceil(1_000_000), (tmax + 1) * rmax / 1_000_000);
        }
        // buffer = period * periods
        let (pmin, pmax) = (iv[I_PERIOD_SIZE].min.max(1), iv[I_PERIOD_SIZE].max.max(1));
        let (cmin, cmax) = (iv[I_PERIODS].min.max(1), iv[I_PERIODS].max.max(1));
        iv[I_BUFFER_SIZE].cap(pmin * cmin, pmax * cmax);
        // buffer = period * periods exactly (Linux's rules are integral): a fixed period or period count makes the buffer a multiple of it
        // (alsa-lib's aplay asks for period 1024 + buffer 8192 with the period count open, and settling the count first pinned it to 2)
        if iv[I_PERIOD_SIZE].fixed() {
            let p = iv[I_PERIOD_SIZE].min.max(1);
            let (b0, b1) = (iv[I_BUFFER_SIZE].min.div_ceil(p) * p, iv[I_BUFFER_SIZE].max / p * p);
            iv[I_BUFFER_SIZE].cap(b0, b1);
        }
        if iv[I_PERIODS].fixed() {
            let c = iv[I_PERIODS].min.max(1);
            let (b0, b1) = (iv[I_BUFFER_SIZE].min.div_ceil(c) * c, iv[I_BUFFER_SIZE].max / c * c);
            iv[I_BUFFER_SIZE].cap(b0, b1);
        }
        let (bmin, bmax) = (iv[I_BUFFER_SIZE].min, iv[I_BUFFER_SIZE].max);
        iv[I_PERIOD_SIZE].cap(bmin.div_ceil(cmax), bmax / cmin);
        iv[I_PERIODS].cap(bmin.div_ceil(pmax), bmax / pmin);
        if iv.iter().any(|v| v.min > v.max) {
            return false;
        }
        if p.iv == before {
            break;
        }
    }
    true
}

fn hw_caps(c: &Card, d: Dir) -> HwCaps {
    const ALL: [u32; 11] = [8000, 11025, 16000, 22050, 32000, 44100, 48000, 88200, 96000, 176400, 192000];
    HwCaps { rates: ALL.iter().copied().filter(|&r| c.hda.rate_supported(d, r)).collect(), sizes: c.hda.formats(d), min_ch: c.hda.min_channels(d), max_ch: c.hda.max_channels(d), mmap: c.hda.can_mmap() }
}

// ---- helpers on the card ---------------------------------------------------

fn dir_of(f: &AudioFile) -> Dir {
    if f.kind == Kind::PcmC { Dir::In } else { Dir::Out }
}

/// (hw_ptr, appl_ptr) in frames since the stream was prepared.
fn ptrs(c: &mut Card, d: Dir) -> (u64, u64) {
    c.hda.service(d);
    c.hda.pcm(d as usize).map_or((0, 0), |p| (p.moved(), p.head))
}

fn avail_of(c: &Card, d: Dir) -> u64 {
    let st = &c.alsa[d as usize];
    let Some(p) = c.hda.pcm(d as usize) else { return 0 };
    if d == Dir::Out {
        (st.buffer as u64).saturating_sub(p.queued())
    } else {
        p.available().min(st.buffer as u64)
    }
}

/// Xrun detection: the application let the stream run dry (playback) or
/// did not read for a whole buffer (capture).
fn check_xrun(c: &mut Card, d: Dir) {
    if c.alsa[d as usize].state != ST_RUNNING {
        return;
    }
    c.hda.service(d);
    let st = &c.alsa[d as usize];
    // A stop threshold of 0 or the boundary switches xrun detection off.
    if st.stop_thr != 0 && st.stop_thr < st.boundary && avail_of(c, d) >= st.stop_thr {
        c.hda.stop(d);
        c.alsa[d as usize].state = ST_XRUN;
    }
}

fn start(c: &mut Card, d: Dir) {
    c.hda.start(d);
    c.alsa[d as usize].state = ST_RUNNING;
}

fn state_for_io(c: &mut Card, d: Dir) -> Result<(), Errno> {
    check_xrun(c, d);
    match c.alsa[d as usize].state {
        ST_PREPARED | ST_RUNNING | ST_PAUSED => Ok(()),
        ST_XRUN => Err(EPIPE_),
        _ => Err(EBADFD),
    }
}

// ---- PCM ioctls ---------------------------------------------------------------

fn pcm_info(buf: &mut [u8], stream: u32, id: &str, codec: &str) {
    buf[..288].fill(0);
    put32(buf, 8, stream);
    put_str(buf, 16, 64, id);
    put_str(buf, 80, 80, codec);
    put_str(buf, 160, 32, "subdevice #0");
    put32(buf, 200, 1);
    put32(buf, 204, 1);
}

pub fn pcm_ioctl(f: &AudioFile, req: u32, buf: &mut [u8]) -> Result<i64, Errno> {
    pcm_ioctl1(f, req, buf)
}

fn pcm_ioctl1(f: &AudioFile, req: u32, buf: &mut [u8]) -> Result<i64, Errno> {
    let d = dir_of(f);
    let need = (req >> 16 & 0x3fff) as usize;
    if buf.len() < need {
        return Err(EINVAL);
    }
    match req {
        PCM_PVERSION => {
            put32(buf, 0, PROTOCOL_VERSION as u32);
            Ok(0)
        }
        PCM_USER_PVERSION | PCM_TTSTAMP | PCM_TSTAMP | PCM_LINK | PCM_UNLINK => Ok(0),
        PCM_INFO => {
            let (id, _, _, _, _) = with(|c| c.hda.names())?;
            pcm_info(buf, d as u32, id, if id == "HDA" { "HDA Codec" } else { "AC97 Codec" });
            Ok(0)
        }
        PCM_HW_REFINE | PCM_HW_PARAMS => with(|c| {
            let rates = hw_caps(c, d);
            let mut p = Params::parse(buf);
            let before = Params::parse(buf);
            if !refine(&mut p, &rates) {
                return Err(EINVAL);
            }
            if req == PCM_HW_PARAMS {
                if matches!(c.alsa[d as usize].state, ST_RUNNING | ST_DRAINING | ST_PAUSED) {
                    return Err(EBADFD);
                }
                // Pick the first value of anything the caller left open, then settle.
                // The access type and format are settled first: they decide the frame size.
                if p.masks[P_ACCESS][0] & 1 != 0 && p.masks[P_ACCESS][0] & 8 != 0 {
                    p.masks[P_ACCESS][0] = 1; // both possible: mmap needs no conversion
                    if !refine(&mut p, &rates) {
                        p.masks = before.masks;
                        p.masks[P_ACCESS][0] = 8;
                        if !refine(&mut p, &rates) {
                            return Err(EINVAL);
                        }
                    }
                }
                let Some(fmt) = Fmt::from_mask(&p.masks[P_FORMAT], &Fmt::ALL) else { return Err(EINVAL) };
                for w in 0..8 {
                    p.masks[P_FORMAT][w] = 0;
                }
                p.masks[P_FORMAT][(fmt.alsa() / 32) as usize] = 1 << (fmt.alsa() % 32);
                // the period first, then the buffer (a multiple of it), the period count follows from both
                for i in [I_SAMPLE_BITS, I_CHANNELS, I_FRAME_BITS, I_RATE, I_PERIOD_SIZE, I_BUFFER_SIZE, I_PERIODS] {
                    p.iv[i].max = p.iv[i].min;
                    if !refine(&mut p, &rates) {
                        return Err(EINVAL);
                    }
                }
                // Times are derived (and may span a rounding step); the tick time is unused.
                for i in [I_PERIOD_TIME, I_BUFFER_TIME] {
                    p.iv[i].max = p.iv[i].min;
                }
                p.iv[11] = Iv { min: 0, max: 0, empty: false };
                if p.iv.iter().any(|v| !v.fixed()) {
                    return Err(EINVAL);
                }
                let rate = p.iv[I_RATE].min as u32;
                let st = &mut c.alsa[d as usize];
                st.rate = rate;
                st.fmt = fmt;
                st.chans = p.iv[I_CHANNELS].min as u8;
                c.side[d as usize].hw_chans = st.chans;
                c.side[d as usize].hw_wide = fmt.wide();
                let st = &mut c.alsa[d as usize];
                st.period = p.iv[I_PERIOD_SIZE].min as u32;
                st.buffer = p.iv[I_BUFFER_SIZE].min as u32;
                st.state = ST_SETUP;
                c.halt(d);
                c.side[d as usize].rate = rate;
                c.side[d as usize].urate = 0;
                // The DMA buffer is exactly the ALSA buffer, so that the pointers
                // of mmap users and of the hardware wrap together.
                c.side[d as usize].ring_frames = p.iv[I_BUFFER_SIZE].min;
            }
            p.write(buf);
            // cmask: parameters that changed
            let mut cmask = 0u32;
            for i in 0..3 {
                if p.masks[i] != before.masks[i] {
                    cmask |= 1 << i;
                }
            }
            for i in 0..12 {
                if p.iv[i] != before.iv[i] {
                    cmask |= 1 << (i + 8);
                }
            }
            put32(buf, 516, cmask);
            // info: mmap (+valid) where the buffer is the user's format, appl_ptr only via SYNC_PTR, interleaved, block transfer, pause
            put32(buf, 520, if p.masks[P_ACCESS][0] & 1 != 0 { 0x1 | 0x2 } else { 0 } | 0x20 | 0x100 | 0x10000 | 0x80000);
            put32(buf, 524, 16);
            if req == PCM_HW_PARAMS {
                put32(buf, 528, p.iv[I_RATE].min as u32);
                put32(buf, 532, 1);
            }
            put32(buf, 536, 0);
            Ok(0)
        })?,
        PCM_HW_FREE => with(|c| {
            c.halt(d);
            c.alsa[d as usize].state = ST_OPEN;
            Ok(0)
        })?,
        PCM_SW_PARAMS => with(|c| {
            let st = &mut c.alsa[d as usize];
            if st.state == ST_OPEN {
                return Err(EBADFD);
            }
            let buffer = st.buffer as u64;
            st.avail_min = le64(buf, 16).max(1);
            st.start_thr = le64(buf, 32);
            st.stop_thr = le64(buf, 40);
            // Largest multiple of the buffer size that keeps pointer arithmetic in range.
            let mut boundary = buffer.max(1);
            while boundary * 2 <= (i64::MAX as u64) - buffer {
                boundary *= 2;
            }
            st.boundary = boundary;
            put64(buf, 64, boundary);
            Ok(0)
        })?,
        PCM_STATUS | PCM_STATUS_EXT => with(|c| {
            check_xrun(c, d);
            let (hw, appl) = ptrs(c, d);
            let st = &c.alsa[d as usize];
            let avail = avail_of(c, d);
            let delay = if d == Dir::Out { appl.saturating_sub(hw) } else { hw.saturating_sub(appl) };
            let boundary = st.boundary.max(1);
            buf[..152].fill(0);
            put32(buf, 0, st.state);
            put64(buf, 40, appl % boundary);
            put64(buf, 48, hw % boundary);
            put64(buf, 56, delay);
            put64(buf, 64, avail);
            put64(buf, 72, avail);
            Ok(0)
        })?,
        PCM_DELAY => with(|c| {
            let (hw, appl) = ptrs(c, d);
            put64(buf, 0, if d == Dir::Out { appl.saturating_sub(hw) } else { hw.saturating_sub(appl) });
            Ok(0)
        })?,
        PCM_HWSYNC => with(|c| {
            check_xrun(c, d);
            0
        }),
        PCM_SYNC_PTR => with(|c| {
            check_xrun(c, d);
            // A set flag means "the kernel reports this value"; a clear one that
            // the application supplies it (the opposite of what one would guess).
            let flags = le32(buf, 0);
            if flags & 4 == 0 {
                c.alsa[d as usize].avail_min = le64(buf, 80).max(1);
            }
            if flags & 2 == 0 {
                // mmap users commit what they wrote by moving appl_ptr.
                apply_appl(c, d, le64(buf, 72))?;
            }
            let (hw, appl) = ptrs(c, d);
            let st = &c.alsa[d as usize];
            let boundary = st.boundary.max(1);
            put32(buf, 8, st.state);
            put64(buf, 16, hw % boundary);
            buf[24..72].fill(0);
            put64(buf, 72, appl % boundary);
            put64(buf, 80, st.avail_min);
            Ok(0)
        })?,
        PCM_PREPARE => with(|c| {
            let st = &c.alsa[d as usize];
            if st.state == ST_OPEN {
                return Err(EBADFD);
            }
            if matches!(st.state, ST_RUNNING | ST_DRAINING) {
                return Err(Errno(16)); // EBUSY
            }
            c.halt(d);
            c.side[d as usize].rate = c.alsa[d as usize].rate;
            c.side[d as usize].urate = 0;
            c.ensure_prepared(d)?;
            c.alsa[d as usize].state = ST_PREPARED;
            Ok(0)
        })?,
        PCM_RESET => with(|c| {
            if c.alsa[d as usize].state == ST_OPEN {
                return Err(EBADFD);
            }
            c.halt(d);
            c.ensure_prepared(d)?;
            c.alsa[d as usize].state = ST_PREPARED;
            Ok(0)
        })?,
        PCM_START => with(|c| {
            match c.alsa[d as usize].state {
                ST_PREPARED => {
                    start(c, d);
                    Ok(0)
                }
                ST_RUNNING => Ok(0),
                _ => Err(EBADFD),
            }
        })?,
        PCM_DROP => with(|c| {
            if c.alsa[d as usize].state == ST_OPEN {
                return Err(EBADFD);
            }
            c.halt(d);
            c.alsa[d as usize].state = ST_SETUP;
            Ok(0)
        })?,
        PCM_DRAIN => drain(d).map(|_| 0),
        PCM_PAUSE => {
            let on = le32(buf, 0) != 0;
            with(|c| {
                let st = c.alsa[d as usize].state;
                if on && st == ST_RUNNING {
                    c.hda.stop(d);
                    c.alsa[d as usize].state = ST_PAUSED;
                    Ok(0)
                } else if !on && st == ST_PAUSED {
                    start(c, d);
                    Ok(0)
                } else {
                    Err(EBADFD)
                }
            })?
        }
        PCM_XRUN => with(|c| {
            if c.alsa[d as usize].state == ST_RUNNING {
                c.hda.stop(d);
                c.alsa[d as usize].state = ST_XRUN;
                Ok(0)
            } else {
                Err(EBADFD)
            }
        })?,
        PCM_CHANNEL_INFO => {
            // Interleaved: channel n starts n samples in, every frame.
            let ch = le32(buf, 0);
            with(|c| {
                let st = &c.alsa[d as usize];
                if ch >= st.chans as u32 {
                    return Err(EINVAL);
                }
                let sb = st.fmt.bytes() as u32 * 8;
                put64(buf, 8, 0);
                put32(buf, 16, ch * sb);
                put32(buf, 20, sb * st.chans as u32);
                Ok(0)
            })?
        }
        PCM_RESUME => Err(ENOSYS),
        _ => Err(ENOTTY),
    }
}

/// An mmap user moved its pointer to `user` (modulo the boundary).  Advance our
/// pointer by the same amount; refuse jumps that make no sense.
fn apply_appl(c: &mut Card, d: Dir, user: u64) -> Result<(), Errno> {
    let st = &c.alsa[d as usize];
    if !matches!(st.state, ST_PREPARED | ST_RUNNING | ST_PAUSED) {
        return Ok(()); // nothing is moving
    }
    let boundary = st.boundary.max(1);
    let buffer = st.buffer as u64;
    c.hda.service(d);
    let p = c.hda.pcm_mut(d as usize).ok_or(ENODEV)?;
    let delta = (user % boundary + boundary - p.head % boundary) % boundary;
    let limit = if d == Dir::Out { buffer.saturating_sub(p.queued()) } else { p.available() };
    if delta > limit {
        return if delta > boundary / 2 { Ok(()) } else { Err(EPIPE_) }; // a rewind is ignored; overshoot is an error
    }
    p.head += delta;
    if d == Dir::Out {
        let (queued, start_thr, state) = (p.queued(), st.start_thr, st.state);
        if state == ST_PREPARED && queued > 0 && queued >= start_thr {
            start(c, d);
        }
    }
    Ok(())
}

/// `SNDRV_PCM_IOCTL_DRAIN`: playback plays out what is queued (blocking), capture just stops.
fn drain(d: Dir) -> Result<(), Errno> {
    let target = with(|c| {
        if c.alsa[d as usize].state == ST_OPEN {
            return Err(EBADFD);
        }
        if d == Dir::In {
            c.halt(d);
            c.alsa[d as usize].state = ST_SETUP;
            return Ok(None);
        }
        check_xrun(c, d);
        match c.alsa[0].state {
            ST_XRUN | ST_SETUP => {
                c.halt(d);
                c.alsa[0].state = ST_SETUP;
                return Ok(None);
            }
            ST_PREPARED | ST_RUNNING | ST_PAUSED => {}
            _ => return Err(EBADFD),
        }
        match c.begin_drain() {
            Some(t) => {
                c.alsa[0].state = ST_DRAINING;
                Ok(Some(t))
            }
            None => {
                c.halt(d);
                c.alsa[0].state = ST_SETUP;
                Ok(None)
            }
        }
    })??;
    let Some(target) = target else { return Ok(()) };
    loop {
        let done = with(|c| {
            c.hda.service(Dir::Out);
            c.feed_pad();
            let moved = c.hda.pcm(0).map_or(target, |p| p.moved());
            if moved >= target || c.stalled(Dir::Out) {
                c.halt(Dir::Out);
                c.alsa[0].state = ST_SETUP;
                true
            } else {
                false
            }
        })?;
        if done {
            return Ok(());
        }
        wait_tick()?;
    }
}

/// Bytes per frame of the open stream as user space sees it.
pub fn user_frame_bytes(d: Dir) -> usize {
    with(|c| c.alsa[d as usize].user_fb()).unwrap_or(4)
}

/// `write(2)` and `SNDRV_PCM_IOCTL_WRITEI_FRAMES`: `data` holds whole frames in the negotiated
/// format; returns frames accepted.
pub fn write_frames(d: Dir, data: &[u8], nonblock: bool) -> Result<usize, Errno> {
    let mut done = 0usize;
    let mut total = usize::MAX;
    loop {
        let n = with(|c| -> Result<usize, Errno> {
            state_for_io(c, d)?;
            let (fmt, chans) = (c.alsa[0].fmt, c.alsa[0].chans as usize);
            let (ufb, hfb) = (c.alsa[0].user_fb(), chans * if fmt.wide() { 4 } else { 2 });
            total = data.len() / ufb;
            c.hda.service(d);
            let room = avail_of(c, d) as usize;
            let n = room.min(total - done);
            if n > 0 {
                let p = c.hda.pcm_mut(0).ok_or(ENODEV)?;
                if ufb == hfb && fmt.mmap_ok() {
                    p.push(&data[done * ufb..(done + n) * ufb]);
                } else {
                    // Convert in pieces through a small buffer.
                    let mut tmp = [0u8; 4096];
                    let per = tmp.len() / hfb;
                    let mut at = done;
                    while at < done + n {
                        let k = per.min(done + n - at);
                        to_hw(fmt, &data[at * ufb..], &mut tmp, k * chans);
                        p.push(&tmp[..k * hfb]);
                        at += k;
                    }
                }
            }
            let st = &c.alsa[0];
            let queued = c.hda.pcm(0).map_or(0, |p| p.queued());
            // ALSA starts a prepared stream once enough is queued; also when
            // the buffer is full and nothing would ever start it.
            if st.state == ST_PREPARED && queued > 0 && (queued >= st.start_thr || avail_of(c, d) == 0) {
                start(c, d);
            }
            Ok(n)
        })??;
        done += n;
        if done >= total {
            return Ok(done);
        }
        if nonblock {
            return if done > 0 { Ok(done) } else { Err(EAGAIN) };
        }
        if let Err(e) = wait_tick() {
            return if done > 0 { Ok(done) } else { Err(e) };
        }
        if with(|c| c.stalled(d))? {
            return if done > 0 { Ok(done) } else { Err(EIO) };
        }
    }
}

/// `read(2)` and `SNDRV_PCM_IOCTL_READI_FRAMES`; returns frames read.
pub fn read_frames(d: Dir, out: &mut [u8], nonblock: bool) -> Result<usize, Errno> {
    let mut done = 0usize;
    let mut total = usize::MAX;
    loop {
        let n = with(|c| -> Result<usize, Errno> {
            if c.alsa[1].state == ST_PREPARED {
                start(c, d);
            }
            state_for_io(c, d)?;
            let (fmt, chans) = (c.alsa[1].fmt, c.alsa[1].chans as usize);
            let (ufb, hfb) = (c.alsa[1].user_fb(), chans * if fmt.wide() { 4 } else { 2 });
            total = out.len() / ufb;
            c.hda.service(d);
            let p = c.hda.pcm_mut(1).ok_or(ENODEV)?;
            let got = if ufb == hfb && fmt.mmap_ok() {
                p.pull(&mut out[done * ufb..total * ufb])
            } else {
                let mut tmp = [0u8; 4096];
                let per = tmp.len() / hfb;
                let mut got = 0;
                while done + got < total {
                    let k = p.pull(&mut tmp[..per.min(total - done - got) * hfb]);
                    if k == 0 {
                        break;
                    }
                    from_hw(fmt, &tmp, &mut out[(done + got) * ufb..], k * chans);
                    got += k;
                }
                got
            };
            check_xrun(c, d);
            Ok(got)
        })??;
        done += n;
        if done >= total {
            return Ok(done);
        }
        if nonblock {
            return if done > 0 { Ok(done) } else { Err(EAGAIN) };
        }
        if let Err(e) = wait_tick() {
            return if done > 0 { Ok(done) } else { Err(e) };
        }
        if with(|c| c.stalled(d))? {
            return if done > 0 { Ok(done) } else { Err(EIO) };
        }
    }
}

/// Readiness for `poll`: room (playback) or data (capture) of at least `avail_min`.
pub fn poll(d: Dir) -> u32 {
    with(|c| {
        check_xrun(c, d);
        let st = &c.alsa[d as usize];
        let ready = avail_of(c, d) >= st.avail_min && matches!(st.state, ST_PREPARED | ST_RUNNING | ST_PAUSED);
        let ev = if d == Dir::Out { fs::POLLOUT } else { fs::POLLIN };
        (if ready { ev } else { 0 }) | if st.state == ST_XRUN { fs::POLLERR } else { 0 }
    })
    .unwrap_or(fs::POLLERR)
}

/// Called when the device file is opened: fresh state.
pub fn opened(c: &mut Card, d: Dir) {
    c.alsa[d as usize] = St::new();
    c.side[d as usize].fmt = AFMT_S16_LE;
    c.side[d as usize].chans = 2;
}

// ---- control device -------------------------------------------------------------

/// The control elements that exist: `(numid, name)`.  One per codec control, numbered from 1.
pub fn elem_ids(c: &Card) -> Vec<(u32, alloc::string::String)> {
    c.hda.ctls().iter().enumerate().map(|(i, e)| (i as u32 + 1, e.name.clone())).collect()
}

/// Encode element `numid` at `at` of `buf` as a `struct snd_ctl_elem_id`.
pub fn put_elem_id(buf: &mut [u8], at: usize, numid: u32, name: &str) {
    buf[at..at + 64].fill(0);
    put32(buf, at, numid);
    put32(buf, at + 4, if name.ends_with(" Jack") { 0 } else { 2 }); // CARD for jacks, else MIXER
    put_str(buf, at + 16, 44, name);
}

/// Find the element a request refers to (by numid, else by name).
fn find_elem(c: &Card, buf: &[u8]) -> Option<usize> {
    let numid = le32(buf, 0) as usize;
    if numid != 0 {
        return (numid <= c.hda.ctls().len()).then(|| numid - 1);
    }
    let name = &buf[16..60];
    let end = name.iter().position(|&b| b == 0).unwrap_or(name.len());
    if le32(buf, 60) != 0 {
        return None; // index > 0: there are no duplicates
    }
    c.hda.ctls().iter().position(|e| e.name.as_bytes() == &name[..end])
}

const CTL_TLV_READ: u32 = ioc(R_ | W_, b'U', 0x1a, 8);
const CTL_ELEM_LOCK: u32 = ioc(W_, b'U', 0x14, 64);
const CTL_ELEM_UNLOCK: u32 = ioc(W_, b'U', 0x15, 64);
pub const TLV_READ: u32 = CTL_TLV_READ;

/// Names of the enumerated items of a control.
fn enum_items(c: &Card, i: usize) -> Vec<alloc::string::String> {
    match c.hda.ctls()[i].kind {
        hda::CtlKind::Source => c.hda.in_choices().iter().map(|x| x.0.clone()).collect(),
        _ => alloc::vec!["Disabled".into(), "Enabled".into()],
    }
}

/// `SNDRV_CTL_IOCTL_TLV_READ`: the dB scale of a volume (type 1: min, step | mute flag).
pub fn tlv_read(numid: u32) -> Result<[u32; 4], Errno> {
    with(|c| {
        let i = (numid as usize).checked_sub(1).ok_or(ENOENT)?;
        let (min, step, mute) = c.hda.ctl_db(i).ok_or(ENOENT)?;
        Ok([1, 8, min as u32, step as u32 & 0xffff | if mute { 1 << 16 } else { 0 }])
    })?
}

pub fn ctl_ioctl(req: u32, buf: &mut [u8]) -> Result<i64, Errno> {
    let need = (req >> 16 & 0x3fff) as usize;
    if buf.len() < need {
        return Err(EINVAL);
    }
    match req {
        CTL_PVERSION => {
            put32(buf, 0, PROTOCOL_VERSION as u32);
            Ok(0)
        }
        CTL_CARD_INFO => {
            buf[..376].fill(0);
            let (id, driver, long, mixer, codec) = with(|c| c.hda.names())?;
            put_str(buf, 8, 16, id);
            put_str(buf, 24, 16, driver);
            put_str(buf, 40, 32, if id == "HDA" { "Pomelo HDA" } else { "Pomelo ICH" });
            put_str(buf, 72, 80, long);
            put_str(buf, 168, 80, &codec);
            let _ = mixer;
            Ok(0)
        }
        CTL_SUBSCRIBE_EVENTS | CTL_PCM_PREFER_SUBDEVICE | CTL_ELEM_LOCK | CTL_ELEM_UNLOCK => Ok(0),
        CTL_PCM_NEXT_DEVICE => {
            let prev = le32(buf, 0) as i32;
            put32(buf, 0, if prev < 0 { 0 } else { u32::MAX });
            Ok(0)
        }
        CTL_PCM_INFO => {
            let (dev, sub, stream) = (le32(buf, 0), le32(buf, 4), le32(buf, 8));
            if dev != 0 || sub != 0 || stream > 1 {
                return Err(ENOENT);
            }
            with(|c| if c.hda.has(if stream == 0 { Dir::Out } else { Dir::In }) { Ok(()) } else { Err(ENOENT) })??;
            let (id, _, _, _, _) = with(|c| c.hda.names())?;
            pcm_info(buf, stream, id, if id == "HDA" { "HDA Codec" } else { "AC97 Codec" });
            Ok(0)
        }
        CTL_ELEM_INFO => with(|c| {
            let i = find_elem(c, buf).ok_or(ENOENT)?;
            let item = le32(buf, 84) as usize;
            let (name, kind, max) = (c.hda.ctls()[i].name.clone(), c.hda.ctls()[i].kind, c.hda.ctls()[i].max());
            let items = if matches!(kind, hda::CtlKind::Source | hda::CtlKind::AutoMute) { enum_items(c, i) } else { Vec::new() };
            let mut tmp = [0u8; 64];
            put_elem_id(&mut tmp, 0, i as u32 + 1, &name);
            buf[..64].copy_from_slice(&tmp);
            let (ty, access, count) = match kind {
                hda::CtlKind::Vol => (2u32, 0x3 | 1 << 4, 2u32),
                hda::CtlKind::Sw => (1, 0x3, 2),
                hda::CtlKind::Source | hda::CtlKind::AutoMute => (3, 0x3, 1),
                hda::CtlKind::Jack => (1, 0x1 | 0x4, 1),
            };
            put32(buf, 64, ty);
            put32(buf, 68, access);
            put32(buf, 72, count);
            put32(buf, 76, u32::MAX);
            buf[80..272].fill(0);
            match kind {
                hda::CtlKind::Vol => {
                    put64(buf, 80, 0);
                    put64(buf, 88, max as u64);
                    put64(buf, 96, 1);
                }
                hda::CtlKind::Source | hda::CtlKind::AutoMute => {
                    put32(buf, 80, items.len() as u32);
                    let nm = items.get(item).ok_or(EINVAL)?;
                    put_str(buf, 88, 64, nm);
                }
                _ => {}
            }
            Ok(0)
        })?,
        CTL_ELEM_READ | CTL_ELEM_WRITE => with(|c| {
            let i = find_elem(c, buf).ok_or(ENOENT)?;
            let kind = c.hda.ctls()[i].kind;
            let en = matches!(kind, hda::CtlKind::Source | hda::CtlKind::AutoMute);
            let mut changed = false;
            if req == CTL_ELEM_WRITE {
                let v = if en { [le32(buf, 72) as i64, 0] } else { [le64(buf, 72) as i64, le64(buf, 80) as i64] };
                changed = c.hda.ctl_set(i, v)?;
            }
            let v = c.hda.ctl_get(i).ok_or(EIO)?;
            buf[72..1096].fill(0);
            if en {
                put32(buf, 72, v[0] as u32);
            } else {
                put64(buf, 72, v[0] as u64);
                put64(buf, 80, v[1] as u64);
            }
            if changed {
                c.push_event(i as u32 + 1);
            }
            Ok(if changed { 1 } else { 0 })
        })?,
        _ => Err(ENOTTY),
    }
}
