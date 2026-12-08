// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! H.264 / AVC decoder for the Baseline family: CAVLC, I and P slices, multiple reference frames (sliding window), frame
//! pictures only, 4:2:0 8 bit, multiple slices per picture, in-loop deblocking.  Annex B and AVCC (length-prefixed) input.
//!
//! `no_std`, **no alloc**, `forbid(unsafe_code)`, integer arithmetic only (runs on cores without the F extension).  All
//! storage (reference pictures, current picture, per-macroblock metadata) lives in one caller-provided `&mut [u8]` workspace;
//! its size is a documented function of the picture size, see [`workspace_size`].
//!
//! Rejected with a specific error: CABAC (Main/High), B slices, SP/SI, interlace/PAFF/MBAFF, FMO (slice groups), ASO,
//! redundant slices, data partitioning, weighted prediction, 8x8 transform / scaling matrices, MMCO and long-term references,
//! frame num gaps, bit depth > 8, chroma formats other than 4:2:0, pictures above [`MAX_MBS`] macroblocks.
//!
//! Output order = decoding order (no B frames, so no reordering).  A frame is delivered through the callback as soon as its
//! last macroblock has been decoded.
//!
//! STATUS: verified against a test encoder that shares this author's reading of the standard; NOT verified against the JVT
//! conformance streams or any third-party encoder (none was available).  See docs/MEDIA.md.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

mod bits;
mod cavlc;
mod deblock;
mod inter;
mod intra;
mod mb;
#[doc(hidden)]
pub mod tables;
mod transform;

use bits::Reader;
use core::fmt;
use mb::{Slice, MAX_REFS};

/// Maximum picture size in macroblocks (level 5.1: 36864 = 4096x2304).
pub const MAX_MBS: usize = 36864;
/// Maximum macroblocks per row / column.
pub const MAX_MB_DIM: usize = 256;
/// Parameter set ids accepted (SPS and PPS ids must be below this).
pub const MAX_PARAM_SETS: usize = 8;
/// Bytes of per-macroblock metadata kept in the workspace.
pub const META_BYTES_PER_MB: usize = 119;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Ran out of data.
    Truncated,
    /// Syntax element out of range / inconsistent.
    Invalid,
    /// A feature outside the supported subset (reason in the string).
    Unsupported(&'static str),
    /// Picture larger than [`MAX_MBS`] / [`MAX_MB_DIM`].
    TooLarge,
    /// The workspace is smaller than [`workspace_size`] for this stream.
    WorkspaceTooSmall,
    /// Slice refers to a PPS/SPS that has not been received.
    MissingParamSet,
    /// A P macroblock refers to a reference picture that does not exist.
    MissingReference,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Truncated => f.write_str("truncated data"),
            Error::Invalid => f.write_str("invalid syntax"),
            Error::Unsupported(s) => write!(f, "unsupported: {s}"),
            Error::TooLarge => f.write_str("picture too large"),
            Error::WorkspaceTooSmall => f.write_str("workspace too small"),
            Error::MissingParamSet => f.write_str("missing parameter set"),
            Error::MissingReference => f.write_str("missing reference picture"),
        }
    }
}

/// Bytes of one decoded frame buffer (Y + U + V) for a picture of `mbw x mbh` macroblocks.
pub const fn frame_bytes(mbw: usize, mbh: usize) -> usize {
    mbw * mbh * 384
}

/// Workspace needed for pictures of `mbw x mbh` macroblocks and `num_ref_frames` reference frames:
/// `(num_ref_frames + 1) * mbw*mbh*384 + mbw*mbh*119` bytes.
pub const fn workspace_size(mbw: usize, mbh: usize, num_ref_frames: usize) -> usize {
    (num_ref_frames + 1) * frame_bytes(mbw, mbh) + mbw * mbh * META_BYTES_PER_MB
}

// ------------------------------------------------------------------------------------------------ per-MB metadata

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Kind(u8);
impl Kind {
    pub const I4: Kind = Kind(1);
    pub const I16: Kind = Kind(2);
    pub const PCM: Kind = Kind(3);
    pub const INTER: Kind = Kind(4);
    #[inline]
    pub fn is_intra(self) -> bool {
        (1..=3).contains(&self.0)
    }
    #[inline]
    pub fn decoded(self) -> bool {
        self.0 != 0
    }
}

pub(crate) struct Meta<'a> {
    kind: &'a mut [u8],
    slice: &'a mut [u8],
    qp: &'a mut [u8],
    dbf: &'a mut [u8],
    nzs: &'a mut [u8],
    ipm: &'a mut [u8],
    mvs: &'a mut [u8],
    refidx: &'a mut [u8],
    refpic: &'a mut [u8],
}

impl<'a> Meta<'a> {
    fn new(buf: &'a mut [u8], n: usize) -> Meta<'a> {
        let (kind, r) = buf.split_at_mut(n);
        let (slice, r) = r.split_at_mut(2 * n);
        let (qp, r) = r.split_at_mut(n);
        let (dbf, r) = r.split_at_mut(3 * n);
        let (nzs, r) = r.split_at_mut(24 * n);
        let (ipm, r) = r.split_at_mut(16 * n);
        let (mvs, r) = r.split_at_mut(64 * n);
        let (refidx, r) = r.split_at_mut(4 * n);
        let refpic = &mut r[..4 * n];
        Meta { kind, slice, qp, dbf, nzs, ipm, mvs, refidx, refpic }
    }
    pub fn reset(&mut self) {
        self.kind.fill(0);
    }
    pub fn begin(&mut self, mb: usize, k: Kind, slice: u16, dbf: (u8, i8, i8)) {
        self.kind[mb] = k.0;
        self.slice[2 * mb..2 * mb + 2].copy_from_slice(&slice.to_le_bytes());
        self.dbf[3 * mb] = dbf.0;
        self.dbf[3 * mb + 1] = dbf.1 as u8;
        self.dbf[3 * mb + 2] = dbf.2 as u8;
        self.nzs[24 * mb..24 * mb + 24].fill(0);
        self.ipm[16 * mb..16 * mb + 16].fill(2);
        self.mvs[64 * mb..64 * mb + 64].fill(0);
        let (r, p) = if k.is_intra() { (0xFF, 0xFF) } else { (0, 0xFF) };
        self.refidx[4 * mb..4 * mb + 4].fill(r);
        self.refpic[4 * mb..4 * mb + 4].fill(p);
    }
    #[inline]
    pub fn kind(&self, mb: usize) -> Kind {
        Kind(self.kind[mb])
    }
    #[inline]
    pub fn slice(&self, mb: usize) -> u16 {
        u16::from_le_bytes([self.slice[2 * mb], self.slice[2 * mb + 1]])
    }
    #[inline]
    pub fn qp(&self, mb: usize) -> u8 {
        self.qp[mb]
    }
    #[inline]
    pub fn set_qp(&mut self, mb: usize, q: u8) {
        self.qp[mb] = q;
    }
    pub fn dbf(&self, mb: usize) -> (u8, i32, i32) {
        (self.dbf[3 * mb], self.dbf[3 * mb + 1] as i8 as i32, self.dbf[3 * mb + 2] as i8 as i32)
    }
    #[inline]
    pub fn nz(&self, mb: usize, i: usize) -> u8 {
        self.nzs[24 * mb + i]
    }
    #[inline]
    pub fn set_nz(&mut self, mb: usize, i: usize, v: u8) {
        self.nzs[24 * mb + i] = v;
    }
    pub fn set_nz_all(&mut self, mb: usize, v: u8) {
        self.nzs[24 * mb..24 * mb + 24].fill(v);
    }
    #[inline]
    pub fn ipm(&self, mb: usize, i: usize) -> u8 {
        self.ipm[16 * mb + i]
    }
    #[inline]
    pub fn set_ipm(&mut self, mb: usize, i: usize, v: u8) {
        self.ipm[16 * mb + i] = v;
    }
    #[inline]
    pub fn mv(&self, mb: usize, blk: usize) -> (i16, i16) {
        let o = 64 * mb + 4 * blk;
        (i16::from_le_bytes([self.mvs[o], self.mvs[o + 1]]), i16::from_le_bytes([self.mvs[o + 2], self.mvs[o + 3]]))
    }
    #[inline]
    pub fn set_mv(&mut self, mb: usize, blk: usize, v: (i16, i16)) {
        let o = 64 * mb + 4 * blk;
        self.mvs[o..o + 2].copy_from_slice(&v.0.to_le_bytes());
        self.mvs[o + 2..o + 4].copy_from_slice(&v.1.to_le_bytes());
    }
    #[inline]
    pub fn refidx(&self, mb: usize, i8_: usize) -> u8 {
        self.refidx[4 * mb + i8_]
    }
    #[inline]
    pub fn refpic(&self, mb: usize, i8_: usize) -> u8 {
        self.refpic[4 * mb + i8_]
    }
    #[inline]
    pub fn set_ref(&mut self, mb: usize, i8_: usize, r: u8, slot: u8) {
        self.refidx[4 * mb + i8_] = r;
        self.refpic[4 * mb + i8_] = slot;
    }
}

// ------------------------------------------------------------------------------------------------ parameter sets

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Info {
    pub profile_idc: u8,
    pub level_idc: u8,
    pub mb_width: usize,
    pub mb_height: usize,
    pub num_ref_frames: usize,
    /// Visible size after cropping.
    pub width: usize,
    pub height: usize,
    /// Cropping in luma pixels: left, right, top, bottom.
    pub crop: [usize; 4],
}

impl Info {
    /// Workspace bytes this stream needs.
    pub const fn workspace_size(&self) -> usize {
        workspace_size(self.mb_width, self.mb_height, self.num_ref_frames)
    }
}

#[derive(Clone, Copy)]
struct Sps {
    info: Info,
    log2_max_frame_num: u32,
    poc_type: u32,
    log2_max_poc_lsb: u32,
    delta_pic_order_always_zero: bool,
}

#[derive(Clone, Copy)]
struct Pps {
    sps_id: usize,
    pic_order_present: bool,
    num_ref_idx_default: usize,
    init_qp: i32,
    chroma_qp_off: i32,
    deblock_ctrl: bool,
    constrained_intra: bool,
    redundant_pic_cnt: bool,
}

fn parse_sps(nal: &[u8]) -> Result<(usize, Sps), Error> {
    if nal.len() < 4 {
        return Err(Error::Truncated);
    }
    let (profile, level) = (nal[1], nal[3]);
    let mut r = Reader::new(&nal[4..]);
    let id = r.ue()? as usize;
    if id >= MAX_PARAM_SETS {
        return Err(Error::Unsupported("sps id >= MAX_PARAM_SETS"));
    }
    if matches!(profile, 100 | 110 | 122 | 244 | 44 | 83 | 86 | 118 | 128 | 138 | 139 | 134 | 135) {
        if r.ue()? != 1 {
            return Err(Error::Unsupported("chroma format other than 4:2:0"));
        }
        if r.ue()? != 0 || r.ue()? != 0 {
            return Err(Error::Unsupported("bit depth > 8"));
        }
        if r.bit() {
            return Err(Error::Unsupported("lossless transform bypass"));
        }
        if r.bit() {
            return Err(Error::Unsupported("scaling matrices"));
        }
    } else if !matches!(profile, 66 | 77 | 88) {
        return Err(Error::Unsupported("profile"));
    }
    let l2fn = r.ue()?;
    if l2fn > 12 {
        return Err(Error::Invalid);
    }
    let poc_type = r.ue()?;
    let mut log2_max_poc_lsb = 0;
    let mut dpoaz = false;
    match poc_type {
        0 => {
            let v = r.ue()?;
            if v > 12 {
                return Err(Error::Invalid);
            }
            log2_max_poc_lsb = v + 4;
        }
        1 => {
            dpoaz = r.bit();
            r.se()?;
            r.se()?;
            let n = r.ue()?;
            if n > 255 {
                return Err(Error::Invalid);
            }
            for _ in 0..n {
                r.se()?;
            }
        }
        2 => {}
        _ => return Err(Error::Invalid),
    }
    let nref = r.ue()? as usize;
    if nref > MAX_REFS {
        return Err(Error::Invalid);
    }
    if r.bit() {
        return Err(Error::Unsupported("gaps_in_frame_num"));
    }
    let mbw = r.ue()? as usize + 1;
    let mbh = r.ue()? as usize + 1;
    if mbw > MAX_MB_DIM || mbh > MAX_MB_DIM || mbw * mbh > MAX_MBS {
        return Err(Error::TooLarge);
    }
    if !r.bit() {
        return Err(Error::Unsupported("interlaced (frame_mbs_only_flag = 0)"));
    }
    r.bit(); // direct_8x8_inference
    let mut crop = [0usize; 4];
    if r.bit() {
        for c in crop.iter_mut() {
            let v = r.ue()? as usize;
            if v > 8192 {
                return Err(Error::Invalid);
            }
            *c = v * 2; // 4:2:0, frame_mbs_only: CropUnitX = CropUnitY = 2
        }
    }
    r.check()?;
    let (w, h) = (mbw * 16, mbh * 16);
    if crop[0] + crop[1] >= w || crop[2] + crop[3] >= h {
        return Err(Error::Invalid);
    }
    let info = Info {
        profile_idc: profile,
        level_idc: level,
        mb_width: mbw,
        mb_height: mbh,
        num_ref_frames: nref,
        width: w - crop[0] - crop[1],
        height: h - crop[2] - crop[3],
        crop,
    };
    Ok((id, Sps { info, log2_max_frame_num: l2fn + 4, poc_type, log2_max_poc_lsb, delta_pic_order_always_zero: dpoaz }))
}

/// Parse an SPS NAL unit (including the NAL header byte) and return the stream parameters, so the caller can size the workspace.
pub fn probe_sps(nal: &[u8]) -> Result<Info, Error> {
    if nal.is_empty() || nal[0] & 0x1F != 7 {
        return Err(Error::Invalid);
    }
    parse_sps(nal).map(|(_, s)| s.info)
}

fn parse_pps(nal: &[u8], sps: &[Option<Sps>; MAX_PARAM_SETS]) -> Result<(usize, Pps), Error> {
    let mut r = Reader::new(&nal[1..]);
    let id = r.ue()? as usize;
    let sps_id = r.ue()? as usize;
    if id >= MAX_PARAM_SETS || sps_id >= MAX_PARAM_SETS {
        return Err(Error::Unsupported("pps/sps id >= MAX_PARAM_SETS"));
    }
    if sps[sps_id].is_none() {
        return Err(Error::MissingParamSet);
    }
    if r.bit() {
        return Err(Error::Unsupported("CABAC entropy coding"));
    }
    let pic_order_present = r.bit();
    if r.ue()? != 0 {
        return Err(Error::Unsupported("FMO (slice groups)"));
    }
    let n0 = r.ue()? as usize + 1;
    let _n1 = r.ue()?;
    if n0 > MAX_REFS {
        return Err(Error::Invalid);
    }
    if r.bit() {
        return Err(Error::Unsupported("weighted prediction"));
    }
    if r.bits(2) != 0 {
        return Err(Error::Unsupported("weighted bi-prediction"));
    }
    let qp = r.se()?;
    r.se()?;
    let cqo = r.se()?;
    if !(-26..=25).contains(&qp) || !(-12..=12).contains(&cqo) {
        return Err(Error::Invalid);
    }
    let deblock_ctrl = r.bit();
    let constrained_intra = r.bit();
    let redundant_pic_cnt = r.bit();
    if r.more_rbsp_data() {
        if r.bit() {
            return Err(Error::Unsupported("8x8 transform"));
        }
        if r.bit() {
            return Err(Error::Unsupported("scaling matrices"));
        }
        r.se()?;
    }
    r.check()?;
    if !r.has_stop_bit() {
        return Err(Error::Invalid);
    }
    Ok((id, Pps { sps_id, pic_order_present, num_ref_idx_default: n0, init_qp: 26 + qp, chroma_qp_off: cqo, deblock_ctrl, constrained_intra, redundant_pic_cnt }))
}

// ------------------------------------------------------------------------------------------------ slice header

struct SliceHeader {
    first_mb: usize,
    is_p: bool,
    pps_id: usize,
    frame_num: u32,
    idr: bool,
    num_ref_active: usize,
    reorder: [(u8, u32); 18],
    n_reorder: usize,
    qp: i32,
    dbf: (u8, i8, i8),
}

fn parse_slice_header(r: &mut Reader, nal_type: u8, nal_ref_idc: u8, sps_t: &[Option<Sps>; MAX_PARAM_SETS], pps_t: &[Option<Pps>; MAX_PARAM_SETS]) -> Result<SliceHeader, Error> {
    let first_mb = r.ue()? as usize;
    let st = r.ue()?;
    let is_p = match st {
        0 | 5 => true,
        2 | 7 => false,
        1 | 6 => return Err(Error::Unsupported("B slice")),
        3..=4 | 8..=9 => return Err(Error::Unsupported("SP/SI slice")),
        _ => return Err(Error::Invalid),
    };
    let pps_id = r.ue()? as usize;
    if pps_id >= MAX_PARAM_SETS {
        return Err(Error::Invalid);
    }
    let pps = pps_t[pps_id].as_ref().ok_or(Error::MissingParamSet)?;
    let sps = sps_t[pps.sps_id].as_ref().ok_or(Error::MissingParamSet)?;
    let frame_num = r.bits(sps.log2_max_frame_num);
    let idr = nal_type == 5;
    if idr {
        r.ue()?; // idr_pic_id
    }
    match sps.poc_type {
        0 => {
            r.bits(sps.log2_max_poc_lsb);
            if pps.pic_order_present {
                r.se()?;
            }
        }
        1 if !sps.delta_pic_order_always_zero => {
            r.se()?;
            if pps.pic_order_present {
                r.se()?;
            }
        }
        _ => {}
    }
    if pps.redundant_pic_cnt && r.ue()? > 0 {
        return Err(Error::Unsupported("redundant slice"));
    }
    let mut num_ref_active = 0;
    let mut reorder = [(0u8, 0u32); 18];
    let mut n_reorder = 0;
    if is_p {
        num_ref_active = pps.num_ref_idx_default;
        if r.bit() {
            let v = r.ue()? as usize + 1;
            if v > MAX_REFS {
                return Err(Error::Invalid);
            }
            num_ref_active = v;
        }
        if r.bit() {
            loop {
                let idc = r.ue()?;
                match idc {
                    0 | 1 => {
                        if n_reorder >= num_ref_active {
                            return Err(Error::Invalid);
                        }
                        reorder[n_reorder] = (idc as u8, r.ue()?);
                        n_reorder += 1;
                    }
                    2 => return Err(Error::Unsupported("long-term reference reordering")),
                    3 => break,
                    _ => return Err(Error::Invalid),
                }
                r.check()?;
            }
        }
    }
    if nal_ref_idc != 0 {
        if idr {
            r.bit();
            if r.bit() {
                return Err(Error::Unsupported("long-term reference"));
            }
        } else if r.bit() {
            return Err(Error::Unsupported("adaptive reference picture marking (MMCO)"));
        }
    }
    let qp = pps.init_qp + r.se()?;
    if !(0..=51).contains(&qp) {
        return Err(Error::Invalid);
    }
    let mut dbf = (0u8, 0i8, 0i8);
    if pps.deblock_ctrl {
        let idc = r.ue()?;
        if idc > 2 {
            return Err(Error::Invalid);
        }
        dbf.0 = idc as u8;
        if idc != 1 {
            let (a, b) = (r.se()?, r.se()?);
            if !(-6..=6).contains(&a) || !(-6..=6).contains(&b) {
                return Err(Error::Invalid);
            }
            dbf.1 = (a * 2) as i8;
            dbf.2 = (b * 2) as i8;
        }
    }
    r.check()?;
    Ok(SliceHeader { first_mb, is_p, pps_id, frame_num, idr, num_ref_active, reorder, n_reorder, qp, dbf })
}

// ------------------------------------------------------------------------------------------------ decoder

#[derive(Clone, Copy)]
struct RefPic {
    slot: u8,
    frame_num: u32,
}

#[derive(Clone, Copy)]
struct Cur {
    slot: usize,
    pps_id: usize,
    frame_num: u32,
    nal_ref_idc: u8,
    idr: bool,
    next_mb: usize,
    slices: u32,
}

/// A decoded frame, borrowed from the decoder's workspace; valid inside the callback only.
pub struct Frame<'a> {
    pub y: &'a [u8],
    pub u: &'a [u8],
    pub v: &'a [u8],
    /// coded (macroblock aligned) size
    pub coded_width: usize,
    pub coded_height: usize,
    pub info: Info,
}

impl Frame<'_> {
    pub fn stride_y(&self) -> usize {
        self.coded_width
    }
    pub fn stride_c(&self) -> usize {
        self.coded_width / 2
    }
    /// Bytes needed by [`copy_i420`](Self::copy_i420).
    pub fn i420_size(&self) -> usize {
        let (w, h) = (self.info.width, self.info.height);
        w * h + 2 * (w / 2) * (h / 2)
    }
    /// Copy the cropped picture as packed planar I420 (Y, U, V).  Returns the number of bytes written.
    pub fn copy_i420(&self, dst: &mut [u8]) -> Result<usize, Error> {
        let n = self.i420_size();
        if dst.len() < n {
            return Err(Error::WorkspaceTooSmall);
        }
        let (w, h) = (self.info.width, self.info.height);
        let [cl, _, ct, _] = self.info.crop;
        let mut o = 0;
        for j in 0..h {
            let s = (ct + j) * self.coded_width + cl;
            dst[o..o + w].copy_from_slice(&self.y[s..s + w]);
            o += w;
        }
        for pl in [self.u, self.v] {
            let (cw, ch) = (w / 2, h / 2);
            for j in 0..ch {
                let s = (ct / 2 + j) * (self.coded_width / 2) + cl / 2;
                dst[o..o + cw].copy_from_slice(&pl[s..s + cw]);
                o += cw;
            }
        }
        Ok(n)
    }
}

#[derive(Clone, Copy, Default, Debug)]
pub struct Stats {
    pub frames: u32,
    pub dropped_incomplete: u32,
}

pub struct Decoder<'w> {
    ws: &'w mut [u8],
    sps: [Option<Sps>; MAX_PARAM_SETS],
    pps: [Option<Pps>; MAX_PARAM_SETS],
    active: Option<(usize, Sps)>,
    refs: [RefPic; MAX_REFS],
    nrefs: usize,
    cur: Option<Cur>,
    pub stats: Stats,
}

impl<'w> Decoder<'w> {
    pub fn new(workspace: &'w mut [u8]) -> Decoder<'w> {
        Decoder {
            ws: workspace,
            sps: [None; MAX_PARAM_SETS],
            pps: [None; MAX_PARAM_SETS],
            active: None,
            refs: [RefPic { slot: 0, frame_num: 0 }; MAX_REFS],
            nrefs: 0,
            cur: None,
            stats: Stats::default(),
        }
    }

    /// Stream parameters of the active SPS (after the first picture started).
    pub fn info(&self) -> Option<Info> {
        self.active.map(|(_, s)| s.info)
    }

    /// Feed one NAL unit (with its header byte, without start code / length prefix).  `out` is called once for each
    /// completed frame.
    pub fn decode_nal(&mut self, nal: &[u8], out: &mut dyn FnMut(&Frame<'_>)) -> Result<(), Error> {
        let Some(&hdr) = nal.first() else { return Err(Error::Truncated) };
        if hdr & 0x80 != 0 {
            return Err(Error::Invalid);
        }
        let (ref_idc, ty) = ((hdr >> 5) & 3, hdr & 31);
        match ty {
            7 => {
                let (id, s) = parse_sps(nal)?;
                // a changed SPS that is active takes effect at the next IDR; keep the old copy active until then
                self.sps[id] = Some(s);
                Ok(())
            }
            8 => {
                let (id, p) = parse_pps(nal, &self.sps)?;
                self.pps[id] = Some(p);
                Ok(())
            }
            1 | 5 => self.slice(nal, ref_idc, ty, out),
            2..=4 => Err(Error::Unsupported("data partitioning")),
            _ => Ok(()), // SEI, AUD, end of sequence, filler, extensions: ignored
        }
    }

    /// Decode a whole Annex B byte stream chunk (start-code delimited NAL units).  Stops at the first error.
    pub fn decode_annexb(&mut self, data: &[u8], out: &mut dyn FnMut(&Frame<'_>)) -> Result<(), Error> {
        for nal in AnnexB::new(data) {
            self.decode_nal(nal, out)?;
        }
        Ok(())
    }

    /// Parse an `avcC` record (ISO 14496-15) and feed its SPS/PPS.  Returns the NAL length field size (1..=4).
    pub fn decode_avcc_config(&mut self, cfg: &[u8], out: &mut dyn FnMut(&Frame<'_>)) -> Result<usize, Error> {
        if cfg.len() < 7 || cfg[0] != 1 {
            return Err(Error::Invalid);
        }
        let lsz = (cfg[4] & 3) as usize + 1;
        let mut p = 5usize;
        let nsps = (cfg[p] & 31) as usize;
        p += 1;
        for _ in 0..nsps {
            let l = u16::from_be_bytes([*cfg.get(p).ok_or(Error::Truncated)?, *cfg.get(p + 1).ok_or(Error::Truncated)?]) as usize;
            let n = cfg.get(p + 2..p + 2 + l).ok_or(Error::Truncated)?;
            p += 2 + l;
            self.decode_nal(n, out)?;
        }
        let npps = *cfg.get(p).ok_or(Error::Truncated)? as usize;
        p += 1;
        for _ in 0..npps {
            let l = u16::from_be_bytes([*cfg.get(p).ok_or(Error::Truncated)?, *cfg.get(p + 1).ok_or(Error::Truncated)?]) as usize;
            let n = cfg.get(p + 2..p + 2 + l).ok_or(Error::Truncated)?;
            p += 2 + l;
            self.decode_nal(n, out)?;
        }
        Ok(lsz)
    }

    /// Decode one AVCC sample (a sequence of NAL units, each preceded by a big-endian length of `len_size` bytes).
    pub fn decode_avcc_sample(&mut self, sample: &[u8], len_size: usize, out: &mut dyn FnMut(&Frame<'_>)) -> Result<(), Error> {
        if !(1..=4).contains(&len_size) {
            return Err(Error::Invalid);
        }
        let mut p = 0usize;
        while p < sample.len() {
            let h = sample.get(p..p + len_size).ok_or(Error::Truncated)?;
            let l = h.iter().fold(0usize, |a, &b| (a << 8) | b as usize);
            p += len_size;
            let n = sample.get(p..p.checked_add(l).ok_or(Error::Invalid)?).ok_or(Error::Truncated)?;
            p += l;
            self.decode_nal(n, out)?;
        }
        Ok(())
    }

    /// Discard a partially received picture (e.g. at end of stream).
    pub fn flush(&mut self) {
        if self.cur.take().is_some() {
            self.stats.dropped_incomplete += 1;
        }
    }

    fn activate(&mut self, sps_id: usize, idr: bool) -> Result<(), Error> {
        let s = self.sps[sps_id].ok_or(Error::MissingParamSet)?;
        let same = matches!(&self.active, Some((id, a)) if *id == sps_id && a.info == s.info && a.log2_max_frame_num == s.log2_max_frame_num);
        if same {
            if idr {
                self.nrefs = 0;
            }
            return Ok(());
        }
        let need = s.info.workspace_size();
        if self.ws.len() < need {
            return Err(Error::WorkspaceTooSmall);
        }
        // a new sequence can only start at an IDR picture (or at the very first picture)
        if !idr && self.active.is_some() {
            return Err(Error::Unsupported("SPS change without IDR"));
        }
        self.active = Some((sps_id, s));
        self.nrefs = 0;
        self.cur = None;
        Ok(())
    }

    fn slice(&mut self, nal: &[u8], ref_idc: u8, ty: u8, out: &mut dyn FnMut(&Frame<'_>)) -> Result<(), Error> {
        let mut r = Reader::new(&nal[1..]);
        let sh = parse_slice_header(&mut r, ty, ref_idc, &self.sps, &self.pps)?;
        let pps = self.pps[sh.pps_id].ok_or(Error::MissingParamSet)?;
        if sh.first_mb == 0 {
            if self.cur.take().is_some() {
                self.stats.dropped_incomplete += 1;
            }
            self.activate(pps.sps_id, sh.idr)?;
            let (_, sps) = self.active.ok_or(Error::MissingParamSet)?;
            if sps.info.mb_width * sps.info.mb_height == 0 {
                return Err(Error::Invalid);
            }
            // free slot: not referenced
            let nslots = sps.info.num_ref_frames + 1;
            let mut slot = None;
            for s in 0..nslots {
                if !self.refs[..self.nrefs].iter().any(|r| r.slot as usize == s) {
                    slot = Some(s);
                    break;
                }
            }
            let slot = slot.ok_or(Error::Invalid)?;
            let total = sps.info.mb_width * sps.info.mb_height;
            let (frames, meta) = self.ws.split_at_mut(nslots * frame_bytes(sps.info.mb_width, sps.info.mb_height));
            let _ = frames;
            Meta::new(&mut meta[..total * META_BYTES_PER_MB], total).reset();
            self.cur = Some(Cur { slot, pps_id: sh.pps_id, frame_num: sh.frame_num, nal_ref_idc: ref_idc, idr: sh.idr, next_mb: 0, slices: 0 });
        }
        let cur = self.cur.ok_or(Error::Invalid)?;
        let (_, sps) = self.active.ok_or(Error::MissingParamSet)?;
        if self.pps[cur.pps_id].map(|p| p.sps_id) != Some(pps.sps_id) || cur.frame_num != sh.frame_num {
            return Err(Error::Invalid);
        }
        if sh.first_mb < cur.next_mb {
            return Err(Error::Unsupported("arbitrary slice order / redundant slice"));
        }
        if sh.first_mb > cur.next_mb {
            return Err(Error::Invalid);
        }
        if cur.slices >= 0xFFFF {
            return Err(Error::TooLarge);
        }
        let (mbw, mbh) = (sps.info.mb_width, sps.info.mb_height);
        let total = mbw * mbh;
        let fs = frame_bytes(mbw, mbh);
        let nslots = sps.info.num_ref_frames + 1;
        // reference list
        let mut list = [0xFFu8; MAX_REFS + 1];
        if sh.is_p {
            self.build_ref_list(&sh, &mut list, sps.log2_max_frame_num)?;
        }
        let cur_slot = cur.slot;
        let slice_id = cur.slices as u16;
        let (frames, meta) = self.ws.split_at_mut(nslots * fs);
        let (before, rest) = frames.split_at_mut(cur_slot * fs);
        let (curf, after) = rest.split_at_mut(fs);
        let mut refs: [&[u8]; MAX_REFS] = [&[]; MAX_REFS];
        for (i, &s) in list.iter().take(MAX_REFS).enumerate() {
            if s == 0xFF {
                continue;
            }
            let s = s as usize;
            refs[i] = if s < cur_slot { &before[s * fs..(s + 1) * fs] } else if s > cur_slot { &after[(s - cur_slot - 1) * fs..(s - cur_slot) * fs] } else { &[] };
        }
        let mut ref_slot = [0xFFu8; MAX_REFS];
        ref_slot.copy_from_slice(&list[..MAX_REFS]);
        let (ysz, csz) = (mbw * mbh * 256, mbw * mbh * 64);
        let (y, rest) = curf.split_at_mut(ysz);
        let (u, v) = rest.split_at_mut(csz);
        let mut m = Meta::new(&mut meta[..total * META_BYTES_PER_MB], total);
        let mut s = Slice {
            r,
            y,
            u,
            v: &mut v[..csz],
            refs,
            ref_slot,
            m: &mut m,
            mbw,
            mbh,
            is_p: sh.is_p,
            num_ref: sh.num_ref_active,
            constrained_intra: pps.constrained_intra,
            chroma_qp_off: pps.chroma_qp_off,
            qp: sh.qp,
            slice_id,
            dbf: sh.dbf,
            scratch: inter::Scratch::new(),
        };
        let n = s.decode(sh.first_mb)?;
        let cur = self.cur.as_mut().ok_or(Error::Invalid)?;
        cur.next_mb += n;
        cur.slices += 1;
        if cur.next_mb == total {
            let c = *cur;
            self.cur = None;
            self.finish_picture(&c, out)?;
        } else if cur.next_mb > total {
            return Err(Error::Invalid);
        }
        Ok(())
    }

    fn build_ref_list(&self, sh: &SliceHeader, list: &mut [u8; MAX_REFS + 1], log2_max_fn: u32) -> Result<(), Error> {
        let max_fn = 1i32 << log2_max_fn;
        let cur_fn = sh.frame_num as i32;
        // FrameNumWrap, sorted descending (insertion sort, <= 16 entries)
        let mut order = [(0i32, 0u8); MAX_REFS];
        let n = self.nrefs;
        for i in 0..n {
            let f = self.refs[i].frame_num as i32;
            let w = if f > cur_fn { f - max_fn } else { f };
            let mut j = i;
            while j > 0 && order[j - 1].0 < w {
                order[j] = order[j - 1];
                j -= 1;
            }
            order[j] = (w, self.refs[i].slot);
        }
        let na = sh.num_ref_active;
        for i in 0..na.min(n) {
            list[i] = order[i].1;
        }
        // modification (short-term only)
        let mut pred = cur_fn;
        let mut idx = 0usize;
        let mut tmp = [0xFFu8; MAX_REFS + 2];
        tmp[..=MAX_REFS].copy_from_slice(&list[..]);
        for k in 0..sh.n_reorder {
            let (idc, v) = sh.reorder[k];
            let d = v as i64 + 1;
            let mut nw = if idc == 0 { pred as i64 - d } else { pred as i64 + d };
            if idc == 0 && nw < 0 {
                nw += max_fn as i64;
            }
            if idc == 1 && nw >= max_fn as i64 {
                nw -= max_fn as i64;
            }
            pred = nw as i32;
            let pic_num = if nw > cur_fn as i64 { nw - max_fn as i64 } else { nw } as i32;
            let slot = order[..n].iter().find(|o| o.0 == pic_num).map(|o| o.1).ok_or(Error::MissingReference)?;
            if idx >= na {
                return Err(Error::Invalid);
            }
            let mut c = na;
            while c > idx {
                tmp[c] = tmp[c - 1];
                c -= 1;
            }
            tmp[idx] = slot;
            idx += 1;
            let mut nidx = idx;
            for c in idx..=na {
                if tmp[c] != slot {
                    tmp[nidx] = tmp[c];
                    nidx += 1;
                }
            }
        }
        list[..MAX_REFS].copy_from_slice(&tmp[..MAX_REFS]);
        Ok(())
    }

    fn finish_picture(&mut self, c: &Cur, out: &mut dyn FnMut(&Frame<'_>)) -> Result<(), Error> {
        let (_, sps) = self.active.ok_or(Error::MissingParamSet)?;
        let pps = self.pps[c.pps_id].ok_or(Error::MissingParamSet)?;
        let (mbw, mbh) = (sps.info.mb_width, sps.info.mb_height);
        let total = mbw * mbh;
        let fs = frame_bytes(mbw, mbh);
        let nslots = sps.info.num_ref_frames + 1;
        {
            let (frames, meta) = self.ws.split_at_mut(nslots * fs);
            let m = Meta::new(&mut meta[..total * META_BYTES_PER_MB], total);
            let curf = &mut frames[c.slot * fs..(c.slot + 1) * fs];
            let (y, rest) = curf.split_at_mut(total * 256);
            let (u, v) = rest.split_at_mut(total * 64);
            deblock::deblock_picture(y, u, v, mbw, mbh, pps.chroma_qp_off, &m);
        }
        // sliding window marking
        if c.nal_ref_idc != 0 {
            if c.idr {
                self.nrefs = 0;
            }
            if sps.info.num_ref_frames > 0 {
                if self.nrefs >= sps.info.num_ref_frames {
                    for i in 1..self.nrefs {
                        self.refs[i - 1] = self.refs[i];
                    }
                    self.nrefs -= 1;
                }
                self.refs[self.nrefs] = RefPic { slot: c.slot as u8, frame_num: c.frame_num };
                self.nrefs += 1;
            }
        }
        self.stats.frames += 1;
        let curf = &self.ws[c.slot * fs..(c.slot + 1) * fs];
        let (y, rest) = curf.split_at(total * 256);
        let (u, v) = rest.split_at(total * 64);
        out(&Frame { y, u, v, coded_width: mbw * 16, coded_height: mbh * 16, info: sps.info });
        Ok(())
    }
}

// ------------------------------------------------------------------------------------------------ byte stream

/// Iterator over the NAL units of an Annex B byte stream (start codes `00 00 01` / `00 00 00 01`).  Trailing zero bytes of each
/// NAL are removed.  Yields slices without start code; every iteration advances through the input.
pub struct AnnexB<'a> {
    d: &'a [u8],
    pos: usize,
}

impl<'a> AnnexB<'a> {
    pub fn new(d: &'a [u8]) -> AnnexB<'a> {
        AnnexB { d, pos: 0 }
    }
    fn find_start(&self, from: usize) -> Option<usize> {
        let d = self.d;
        let mut i = from;
        while i + 3 <= d.len() {
            if d[i + 2] > 1 {
                i += 3;
            } else if d[i] == 0 && d[i + 1] == 0 && d[i + 2] == 1 {
                return Some(i);
            } else {
                i += 1;
            }
        }
        None
    }
}

impl<'a> Iterator for AnnexB<'a> {
    type Item = &'a [u8];
    fn next(&mut self) -> Option<&'a [u8]> {
        loop {
            let s = self.find_start(self.pos)?;
            let begin = s + 3;
            let end = self.find_start(begin).unwrap_or(self.d.len());
            self.pos = end;
            let mut e = end;
            while e > begin && self.d[e - 1] == 0 {
                e -= 1;
            }
            if e > begin {
                return Some(&self.d[begin..e]);
            }
            if end >= self.d.len() {
                return None;
            }
        }
    }
}
