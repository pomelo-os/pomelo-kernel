// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! USB Video Class protocol logic as pure functions: descriptor parsing, probe/commit
//! negotiation, payload headers, frame assembly (FID toggling, EOF, error bits) and a
//! synthetic payload generator for tests.
//!
//! Written from the UVC 1.5 specification (class document and the payload formats
//! documents); nothing here touches the kernel, so `tools/usbproto` compiles this very file for
//! host-side unit tests and fuzzing.  The camera is untrusted: every length is checked and a
//! hostile device can at worst produce garbage frames, never a panic or an unbounded buffer.
//!
//! UNTESTED ON REAL HARDWARE.

use alloc::vec::Vec;

// ---- V4L2 pixel formats (fourcc as little-endian u32) --------------------------------------
pub const fn fourcc(a: u8, b: u8, c: u8, d: u8) -> u32 {
    (a as u32) | (b as u32) << 8 | (c as u32) << 16 | (d as u32) << 24
}
pub const PIX_YUYV: u32 = fourcc(b'Y', b'U', b'Y', b'V');
pub const PIX_UYVY: u32 = fourcc(b'U', b'Y', b'V', b'Y');
pub const PIX_NV12: u32 = fourcc(b'N', b'V', b'1', b'2');
pub const PIX_YU12: u32 = fourcc(b'Y', b'U', b'1', b'2');
pub const PIX_GREY: u32 = fourcc(b'G', b'R', b'E', b'Y');
pub const PIX_MJPEG: u32 = fourcc(b'M', b'J', b'P', b'G');

/// Largest frame the driver accepts from a camera (4K uncompressed would be 24 MB).
pub const MAX_FRAME_BYTES: u32 = 32 << 20;
pub const MAX_FORMATS: usize = 16;
pub const MAX_FRAMES: usize = 32;
pub const MAX_INTERVALS: usize = 32;

#[derive(Clone, Debug, PartialEq)]
pub enum Intervals {
    /// Discrete list, 100 ns units.
    Discrete(Vec<u32>),
    /// min, max, step
    Range(u32, u32, u32),
}

#[derive(Clone, Debug, PartialEq)]
pub struct FrameDesc {
    pub index: u8,
    pub width: u16,
    pub height: u16,
    pub max_frame_size: u32,
    pub default_interval: u32,
    pub intervals: Intervals,
}

#[derive(Clone, Debug, PartialEq)]
pub struct FormatDesc {
    pub index: u8,
    pub pixfmt: u32,
    pub bits_per_pixel: u8,
    pub mjpeg: bool,
    pub default_frame: u8,
    pub frames: Vec<FrameDesc>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct StreamDesc {
    pub formats: Vec<FormatDesc>,
    /// Endpoint address named by the input header (0 if absent).
    pub endpoint: u8,
}

/// GUID of an uncompressed format -> V4L2 fourcc.  The first four GUID bytes are the ASCII code.
pub fn guid_pixfmt(guid: &[u8]) -> Option<(u32, u8)> {
    // Only the standard GUID tail {xxxxxxxx-0000-0010-8000-00AA00389B71} is accepted.
    const TAIL: [u8; 12] = [0, 0, 0x10, 0, 0x80, 0, 0, 0xaa, 0, 0x38, 0x9b, 0x71];
    if guid.len() < 16 || guid[4..16] != TAIL {
        return None;
    }
    Some(match &guid[0..4] {
        b"YUY2" => (PIX_YUYV, 16),
        b"UYVY" => (PIX_UYVY, 16),
        b"NV12" => (PIX_NV12, 12),
        b"I420" => (PIX_YU12, 12),
        b"Y800" | b"Y8  " => (PIX_GREY, 8),
        _ => return None,
    })
}

fn le16(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(o..o + 2)?.try_into().ok()?))
}
fn le32(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?))
}

/// Parse the class-specific descriptors of VideoStreaming interface `iface` (alt 0).
pub fn parse_streaming(cfg: &[u8], iface: u8) -> StreamDesc {
    let mut out = StreamDesc::default();
    let (mut pos, mut inside) = (0, false);
    while pos + 2 <= cfg.len() {
        let (len, ty) = (cfg[pos] as usize, cfg[pos + 1]);
        if len < 2 || pos + len > cfg.len() {
            break;
        }
        let d = &cfg[pos..pos + len];
        if ty == 4 && len >= 9 {
            inside = d[2] == iface && d[3] == 0;
        } else if ty == 0x24 && inside && len >= 3 {
            match d[2] {
                1 if len >= 7 => out.endpoint = d[6], // INPUT_HEADER: bEndpointAddress
                4 | 6 => {
                    // FORMAT_UNCOMPRESSED / FORMAT_MJPEG: bFormatIndex, bNumFrameDescriptors, ...
                    if out.formats.len() >= MAX_FORMATS || len < 11 {
                        pos += len;
                        continue;
                    }
                    let mjpeg = d[2] == 6;
                    let (pix, bpp) = if mjpeg {
                        (PIX_MJPEG, 0)
                    } else if len >= 27 {
                        match guid_pixfmt(&d[5..21]) {
                            Some((p, _)) => (p, d[21]),
                            None => (0, 0),
                        }
                    } else {
                        (0, 0)
                    };
                    out.formats.push(FormatDesc { index: d[3], pixfmt: pix, bits_per_pixel: bpp, mjpeg, default_frame: if mjpeg { d[6] } else { d[22.min(len - 1)] }, frames: Vec::new() });
                }
                5 | 7 => {
                    // FRAME_*: bFrameIndex, bmCapabilities, wWidth, wHeight, dwMin/MaxBitRate, dwMaxVideoFrameBufferSize, dwDefaultFrameInterval, bFrameIntervalType, ...
                    let Some(fmt) = out.formats.last_mut() else {
                        pos += len;
                        continue;
                    };
                    if fmt.frames.len() >= MAX_FRAMES || len < 26 {
                        pos += len;
                        continue;
                    }
                    let (w, h) = (le16(d, 5).unwrap_or(0), le16(d, 7).unwrap_or(0));
                    let max_size = le32(d, 17).unwrap_or(0);
                    let default_interval = le32(d, 21).unwrap_or(0);
                    let n = d[25] as usize;
                    let intervals = if n == 0 {
                        match (le32(d, 26), le32(d, 30), le32(d, 34)) {
                            (Some(a), Some(b), Some(c)) if a > 0 && b >= a => Intervals::Range(a, b, c.max(1)),
                            _ => {
                                pos += len;
                                continue;
                            }
                        }
                    } else {
                        let mut v = Vec::new();
                        for k in 0..n.min(MAX_INTERVALS) {
                            match le32(d, 26 + 4 * k) {
                                Some(x) if x > 0 => v.push(x),
                                _ => break,
                            }
                        }
                        if v.is_empty() {
                            pos += len;
                            continue;
                        }
                        Intervals::Discrete(v)
                    };
                    // Uncompressed frame sizes follow from the geometry; devices lie about dwMaxVideoFrameBufferSize.
                    let size = if fmt.mjpeg || fmt.bits_per_pixel == 0 { max_size } else { (w as u32 * h as u32 * fmt.bits_per_pixel as u32).div_ceil(8) };
                    if w == 0 || h == 0 || size == 0 || size > MAX_FRAME_BYTES {
                        pos += len;
                        continue;
                    }
                    fmt.frames.push(FrameDesc { index: d[3], width: w, height: h, max_frame_size: size, default_interval, intervals });
                }
                _ => {}
            }
        }
        pos += len;
    }
    // Formats we cannot name or that have no usable frame are of no use.
    out.formats.retain(|f| f.pixfmt != 0 && !f.frames.is_empty());
    out
}

/// The interval (100 ns units) the camera supports that is closest to `want`.
pub fn pick_interval(iv: &Intervals, want: u32) -> u32 {
    match iv {
        Intervals::Discrete(v) => v.iter().copied().min_by_key(|&x| (x as i64 - want as i64).unsigned_abs()).unwrap_or(want),
        Intervals::Range(a, b, step) => {
            let w = want.clamp(*a, *b);
            let k = (w - a + step / 2) / step;
            (a + k * step).min(*b)
        }
    }
}

// ---------------------------------------------------------------------------
// Probe / commit control block (UVC 1.5 table 4-47; 26, 34 or 48 bytes).
// ---------------------------------------------------------------------------

pub const PROBE_CONTROL: u8 = 1;
pub const COMMIT_CONTROL: u8 = 2;
pub const SET_CUR: u8 = 0x01;
pub const GET_CUR: u8 = 0x81;
pub const GET_LEN: u8 = 0x85;

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct StreamControl {
    pub hint: u16,
    pub format_index: u8,
    pub frame_index: u8,
    pub frame_interval: u32,
    pub key_frame_rate: u16,
    pub p_frame_rate: u16,
    pub comp_quality: u16,
    pub comp_window_size: u16,
    pub delay: u16,
    pub max_video_frame_size: u32,
    pub max_payload_transfer_size: u32,
    pub clock_frequency: u32,
    pub framing_info: u8,
    pub preferred_version: u8,
    pub min_version: u8,
    pub max_version: u8,
}

impl StreamControl {
    pub fn encode(&self, len: usize) -> Vec<u8> {
        let mut v = alloc::vec![0u8; len.clamp(26, 48)];
        v[0..2].copy_from_slice(&self.hint.to_le_bytes());
        v[2] = self.format_index;
        v[3] = self.frame_index;
        v[4..8].copy_from_slice(&self.frame_interval.to_le_bytes());
        v[8..10].copy_from_slice(&self.key_frame_rate.to_le_bytes());
        v[10..12].copy_from_slice(&self.p_frame_rate.to_le_bytes());
        v[12..14].copy_from_slice(&self.comp_quality.to_le_bytes());
        v[14..16].copy_from_slice(&self.comp_window_size.to_le_bytes());
        v[16..18].copy_from_slice(&self.delay.to_le_bytes());
        v[18..22].copy_from_slice(&self.max_video_frame_size.to_le_bytes());
        v[22..26].copy_from_slice(&self.max_payload_transfer_size.to_le_bytes());
        if v.len() >= 34 {
            v[26..30].copy_from_slice(&self.clock_frequency.to_le_bytes());
            v[30] = self.framing_info;
            v[31] = self.preferred_version;
            v[32] = self.min_version;
            v[33] = self.max_version;
        }
        v
    }

    pub fn decode(b: &[u8]) -> Option<StreamControl> {
        if b.len() < 26 {
            return None;
        }
        let mut c = StreamControl {
            hint: le16(b, 0)?,
            format_index: b[2],
            frame_index: b[3],
            frame_interval: le32(b, 4)?,
            key_frame_rate: le16(b, 8)?,
            p_frame_rate: le16(b, 10)?,
            comp_quality: le16(b, 12)?,
            comp_window_size: le16(b, 14)?,
            delay: le16(b, 16)?,
            max_video_frame_size: le32(b, 18)?,
            max_payload_transfer_size: le32(b, 22)?,
            ..StreamControl::default()
        };
        if b.len() >= 34 {
            c.clock_frequency = le32(b, 26)?;
            c.framing_info = b[30];
            c.preferred_version = b[31];
            c.min_version = b[32];
            c.max_version = b[33];
        }
        Some(c)
    }
}

/// Control transfers of the negotiation, provided by the driver (or a mock in tests).
pub trait ControlIo {
    /// Class request to the VideoStreaming interface: (request, selector, data in/out).
    fn set_cur(&mut self, selector: u8, data: &[u8]) -> Result<(), ()>;
    fn get(&mut self, request: u8, selector: u8, len: usize) -> Result<Vec<u8>, ()>;
}

#[derive(Debug, PartialEq)]
pub enum NegotiateError {
    Io,
    BadReply,
}

/// Length of the control block the camera uses (GET_LEN, else from the UVC version).
pub fn control_len(io: &mut impl ControlIo, bcd_uvc: u16) -> usize {
    if let Ok(v) = io.get(GET_LEN, PROBE_CONTROL, 2) {
        if v.len() >= 2 {
            let n = u16::from_le_bytes([v[0], v[1]]) as usize;
            if (26..=48).contains(&n) {
                return n;
            }
        }
    }
    if bcd_uvc >= 0x0150 { 48 } else if bcd_uvc >= 0x0110 { 34 } else { 26 }
}

/// Probe/commit: ask for `fmt`/`frame`/`interval`, accept the camera's counter-proposal if it is sane,
/// commit it.  Returns the committed control block.
pub fn negotiate(io: &mut impl ControlIo, len: usize, fmt: u8, frame: u8, interval: u32) -> Result<StreamControl, NegotiateError> {
    let want = StreamControl { hint: 1, format_index: fmt, frame_index: frame, frame_interval: interval, ..StreamControl::default() }; // hint: keep dwFrameInterval fixed
    io.set_cur(PROBE_CONTROL, &want.encode(len)).map_err(|_| NegotiateError::Io)?;
    let raw = io.get(GET_CUR, PROBE_CONTROL, len).map_err(|_| NegotiateError::Io)?;
    let got = StreamControl::decode(&raw).ok_or(NegotiateError::BadReply)?;
    if got.format_index != fmt || got.frame_index != frame || got.max_video_frame_size == 0 || got.max_video_frame_size > MAX_FRAME_BYTES || got.max_payload_transfer_size == 0 {
        return Err(NegotiateError::BadReply);
    }
    io.set_cur(COMMIT_CONTROL, &got.encode(len)).map_err(|_| NegotiateError::Io)?;
    Ok(got)
}

/// Choose among alternate settings (alt, payload bytes per interval): the smallest that carries
/// `need`, else the largest.  `None` if there is no streaming alternate setting.
pub fn pick_alt(alts: &[(u8, u32)], need: u32) -> Option<u8> {
    alts.iter().filter(|a| a.1 >= need).min_by_key(|a| a.1).or_else(|| alts.iter().max_by_key(|a| a.1)).map(|a| a.0)
}

// ---------------------------------------------------------------------------
// Payload headers and frame assembly.
// ---------------------------------------------------------------------------

pub const BFH_FID: u8 = 1;
pub const BFH_EOF: u8 = 2;
pub const BFH_PTS: u8 = 4;
pub const BFH_SCR: u8 = 8;
pub const BFH_ERR: u8 = 0x40;
pub const BFH_EOH: u8 = 0x80;

/// A finished frame.
#[derive(Debug, PartialEq)]
pub struct Done {
    pub data: Vec<u8>,
    /// Device flagged an error, bytes were missing/too many, or the picture header is wrong.
    pub error: bool,
    /// Presentation timestamp from the payload header (device clock units), if sent.
    pub pts: Option<u32>,
}

#[derive(Debug, Default, Clone, Copy, PartialEq)]
pub struct AsmStats {
    pub frames: u32,
    pub errors: u32,
    pub bad_packets: u32,
    pub dropped_packets: u32,
}

pub struct Assembler {
    buf: Vec<u8>,
    max: usize,
    /// Size of a complete uncompressed frame (0: unknown / compressed).
    expected: usize,
    mjpeg: bool,
    fid: Option<u8>,
    /// Between frames: the last frame ended with EOF and FID has not toggled yet.
    idle: bool,
    err: bool,
    pts: Option<u32>,
    pub stats: AsmStats,
}

impl Assembler {
    pub fn new(max_frame: usize, expected: usize, mjpeg: bool) -> Assembler {
        Assembler { buf: Vec::new(), max: max_frame.min(MAX_FRAME_BYTES as usize), expected, mjpeg, fid: None, idle: false, err: false, pts: None, stats: AsmStats::default() }
    }

    fn finish(&mut self) -> Option<Done> {
        let data = core::mem::take(&mut self.buf);
        let mut error = core::mem::take(&mut self.err);
        let pts = self.pts.take();
        if data.is_empty() {
            return None;
        }
        if self.expected != 0 && data.len() != self.expected {
            error = true;
        }
        if self.mjpeg && !data.starts_with(&[0xff, 0xd8]) {
            error = true;
        }
        self.stats.frames += 1;
        self.stats.errors += error as u32;
        Some(Done { data, error, pts })
    }

    /// Feed one USB packet (header + data).  Returns the frame this packet completed, if any.
    /// When the packet starts a new frame without the previous one having ended, the previous
    /// frame is returned and the packet belongs to the next one.
    pub fn feed(&mut self, pkt: &[u8]) -> Option<Done> {
        if pkt.len() < 2 {
            if !pkt.is_empty() {
                self.stats.bad_packets += 1;
            }
            return None; // empty packets are normal: nothing to send this interval
        }
        let (hle, bfh) = (pkt[0] as usize, pkt[1]);
        let mut need = 2;
        if bfh & BFH_PTS != 0 {
            need += 4;
        }
        if bfh & BFH_SCR != 0 {
            need += 6;
        }
        if hle < need || hle > pkt.len() || bfh & BFH_EOH == 0 {
            self.stats.bad_packets += 1;
            self.err = !self.idle; // a corrupt packet inside a frame spoils that frame
            return None;
        }
        let fid = bfh & BFH_FID;
        let mut out = None;
        if self.fid.is_some_and(|f| f != fid) {
            // FID toggled: the previous frame is over whether or not EOF was seen.
            if !self.idle {
                out = self.finish();
            }
            self.idle = false;
            self.err = false;
        } else if self.idle {
            // Same FID after EOF: the device is out of step; drop until it toggles.
            self.stats.dropped_packets += 1;
            return None;
        }
        self.fid = Some(fid);
        if bfh & BFH_PTS != 0 {
            self.pts = le32(pkt, 2);
        }
        if bfh & BFH_ERR != 0 {
            self.err = true;
        }
        let payload = &pkt[hle..];
        let room = self.max.saturating_sub(self.buf.len());
        if payload.len() > room {
            self.err = true;
        }
        self.buf.extend_from_slice(&payload[..payload.len().min(room)]);
        if bfh & BFH_EOF != 0 {
            let done = self.finish();
            self.idle = true;
            // A frame completed by an earlier toggle and this one cannot both be returned; the
            // earlier one wins and this one is dropped (a device that does that is broken anyway).
            if out.is_none() {
                out = done;
            }
        }
        out
    }

    /// Discard a partly assembled frame (stream stop).
    pub fn reset(&mut self) {
        self.buf.clear();
        self.fid = None;
        self.idle = false;
        self.err = false;
        self.pts = None;
    }
}

// ---------------------------------------------------------------------------
// Synthetic payloads (test device and the in-kernel virtual camera).
// ---------------------------------------------------------------------------

/// Cut `frame` into USB packets of at most `mps` bytes, each with a 12-byte header (PTS and SCR
/// present, as real cameras do).  `fid` is the frame's FID bit.  `corrupt` flags the middle packet
/// with the error bit, as a device does after losing data.
pub fn synth_packets(frame: &[u8], mps: usize, fid: u8, pts: u32, corrupt: bool) -> Vec<Vec<u8>> {
    const HDR: usize = 12;
    let body = mps.saturating_sub(HDR).max(1);
    let n = frame.len().div_ceil(body).max(1);
    let mut out = Vec::with_capacity(n);
    for (i, chunk) in frame.chunks(body).chain(core::iter::once(&[][..]).filter(|_| frame.is_empty())).enumerate() {
        let mut bfh = BFH_EOH | BFH_PTS | BFH_SCR | (fid & 1);
        if i + 1 == n {
            bfh |= BFH_EOF;
        }
        if corrupt && i == n / 2 {
            bfh |= BFH_ERR;
        }
        let mut p = alloc::vec![HDR as u8, bfh];
        p.extend_from_slice(&pts.to_le_bytes());
        p.extend_from_slice(&[0u8; 6]);
        p.extend_from_slice(chunk);
        out.push(p);
    }
    out
}
