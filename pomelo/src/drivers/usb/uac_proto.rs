// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! USB Audio Class 1.0 descriptor parsing and the packet-size schedule, as pure functions
//! (host-tested through `tools/usbproto`).  Playback only: type I PCM formats.
//!
//! The device is untrusted: every length is checked, rate lists are bounded.

use alloc::vec::Vec;

pub const MAX_ALTS: usize = 16;
pub const MAX_RATES: usize = 16;

#[derive(Clone, Debug, PartialEq)]
pub enum Rates {
    Discrete(Vec<u32>),
    Continuous(u32, u32),
}

impl Rates {
    pub fn supports(&self, rate: u32) -> bool {
        match self {
            Rates::Discrete(v) => v.contains(&rate),
            Rates::Continuous(a, b) => (*a..=*b).contains(&rate),
        }
    }

    /// The supported rate closest to `want`.
    pub fn nearest(&self, want: u32) -> u32 {
        match self {
            Rates::Discrete(v) => v.iter().copied().min_by_key(|&r| (r as i64 - want as i64).unsigned_abs()).unwrap_or(want),
            Rates::Continuous(a, b) => want.clamp(*a, *b),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct AsAlt {
    pub iface: u8,
    pub alt: u8,
    /// Isochronous endpoint address (bit 7 = IN).
    pub ep: u8,
    pub channels: u8,
    /// Bytes per sample in a frame and bits actually used.
    pub subframe: u8,
    pub bits: u8,
    pub rates: Rates,
    pub max_packet: u16,
    /// The endpoint advertises a sampling-frequency control (bmAttributes bit 0).
    pub freq_control: bool,
}

impl AsAlt {
    pub fn frame_bytes(&self) -> u32 {
        self.channels as u32 * self.subframe as u32
    }
}

/// Every PCM alternate setting of every AudioStreaming interface in a raw configuration descriptor.
pub fn parse_streaming_alts(cfg: &[u8]) -> Vec<AsAlt> {
    let mut out = Vec::new();
    let mut cur: Option<(u8, u8)> = None;
    let mut pcm = false;
    let mut fmt: Option<(u8, u8, u8, Rates)> = None;
    let mut pos = 0;
    while pos + 2 <= cfg.len() {
        let (len, ty) = (cfg[pos] as usize, cfg[pos + 1]);
        if len < 2 || pos + len > cfg.len() {
            break;
        }
        let d = &cfg[pos..pos + len];
        match ty {
            4 if len >= 9 => {
                cur = (d[5] == 1 && d[6] == 2 && d[3] > 0).then_some((d[2], d[3]));
                pcm = false;
                fmt = None;
            }
            0x24 if cur.is_some() && len >= 3 => match d[2] {
                1 if len >= 7 => pcm = u16::from_le_bytes([d[5], d[6]]) == 1,
                2 if len >= 8 && d[3] == 1 => {
                    let n = d[7] as usize;
                    let rates = if n == 0 {
                        if len >= 14 {
                            let lo = u32::from_le_bytes([d[8], d[9], d[10], 0]);
                            let hi = u32::from_le_bytes([d[11], d[12], d[13], 0]);
                            (lo > 0 && hi >= lo).then_some(Rates::Continuous(lo, hi))
                        } else {
                            None
                        }
                    } else {
                        let v: Vec<u32> = (0..n.min(MAX_RATES)).map_while(|k| d.get(8 + 3 * k..11 + 3 * k)).map(|b| u32::from_le_bytes([b[0], b[1], b[2], 0])).filter(|&r| r > 0).collect();
                        (!v.is_empty()).then_some(Rates::Discrete(v))
                    };
                    fmt = rates.map(|r| (d[4], d[5], d[6], r)).filter(|f| f.0 > 0 && f.0 <= 8 && matches!(f.1, 1..=4) && f.2 > 0 && f.2 <= f.1 * 8);
                }
                _ => {}
            },
            5 if len >= 7 && cur.is_some() && d[3] & 3 == 1 && d[2] & 0x80 == 0 => {
                if let (Some((iface, alt)), true, Some((ch, sub, bits, rates))) = (cur, pcm, fmt.clone()) {
                    if out.len() < MAX_ALTS {
                        out.push(AsAlt { iface, alt, ep: d[2], channels: ch, subframe: sub, bits, rates, max_packet: u16::from_le_bytes([d[4], d[5]]) & 0x7ff, freq_control: false }); // set by the class-specific endpoint descriptor that follows
                    }
                }
            }
            // CS_ENDPOINT (0x25, EP_GENERAL): bmAttributes bit 0 = sampling frequency control.
            0x25 if len >= 4 && d[2] == 1 => {
                if let Some(last) = out.last_mut() {
                    if cur == Some((last.iface, last.alt)) {
                        last.freq_control = d[3] & 1 != 0;
                    }
                }
            }
            _ => {}
        }
        pos += len;
    }
    out
}

/// Bytes of each 1 ms packet at `rate` Hz: whole frames, with the fraction carried over
/// (44.1 kHz alternates 44 and 45 frames).
#[derive(Clone)]
pub struct PacketSizer {
    rate: u32,
    frame_bytes: u32,
    acc: u32,
}

impl PacketSizer {
    pub fn new(rate: u32, frame_bytes: u32) -> PacketSizer {
        PacketSizer { rate, frame_bytes, acc: 0 }
    }

    pub fn next_packet(&mut self) -> usize {
        self.acc += self.rate;
        let frames = self.acc / 1000;
        self.acc %= 1000;
        (frames * self.frame_bytes) as usize
    }
}
