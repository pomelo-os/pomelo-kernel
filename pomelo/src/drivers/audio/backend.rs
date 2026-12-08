// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! The controller behind `/dev/dsp`: Intel HD Audio, an Intel ICH AC'97 or an ISA Sound Blaster 16.  Both present the same
//! stream interface (hardware streams are 16-bit stereo rings, see `hda::Pcm`), so the OSS and ALSA
//! layers above are written once.  The first controller that starts wins (HD Audio before AC'97).

use crate::drivers::ac97::Ac97;
use crate::drivers::sb16::Sb16;
use crate::drivers::hda::{Ctl, Dir, Hda, Pcm};
use crate::errno::*;
use alloc::string::String;
use alloc::vec::Vec;

pub enum Backend {
    Hda(Hda),
    Ac97(Ac97),
    Sb16(Sb16),
}

macro_rules! each {
    ($s:expr, $b:ident => $e:expr) => {
        match $s {
            Backend::Hda($b) => $e,
            Backend::Ac97($b) => $e,
            Backend::Sb16($b) => $e,
        }
    };
}

impl Backend {
    pub fn pcm(&self, i: usize) -> Option<&Pcm> {
        each!(self, b => b.pcm[i].as_ref())
    }
    pub fn pcm_mut(&mut self, i: usize) -> Option<&mut Pcm> {
        each!(self, b => b.pcm[i].as_mut())
    }
    pub fn pcms(&self) -> &[Option<Pcm>; 2] {
        each!(self, b => &b.pcm)
    }
    pub fn ctls(&self) -> &[Ctl] {
        each!(self, b => &b.ctls)
    }
    pub fn in_choices(&self) -> &[(String, Vec<(u8, u8)>)] {
        each!(self, b => &b.in_choices)
    }
    pub fn has(&self, d: Dir) -> bool {
        each!(self, b => b.has(d))
    }
    pub fn rate_supported(&self, d: Dir, r: u32) -> bool {
        each!(self, b => b.rate_supported(d, r))
    }
    pub fn nearest_rate(&self, d: Dir, r: u32) -> Option<u32> {
        each!(self, b => b.nearest_rate(d, r))
    }
    pub fn formats(&self, d: Dir) -> u32 {
        each!(self, b => b.formats(d))
    }
    pub fn max_channels(&self, d: Dir) -> u8 {
        each!(self, b => b.max_channels(d))
    }
    /// Fewest channels the hardware stream can have (an AC'97 stream is always stereo).
    pub fn min_channels(&self, _d: Dir) -> u8 {
        match self {
            Backend::Hda(_) => 1,
            Backend::Ac97(_) | Backend::Sb16(_) => 2,
        }
    }
    pub fn has_volume(&self, d: Dir) -> bool {
        each!(self, b => b.has_volume(d))
    }
    pub fn get_volume(&mut self, d: Dir) -> (u8, u8) {
        each!(self, b => b.get_volume(d))
    }
    pub fn set_volume(&mut self, d: Dir, l: u8, r: u8) {
        each!(self, b => b.set_volume(d, l, r))
    }
    pub fn ctl_get(&mut self, i: usize) -> Option<[i64; 2]> {
        each!(self, b => b.ctl_get(i))
    }
    pub fn ctl_set(&mut self, i: usize, v: [i64; 2]) -> Result<bool, Errno> {
        each!(self, b => b.ctl_set(i, v))
    }
    pub fn ctl_db(&self, i: usize) -> Option<(i32, i32, bool)> {
        each!(self, b => b.ctl_db(i))
    }
    pub fn prepare(&mut self, d: Dir, rate: u32, chans: u8, wide: bool, ring_frames: u64) -> Result<(), Errno> {
        each!(self, b => b.prepare(d, rate, chans, wide, ring_frames))
    }
    pub fn start(&mut self, d: Dir) {
        each!(self, b => b.start(d))
    }
    pub fn stop(&mut self, d: Dir) {
        each!(self, b => b.stop(d))
    }
    pub fn service(&mut self, d: Dir) {
        each!(self, b => b.service(d))
    }
    pub fn forget(&mut self, d: Dir) {
        each!(self, b => b.forget(d))
    }
    pub fn is_dead(&self) -> bool {
        each!(self, b => b.is_dead())
    }
    pub fn shutdown(&mut self) {
        each!(self, b => b.shutdown())
    }
    /// An AC'97 codec without variable rate audio only plays at 48 kHz: the OSS layer resamples playback.
    pub fn resamples_playback(&self) -> bool {
        matches!(self, Backend::Ac97(_) | Backend::Sb16(_))
    }
    /// The rate OSS playback is resampled to when the hardware cannot do the requested one.
    pub fn soft_rate(&self) -> u32 {
        match self {
            Backend::Sb16(_) => 44100, // the DSP stops at 45 kHz
            _ => 48000,
        }
    }
    /// Does the hardware play from / record into the ring itself (so that user space may map it)?
    pub fn can_mmap(&self) -> bool {
        !matches!(self, Backend::Sb16(_))
    }
    pub fn has_jacks(&self) -> bool {
        match self {
            Backend::Hda(h) => h.ctls.iter().any(|c| matches!(c.kind, crate::drivers::hda::CtlKind::Jack)),
            Backend::Ac97(_) | Backend::Sb16(_) => false,
        }
    }
    pub fn automute_poll(&mut self, force: bool) -> bool {
        match self {
            Backend::Hda(h) => h.automute_poll(force),
            Backend::Ac97(_) | Backend::Sb16(_) => false,
        }
    }
    /// Identification for the mixer / ALSA card info: (id, driver, long name, mixer name, codec name).
    pub fn names(&self) -> (&'static str, &'static str, &'static str, &'static str, String) {
        match self {
            Backend::Hda(h) => ("HDA", "HDA-Intel", "Pomelo Intel HD Audio", "Intel HD Audio", alloc::format!("HDA codec {:08x}", h.codec_vendor)),
            Backend::Sb16(b) => ("SB16", "SB16", "Pomelo Sound Blaster 16", "Sound Blaster 16", alloc::format!("SB16 DSP {}.{:02}", b.dsp_version().0, b.dsp_version().1)),
            Backend::Ac97(a) => ("ICH", "ICH", "Pomelo Intel ICH AC'97 Audio", "Intel ICH AC'97", alloc::format!("AC97 codec {:08x} ({})", a.codec_vendor, a.chip())),
        }
    }
}
