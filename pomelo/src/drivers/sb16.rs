// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 The Pomelo OS authors
//! Creative Sound Blaster 16 (ISA, DSP 4.x): the audio device VirtualBox offers as "SoundBlaster 16".
//!
//! The card is found by resetting the DSP at a few well-known ports (0x220, 0x240, 0x260, 0x280); it
//! has no PCI identity.  Because writing to ISA ports of a machine that may have something else there
//! is not free of risk, probing happens only when no PCI audio device exists (or `sb16=1` is on the
//! kernel command line), never when `sb16=0`.
//!
//! Data path: the ISA DMA controller (8237) can only reach the first 16 MiB and works on one 64 KiB
//! (8-bit channels 0-3) or 128 KiB (16-bit channels 5-7) page, so the card plays from / records into a
//! small *bounce buffer* (32 KiB, below 16 MiB, 64 KiB aligned, set aside at boot by `phys::reserve_low_dma`) that runs as an auto-initialising
//! circular DMA transfer.  `service` moves audio between the bounce buffer and the 16-bit stereo ring
//! of `hda::Pcm` (which the OSS and ALSA layers use, exactly as with HD Audio and AC'97).  With a 16-bit
//! DMA channel (default 5) the card runs in 16-bit signed stereo mode; if the card has none (mixer
//! register 0x81) or `sb16.bits=8` is given, it runs in 8-bit unsigned stereo mode on the 8-bit channel
//! and the driver converts.  The DSP is half duplex: one direction at a time (the other gets EBUSY).
//!
//! Like the other audio drivers this one is polled: the card's interrupt is never unmasked, only
//! acknowledged.  Every wait has a time-out; a port that reads all ones where the card used to be
//! marks the device dead.

use super::hda::{Ctl, CtlKind, Dir, Pcm, MAX_RING_BYTES};
use super::virtio::Dma;
use super::{pci, Deadline};
use crate::errno::*;
use alloc::string::String;
use alloc::vec::Vec;
use core::arch::asm;
use core::sync::atomic::{AtomicU8, Ordering};

const PORTS: [u16; 4] = [0x220, 0x240, 0x260, 0x280];

// DSP ports (offsets from the base).
const MIX_INDEX: u16 = 0x4;
const MIX_DATA: u16 = 0x5;
const DSP_RESET: u16 = 0x6;
const DSP_READ: u16 = 0xa;
const DSP_WRITE: u16 = 0xc;
const DSP_RSTAT: u16 = 0xe; // read: data available (bit 7); reading it acknowledges an 8-bit interrupt
const DSP_ACK16: u16 = 0xf; // reading it acknowledges a 16-bit interrupt

// Mixer registers.
const M_MASTER_L: u8 = 0x30;
const M_MASTER_R: u8 = 0x31;
const M_VOC_L: u8 = 0x32;
const M_VOC_R: u8 = 0x33;
const M_IN_GAIN_L: u8 = 0x3f;
const M_IN_GAIN_R: u8 = 0x40;
const M_SRC_L: u8 = 0x3d;
const M_SRC_R: u8 = 0x3e;
const M_IRQ_STATUS: u8 = 0x82;
const M_DMA_SEL: u8 = 0x81;

/// Bounce buffer: 32 KiB, aligned to 64 KiB, below 16 MiB.
const BOUNCE_BYTES: usize = crate::mm::phys::LOW_DMA_FRAMES * 4096;
/// Slowest and fastest sample rates the DSP accepts.
const MIN_RATE: u32 = 5000;
const MAX_RATE: u32 = 45000;

const SOURCES: [&str; 3] = ["Mic", "CD", "Line"];

/// 0: auto, 8: force 8-bit mode (test aid `sb16.bits=8`).
static FORCE_BITS: AtomicU8 = AtomicU8::new(0);
/// `sb16=0`: never probe; `sb16=1`: probe even if a PCI audio device exists; 2: default.
pub static SELFTEST: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static ENABLE: AtomicU8 = AtomicU8::new(2);

pub fn boot_args(cmdline: &str) {
    for word in cmdline.split_ascii_whitespace() {
        match word {
            "sb16=0" => ENABLE.store(0, Ordering::Relaxed),
            "sb16=1" => ENABLE.store(1, Ordering::Relaxed),
            "sb16.bits=8" => FORCE_BITS.store(8, Ordering::Relaxed),
            "sb16.selftest=1" => SELFTEST.store(true, Ordering::Relaxed),
            _ => {}
        }
    }
}

#[inline]
fn inb(p: u16) -> u8 {
    let v: u8;
    // Safety: a port read; the ports are the card's (or empty ISA space, which reads all ones).
    unsafe { asm!("in al, dx", in("dx") p, out("al") v, options(nomem, nostack, preserves_flags)) }
    v
}

#[inline]
fn outb(p: u16, v: u8) {
    // Safety: as for `inb`.
    unsafe { asm!("out dx, al", in("dx") p, in("al") v, options(nomem, nostack, preserves_flags)) }
}

/// A short pause (about a microsecond per read on real ISA hardware).
fn pause(n: u32) {
    for _ in 0..n {
        inb(0x80);
    }
}

/// Reset the DSP at `base`; true if it answered 0xAA.
fn dsp_reset(base: u16) -> bool {
    outb(base + DSP_RESET, 1);
    pause(8);
    outb(base + DSP_RESET, 0);
    let mut d = Deadline::after_ms(3);
    loop {
        if inb(base + DSP_RSTAT) & 0x80 != 0 {
            return inb(base + DSP_READ) == 0xaa;
        }
        if d.expired() {
            return false;
        }
        core::hint::spin_loop();
    }
}

/// ISA DMA controller ports of a channel.
#[derive(Clone, Copy)]
struct Chan {
    ch: u8,
    addr: u16,
    count: u16,
    page: u16,
    mask: u16,
    mode: u16,
    ff: u16,
}

impl Chan {
    fn new(ch: u8) -> Option<Chan> {
        Some(match ch {
            0 => Chan { ch, addr: 0x00, count: 0x01, page: 0x87, mask: 0x0a, mode: 0x0b, ff: 0x0c },
            1 => Chan { ch, addr: 0x02, count: 0x03, page: 0x83, mask: 0x0a, mode: 0x0b, ff: 0x0c },
            3 => Chan { ch, addr: 0x06, count: 0x07, page: 0x82, mask: 0x0a, mode: 0x0b, ff: 0x0c },
            5 => Chan { ch, addr: 0xc4, count: 0xc6, page: 0x8b, mask: 0xd4, mode: 0xd6, ff: 0xd8 },
            6 => Chan { ch, addr: 0xc8, count: 0xca, page: 0x89, mask: 0xd4, mode: 0xd6, ff: 0xd8 },
            7 => Chan { ch, addr: 0xcc, count: 0xce, page: 0x8a, mask: 0xd4, mode: 0xd6, ff: 0xd8 },
            _ => return None,
        })
    }
    fn wide(&self) -> bool {
        self.ch >= 4
    }
    /// Program an auto-initialising single transfer of `bytes` at `phys` and unmask the channel.
    fn program(&self, phys: u64, bytes: usize, d: Dir) {
        let n = self.ch & 3;
        outb(self.mask, 4 | n); // mask the channel
        outb(self.ff, 0);
        // single mode (0x40), auto-init (0x10), increment; memory -> device (read, 0x08) for playback, device -> memory (write, 0x04) for capture
        outb(self.mode, 0x50 | if d == Dir::Out { 0x08 } else { 0x04 } | n);
        outb(self.ff, 0);
        let (a, c) = if self.wide() { (((phys >> 1) & 0xffff) as u16, (bytes / 2 - 1) as u16) } else { ((phys & 0xffff) as u16, (bytes - 1) as u16) };
        outb(self.addr, a as u8);
        outb(self.addr, (a >> 8) as u8);
        outb(self.page, (phys >> 16) as u8);
        outb(self.count, c as u8);
        outb(self.count, (c >> 8) as u8);
        outb(self.mask, n); // unmask
    }
    fn mask_off(&self) {
        outb(self.mask, 4 | (self.ch & 3));
    }
    /// Units (bytes, or words for a 16-bit channel) still to transfer in the current pass, minus one.
    fn remaining(&self) -> Option<u32> {
        let rd = |s: &Chan| {
            outb(s.ff, 0);
            let lo = inb(s.count) as u32;
            let hi = inb(s.count) as u32;
            hi << 8 | lo
        };
        for _ in 0..8 {
            let (a, b) = (rd(self), rd(self));
            if a.abs_diff(b) < 0x40 {
                return Some(b);
            }
        }
        None
    }
}

#[derive(Clone, Copy)]
enum Def {
    /// Left and right registers, shift of the value, largest value.
    Vol(u8, u8, u8, u8),
    Source,
}

/// What the running (or prepared) stream looks like.
#[derive(Clone, Copy)]
struct Run {
    chan: Chan,
    /// 16-bit signed stereo (else 8-bit unsigned stereo).
    wide: bool,
    /// Bytes of one frame in the bounce buffer.
    dfb: usize,
    /// Frames the bounce buffer holds.
    bf: u64,
    /// DMA position (frames) at the last service.
    last: u64,
    /// Playback: frames of the ring copied into the bounce buffer so far.
    copied: u64,
    /// The DSP transfer command has been sent (a later `start` only resumes).
    started: bool,
}

pub struct Sb16 {
    base: u16,
    pub pcm: [Option<Pcm>; 2],
    /// Never dropped by itself: it may be a piece of the kernel image (`image`); `shutdown` frees it if it is not.
    bounce: core::mem::ManuallyDrop<Dma>,
    image: bool,
    freed: bool,
    /// Use the 8-bit channel even if a 16-bit one exists (`sb16.bits=8`, and the self-test).
    force8: bool,
    run: Option<(Dir, Run)>,
    dsp_major: u8,
    dsp_minor: u8,
    /// 8-bit and 16-bit DMA channels the card is set to (mixer register 0x81).
    dma8: Option<u8>,
    dma16: Option<u8>,
    pub ctls: Vec<Ctl>,
    defs: Vec<Def>,
    pub in_choices: Vec<(String, Vec<(u8, u8)>)>,
    pub in_sel: usize,
    pub volume: [(u8, u8); 2],
    dead: bool,
}

fn silence(wide: bool) -> u8 {
    if wide { 0 } else { 0x80 }
}

/// Should the driver look for a card?  `pci_audio`: a PCI audio device exists.
pub fn wanted(pci_audio: bool) -> bool {
    match ENABLE.load(Ordering::Relaxed) {
        0 => false,
        1 => true,
        _ => !pci_audio,
    }
}

impl Sb16 {
    // ----- DSP and mixer access --------------------------------------------------

    fn wr(&mut self, v: u8) -> bool {
        let mut d = Deadline::after_ms(5);
        loop {
            let s = inb(self.base + DSP_WRITE);
            if s == 0xff {
                self.dead = true; // nothing decodes the port any more
                return false;
            }
            if s & 0x80 == 0 {
                outb(self.base + DSP_WRITE, v);
                return true;
            }
            if d.expired() {
                return false;
            }
            core::hint::spin_loop();
        }
    }

    fn rd(&mut self) -> Option<u8> {
        let mut d = Deadline::after_ms(5);
        loop {
            if inb(self.base + DSP_RSTAT) & 0x80 != 0 {
                return Some(inb(self.base + DSP_READ));
            }
            if d.expired() {
                return None;
            }
            core::hint::spin_loop();
        }
    }

    fn mix_r(&self, reg: u8) -> u8 {
        outb(self.base + MIX_INDEX, reg);
        inb(self.base + MIX_DATA)
    }

    fn mix_w(&self, reg: u8, v: u8) {
        outb(self.base + MIX_INDEX, reg);
        outb(self.base + MIX_DATA, v);
    }

    // ----- bring-up --------------------------------------------------------------

    /// Find a card; `Err(ENODEV)` if there is none.
    pub fn probe() -> Result<Sb16, Errno> {
        for &base in PORTS.iter() {
            if !dsp_reset(base) {
                continue;
            }
            match Self::bring_up(base) {
                Ok(s) => return Ok(s),
                Err(e) => println!("sb16: DSP at {:#x} found but unusable (errno {})", base, e.0),
            }
        }
        Err(ENODEV)
    }

    fn bring_up(base: u16) -> Result<Sb16, Errno> {
        let mut s = Self::create(base)?;
        match s.init_card() {
            Ok(()) => Ok(s),
            Err(e) => {
                s.shutdown();
                Err(e)
            }
        }
    }

    fn create(base: u16) -> Result<Sb16, Errno> {
        let (bounce, image) = Dma::take_isa()?;
        let mut s = Sb16 {
            base,
            pcm: [None, None],
            bounce: core::mem::ManuallyDrop::new(bounce),
            image,
            freed: false,
            force8: FORCE_BITS.load(Ordering::Relaxed) == 8,
            run: None,
            dsp_major: 0,
            dsp_minor: 0,
            dma8: None,
            dma16: None,
            ctls: Vec::new(),
            defs: Vec::new(),
            in_choices: SOURCES.iter().map(|n| (String::from(*n), Vec::new())).collect(),
            in_sel: 0,
            volume: [(100, 100), (100, 100)],
            dead: false,
        };
        Ok(s)
    }

    fn init_card(&mut self) -> Result<(), Errno> {
        let s = &mut *self;
        s.wr(0xe1); // DSP version
        let (Some(maj), Some(min)) = (s.rd(), s.rd()) else { return Err(ENODEV) };
        s.dsp_major = maj;
        s.dsp_minor = min;
        if maj < 4 {
            println!("sb16: DSP {}.{:02} at {:#x} is not a Sound Blaster 16 (no 16-bit mode)", maj, min, self.base);
            return Err(ENODEV);
        }
        // Channels the card is configured for.
        let sel = s.mix_r(M_DMA_SEL);
        s.dma8 = [1u8, 3, 0].into_iter().find(|c| sel & (1 << c) != 0);
        s.dma16 = [5u8, 6, 7].into_iter().find(|c| sel & (1 << c) != 0);
        if sel == 0 || sel == 0xff {
            // The register is not implemented: the factory defaults.
            s.dma8 = Some(1);
            s.dma16 = Some(5);
        }
        if s.dma8.is_none() && s.dma16.is_none() {
            return Err(ENODEV);
        }
        // Mixer: reset to defaults, then master and PCM at full level, microphone as the record source.
        s.mix_w(0x00, 0);
        for r in [M_MASTER_L, M_MASTER_R, M_VOC_L, M_VOC_R] {
            s.mix_w(r, 31 << 3);
        }
        s.mix_w(M_IN_GAIN_L, 0);
        s.mix_w(M_IN_GAIN_R, 0);
        s.mix_w(M_SRC_L, 0x01);
        s.mix_w(M_SRC_R, 0x01);
        s.wr(0xd1); // speaker on
        if s.dead {
            return Err(EIO);
        }
        for d in [Dir::Out, Dir::In] {
            s.pcm[d as usize] = Some(Pcm::new(d, 0, 0, 0)?);
        }
        s.build_controls();
        println!(
            "sb16: Sound Blaster 16 DSP {}.{:02} at {:#x}, DMA {} / {}, {}, playback yes, capture yes (half duplex, polled)",
            maj,
            min,
            s.base,
            s.dma8.map_or(String::from("-"), |c| alloc::format!("{}", c)),
            s.dma16.map_or(String::from("-"), |c| alloc::format!("{}", c)),
            if s.use_wide() { "16-bit mode" } else { "8-bit mode" }
        );
        Ok(())
    }

    fn use_wide(&self) -> bool {
        self.dma16.is_some() && !self.force8
    }

    fn build_controls(&mut self) {
        let list: [(&str, CtlKind, u8, Def); 4] = [
            ("Master Playback Volume", CtlKind::Vol, 31, Def::Vol(M_MASTER_L, M_MASTER_R, 3, 31)),
            ("PCM Playback Volume", CtlKind::Vol, 31, Def::Vol(M_VOC_L, M_VOC_R, 3, 31)),
            ("Capture Volume", CtlKind::Vol, 3, Def::Vol(M_IN_GAIN_L, M_IN_GAIN_R, 6, 3)),
            ("Capture Source", CtlKind::Source, 2, Def::Source),
        ];
        for (name, kind, steps, def) in list {
            self.ctls.push(Ctl::simple(name, kind, steps));
            self.defs.push(def);
        }
    }

    // ----- capabilities ----------------------------------------------------------

    pub fn has(&self, d: Dir) -> bool {
        self.pcm[d as usize].is_some()
    }

    pub fn rate_supported(&self, d: Dir, rate: u32) -> bool {
        self.has(d) && (MIN_RATE..=MAX_RATE).contains(&rate)
    }

    pub fn nearest_rate(&self, d: Dir, rate: u32) -> Option<u32> {
        self.has(d).then(|| rate.clamp(MIN_RATE, MAX_RATE))
    }

    pub fn formats(&self, d: Dir) -> u32 {
        if self.has(d) { 1 } else { 0 }
    }

    pub fn max_channels(&self, d: Dir) -> u8 {
        if self.has(d) { 2 } else { 0 }
    }

    pub fn is_dead(&self) -> bool {
        self.dead
    }

    pub fn dsp_version(&self) -> (u8, u8) {
        (self.dsp_major, self.dsp_minor)
    }

    // ----- volume (OSS mixer) ----------------------------------------------------

    pub fn has_volume(&self, _d: Dir) -> bool {
        true
    }

    fn vol_def(d: Dir) -> (u8, u8, u8, u8) {
        if d == Dir::Out { (M_MASTER_L, M_MASTER_R, 3, 31) } else { (M_IN_GAIN_L, M_IN_GAIN_R, 6, 3) }
    }

    pub fn get_volume(&mut self, d: Dir) -> (u8, u8) {
        let cached = self.volume[d as usize];
        let (l, r, sh, max) = Self::vol_def(d);
        let (gl, gr) = ((self.mix_r(l) >> sh) as u32 & max as u32, (self.mix_r(r) >> sh) as u32 & max as u32);
        let max = max as u32;
        let conv = |gain: u32, c: u8| {
            if gain == (c as u32 * max + 50) / 100 { c } else { ((gain * 100 + max / 2) / max).min(100) as u8 }
        };
        (conv(gl, cached.0), conv(gr, cached.1))
    }

    pub fn set_volume(&mut self, d: Dir, left: u8, right: u8) {
        let (left, right) = (left.min(100), right.min(100));
        self.volume[d as usize] = (left, right);
        let (l, r, sh, max) = Self::vol_def(d);
        let g = |pct: u8| ((pct as u32 * max as u32 + 50) / 100) as u8;
        self.mix_w(l, g(left) << sh);
        self.mix_w(r, g(right) << sh);
        if d == Dir::Out {
            // The PCM (voice) level follows, so that the OSS "volume" is the loudness of /dev/dsp.
            self.mix_w(M_VOC_L, g(left) << sh);
            self.mix_w(M_VOC_R, g(right) << sh);
        }
    }

    // ----- mixer controls (ALSA) -------------------------------------------------

    pub fn ctl_get(&mut self, i: usize) -> Option<[i64; 2]> {
        Some(match *self.defs.get(i)? {
            Def::Vol(l, r, sh, max) => [((self.mix_r(l) >> sh) & max) as i64, ((self.mix_r(r) >> sh) & max) as i64],
            Def::Source => {
                let v = self.mix_r(M_SRC_L);
                self.in_sel = if v & 0x01 != 0 { 0 } else if v & 0x04 != 0 { 1 } else if v & 0x10 != 0 { 2 } else { 0 };
                [self.in_sel as i64, 0]
            }
        })
    }

    pub fn ctl_set(&mut self, i: usize, v: [i64; 2]) -> Result<bool, Errno> {
        let def = *self.defs.get(i).ok_or(ENOENT)?;
        let old = self.ctl_get(i).ok_or(EIO)?;
        match def {
            Def::Vol(l, r, sh, max) => {
                if v.iter().any(|&x| x < 0 || x > max as i64) {
                    return Err(EINVAL);
                }
                self.mix_w(l, (v[0] as u8) << sh);
                self.mix_w(r, (v[1] as u8) << sh);
            }
            Def::Source => {
                if v[0] < 0 || v[0] >= SOURCES.len() as i64 {
                    return Err(EINVAL);
                }
                // left register: mic bit 0, CD left bit 2, line left bit 4; right: mic bit 0, CD right bit 1, line right bit 3
                let (sl, sr) = [(0x01, 0x01), (0x04, 0x02), (0x10, 0x08)][v[0] as usize];
                self.mix_w(M_SRC_L, sl);
                self.mix_w(M_SRC_R, sr);
            }
        }
        Ok(self.ctl_get(i) != Some(old))
    }

    /// dB scale for TLV: (minimum, step) in 1/100 dB.
    pub fn ctl_db(&self, i: usize) -> Option<(i32, i32, bool)> {
        match i {
            0 | 1 => Some((-31 * 200, 200, true)), // 2 dB steps
            2 => Some((0, 600, true)),             // 6 dB steps up to +18 dB
            _ => None,
        }
    }

    // ----- streams ---------------------------------------------------------------

    /// Reset the DSP and program a stream; stopped and empty afterwards.
    pub fn prepare(&mut self, d: Dir, rate: u32, chans: u8, wide: bool, ring_frames: u64) -> Result<(), Errno> {
        if self.dead {
            return Err(EIO);
        }
        if wide || chans != 2 || !self.rate_supported(d, rate) {
            return Err(EINVAL);
        }
        if let Some((od, _)) = self.run {
            if od != d && self.pcm[od as usize].as_ref().is_some_and(|p| p.running) {
                return Err(EBUSY); // half duplex
            }
        }
        // Stop whatever the DSP was doing, and start from a clean DSP.
        self.halt_hw();
        if !dsp_reset(self.base) {
            self.dead = inb(self.base + DSP_RSTAT) == 0xff;
            return Err(EIO);
        }
        self.wr(0xd1);
        let rate_cmd = if d == Dir::Out { 0x41 } else { 0x42 };
        let ok = self.wr(rate_cmd) && self.wr((rate >> 8) as u8) && self.wr(rate as u8);
        if !ok {
            return Err(EIO);
        }
        let wide_hw = self.use_wide();
        let chan = Chan::new(if wide_hw { self.dma16.unwrap_or(5) } else { self.dma8.unwrap_or(1) }).ok_or(EINVAL)?;
        let dfb = if wide_hw { 4 } else { 2 };
        let ring_frames = ring_frames.clamp(32, (MAX_RING_BYTES / 4) as u64);
        let pcm = self.pcm[d as usize].as_mut().ok_or(ENODEV)?;
        pcm.reset_sw(rate, ring_frames, 4);
        let fill = [silence(wide_hw); 1024];
        for off in (0..BOUNCE_BYTES).step_by(fill.len()) {
            self.bounce.write(off, &fill);
        }
        chan.program(self.bounce.phys(), BOUNCE_BYTES, d);
        self.run = Some((d, Run { chan, wide: wide_hw, dfb, bf: (BOUNCE_BYTES / dfb) as u64, last: 0, copied: 0, started: false }));
        Ok(())
    }

    /// Stop the DSP transfer and mask the DMA channel (the stream state is left as it is).
    fn halt_hw(&mut self) {
        if let Some((_, r)) = self.run.take() {
            r.chan.mask_off();
        }
    }

    pub fn start(&mut self, d: Dir) {
        let Some((rd, mut r)) = self.run else { return };
        if self.dead || rd != d {
            return;
        }
        if self.pcm[d as usize].as_ref().is_none_or(|p| p.running) {
            return;
        }
        if d == Dir::Out {
            self.fill(&mut r);
        }
        if !r.started {
            // auto-init, FIFO on: 0xb6 / 0xbe (16-bit), 0xc6 / 0xce (8-bit); mode: bit 5 stereo, bit 4 signed;
            // block = half of the buffer (in samples, both channels counted), minus one
            let cmd = if r.wide { 0xb0 } else { 0xc0 } | 0x06 | if d == Dir::In { 0x08 } else { 0 };
            let mode = if r.wide { 0x30 } else { 0x20 };
            let samples = (BOUNCE_BYTES / 2 / if r.wide { 2 } else { 1 }) as u16 - 1;
            let _ = self.wr(cmd) && self.wr(mode) && self.wr(samples as u8) && self.wr((samples >> 8) as u8);
            r.started = true;
        } else {
            let _ = self.wr(if r.wide { 0xd6 } else { 0xd4 }); // continue
        }
        self.run = Some((d, r));
        if let Some(p) = self.pcm[d as usize].as_mut() {
            p.running = true;
        }
    }

    /// Pause the transfer (the position is kept: `start` continues from there).
    pub fn stop(&mut self, d: Dir) {
        if !self.pcm[d as usize].as_ref().is_some_and(|p| p.running) {
            return;
        }
        self.service(d);
        if let Some((_, r)) = self.run {
            let _ = self.wr(if r.wide { 0xd5 } else { 0xd0 });
        }
        if let Some(p) = self.pcm[d as usize].as_mut() {
            p.running = false;
        }
    }

    /// DMA position within the bounce buffer, in frames.
    fn dma_frames(&mut self, r: &Run) -> Option<u64> {
        let units = (BOUNCE_BYTES / if r.chan.wide() { 2 } else { 1 }) as u32;
        let rem = r.chan.remaining()?;
        if rem >= units {
            if inb(self.base + DSP_RSTAT) == 0xff {
                self.dead = true;
            }
            return None; // not a position inside our buffer
        }
        let bytes = (units - 1 - rem) as u64 * if r.chan.wide() { 2 } else { 1 };
        Some(bytes / r.dfb as u64)
    }

    fn ack(&self) {
        let st = self.mix_r(M_IRQ_STATUS);
        if st == 0xff {
            return;
        }
        if st & 1 != 0 {
            inb(self.base + DSP_RSTAT);
        }
        if st & 2 != 0 {
            inb(self.base + DSP_ACK16);
        }
    }

    /// Copy ring frames that are due into the bounce buffer (playback).
    fn fill(&mut self, r: &mut Run) {
        let Some(pcm) = self.pcm[Dir::Out as usize].as_mut() else { return };
        let played = pcm.moved();
        r.copied = r.copied.max(played);
        let end = pcm.head.min(played + r.bf - r.bf / 16);
        let rf = pcm.ring_frames;
        let mut tmp = [0u8; 512];
        let mut out = [0u8; 512];
        while r.copied < end {
            let (rs, bs) = (r.copied % rf, r.copied % r.bf);
            let n = (end - r.copied).min(rf - rs).min(r.bf - bs).min(128);
            let (nb, no) = (n as usize * 4, n as usize * r.dfb);
            pcm.ring.read(rs as usize * 4, &mut tmp[..nb]);
            if r.wide {
                out[..nb].copy_from_slice(&tmp[..nb]);
            } else {
                for i in 0..n as usize * 2 {
                    let s = i16::from_le_bytes([tmp[i * 2], tmp[i * 2 + 1]]);
                    out[i] = ((s >> 8) as i8 as u8) ^ 0x80;
                }
            }
            self.bounce.write(bs as usize * r.dfb, &out[..no]);
            r.copied += n;
        }
    }

    /// Account for what the DMA did since the last call; refill (playback) or drain (capture).
    pub fn service(&mut self, d: Dir) {
        let i = d as usize;
        if self.dead || !self.pcm[i].as_ref().is_some_and(|p| p.running) {
            return;
        }
        let Some((rd, r)) = self.run else { return };
        if rd != d {
            return;
        }
        self.ack();
        let Some(pos) = self.dma_frames(&r) else { return };
        self.service_at(d, pos);
    }

    /// `service` for a DMA position of `pos` frames into the bounce buffer.
    fn service_at(&mut self, d: Dir, pos: u64) {
        let i = d as usize;
        let Some((rd, mut r)) = self.run else { return };
        if rd != d {
            return;
        }
        let delta = (pos + r.bf - r.last) % r.bf;
        let slot0 = r.last;
        r.last = pos;
        if delta > 0 {
            let pcm = self.pcm[i].as_mut().unwrap();
            if d == Dir::Out {
                // Played: silence its bounce slots so that the loop never plays it again, and tell the ring.
                let sil = [silence(r.wide); 512];
                let mut left = delta;
                let mut f = slot0;
                while left > 0 {
                    let n = left.min(r.bf - f).min(512 / r.dfb as u64);
                    self.bounce.write(f as usize * r.dfb, &sil[..n as usize * r.dfb]);
                    f = (f + n) % r.bf;
                    left -= n;
                }
                advance_by(pcm, delta * 4);
            } else {
                // Recorded: convert into the ring, then expose it.
                let rf = pcm.ring_frames;
                let mut f = pcm.moved();
                let mut slot = slot0;
                let mut left = delta;
                let (mut raw, mut out) = ([0u8; 512], [0u8; 512]);
                while left > 0 {
                    let n = left.min(r.bf - slot).min(rf - f % rf).min(128);
                    let (nr, no) = (n as usize * r.dfb, n as usize * 4);
                    self.bounce.read(slot as usize * r.dfb, &mut raw[..nr]);
                    if r.wide {
                        out[..no].copy_from_slice(&raw[..no]);
                    } else {
                        for k in 0..n as usize * 2 {
                            let s = ((raw[k] ^ 0x80) as i8 as i16) << 8;
                            out[k * 2..k * 2 + 2].copy_from_slice(&s.to_le_bytes());
                        }
                    }
                    pcm.ring.write((f % rf) as usize * 4, &out[..no]);
                    slot = (slot + n) % r.bf;
                    f += n;
                    left -= n;
                }
                advance_by(pcm, delta * 4);
            }
        }
        if d == Dir::Out {
            self.fill(&mut r);
        }
        self.run = Some((d, r));
    }

    // ----- self-test (`sb16.selftest=1`) -------------------------------------------------
    //
    // QEMU's Sound Blaster 16 cannot record, so the capture path never sees data from the card there.  This feeds
    // the stream code synthetic DMA positions and checks what the bounce buffer / ring conversion and accounting do.

    pub fn selftest(&mut self) {
        let (mut ok, mut bad) = (0u32, 0u32);
        let saved = self.force8;
        let mut check = |c: bool, what: &str| {
            if c {
                ok += 1;
            } else {
                bad += 1;
                println!("sb16-selftest: FAIL {}", what);
            }
        };
        for wide in [true, false] {
            if wide && self.dma16.is_none() {
                continue;
            }
            self.force8 = !wide;
            let name = if wide { "16-bit" } else { "8-bit" };
            // sample value of frame `k` for the channel `c` as the card would store it in the bounce buffer
            let raw = |k: u64, c: u64| -> u16 { if wide { (k * 37 + c * 1000 + 5) as u16 } else { ((k * 5 + c * 77 + 3) & 0xff) as u16 } };
            // ... and as the ring holds it (16-bit signed)
            let ring_val = |k: u64, c: u64| -> i16 { if wide { raw(k, c) as i16 } else { (((raw(k, c) as i32) - 128) << 8) as i16 } };

            // capture: the card stores frames, the driver converts them into the ring
            check(self.prepare(Dir::In, 22050, 2, false, 4096).is_ok(), &alloc::format!("{}: prepare capture", name));
            let Some((_, r)) = self.run else { check(false, "run state"); continue };
            let bf = r.bf;
            for k in 0..bf {
                let mut b = [0u8; 4];
                for c in 0..2u64 {
                    let v = raw(k, c);
                    if wide {
                        b[c as usize * 2..c as usize * 2 + 2].copy_from_slice(&v.to_le_bytes());
                    } else {
                        b[c as usize] = v as u8;
                    }
                }
                self.bounce.write(k as usize * r.dfb, &b[..r.dfb]);
            }
            self.pcm[1].as_mut().unwrap().running = true;
            let mut abs = 0u64; // frames expected so far
            let mut good = true;
            let mut got = alloc::vec![0u8; 4 * 6000];
            // positions: forward, near the end, around the wrap, a jump of more than the ring (4096 frames) between reads
            for pos in [700u64, 3000, 7000, bf - 5, 100, 4500, 1200] {
                self.service_at(Dir::In, pos);
                let want = (pos + bf - (abs % bf)) % bf;
                let pcm = self.pcm[1].as_mut().unwrap();
                let avail = pcm.available();
                good &= avail == want.min(pcm.ring_frames);
                let n = pcm.pull(&mut got[..]) as u64;
                // the last `n` frames of the span are the ones that must be there
                for j in 0..n {
                    let g = abs + want - n + j;
                    for c in 0..2u64 {
                        let o = (j * 4 + c * 2) as usize;
                        good &= i16::from_le_bytes([got[o], got[o + 1]]) == ring_val(g % bf, c);
                    }
                }
                abs += want;
            }
            check(good, &alloc::format!("{}: capture conversion, ring wrap, DMA wrap", name));
            check(self.pcm[1].as_ref().unwrap().moved() == abs, &alloc::format!("{}: capture moved {} frames", name, abs));
            self.pcm[1].as_mut().unwrap().running = false;

            // playback: ring frames are copied into the bounce buffer ahead of the DMA position, played slots go silent
            check(self.prepare(Dir::Out, 22050, 2, false, 4096).is_ok(), &alloc::format!("{}: prepare playback", name));
            let mut data = alloc::vec![0u8; 4 * 3000];
            for k in 0..3000u64 {
                for c in 0..2u64 {
                    let o = (k * 4 + c * 2) as usize;
                    data[o..o + 2].copy_from_slice(&((k * 13 + c * 5000 + 9) as i16).to_le_bytes());
                }
            }
            self.pcm[0].as_mut().unwrap().push(&data);
            self.pcm[0].as_mut().unwrap().running = true;
            let Some((_, mut r)) = self.run else { check(false, "run state"); continue };
            self.fill(&mut r);
            self.run = Some((Dir::Out, r));
            let expect = |k: u64, c: u64| -> u16 {
                let v = (k * 13 + c * 5000 + 9) as i16;
                if wide { v as u16 } else { ((v >> 8) as i8 as u8 ^ 0x80) as u16 }
            };
            let mut good = true;
            for k in 0..3000u64 {
                let mut b = [0u8; 4];
                self.bounce.read(k as usize * r.dfb, &mut b[..r.dfb]);
                for c in 0..2usize {
                    let v = if wide { u16::from_le_bytes([b[c * 2], b[c * 2 + 1]]) } else { b[c] as u16 };
                    good &= v == expect(k, c as u64);
                }
            }
            // nothing beyond the data that was written
            let mut b = [0xaau8; 4];
            self.bounce.read(3000 * r.dfb, &mut b[..r.dfb]);
            good &= b[..r.dfb].iter().all(|&x| x == silence(wide));
            check(good, &alloc::format!("{}: playback copy into the bounce buffer", name));
            self.service_at(Dir::Out, 2000);
            let mut good = self.pcm[0].as_ref().unwrap().moved() == 2000;
            for k in [0u64, 1000, 1999] {
                self.bounce.read(k as usize * r.dfb, &mut b[..r.dfb]);
                good &= b[..r.dfb].iter().all(|&x| x == silence(wide));
            }
            self.bounce.read(2500 * r.dfb, &mut b[..r.dfb]);
            let mut want = [0u8; 4];
            for c in 0..2usize {
                let v = expect(2500, c as u64);
                if wide { want[c * 2..c * 2 + 2].copy_from_slice(&v.to_le_bytes()) } else { want[c] = v as u8 }
            }
            good &= b[..r.dfb] == want[..r.dfb];
            check(good, &alloc::format!("{}: played slots turn silent, queued ones stay", name));
            self.pcm[0].as_mut().unwrap().running = false;
            self.halt_hw();
        }
        self.force8 = saved;
        println!("sb16-selftest: {} ok, {} FAIL", ok, bad);
    }

    pub fn forget(&mut self, d: Dir) {
        let wide = self.run.map(|(_, r)| r.wide);
        if let Some(p) = self.pcm[d as usize].as_mut() {
            p.head = p.moved();
        }
        if d == Dir::Out {
            if let Some((_, r)) = self.run.as_mut() {
                // Whatever was queued in the bounce buffer must not be played.
                let fill = [silence(wide.unwrap_or(true)); 1024];
                for off in (0..BOUNCE_BYTES).step_by(fill.len()) {
                    self.bounce.write(off, &fill);
                }
                r.copied = self.pcm[0].as_ref().map_or(0, |p| p.moved());
            }
        }
    }

    /// Reset the DSP, mask the channel and give up the DMA memory.
    pub fn shutdown(&mut self) {
        if !self.dead {
            self.halt_hw();
            let _ = dsp_reset(self.base);
        }
        for c in [1u8, 5] {
            if let Some(ch) = Chan::new(c) {
                ch.mask_off();
            }
        }
        self.pcm = [None, None];
        if !self.freed {
            self.freed = true;
            if self.image {
                crate::mm::phys::give_back_image_dma();
            } else {
                // Safety: the DSP is reset and the channel masked, so nothing touches the buffer any more; `freed` makes this happen once.
                unsafe { core::mem::ManuallyDrop::drop(&mut self.bounce) }
            }
        }
    }
}

/// Move the ring's accounting forward by `bytes`, in steps `Pcm::advance` can place unambiguously.
fn advance_by(pcm: &mut Pcm, mut bytes: u64) {
    let ring = pcm.ring_frames * pcm.fb as u64;
    let step = (ring / 2 / pcm.fb as u64 * pcm.fb as u64).max(pcm.fb as u64);
    while bytes > 0 {
        let s = bytes.min(step);
        pcm.advance(((pcm.last_lpib as u64 + s) % ring) as u32);
        bytes -= s;
    }
}

/// Is there any PCI audio device (HD Audio, AC'97, ...)?
pub fn pci_audio_present() -> bool {
    pci::devices().iter().any(|d| d.class == 4 && (d.subclass == 1 || d.subclass == 3))
}
