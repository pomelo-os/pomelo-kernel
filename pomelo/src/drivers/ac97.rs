// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Intel ICH AC'97 audio: the controller (82801AA and its relatives, the audio device VirtualBox
//! emulates by default) and the AC'97 codec behind it.
//!
//! Two I/O windows: the Native Audio Mixer (the codec's 16-bit registers) and the Native Audio Bus
//! Master (DMA engines, global control and status).  A DMA engine walks a buffer descriptor list of
//! up to 32 entries (address, length in 16-bit samples); its progress is "current index value" plus
//! "samples left in the current buffer".  The "last valid index" tells it where to stop: the driver
//! keeps it one behind the current index, so the list is a ring that never runs out.
//!
//! Like every driver here this one is polled; no interrupt is enabled.  The codec and the controller
//! are untrusted: every wait has a time-out, positions read back are range checked, and a controller
//! that stops answering (all ones) marks the device dead instead of hanging the kernel.
//!
//! The software side of a stream (ring accounting, `push`/`pull`) is `hda::Pcm`, so `audio.rs` treats
//! both controllers alike.  The hardware streams are 16-bit stereo, and the codec's rate is 48 kHz
//! unless it offers variable rate audio (VRA); without it `audio.rs` resamples on playback.

use super::hda::{Ctl, CtlKind, Dir, Pcm, FRAME, MAX_RING_BYTES};
use super::{pci, Deadline};
use crate::errno::*;
use alloc::string::String;
use alloc::vec::Vec;
use core::arch::asm;
use core::sync::atomic::{AtomicBool, Ordering};

/// PCI device IDs of the Intel AC'97 audio controllers this driver knows (vendor 8086).
const IDS: [(u16, &str); 11] = [
    (0x2415, "82801AA ICH"),
    (0x2425, "82801AB ICH0"),
    (0x2445, "82801BA ICH2"),
    (0x2485, "82801CA ICH3"),
    (0x24c5, "82801DB ICH4"),
    (0x24d5, "82801EB ICH5"),
    (0x25a6, "6300ESB"),
    (0x266e, "82801FB ICH6"),
    (0x2698, "631xESB"),
    (0x27de, "82801G ICH7"),
    (0x7195, "82440MX"),
];

// Native Audio Bus Master registers.
const PI: u16 = 0x00; // PCM in
const PO: u16 = 0x10; // PCM out
const BDBAR: u16 = 0x00;
const CIV: u16 = 0x04;
const LVI: u16 = 0x05;
const SR: u16 = 0x06;
const PICB: u16 = 0x08;
const CR: u16 = 0x0b;
const GLOB_CNT: u16 = 0x2c;
const GLOB_STA: u16 = 0x30;

const CR_RUN: u8 = 0x01;
const CR_RESET: u8 = 0x02;
const SR_DCH: u16 = 0x01;
const CNT_COLD: u32 = 0x02;
const CNT_WARM: u32 = 0x04;
const CNT_ACLINK_OFF: u32 = 0x08;
const CNT_CHAN_MASK: u32 = 0x0030_0000;
const STA_PCR: u32 = 0x100; // primary codec ready
const STA_RCS: u32 = 0x8000; // read completion status: a codec read timed out
const STA_CLEAR: u32 = STA_RCS | 0x80 | 0x40 | 0x20; // write-one-to-clear bits we touch
const SEMA: u16 = 0x34; // codec access semaphore

// Codec registers (Native Audio Mixer).
const A_RESET: u16 = 0x00;
const A_MASTER: u16 = 0x02;
const A_PCM: u16 = 0x18;
const A_REC_SEL: u16 = 0x1a;
const A_REC_GAIN: u16 = 0x1c;
const A_POWER: u16 = 0x26;
const A_EXT_ID: u16 = 0x28;
const A_EXT_CTL: u16 = 0x2a;
const A_DAC_RATE: u16 = 0x2c;
const A_ADC_RATE: u16 = 0x32;
const A_VENDOR1: u16 = 0x7c;
const A_VENDOR2: u16 = 0x7e;

/// Largest buffer descriptor list.
const MAX_ENTRIES: usize = 32;
/// Rates a codec with variable rate audio is asked for (48 kHz is the fixed rate of the others).
const STD_RATES: [u32; 7] = [8000, 11025, 16000, 22050, 32000, 44100, 48000];

/// Test aids from the kernel command line: `ac97.novra=1` pretends the codec has no variable rate
/// audio (the usual case of a plain AC'97 codec), `ac97.noready=1` pretends the codec never becomes ready.
static FORCE_NO_VRA: AtomicBool = AtomicBool::new(false);
static FORCE_NO_READY: AtomicBool = AtomicBool::new(false);

pub fn boot_args(cmdline: &str) {
    for word in cmdline.split_ascii_whitespace() {
        match word {
            "ac97.novra=1" => FORCE_NO_VRA.store(true, Ordering::Relaxed),
            "ac97.noready=1" => FORCE_NO_READY.store(true, Ordering::Relaxed),
            _ => {}
        }
    }
}

// ---------------------------------------------------------------------------
// Port I/O windows
// ---------------------------------------------------------------------------

struct Io {
    base: u16,
    len: u16,
}

impl Io {
    /// The port of a register: the access has to lie inside the BAR and be aligned.
    fn at(&self, off: u16, size: u16) -> u16 {
        assert!(off.checked_add(size).is_some_and(|e| e <= self.len) && off % size == 0, "ac97: register access out of range");
        self.base + off
    }
    // Safety for all accessors: `at` proved the port lies inside the I/O BAR of the controller we own.
    fn r8(&self, off: u16) -> u8 {
        let p = self.at(off, 1);
        let v: u8;
        unsafe { asm!("in al, dx", in("dx") p, out("al") v, options(nomem, nostack, preserves_flags)) }
        v
    }
    fn r16(&self, off: u16) -> u16 {
        let p = self.at(off, 2);
        let v: u16;
        unsafe { asm!("in ax, dx", in("dx") p, out("ax") v, options(nomem, nostack, preserves_flags)) }
        v
    }
    fn r32(&self, off: u16) -> u32 {
        let p = self.at(off, 4);
        let v: u32;
        unsafe { asm!("in eax, dx", in("dx") p, out("eax") v, options(nomem, nostack, preserves_flags)) }
        v
    }
    fn w8(&self, off: u16, v: u8) {
        let p = self.at(off, 1);
        unsafe { asm!("out dx, al", in("dx") p, in("al") v, options(nomem, nostack, preserves_flags)) }
    }
    fn w16(&self, off: u16, v: u16) {
        let p = self.at(off, 2);
        unsafe { asm!("out dx, ax", in("dx") p, in("ax") v, options(nomem, nostack, preserves_flags)) }
    }
    fn w32(&self, off: u16, v: u32) {
        let p = self.at(off, 4);
        unsafe { asm!("out dx, eax", in("dx") p, in("eax") v, options(nomem, nostack, preserves_flags)) }
    }

    /// Poll `done` for at most `ms` milliseconds.
    fn wait(&self, ms: u64, mut done: impl FnMut(&Io) -> bool) -> bool {
        let mut d = Deadline::after_ms(ms);
        loop {
            if done(self) {
                return true;
            }
            if d.expired() {
                return false;
            }
            core::hint::spin_loop();
        }
    }
}

// ---------------------------------------------------------------------------
// Controls
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
enum Def {
    /// Volume register with 5-bit attenuations (master, PCM): raw value = 31 - attenuation.
    Atten(u16),
    /// Record gain, 4 bits per channel.
    Gain(u16),
    /// Mute bit (bit 15) of a register.
    Mute(u16),
    /// Record source select.
    Source,
}

const REC_SOURCES: [&str; 8] = ["Mic", "CD", "Video", "Aux", "Line", "Stereo Mix", "Mono Mix", "Phone"];

/// Layout of the descriptor list of one stream.
#[derive(Clone, Copy, Default)]
struct Layout {
    entries: usize,
    /// Bytes of every entry but the last.
    each: usize,
    /// Bytes of the last one.
    last: usize,
    /// The last-valid-index we programmed.
    lvi: u8,
}

impl Layout {
    fn start(&self, i: usize) -> usize {
        i * self.each
    }
    fn len(&self, i: usize) -> usize {
        if i + 1 == self.entries { self.last } else { self.each }
    }
}

pub struct Ac97 {
    nam: Io,
    nabm: Io,
    pci: pci::Device,
    chip: &'static str,
    pub pcm: [Option<Pcm>; 2],
    layout: [Layout; 2],
    vra: bool,
    /// Codec rate registers currently programmed (0 = not yet).
    rate_set: [u32; 2],
    pub codec_vendor: u32,
    pub ctls: Vec<Ctl>,
    defs: Vec<Def>,
    pub in_choices: Vec<(String, Vec<(u8, u8)>)>,
    pub in_sel: usize,
    pub volume: [(u8, u8); 2],
    dead: bool,
}

fn engine(d: Dir) -> u16 {
    if d == Dir::Out { PO } else { PI }
}

impl Ac97 {
    // ----- codec access ----------------------------------------------------------

    /// Wait for the codec access semaphore; false if it stays busy (the access is then skipped).
    fn sema(&self) -> bool {
        self.nabm.wait(2, |n| n.r8(SEMA) & 1 == 0)
    }

    fn cread(&mut self, reg: u16) -> Option<u16> {
        if self.dead || !self.sema() {
            return None;
        }
        let v = self.nam.r16(reg);
        let sta = self.nabm.r32(GLOB_STA);
        if sta == 0xffff_ffff {
            self.dead = true;
            return None;
        }
        if sta & STA_RCS != 0 {
            self.nabm.w32(GLOB_STA, STA_RCS); // the codec did not answer: clear the flag, no value
            return None;
        }
        Some(v)
    }

    fn cwrite(&mut self, reg: u16, v: u16) {
        if self.dead || !self.sema() {
            return;
        }
        self.nam.w16(reg, v);
    }

    // ----- bring-up --------------------------------------------------------------

    /// Find and start a controller; `Err` if there is none or no codec answers.
    pub fn probe() -> Result<Ac97, Errno> {
        let cands: Vec<pci::Device> = pci::devices().into_iter().filter(|d| d.vendor == 0x8086 && IDS.iter().any(|i| i.0 == d.device)).collect();
        let mut last = ENODEV;
        for dev in cands {
            match Self::probe_dev(dev) {
                Ok(a) => return Ok(a),
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    fn probe_dev(dev: pci::Device) -> Result<Ac97, Errno> {
        let chip = IDS.iter().find(|i| i.0 == dev.device).map_or("AC'97", |i| i.1);
        let (Some(pci::Bar::Io { port: p0, size: s0 }), Some(pci::Bar::Io { port: p1, size: s1 })) = (dev.bar(0), dev.bar(1)) else { return Err(ENODEV) };
        // The registers used reach 0x7e in the mixer window and 0x38 in the bus master window.
        if s0 < 0x80 || s1 < 0x40 || p0 > 0xff80 || p1 > 0xffc0 {
            return Err(ENODEV);
        }
        dev.enable(false, true, true);
        let nam = Io { base: p0 as u16, len: s0.min(0x100) as u16 };
        let nabm = Io { base: p1 as u16, len: s1.min(0x100) as u16 };
        if nabm.r32(GLOB_STA) == 0xffff_ffff {
            dev.set_command(0, pci::CMD_BUS_MASTER | pci::CMD_IO);
            return Err(ENODEV); // nothing decodes the window
        }
        let mut a = Ac97 {
            nam,
            nabm,
            pci: dev,
            chip,
            pcm: [None, None],
            layout: [Layout::default(); 2],
            vra: false,
            rate_set: [0; 2],
            codec_vendor: 0,
            ctls: Vec::new(),
            defs: Vec::new(),
            in_choices: REC_SOURCES.iter().map(|n| (String::from(*n), Vec::new())).collect(),
            in_sel: 0,
            volume: [(100, 100), (100, 100)],
            dead: false,
        };
        match a.bring_up() {
            Ok(()) => Ok(a),
            Err(e) => {
                a.shutdown();
                Err(e)
            }
        }
    }

    fn bring_up(&mut self) -> Result<(), Errno> {
        // Quiesce the engines first: a previous owner (firmware, a kernel before a kexec) may have left them running.
        for d in [Dir::Out, Dir::In] {
            self.reset_engine(d)?;
        }
        // Link reset: cold reset, then (if the codec does not show up) a warm one.
        let sta = self.nabm.r32(GLOB_STA);
        self.nabm.w32(GLOB_STA, sta & STA_CLEAR);
        let cnt = self.nabm.r32(GLOB_CNT) & !(CNT_ACLINK_OFF | CNT_CHAN_MASK);
        self.nabm.w32(GLOB_CNT, cnt & !CNT_COLD);
        self.nabm.wait(1, |_| false);
        self.nabm.w32(GLOB_CNT, cnt | CNT_COLD);
        let no_ready = FORCE_NO_READY.load(Ordering::Relaxed);
        let mut ready = !no_ready && self.nabm.wait(500, |n| n.r32(GLOB_STA) & STA_PCR != 0);
        if !ready {
            let cnt = self.nabm.r32(GLOB_CNT) & !(CNT_ACLINK_OFF | CNT_CHAN_MASK);
            self.nabm.w32(GLOB_CNT, cnt | CNT_WARM);
            let _ = self.nabm.wait(250, |n| n.r32(GLOB_CNT) & CNT_WARM == 0);
            ready = !no_ready && self.nabm.wait(500, |n| n.r32(GLOB_STA) & STA_PCR != 0);
        }
        if !ready {
            println!("ac97: {}: the codec does not become ready (GLOB_STA {:#x}): no audio device", self.chip, self.nabm.r32(GLOB_STA));
            return Err(ENODEV);
        }
        // Codec reset; it reports ready in the power-down status register when its sections are up.
        self.cwrite(A_RESET, 0);
        let mut up = false;
        let mut d = Deadline::after_ms(500);
        while !d.expired() {
            if let Some(v) = self.cread(A_POWER) {
                if v != 0xffff && v & 0xf == 0xf {
                    up = true;
                    break;
                }
            }
            core::hint::spin_loop();
        }
        if self.dead {
            return Err(ENODEV);
        }
        let (v1, v2) = (self.cread(A_VENDOR1), self.cread(A_VENDOR2));
        let (Some(id1), Some(id2)) = (v1, v2) else {
            println!("ac97: {}: the codec does not answer register reads: no audio device", self.chip);
            return Err(ENODEV);
        };
        self.codec_vendor = (id1 as u32) << 16 | id2 as u32;
        if !up {
            // Some emulations do not implement the status bits: the registers answer, so go on.
            println!("ac97: {}: codec power-down status never reached 0xf (vendor {:08x}), going on", self.chip, self.codec_vendor);
        }
        // Variable rate audio, if the codec has it (extended audio ID bit 0) and answers to the enable bit.
        let ext = self.cread(A_EXT_ID).unwrap_or(0xffff);
        if ext != 0xffff && ext & 1 != 0 && !FORCE_NO_VRA.load(Ordering::Relaxed) {
            let c = self.cread(A_EXT_CTL).unwrap_or(0);
            self.cwrite(A_EXT_CTL, c | 1);
            self.vra = self.cread(A_EXT_CTL).is_some_and(|v| v != 0xffff && v & 1 != 0);
        }
        // Unmute and set sane levels: master and PCM at 0 dB, record gain 0 dB from the microphone.
        self.cwrite(A_MASTER, 0x0000);
        self.cwrite(A_PCM, 0x0808);
        self.cwrite(A_REC_SEL, 0x0000);
        self.cwrite(A_REC_GAIN, 0x0000);
        if self.dead {
            return Err(EIO);
        }
        for d in [Dir::Out, Dir::In] {
            let pcm = Pcm::new(d, 0, 0, 0)?;
            // The descriptor list holds 32-bit addresses.
            if pcm.ring_phys() + MAX_RING_BYTES as u64 > 1 << 32 || pcm.bdl.phys() + 4096 > 1 << 32 {
                self.pcm[d as usize] = Some(pcm); // kept so that shutdown frees it after the engines are reset
                return Err(ENOMEM);
            }
            self.pcm[d as usize] = Some(pcm);
        }
        self.build_controls();
        println!(
            "ac97: {} (PCI {:04x}:{:04x}), codec {:08x}, {}, playback yes, capture yes",
            self.chip,
            self.pci.vendor,
            self.pci.device,
            self.codec_vendor,
            if self.vra { "variable rate (VRA)" } else { "fixed 48 kHz (no VRA)" }
        );
        Ok(())
    }

    fn reset_engine(&mut self, d: Dir) -> Result<(), Errno> {
        let base = engine(d);
        self.nabm.w8(base + CR, 0);
        self.nabm.wait(5, |n| n.r16(base + SR) & SR_DCH != 0);
        self.nabm.w8(base + CR, CR_RESET);
        if !self.nabm.wait(10, |n| n.r8(base + CR) & CR_RESET == 0) {
            return Err(EIO);
        }
        self.nabm.w16(base + SR, 0x1c);
        Ok(())
    }

    fn build_controls(&mut self) {
        let list: [(&str, CtlKind, u8, Def); 7] = [
            ("Master Playback Volume", CtlKind::Vol, 31, Def::Atten(A_MASTER)),
            ("Master Playback Switch", CtlKind::Sw, 1, Def::Mute(A_MASTER)),
            ("PCM Playback Volume", CtlKind::Vol, 31, Def::Atten(A_PCM)),
            ("PCM Playback Switch", CtlKind::Sw, 1, Def::Mute(A_PCM)),
            ("Capture Volume", CtlKind::Vol, 15, Def::Gain(A_REC_GAIN)),
            ("Capture Switch", CtlKind::Sw, 1, Def::Mute(A_REC_GAIN)),
            ("Capture Source", CtlKind::Source, 7, Def::Source),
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

    /// Variable rates need the codec's VRA; otherwise the codec runs at 48 kHz.
    pub fn rate_supported(&self, d: Dir, rate: u32) -> bool {
        self.has(d) && (rate == 48000 || (self.vra && STD_RATES.contains(&rate)))
    }

    pub fn nearest_rate(&self, d: Dir, rate: u32) -> Option<u32> {
        STD_RATES.iter().copied().filter(|&r| self.rate_supported(d, r)).min_by_key(|&r| (r as i64 - rate as i64).unsigned_abs() * 2 + (r < rate) as u64)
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

    pub fn chip(&self) -> &'static str {
        self.chip
    }

    // ----- volume (OSS mixer) ------------------------------------------------------

    pub fn has_volume(&self, _d: Dir) -> bool {
        true
    }

    fn vol_reg(d: Dir) -> (u16, u32) {
        if d == Dir::Out { (A_MASTER, 31) } else { (A_REC_GAIN, 15) }
    }

    /// Raw values (left, right) and the mute bit of a volume register, as "gain steps".
    fn vol_raw(&mut self, d: Dir) -> Option<(u32, u32, bool)> {
        let (reg, steps) = Self::vol_reg(d);
        let v = self.cread(reg)? as u32;
        Some(if d == Dir::Out {
            (steps - ((v >> 8) & 31), steps - (v & 31), v & 0x8000 != 0)
        } else {
            ((v >> 8) & 15, v & 15, v & 0x8000 != 0)
        })
    }

    pub fn get_volume(&mut self, d: Dir) -> (u8, u8) {
        let cached = self.volume[d as usize];
        let (_, steps) = Self::vol_reg(d);
        let Some((l, r, mute)) = self.vol_raw(d) else { return cached };
        let mut out = [0u8; 2];
        for (i, gain) in [l, r].into_iter().enumerate() {
            let c = if i == 0 { cached.0 } else { cached.1 };
            let want = (c as u32 * steps + 50) / 100;
            out[i] = if mute {
                0
            } else if gain == want.min(steps) {
                c
            } else {
                ((gain * 100 + steps / 2) / steps).min(100) as u8
            };
        }
        (out[0], out[1])
    }

    pub fn set_volume(&mut self, d: Dir, left: u8, right: u8) {
        let (left, right) = (left.min(100), right.min(100));
        self.volume[d as usize] = (left, right);
        let (reg, steps) = Self::vol_reg(d);
        let g = |pct: u8| (pct as u32 * steps + 50) / 100;
        let (gl, gr) = (g(left), g(right));
        let mute = if left == 0 && right == 0 { 0x8000 } else { 0 };
        let v = if d == Dir::Out { (steps - gl) << 8 | (steps - gr) } else { gl << 8 | gr };
        self.cwrite(reg, v as u16 | mute);
    }

    // ----- mixer controls (ALSA) -----------------------------------------------------

    pub fn ctl_get(&mut self, i: usize) -> Option<[i64; 2]> {
        let def = *self.defs.get(i)?;
        Some(match def {
            Def::Atten(reg) => {
                let v = self.cread(reg)? as i64;
                [31 - ((v >> 8) & 31), 31 - (v & 31)]
            }
            Def::Gain(reg) => {
                let v = self.cread(reg)? as i64;
                [(v >> 8) & 15, v & 15]
            }
            Def::Mute(reg) => {
                let on = self.cread(reg)? & 0x8000 == 0;
                [on as i64, on as i64]
            }
            Def::Source => {
                let v = self.cread(A_REC_SEL)?;
                self.in_sel = (v & 7) as usize;
                [self.in_sel as i64, 0]
            }
        })
    }

    pub fn ctl_set(&mut self, i: usize, v: [i64; 2]) -> Result<bool, Errno> {
        let def = *self.defs.get(i).ok_or(ENOENT)?;
        let old = self.ctl_get(i).ok_or(EIO)?;
        match def {
            Def::Atten(reg) | Def::Gain(reg) => {
                let steps = if matches!(def, Def::Atten(_)) { 31 } else { 15 };
                if v.iter().any(|&x| x < 0 || x > steps) {
                    return Err(EINVAL);
                }
                let cur = self.cread(reg).ok_or(EIO)?;
                let (l, r) = (v[0] as u16, v[1] as u16);
                let raw = if matches!(def, Def::Atten(_)) { (31 - l) << 8 | (31 - r) } else { l << 8 | r };
                self.cwrite(reg, raw | cur & 0x8000);
            }
            Def::Mute(reg) => {
                if v.iter().any(|&x| x != 0 && x != 1) {
                    return Err(EINVAL);
                }
                let cur = self.cread(reg).ok_or(EIO)?;
                // One mute bit serves both channels: the channel pair is on if either is asked for.
                let on = v[0] == 1 || v[1] == 1;
                self.cwrite(reg, (cur & 0x7fff) | if on { 0 } else { 0x8000 });
            }
            Def::Source => {
                if v[0] < 0 || v[0] >= 8 {
                    return Err(EINVAL);
                }
                let s = v[0] as u16;
                self.cwrite(A_REC_SEL, s << 8 | s);
            }
        }
        Ok(self.ctl_get(i) != Some(old))
    }

    /// dB scale for TLV: (minimum, step) in 1/100 dB; the codec's steps are 1.5 dB.
    pub fn ctl_db(&self, i: usize) -> Option<(i32, i32, bool)> {
        match self.defs.get(i)? {
            Def::Atten(_) => Some((-31 * 150, 150, true)),
            Def::Gain(_) => Some((0, 150, true)),
            _ => None,
        }
    }

    // ----- streams -----------------------------------------------------------------

    /// Reset and program a stream; stopped and empty afterwards.
    pub fn prepare(&mut self, d: Dir, rate: u32, chans: u8, wide: bool, ring_frames: u64) -> Result<(), Errno> {
        if self.dead {
            return Err(EIO);
        }
        if wide || chans != 2 || !self.rate_supported(d, rate) {
            return Err(EINVAL);
        }
        let i = d as usize;
        if self.pcm[i].is_none() {
            return Err(ENODEV);
        }
        self.reset_engine(d)?;
        // Codec sample rate (without VRA the codec only knows 48 kHz and there is nothing to set).
        if self.vra && self.rate_set[i] != rate {
            let reg = if d == Dir::Out { A_DAC_RATE } else { A_ADC_RATE };
            self.cwrite(reg, rate as u16);
            if self.cread(reg) != Some(rate as u16) {
                return Err(EINVAL); // the codec did not take that rate
            }
            self.rate_set[i] = rate;
        }
        let ring_frames = ring_frames.clamp(32, (MAX_RING_BYTES / FRAME) as u64);
        let ring_bytes = ring_frames as usize * FRAME;
        let entries = (ring_bytes / 4096).clamp(2, MAX_ENTRIES);
        let each = ring_bytes / entries / FRAME * FRAME;
        let last = ring_bytes - each * (entries - 1);
        // A length field holds at most 0xfffe samples (it is 16 bits wide and 0 is "nothing").
        if each == 0 || last / 2 > 0xfffe {
            return Err(EINVAL);
        }
        let pcm = self.pcm[i].as_mut().ok_or(ENODEV)?;
        pcm.reset_sw(rate, ring_frames, FRAME);
        for e in 0..entries {
            let len = if e + 1 == entries { last } else { each };
            pcm.bdl.write32(e * 8, (pcm.ring.phys() + (e * each) as u64) as u32);
            pcm.bdl.write32(e * 8 + 4, (len / 2) as u32); // samples, no interrupt flags
        }
        self.layout[i] = Layout { entries, each, last, lvi: (entries - 1) as u8 };
        let base = engine(d);
        self.nabm.w32(base + BDBAR, pcm.bdl.phys() as u32);
        self.nabm.w8(base + LVI, (entries - 1) as u8);
        Ok(())
    }

    pub fn start(&mut self, d: Dir) {
        let i = d as usize;
        if self.dead || self.layout[i].entries == 0 {
            return;
        }
        if let Some(p) = self.pcm[i].as_mut() {
            if !p.running {
                self.nabm.w8(engine(d) + CR, CR_RUN);
                p.running = true;
            }
        }
    }

    /// Pause the engine (its position is kept: `start` continues from there).
    pub fn stop(&mut self, d: Dir) {
        let i = d as usize;
        if !self.pcm[i].as_ref().is_some_and(|p| p.running) {
            return;
        }
        self.service(d);
        let base = engine(d);
        self.nabm.w8(base + CR, 0);
        self.nabm.wait(10, |n| n.r16(base + SR) & SR_DCH != 0);
        if let Some(p) = self.pcm[i].as_mut() {
            p.running = false;
        }
    }

    /// Account for what the DMA engine did since the last call, and keep the list a ring.
    pub fn service(&mut self, d: Dir) {
        let i = d as usize;
        if self.dead || !self.pcm[i].as_ref().is_some_and(|p| p.running) {
            return;
        }
        let lay = self.layout[i];
        if lay.entries == 0 {
            return;
        }
        let base = engine(d);
        // Index and samples-left have to be read as a consistent pair: the index must not change in between.
        let mut pos = None;
        let mut civ_seen = None;
        for _ in 0..4 {
            let civ = self.nabm.r8(base + CIV) as usize;
            let picb = self.nabm.r16(base + PICB) as usize;
            if civ != self.nabm.r8(base + CIV) as usize {
                continue;
            }
            if civ >= lay.entries {
                if self.nabm.r32(GLOB_STA) == 0xffff_ffff {
                    self.dead = true;
                }
                break; // not an index of our list: the device is not to be believed
            }
            civ_seen = Some(civ);
            // 0 samples left: the engine is between two entries (or halted); the next call sees the new entry.
            if picb != 0 && picb * 2 <= lay.len(civ) {
                pos = Some(lay.start(civ) + lay.len(civ) - picb * 2);
            }
            break;
        }
        if let Some(p) = pos {
            if let Some(pcm) = self.pcm[i].as_mut() {
                pcm.advance(p as u32);
            }
        }
        // The last valid entry stays one behind the current one: the engine never reaches the end of the list.
        if let Some(civ) = civ_seen {
            let want = ((civ + lay.entries - 1) % lay.entries) as u8;
            if want != lay.lvi {
                self.nabm.w8(base + LVI, want);
                self.layout[i].lvi = want;
            }
        }
    }

    pub fn forget(&mut self, d: Dir) {
        if let Some(p) = self.pcm[d as usize].as_mut() {
            p.head = p.moved();
        }
    }

    /// Stop everything, reset the engines and give up the DMA memory.
    pub fn shutdown(&mut self) {
        if self.nabm.r32(GLOB_STA) != 0xffff_ffff {
            for d in [Dir::Out, Dir::In] {
                let _ = self.reset_engine(d);
            }
        }
        // The engines are reset: nothing can touch the DMA pages any more.
        self.pcm = [None, None];
        self.pci.set_command(0, pci::CMD_BUS_MASTER);
    }
}
