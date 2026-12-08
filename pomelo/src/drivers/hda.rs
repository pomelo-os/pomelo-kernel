// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Intel High Definition Audio: the controller, its codec and one playback and
//! one capture stream.
//!
//! The controller (PCI class 04:03) is driven entirely by polling, like every
//! driver here: commands go through the CORB ring and answers come back in the
//! RIRB ring, audio samples travel through a cyclic buffer described by a
//! buffer descriptor list (BDL), and the progress of a stream is read from its
//! link position register (LPIB).  No interrupt is enabled.
//!
//! The codec is untrusted: widget counts, connection lists and parameters are
//! all bounded before use, every wait has a time-out, and a codec that stops
//! answering marks the controller dead instead of hanging the kernel.
//!
//! This file knows nothing about user space.  Hardware streams are always
//! 16-bit stereo (every codec supports it); sample-format conversion is the
//! business of `audio.rs`.

use super::virtio::Dma;
use super::{pci, Deadline};
use crate::errno::*;
use crate::mm::paging;
use alloc::vec::Vec;

// Controller registers.
const GCAP: u64 = 0x00;
const GCTL: u64 = 0x08;
const STATESTS: u64 = 0x0e;
const INTCTL: u64 = 0x20;
const CORBLBASE: u64 = 0x40;
const CORBUBASE: u64 = 0x44;
const CORBWP: u64 = 0x48;
const CORBRP: u64 = 0x4a;
const CORBCTL: u64 = 0x4c;
const CORBSIZE: u64 = 0x4e;
const RIRBLBASE: u64 = 0x50;
const RIRBUBASE: u64 = 0x54;
const RIRBWP: u64 = 0x58;
const RINTCNT: u64 = 0x5a;
const RIRBCTL: u64 = 0x5c;
const RIRBSTS: u64 = 0x5d;
const RIRBSIZE: u64 = 0x5e;
// Immediate command interface (ICH6 section 3.3.20-22): used when the CORB/RIRB rings do not come up.
const IC: u64 = 0x60;
const IRR: u64 = 0x64;
const ICS: u64 = 0x68;
// DMA position buffer (DPLBASE bit 0 enables it): one 8-byte slot per stream descriptor.
const DPLBASE: u64 = 0x70;
const DPUBASE: u64 = 0x74;
const SD_BASE: u64 = 0x80;
const SD_STRIDE: u64 = 0x20;

// Stream descriptor registers (relative).
const SD_CTL: u64 = 0x00;
const SD_STS: u64 = 0x03;
const SD_LPIB: u64 = 0x04;
const SD_CBL: u64 = 0x08;
const SD_LVI: u64 = 0x0c;
const SD_FMT: u64 = 0x12;
const SD_BDPL: u64 = 0x18;
const SD_BDPU: u64 = 0x1c;

const SD_RESET: u8 = 1 << 0;
const SD_RUN: u8 = 1 << 1;

/// Size of the cyclic buffer of a classic stereo 16-bit stream (OSS keeps using it).
pub const RING_BYTES: usize = 128 * 1024;
/// Memory allocated for each stream: multichannel and 32-bit streams use more of it.
pub const MAX_RING_BYTES: usize = 512 * 1024;
/// One frame: 16-bit stereo.
pub const FRAME: usize = 4;
pub const RING_FRAMES: u64 = (RING_BYTES / FRAME) as u64;
/// Buffer descriptor list entries; each covers `RING_BYTES / BDL_ENTRIES`.
const BDL_ENTRIES: usize = 16;
pub const FRAGMENT_BYTES: usize = RING_BYTES / BDL_ENTRIES;

/// Test aids from the kernel command line (QEMU's codec is 16-bit stereo only, but accepts any
/// format word): `hda.force_caps=1` claims 24/32-bit samples, `hda.force_channels=N` claims N channels.
static FORCE_CAPS: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
/// `hda.imm=1`: talk to the codec through the immediate command registers instead of CORB/RIRB (test aid
/// for the fallback used when the rings do not come up).
static FORCE_IMM: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static FORCE_CHANNELS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

pub fn boot_args(cmdline: &str) {
    use core::sync::atomic::Ordering::Relaxed;
    for word in cmdline.split_ascii_whitespace() {
        if word == "hda.force_caps=1" {
            FORCE_CAPS.store(true, Relaxed);
        }
        if word == "hda.imm=1" {
            FORCE_IMM.store(true, Relaxed);
        }
        if word == "hda.selftest=1" {
            selftest();
        }
        if let Some(n) = word.strip_prefix("hda.force_channels=").and_then(|n| n.parse::<u32>().ok()) {
            FORCE_CHANNELS.store(n.min(8), Relaxed);
        }
    }
}

/// Bounds for what a codec may claim.
const MAX_WIDGETS: usize = 256;
const MAX_CONNS: usize = 32;
const MAX_DEPTH: usize = 8;

/// Sample rates a codec can advertise, with the bit in the PCM rate
/// parameter and the format word fields (base 44.1k, multiplier, divider).
const RATES: [(u32, u32, bool, u16, u16); 11] = [
    (8000, 0, false, 1, 6),
    (11025, 1, true, 1, 4),
    (16000, 2, false, 1, 3),
    (22050, 3, true, 1, 2),
    (32000, 4, false, 2, 3),
    (44100, 5, true, 1, 1),
    (48000, 6, false, 1, 1),
    (88200, 7, true, 2, 1),
    (96000, 8, false, 2, 1),
    (176400, 9, true, 4, 1),
    (192000, 10, false, 4, 1),
];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Dir {
    Out = 0,
    In = 1,
}

struct Regs {
    base: u64,
    len: u64,
}

impl Regs {
    fn at(&self, off: u64, size: u64) -> u64 {
        assert!(off.checked_add(size).is_some_and(|e| e <= self.len) && off % size == 0, "hda: register access out of range");
        self.base + off
    }
    // Safety for all accessors: `at` proved the access lies inside the BAR
    // mapping made by `ioremap` (permanent device memory) and is aligned.
    fn r8(&self, off: u64) -> u8 {
        unsafe { (self.at(off, 1) as *const u8).read_volatile() }
    }
    fn r16(&self, off: u64) -> u16 {
        unsafe { (self.at(off, 2) as *const u16).read_volatile() }
    }
    fn r32(&self, off: u64) -> u32 {
        unsafe { (self.at(off, 4) as *const u32).read_volatile() }
    }
    fn w8(&self, off: u64, v: u8) {
        unsafe { (self.at(off, 1) as *mut u8).write_volatile(v) }
    }
    fn w16(&self, off: u64, v: u16) {
        unsafe { (self.at(off, 2) as *mut u16).write_volatile(v) }
    }
    fn w32(&self, off: u64, v: u32) {
        unsafe { (self.at(off, 4) as *mut u32).write_volatile(v) }
    }

    /// Poll `done` for at most `ms` milliseconds.
    fn wait(&self, ms: u64, mut done: impl FnMut(&Regs) -> bool) -> bool {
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

#[derive(Clone, Copy, Default, Debug)]
struct AmpCaps {
    present: bool,
    /// Step that is 0 dB.
    offset: u8,
    steps: u8,
    mute: bool,
    /// Size of one step in quarter dB (the field holds step size - 1).
    step4: u8,
}

impl AmpCaps {
    fn parse(v: u32) -> AmpCaps {
        AmpCaps { present: v != 0, offset: (v & 0x7f) as u8, steps: ((v >> 8) & 0x7f) as u8, mute: v >> 31 != 0, step4: (((v >> 16) & 0x7f) + 1) as u8 }
    }
}

/// One mixer control derived from the codec (see `build_controls`).
#[derive(Clone)]
pub struct Ctl {
    pub name: alloc::string::String,
    pub kind: CtlKind,
    nid: u8,
    input: bool,
    idx: u8,
    caps: AmpCaps,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CtlKind {
    Vol,
    Sw,
    /// Input source choice (enumerated).
    Source,
    AutoMute,
    /// Jack presence, read-only.
    Jack,
}

impl Ctl {
    /// A control of another codec family (AC'97): the generic part only, `steps` is the largest raw value.
    pub(super) fn simple(name: &str, kind: CtlKind, steps: u8) -> Ctl {
        Ctl { name: alloc::string::String::from(name), kind, nid: 0, input: false, idx: 0, caps: AmpCaps { present: true, offset: 0, steps, mute: true, step4: 6 } }
    }

    /// Largest raw value of a volume control (steps), else 1 / item count is the caller's business.
    pub fn max(&self) -> i64 {
        self.caps.steps as i64
    }
}

struct Widget {
    nid: u8,
    wtype: u8,
    caps: u32,
    conns: Vec<u8>,
    pincap: u32,
    pincfg: u32,
    amp_in: AmpCaps,
    amp_out: AmpCaps,
    /// Supported PCM rates / sizes (converters only).
    pcm: u32,
}

const W_OUT: u8 = 0;
const W_IN: u8 = 1;
const W_MIXER: u8 = 2;
const W_SELECTOR: u8 = 3;
const W_PIN: u8 = 4;

/// A route through the widget graph: `(node, index of the connection used)`
/// from the pin to the converter (output) or from the converter to the pin
/// (input).
struct Path {
    nodes: Vec<(u8, u8)>,
    conv: u8,
    pin: u8,
    /// First stream channel this path's converter listens to (front 0, surround 2, ...).
    chan: u8,
    /// Name used in mixer control names.
    role: &'static str,
    /// The amplifier that serves as volume control: node, input amp?, index.
    vol: Option<(u8, bool, u8, AmpCaps)>,
}

/// One hardware stream.
pub struct Pcm {
    pub(super) dir: Dir,
    sd: u64,
    tag: u8,
    pub(super) ring: Dma,
    pub(super) bdl: Dma,
    pub rate: u32,
    /// Bytes per frame (channels * container size).
    pub fb: usize,
    /// Size of the cyclic buffer in use.
    pub(super) ring_frames: u64,
    pub(super) last_lpib: u32,
    /// Slot of this stream in the position buffer (stream descriptor index), if there is one.
    pos_slot: Option<usize>,
    last_pos: u32,
    /// Consecutive looks at which LPIB had not moved while the position buffer had.
    lpib_stuck: u8,
    /// LPIB was found unreliable: the position buffer is the position source from now on.
    pos_used: bool,
    pub(super) moved_bytes: u64,
    /// Frames produced by the application: written (playback) or read (capture).
    pub head: u64,
    pub running: bool,
    /// Frames the DMA engine went past the written data (playback) or that
    /// were lost because nobody read them (capture), since `prepare`.
    pub xruns: u32,
    pub(super) xrun_active: bool,
}

pub struct Hda {
    regs: Regs,
    pci: pci::Device,
    corb: Dma,
    rirb: Dma,
    corb_entries: u16,
    rirb_entries: u16,
    corb_wp: u16,
    rirb_rp: u16,
    ok64: bool,
    /// Commands go through the immediate command registers (the rings did not work).
    use_imm: bool,
    /// DMA position buffer (stream positions written by the controller), if enabled.
    posbuf: Dma,
    cad: u8,
    afg: u8,
    widgets: Vec<Widget>,
    out: Option<Path>,
    /// More output paths: surround/CLFE/side pairs, or headphone/speaker mirrors of the front channels.
    more: Vec<Path>,
    inp: Option<Path>,
    pub pcm: [Option<Pcm>; 2],
    pub ctls: Vec<Ctl>,
    pub automute: bool,
    pub codec_vendor: u32,
    /// Input pins the capture converter can listen to: (name, path nodes).
    pub in_choices: Vec<(alloc::string::String, Vec<(u8, u8)>)>,
    pub in_sel: usize,
    hp_plugged: bool,
    dead: bool,
    /// Volume state in percent (left, right) for each direction.
    pub volume: [(u8, u8); 2],
    afg_amp_in: AmpCaps,
    afg_amp_out: AmpCaps,
    afg_pcm: u32,
}

fn cmd(cad: u8, nid: u8, verb: u32) -> u32 {
    (cad as u32) << 28 | (nid as u32) << 20 | (verb & 0xf_ffff)
}

impl Hda {
    // ----- command rings ---------------------------------------------------

    /// Send one verb and wait for its response.  `None` on time-out, which
    /// also marks the codec dead: later calls fail at once.
    fn verb(&mut self, nid: u8, verb: u32) -> Option<u32> {
        if self.dead {
            return None;
        }
        if self.use_imm {
            return self.verb_imm(nid, verb);
        }
        let wp = (self.corb_wp + 1) % self.corb_entries;
        self.corb.write32(wp as usize * 4, cmd(self.cad, nid, verb));
        self.corb_wp = wp;
        self.regs.w16(CORBWP, wp);
        let entries = self.rirb_entries;
        let mut d = Deadline::after_ms(100);
        loop {
            let hw = self.regs.r16(RIRBWP) % entries;
            // Entries between our read pointer and the hardware's write
            // pointer are new; unsolicited ones (bit 4) are skipped.
            while self.rirb_rp != hw {
                self.rirb_rp = (self.rirb_rp + 1) % entries;
                let at = self.rirb_rp as usize * 8;
                let (resp, ex) = (self.rirb.read32(at), self.rirb.read32(at + 4));
                // Acknowledge the response "interrupt": some controllers (QEMU's)
                // stall the CORB until the status flag is cleared, even though
                // the interrupt itself is masked.
                self.regs.w8(RIRBSTS, 0x5);
                if ex & 0x10 == 0 {
                    return Some(resp);
                }
            }
            if d.expired() {
                self.dead = true;
                println!("hda: codec stopped answering (corb rp {:#x} wp {:#x} ctl {:#x}; rirb wp {:#x} ctl {:#x} sts {:#x}; gctl {:#x})", self.regs.r16(CORBRP), self.regs.r16(CORBWP), self.regs.r8(CORBCTL), self.regs.r16(RIRBWP), self.regs.r8(RIRBCTL), self.regs.r8(RIRBSTS), self.regs.r32(GCTL));
                return None;
            }
            core::hint::spin_loop();
        }
    }

    /// One verb through the immediate command registers (ICOI/ICII/ICIS): slower than the rings but
    /// needs no DMA, and every ICH6-style controller has it.  Marks the codec dead on time-out.
    fn verb_imm(&mut self, nid: u8, verb: u32) -> Option<u32> {
        let r = &self.regs;
        if r.wait(100, |r| r.r16(ICS) & 1 == 0) {
            r.w16(ICS, 2); // clear a stale "result valid" (write 1 to clear)
            r.w32(IC, cmd(self.cad, nid, verb));
            r.w16(ICS, 1);
            if r.wait(100, |r| r.r16(ICS) & 3 == 2) {
                let v = r.r32(IRR);
                r.w16(ICS, 2);
                return Some(v);
            }
        }
        let (ics, gctl) = (r.r16(ICS), r.r32(GCTL));
        self.dead = true;
        println!("hda: codec stopped answering (immediate command, ics {:#x}; gctl {:#x})", ics, gctl);
        None
    }

    fn param(&mut self, nid: u8, id: u8) -> Option<u32> {
        self.verb(nid, 0xf00 << 8 | id as u32)
    }

    fn set(&mut self, nid: u8, verb12: u32, payload: u8) {
        let _ = self.verb(nid, verb12 << 8 | payload as u32);
    }

    /// `SET_AMP_GAIN_MUTE` for both channels.
    fn set_amp(&mut self, nid: u8, input: bool, index: u8, gain: u8, mute: bool) {
        let v = 0x3_0000u32
            | if input { 1 << 14 } else { 1 << 15 }
            | 1 << 13
            | 1 << 12
            | (index as u32 & 0xf) << 8
            | if mute { 1 << 7 } else { 0 }
            | (gain as u32 & 0x7f);
        let _ = self.verb(nid, v);
    }

    fn widget(&self, nid: u8) -> Option<&Widget> {
        self.widgets.iter().find(|w| w.nid == nid)
    }

    // ----- bring-up --------------------------------------------------------

    /// Find and start the controller; `Err` if there is none or no codec works.
    pub fn probe() -> Result<Hda, Errno> {
        // Several controllers are common (PCH audio plus a GPU's HDMI audio): the
        // first one with an analog codec wins, the others are listed and left alone.
        let cands: Vec<pci::Device> = pci::devices().into_iter().filter(|d| d.class == 0x04 && d.subclass == 0x03).collect();
        let mut fallback: Option<Hda> = None;
        let mut last = ENODEV;
        for dev in cands {
            match Self::probe_dev(dev) {
                Ok(h) => {
                    if h.out.is_some() || h.inp.is_some() {
                        if let Some(mut f) = fallback.take() {
                            f.shutdown();
                        }
                        return Ok(h);
                    }
                    println!("hda: {:02x}:{:02x}.{}: no analog codec (HDMI/DP or modem only): enumerated, no audio device", dev.bus, dev.dev, dev.func);
                    if fallback.is_none() {
                        fallback = Some(h);
                    } else {
                        let mut h = h;
                        h.shutdown();
                    }
                }
                Err(e) => last = e,
            }
        }
        fallback.ok_or(last)
    }

    fn probe_dev(dev: pci::Device) -> Result<Hda, Errno> {
        let Some(pci::Bar::Memory { addr, size, .. }) = dev.bar(0) else { return Err(ENODEV) };
        dev.enable(true, false, true);
        dev.set_command(pci::CMD_INTX_DISABLE, 0);
        let len = size.min(0x4000);
        if len < SD_BASE + SD_STRIDE {
            return Err(ENODEV);
        }
        // Safety: the range lies inside memory BAR 0 of this PCI function.
        let base = unsafe { paging::ioremap(addr, len) }.ok_or(ENOMEM)?;
        let regs = Regs { base, len };
        let gcap = regs.r16(GCAP);
        if gcap == 0xffff {
            return Err(ENODEV);
        }
        let (iss, oss) = (((gcap >> 8) & 0xf) as usize, ((gcap >> 12) & 0xf) as usize);
        let ok64 = gcap & 1 != 0;
        // The descriptors must fit in the mapped registers.
        if SD_BASE + (iss + oss) as u64 * SD_STRIDE > len || (iss == 0 && oss == 0) {
            return Err(ENODEV);
        }

        // Controller reset.
        let g = regs.r32(GCTL);
        regs.w32(GCTL, g & !1);
        if !regs.wait(100, |r| r.r32(GCTL) & 1 == 0) {
            return Err(EIO);
        }
        regs.wait(1, |_| false);
        regs.w32(GCTL, 1);
        if !regs.wait(100, |r| r.r32(GCTL) & 1 != 0) {
            return Err(EIO);
        }
        regs.w32(INTCTL, 0);
        // Codecs announce themselves in STATESTS after the reset.
        if !regs.wait(300, |r| r.r16(STATESTS) & 0x7fff != 0) {
            let _ = regs.wait(0, |_| true);
            Self::quiesce(&regs);
            return Err(ENODEV);
        }
        let states = regs.r16(STATESTS) & 0x7fff;
        regs.w16(STATESTS, states);

        let corb = Dma::alloc(1)?;
        let rirb = Dma::alloc(1)?;
        if !ok64 && (corb.phys() >> 32 != 0 || rirb.phys() >> 32 != 0) {
            Self::quiesce(&regs);
            return Err(ENOMEM);
        }
        let mut h = Hda {
            regs,
            pci: dev,
            corb,
            rirb,
            corb_entries: 2,
            rirb_entries: 2,
            corb_wp: 0,
            rirb_rp: 0,
            ok64,
            use_imm: false,
            posbuf: Dma::empty(),
            cad: 0,
            afg: 0,
            widgets: Vec::new(),
            out: None,
            more: Vec::new(),
            inp: None,
            pcm: [None, None],
            ctls: Vec::new(),
            automute: true,
            codec_vendor: 0,
            in_choices: Vec::new(),
            in_sel: 0,
            hp_plugged: false,
            dead: false,
            volume: [(100, 100), (100, 100)],
            afg_amp_in: AmpCaps::default(),
            afg_amp_out: AmpCaps::default(),
            afg_pcm: 0,
        };
        if FORCE_IMM.load(core::sync::atomic::Ordering::Relaxed) {
            let _ = h.start_rings();
            h.use_imm = true;
        } else if let Err(e) = h.start_rings() {
            println!("hda: CORB/RIRB would not start ({:?}): using the immediate command interface", e);
            h.use_imm = true;
        }
        // Position buffer: a second source of stream positions, for controllers whose LPIB is unreliable.
        // Only used if reachable (this controller may not do 64-bit DMA).
        if let Ok(pb) = Dma::alloc(1) {
            if h.ok64 || pb.phys() >> 32 == 0 {
                for i in 0..(iss + oss) {
                    pb.write32(i * 8, 0);
                }
                h.regs.w32(DPUBASE, if h.ok64 { (pb.phys() >> 32) as u32 } else { 0 });
                h.regs.w32(DPLBASE, pb.phys() as u32 | 1);
                h.posbuf = pb;
            }
        }
        let mut found = false;
        for cad in 0..15u8 {
            if states & (1 << cad) == 0 {
                continue;
            }
            h.cad = cad;
            h.dead = false;
            h.codec_vendor = h.param(0, 0).unwrap_or(0);
            if h.dead && !h.use_imm {
                // The rings are up but nothing comes back: try the immediate registers once.
                println!("hda: codec {} silent on CORB/RIRB: retrying with the immediate command interface", cad);
                h.use_imm = true;
                h.dead = false;
                h.codec_vendor = h.param(0, 0).unwrap_or(0);
            }
            if h.parse_codec() {
                found = true;
                h.dump_codec();
                if h.widgets.iter().any(|w| (w.wtype == W_OUT || w.wtype == W_IN) && w.caps & (1 << 9) == 0) {
                    break;
                }
            }
        }
        if !found {
            h.shutdown();
            return Err(ENODEV);
        }
        h.configure_paths();
        // Streams: descriptors are numbered input first, then output.
        if let Some(p) = &h.out {
            let conv = p.conv;
            let mut pcm = Pcm::new(Dir::Out, SD_BASE + (iss as u64) * SD_STRIDE, 1, conv)?;
            Self::check_dma(&mut h, &pcm)?;
            pcm.pos_slot = if h.posbuf.len() > 0 { Some(iss) } else { None };
            h.pcm[0] = Some(pcm);
        }
        if let Some(p) = &h.inp {
            let conv = p.conv;
            let mut pcm = Pcm::new(Dir::In, SD_BASE, 2, conv)?;
            Self::check_dma(&mut h, &pcm)?;
            pcm.pos_slot = if h.posbuf.len() > 0 { Some(0) } else { None };
            h.pcm[1] = Some(pcm);
        }
        if iss == 0 {
            h.pcm[1] = None;
            h.inp = None;
        }
        if oss == 0 {
            h.pcm[0] = None;
            h.out = None;
        }
        Ok(h)
    }

    /// A controller without 64-bit DMA cannot use a stream buffer above 4 GiB.
    fn check_dma(h: &mut Hda, pcm: &Pcm) -> Result<(), Errno> {
        if !h.ok64 && ((pcm.ring.phys() + MAX_RING_BYTES as u64) >> 32 != 0 || (pcm.bdl.phys() + 4096) >> 32 != 0) {
            println!("hda: controller has no 64-bit DMA and a stream buffer lies above 4 GiB: no audio");
            h.shutdown();
            return Err(ENOMEM);
        }
        Ok(())
    }

    fn quiesce(regs: &Regs) {
        regs.w8(CORBCTL, 0);
        regs.w8(RIRBCTL, 0);
        let g = regs.r32(GCTL);
        regs.w32(GCTL, g & !1);
        regs.wait(50, |r| r.r32(GCTL) & 1 == 0);
    }

    fn start_rings(&mut self) -> Result<(), Errno> {
        let r = &self.regs;
        r.w8(CORBCTL, 0);
        r.w8(RIRBCTL, 0);
        r.wait(20, |r| r.r8(CORBCTL) & 2 == 0 && r.r8(RIRBCTL) & 2 == 0);
        // Largest ring each side supports (capability bits 7:4: 2 / 16 / 256 entries).
        let pick = |cap: u8| -> (u8, u16) {
            if cap & 0x4 != 0 {
                (2, 256)
            } else if cap & 0x2 != 0 {
                (1, 16)
            } else {
                (0, 2)
            }
        };
        let (code, n) = pick(r.r8(CORBSIZE) >> 4);
        r.w8(CORBSIZE, (r.r8(CORBSIZE) & !3) | code);
        self.corb_entries = n;
        let (code, n) = pick(r.r8(RIRBSIZE) >> 4);
        r.w8(RIRBSIZE, (r.r8(RIRBSIZE) & !3) | code);
        self.rirb_entries = n;
        // One page holds 256 CORB entries (4 bytes) or 256 RIRB entries (8
        // bytes): well within what `Dma::alloc(1)` gave.
        r.w32(CORBLBASE, self.corb.phys() as u32);
        r.w32(CORBUBASE, if self.ok64 { (self.corb.phys() >> 32) as u32 } else { 0 });
        r.w32(RIRBLBASE, self.rirb.phys() as u32);
        r.w32(RIRBUBASE, if self.ok64 { (self.rirb.phys() >> 32) as u32 } else { 0 });
        // Read pointer reset: set the bit, wait for it, clear it, wait again.
        r.w16(CORBRP, 0x8000);
        r.wait(10, |r| r.r16(CORBRP) & 0x8000 != 0);
        r.w16(CORBRP, 0);
        if !r.wait(10, |r| r.r16(CORBRP) & 0x8000 == 0) {
            return Err(EIO);
        }
        r.w16(CORBWP, 0);
        r.w16(RIRBWP, 0x8000);
        r.w16(RINTCNT, 0xff);
        r.w8(RIRBSTS, 0x5);
        self.corb_wp = 0;
        self.rirb_rp = 0;
        r.w8(RIRBCTL, 2);
        r.w8(CORBCTL, 2);
        if !r.wait(20, |r| r.r8(CORBCTL) & 2 != 0 && r.r8(RIRBCTL) & 2 != 0) {
            return Err(EIO);
        }
        Ok(())
    }

    // ----- codec discovery -------------------------------------------------

    /// Read the widget graph of the first audio function group.
    fn parse_codec(&mut self) -> bool {
        let Some(root) = self.param(0, 0x04) else { return false };
        let (fg_start, fg_count) = (((root >> 16) & 0xff) as u16, (root & 0xff) as u16);
        for fg in fg_start..fg_start.saturating_add(fg_count).min(256) {
            let nid = fg as u8;
            if self.param(nid, 0x05).map(|t| t & 0xff) != Some(1) {
                continue; // not an audio function group
            }
            let Some(sub) = self.param(nid, 0x04) else { return false };
            let (w_start, w_count) = (((sub >> 16) & 0xff) as u16, (sub & 0xff) as usize);
            if w_count == 0 || w_count > MAX_WIDGETS {
                return false;
            }
            self.afg = nid;
            self.set(nid, 0x705, 0); // D0
            self.afg_amp_in = AmpCaps::parse(self.param(nid, 0x0d).unwrap_or(0));
            self.afg_amp_out = AmpCaps::parse(self.param(nid, 0x12).unwrap_or(0));
            self.afg_pcm = self.param(nid, 0x0a).unwrap_or(0);
            self.widgets.clear();
            for i in 0..w_count {
                let wn = w_start as usize + i;
                if wn > 255 {
                    break;
                }
                let wn = wn as u8;
                let Some(caps) = self.param(wn, 0x09) else { return false };
                let wtype = ((caps >> 20) & 0xf) as u8;
                let mut w = Widget {
                    nid: wn,
                    wtype,
                    caps,
                    conns: Vec::new(),
                    pincap: 0,
                    pincfg: 0,
                    amp_in: AmpCaps::default(),
                    amp_out: AmpCaps::default(),
                    pcm: 0,
                };
                if caps & (1 << 10) != 0 {
                    self.set(wn, 0x705, 0);
                }
                // Amplifier capabilities: the widget's own if it overrides
                // the function group's, else the group's.
                let own = caps & (1 << 3) != 0;
                if caps & (1 << 1) != 0 {
                    w.amp_in = if own { AmpCaps::parse(self.param(wn, 0x0d).unwrap_or(0)) } else { self.afg_amp_in };
                }
                if caps & (1 << 2) != 0 {
                    w.amp_out = if own { AmpCaps::parse(self.param(wn, 0x12).unwrap_or(0)) } else { self.afg_amp_out };
                }
                if wtype == W_PIN {
                    w.pincap = self.param(wn, 0x0c).unwrap_or(0);
                    w.pincfg = self.verb(wn, 0xf1c << 8).unwrap_or(0);
                }
                if wtype == W_OUT || wtype == W_IN {
                    w.pcm = if caps & (1 << 4) != 0 { self.param(wn, 0x0a).unwrap_or(0) } else { self.afg_pcm };
                    if FORCE_CAPS.load(core::sync::atomic::Ordering::Relaxed) {
                        w.pcm |= 3 << 19;
                    }
                }
                if caps & (1 << 8) != 0 {
                    w.conns = self.conn_list(wn);
                }
                self.widgets.push(w);
                if self.dead {
                    return false;
                }
            }
            return !self.widgets.is_empty();
        }
        false
    }

    fn conn_list(&mut self, nid: u8) -> Vec<u8> {
        let mut out = Vec::new();
        let Some(len) = self.param(nid, 0x0e) else { return out };
        let n = ((len & 0x7f) as usize).min(MAX_CONNS * 4);
        let long = len & 0x80 != 0;
        let per = if long { 2 } else { 4 };
        let mut prev: Option<u16> = None;
        let mut i = 0;
        while i < n && out.len() < MAX_CONNS {
            let Some(r) = self.verb(nid, 0xf02 << 8 | i as u32) else { break };
            for k in 0..per {
                if i + k >= n {
                    break;
                }
                let (val, range) =
                    if long { (((r >> (16 * k)) & 0x7fff) as u16, (r >> (16 * k)) & 0x8000 != 0) } else { (((r >> (8 * k)) & 0x7f) as u16, (r >> (8 * k)) & 0x80 != 0) };
                match (range, prev) {
                    (true, Some(p)) if val > p => {
                        for x in p + 1..=val {
                            if out.len() < MAX_CONNS && x < 256 {
                                out.push(x as u8);
                            }
                        }
                    }
                    _ => {
                        if val < 256 && out.len() < MAX_CONNS {
                            out.push(val as u8);
                        }
                    }
                }
                prev = Some(val);
            }
            i += per;
        }
        out
    }

    /// Depth-first search from `from` along its connections for a widget of
    /// type `want` (a pin that can drive/listen, or an analog converter that
    /// is not in `used`).  Digital converters (S/PDIF, HDMI) never qualify:
    /// their streams need infoframes and channel status that are not done.
    fn search(&self, from: u8, want: u8, depth: usize, seen: &mut Vec<u8>, used: &[u8]) -> Option<Vec<(u8, u8)>> {
        if depth > MAX_DEPTH {
            return None;
        }
        seen.push(from);
        let w = self.widget(from)?;
        for (idx, &c) in w.conns.iter().enumerate() {
            let Some(cw) = self.widget(c) else { continue };
            if cw.wtype == want {
                let usable = match want {
                    W_PIN => cw.pincap & (1 << 5) != 0 && cw.pincfg >> 30 != 1,
                    _ => cw.caps & (1 << 9) == 0 && !used.contains(&c),
                };
                if usable {
                    return Some(alloc::vec![(from, idx as u8), (c, 0)]);
                }
            } else if (cw.wtype == W_MIXER || cw.wtype == W_SELECTOR) && !seen.contains(&c) {
                if let Some(mut rest) = self.search(c, want, depth + 1, seen, used) {
                    rest.insert(0, (from, idx as u8));
                    return Some(rest);
                }
            }
        }
        None
    }

    /// Every input pin reachable from an ADC, as node lists (converter first).
    fn search_pins(&self, from: u8, depth: usize, seen: &mut Vec<u8>, trail: &mut Vec<(u8, u8)>, out: &mut Vec<Vec<(u8, u8)>>) {
        if depth > MAX_DEPTH || out.len() >= 16 {
            return;
        }
        seen.push(from);
        let Some(w) = self.widget(from) else { return };
        for (idx, &c) in w.conns.iter().enumerate() {
            let Some(cw) = self.widget(c) else { continue };
            trail.push((from, idx as u8));
            if cw.wtype == W_PIN {
                if cw.pincap & (1 << 5) != 0 && cw.pincfg >> 30 != 1 {
                    let mut p = trail.clone();
                    p.push((c, 0));
                    out.push(p);
                }
            } else if (cw.wtype == W_MIXER || cw.wtype == W_SELECTOR) && !seen.contains(&c) {
                self.search_pins(c, depth + 1, seen, trail, out);
            }
            trail.pop();
        }
    }

    fn make_path(&self, pin: u8, used: &[u8], existing: &[Path], chan: u8, role: &'static str) -> Option<Path> {
        let mut seen = Vec::new();
        let mut nodes = self.search(pin, W_OUT, 0, &mut seen, used);
        if nodes.is_none() && chan == 0 {
            // A mirror path may share a converter that already plays channel 0.
            let mut seen = Vec::new();
            nodes = self.search(pin, W_OUT, 0, &mut seen, &[]);
            let conv = nodes.as_ref()?.last()?.0;
            if existing.iter().any(|p| p.conv == conv && p.chan != 0) {
                return None;
            }
        }
        let nodes = nodes?;
        let conv = nodes.last()?.0;
        Some(Path { nodes, conv, pin, chan, role, vol: None })
    }

    fn find_paths(&mut self) {
        // The line-out group of the lowest default association carries the
        // multichannel stream: sorted by sequence, with Linux's reordering
        // (HDA wires front/CLFE/surround/side, ALSA wants front/surround/CLFE/side).
        let mut lo: Vec<(u32, u32, u8)> = self
            .widgets
            .iter()
            .filter(|w| w.wtype == W_PIN && w.pincap & (1 << 4) != 0 && w.pincfg >> 30 != 1 && (w.pincfg >> 20) & 0xf == 0)
            .map(|w| ((w.pincfg >> 4) & 0xf, w.pincfg & 0xf, w.nid))
            .collect();
        lo.sort();
        let assoc0 = lo.first().map(|x| x.0);
        let mut group: Vec<u8> = lo.iter().filter(|x| Some(x.0) == assoc0).map(|x| x.2).take(4).collect();
        if group.len() >= 3 {
            group.swap(1, 2);
        }
        const ROLES: [&str; 4] = ["Master", "Surround", "CLFE", "Side"];
        let mut used: Vec<u8> = Vec::new();
        let mut paths: Vec<Path> = Vec::new();
        for pin in group {
            let k = paths.len();
            // Surround pairs need their own converter.
            if let Some(p) = self.make_path(pin, &used, &paths, (k * 2) as u8, ROLES[k]) {
                used.push(p.conv);
                paths.push(p);
            }
        }
        // Speakers and headphones play the front channels (mirrors).
        let mut mirrors: Vec<(u32, u8)> = self
            .widgets
            .iter()
            .filter(|w| w.wtype == W_PIN && w.pincap & (1 << 4) != 0 && w.pincfg >> 30 != 1 && matches!((w.pincfg >> 20) & 0xf, 1 | 2))
            .map(|w| (if (w.pincfg >> 20) & 0xf == 1 { 0 } else { 1 }, w.nid))
            .collect();
        mirrors.sort();
        for (kind, pin) in mirrors {
            let role = if kind == 0 { "Speaker" } else { "Headphone" };
            if paths.iter().any(|p| p.pin == pin) {
                continue;
            }
            if let Some(p) = self.make_path(pin, &used, &paths, 0, role) {
                used.push(p.conv);
                paths.push(p);
            }
        }
        if !paths.is_empty() {
            self.out = Some(paths.remove(0));
            if let Some(o) = self.out.as_mut() {
                o.role = "Master";
            }
            self.more = paths;
        }
        // Input: all pins an ADC can listen to; the best one (internal mic,
        // external mic, line in) is the default and the rest are choices.
        let adcs: Vec<u8> = self.widgets.iter().filter(|w| w.wtype == W_IN && w.caps & (1 << 9) == 0).map(|w| w.nid).collect();
        let rank = |me: &Hda, nodes: &Vec<(u8, u8)>| -> u32 {
            let w = me.widget(nodes.last().unwrap().0).unwrap();
            let (dev, conn) = ((w.pincfg >> 20) & 0xf, w.pincfg >> 30);
            match (dev, conn) {
                (0xa, 2) => 0,
                (0xa, _) => 1,
                (8, _) => 2,
                (0xb, _) | (9, _) => 3,
                _ => 4,
            }
        };
        let mut best: Option<(u32, u8, Vec<Vec<(u8, u8)>>)> = None;
        for adc in adcs {
            let (mut seen, mut trail, mut found) = (Vec::new(), Vec::new(), Vec::new());
            self.search_pins(adc, 0, &mut seen, &mut trail, &mut found);
            let Some(r) = found.iter().map(|n| rank(self, n)).min() else { continue };
            if best.as_ref().is_none_or(|b| r < b.0) {
                best = Some((r, adc, found));
            }
        }
        if let Some((_, adc, mut found)) = best {
            found.sort_by_key(|n| rank(self, n));
            self.in_choices = found.iter().map(|n| (self.pin_name(n.last().unwrap().0), n.clone())).collect();
            let nodes = found[0].clone();
            let pin = nodes.last().map(|n| n.0).unwrap_or(0);
            self.inp = Some(Path { nodes, conv: adc, pin, chan: 0, role: "Capture", vol: None });
            self.in_sel = 0;
        }
    }

    /// Choose the volume amplifier of every path (done by `apply_path` on real hardware).
    fn assign_vols(&mut self) {
        let outs: Vec<Option<(u8, bool, u8, AmpCaps)>> = self.paths(Dir::Out).iter().map(|p| self.pick_vol(Dir::Out, p)).collect();
        let inp = self.inp.as_ref().and_then(|p| self.pick_vol(Dir::In, p));
        for (p, v) in self.out.iter_mut().chain(self.more.iter_mut()).zip(outs) {
            p.vol = v;
        }
        if let Some(p) = self.inp.as_mut() {
            p.vol = inp;
        }
    }

    fn pin_dev(&self, nid: u8) -> u32 {
        self.widget(nid).map_or(0xf, |w| (w.pincfg >> 20) & 0xf)
    }

    /// Human name of a pin from its default configuration (Linux's mixer names).
    fn pin_name(&self, nid: u8) -> alloc::string::String {
        let Some(w) = self.widget(nid) else { return alloc::string::String::from("Unknown") };
        let loc = (w.pincfg >> 24) & 0x3f;
        let internal = (w.pincfg >> 30) == 2;
        let base = match (w.pincfg >> 20) & 0xf {
            0 => "Line Out",
            1 => "Speaker",
            2 => "Headphone",
            4 | 5 => "Digital Out",
            8 => "Line",
            0xa if internal || loc & 0x30 == 0x10 => "Internal Mic",
            0xa => "Mic",
            9 => "Aux",
            0xb => "Phone",
            0xc | 0xd => "Digital In",
            _ => "Pin",
        };
        // Front/rear panel jacks are told apart like Linux does.
        let side = if loc & 0xf == 2 && !internal { "Front " } else { "" };
        alloc::format!("{}{}", side, base)
    }

    /// Program one path: power, selectors, amplifiers at 0 dB and the pin.
    fn apply_path(&mut self, d: Dir, path: &mut Path) {
        for &(nid, idx) in &path.nodes {
            let Some(w) = self.widget(nid) else { continue };
            let (wtype, nconn, amp_in, amp_out, caps) = (w.wtype, w.conns.len(), w.amp_in, w.amp_out, w.caps);
            let is_last = path.nodes.last().map(|n| n.0) == Some(nid);
            if caps & (1 << 10) != 0 {
                self.set(nid, 0x705, 0);
            }
            if nconn > 1 && wtype != W_MIXER && !is_last {
                self.set(nid, 0x701, idx);
            }
            if amp_out.present {
                self.set_amp(nid, false, 0, amp_out.offset, false);
            }
            if amp_in.present && !is_last {
                // Mixers have one input amp per connection; unmute the one in use.
                self.set_amp(nid, true, if wtype == W_MIXER || wtype == W_SELECTOR || wtype == W_IN { idx } else { 0 }, amp_in.offset, false);
            }
        }
        // Pin control.
        let pin = path.pin;
        let Some(pw) = self.widget(pin) else { return };
        let (pincap, pincfg) = (pw.pincap, pw.pincfg);
        if d == Dir::Out {
            let hp = (pincfg >> 20) & 0xf == 2;
            self.set(pin, 0x707, 0x40 | if hp { 0x80 } else { 0 });
            if pincap & (1 << 16) != 0 {
                self.set(pin, 0x70c, 2); // EAPD on
            }
        } else {
            // Microphones need a bias voltage: 80 % of Vref if offered.
            let mic = (pincfg >> 20) & 0xf == 0xa;
            let vref = if mic && (pincap >> 8) & 0x4 != 0 { 0x4 } else { 0 };
            self.set(pin, 0x707, 0x20 | vref);
        }
        path.vol = self.pick_vol(d, path);
    }

    /// The amplifier that serves as volume knob: first with real steps, converter first.
    fn pick_vol(&self, d: Dir, path: &Path) -> Option<(u8, bool, u8, AmpCaps)> {
        let order: Vec<(u8, u8)> = if d == Dir::Out { path.nodes.iter().rev().cloned().collect() } else { path.nodes.clone() };
        for (nid, idx) in order {
            let Some(w) = self.widget(nid) else { continue };
            let cand = if d == Dir::Out { (w.amp_out, false, 0) } else { (w.amp_in, true, if w.wtype == W_PIN { 0 } else { idx }) };
            if cand.0.present && cand.0.steps > 0 {
                return Some((nid, cand.1, cand.2, cand.0));
            }
        }
        None
    }

    fn configure_paths(&mut self) {
        self.find_paths();
        if let Some(mut p) = self.out.take() {
            self.apply_path(Dir::Out, &mut p);
            // Start at 0 dB.
            if let Some((_, _, _, caps)) = p.vol {
                let pct = if caps.steps > 0 { (caps.offset as u32 * 100).div_ceil(caps.steps as u32).min(100) as u8 } else { 100 };
                self.volume[0] = (pct, pct);
            }
            self.out = Some(p);
        }
        let mut more = core::mem::take(&mut self.more);
        for p in more.iter_mut() {
            self.apply_path(Dir::Out, p);
        }
        self.more = more;
        if let Some(mut p) = self.inp.take() {
            self.apply_path(Dir::In, &mut p);
            if let Some((_, _, _, caps)) = p.vol {
                let pct = if caps.steps > 0 { (caps.offset as u32 * 100).div_ceil(caps.steps as u32).min(100) as u8 } else { 100 };
                self.volume[1] = (pct, pct);
            }
            self.inp = Some(p);
        }
        self.build_controls();
        self.print_summary();
    }

    fn print_summary(&self) {
        let describe = |p: &Option<Path>| -> alloc::string::String {
            match p {
                None => alloc::string::String::from("none"),
                Some(p) => alloc::format!("nid {} via pin {} ({} nodes{})", p.conv, p.pin, p.nodes.len(), if p.vol.is_some() { ", volume" } else { "" }),
            }
        };
        println!("hda: codec {} afg {} {} widgets; playback {}; capture {}", self.cad, self.afg, self.widgets.len(), describe(&self.out), describe(&self.inp));
        for p in &self.more {
            println!("hda:   also {} nid {} via pin {} stream channel {}", p.role, p.conv, p.pin, p.chan);
        }
        println!("hda: report: {}", self.report());
        println!("hda: playback up to {} channels, formats {:#x}, capture up to {} channels, formats {:#x}", self.max_channels(Dir::Out), self.formats(Dir::Out), self.max_channels(Dir::In), self.formats(Dir::In));
    }

    /// Codec maker from the vendor id (upper 16 bits), for the boot log only.
    fn vendor_name(id: u32) -> &'static str {
        match id >> 16 {
            0x8384 => "SigmaTel/IDT STAC92xx (VirtualBox's emulated codec is 83847680)",
            0x10ec => "Realtek",
            0x1af4 => "QEMU hda-codec",
            0x8086 => "Intel",
            0x111d => "IDT",
            0x14f1 => "Conexant",
            0x1106 => "VIA",
            0x10de => "NVIDIA",
            0x1002 => "ATI/AMD",
            0x1013 => "Cirrus",
            0x1102 => "Creative",
            0x434d => "C-Media",
            _ => "unknown",
        }
    }

    /// One log line per codec: vendor, controller facts and the chosen paths (`pin(device)` then the
    /// converter, widgets as `nid` or `nid.connection`).  Asked for by users who test in VirtualBox.
    fn report(&self) -> alloc::string::String {
        let path = |p: &Path| -> alloc::string::String {
            let nodes: Vec<alloc::string::String> = p.nodes.iter().map(|&(n, i)| alloc::format!("{}.{}", n, i)).collect();
            alloc::format!("{} pin {} '{}' conv {} chan {} via [{}]{}", p.role, p.pin, self.pin_name(p.pin), p.conv, p.chan, nodes.join(" "), if p.vol.is_some() { " vol" } else { "" })
        };
        let outs: Vec<alloc::string::String> = self.paths(Dir::Out).iter().map(|p| path(p)).collect();
        let ins: Vec<alloc::string::String> = self.paths(Dir::In).iter().map(|p| path(p)).collect();
        alloc::format!(
            "pci {:04x}:{:04x} codec {} vendor {:08x} ({}) afg {}, {}, 64bit {}, position buffer {}; out: {}; in: {}; in choices {}",
            self.pci.vendor, self.pci.device, self.cad, self.codec_vendor, Self::vendor_name(self.codec_vendor), self.afg,
            if self.use_imm { "immediate commands" } else { "CORB/RIRB" }, self.ok64, self.posbuf.len() > 0,
            if outs.is_empty() { alloc::string::String::from("none") } else { outs.join("; ") },
            if ins.is_empty() { alloc::string::String::from("none") } else { ins.join("; ") },
            self.in_choices.len()
        )
    }

    /// One line per widget: what the codec offers and what the BIOS wired.
    /// This is what to send when a laptop has no sound.
    fn dump_codec(&self) {
        println!("hda: codec {} vendor {:08x} afg {}", self.cad, self.codec_vendor, self.afg);
        for w in &self.widgets {
            let tname = ["out", "in", "mix", "sel", "pin", "pow", "vol", "beep"].get(w.wtype as usize).copied().unwrap_or(if w.wtype == 0xf { "vendor" } else { "?" });
            if w.wtype == W_PIN {
                let dev = ["LineOut", "Speaker", "HP", "CD", "SPDIFout", "DigOut", "ModemL", "ModemH", "LineIn", "Aux", "Mic", "Tel", "SPDIFin", "DigIn", "?", "Other"][((w.pincfg >> 20) & 0xf) as usize];
                let conn = ["jack", "none", "fixed", "both"][(w.pincfg >> 30) as usize];
                println!(
                    "hda:  nid {:3} pin  cfg {:08x} {} {} loc {:#x} assoc {} seq {} cap {:08x}{}{}{}{} conns {:?}",
                    w.nid, w.pincfg, dev, conn, (w.pincfg >> 24) & 0x3f, (w.pincfg >> 4) & 0xf, w.pincfg & 0xf, w.pincap,
                    if w.pincap & 4 != 0 { " detect" } else { "" },
                    if w.pincap & 0x10 != 0 { " out" } else { "" },
                    if w.pincap & 0x20 != 0 { " in" } else { "" },
                    if w.pincap & ((1 << 7) | (1 << 24)) != 0 { " hdmi/dp" } else { "" },
                    w.conns
                );
            } else {
                println!(
                    "hda:  nid {:3} {:4} caps {:08x}{} amp in {}/{} out {}/{} pcm {:08x} conns {:?}",
                    w.nid, tname, w.caps, if w.caps & (1 << 9) != 0 { " digital" } else { "" },
                    w.amp_in.steps, w.amp_in.mute as u8, w.amp_out.steps, w.amp_out.mute as u8, w.pcm, w.conns
                );
            }
        }
    }

    // ----- capabilities -------------------------------------------------------

    fn paths(&self, d: Dir) -> Vec<&Path> {
        if d == Dir::Out { self.out.iter().chain(self.more.iter()).collect() } else { self.inp.iter().collect() }
    }

    /// PCM size/rate capabilities every converter of a direction has in common.
    fn pcm_caps(&self, d: Dir) -> Option<u32> {
        let mut caps: Option<u32> = None;
        for p in self.paths(d) {
            let w = self.widget(p.conv)?;
            caps = Some(caps.map_or(w.pcm, |c| c & w.pcm));
        }
        caps
    }

    /// Is a rate supported by this direction's converters (at 16 bits or wider)?
    pub fn rate_supported(&self, d: Dir, rate: u32) -> bool {
        let Some(pcm) = self.pcm_caps(d) else { return false };
        pcm & (0x1f << 16) != 0 && RATES.iter().any(|&(r, bit, ..)| r == rate && pcm & (1 << bit) != 0)
    }

    /// Sample sizes the converters share: bit 0 = 16 bit, bit 1 = 24 bit, bit 2 = 32 bit.
    pub fn formats(&self, d: Dir) -> u32 {
        let Some(pcm) = self.pcm_caps(d) else { return 0 };
        (pcm >> 17 & 1) | (pcm >> 19 & 1) << 1 | (pcm >> 20 & 1) << 2
    }

    /// Channels the stream can carry: two per converter that plays its own pair.
    pub fn max_channels(&self, d: Dir) -> u8 {
        let mut n = 0u8;
        for (i, p) in self.paths(d).into_iter().enumerate() {
            let Some(w) = self.widget(p.conv) else { continue };
            let per = (((w.caps >> 13) & 7) as u8 * 2 + (w.caps & 1) as u8 + 1).min(2);
            if d == Dir::Out && i > 0 && p.chan == 0 {
                continue; // a mirror: plays the front pair again
            }
            n = n.max(p.chan + per);
        }
        let forced = FORCE_CHANNELS.load(core::sync::atomic::Ordering::Relaxed) as u8;
        n.max(if d == Dir::Out { forced } else { forced.min(2) }).min(8)
    }

    /// Nearest supported rate (ties go up), or `None` if the direction is absent.
    pub fn nearest_rate(&self, d: Dir, rate: u32) -> Option<u32> {
        RATES.iter().map(|r| r.0).filter(|&r| self.rate_supported(d, r)).min_by_key(|&r| (r as i64 - rate as i64).unsigned_abs() * 2 + (r < rate) as u64)
    }

    pub fn has(&self, d: Dir) -> bool {
        self.pcm[d as usize].is_some()
    }

    pub fn has_volume(&self, d: Dir) -> bool {
        let path = if d == Dir::Out { &self.out } else { &self.inp };
        path.as_ref().is_some_and(|p| p.vol.is_some())
    }

    /// Current volume in percent.  The cache from `set_volume` is kept while the amplifier
    /// still holds its value, so that percentages round-trip exactly; a change made through
    /// the ALSA controls shows up as the amplifier's own value.
    pub fn get_volume(&mut self, d: Dir) -> (u8, u8) {
        let path = if d == Dir::Out { &self.out } else { &self.inp };
        let Some((nid, input, index, caps)) = path.as_ref().and_then(|p| p.vol) else { return self.volume[d as usize] };
        let steps = caps.steps.max(1) as u32;
        let cached = self.volume[d as usize];
        let mut out = [0u8; 2];
        for (i, left) in [true, false].into_iter().enumerate() {
            let (gain, mute) = self.amp_get(nid, input, index, left);
            let want = (if i == 0 { cached.0 } else { cached.1 } as u32 * steps + 50) / 100;
            out[i] = if mute && caps.mute {
                0
            } else if gain as u32 == want.min(steps) {
                if i == 0 { cached.0 } else { cached.1 }
            } else {
                ((gain as u32 * 100 + steps / 2) / steps).min(100) as u8
            };
        }
        (out[0], out[1])
    }

    /// Set the volume of a direction in percent per channel (0 mutes if the amp can).
    pub fn set_volume(&mut self, d: Dir, left: u8, right: u8) {
        let (left, right) = (left.min(100), right.min(100));
        self.volume[d as usize] = (left, right);
        let path = if d == Dir::Out { &self.out } else { &self.inp };
        let Some((nid, input, index, caps)) = path.as_ref().and_then(|p| p.vol) else { return };
        let gain = |pct: u8| (pct as u32 * caps.steps as u32 + 50) / 100;
        for (side, pct) in [(1u32 << 13, left), (1 << 12, right)] {
            let g = gain(pct);
            let mute = caps.mute && pct == 0;
            let v = 0x3_0000u32 | if input { 1 << 14 } else { 1 << 15 } | side | (index as u32 & 0xf) << 8 | if mute { 1 << 7 } else { 0 } | g & 0x7f;
            let _ = self.verb(nid, v);
        }
    }

    // ----- mixer controls -------------------------------------------------------

    /// Build the control list the way Linux's generic parser names things:
    /// per output role a volume and a switch, capture volume/switch, boosts,
    /// input source, jack presence and auto-mute.
    fn build_controls(&mut self) {
        let mut ctls: Vec<Ctl> = Vec::new();
        let out_paths: Vec<(&'static str, Option<(u8, bool, u8, AmpCaps)>, u8, u8)> = self.paths(Dir::Out).iter().map(|p| (p.role, p.vol, p.pin, p.conv)).collect();
        for (role, vol, pin, conv) in out_paths {
            if let Some((nid, input, idx, caps)) = vol {
                ctls.push(Ctl { name: alloc::format!("{} Playback Volume", role), kind: CtlKind::Vol, nid, input, idx, caps });
            }
            // A mute switch: the pin's own output amp if it can mute, else the converter's, else the volume amp.
            let sw = [(pin, false), (conv, false)].into_iter().find_map(|(n, input)| {
                let w = self.widget(n)?;
                let c = if input { w.amp_in } else { w.amp_out };
                (c.present && c.mute).then_some((n, input, 0u8, c))
            });
            let sw = sw.or(vol.filter(|v| v.3.mute));
            if let Some((nid, input, idx, caps)) = sw {
                ctls.push(Ctl { name: alloc::format!("{} Playback Switch", role), kind: CtlKind::Sw, nid, input, idx, caps });
            }
        }
        if let Some((nid, input, idx, caps)) = self.inp.as_ref().and_then(|p| p.vol) {
            ctls.push(Ctl { name: "Capture Volume".into(), kind: CtlKind::Vol, nid, input, idx, caps });
            if caps.mute {
                ctls.push(Ctl { name: "Capture Switch".into(), kind: CtlKind::Sw, nid, input, idx, caps });
            }
        }
        // Boost amplifiers on input pins (microphone boost).
        for w in self.widgets.iter().filter(|w| w.wtype == W_PIN && w.amp_in.present && w.amp_in.steps > 0 && w.pincap & 0x20 != 0 && w.pincfg >> 30 != 1) {
            let name = self.pin_name(w.nid);
            ctls.push(Ctl { name: alloc::format!("{} Boost Volume", name), kind: CtlKind::Vol, nid: w.nid, input: true, idx: 0, caps: w.amp_in });
        }
        if self.in_choices.len() > 1 {
            ctls.push(Ctl { name: "Capture Source".into(), kind: CtlKind::Source, nid: 0, input: false, idx: 0, caps: AmpCaps::default() });
        }
        // Jack presence (read-only), for pins that can detect it.
        for w in self.widgets.iter().filter(|w| w.wtype == W_PIN && w.pincap & 4 != 0 && w.pincfg >> 30 != 1 && w.pincfg >> 30 != 2) {
            let name = self.pin_name(w.nid);
            ctls.push(Ctl { name: alloc::format!("{} Jack", name), kind: CtlKind::Jack, nid: w.nid, input: false, idx: 0, caps: AmpCaps::default() });
        }
        let outs: Vec<u8> = self.paths(Dir::Out).iter().map(|p| p.pin).collect();
        let hp = outs.iter().any(|&p| self.pin_dev(p) == 2);
        let sp = outs.iter().any(|&p| self.pin_dev(p) == 1);
        if hp && sp {
            ctls.push(Ctl { name: "Auto-Mute Mode".into(), kind: CtlKind::AutoMute, nid: 0, input: false, idx: 0, caps: AmpCaps::default() });
        }
        self.ctls = ctls;
    }

    fn amp_get(&mut self, nid: u8, input: bool, idx: u8, left: bool) -> (u8, bool) {
        let v = 0xb_0000u32 | if input { 0 } else { 1 << 15 } | if left { 1 << 13 } else { 0 } | (idx as u32 & 0xf);
        let r = self.verb(nid, v).unwrap_or(0);
        ((r & 0x7f) as u8, r & 0x80 != 0)
    }

    fn amp_put(&mut self, nid: u8, input: bool, idx: u8, left: bool, gain: u8, mute: bool) {
        let v = 0x3_0000u32 | if input { 1 << 14 } else { 1 << 15 } | if left { 1 << 13 } else { 1 << 12 } | (idx as u32 & 0xf) << 8 | if mute { 1 << 7 } else { 0 } | (gain as u32 & 0x7f);
        let _ = self.verb(nid, v);
    }

    /// Current value of control `i`: two channel values (raw steps, 0/1 for switches).
    pub fn ctl_get(&mut self, i: usize) -> Option<[i64; 2]> {
        let c = self.ctls.get(i)?.clone();
        Some(match c.kind {
            CtlKind::Vol => {
                let l = self.amp_get(c.nid, c.input, c.idx, true).0;
                let r = self.amp_get(c.nid, c.input, c.idx, false).0;
                [l.min(c.caps.steps) as i64, r.min(c.caps.steps) as i64]
            }
            CtlKind::Sw => {
                let l = !self.amp_get(c.nid, c.input, c.idx, true).1;
                let r = !self.amp_get(c.nid, c.input, c.idx, false).1;
                [l as i64, r as i64]
            }
            CtlKind::Source => [self.in_sel as i64, 0],
            CtlKind::AutoMute => [self.automute as i64, 0],
            CtlKind::Jack => [self.pin_present(c.nid) as i64, 0],
        })
    }

    /// Write control `i`.  Values are validated; `Err` for an out-of-range one.
    pub fn ctl_set(&mut self, i: usize, v: [i64; 2]) -> Result<bool, Errno> {
        let c = self.ctls.get(i).ok_or(ENOENT)?.clone();
        let old = self.ctl_get(i).ok_or(ENOENT)?;
        match c.kind {
            CtlKind::Vol => {
                if v.iter().any(|&x| x < 0 || x > c.caps.steps as i64) {
                    return Err(EINVAL);
                }
                for (left, val) in [(true, v[0]), (false, v[1])] {
                    let (_, mute) = self.amp_get(c.nid, c.input, c.idx, left);
                    self.amp_put(c.nid, c.input, c.idx, left, val as u8, mute);
                }
            }
            CtlKind::Sw => {
                if v.iter().any(|&x| x != 0 && x != 1) {
                    return Err(EINVAL);
                }
                for (left, val) in [(true, v[0]), (false, v[1])] {
                    let (gain, _) = self.amp_get(c.nid, c.input, c.idx, left);
                    self.amp_put(c.nid, c.input, c.idx, left, gain, val == 0);
                }
            }
            CtlKind::Source => {
                if v[0] < 0 || v[0] as usize >= self.in_choices.len() {
                    return Err(EINVAL);
                }
                self.select_input(v[0] as usize);
            }
            CtlKind::AutoMute => {
                if v[0] != 0 && v[0] != 1 {
                    return Err(EINVAL);
                }
                self.automute = v[0] == 1;
                self.automute_poll(true);
            }
            CtlKind::Jack => return Err(EPERM),
        }
        Ok(self.ctl_get(i) != Some(old))
    }

    fn select_input(&mut self, sel: usize) {
        let Some((_, nodes)) = self.in_choices.get(sel).cloned() else { return };
        let Some(mut p) = self.inp.take() else { return };
        let was_vol = p.vol;
        p.pin = nodes.last().map(|n| n.0).unwrap_or(p.pin);
        p.nodes = nodes;
        self.apply_path(Dir::In, &mut p);
        let _ = was_vol;
        self.inp = Some(p);
        self.in_sel = sel;
    }

    /// Jack presence: Pin Sense verb, with the trigger some pins want first.
    pub fn pin_present(&mut self, nid: u8) -> bool {
        let Some(w) = self.widget(nid) else { return false };
        if w.pincap & 4 == 0 {
            return false;
        }
        if w.pincap & 2 != 0 {
            self.set(nid, 0x709, 0);
        }
        self.verb(nid, 0xf09 << 8).is_some_and(|r| r >> 31 != 0)
    }

    /// Headphone auto-mute: silence speaker pins while a headphone is plugged.
    /// Returns true if the state changed (a mixer event).
    pub fn automute_poll(&mut self, force: bool) -> bool {
        let pins: Vec<u8> = self.paths(Dir::Out).iter().map(|p| p.pin).collect();
        let hp_pins: Vec<u8> = pins.iter().copied().filter(|&p| self.pin_dev(p) == 2).collect();
        let sp_pins: Vec<u8> = pins.iter().copied().filter(|&p| self.pin_dev(p) == 1).collect();
        if hp_pins.is_empty() || sp_pins.is_empty() {
            return false;
        }
        let mut plugged = false;
        for p in hp_pins {
            plugged |= self.pin_present(p);
        }
        let changed = plugged != self.hp_plugged || force;
        self.hp_plugged = plugged;
        if changed {
            let off = self.automute && plugged;
            for p in sp_pins {
                let pincap = self.widget(p).map_or(0, |w| w.pincap);
                self.set(p, 0x707, if off { 0 } else { 0x40 });
                if pincap & (1 << 16) != 0 {
                    self.set(p, 0x70c, if off { 0 } else { 2 });
                }
            }
        }
        changed
    }

    /// Volume range in dB for TLV: `(min, step)` in 1/100 dB.
    pub fn ctl_db(&self, i: usize) -> Option<(i32, i32, bool)> {
        let c = self.ctls.get(i)?;
        if c.kind != CtlKind::Vol {
            return None;
        }
        let step = c.caps.step4 as i32 * 25;
        Some((-(c.caps.offset as i32) * step, step, c.caps.mute))
    }

    // ----- streams -----------------------------------------------------------

    /// Reset and program a stream; the stream is stopped and empty afterwards.
    /// `wide` selects 32-bit containers (24/32-bit samples), else 16 bit.
    /// Rate, channels and size must fit what `rate_supported`, `max_channels`
    /// and `formats` report.
    pub fn prepare(&mut self, d: Dir, rate: u32, chans: u8, wide: bool, ring_frames: u64) -> Result<(), Errno> {
        if !self.rate_supported(d, rate) || chans == 0 || chans > self.max_channels(d) {
            return Err(EINVAL);
        }
        let f = self.formats(d);
        let bits: u16 = if !wide {
            if f & 1 == 0 {
                return Err(EINVAL);
            }
            1
        } else if f & 4 != 0 {
            4
        } else if f & 2 != 0 {
            3
        } else {
            return Err(EINVAL);
        };
        let &(_, _, base44, mult, div) = RATES.iter().find(|r| r.0 == rate).ok_or(EINVAL)?;
        let fmt = (base44 as u16) << 14 | (mult - 1) << 11 | (div - 1) << 8 | bits << 4 | (chans as u16 - 1);
        let fb = chans as usize * if wide { 4 } else { 2 };
        let convs: Vec<(u8, u8)> = self.paths(d).iter().map(|p| (p.conv, p.chan)).collect();
        if convs.is_empty() {
            return Err(ENODEV);
        }
        let Some(pcm) = self.pcm[d as usize].as_mut() else { return Err(ENODEV) };
        pcm.stop(&self.regs);
        pcm.reset(&self.regs, self.ok64, rate, fmt, ring_frames.clamp(32, (MAX_RING_BYTES / fb) as u64), fb);
        let tag = pcm.tag;
        if let Some(i) = pcm.pos_slot.filter(|_| self.posbuf.len() > 0) {
            self.posbuf.write32(i * 8, 0);
        }
        pcm.last_pos = 0;
        pcm.lpib_stuck = 0;
        pcm.pos_used = false;
        let mut done: Vec<u8> = Vec::new();
        for (conv, chan) in convs {
            if done.contains(&conv) {
                continue;
            }
            done.push(conv);
            // A converter whose channel pair is not in the stream is parked on stream 0.
            let active = chan < chans;
            self.set(conv, 0x706, if active { tag << 4 | chan } else { 0 });
            let _ = self.verb(conv, 0x2_0000 | fmt as u32);
        }
        if self.dead {
            return Err(EIO);
        }
        Ok(())
    }

    pub fn start(&mut self, d: Dir) {
        if let Some(p) = self.pcm[d as usize].as_mut() {
            p.start(&self.regs);
        }
    }

    pub fn stop(&mut self, d: Dir) {
        if let Some(p) = self.pcm[d as usize].as_mut() {
            p.stop(&self.regs);
        }
    }

    /// Account for what the DMA engine did since the last call.
    pub fn service(&mut self, d: Dir) {
        if let Some(p) = self.pcm[d as usize].as_mut() {
            let pos = p.pos_slot.filter(|_| self.posbuf.len() > 0).map(|i| self.posbuf.read32(i * 8));
            p.service(&self.regs, pos);
        }
    }

    /// Drop whatever the ring holds (its contents are cleared by the next `prepare`).
    pub fn forget(&mut self, d: Dir) {
        if let Some(p) = self.pcm[d as usize].as_mut() {
            p.head = p.moved();
        }
    }

    pub fn is_dead(&self) -> bool {
        self.dead
    }

    /// Stop everything, reset the controller and give up the DMA memory.
    pub fn shutdown(&mut self) {
        for p in self.pcm.iter_mut().flatten() {
            p.stop(&self.regs);
            p.reset_hw(&self.regs);
        }
        Self::quiesce(&self.regs);
        // The device is in reset: nothing can touch the DMA pages any more.
        self.pcm = [None, None];
        self.pci.set_command(0, pci::CMD_BUS_MASTER);
    }

}

impl Pcm {
    pub(super) fn new(dir: Dir, sd: u64, tag: u8, _conv: u8) -> Result<Pcm, Errno> {
        let ring = Dma::alloc(MAX_RING_BYTES / 4096)?;
        let bdl = Dma::alloc(1)?;
        // Entry: address (8 bytes), length (4), flags (4: bit 0 = interrupt on completion).
        for i in 0..BDL_ENTRIES {
            bdl.write64(i * 16, ring.phys() + (i * FRAGMENT_BYTES) as u64);
            bdl.write32(i * 16 + 8, FRAGMENT_BYTES as u32);
            bdl.write32(i * 16 + 12, 0);
        }
        Ok(Pcm { dir, sd, tag, ring, bdl, rate: 0, fb: FRAME, ring_frames: RING_FRAMES, last_lpib: 0, pos_slot: None, last_pos: 0, lpib_stuck: 0, pos_used: false, moved_bytes: 0, head: 0, running: false, xruns: 0, xrun_active: false })
    }

    /// Stream descriptor reset: clears position and FIFO state.
    fn reset_hw(&self, r: &Regs) {
        let ctl = r.r8(self.sd + SD_CTL);
        r.w8(self.sd + SD_CTL, ctl | SD_RESET);
        r.wait(10, |r| r.r8(self.sd + SD_CTL) & SD_RESET != 0);
        r.w8(self.sd + SD_CTL, ctl & !(SD_RESET | SD_RUN));
        r.wait(10, |r| r.r8(self.sd + SD_CTL) & SD_RESET == 0);
        r.w8(self.sd + SD_STS, 0x1c);
    }

    fn reset(&mut self, r: &Regs, ok64: bool, rate: u32, fmt: u16, ring_frames: u64, fb: usize) {
        self.reset_hw(r);
        self.reset_sw(rate, ring_frames, fb);
        let ring_bytes = ring_frames as usize * fb;
        // The buffer is cut into up to 16 descriptors; the last takes the remainder.
        let entries = (ring_bytes / 512).clamp(2, BDL_ENTRIES);
        let each = (ring_bytes / entries) / fb * fb;
        for i in 0..entries {
            let len = if i + 1 == entries { ring_bytes - each * (entries - 1) } else { each };
            self.bdl.write64(i * 16, self.ring.phys() + (i * each) as u64);
            self.bdl.write32(i * 16 + 8, len as u32);
            self.bdl.write32(i * 16 + 12, 0);
        }
        r.w32(self.sd + SD_BDPL, self.bdl.phys() as u32);
        r.w32(self.sd + SD_BDPU, if ok64 { (self.bdl.phys() >> 32) as u32 } else { 0 });
        r.w32(self.sd + SD_CBL, ring_bytes as u32);
        r.w16(self.sd + SD_LVI, (entries - 1) as u16);
        r.w16(self.sd + SD_FMT, fmt);
        r.w8(self.sd + SD_CTL + 2, self.tag << 4);
    }

    /// The software side of a stream reset: buffer pattern and counters (shared with other controllers).
    pub(super) fn reset_sw(&mut self, rate: u32, ring_frames: u64, fb: usize) {
        self.fb = fb;
        self.ring_frames = ring_frames;
        // The ring starts out silent (playback) or recognisably unwritten
        // (capture: a non-zero pattern lets tests see that the DMA engine
        // really stored samples; only DMA-written bytes are ever handed out).
        let fill = if self.dir == Dir::Out { 0u8 } else { 0x5a };
        let chunk = [fill; 1024];
        for off in (0..MAX_RING_BYTES).step_by(chunk.len()) {
            self.ring.write(off, &chunk);
        }
        self.rate = rate;
        self.last_lpib = 0;
        self.moved_bytes = 0;
        self.head = 0;
        self.xruns = 0;
        self.xrun_active = false;
    }

    fn start(&mut self, r: &Regs) {
        if self.running {
            return;
        }
        r.w8(self.sd + SD_CTL, r.r8(self.sd + SD_CTL) | SD_RUN);
        self.running = true;
    }

    fn stop(&mut self, r: &Regs) {
        if !self.running {
            return;
        }
        self.service(r, None);
        r.w8(self.sd + SD_CTL, r.r8(self.sd + SD_CTL) & !SD_RUN);
        r.wait(10, |r| r.r8(self.sd + SD_CTL) & SD_RUN == 0);
        self.running = false;
    }

    /// Bytes of the buffer in use, rounded up to whole pages (what an mmap shows).
    pub fn ring_bytes(&self) -> u64 {
        (self.ring_frames * self.fb as u64).next_multiple_of(4096)
    }

    /// Physical address of the buffer (for mapping into a process).
    pub fn ring_phys(&self) -> u64 {
        self.ring.phys()
    }

    /// Frames the DMA engine has moved since the stream started.
    pub fn moved(&self) -> u64 {
        self.moved_bytes / self.fb as u64
    }

    /// `pos` is this stream's slot of the DMA position buffer, if there is one.  The link position
    /// register (LPIB) is the primary source (it is what QEMU and real chipsets keep exact).  If LPIB
    /// has not moved for 8 consecutive looks although the position buffer did every time, LPIB is
    /// declared unreliable and the position buffer is used from then on (the two are never mixed,
    /// they may differ by a few frames).
    fn service(&mut self, r: &Regs, pos: Option<u32>) {
        if !self.running {
            return;
        }
        let lpib = r.r32(self.sd + SD_LPIB);
        let lpib = self.pick_position(lpib, pos);
        self.advance(lpib);
    }

    /// Choose between LPIB and the position buffer slot (see `service`).
    pub(super) fn pick_position(&mut self, lpib: u32, pos: Option<u32>) -> u32 {
        let mut lpib = lpib;
        if let Some(p) = pos {
            let sane = (p as u64) < self.ring_frames * self.fb as u64;
            if !self.pos_used {
                if lpib == self.last_lpib && p != self.last_pos && sane {
                    self.lpib_stuck = self.lpib_stuck.saturating_add(1);
                    if self.lpib_stuck >= 8 {
                        self.pos_used = true;
                        println!("hda: LPIB stuck at {:#x} while the position buffer moves ({:#x}): using the position buffer", lpib, p);
                    }
                } else if lpib != self.last_lpib {
                    self.lpib_stuck = 0;
                }
            }
            if self.pos_used && sane {
                lpib = p;
            }
            self.last_pos = p;
        }
        lpib
    }

    /// Account for the DMA engine now being `lpib` bytes into the buffer (the position is untrusted).
    pub(super) fn advance(&mut self, lpib: u32) {
        if !self.running {
            return;
        }
        let ring = self.ring_frames * self.fb as u64;
        if lpib as u64 >= ring {
            return; // not a position inside the buffer: ignore
        }
        let delta = (lpib as u64 + ring - self.last_lpib as u64) % ring;
        self.last_lpib = lpib;
        if delta == 0 {
            return;
        }
        let before = self.moved();
        self.moved_bytes += delta;
        let after = self.moved();
        match self.dir {
            Dir::Out => {
                // Played samples must not be played again a ring length later.
                self.zero(before, after - before);
                if self.head < after {
                    if !self.xrun_active {
                        self.xrun_active = true;
                        self.xruns += 1;
                    }
                }
            }
            Dir::In => {
                let ahead = after.saturating_sub(self.head);
                if ahead > self.ring_frames {
                    self.head = after - self.ring_frames; // oldest samples were overwritten
                    if !self.xrun_active {
                        self.xrun_active = true;
                        self.xruns += 1;
                    }
                }
            }
        }
    }

    pub(super) fn zero(&self, first: u64, frames: u64) {
        let zeros = [0u8; 1024];
        let ring_bytes = self.ring_frames as usize * self.fb;
        let mut left = (frames.min(self.ring_frames) as usize) * self.fb;
        let mut off = (first % self.ring_frames) as usize * self.fb;
        while left > 0 {
            let n = left.min(zeros.len()).min(ring_bytes - off);
            self.ring.write(off, &zeros[..n]);
            off = (off + n) % ring_bytes;
            left -= n;
        }
    }

    /// Frames of playback data queued but not yet played.
    pub fn queued(&self) -> u64 {
        self.head.saturating_sub(self.moved())
    }

    /// Frames of capture data waiting to be read.
    pub fn available(&self) -> u64 {
        self.moved().saturating_sub(self.head).min(self.ring_frames)
    }

    /// Free frames in the playback ring.
    pub fn free(&self) -> u64 {
        self.ring_frames - self.queued().min(self.ring_frames)
    }

    /// Append frames to the playback ring.  `data.len()` must be a multiple
    /// of `self.fb` and at most `free()` frames.
    pub fn push(&mut self, data: &[u8]) {
        debug_assert!(data.len() % self.fb == 0);
        let frames = (data.len() / self.fb) as u64;
        if self.running {
            let now = self.moved();
            if self.head < now {
                // Underrun: the engine already passed the end of the data.
                // Resume a little ahead of it (20 ms) so that the new data
                // is not played a whole ring length late; the gap is silence.
                self.head = now + (self.rate as u64 / 50).max(16);
                self.xrun_active = false;
            }
        }
        let frames = frames.min(self.free());
        let bytes = frames as usize * self.fb;
        let ring_bytes = self.ring_frames as usize * self.fb;
        let off = (self.head % self.ring_frames) as usize * self.fb;
        let first = bytes.min(ring_bytes - off);
        self.ring.write(off, &data[..first]);
        if first < bytes {
            self.ring.write(0, &data[first..bytes]);
        }
        self.head += frames;
    }

    /// Take captured frames out of the ring; returns frames copied.
    pub fn pull(&mut self, out: &mut [u8]) -> usize {
        let frames = (self.available() as usize).min(out.len() / self.fb);
        let bytes = frames * self.fb;
        let ring_bytes = self.ring_frames as usize * self.fb;
        let off = (self.head % self.ring_frames) as usize * self.fb;
        let first = bytes.min(ring_bytes - off);
        self.ring.read(off, &mut out[..first]);
        if first < bytes {
            self.ring.read(0, &mut out[first..bytes]);
        }
        self.head += frames as u64;
        frames
    }
}


// ---------------------------------------------------------------------------
// Model self-test: the path finder and the control builder on synthetic codecs
// ---------------------------------------------------------------------------

impl Hda {
    /// A controller-less `Hda` around a widget table; only the parts that never touch the
    /// hardware (path search, control list, capability queries) may be used on it.
    fn model(widgets: Vec<Widget>) -> Hda {
        let dev = pci::Device { seg: 0, bus: 0, dev: 0, func: 0, vendor: 0, device: 0, class: 4, subclass: 3, prog_if: 0, revision: 0, header_type: 0 };
        Hda {
            regs: Regs { base: 0, len: 0 },
            pci: dev,
            corb: Dma::empty(),
            rirb: Dma::empty(),
            corb_entries: 2,
            rirb_entries: 2,
            corb_wp: 0,
            rirb_rp: 0,
            ok64: false,
            use_imm: false,
            posbuf: Dma::empty(),
            cad: 0,
            afg: 1,
            widgets,
            out: None,
            more: Vec::new(),
            inp: None,
            pcm: [None, None],
            ctls: Vec::new(),
            automute: true,
            codec_vendor: 0,
            in_choices: Vec::new(),
            in_sel: 0,
            hp_plugged: false,
            dead: false,
            volume: [(100, 100), (100, 100)],
            afg_amp_in: AmpCaps::default(),
            afg_amp_out: AmpCaps::default(),
            afg_pcm: 0,
        }
    }
}

fn mw(nid: u8, wtype: u8, conns: &[u8], pincfg: u32, pincap: u32) -> Widget {
    let amp = AmpCaps { present: true, offset: 0x27, steps: 0x57, mute: true, step4: 1 };
    Widget {
        nid,
        wtype,
        caps: (wtype as u32) << 20 | 1 | (1 << 8) | (1 << 1) | (1 << 2),
        conns: conns.to_vec(),
        pincap,
        pincfg,
        amp_in: if wtype == W_PIN || wtype == W_IN || wtype == W_MIXER { amp } else { AmpCaps::default() },
        amp_out: if wtype != W_IN { amp } else { AmpCaps::default() },
        pcm: if wtype == W_OUT || wtype == W_IN { 0x1f_07ff } else { 0 },
    }
}

/// `hda.selftest=1`: run the parser on a 7.1 desktop codec (ALC889 style) and a laptop codec
/// (speaker, headphone, internal mic) whose pin configurations are typical BIOS defaults.
pub fn selftest() {
    let mut fail = 0;
    let mut check = |ok: bool, what: &str| {
        println!("hda-selftest: {} {}", if ok { "ok  " } else { "FAIL" }, what);
        if !ok {
            fail += 1;
        }
    };
    let out_pin = 1 << 4 | 1 << 2;
    let in_pin = 1 << 5 | 1 << 2;
    // Desktop: front 0x14, surround 0x15, CLFE 0x16, side 0x17 (sequences 0, 2, 1, 4: ALSA wants front/surround/CLFE/side).
    let desk = alloc::vec![
        mw(2, W_OUT, &[], 0, 0),
        mw(3, W_OUT, &[], 0, 0),
        mw(4, W_OUT, &[], 0, 0),
        mw(5, W_OUT, &[], 0, 0),
        mw(8, W_IN, &[0x18, 0x19, 0x1a], 0, 0),
        mw(0x14, W_PIN, &[2], 0x0101_4010, out_pin),
        mw(0x15, W_PIN, &[3], 0x0101_1012, out_pin),
        mw(0x16, W_PIN, &[4], 0x0101_6011, out_pin),
        mw(0x17, W_PIN, &[5], 0x0101_2014, out_pin),
        mw(0x1b, W_PIN, &[2, 3, 4, 5], 0x0221_1020, out_pin),
        mw(0x18, W_PIN, &[], 0x01a1_9040, in_pin),
        mw(0x19, W_PIN, &[], 0x02a1_9050, in_pin),
        mw(0x1a, W_PIN, &[], 0x0181_305f, in_pin),
    ];
    let mut h = Hda::model(desk);
    h.find_paths();
    h.assign_vols();
    h.build_controls();
    let outs: Vec<(&str, u8, u8, u8)> = h.paths(Dir::Out).iter().map(|p| (p.role, p.conv, p.chan, p.pin)).collect();
    println!("hda-selftest: desktop outputs {:?}", outs);
    check(outs == [("Master", 2, 0, 0x14), ("Surround", 3, 2, 0x15), ("CLFE", 4, 4, 0x16), ("Side", 5, 6, 0x17), ("Headphone", 2, 0, 0x1b)], "7.1: four line-out pairs on four converters, headphone mirrors the front pair");
    check(h.max_channels(Dir::Out) == 8, "7.1: eight channels");
    check(h.max_channels(Dir::In) == 2, "7.1: capture is stereo");
    check(h.formats(Dir::Out) == 7 && h.rate_supported(Dir::Out, 192000) && h.rate_supported(Dir::Out, 8000), "7.1: formats and 8k..192k rates follow the converters");
    check(h.inp.as_ref().is_some_and(|p| p.conv == 8 && p.pin == 0x18) && h.in_choices.len() == 3, "7.1: capture picks the first mic, three input choices");
    let names: Vec<&str> = h.ctls.iter().map(|c| c.name.as_str()).collect();
    check(names.contains(&"Master Playback Volume") && names.contains(&"CLFE Playback Switch") && names.contains(&"Side Playback Volume") && names.contains(&"Capture Source") && names.contains(&"Capture Volume"), "7.1: mixer controls named by role");
    check(!names.contains(&"Auto-Mute Mode"), "7.1: no auto-mute without a speaker");
    // Laptop: speaker (fixed), headphone jack, internal mic, two DACs.
    let lap = alloc::vec![
        mw(2, W_OUT, &[], 0, 0),
        mw(3, W_OUT, &[], 0, 0),
        mw(7, W_IN, &[0x12, 0x19], 0, 0),
        mw(0x14, W_PIN, &[2], 0x9017_0110, out_pin),
        mw(0x15, W_PIN, &[3, 2], 0x0221_1020, out_pin),
        mw(0x12, W_PIN, &[], 0x90a6_0130, in_pin),
        mw(0x19, W_PIN, &[], 0x03a1_1830, in_pin),
    ];
    let mut h = Hda::model(lap);
    h.find_paths();
    h.assign_vols();
    h.build_controls();
    let outs: Vec<(&str, u8, u8, u8)> = h.paths(Dir::Out).iter().map(|p| (p.role, p.conv, p.chan, p.pin)).collect();
    println!("hda-selftest: laptop outputs {:?}", outs);
    check(outs == [("Master", 2, 0, 0x14), ("Headphone", 3, 0, 0x15)], "laptop: speaker is the master path, headphone plays the same pair on its own converter");
    check(h.max_channels(Dir::Out) == 2, "laptop: stereo");
    check(h.inp.as_ref().is_some_and(|p| p.pin == 0x12) && h.in_choices.len() == 2, "laptop: internal mic is the default capture source");
    let names: Vec<&str> = h.ctls.iter().map(|c| c.name.as_str()).collect();
    check(names.contains(&"Auto-Mute Mode") && names.contains(&"Front Headphone Jack") && names.contains(&"Headphone Playback Volume"), "laptop: auto-mute, headphone jack and volume controls");
    check(!names.contains(&"Speaker Jack"), "laptop: no jack control for a fixed speaker");
    // A codec with only digital converters yields no analog path.
    let mut dig = mw(2, W_OUT, &[], 0, 0);
    dig.caps |= 1 << 9;
    let h2 = {
        let mut h = Hda::model(alloc::vec![dig, mw(3, W_PIN, &[2], 0x1856_0010, out_pin | 1 << 7)]);
        h.find_paths();
        h
    };
    check(h2.out.is_none(), "HDMI-style codec: digital converters are enumerated but give no playback path");
    // A hostile table: self-referencing connections and a long mixer chain terminate.
    let mut evil = alloc::vec![mw(2, W_MIXER, &[2, 3], 0, 0), mw(3, W_MIXER, &[2, 3, 4], 0, 0), mw(4, W_PIN, &[3], 0x0101_4010, out_pin)];
    evil[0].conns = alloc::vec![3];
    let mut h3 = Hda::model(evil);
    h3.find_paths();
    h3.assign_vols();
    h3.build_controls();
    check(h3.out.is_none(), "hostile connection loop: no path, no hang");
    stac9220_selftest(&mut check);
    posbuf_selftest(&mut check);
    println!("hda-selftest: {}", if fail == 0 { "PASSED" } else { "FAILED" });
}

/// RECONSTRUCTED model of the codec VirtualBox's DevHDA emulates (SigmaTel STAC9220/9221,
/// vendor id 83847680; nodes after the public STAC9220 datasheet and what Linux's patch_sigmatel.c
/// assumes: DACs 2-5, ADCs 6/7, SPDIF converters 8/9, ports A-G = pins 0x0a-0x10, SPDIF pins,
/// ADC input muxes 0x12/0x13, digital mic 0x15, mixer 0x1d).  It is NOT a capture from VirtualBox:
/// node numbers, connection lists and pin defaults are from memory of those sources and may differ
/// from the real device.  It checks that the path finder copes with that kind of graph: output pins
/// that can each reach all four DACs, ADCs behind selector nodes, digital converters to be skipped,
/// mute-only pin amplifiers.
fn stac9220_model() -> Vec<Widget> {
    let out_pin = 1 << 4 | 1 << 2 | 1 << 16;
    let in_pin = 1 << 5 | 1 << 2;
    let io_pin = out_pin | in_pin;
    let mute_only = AmpCaps { present: true, offset: 0, steps: 0, mute: true, step4: 0 };
    let mut w = alloc::vec![
        mw(2, W_OUT, &[], 0, 0),
        mw(3, W_OUT, &[], 0, 0),
        mw(4, W_OUT, &[], 0, 0),
        mw(5, W_OUT, &[], 0, 0),
        mw(6, W_IN, &[0x12], 0, 0),
        mw(7, W_IN, &[0x13], 0, 0),
        mw(8, W_OUT, &[], 0, 0),
        mw(9, W_IN, &[0x14], 0, 0),
        // Port A: headphone, front jack.  B: line out (rear).  C: line out (surround).  D: line in / mic.  E: line in.  F: line out (CLFE).  G: unused.
        mw(0x0a, W_PIN, &[2, 3, 4, 5], 0x0221_101f, out_pin | 1 << 3),
        mw(0x0b, W_PIN, &[2, 3, 4, 5], 0x0101_4010, out_pin),
        mw(0x0c, W_PIN, &[2, 3, 4, 5], 0x0101_4011, out_pin),
        mw(0x0d, W_PIN, &[2, 3, 4, 5], 0x01a1_3022, io_pin),
        mw(0x0e, W_PIN, &[], 0x0181_3021, in_pin),
        mw(0x0f, W_PIN, &[2, 3, 4, 5], 0x0101_4012, out_pin),
        mw(0x10, W_PIN, &[], 0x4000_00f0, 0),
        mw(0x11, W_PIN, &[8], 0x0145_1030, 1 << 4),
        mw(0x12, W_SELECTOR, &[0x0d, 0x0e, 0x0f, 0x15, 0x1d], 0, 0),
        mw(0x13, W_SELECTOR, &[0x0d, 0x0e, 0x0f, 0x15, 0x1d], 0, 0),
        mw(0x14, W_PIN, &[], 0x01c5_1040, in_pin),
        mw(0x15, W_PIN, &[], 0x40f0_00f0, in_pin),
        mw(0x1d, W_MIXER, &[2, 3, 4, 5], 0, 0),
    ];
    for x in w.iter_mut() {
        if x.nid == 8 || x.nid == 9 {
            x.caps |= 1 << 9; // digital
        }
        if x.wtype == W_PIN {
            x.amp_out = mute_only;
            x.amp_in = if x.pincap & 0x20 != 0 { AmpCaps { present: true, offset: 0, steps: 4, mute: true, step4: 3 } } else { AmpCaps::default() };
        }
    }
    w
}

fn stac9220_selftest(check: &mut impl FnMut(bool, &str)) {
    let mut h = Hda::model(stac9220_model());
    h.codec_vendor = 0x8384_7680;
    h.find_paths();
    h.assign_vols();
    h.build_controls();
    println!("hda-selftest: stac9220 (reconstructed) {}", h.report());
    let outs: Vec<(&str, u8, u8, u8)> = h.paths(Dir::Out).iter().map(|p| (p.role, p.conv, p.chan, p.pin)).collect();
    println!("hda-selftest: stac9220 outputs {:?}", outs);
    check(h.out.as_ref().is_some_and(|p| p.pin == 0x0b && p.conv == 2 && p.chan == 0), "stac9220: line-out port B on DAC 2 is the master path");
    check(outs.iter().filter(|o| o.2 != 0).map(|o| o.1).all(|c| (2..=5).contains(&c) && c != 2), "stac9220: surround pairs use other analog DACs");
    check(!outs.iter().any(|o| o.1 == 8 || o.1 == 9), "stac9220: S/PDIF converters never carry the stream");
    check(outs.iter().any(|o| o.3 == 0x0a), "stac9220: headphone port A has a path");
    check(h.has_volume(Dir::Out), "stac9220: DAC amplifier serves as volume (pin amps are mute-only)");
    let ic = h.inp.as_ref().map(|p| (p.conv, p.pin, p.nodes.len()));
    println!("hda-selftest: stac9220 capture {:?}, choices {}", ic, h.in_choices.len());
    check(h.inp.as_ref().is_some_and(|p| (p.conv == 6 || p.conv == 7) && p.nodes.len() == 3 && p.pin == 0x0d), "stac9220: capture ADC -> input mux -> mic/line port D");
    check(h.in_choices.len() == 2, "stac9220: capture choices through the mux: ports D and E (output-only port F and the unconnected digital mic are left out)");
    check(h.max_channels(Dir::Out) >= 2 && h.formats(Dir::Out) & 1 != 0 && h.rate_supported(Dir::Out, 48000), "stac9220: 16-bit stereo 48 kHz supported");
}

/// The position-buffer fallback: LPIB is used while it moves, the buffer only after it stayed stuck.
fn posbuf_selftest(check: &mut impl FnMut(bool, &str)) {
    let mut p = Pcm {
        dir: Dir::Out, sd: 0, tag: 1, ring: Dma::empty(), bdl: Dma::empty(), rate: 48000, fb: FRAME, ring_frames: RING_FRAMES, last_lpib: 0, pos_slot: Some(0), last_pos: 0,
        lpib_stuck: 0, pos_used: false, moved_bytes: 0, head: 0, running: true, xruns: 0, xrun_active: false,
    };
    // Healthy controller: both advance together; LPIB wins and the fallback never triggers.
    let mut ok = true;
    for i in 1..=20u32 {
        let l = i * 1024;
        ok &= p.pick_position(l, Some(l)) == l;
        p.last_lpib = l;
    }
    check(ok && !p.pos_used, "posbuf: healthy LPIB is used, fallback stays off");
    // Broken LPIB: stuck at 0 while the buffer moves.
    p.last_lpib = 0;
    p.last_pos = 0;
    let mut first = None;
    for i in 1..=12u32 {
        let r = p.pick_position(0, Some(i * 512));
        if p.pos_used && first.is_none() {
            first = Some(i);
        }
        p.last_lpib = r;
    }
    check(first == Some(8) && p.pos_used && p.pick_position(0, Some(7000)) == 7000, "posbuf: stuck LPIB switches to the position buffer after 8 looks");
    // A stale buffer (never written) must not drag a working LPIB back.
    let mut q = Pcm { dir: Dir::In, tag: 2, last_lpib: 0, last_pos: 0, lpib_stuck: 0, pos_used: false, ..p };
    let mut ok = true;
    for i in 1..=30u32 {
        ok &= q.pick_position(i * 256, Some(0)) == i * 256;
        q.last_lpib = i * 256;
    }
    check(ok && !q.pos_used, "posbuf: a constant (unwritten) buffer is ignored");
}
