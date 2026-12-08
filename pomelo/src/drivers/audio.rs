// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Audio devices for user space: OSS-style `/dev/dsp` and `/dev/mixer` on top
//! of the HDA driver.
//!
//! Everything is polled (see `drivers/mod.rs`).  Blocking `read`/`write`
//! sleep one timer tick at a time and look at the stream position after each
//! wake-up, so other tasks keep running while audio plays.  The timer tick
//! also calls [`on_tick`], which keeps the position accounting current (the
//! DMA position is a 32-bit window on a ring, so it has to be sampled often),
//! finishes a playback that was closed with data still queued, and wakes
//! `poll`/`select`/`epoll` waiters.
//!
//! The hardware always runs 16-bit stereo; the formats user space asks for
//! (8/16/32 bit, mono) are converted here.  The ring is counted in frames.

use super::hda::{self, Dir, Hda, FRAME, FRAGMENT_BYTES, RING_FRAMES};
use crate::errno::*;
use crate::fs::{self, FileObject, POLLIN, POLLOUT, POLL_WQ};
use crate::arch::pic;
use crate::sync::Spinlock;
use crate::task::signal;
mod alsa;
mod backend;

use backend::Backend;

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::any::Any;
use core::sync::atomic::{AtomicBool, Ordering};

pub const AFMT_U8: u32 = 0x8;
pub const AFMT_S16_LE: u32 = 0x10;
pub const AFMT_S16_BE: u32 = 0x20;
pub const AFMT_S8: u32 = 0x40;
pub const AFMT_U16_LE: u32 = 0x80;
pub const AFMT_U16_BE: u32 = 0x100;
pub const AFMT_S32_LE: u32 = 0x1000;
pub const AFMT_S32_BE: u32 = 0x2000;
pub const AFMT_S24_LE: u32 = 0x8000; // 24 significant bits in a 32-bit container
const FMT_MASK: u32 = AFMT_U8 | AFMT_S16_LE | AFMT_S16_BE | AFMT_S8 | AFMT_U16_LE | AFMT_U16_BE | AFMT_S32_LE | AFMT_S32_BE | AFMT_S24_LE;

/// Playback starts once this much is queued (or on SYNC/POST/close).
const START_FRAMES: u64 = RING_FRAMES / 4;
/// A stream whose position does not move for this long is dead (ticks).
const STALL_TICKS: u64 = 3 * pic::HZ;
/// Silence appended behind the last sample when draining, so that the host
/// side's own buffering cannot swallow the tail.
const DRAIN_PAD_MS: u64 = 100;

fn sample_bytes(fmt: u32) -> usize {
    match fmt {
        AFMT_U8 | AFMT_S8 => 1,
        AFMT_S16_LE | AFMT_S16_BE | AFMT_U16_LE | AFMT_U16_BE => 2,
        _ => 4,
    }
}

fn decode(fmt: u32, b: &[u8]) -> i16 {
    match fmt {
        AFMT_U8 => (b[0] as i16 - 128) << 8,
        AFMT_S8 => (b[0] as i8 as i16) << 8,
        AFMT_S16_LE => i16::from_le_bytes([b[0], b[1]]),
        AFMT_S16_BE => i16::from_be_bytes([b[0], b[1]]),
        AFMT_U16_LE => (u16::from_le_bytes([b[0], b[1]]) ^ 0x8000) as i16,
        AFMT_U16_BE => (u16::from_be_bytes([b[0], b[1]]) ^ 0x8000) as i16,
        AFMT_S32_LE => (i32::from_le_bytes([b[0], b[1], b[2], b[3]]) >> 16) as i16,
        AFMT_S32_BE => (i32::from_be_bytes([b[0], b[1], b[2], b[3]]) >> 16) as i16,
        _ => ((i32::from_le_bytes([b[0], b[1], b[2], b[3]]) << 8) >> 16) as i16, // S24_LE
    }
}

fn encode(fmt: u32, v: i16, out: &mut [u8]) {
    match fmt {
        AFMT_U8 => out[0] = ((v >> 8) + 128) as u8,
        AFMT_S8 => out[0] = (v >> 8) as u8,
        AFMT_S16_LE => out[..2].copy_from_slice(&v.to_le_bytes()),
        AFMT_S16_BE => out[..2].copy_from_slice(&v.to_be_bytes()),
        AFMT_U16_LE => out[..2].copy_from_slice(&((v as u16) ^ 0x8000).to_le_bytes()),
        AFMT_U16_BE => out[..2].copy_from_slice(&((v as u16) ^ 0x8000).to_be_bytes()),
        AFMT_S32_LE => out[..4].copy_from_slice(&((v as i32) << 16).to_le_bytes()),
        AFMT_S32_BE => out[..4].copy_from_slice(&((v as i32) << 16).to_be_bytes()),
        _ => out[..4].copy_from_slice(&((v as i32) << 8).to_le_bytes()),
    }
}

/// State of one direction, as seen by user space.
struct Side {
    /// Held by an open file.
    open: bool,
    /// Closed with data still queued: the stream plays on until `drain_target`
    /// frames have been moved, then stops by itself.
    drain_target: Option<u64>,
    prepared: bool,
    /// Hardware sample rate.
    rate: u32,
    /// Rate the application asked for when it differs from `rate`: playback is resampled (0 = no).
    urate: u32,
    /// Resampler state: position between `prev` and the next input frame (32.32), and the previous input frame.
    rs_pos: u64,
    rs_prev: [i16; 2],
    chans: u8,
    fmt: u32,
    /// Fragment size in user bytes, as set by SETFRAGMENT (reporting only).
    frag_user: u32,
    /// Playback paused/not yet allowed by SETTRIGGER.
    hold: bool,
    carry: [u8; 8],
    carry_len: usize,
    last_moved: u64,
    last_progress: u64,
    /// Bytes counted for GETOPTR/GETIPTR.
    blocks_base: u64,
    /// Silence frames still to be appended behind the data (draining).
    pad_left: u64,
    /// Size of the hardware buffer to program (OSS: all of it; ALSA: the negotiated buffer).
    ring_frames: u64,
    /// What the hardware stream carries: channels, and 32-bit containers instead of 16 bit.
    /// OSS always uses 2 / 16 bit and converts; ALSA negotiates them.
    hw_chans: u8,
    hw_wide: bool,
}

impl Side {
    const fn new() -> Side {
        Side {
            open: false,
            drain_target: None,
            prepared: false,
            rate: 8000,
            urate: 0,
            rs_pos: 0,
            rs_prev: [0; 2],
            chans: 1,
            fmt: AFMT_U8,
            frag_user: 0,
            hold: false,
            carry: [0; 8],
            carry_len: 0,
            last_moved: 0,
            last_progress: 0,
            blocks_base: 0,
            pad_left: 0,
            ring_frames: RING_FRAMES,
            hw_chans: 2,
            hw_wide: false,
        }
    }

    fn frame_size(&self) -> usize {
        self.chans as usize * sample_bytes(self.fmt)
    }
}

struct Card {
    hda: Backend,
    side: [Side; 2],
    alsa: [alsa::St; 2],
    /// Mixer events: how many were raised, and the numids of the latest ones.
    ev_seq: u64,
    ev_log: Vec<u32>,
    jack_state: Vec<i64>,
    /// Master mute (pseudo mixer channel `SOUND_MIXER_MUTE`): the level that was set before muting; the hardware is at 0 meanwhile.
    muted: Option<(u8, u8)>,
}

static CARD: Spinlock<Option<Card>> = Spinlock::new(None);
/// True while a thread is inside `with`: the timer tick must not touch the card then.
static IN_USE: AtomicBool = AtomicBool::new(false);
/// A stream is running: the tick has work to do.
static ACTIVE: AtomicBool = AtomicBool::new(false);
/// The codec has pins that report jack presence: the tick polls them.
static JACKS: AtomicBool = AtomicBool::new(false);
static JACK_TICKS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

fn with<R>(f: impl FnOnce(&mut Card) -> R) -> Result<R, Errno> {
    IN_USE.store(true, Ordering::Relaxed);
    let mut g = CARD.lock();
    let r = match g.as_mut() {
        Some(c) => {
            let r = f(c);
            ACTIVE.store(c.busy(), Ordering::Relaxed);
            Ok(r)
        }
        None => Err(ENODEV),
    };
    drop(g);
    IN_USE.store(false, Ordering::Relaxed);
    r
}

/// Find the controller and bring it up.  Safe to call when there is none.  Intel HD Audio comes first;
/// an AC'97 controller (what VirtualBox emulates by default) is the fallback.
pub fn init() {
    init_card();
    // The low memory set aside for an ISA card's DMA buffer goes back if no such card runs.
    crate::mm::phys::release_low_dma();
}

fn init_card() {
    let hda = match Hda::probe() {
        Ok(hda) => {
            let (out, inp) = (hda.has(Dir::Out), hda.has(Dir::In));
            println!("audio: Intel HD Audio, playback {}, capture {}", if out { "yes" } else { "no" }, if inp { "yes" } else { "no" });
            Some(Backend::Hda(hda))
        }
        Err(e) => {
            if e != ENODEV {
                println!("audio: cannot start the HD Audio controller (errno {})", e.0);
            }
            None
        }
    };
    let backend = match hda {
        Some(b) => b,
        None => match super::ac97::Ac97::probe() {
            Ok(a) => {
                println!("audio: Intel AC'97 ({})", a.chip());
                Backend::Ac97(a)
            }
            Err(e) => {
                if e != ENODEV {
                    println!("audio: cannot start the AC'97 controller (errno {})", e.0);
                }
                // No PCI audio started: an ISA Sound Blaster 16 (VirtualBox's third audio controller) may be there.
                // Probing ISA ports only happens without PCI audio hardware (or with sb16=1, never with sb16=0).
                if !super::sb16::wanted(super::sb16::pci_audio_present()) {
                    return;
                }
                match super::sb16::Sb16::probe() {
                    Ok(mut b) => {
                        println!("audio: Sound Blaster 16");
                        if super::sb16::SELFTEST.load(Ordering::Relaxed) {
                            b.selftest();
                        }
                        Backend::Sb16(b)
                    }
                    Err(e) => {
                        if e != ENODEV {
                            println!("audio: cannot start the Sound Blaster 16 (errno {})", e.0);
                        }
                        return;
                    }
                }
            }
        },
    };
    let mut card = Card { hda: backend, side: [Side::new(), Side::new()], alsa: [alsa::St::new(), alsa::St::new()], ev_seq: 0, ev_log: Vec::new(), jack_state: Vec::new(), muted: None };
    for d in [Dir::Out, Dir::In] {
        card.default_rate(d);
    }
    JACKS.store(card.hda.has_jacks(), Ordering::Relaxed);
    *CARD.lock() = Some(card);
}

/// Stop the streams, reset the controller and free all memory.
pub fn shutdown() {
    IN_USE.store(true, Ordering::Relaxed);
    let card = CARD.lock().take();
    IN_USE.store(false, Ordering::Relaxed);
    ACTIVE.store(false, Ordering::Relaxed);
    if let Some(mut c) = card {
        c.hda.shutdown();
    }
}

/// Is there an audio device?
pub fn present() -> bool {
    CARD.lock().is_some()
}

/// Timer tick (interrupt context; the interrupted code holds no locks unless
/// it is inside `with`, which `IN_USE` reports).
pub fn on_tick() {
    if IN_USE.load(Ordering::Relaxed) {
        return;
    }
    let jack_due = JACKS.load(Ordering::Relaxed) && JACK_TICKS.fetch_add(1, Ordering::Relaxed) % (pic::HZ / 4).max(1) == 0;
    let active = ACTIVE.load(Ordering::Relaxed);
    if !active && !jack_due {
        return;
    }
    let mut g = CARD.lock();
    if let Some(c) = g.as_mut() {
        if active {
            c.tick();
        }
        if jack_due {
            c.poll_jacks();
        }
        ACTIVE.store(c.busy(), Ordering::Relaxed);
    }
    drop(g);
    fs::notify(); // pollers re-check readiness
}

impl Card {
    /// A mixer element changed: tell everybody who reads the control device.
    fn push_event(&mut self, numid: u32) {
        self.ev_seq += 1;
        if self.ev_log.len() >= 64 {
            self.ev_log.remove(0);
        }
        self.ev_log.push(numid);
    }

    /// Jack plugging raises mixer events and drives the headphone auto-mute.
    fn poll_jacks(&mut self) {
        if self.hda.is_dead() {
            return;
        }
        for i in 0..self.hda.ctls().len() {
            if self.hda.ctls()[i].kind != hda::CtlKind::Jack {
                continue;
            }
            let now = self.hda.ctl_get(i).map_or(0, |v| v[0]);
            if self.jack_state.get(i).copied().unwrap_or(0) != now {
                self.jack_state.resize(self.hda.ctls().len(), 0);
                self.jack_state[i] = now;
                self.push_event(i as u32 + 1);
                println!("audio: {} {}", self.hda.ctls()[i].name, if now != 0 { "plugged" } else { "unplugged" });
            }
        }
        self.hda.automute_poll(false);
    }

    fn busy(&self) -> bool {
        self.hda.pcms().iter().flatten().any(|p| p.running)
    }

    /// Keep positions current, finish drains, give up on stalled streams.
    fn tick(&mut self) {
        let now = pic::ticks();
        for d in [Dir::Out, Dir::In] {
            let i = d as usize;
            let Some(pcm) = self.hda.pcm(i) else { continue };
            if !pcm.running {
                continue;
            }
            self.hda.service(d);
            if d == Dir::Out {
                self.feed_pad();
            }
            let pcm = self.hda.pcm(i).unwrap();
            let moved = pcm.moved();
            let s = &mut self.side[i];
            if moved != s.last_moved {
                s.last_moved = moved;
                s.last_progress = now;
            }
            if let Some(target) = s.drain_target {
                if moved >= target || now.saturating_sub(s.last_progress) > STALL_TICKS {
                    self.halt(d);
                }
            }
        }
    }

    /// Stop a direction and discard whatever it holds.
    fn halt(&mut self, d: Dir) {
        self.hda.stop(d);
        self.hda.forget(d);
        let s = &mut self.side[d as usize];
        s.prepared = false;
        s.carry_len = 0;
        s.drain_target = None;
        s.pad_left = 0;
        s.hold = false;
    }

    fn ensure_prepared(&mut self, d: Dir) -> Result<(), Errno> {
        if self.hda.is_dead() {
            return Err(EIO);
        }
        let s = &mut self.side[d as usize];
        if s.prepared {
            return Ok(());
        }
        self.hda.prepare(d, s.rate, s.hw_chans, s.hw_wide, s.ring_frames)?;
        s.prepared = true;
        s.rs_pos = u64::MAX; // resampler: unprimed
        s.last_moved = 0;
        s.last_progress = pic::ticks();
        s.blocks_base = 0;
        Ok(())
    }

    /// Rate a stream starts with (OSS default: 8000 Hz).
    fn default_rate(&mut self, d: Dir) {
        if !self.apply_rate(d, 8000) {
            self.side[d as usize].rate = 48000;
            self.side[d as usize].urate = 0;
        }
    }

    /// Pick the hardware rate (and, if the hardware cannot do the requested one but playback can be
    /// resampled, the resampling) for a requested rate.  False if the direction does not exist.
    fn apply_rate(&mut self, d: Dir, want: u32) -> bool {
        let want = want.clamp(4000, 192000);
        let soft = d == Dir::Out && self.hda.resamples_playback();
        let hw = if self.hda.rate_supported(d, want) {
            want
        } else if soft && self.hda.rate_supported(d, self.hda.soft_rate()) {
            self.hda.soft_rate() // resampled: 48 kHz is the one rate every AC'97 codec has (44.1 kHz for the SB16)
        } else if let Some(r) = self.hda.nearest_rate(d, want) {
            r
        } else {
            return false;
        };
        let urate = if soft && hw != want { want } else { 0 };
        let s = &self.side[d as usize];
        if s.rate != hw || s.urate != urate {
            self.halt(d);
            let s = &mut self.side[d as usize];
            s.rate = hw;
            s.urate = urate;
        }
        true
    }

    /// Hardware frames to the frames of the rate the application uses.
    fn to_user_frames(&self, d: Dir, frames: u64) -> u64 {
        let s = &self.side[d as usize];
        if s.urate != 0 && s.rate != 0 { frames * s.urate as u64 / s.rate as u64 } else { frames }
    }

    /// Playback with resampling (linear interpolation) from the application's rate to the hardware's.
    fn push_user_rs(&mut self, data: &[u8]) -> Result<usize, Errno> {
        self.ensure_prepared(Dir::Out)?;
        self.hda.service(Dir::Out);
        let s = &mut self.side[0];
        let (fmt, chans, sb) = (s.fmt, s.chans as usize, sample_bytes(s.fmt));
        let ufs = chans * sb;
        // Input frames advance by `step` (32.32) per output frame.
        let step = ((s.urate as u64) << 32) / s.rate.max(1) as u64;
        let max_out = ((1u64 << 32).div_ceil(step.max(1)) + 1).min(4096) as usize;
        let pcm = self.hda.pcm_mut(0).ok_or(ENODEV)?;
        let mut hw = [0u8; 4096];
        let mut hn = 0usize;
        let mut room = pcm.free() as usize;
        let mut consumed = 0usize;
        while consumed < data.len() {
            // Next whole input frame: the carried head plus the start of the data, or straight from the data.
            let mut frame = [0u8; 8];
            let used;
            if s.carry_len > 0 {
                let need = ufs - s.carry_len;
                if data.len() - consumed < need {
                    s.carry[s.carry_len..s.carry_len + data.len() - consumed].copy_from_slice(&data[consumed..]);
                    s.carry_len += data.len() - consumed;
                    consumed = data.len();
                    break;
                }
                frame[..s.carry_len].copy_from_slice(&s.carry[..s.carry_len]);
                frame[s.carry_len..ufs].copy_from_slice(&data[consumed..consumed + need]);
                used = need;
            } else if data.len() - consumed >= ufs {
                frame[..ufs].copy_from_slice(&data[consumed..consumed + ufs]);
                used = ufs;
            } else {
                let rest = data.len() - consumed;
                s.carry[..rest].copy_from_slice(&data[consumed..]);
                s.carry_len = rest;
                consumed = data.len();
                break;
            }
            if hn + max_out * FRAME > hw.len() {
                pcm.push(&hw[..hn]);
                room -= hn / FRAME;
                hn = 0;
            }
            if room < hn / FRAME + max_out {
                break; // the ring is full: this frame waits for the next call
            }
            let l = decode(fmt, &frame);
            let r = if chans == 2 { decode(fmt, &frame[sb..]) } else { l };
            if s.rs_pos == u64::MAX {
                s.rs_prev = [l, r]; // first frame after prepare: start at it
                s.rs_pos = 0;
            }
            while s.rs_pos < 1 << 32 {
                let f = s.rs_pos as i64;
                for (k, (p, c)) in [(s.rs_prev[0], l), (s.rs_prev[1], r)].into_iter().enumerate() {
                    let v = p as i64 + ((c as i64 - p as i64) * f >> 32);
                    hw[hn + k * 2..hn + k * 2 + 2].copy_from_slice(&(v as i16).to_le_bytes());
                }
                hn += FRAME;
                s.rs_pos += step;
            }
            s.rs_pos -= 1 << 32;
            s.rs_prev = [l, r];
            s.carry_len = 0;
            consumed += used;
        }
        if hn > 0 {
            pcm.push(&hw[..hn]);
        }
        if !pcm.running && !s.hold && pcm.queued() >= START_FRAMES {
            self.hda.start(Dir::Out);
        }
        Ok(consumed)
    }

    /// Convert user data and queue as much as fits; returns user bytes consumed.
    fn push_user(&mut self, data: &[u8]) -> Result<usize, Errno> {
        if self.side[0].urate != 0 {
            return self.push_user_rs(data);
        }
        self.ensure_prepared(Dir::Out)?;
        self.hda.service(Dir::Out);
        let s = &mut self.side[0];
        let (fmt, chans, sb) = (s.fmt, s.chans as usize, sample_bytes(s.fmt));
        let ufs = chans * sb;
        let pcm = self.hda.pcm_mut(0).ok_or(ENODEV)?;
        let mut consumed = 0usize;
        let mut hw = [0u8; 4096];
        let convert = |src: &[u8], frames: usize, hw: &mut [u8]| {
            for f in 0..frames {
                let l = decode(fmt, &src[f * ufs..]);
                let r = if chans == 2 { decode(fmt, &src[f * ufs + sb..]) } else { l };
                hw[f * FRAME..f * FRAME + 2].copy_from_slice(&l.to_le_bytes());
                hw[f * FRAME + 2..f * FRAME + 4].copy_from_slice(&r.to_le_bytes());
            }
        };
        if s.carry_len > 0 {
            let need = ufs - s.carry_len;
            if data.len() < need {
                s.carry[s.carry_len..s.carry_len + data.len()].copy_from_slice(data);
                s.carry_len += data.len();
                return Ok(data.len());
            }
            if pcm.free() == 0 {
                return Ok(0);
            }
            let mut frame = [0u8; 8];
            frame[..s.carry_len].copy_from_slice(&s.carry[..s.carry_len]);
            frame[s.carry_len..ufs].copy_from_slice(&data[..need]);
            convert(&frame, 1, &mut hw);
            pcm.push(&hw[..FRAME]);
            consumed = need;
            s.carry_len = 0;
        }
        loop {
            let rest = &data[consumed..];
            let whole = rest.len() / ufs;
            let n = whole.min(pcm.free() as usize).min(hw.len() / FRAME);
            if n == 0 {
                break;
            }
            convert(rest, n, &mut hw);
            pcm.push(&hw[..n * FRAME]);
            consumed += n * ufs;
        }
        let rest = data.len() - consumed;
        if rest > 0 && rest < ufs {
            s.carry[..rest].copy_from_slice(&data[consumed..]);
            s.carry_len = rest;
            consumed += rest;
        }
        if !pcm.running && !s.hold && pcm.queued() >= START_FRAMES {
            self.hda.start(Dir::Out);
        }
        Ok(consumed)
    }

    /// Fetch captured frames, converted for the user; returns user bytes.
    fn pull_user(&mut self, out: &mut [u8]) -> Result<usize, Errno> {
        self.ensure_prepared(Dir::In)?;
        if !self.hda.pcm(1).is_some_and(|p| p.running) {
            self.hda.start(Dir::In);
        }
        self.hda.service(Dir::In);
        let s = &self.side[1];
        let (fmt, chans, sb) = (s.fmt, s.chans as usize, sample_bytes(s.fmt));
        let ufs = chans * sb;
        let pcm = self.hda.pcm_mut(1).ok_or(ENODEV)?;
        let mut hw = [0u8; 4096];
        let mut done = 0usize;
        while out.len() - done >= ufs {
            let want = ((out.len() - done) / ufs).min(hw.len() / FRAME);
            let n = pcm.pull(&mut hw[..want * FRAME]);
            if n == 0 {
                break;
            }
            for f in 0..n {
                let l = i16::from_le_bytes([hw[f * FRAME], hw[f * FRAME + 1]]);
                let r = i16::from_le_bytes([hw[f * FRAME + 2], hw[f * FRAME + 3]]);
                let at = done + f * ufs;
                if chans == 2 {
                    encode(fmt, l, &mut out[at..]);
                    encode(fmt, r, &mut out[at + sb..]);
                } else {
                    encode(fmt, ((l as i32 + r as i32) / 2) as i16, &mut out[at..]);
                }
            }
            done += n * ufs;
        }
        Ok(done)
    }

    /// Wait-loop helper: has the stream's position stopped moving for too long?
    fn stalled(&mut self, d: Dir) -> bool {
        self.hda.service(d);
        let Some(pcm) = self.hda.pcm(d as usize) else { return true };
        let (moved, running) = (pcm.moved(), pcm.running);
        let s = &mut self.side[d as usize];
        let now = pic::ticks();
        if moved != s.last_moved || !running {
            s.last_moved = moved;
            s.last_progress = now;
        }
        running && now.saturating_sub(s.last_progress) > STALL_TICKS
    }

    /// Append silence behind the data (as much as fits now).
    fn feed_pad(&mut self) {
        let left = self.side[0].pad_left;
        if left == 0 {
            return;
        }
        let Some(pcm) = self.hda.pcm_mut(0) else { return };
        let n = left.min(pcm.free());
        let zeros = [0u8; 4096];
        let mut bytes = n as usize * FRAME;
        while bytes > 0 {
            let k = bytes.min(zeros.len());
            pcm.push(&zeros[..k]);
            bytes -= k;
        }
        self.side[0].pad_left = left - n;
    }

    /// Make sure queued playback runs to its end, followed by a little
    /// silence.  Returns the frame count at which everything has been played.
    fn begin_drain(&mut self) -> Option<u64> {
        let pcm = self.hda.pcm_mut(0)?;
        if pcm.queued() == 0 {
            return None;
        }
        let pad = pcm.rate as u64 * DRAIN_PAD_MS / 1000;
        let end = pcm.head + pad;
        self.side[0].pad_left = pad;
        self.feed_pad();
        self.hda.start(Dir::Out);
        self.side[0].hold = false;
        Some(end)
    }

    fn user_bytes_per_hw_frame(&self, d: Dir) -> (usize, u64) {
        let s = &self.side[d as usize];
        (s.frame_size(), RING_FRAMES)
    }
}

/// Sleep until the next timer tick (or a wake-up); `EINTR` if a signal is pending.
fn wait_tick() -> Result<(), Errno> {
    if signal::pending() {
        return Err(EINTR);
    }
    POLL_WQ.sleep_until(Some(pic::ticks() + 1));
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Dsp,
    Mixer,
    /// ALSA: /dev/snd/controlC0, pcmC0D0p, pcmC0D0c
    Control,
    PcmP,
    PcmC,
    /// ALSA timer (/dev/snd/timer): only what alsa-lib needs to accept `period_event` (see `timer_ioctl`)
    Timer,
}

impl Kind {
    fn is_pcm(self) -> bool {
        matches!(self, Kind::PcmP | Kind::PcmC)
    }
}

pub struct AudioFile {
    kind: Kind,
    rd: bool,
    wr: bool,
    /// Control device: mixer events up to this sequence number have been read.
    ev: core::sync::atomic::AtomicU64,
}

/// `open("/dev/dsp" | "/dev/mixer")`.  `node` is the `Dev::Audio` index.
pub fn open(node: u8, flags: u32, path: alloc::string::String) -> Result<Arc<fs::File>, Errno> {
    if !present() {
        // No HD Audio card: a USB speaker, if there is one, answers /dev/dsp.
        return super::usb::uac::open_dsp(node, flags, path);
    }
    let acc = flags & fs::O_ACCMODE;
    let (kind, rd, wr) = match node {
        0 => (Kind::Dsp, acc != fs::O_WRONLY, acc != 0),
        1 => (Kind::Mixer, false, false),
        2 => (Kind::Control, false, false),
        3 => (Kind::PcmP, false, true),
        4 => (Kind::PcmC, true, false),
        5 => (Kind::Timer, true, true),
        _ => return Err(ENODEV),
    };
    if kind == Kind::Dsp || kind.is_pcm() {
        let nonblock = flags & fs::O_NONBLOCK != 0;
        let mut tries = 0u64;
        loop {
            let r = with(|c| {
                let dirs: [(bool, Dir); 2] = [(wr, Dir::Out), (rd, Dir::In)];
                for (want, d) in dirs {
                    if want && !c.hda.has(d) {
                        return Err(ENODEV);
                    }
                }
                // A closed playback may still be draining: wait for it.
                let busy_drain = dirs.iter().any(|&(w, d)| w && c.side[d as usize].drain_target.is_some());
                if busy_drain {
                    return Ok(false);
                }
                if dirs.iter().any(|&(w, d)| w && c.side[d as usize].open) {
                    return Err(EBUSY);
                }
                for (want, d) in dirs {
                    if !want {
                        continue;
                    }
                    c.halt(d);
                    c.side[d as usize].open = true;
                    c.default_rate(d);
                    let s = &mut c.side[d as usize];
                    s.chans = 1;
                    s.fmt = AFMT_U8;
                    s.frag_user = 0;
                    s.ring_frames = RING_FRAMES;
                    s.hw_chans = 2;
                    s.hw_wide = false;
                    if kind.is_pcm() {
                        alsa::opened(c, d);
                    }
                }
                Ok(true)
            })??;
            if r {
                break;
            }
            if nonblock {
                return Err(EBUSY);
            }
            tries += 1;
            if tries > 20 * pic::HZ {
                return Err(EBUSY);
            }
            wait_tick()?;
        }
    }
    let ev = core::sync::atomic::AtomicU64::new(with(|c| c.ev_seq).unwrap_or(0));
    Ok(fs::File::object_at(Arc::new(AudioFile { kind, rd, wr, ev }), flags, path))
}

impl Drop for AudioFile {
    fn drop(&mut self) {
        if self.kind.is_pcm() {
            // ALSA drops what is queued when the device is closed.
            let d = if self.kind == Kind::PcmC { Dir::In } else { Dir::Out };
            let _ = with(|c| {
                c.halt(d);
                c.side[d as usize].open = false;
                c.alsa[d as usize] = alsa::St::new();
            });
            return;
        }
        if self.kind != Kind::Dsp {
            return;
        }
        let _ = with(|c| {
            if self.rd {
                c.halt(Dir::In);
                c.side[1].open = false;
            }
            if self.wr {
                let drain = c.begin_drain();
                let s = &mut c.side[0];
                s.open = false;
                match drain {
                    Some(target) => s.drain_target = Some(target),
                    None => c.halt(Dir::Out),
                }
            }
        });
    }
}

impl FileObject for AudioFile {
    fn read(&self, out: &mut [u8], nonblock: bool) -> Result<usize, Errno> {
        if self.kind == Kind::Timer {
            return Err(EAGAIN); // no timer events: PCM wake-ups come from the PCM descriptor itself
        }
        if self.kind == Kind::Control {
            // `struct snd_ctl_event`: type 0 (element), mask (1 = value), element id.
            if out.len() < 72 {
                return Err(EINVAL);
            }
            loop {
                let n = with(|c| {
                    let seen = self.ev.load(Ordering::Relaxed);
                    let pending = (c.ev_seq - seen).min(c.ev_log.len() as u64) as usize;
                    let take = pending.min(out.len() / 72);
                    let first = c.ev_log.len() - pending;
                    for k in 0..take {
                        let numid = c.ev_log[first + k];
                        let name = c.hda.ctls().get(numid as usize - 1).map(|e| e.name.clone()).unwrap_or_default();
                        let rec = &mut out[k * 72..(k + 1) * 72];
                        rec.fill(0);
                        rec[4..8].copy_from_slice(&1u32.to_le_bytes());
                        put_elem_id(rec, 8, numid, &name);
                    }
                    // Whatever did not fit stays pending; events lost to the log size are dropped.
                    self.ev.store(c.ev_seq - (pending - take) as u64, Ordering::Relaxed);
                    take
                })?;
                if n > 0 {
                    return Ok(n * 72);
                }
                if nonblock {
                    return Err(EAGAIN);
                }
                wait_tick()?;
            }
        }
        if self.kind == Kind::PcmC {
            return alsa::read_frames(Dir::In, out, nonblock).map(|f| f * alsa::user_frame_bytes(Dir::In));
        }
        if !self.rd {
            return Err(EINVAL);
        }
        let ufs = with(|c| c.side[1].frame_size())?;
        if out.len() < ufs {
            return Err(EINVAL);
        }
        let mut got = 0usize;
        loop {
            let n = with(|c| c.pull_user(&mut out[got..]))??;
            got += n;
            if out.len() - got < ufs {
                return Ok(got);
            }
            if nonblock {
                return if got > 0 { Ok(got) } else { Err(EAGAIN) };
            }
            if let Err(e) = wait_tick() {
                return if got > 0 { Ok(got) } else { Err(e) };
            }
            if with(|c| c.stalled(Dir::In))? {
                return if got > 0 { Ok(got) } else { Err(EIO) };
            }
        }
    }

    fn write(&self, buf: &[u8], nonblock: bool) -> Result<usize, Errno> {
        if self.kind == Kind::PcmP {
            return alsa::write_frames(Dir::Out, buf, nonblock).map(|f| f * alsa::user_frame_bytes(Dir::Out));
        }
        if !self.wr {
            return Err(EINVAL);
        }
        let mut done = 0usize;
        while done < buf.len() {
            let n = with(|c| c.push_user(&buf[done..]))??;
            done += n;
            if done == buf.len() {
                break;
            }
            if nonblock {
                return if done > 0 { Ok(done) } else { Err(EAGAIN) };
            }
            if let Err(e) = wait_tick() {
                return if done > 0 { Ok(done) } else { Err(e) };
            }
            if with(|c| c.stalled(Dir::Out))? {
                return if done > 0 { Ok(done) } else { Err(EIO) };
            }
        }
        Ok(done)
    }

    fn poll(&self) -> u32 {
        if self.kind == Kind::Timer {
            return 0;
        }
        if self.kind == Kind::Control {
            return with(|c| if c.ev_seq > self.ev.load(Ordering::Relaxed) { POLLIN } else { 0 }).unwrap_or(fs::POLLERR);
        }
        if self.kind.is_pcm() {
            return alsa::poll(if self.kind == Kind::PcmC { Dir::In } else { Dir::Out });
        }
        let r = with(|c| {
            let mut ev = 0;
            if self.wr {
                c.hda.service(Dir::Out);
                let pcm = c.hda.pcm(0);
                if pcm.is_some_and(|p| p.free() >= (FRAGMENT_BYTES / FRAME) as u64) {
                    ev |= POLLOUT;
                }
            }
            if self.rd {
                // Like Linux OSS: asking for readiness starts the capture.
                if c.ensure_prepared(Dir::In).is_ok() && !c.hda.pcm(1).is_some_and(|p| p.running) {
                    c.hda.start(Dir::In);
                }
                c.hda.service(Dir::In);
                if c.hda.pcm(1).is_some_and(|p| p.available() >= (FRAGMENT_BYTES / FRAME / 2) as u64) {
                    ev |= POLLIN;
                }
            }
            ev
        });
        r.unwrap_or(fs::POLLERR)
    }

    fn mode(&self) -> u32 {
        0o020666
    }

    fn label(&self) -> &'static str {
        match self.kind {
            Kind::Dsp => "/dev/dsp",
            Kind::Mixer => "/dev/mixer",
            Kind::Control => "/dev/snd/controlC0",
            Kind::PcmP => "/dev/snd/pcmC0D0p",
            Kind::PcmC => "/dev/snd/pcmC0D0c",
            Kind::Timer => "/dev/snd/timer",
        }
    }

    fn readable_bytes(&self) -> Option<usize> {
        if !self.rd {
            return None;
        }
        with(|c| {
            c.hda.service(Dir::In);
            let n = c.hda.pcm(1).map_or(0, |p| p.available()) as usize;
            n * c.side[1].frame_size()
        })
        .ok()
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

// ---------------------------------------------------------------------------
// ioctl
// ---------------------------------------------------------------------------

const fn io(dir: u32, ty: u8, nr: u8, size: u32) -> u32 {
    dir << 30 | size << 16 | (ty as u32) << 8 | nr as u32
}
const R: u32 = 2;
const W: u32 = 1;
const SNDCTL_DSP_RESET: u32 = io(0, b'P', 0, 0);
const SNDCTL_DSP_SYNC: u32 = io(0, b'P', 1, 0);
const SNDCTL_DSP_SPEED: u32 = io(R | W, b'P', 2, 4);
const SNDCTL_DSP_STEREO: u32 = io(R | W, b'P', 3, 4);
const SNDCTL_DSP_GETBLKSIZE: u32 = io(R | W, b'P', 4, 4);
const SNDCTL_DSP_SETFMT: u32 = io(R | W, b'P', 5, 4);
const SNDCTL_DSP_CHANNELS: u32 = io(R | W, b'P', 6, 4);
const SNDCTL_DSP_POST: u32 = io(0, b'P', 8, 0);
const SNDCTL_DSP_SUBDIVIDE: u32 = io(R | W, b'P', 9, 4);
const SNDCTL_DSP_SETFRAGMENT: u32 = io(R | W, b'P', 10, 4);
const SNDCTL_DSP_GETFMTS: u32 = io(R, b'P', 11, 4);
const SNDCTL_DSP_GETOSPACE: u32 = io(R, b'P', 12, 16);
const SNDCTL_DSP_GETISPACE: u32 = io(R, b'P', 13, 16);
pub const SNDCTL_DSP_NONBLOCK: u32 = io(0, b'P', 14, 0);
const SNDCTL_DSP_GETCAPS: u32 = io(R, b'P', 15, 4);
const SNDCTL_DSP_GETTRIGGER: u32 = io(R, b'P', 16, 4);
const SNDCTL_DSP_SETTRIGGER: u32 = io(W, b'P', 16, 4);
const SNDCTL_DSP_GETIPTR: u32 = io(R, b'P', 17, 12);
const SNDCTL_DSP_GETOPTR: u32 = io(R, b'P', 18, 12);
const SNDCTL_DSP_GETODELAY: u32 = io(R, b'P', 23, 4);

const DSP_CAP_DUPLEX: i32 = 0x100;
const DSP_CAP_BATCH: i32 = 0x400;
const DSP_CAP_TRIGGER: i32 = 0x1000;

fn geti(buf: &[u8]) -> i32 {
    i32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]])
}

fn puti(buf: &mut [u8], at: usize, v: i32) {
    buf[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

/// `ioctl` on an audio descriptor.  `buf` holds the argument as the request's
/// size field describes it (already copied in when the request writes) and is
/// copied back to user space afterwards when the request reads.
pub fn ioctl(f: &AudioFile, req: u32, buf: &mut [u8]) -> Result<i64, Errno> {
    let ty = (req >> 8) as u8;
    if f.kind == Kind::Timer {
        return timer_ioctl(req, buf);
    }
    match f.kind {
        Kind::PcmP | Kind::PcmC => return alsa::pcm_ioctl(f, req, buf),
        Kind::Control => return alsa::ctl_ioctl(req, buf),
        _ => {}
    }
    if ty == b'M' {
        return mixer_ioctl(req, buf);
    }
    if ty != b'P' || f.kind != Kind::Dsp {
        return Err(ENOTTY);
    }
    let (rd, wr) = (f.rd, f.wr);
    let need = (req >> 16 & 0x3fff) as usize;
    if buf.len() < need {
        return Err(EINVAL);
    }
    let sides = |c: &Card| -> Vec<Dir> {
        let mut v = Vec::new();
        if wr && c.hda.has(Dir::Out) {
            v.push(Dir::Out);
        }
        if rd && c.hda.has(Dir::In) {
            v.push(Dir::In);
        }
        v
    };
    match req {
        SNDCTL_DSP_RESET => with(|c| {
            for d in sides(c) {
                c.halt(d);
            }
            0
        }),
        SNDCTL_DSP_SYNC => {
            if wr {
                sync()?;
            }
            Ok(0)
        }
        SNDCTL_DSP_POST => with(|c| {
            if wr {
                c.side[0].hold = false;
                if c.hda.pcm(0).is_some_and(|p| p.queued() > 0) {
                    c.hda.start(Dir::Out);
                }
            }
            0
        }),
        SNDCTL_DSP_SPEED => {
            let want = geti(buf).max(0) as u32;
            with(|c| {
                for d in sides(c) {
                    if want == 0 {
                        continue; // query only
                    }
                    c.apply_rate(d, want);
                }
                let cur = sides(c).first().map_or(0, |&d| {
                    let s = &c.side[d as usize];
                    if s.urate != 0 { s.urate } else { s.rate }
                });
                puti(buf, 0, cur as i32);
                0
            })
        }
        SNDCTL_DSP_CHANNELS | SNDCTL_DSP_STEREO => {
            let v = geti(buf);
            with(|c| {
                let ds = sides(c);
                let chans = if req == SNDCTL_DSP_STEREO { if v != 0 { 2 } else { 1 } } else if v <= 1 { 1 } else { 2 };
                for &d in &ds {
                    if v != 0 || req == SNDCTL_DSP_STEREO {
                        let s = &mut c.side[d as usize];
                        if s.chans != chans {
                            c.halt(d);
                            c.side[d as usize].chans = chans;
                        }
                    }
                }
                let cur = ds.first().map_or(1, |&d| c.side[d as usize].chans);
                puti(buf, 0, if req == SNDCTL_DSP_STEREO { (cur == 2) as i32 } else { cur as i32 });
                0
            })
        }
        SNDCTL_DSP_SETFMT => {
            let v = geti(buf) as u32;
            with(|c| {
                let ds = sides(c);
                if v != 0 && v.count_ones() == 1 && v & FMT_MASK != 0 {
                    for &d in &ds {
                        let s = &mut c.side[d as usize];
                        if s.fmt != v {
                            c.halt(d);
                            c.side[d as usize].fmt = v;
                        }
                    }
                }
                puti(buf, 0, ds.first().map_or(0, |&d| c.side[d as usize].fmt) as i32);
                0
            })
        }
        SNDCTL_DSP_GETFMTS => {
            puti(buf, 0, FMT_MASK as i32);
            Ok(0)
        }
        SNDCTL_DSP_GETBLKSIZE => with(|c| {
            let d = sides(c).first().copied().unwrap_or(Dir::Out);
            let s = &c.side[d as usize];
            puti(buf, 0, frag_size(s) as i32);
            0
        }),
        SNDCTL_DSP_SETFRAGMENT => {
            let v = geti(buf) as u32;
            let shift = (v & 0xffff).clamp(6, 16);
            with(|c| {
                for d in sides(c) {
                    c.side[d as usize].frag_user = 1 << shift;
                }
                0
            })
        }
        SNDCTL_DSP_SUBDIVIDE => Ok(0),
        SNDCTL_DSP_GETOSPACE | SNDCTL_DSP_GETISPACE => {
            let d = if req == SNDCTL_DSP_GETOSPACE { Dir::Out } else { Dir::In };
            if (d == Dir::Out && !wr) || (d == Dir::In && !rd) {
                return Err(EINVAL);
            }
            with(|c| {
                c.hda.service(d);
                let Some(p) = c.hda.pcm(d as usize) else { return Err(ENODEV) };
                let (ufs, _) = c.user_bytes_per_hw_frame(d);
                let frames = if d == Dir::Out { p.free() } else { p.available() };
                let bytes = c.to_user_frames(d, frames) as usize * ufs;
                let frag = frag_size(&c.side[d as usize]) as usize;
                let total = c.to_user_frames(d, RING_FRAMES) as usize * ufs;
                puti(buf, 0, (bytes / frag) as i32);
                puti(buf, 4, (total / frag) as i32);
                puti(buf, 8, frag as i32);
                puti(buf, 12, bytes as i32);
                Ok(0)
            })?
        }
        SNDCTL_DSP_GETODELAY => with(|c| {
            c.hda.service(Dir::Out);
            let q = c.to_user_frames(Dir::Out, c.hda.pcm(0).map_or(0, |p| p.queued())) as usize * c.side[0].frame_size();
            puti(buf, 0, q as i32);
            0
        }),
        SNDCTL_DSP_GETCAPS => with(|c| {
            let duplex = c.hda.has(Dir::Out) && c.hda.has(Dir::In);
            puti(buf, 0, 1 | DSP_CAP_BATCH | DSP_CAP_TRIGGER | if duplex { DSP_CAP_DUPLEX } else { 0 });
            0
        }),
        SNDCTL_DSP_SETTRIGGER => {
            let v = geti(buf);
            with(|c| {
                if wr && c.hda.has(Dir::Out) {
                    if v & 2 != 0 {
                        c.side[0].hold = false;
                        if c.hda.pcm(0).is_some_and(|p| p.queued() > 0) {
                            let _ = c.ensure_prepared(Dir::Out);
                            c.hda.start(Dir::Out);
                        }
                    } else {
                        c.side[0].hold = true;
                        c.hda.stop(Dir::Out);
                    }
                }
                if rd && c.hda.has(Dir::In) {
                    if v & 1 != 0 {
                        if c.ensure_prepared(Dir::In).is_ok() {
                            c.hda.start(Dir::In);
                        }
                    } else {
                        c.hda.stop(Dir::In);
                    }
                }
                0
            })
        }
        SNDCTL_DSP_GETTRIGGER => with(|c| {
            let o = c.hda.pcm(0).is_some_and(|p| p.running) as i32 * 2;
            let i = c.hda.pcm(1).is_some_and(|p| p.running) as i32;
            puti(buf, 0, o | i);
            0
        }),
        SNDCTL_DSP_GETOPTR | SNDCTL_DSP_GETIPTR => {
            let d = if req == SNDCTL_DSP_GETOPTR { Dir::Out } else { Dir::In };
            with(|c| {
                c.hda.service(d);
                let Some(p) = c.hda.pcm(d as usize) else { return Err(ENODEV) };
                let ufs = c.side[d as usize].frame_size() as u64;
                let moved = p.moved() * ufs;
                let frag = frag_size(&c.side[d as usize]) as u64;
                let blocks = moved / frag - c.side[d as usize].blocks_base.min(moved / frag);
                c.side[d as usize].blocks_base = moved / frag;
                puti(buf, 0, moved as i32);
                puti(buf, 4, blocks as i32);
                puti(buf, 8, (moved % (RING_FRAMES * ufs)) as i32);
                Ok(0)
            })?
        }
        _ => Err(ENOTTY),
    }
}

/// Fragment size in user bytes: what SETFRAGMENT asked for, else the hardware's.
fn frag_size(s: &Side) -> u32 {
    if s.frag_user != 0 {
        return s.frag_user;
    }
    // A hardware fragment holds FRAGMENT_BYTES / FRAME frames.
    (FRAGMENT_BYTES / FRAME * s.frame_size()) as u32
}

/// `SNDCTL_DSP_SYNC`: wait until everything queued has been played, then stop.
fn sync() -> Result<(), Errno> {
    let target = with(|c| {
        c.side[0].hold = false;
        c.begin_drain()
    })?;
    let Some(target) = target else { return Ok(()) };
    loop {
        let done = with(|c| {
            c.hda.service(Dir::Out);
            c.feed_pad();
            let moved = c.hda.pcm(0).map_or(target, |p| p.moved());
            if moved >= target || c.stalled(Dir::Out) {
                c.halt(Dir::Out);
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

// ALSA timer ----------------------------------------------------------------

/// `/dev/snd/timer`: alsa-lib opens it when a PCM asks for `period_event` (PulseAudio does, because it turns timer scheduling off inside VMs) and
/// issues PVERSION, TREAD, SELECT, PARAMS and START; without the node `snd_pcm_sw_params` fails with ENOENT.  The timer never fires and has
/// no events: PulseAudio waits on the PCM descriptor.  Every request is accepted; PVERSION answers 2.0.7.
fn timer_ioctl(req: u32, buf: &mut [u8]) -> Result<i64, Errno> {
    if (req >> 8) as u8 != b'T' {
        return Err(ENOTTY);
    }
    if req & 0xff == 0 && buf.len() >= 4 {
        buf[..4].copy_from_slice(&0x0002_0007u32.to_le_bytes());
    }
    Ok(0)
}

// Mixer ---------------------------------------------------------------------

const SOUND_MIXER_VOLUME: u8 = 0;
const SOUND_MIXER_PCM: u8 = 4;
const SOUND_MIXER_MIC: u8 = 7;
const SOUND_MIXER_RECLEV: u8 = 11;
const SOUND_MIXER_IGAIN: u8 = 12;
/// Pomelo extension (no OSS equivalent): master mute, read/write int 0/1.  Unmuting restores the level that was set before; a volume write unmutes.
const SOUND_MIXER_MUTE: u8 = 0xf0;
const SOUND_MIXER_RECSRC: u8 = 0xff;
const SOUND_MIXER_DEVMASK: u8 = 0xfe;
const SOUND_MIXER_RECMASK: u8 = 0xfd;
const SOUND_MIXER_CAPS: u8 = 0xfc;
const SOUND_MIXER_STEREODEVS: u8 = 0xfb;
const SOUND_MIXER_INFO: u32 = io(R, b'M', 101, 92);

fn mixer_ioctl(req: u32, buf: &mut [u8]) -> Result<i64, Errno> {
    if req == SOUND_MIXER_INFO {
        if buf.len() < 92 {
            return Err(EINVAL);
        }
        buf[..92].fill(0);
        let (id, _, _, mixer, _) = with(|c| c.hda.names())?;
        buf[..id.len().min(15)].copy_from_slice(&id.as_bytes()[..id.len().min(15)]);
        let name = mixer.as_bytes();
        buf[16..16 + name.len().min(31)].copy_from_slice(&name[..name.len().min(31)]);
        return Ok(0);
    }
    let (nr, dir) = ((req & 0xff) as u8, req >> 30);
    if buf.len() < 4 || dir & R == 0 {
        return Err(ENOTTY);
    }
    let write = dir & W != 0;
    with(|c| {
        let out = (SOUND_MIXER_VOLUME, SOUND_MIXER_PCM);
        let has_out = c.hda.has_volume(Dir::Out);
        let has_in = c.hda.has_volume(Dir::In);
        let devmask = if has_out { 1 << out.0 | 1 << out.1 } else { 0 } | if has_in { 1 << SOUND_MIXER_RECLEV | 1 << SOUND_MIXER_IGAIN } else { 0 };
        match nr {
            SOUND_MIXER_DEVMASK | SOUND_MIXER_STEREODEVS => puti(buf, 0, devmask),
            SOUND_MIXER_RECMASK => puti(buf, 0, if has_in { 1 << SOUND_MIXER_MIC } else { 0 }),
            SOUND_MIXER_RECSRC => puti(buf, 0, if has_in { 1 << SOUND_MIXER_MIC } else { 0 }),
            SOUND_MIXER_CAPS => puti(buf, 0, 0),
            SOUND_MIXER_MUTE => {
                if !has_out {
                    return Err(EINVAL);
                }
                if write {
                    let want = geti(buf) != 0;
                    match (want, c.muted) {
                        (true, None) => {
                            let cur = c.hda.get_volume(Dir::Out);
                            c.hda.set_volume(Dir::Out, 0, 0);
                            c.muted = Some(cur);
                        }
                        (false, Some((l, r))) => {
                            c.muted = None;
                            c.hda.set_volume(Dir::Out, l, r);
                        }
                        _ => {}
                    }
                }
                puti(buf, 0, c.muted.is_some() as i32);
            }
            n if n == SOUND_MIXER_VOLUME || n == SOUND_MIXER_PCM || n == SOUND_MIXER_RECLEV || n == SOUND_MIXER_IGAIN => {
                let d = if n == SOUND_MIXER_VOLUME || n == SOUND_MIXER_PCM { Dir::Out } else { Dir::In };
                if devmask & (1 << n) == 0 {
                    return Err(EINVAL);
                }
                if write {
                    let v = geti(buf);
                    let (l, r) = ((v & 0xff).min(100) as u8, ((v >> 8) & 0xff).min(100) as u8);
                    if d == Dir::Out {
                        c.muted = None; // a volume write unmutes
                    }
                    c.hda.set_volume(d, l, r);
                }
                let (mut l, mut r) = c.hda.get_volume(d);
                if d == Dir::Out {
                    if let Some(s) = c.muted {
                        if (l, r) == (0, 0) {
                            (l, r) = s; // muted: report the level that comes back on unmute
                        } else {
                            c.muted = None; // somebody (ALSA controls) raised the hardware level: not muted any more
                        }
                    }
                }
                puti(buf, 0, l as i32 | (r as i32) << 8);
            }
            _ => return Err(EINVAL),
        }
        Ok(0)
    })?
}

// ALSA entry points used by the ioctl glue in syscall/audio.rs (it owns the
// user-memory access for the transfer ioctls).
pub use alsa::{put_elem_id, tlv_read, user_frame_bytes, CTL_ELEM_LIST, PCM_READI_FRAMES, PCM_WRITEI_FRAMES, TLV_READ};

/// Frames written (`data` is S16 stereo).
pub fn pcm_write(f: &AudioFile, data: &[u8], nonblock: bool) -> Result<usize, Errno> {
    if f.kind != Kind::PcmP {
        return Err(EBADF);
    }
    alsa::write_frames(Dir::Out, data, nonblock)
}

/// Frames read.
pub fn pcm_read(f: &AudioFile, out: &mut [u8], nonblock: bool) -> Result<usize, Errno> {
    if f.kind != Kind::PcmC {
        return Err(EBADF);
    }
    alsa::read_frames(Dir::In, out, nonblock)
}

/// `(numid, name)` of every mixer element.
pub fn elem_list() -> Result<Vec<(u32, alloc::string::String)>, Errno> {
    with(|c| alsa::elem_ids(c))
}

/// Where an mmap of a PCM device maps: the DMA buffer at offset 0.  The
/// status and control pages (other offsets) are not offered; alsa-lib then
/// uses `SYNC_PTR`.  Returns the buffer's physical address and size.
pub fn mmap_region(f: &AudioFile, offset: u64) -> Result<(u64, u64), Errno> {
    if !f.kind.is_pcm() || offset != 0 {
        return Err(ENODEV);
    }
    let d = if f.kind == Kind::PcmC { Dir::In } else { Dir::Out };
    with(|c| {
        if c.alsa[d as usize].state == alsa::ST_OPEN {
            return Err(EINVAL); // no hw_params yet: there is no buffer
        }
        if !c.hda.can_mmap() {
            return Err(ENODEV); // the hardware does not use the ring: no mapping
        }
        let p = c.hda.pcm(d as usize).ok_or(ENODEV)?;
        // the ring's logical size is only set at PREPARE, but alsa-lib maps right after HW_PARAMS: size the mapping from the negotiated buffer
        // (a mapping that is too short ends in SIGBUS when the application touches the end of the buffer)
        let st = &c.alsa[d as usize];
        let want = (st.buffer as u64 * st.user_fb() as u64).next_multiple_of(4096);
        Ok((p.ring_phys(), want.max(p.ring_bytes()).min(hda::MAX_RING_BYTES as u64)))
    })?
}
