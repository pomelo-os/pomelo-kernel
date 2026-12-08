// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Sound: the card behind `/dev/mixer`, `/dev/dsp` and `/dev/snd/controlC0` (the OSS interface libpomelo's mixer.c and the desktop's
//! Sound settings use).  Two backends behind one software mixer:
//!
//! * **virtio-snd** (virtio-mmio, `-audiodev ... -device virtio-sound-device,audiodev=...`): output stream 0, S16 stereo 48000 Hz.
//!   PCM data goes to the transmit queue in 8 KiB periods, four in flight; commands and completions are polled (no interrupts, like
//!   the other virtio drivers here).  Capture is not implemented (no RX queue, no input device).
//! * **null**: no sound hardware.  The card exists (name "Pomelo null audio"), accepts and discards PCM data, so the volume
//!   controls, mute and the test tone work and the settings app opens; nothing is audible.  Used when there is no virtio-snd.
//!
//! Mixer: one master volume (0..100 per channel) and a Pomelo mute extension (ioctl 'M' 0xf0, as on the x86 kernel); the volume is
//! applied to the samples in software before they leave the kernel.  Only AFMT_S16_LE, 1 or 2 channels at 48000 Hz are accepted
//! (other values are reported back as the nearest, OSS style); mono is expanded to stereo.

use super::virtio::{self, Transport, VQueue};
use crate::errno::*;
use crate::mm::{paging, phys};
use crate::sync::Spinlock;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

const DEV_SND: u32 = 25;
const R_PCM_INFO: u32 = 0x0100;
const R_PCM_SET_PARAMS: u32 = 0x0101;
const R_PCM_PREPARE: u32 = 0x0102;
const R_PCM_RELEASE: u32 = 0x0103;
const R_PCM_START: u32 = 0x0104;
const R_PCM_STOP: u32 = 0x0105;
const S_OK: u32 = 0x8000;
const FMT_S16: u64 = 1 << 5;
const RATE_48000: u64 = 1 << 7;
const PERIOD: usize = 8192;
const SLOTS: usize = 4;

struct Virt {
    t: Transport,
    ctl: VQueue,
    tx: VQueue,
    /// Control page: request at 0, response at 2048.
    cpa: u64,
    cva: u64,
    /// Transmit buffers: SLOTS x PERIOD bytes (contiguous), and one page of xfer headers / statuses (16 bytes per slot).
    dpa: u64,
    dva: u64,
    hpa: u64,
    hva: u64,
    busy: [bool; SLOTS],
    started: bool,
}

enum Backend {
    Null,
    Virtio(Virt),
}

struct Card {
    be: Backend,
    /// Bytes of the current (partially filled) period.
    fill: usize,
    slot: usize,
    left: u8,
    right: u8,
    mute: bool,
    open: bool,
    rate: u32,
    channels: u32,
    /// Frames accepted since the stream was opened (SNDCTL_DSP_GETODELAY and friends are not offered).
    played: u64,
}

static CARD: Spinlock<Option<Card>> = Spinlock::new(None);
static BUSY: AtomicBool = AtomicBool::new(false);

pub fn long_name() -> &'static str {
    if is_virtio() { "VirtIO Sound (virtio-snd, output only)" } else { "Pomelo null audio (no sound hardware: output is discarded)" }
}

pub fn short_name() -> &'static str {
    if is_virtio() { "VirtIO SND" } else { "Pomelo null" }
}

pub fn is_virtio() -> bool {
    matches!(CARD.lock().as_ref().map(|c| &c.be), Some(Backend::Virtio(_)))
}

pub fn present() -> bool {
    CARD.lock().is_some()
}

fn rd32(va: u64, off: u64) -> u32 {
    unsafe { core::ptr::read_volatile((va + off) as *const u32) }
}
fn wr32(va: u64, off: u64, v: u32) {
    unsafe { core::ptr::write_volatile((va + off) as *mut u32, v) }
}

impl Virt {
    /// One synchronous control request: `req` words in, status out.
    fn ctl_cmd(&mut self, req: &[u32], resp_len: usize) -> Result<u32, Errno> {
        for (i, w) in req.iter().enumerate() {
            wr32(self.cva, i as u64 * 4, *w);
        }
        unsafe { core::ptr::write_bytes((self.cva + 2048) as *mut u8, 0, resp_len) };
        self.ctl.set_desc(0, self.cpa, (req.len() * 4) as u32, false, Some(1));
        self.ctl.set_desc(1, self.cpa + 2048, resp_len as u32, true, None);
        self.ctl.submit_wait(&self.t, 0)?;
        Ok(rd32(self.cva, 2048))
    }

    fn simple(&mut self, code: u32, stream: u32) -> Result<(), Errno> {
        if self.ctl_cmd(&[code, stream], 4)? == S_OK { Ok(()) } else { Err(EIO) }
    }

    fn start(&mut self) -> Result<(), Errno> {
        // buffer_bytes, period_bytes, features, channels(2) | format(S16 = 5) << 8 | rate(48000 = 7) << 16
        let w3 = 2 | 5 << 8 | 7 << 16;
        if self.ctl_cmd(&[R_PCM_SET_PARAMS, 0, (PERIOD * SLOTS) as u32, PERIOD as u32, 0, w3], 4)? != S_OK {
            return Err(EIO);
        }
        self.simple(R_PCM_PREPARE, 0)?;
        self.simple(R_PCM_START, 0)?;
        self.started = true;
        Ok(())
    }

    fn stop(&mut self) {
        if self.started {
            let _ = self.simple(R_PCM_STOP, 0);
            let _ = self.simple(R_PCM_RELEASE, 0);
            self.started = false;
        }
    }

    /// Collect finished transmit requests.
    fn reap(&mut self) {
        while let Some((head, _)) = self.tx.pop_used() {
            let s = head as usize / 3;
            if s < SLOTS {
                self.busy[s] = false;
            }
        }
    }

    fn inflight(&self) -> usize {
        self.busy.iter().filter(|b| **b).count()
    }

    fn submit(&mut self, slot: usize, bytes: usize) {
        let h = self.hva + slot as u64 * 16;
        wr32(h, 0, 0); // stream id
        wr32(h, 8, 0xffff_ffff);
        wr32(h, 12, 0);
        let (hp, dp) = (self.hpa + slot as u64 * 16, self.dpa + (slot * PERIOD) as u64);
        let b = (slot * 3) as u16;
        self.tx.set_desc(b, hp, 4, false, Some(b + 1));
        self.tx.set_desc(b + 1, dp, bytes as u32, false, Some(b + 2));
        self.tx.set_desc(b + 2, hp + 8, 8, true, None);
        self.busy[slot] = true;
        self.tx.submit(&self.t, b);
    }
}

/// Bring up the card: virtio-snd when the machine has one, else the null card.  Always succeeds.
pub fn probe(virtio_mmio: bool) {
    let mut be = Backend::Null;
    if virtio_mmio {
        for t in virtio::probe_mmio() {
            if t.device_id != DEV_SND {
                continue;
            }
            match setup(t) {
                Ok(v) => {
                    crate::println!("virtio-snd: output stream 0, S16 stereo 48000 Hz (/dev/dsp, /dev/mixer)");
                    be = Backend::Virtio(v);
                    break;
                }
                Err(e) => crate::println!("virtio-snd: init failed: errno {} (using the null card)", e.0),
            }
        }
    }
    if matches!(be, Backend::Null) {
        crate::println!("snd: no sound hardware: null card (volume and tone work, output is discarded)");
    }
    *CARD.lock() = Some(Card { be, fill: 0, slot: 0, left: 80, right: 80, mute: false, open: false, rate: 48000, channels: 2, played: 0 });
}

fn setup(t: Transport) -> Result<Virt, Errno> {
    virtio::init_device(&t, 0)?;
    let ctl = VQueue::new(&t, 0, 8)?;
    let _ev = VQueue::new(&t, 1, 8)?;
    let tx = VQueue::new(&t, 2, 16)?;
    let _rx = VQueue::new(&t, 3, 8)?;
    virtio::driver_ok(&t);
    let cpa = phys::alloc_frame().ok_or(ENOMEM)?;
    let hpa = phys::alloc_frame().ok_or(ENOMEM)?;
    let dpa = phys::alloc_contiguous(SLOTS * PERIOD / 4096).ok_or(ENOMEM)?;
    let mut v = Virt { t, ctl, tx, cpa, cva: paging::phys_to_virt(cpa), dpa, dva: paging::phys_to_virt(dpa), hpa, hva: paging::phys_to_virt(hpa), busy: [false; SLOTS], started: false };
    // config: jacks, streams, chmaps
    if v.t.rd(0x100 + 4) < 1 {
        return Err(ENODEV);
    }
    // PCM_INFO of stream 0: need an output stream with S16 and 48000 Hz
    if v.ctl_cmd(&[R_PCM_INFO, 0, 1, 32], 4 + 32)? != S_OK {
        return Err(EIO);
    }
    let formats = rd32(v.cva, 2048 + 4 + 8) as u64 | (rd32(v.cva, 2048 + 4 + 12) as u64) << 32;
    let rates = rd32(v.cva, 2048 + 4 + 16) as u64 | (rd32(v.cva, 2048 + 4 + 20) as u64) << 32;
    let dir = unsafe { core::ptr::read_volatile((v.cva + 2048 + 4 + 24) as *const u8) };
    if dir != 0 || formats & FMT_S16 == 0 || rates & RATE_48000 == 0 {
        return Err(ENODEV);
    }
    Ok(v)
}

// ---- the PCM path ---------------------------------------------------------------------------------------------------

fn scale(c: &Card, data: &mut [u8]) {
    let (l, r) = if c.mute { (0, 0) } else { (c.left as i32, c.right as i32) };
    if l >= 100 && r >= 100 {
        return;
    }
    for (i, s) in data.chunks_exact_mut(2).enumerate() {
        let v = i16::from_le_bytes([s[0], s[1]]) as i32;
        let g = if c.channels == 1 || i % 2 == 0 { l } else { r };
        s.copy_from_slice(&((v * g / 100) as i16).to_le_bytes());
    }
}

fn sleep_ms(ms: u64) -> Result<(), Errno> {
    crate::sched::sleep_until(crate::timer::now() + crate::sched::ns_to_cnt(ms * 1_000_000))
}

/// The current slot may be written (not in flight).  Always true for the null card.
fn slot_free(c: &mut Card) -> bool {
    match &mut c.be {
        Backend::Virtio(v) => {
            v.reap();
            !v.busy[c.slot]
        }
        Backend::Null => true,
    }
}

/// Queue the filled period (the rest of it is zero padded by the caller).
fn flush_period(c: &mut Card) {
    if let Backend::Virtio(v) = &mut c.be {
        v.submit(c.slot, PERIOD);
        c.slot = (c.slot + 1) % SLOTS;
    }
    c.fill = 0;
}

pub fn dsp_write(buf: &[u8]) -> Result<usize, Errno> {
    let mut done = 0;
    let deadline = crate::timer::now() + crate::timer::frequency() * 20;
    while done < buf.len() {
        let mut g = CARD.lock();
        let c = g.as_mut().ok_or(ENODEV)?;
        if !slot_free(c) {
            drop(g);
            if crate::timer::now() > deadline {
                return if done > 0 { Ok(done) } else { Err(EIO) };
            }
            sleep_ms(1)?;
            continue;
        }
        // frames in the user's format -> S16 stereo
        let (inb, outb) = if c.channels == 1 { (2usize, 4usize) } else { (4, 4) };
        let room = (PERIOD - c.fill) / outb * inb;
        let n = (buf.len() - done).min(room).min(2048 * inb) / inb * inb;
        if n == 0 {
            return if done > 0 { Ok(done) } else { Err(EINVAL) };
        }
        let mut tmp = alloc::vec![0u8; n / inb * outb];
        if c.channels == 1 {
            for (i, s) in buf[done..done + n].chunks_exact(2).enumerate() {
                tmp[i * 4..i * 4 + 2].copy_from_slice(s);
                tmp[i * 4 + 2..i * 4 + 4].copy_from_slice(s);
            }
        } else {
            tmp.copy_from_slice(&buf[done..done + n]);
        }
        scale(c, &mut tmp);
        if let Backend::Virtio(v) = &mut c.be {
            let dst = v.dva + (c.slot * PERIOD + c.fill) as u64;
            unsafe { core::ptr::copy_nonoverlapping(tmp.as_ptr(), dst as *mut u8, tmp.len()) };
        }
        c.fill += tmp.len();
        c.played += (tmp.len() / 4) as u64;
        done += n;
        if c.fill >= PERIOD {
            flush_period(c);
        }
        let null = matches!(c.be, Backend::Null);
        drop(g);
        if null {
            // pace the discarded data like real playback would (a period every ~43 ms at 48 kHz stereo)
            sleep_ms((n as u64 / inb as u64) * 1000 / 48000)?;
        }
    }
    Ok(done)
}

/// Pad and send the partial period, wait until everything has been played.
pub fn dsp_sync() -> Result<(), Errno> {
    let deadline = crate::timer::now() + crate::timer::frequency() * 20;
    loop {
        {
            let mut g = CARD.lock();
            let c = g.as_mut().ok_or(ENODEV)?;
            if matches!(c.be, Backend::Null) {
                c.fill = 0;
                return Ok(());
            }
            if c.fill > 0 && slot_free(c) {
                if let Backend::Virtio(v) = &mut c.be {
                    let dst = v.dva + (c.slot * PERIOD + c.fill) as u64;
                    unsafe { core::ptr::write_bytes(dst as *mut u8, 0, PERIOD - c.fill) };
                }
                flush_period(c);
            }
            if c.fill == 0 {
                if let Backend::Virtio(v) = &mut c.be {
                    v.reap();
                    if v.inflight() == 0 {
                        return Ok(());
                    }
                }
            }
        }
        if crate::timer::now() > deadline {
            return Err(EIO);
        }
        sleep_ms(2)?;
    }
}

pub fn dsp_open() -> Result<(), Errno> {
    if BUSY.swap(true, Ordering::AcqRel) {
        return Err(EBUSY);
    }
    let mut g = CARD.lock();
    let Some(c) = g.as_mut() else {
        BUSY.store(false, Ordering::Release);
        return Err(ENODEV);
    };
    c.fill = 0;
    c.slot = 0;
    c.rate = 48000;
    c.channels = 2;
    c.played = 0;
    c.open = true;
    if let Backend::Virtio(v) = &mut c.be {
        v.busy = [false; SLOTS];
        if let Err(e) = v.start() {
            c.open = false;
            BUSY.store(false, Ordering::Release);
            return Err(e);
        }
    }
    Ok(())
}

pub fn dsp_close() {
    let _ = dsp_sync();
    let mut g = CARD.lock();
    if let Some(c) = g.as_mut() {
        if let Backend::Virtio(v) = &mut c.be {
            v.stop();
        }
        c.open = false;
    }
    BUSY.store(false, Ordering::Release);
}

// ---- ioctls -----------------------------------------------------------------------------------------------------------

const fn io(dir: u32, ty: u8, nr: u8, size: u32) -> u32 {
    dir << 30 | size << 16 | (ty as u32) << 8 | nr as u32
}
const R: u32 = 2;
const W: u32 = 1;

pub fn dsp_ioctl(req: u64, arg: u64) -> Result<u64, Errno> {
    use crate::uaccess::{get_u32, put_u32};
    let req = req as u32;
    let mut g = CARD.lock();
    let c = g.as_mut().ok_or(ENODEV)?;
    match req {
        r if r == io(R | W, b'P', 2, 4) => {
            // SNDCTL_DSP_SPEED: only 48000 Hz
            let _ = get_u32(arg)?;
            c.rate = 48000;
            put_u32(arg, 48000)?;
            Ok(0)
        }
        r if r == io(R | W, b'P', 3, 4) => {
            // SNDCTL_DSP_STEREO
            let v = get_u32(arg)?;
            c.channels = if v != 0 { 2 } else { 1 };
            Ok(0)
        }
        r if r == io(R | W, b'P', 5, 4) => {
            // SNDCTL_DSP_SETFMT: AFMT_S16_LE (0x10) only
            put_u32(arg, 0x10)?;
            Ok(0)
        }
        r if r == io(R | W, b'P', 6, 4) => {
            // SNDCTL_DSP_CHANNELS: 1 or 2
            let n = get_u32(arg)?;
            c.channels = if n == 1 { 1 } else { 2 };
            put_u32(arg, c.channels)?;
            Ok(0)
        }
        r if r == io(R, b'P', 11, 4) => put_u32(arg, 0x10).map(|_| 0), // GETFMTS
        r if r == io(R, b'P', 12, 16) => {
            // SNDCTL_DSP_GETOSPACE (audio_buf_info: fragments, fragstotal, fragsize, bytes): GStreamer's OSS sink asks before every write
            for (i, v) in [4u32, 4, PERIOD as u32, 4 * PERIOD as u32].into_iter().enumerate() {
                put_u32(arg.wrapping_add(4 * i as u64), v)?;
            }
            Ok(0)
        }
        r if r == io(R, b'P', 23, 4) => put_u32(arg, 0).map(|_| 0), // GETODELAY
        r if r == io(R | W, b'P', 4, 4) => put_u32(arg, PERIOD as u32).map(|_| 0), // GETBLKSIZE
        r if r == io(R, b'P', 15, 4) => put_u32(arg, 0x400).map(|_| 0), // GETCAPS: BATCH
        r if r == io(0, b'P', 1, 0) => {
            drop(g);
            dsp_sync().map(|_| 0)
        }
        r if r == io(0, b'P', 0, 0) || r == io(0, b'P', 8, 0) || r == io(0, b'P', 14, 0) => Ok(0), // RESET, POST, NONBLOCK
        r if r == io(R | W, b'P', 10, 4) || r == io(R | W, b'P', 9, 4) => Ok(0), // SETFRAGMENT, SUBDIVIDE
        _ => Err(ENOTTY),
    }
}

pub fn mixer_ioctl(req: u64, arg: u64) -> Result<u64, Errno> {
    use crate::uaccess::{get_u32, put_u32};
    let req = req as u32;
    if req >> 8 & 0xff != b'M' as u32 {
        return Err(ENOTTY);
    }
    let mut g = CARD.lock();
    let c = g.as_mut().ok_or(ENODEV)?;
    let (dir, nr) = (req >> 30, (req & 0xff) as u8);
    match nr {
        0 | 4 => {
            // SOUND_MIXER_VOLUME / PCM
            if dir & W != 0 {
                let v = get_u32(arg)?;
                c.left = ((v & 0xff).min(100)) as u8;
                c.right = ((v >> 8 & 0xff).min(100)) as u8;
            }
            put_u32(arg, c.left as u32 | (c.right as u32) << 8)?;
            Ok(0)
        }
        0xf0 => {
            // Pomelo extension: master mute
            if dir & W != 0 {
                c.mute = get_u32(arg)? != 0;
            }
            put_u32(arg, c.mute as u32)?;
            Ok(0)
        }
        0xfe | 0xfb => put_u32(arg, 1).map(|_| 0), // DEVMASK / STEREODEVS: volume
        0xfd | 0xff => put_u32(arg, 0).map(|_| 0), // RECMASK / RECSRC: no capture
        0xfc => put_u32(arg, 0).map(|_| 0),
        _ => Err(EINVAL),
    }
}

/// SNDRV_CTL_IOCTL_CARD_INFO of /dev/snd/controlC0 (what libpomelo reads for the card name); everything else is "no such control".
pub fn ctl_ioctl(req: u64, arg: u64) -> Result<u64, Errno> {
    use crate::uaccess::copy_to_user;
    let req = req as u32;
    if req == io(R, b'U', 1, 376) {
        let mut b = [0u8; 376];
        let put = |b: &mut [u8], off: usize, s: &str, max: usize| {
            let n = s.len().min(max - 1);
            b[off..off + n].copy_from_slice(&s.as_bytes()[..n]);
        };
        put(&mut b, 8, "Pomelo", 16); // id
        put(&mut b, 24, if is_virtio() { "virtio-snd" } else { "null" }, 16); // driver
        put(&mut b, 40, short_name(), 32); // name
        put(&mut b, 72, long_name(), 80); // longname
        put(&mut b, 168, "Pomelo software mixer", 80); // mixername
        copy_to_user(arg, &b)?;
        return Ok(0);
    }
    if req == io(R, b'U', 0, 4) {
        // SNDRV_CTL_IOCTL_PVERSION
        return crate::uaccess::put_u32(arg, 0x0002_0010).map(|_| 0);
    }
    if (req >> 8 & 0xff) == b'U' as u32 {
        return Err(ENOENT); // elem_info / elem_read: no controls (volume goes through /dev/mixer)
    }
    Err(ENOTTY)
}

pub fn current_volume() -> (u8, u8, bool) {
    CARD.lock().as_ref().map_or((0, 0, false), |c| (c.left, c.right, c.mute))
}

#[allow(dead_code)]
fn _unused(_: Arc<()>, _: Vec<u8>) {}
