// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! USB Audio Class 1.0 playback (a USB speaker or headset), offered as OSS `/dev/dsp` when the
//! machine has no HD Audio card (`drivers::audio::open` falls through to `open_dsp`).
//!
//! The application writes S16_LE frames into a 128 KiB ring; the timer tick moves them to the
//! isochronous OUT endpoint, one 1 ms packet per transfer descriptor (`xhci::iso_submit`).
//! A stream starts when the first data is written and the alternate setting is selected then;
//! it stops (and alternate setting 0 is restored) on close or RESET.
//!
//! Only 16-bit PCM with the device's channel count; no mixer, no capture, no ALSA front end.
//! Tested against QEMU's `usb-audio` (recorded with `-audiodev wav`), not against real hardware.

use super::uac_proto::*;
use super::xhci::Xhci;
use super::{with_ctrl, Class, DevInfo, IfaceInfo, SlotId};
use crate::errno::*;
use crate::fs::{self, FileObject, POLLOUT};
use crate::sync::Spinlock;
use crate::task::{Process, WaitQueue};
use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::any::Any;
use core::sync::atomic::{AtomicBool, Ordering};

const RING_BYTES: usize = 128 * 1024;
const ISO_DEPTH: usize = 64;
const AFMT_S16_LE: u32 = 0x10;

struct State {
    ring: VecDeque<u8>,
    /// Selected alternate setting (index into `alts`) while streaming.
    active: Option<usize>,
    rate: u32,
    sizer: PacketSizer,
    /// Sent to the endpoint and not yet reported complete is `ISO_DEPTH - iso_free`.
    open: bool,
}

pub struct UsbAudio {
    ctrl: u8,
    slot: SlotId,
    alts: Vec<AsAlt>,
    state: Spinlock<State>,
    wq: WaitQueue,
    gone: AtomicBool,
    me: alloc::sync::Weak<UsbAudio>,
}

static DEV: Spinlock<Option<Arc<UsbAudio>>> = Spinlock::new(None);

pub fn reset() {
    *DEV.lock() = None;
}

pub fn bind(hc: &mut Xhci, id: SlotId, _gen: u32, info: &DevInfo, iface: &IfaceInfo) -> Option<Arc<dyn Class>> {
    if iface.subclass != 1 || DEV.lock().is_some() {
        return None; // the AudioControl interface carries the device; one device is enough
    }
    let alts = parse_streaming_alts(&info.cfg_raw);
    // Only the interface that can do 16-bit PCM with the same frame layout as OSS gives us.
    let alts: Vec<AsAlt> = alts.into_iter().filter(|a| a.subframe == 2 && a.bits == 16).collect();
    let first = alts.first()?.clone();
    let dev = Arc::new_cyclic(|me| UsbAudio {
        ctrl: hc.index,
        slot: id,
        alts,
        state: Spinlock::new(State { ring: VecDeque::new(), active: None, rate: first.rates.nearest(48000), sizer: PacketSizer::new(48000, first.frame_bytes()), open: false }),
        wq: WaitQueue::new(),
        gone: AtomicBool::new(false),
        me: me.clone(),
    });
    println!("usb: audio playback \"{}\" ({} ch, {:?} Hz) -> /dev/dsp", info.product, first.channels, first.rates);
    *DEV.lock() = Some(dev.clone());
    Some(dev)
}

impl Class for UsbAudio {
    fn removed(&self) {
        self.gone.store(true, Ordering::Relaxed);
        *DEV.lock() = None;
        self.wq.wake_all();
    }

    fn driver_name(&self) -> &'static str {
        "snd-usb-audio"
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl UsbAudio {
    fn chans(&self) -> u32 {
        self.alts[0].channels as u32
    }

    fn pick(&self, rate: u32) -> Option<usize> {
        self.alts.iter().position(|a| a.rates.supports(rate))
    }

    fn start(&self) -> Result<(), Errno> {
        let (rate, idx) = {
            let st = self.state.lock();
            if st.active.is_some() {
                return Ok(());
            }
            (st.rate, self.pick(st.rate).ok_or(EINVAL)?)
        };
        let a = self.alts[idx].clone();
        let owner: Arc<dyn Class> = self.me.upgrade().ok_or(ENODEV)?;
        with_ctrl(self.ctrl, |hc| -> Result<(), Errno> {
            hc.set_interface(self.slot, a.iface, a.alt)?;
            if a.freq_control {
                // SET_CUR(SAMPLING_FREQ_CONTROL) on the endpoint; a device with a fixed rate may refuse.
                let mut f = [rate as u8, (rate >> 8) as u8, (rate >> 16) as u8];
                let _ = hc.control(self.slot, 0x22, 0x01, 0x0100, a.ep as u16, &mut f);
            }
            if let Err(e) = hc.iso_start(self.slot, a.ep, owner, ISO_DEPTH) {
                let _ = hc.set_interface(self.slot, a.iface, 0);
                return Err(e);
            }
            Ok(())
        })
        .ok_or(ENODEV)??;
        let mut st = self.state.lock();
        st.sizer = PacketSizer::new(rate, a.frame_bytes());
        st.active = Some(idx);
        Ok(())
    }

    fn stop(&self) {
        let Some(idx) = self.state.lock().active.take() else { return };
        let a = self.alts[idx].clone();
        let _ = with_ctrl(self.ctrl, |hc| {
            hc.iso_stop(self.slot, a.ep);
            let _ = hc.set_interface(self.slot, a.iface, 0);
        });
    }

    /// Move data from the ring to the endpoint.
    fn pump(&self) {
        let Some(idx) = self.state.lock().active else { return };
        let ep = self.alts[idx].ep;
        let _ = with_ctrl(self.ctrl, |hc| {
            hc.process_events();
            while hc.iso_free(self.slot, ep) > 0 {
                let mut st = self.state.lock();
                let mut next = st.sizer.clone();
                let want = next.next_packet();
                if want == 0 || st.ring.len() < want {
                    break; // not enough data for a whole packet: wait (the stream pauses)
                }
                let pkt: Vec<u8> = st.ring.drain(..want).collect();
                drop(st);
                if !matches!(hc.iso_submit(self.slot, ep, &pkt), Ok(true)) {
                    // Could not queue: put the data back in front.
                    let mut st = self.state.lock();
                    for b in pkt.into_iter().rev() {
                        st.ring.push_front(b);
                    }
                    break;
                }
                // The schedule advances only for packets that went out.
                self.state.lock().sizer = next;
            }
        });
    }

    fn in_flight(&self) -> bool {
        let Some(idx) = self.state.lock().active else { return false };
        let ep = self.alts[idx].ep;
        with_ctrl(self.ctrl, |hc| hc.iso_free(self.slot, ep) < ISO_DEPTH).unwrap_or(false)
    }
}

/// Timer tick: keep the endpoint fed, wake writers.
pub fn tick() {
    let dev = DEV.lock().clone();
    if let Some(d) = dev {
        if d.state.lock().active.is_some() {
            d.pump();
            d.wq.wake_all();
            fs::notify();
        }
    }
}

/// `open("/dev/dsp")` when there is no HD Audio card.
pub fn open_dsp(node: u8, flags: u32, path: alloc::string::String) -> Result<Arc<fs::File>, Errno> {
    if node != 0 {
        return Err(ENODEV);
    }
    let dev = DEV.lock().clone().ok_or(ENODEV)?;
    if dev.gone.load(Ordering::Relaxed) {
        return Err(ENODEV);
    }
    if flags & fs::O_ACCMODE == 0 {
        return Err(EINVAL); // playback only
    }
    {
        let mut st = dev.state.lock();
        if st.open {
            return Err(EBUSY);
        }
        st.open = true;
        st.ring.clear();
        st.rate = dev.alts[0].rates.nearest(48000);
    }
    Ok(fs::File::object_at(Arc::new(UsbAudioFile { dev }), flags, path))
}

pub struct UsbAudioFile {
    dev: Arc<UsbAudio>,
}

impl Drop for UsbAudioFile {
    fn drop(&mut self) {
        self.dev.stop();
        let mut st = self.dev.state.lock();
        st.ring.clear();
        st.open = false;
    }
}

impl FileObject for UsbAudioFile {
    fn write(&self, buf: &[u8], nonblock: bool) -> Result<usize, Errno> {
        let d = &*self.dev;
        let frame = d.alts[0].frame_bytes() as usize;
        let mut done = 0;
        while done < buf.len() {
            if d.gone.load(Ordering::Relaxed) {
                return if done > 0 { Ok(done) } else { Err(ENODEV) };
            }
            let n = {
                let mut st = d.state.lock();
                let room = RING_BYTES - st.ring.len();
                // whole frames only
                let n = (buf.len() - done).min(room) / frame * frame;
                st.ring.extend(buf[done..done + n].iter().copied());
                n
            };
            done += n;
            if n > 0 {
                d.start()?;
                d.pump();
                continue;
            }
            if buf.len() - done < frame {
                break; // a partial frame at the end is dropped, as OSS drivers do
            }
            if nonblock {
                return if done > 0 { Ok(done) } else { Err(EAGAIN) };
            }
            if crate::task::signal::pending() {
                return if done > 0 { Ok(done) } else { Err(EINTR) };
            }
            d.wq.sleep();
        }
        Ok(buf.len())
    }

    fn poll(&self) -> u32 {
        if self.dev.state.lock().ring.len() + 4096 <= RING_BYTES { POLLOUT } else { 0 }
    }

    fn mode(&self) -> u32 {
        0o020666
    }

    fn label(&self) -> &'static str {
        "/dev/dsp"
    }

    fn ioctl(&self, p: &Process, req: u64, arg: u64) -> Option<Result<u64, Errno>> {
        use crate::syscall::{uread, uwrite};
        const RESET: u64 = 0x5000;
        const SYNC: u64 = 0x5001;
        const SPEED: u64 = 0xc004_5002;
        const STEREO: u64 = 0xc004_5003;
        const GETBLKSIZE: u64 = 0xc004_5004;
        const SETFMT: u64 = 0xc004_5005;
        const CHANNELS: u64 = 0xc004_5006;
        const POST: u64 = 0x5008;
        const SETFRAGMENT: u64 = 0xc004_500a;
        const GETFMTS: u64 = 0x8004_500b;
        const GETOSPACE: u64 = 0x8010_500c;
        const NONBLOCK: u64 = 0x500e;
        const GETCAPS: u64 = 0x8004_500f;
        const GETODELAY: u64 = 0x8004_5017;
        let d = &*self.dev;
        let geti = |p: &Process| -> Result<u32, Errno> {
            let mut b = [0u8; 4];
            uread(p, arg, &mut b)?;
            Ok(u32::from_le_bytes(b))
        };
        let r = (|| -> Result<u64, Errno> {
            match req {
                RESET => {
                    d.stop();
                    d.state.lock().ring.clear();
                    d.wq.wake_all();
                    Ok(0)
                }
                SYNC | POST => {
                    if req == SYNC {
                        let mut dl = crate::drivers::Deadline::after_ms(10_000);
                        loop {
                            let empty = d.state.lock().ring.is_empty();
                            if empty && !d.in_flight() {
                                break;
                            }
                            if d.gone.load(Ordering::Relaxed) || dl.expired() {
                                return Err(EIO);
                            }
                            if crate::task::signal::pending() {
                                return Err(EINTR);
                            }
                            d.pump();
                            d.wq.sleep();
                        }
                    }
                    Ok(0)
                }
                SPEED => {
                    let want = geti(p)?;
                    let rate = d.alts.iter().map(|a| a.rates.nearest(want)).min_by_key(|&r| (r as i64 - want as i64).unsigned_abs()).unwrap_or(48000);
                    if d.state.lock().active.is_none() {
                        d.state.lock().rate = rate;
                    }
                    uwrite(p, arg, &d.state.lock().rate.to_le_bytes()).map(|_| 0)
                }
                STEREO => {
                    let want = geti(p)?;
                    let _ = want;
                    uwrite(p, arg, &(d.chans() - 1).to_le_bytes()).map(|_| 0)
                }
                CHANNELS => {
                    geti(p)?;
                    uwrite(p, arg, &d.chans().to_le_bytes()).map(|_| 0)
                }
                SETFMT => {
                    geti(p)?;
                    uwrite(p, arg, &AFMT_S16_LE.to_le_bytes()).map(|_| 0)
                }
                GETFMTS => uwrite(p, arg, &AFMT_S16_LE.to_le_bytes()).map(|_| 0),
                GETBLKSIZE => uwrite(p, arg, &4096u32.to_le_bytes()).map(|_| 0),
                SETFRAGMENT => Ok(0),
                NONBLOCK => Ok(0),
                GETCAPS => uwrite(p, arg, &0u32.to_le_bytes()).map(|_| 0),
                GETOSPACE => {
                    let free = (RING_BYTES - d.state.lock().ring.len()) as u32;
                    let mut b = [0u8; 16];
                    b[0..4].copy_from_slice(&(free / 4096).to_le_bytes());
                    b[4..8].copy_from_slice(&((RING_BYTES / 4096) as u32).to_le_bytes());
                    b[8..12].copy_from_slice(&4096u32.to_le_bytes());
                    b[12..16].copy_from_slice(&free.to_le_bytes());
                    uwrite(p, arg, &b).map(|_| 0)
                }
                GETODELAY => uwrite(p, arg, &(d.state.lock().ring.len() as u32).to_le_bytes()).map(|_| 0),
                _ => Err(ENOTTY),
            }
        })();
        match r {
            Err(e) if e == ENOTTY => None,
            r => Some(r),
        }
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}
