// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! USB Video Class cameras as V4L2 capture devices (`/dev/videoN`).
//!
//! The protocol work (descriptors, probe/commit, payload headers, frame assembly) is in the pure
//! module `uvc_proto`, unit-tested on the host.  This file is the glue: the V4L2 ioctl surface
//! (QUERYCAP, ENUM_FMT, S_FMT, REQBUFS/QUERYBUF/QBUF/DQBUF with mmap, STREAMON/OFF, S_PARM,
//! ENUM_FRAMESIZES/INTERVALS), the isochronous stream through xHCI, and a *virtual camera*
//! (`uvc.virtual=1`) that feeds synthetic UVC payloads through the very same assembler and V4L2
//! layer, so the V4L2 side can be exercised without hardware.
//!
//! UNTESTED ON REAL HARDWARE.  Not implemented: V4L2 controls (brightness, ...), bulk-streaming
//! cameras, still images, UVC 1.5 frame-based/H.264 formats, read()/USERPTR/DMABUF I/O.

use super::uvc_proto::*;
use super::xhci::Xhci;
use super::{node_code, with_ctrl, Class, DevInfo, IfaceInfo, SlotId, NODE_VIDEO};
use crate::arch::pic;
use crate::drivers::virtio::Dma;
use crate::errno::*;
use crate::fs::{FileObject, POLLERR, POLLHUP, POLLIN};
use crate::sync::Spinlock;
use crate::task::{Process, WaitQueue};
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::any::Any;
use core::sync::atomic::{AtomicBool, Ordering};

const MAX_BUFFERS: usize = 16;
const MAX_BUFFER_BYTES: usize = 16 << 20;
/// TDs kept in flight on the isochronous endpoint.
const ISO_DEPTH: usize = 32;
const BUF_STRIDE_ALIGN: usize = 4096;

// V4L2 ioctl numbers: _IOC(dir, 'V', nr, size).
const fn ioc(dir: u64, nr: u64, size: u64) -> u64 {
    dir << 30 | size << 16 | (b'V' as u64) << 8 | nr
}
const R: u64 = 2;
const W: u64 = 1;
const RW: u64 = 3;
const VIDIOC_QUERYCAP: u64 = ioc(R, 0, 104);
const VIDIOC_ENUM_FMT: u64 = ioc(RW, 2, 64);
const VIDIOC_G_FMT: u64 = ioc(RW, 4, 208);
const VIDIOC_S_FMT: u64 = ioc(RW, 5, 208);
const VIDIOC_REQBUFS: u64 = ioc(RW, 8, 20);
const VIDIOC_QUERYBUF: u64 = ioc(RW, 9, 88);
const VIDIOC_QBUF: u64 = ioc(RW, 15, 88);
const VIDIOC_DQBUF: u64 = ioc(RW, 17, 88);
const VIDIOC_STREAMON: u64 = ioc(W, 18, 4);
const VIDIOC_STREAMOFF: u64 = ioc(W, 19, 4);
const VIDIOC_G_PARM: u64 = ioc(RW, 21, 204);
const VIDIOC_S_PARM: u64 = ioc(RW, 22, 204);
const VIDIOC_ENUMINPUT: u64 = ioc(RW, 26, 80);
const VIDIOC_G_INPUT: u64 = ioc(R, 38, 4);
const VIDIOC_S_INPUT: u64 = ioc(RW, 39, 4);
const VIDIOC_TRY_FMT: u64 = ioc(RW, 64, 208);
const VIDIOC_G_PRIORITY: u64 = ioc(R, 67, 4);
const VIDIOC_S_PRIORITY: u64 = ioc(W, 68, 4);
const VIDIOC_ENUM_FRAMESIZES: u64 = ioc(RW, 74, 44);
const VIDIOC_ENUM_FRAMEINTERVALS: u64 = ioc(RW, 75, 52);
// Controls: this driver has none, which is what ENOTTY/EINVAL on these tells applications.
const VIDIOC_QUERYCTRL: u64 = ioc(RW, 36, 68);
const VIDIOC_QUERYMENU: u64 = ioc(RW, 37, 44);
const VIDIOC_G_CTRL: u64 = ioc(RW, 27, 8);
const VIDIOC_S_CTRL: u64 = ioc(RW, 28, 8);
const VIDIOC_G_EXT_CTRLS: u64 = ioc(RW, 71, 32);
const VIDIOC_S_EXT_CTRLS: u64 = ioc(RW, 72, 32);
const VIDIOC_TRY_EXT_CTRLS: u64 = ioc(RW, 73, 32);
const VIDIOC_QUERY_EXT_CTRL: u64 = ioc(RW, 103, 232);
const VIDIOC_CROPCAP: u64 = ioc(RW, 58, 44);
const VIDIOC_G_SELECTION: u64 = ioc(RW, 94, 64);

const V4L2_BUF_TYPE_VIDEO_CAPTURE: u32 = 1;
const V4L2_MEMORY_MMAP: u32 = 1;
const V4L2_FIELD_NONE: u32 = 1;
const V4L2_COLORSPACE_SRGB: u32 = 8;
const FLAG_MAPPED: u32 = 1;
const FLAG_QUEUED: u32 = 2;
const FLAG_DONE: u32 = 4;
const FLAG_ERROR: u32 = 0x40;
const FLAG_TS_MONOTONIC: u32 = 0x2000;
const CAP_VIDEO_CAPTURE: u32 = 1;
const CAP_EXT_PIX_FORMAT: u32 = 0x0020_0000;
const CAP_STREAMING: u32 = 0x0400_0000;
const CAP_DEVICE_CAPS: u32 = 0x8000_0000;

// ---------------------------------------------------------------------------
// Device state.
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq)]
enum BufState {
    Dequeued,
    Queued,
    Done,
}

struct Buf {
    dma: Dma,
    len: usize,
    used: usize,
    state: BufState,
    error: bool,
    sequence: u32,
    ts_ns: u64,
}

/// What feeds the device: a camera on USB, or the synthetic one.
enum Source {
    Usb(UsbCam),
    Virtual(Spinlock<VirtualCam>),
}

struct UsbCam {
    ctrl: u8,
    slot: SlotId,
    vs_iface: u8,
    bcd: u16,
    /// (alternate setting, endpoint address, payload bytes per interval, packet size)
    alts: Vec<(u8, u8, u32, u16)>,
}

struct VirtualCam {
    next_due_ns: u64,
    produced: u32,
}

struct State {
    fmt: usize,
    frame: usize,
    interval: u32,
    bufs: Vec<Buf>,
    queue: VecDeque<usize>,
    done: VecDeque<usize>,
    streaming: bool,
    seq: u32,
    asm: Option<Assembler>,
    /// USB packet size used to split isochronous data into packets.
    packet: usize,
    /// Memory of buffers released by REQBUFS(0): user space may still have it mapped, so it
    /// stays allocated until shutdown.
    retired: Vec<Dma>,
    dropped_frames: u32,
}

pub struct VideoDev {
    index: usize,
    name: String,
    desc: StreamDesc,
    src: Source,
    state: Spinlock<State>,
    wq: WaitQueue,
    gone: AtomicBool,
    busy: AtomicBool,
    me: Weak<VideoDev>,
}

static DEVICES: Spinlock<Vec<Option<Arc<VideoDev>>>> = Spinlock::new(Vec::new());

/// (index, name) of every camera, for `drivers::devreg`.
pub fn snapshots() -> Vec<(usize, String)> {
    DEVICES.lock().iter().flatten().map(|d| (d.index, d.name.clone())).collect()
}
static MADE: Spinlock<usize> = Spinlock::new(0);
static VIRTUAL_WANTED: AtomicBool = AtomicBool::new(false);
static VIRTUAL_DONE: AtomicBool = AtomicBool::new(false);

pub fn reset() {
    *DEVICES.lock() = Vec::new();
    *MADE.lock() = 0;
    VIRTUAL_DONE.store(false, Ordering::Relaxed);
}

pub fn set_options(cmdline: &str) {
    VIRTUAL_WANTED.store(cmdline.split_ascii_whitespace().any(|w| w == "uvc.virtual=1"), Ordering::Relaxed);
}

pub fn take_new_nodes() -> Vec<(String, u32)> {
    let n = DEVICES.lock().len();
    let mut made = MADE.lock();
    let out = (*made..n).map(|i| (alloc::format!("video{}", i), node_code(NODE_VIDEO, 0, i as u32))).collect();
    *made = n;
    out
}

pub fn open(index: usize, flags: u32) -> Result<Arc<dyn FileObject>, Errno> {
    let dev = DEVICES.lock().get(index).cloned().flatten().ok_or(ENODEV)?;
    if dev.gone.load(Ordering::Relaxed) {
        return Err(ENODEV);
    }
    if dev.busy.swap(true, Ordering::Relaxed) {
        return Err(EBUSY);
    }
    Ok(Arc::new(VideoFile { dev, nonblock: flags & 0o4000 != 0 }))
}

fn register(dev: impl FnOnce(usize, Weak<VideoDev>) -> VideoDev) -> Arc<VideoDev> {
    let mut list = DEVICES.lock();
    let index = list.iter().position(|d| d.is_none()).unwrap_or(list.len());
    let arc = Arc::new_cyclic(|me| dev(index, me.clone()));
    if index == list.len() {
        list.push(Some(arc.clone()));
    } else {
        list[index] = Some(arc.clone());
    }
    arc
}

fn new_state(desc: &StreamDesc) -> State {
    let f = &desc.formats[0];
    State {
        fmt: 0,
        frame: f.default_frame.checked_sub(1).map_or(0, |d| (d as usize).min(f.frames.len() - 1)),
        interval: 0,
        bufs: Vec::new(),
        queue: VecDeque::new(),
        done: VecDeque::new(),
        streaming: false,
        seq: 0,
        asm: None,
        packet: 1000,
        retired: Vec::new(),
        dropped_frames: 0,
    }
}

// ---------------------------------------------------------------------------
// USB binding.
// ---------------------------------------------------------------------------

pub fn bind(hc: &mut Xhci, id: SlotId, _gen: u32, info: &DevInfo, iface: &IfaceInfo) -> Option<Arc<dyn Class>> {
    if iface.class != 0x0e || iface.subclass != 1 {
        return None;
    }
    // bcdUVC from the VC header descriptor following this interface.
    let bcd = vc_bcd(&info.cfg_raw, iface.number).unwrap_or(0x0100);
    for vs in info.interfaces.iter().filter(|i| i.class == 0x0e && i.subclass == 2 && i.alt == 0) {
        let desc = parse_streaming(&info.cfg_raw, vs.number);
        if desc.formats.is_empty() {
            continue;
        }
        let alts: Vec<(u8, u8, u32, u16)> = info
            .interfaces
            .iter()
            .filter(|i| i.number == vs.number && i.alt > 0)
            .filter_map(|i| i.eps.iter().find(|e| e.attrs & 3 == 1 && e.addr & 0x80 != 0).map(|e| (i.alt, e.addr, e.mps as u32 * (e.max_burst as u32 + 1), e.mps)))
            .collect();
        if alts.is_empty() {
            println!("usb: UVC camera \"{}\": no isochronous alternate setting (bulk streaming is not supported)", info.product);
            continue;
        }
        let cam = UsbCam { ctrl: hc.index, slot: id, vs_iface: vs.number, bcd, alts };
        let dev = register(|index, me| VideoDev {
            index,
            name: info.product.clone(),
            state: Spinlock::new(new_state(&desc)),
            desc,
            src: Source::Usb(cam),
            wq: WaitQueue::new(),
            gone: AtomicBool::new(false),
            busy: AtomicBool::new(false),
            me,
        });
        println!("usb: UVC camera \"{}\" -> /dev/video{} ({} formats)", info.product, dev.index, dev.desc.formats.len());
        return Some(dev);
    }
    None
}

fn vc_bcd(cfg: &[u8], iface: u8) -> Option<u16> {
    let (mut pos, mut inside) = (0, false);
    while pos + 2 <= cfg.len() {
        let (len, ty) = (cfg[pos] as usize, cfg[pos + 1]);
        if len < 2 || pos + len > cfg.len() {
            break;
        }
        if ty == 4 && len >= 9 {
            inside = cfg[pos + 2] == iface && cfg[pos + 3] == 0;
        } else if ty == 0x24 && inside && len >= 5 && cfg[pos + 2] == 1 {
            return Some(u16::from_le_bytes([cfg[pos + 3], cfg[pos + 4]]));
        }
        pos += len;
    }
    None
}

impl Class for VideoDev {
    fn removed(&self) {
        self.gone.store(true, Ordering::Relaxed);
        for d in DEVICES.lock().iter_mut() {
            if d.as_ref().is_some_and(|x| core::ptr::eq(Arc::as_ptr(x), self)) {
                *d = None;
            }
        }
        self.wq.wake_all();
        crate::fs::notify();
    }

    fn data(&self, _hc: &mut Xhci, _slot: SlotId, _dci: usize, data: &[u8]) {
        let packet = self.state.lock().packet.max(1);
        for p in data.chunks(packet) {
            self.feed(p);
        }
    }

    fn driver_name(&self) -> &'static str {
        "uvcvideo"
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// Control transfers to the VideoStreaming interface through the controller.
struct UsbIo<'a> {
    hc: &'a mut Xhci,
    slot: SlotId,
    iface: u8,
}

impl ControlIo for UsbIo<'_> {
    fn set_cur(&mut self, selector: u8, data: &[u8]) -> Result<(), ()> {
        let mut d = data.to_vec();
        self.hc.control(self.slot, 0x21, SET_CUR, (selector as u16) << 8, self.iface as u16, &mut d).map(|_| ()).map_err(|_| ())
    }

    fn get(&mut self, request: u8, selector: u8, len: usize) -> Result<Vec<u8>, ()> {
        let mut d = alloc::vec![0u8; len];
        let n = self.hc.control(self.slot, 0xa1, request, (selector as u16) << 8, self.iface as u16, &mut d).map_err(|_| ())?;
        d.truncate(n);
        Ok(d)
    }
}

// ---------------------------------------------------------------------------
// Frame delivery.
// ---------------------------------------------------------------------------

impl VideoDev {
    fn feed(&self, packet: &[u8]) {
        let mut st = self.state.lock();
        let Some(asm) = st.asm.as_mut() else { return };
        let Some(frame) = asm.feed(packet) else { return };
        let Some(i) = st.queue.pop_front() else {
            st.dropped_frames += 1; // nobody supplied a buffer: the frame is lost, as in Linux
            return;
        };
        let seq = st.seq;
        st.seq = seq.wrapping_add(1);
        let b = &mut st.bufs[i];
        let n = frame.data.len().min(b.len);
        b.dma.write(0, &frame.data[..n]);
        b.used = n;
        b.error = frame.error || n < frame.data.len();
        b.sequence = seq;
        b.ts_ns = pic::now_ns();
        b.state = BufState::Done;
        st.done.push_back(i);
        drop(st);
        self.wq.wake_all();
        crate::fs::notify();
    }

    fn cur_frame(&self, st: &State) -> (&FormatDesc, &FrameDesc) {
        let f = &self.desc.formats[st.fmt];
        (f, &f.frames[st.frame.min(f.frames.len() - 1)])
    }

    fn interval_for(&self, st: &State) -> u32 {
        let (_, fr) = self.cur_frame(st);
        if st.interval != 0 { pick_interval(&fr.intervals, st.interval) } else { pick_interval(&fr.intervals, fr.default_interval) }
    }

    /// Start streaming: negotiate, select the alternate setting, start the endpoint.
    fn stream_on(&self) -> Result<(), Errno> {
        let (fmt_idx, frame_idx, interval, size, mjpeg, expected) = {
            let st = self.state.lock();
            if st.streaming {
                return Ok(());
            }
            let (f, fr) = self.cur_frame(&st);
            (f.index, fr.index, self.interval_for(&st), fr.max_frame_size as usize, f.mjpeg, if f.mjpeg { 0 } else { fr.max_frame_size as usize })
        };
        let mut packet = 1000;
        if let Source::Usb(cam) = &self.src {
            let owner: Arc<dyn Class> = self.me.upgrade().ok_or(ENODEV)?;
            let r = with_ctrl(cam.ctrl, |hc| -> Result<(usize, usize), Errno> {
                let len = {
                    let mut io = UsbIo { hc, slot: cam.slot, iface: cam.vs_iface };
                    control_len(&mut io, cam.bcd)
                };
                let ctrl = {
                    let mut io = UsbIo { hc, slot: cam.slot, iface: cam.vs_iface };
                    negotiate(&mut io, len, fmt_idx, frame_idx, interval).map_err(|_| EIO)?
                };
                let table: Vec<(u8, u32)> = cam.alts.iter().map(|a| (a.0, a.2)).collect();
                let alt = pick_alt(&table, ctrl.max_payload_transfer_size).ok_or(ENODEV)?;
                let &(_, ep, _, mps) = cam.alts.iter().find(|a| a.0 == alt).ok_or(ENODEV)?;
                hc.set_interface(cam.slot, cam.vs_iface, alt)?;
                if let Err(e) = hc.iso_start(cam.slot, ep, owner, ISO_DEPTH) {
                    let _ = hc.set_interface(cam.slot, cam.vs_iface, 0);
                    return Err(e);
                }
                Ok((mps as usize, ctrl.max_video_frame_size as usize))
            })
            .ok_or(ENODEV)??;
            packet = r.0.max(1);
            let mut st = self.state.lock();
            st.asm = Some(Assembler::new(size.max(r.1), expected, mjpeg));
        } else {
            self.state.lock().asm = Some(Assembler::new(size, expected, mjpeg));
        }
        let mut st = self.state.lock();
        st.packet = packet;
        st.streaming = true;
        st.seq = 0;
        if let Source::Virtual(v) = &self.src {
            let mut v = v.lock();
            v.next_due_ns = pic::now_ns();
            v.produced = 0;
        }
        Ok(())
    }

    fn stream_off(&self) {
        {
            let mut st = self.state.lock();
            if !st.streaming {
                return;
            }
            st.streaming = false;
            st.asm = None;
            // Every buffer goes back to the application's side.
            st.queue.clear();
            st.done.clear();
            for b in st.bufs.iter_mut() {
                b.state = BufState::Dequeued;
            }
        }
        if let Source::Usb(cam) = &self.src {
            let eps: Vec<u8> = cam.alts.iter().map(|a| a.1).collect();
            let _ = with_ctrl(cam.ctrl, |hc| {
                for ep in eps {
                    hc.iso_stop(cam.slot, ep);
                }
                let _ = hc.set_interface(cam.slot, cam.vs_iface, 0);
            });
        }
        self.wq.wake_all();
    }
}

// ---------------------------------------------------------------------------
// Virtual camera.
// ---------------------------------------------------------------------------

/// Byte `i` of synthetic frame `seq` (the first four bytes carry `seq` itself).
pub fn pattern_byte(seq: u32, i: usize) -> u8 {
    if i < 4 {
        seq.to_le_bytes()[i]
    } else {
        (i.wrapping_mul(7).wrapping_add(seq as usize * 13)) as u8
    }
}

fn virtual_desc() -> StreamDesc {
    let mk = |index: u8, w: u16, h: u16, size: u32| FrameDesc { index, width: w, height: h, max_frame_size: size, default_interval: 333_333, intervals: Intervals::Discrete(alloc::vec![333_333, 666_666]) };
    StreamDesc {
        endpoint: 0x81,
        formats: alloc::vec![
            FormatDesc { index: 1, pixfmt: PIX_YUYV, bits_per_pixel: 16, mjpeg: false, default_frame: 1, frames: alloc::vec![mk(1, 320, 240, 320 * 240 * 2), mk(2, 160, 120, 160 * 120 * 2)] },
            FormatDesc { index: 2, pixfmt: PIX_MJPEG, bits_per_pixel: 0, mjpeg: true, default_frame: 1, frames: alloc::vec![mk(1, 320, 240, 40_000)] },
        ],
    }
}

/// Make the virtual camera if `uvc.virtual=1` was given, and feed it one frame when due.
/// Called from the USB poll (timer tick).
pub fn tick_virtual() {
    if !VIRTUAL_WANTED.load(Ordering::Relaxed) {
        return;
    }
    if !VIRTUAL_DONE.swap(true, Ordering::Relaxed) {
        let desc = virtual_desc();
        let dev = register(|index, me| VideoDev {
            index,
            name: String::from("Pomelo virtual UVC camera"),
            state: Spinlock::new(new_state(&desc)),
            desc,
            src: Source::Virtual(Spinlock::new(VirtualCam { next_due_ns: 0, produced: 0 })),
            wq: WaitQueue::new(),
            gone: AtomicBool::new(false),
            busy: AtomicBool::new(false),
            me,
        });
        println!("uvc: virtual camera -> /dev/video{}", dev.index);
        return;
    }
    let devs: Vec<Arc<VideoDev>> = DEVICES.lock().iter().flatten().filter(|d| matches!(d.src, Source::Virtual(_))).cloned().collect();
    for d in devs {
        d.virtual_tick();
    }
}

impl VideoDev {
    fn virtual_tick(&self) {
        let Source::Virtual(v) = &self.src else { return };
        let (frame_bytes, mjpeg, interval) = {
            let st = self.state.lock();
            if !st.streaming {
                return;
            }
            let (f, fr) = self.cur_frame(&st);
            (fr.max_frame_size as usize, f.mjpeg, self.interval_for(&st))
        };
        let now = pic::now_ns();
        let seq = {
            let mut v = v.lock();
            if now < v.next_due_ns {
                return;
            }
            v.next_due_ns += interval as u64 * 100; // 100 ns units
            if v.next_due_ns + 1_000_000_000 < now {
                v.next_due_ns = now;
            }
            v.produced += 1;
            v.produced - 1
        };
        // A compressed frame is smaller than its limit and varies with the sequence number.
        let mut frame: Vec<u8> = if mjpeg {
            let n = 3000 + (seq as usize % 200);
            (0..n).map(|i| pattern_byte(seq, i)).collect()
        } else {
            (0..frame_bytes).map(|i| pattern_byte(seq, i)).collect()
        };
        if mjpeg {
            // start of image after the sequence number, end of image last
            frame[4] = 0;
            let n = frame.len();
            frame[n - 2] = 0xff;
            frame[n - 1] = 0xd9;
            frame.splice(0..0, [0xff, 0xd8]);
        }
        // Deterministic faults: the device flags every 7th frame and loses a packet of every 11th.
        let mut pkts = synth_packets(&frame, 1000, (seq & 1) as u8, seq.wrapping_mul(3000), seq % 7 == 3);
        if seq % 11 == 5 && pkts.len() > 2 {
            pkts.remove(1);
        }
        for p in pkts {
            self.feed(&p);
        }
    }
}

// ---------------------------------------------------------------------------
// The open file: V4L2 ioctls, poll, mmap.
// ---------------------------------------------------------------------------

pub struct VideoFile {
    dev: Arc<VideoDev>,
    nonblock: bool,
}

impl Drop for VideoFile {
    fn drop(&mut self) {
        self.dev.stream_off();
        {
            let mut st = self.dev.state.lock();
            // Buffers may still be mapped into a process: keep the memory, forget the buffers.
            let old: Vec<Buf> = core::mem::take(&mut st.bufs);
            st.retired.extend(old.into_iter().map(|b| b.dma));
            st.queue.clear();
            st.done.clear();
        }
        self.dev.busy.store(false, Ordering::Relaxed);
    }
}

fn put_u32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}
fn get_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap_or([0; 4]))
}
fn put_str(b: &mut [u8], off: usize, max: usize, s: &str) {
    let n = s.len().min(max - 1);
    b[off..off + n].copy_from_slice(&s.as_bytes()[..n]);
}

impl VideoFile {
    fn fill_fmt(&self, st: &State, out: &mut [u8; 208]) {
        let (f, fr) = self.dev.cur_frame(st);
        out.fill(0);
        put_u32(out, 0, V4L2_BUF_TYPE_VIDEO_CAPTURE);
        put_u32(out, 8, fr.width as u32);
        put_u32(out, 12, fr.height as u32);
        put_u32(out, 16, f.pixfmt);
        put_u32(out, 20, V4L2_FIELD_NONE);
        put_u32(out, 24, if f.mjpeg { 0 } else { fr.width as u32 * f.bits_per_pixel as u32 / 8 });
        put_u32(out, 28, fr.max_frame_size);
        put_u32(out, 32, V4L2_COLORSPACE_SRGB);
    }

    /// Pick the format/frame closest to a request: (format index, frame index).
    fn match_fmt(&self, pixfmt: u32, w: u32, h: u32) -> (usize, usize) {
        let fi = self.dev.desc.formats.iter().position(|f| f.pixfmt == pixfmt).unwrap_or(0);
        let f = &self.dev.desc.formats[fi];
        let fr = (0..f.frames.len())
            .min_by_key(|&i| (f.frames[i].width as i64 - w as i64).abs() + (f.frames[i].height as i64 - h as i64).abs())
            .unwrap_or(0);
        (fi, fr)
    }

    fn buf_info(&self, st: &State, i: usize, out: &mut [u8; 88]) {
        let b = &st.bufs[i];
        out.fill(0);
        put_u32(out, 0, i as u32);
        put_u32(out, 4, V4L2_BUF_TYPE_VIDEO_CAPTURE);
        put_u32(out, 8, if b.state == BufState::Done { b.used as u32 } else { 0 });
        let mut flags = FLAG_MAPPED | FLAG_TS_MONOTONIC;
        match b.state {
            BufState::Queued => flags |= FLAG_QUEUED,
            BufState::Done => flags |= FLAG_DONE | if b.error { FLAG_ERROR } else { 0 },
            BufState::Dequeued => {}
        }
        put_u32(out, 12, flags);
        put_u32(out, 16, V4L2_FIELD_NONE);
        out[24..32].copy_from_slice(&(b.ts_ns / 1_000_000_000).to_le_bytes());
        out[32..40].copy_from_slice(&(b.ts_ns / 1000 % 1_000_000).to_le_bytes());
        put_u32(out, 56, b.sequence);
        put_u32(out, 60, V4L2_MEMORY_MMAP);
        put_u32(out, 64, (i * stride_of(b.len)) as u32);
        put_u32(out, 72, b.len as u32);
    }

    fn ioctl_inner(&self, p: &Process, req: u64, arg: u64) -> Result<u64, Errno> {
        use crate::syscall::{uread, uwrite};
        let dev = &*self.dev;
        if dev.gone.load(Ordering::Relaxed) {
            return Err(ENODEV);
        }
        match req {
            VIDIOC_QUERYCAP => {
                let mut b = [0u8; 104];
                put_str(&mut b, 0, 16, "uvcvideo");
                put_str(&mut b, 16, 32, &dev.name);
                put_str(&mut b, 48, 32, &alloc::format!("usb-pomelo-{}", dev.index));
                put_u32(&mut b, 80, 0x0001_0000); // kernel version, as V4L2 reports it
                put_u32(&mut b, 84, CAP_VIDEO_CAPTURE | CAP_EXT_PIX_FORMAT | CAP_STREAMING | CAP_DEVICE_CAPS);
                put_u32(&mut b, 88, CAP_VIDEO_CAPTURE | CAP_EXT_PIX_FORMAT | CAP_STREAMING);
                uwrite(p, arg, &b)?;
                Ok(0)
            }
            VIDIOC_ENUM_FMT => {
                let mut b = [0u8; 64];
                uread(p, arg, &mut b)?;
                let i = get_u32(&b, 0) as usize;
                if get_u32(&b, 4) != V4L2_BUF_TYPE_VIDEO_CAPTURE {
                    return Err(EINVAL);
                }
                let f = dev.desc.formats.get(i).ok_or(EINVAL)?;
                put_u32(&mut b, 8, f.mjpeg as u32); // V4L2_FMT_FLAG_COMPRESSED
                b[12..44].fill(0);
                put_str(&mut b, 12, 32, if f.mjpeg { "Motion-JPEG" } else { fourcc_name(f.pixfmt) });
                put_u32(&mut b, 44, f.pixfmt);
                uwrite(p, arg, &b)?;
                Ok(0)
            }
            VIDIOC_G_FMT | VIDIOC_S_FMT | VIDIOC_TRY_FMT => {
                let mut b = [0u8; 208];
                uread(p, arg, &mut b)?;
                if get_u32(&b, 0) != V4L2_BUF_TYPE_VIDEO_CAPTURE {
                    return Err(EINVAL);
                }
                if req != VIDIOC_G_FMT {
                    let (fi, fr) = self.match_fmt(get_u32(&b, 16), get_u32(&b, 8), get_u32(&b, 12));
                    if req == VIDIOC_S_FMT {
                        let mut st = dev.state.lock();
                        if st.streaming || !st.bufs.is_empty() {
                            return Err(EBUSY);
                        }
                        st.fmt = fi;
                        st.frame = fr;
                        st.interval = 0;
                    } else {
                        let mut st = State { bufs: Vec::new(), ..new_state(&dev.desc) };
                        st.fmt = fi;
                        st.frame = fr;
                        self.fill_fmt(&st, &mut b);
                        uwrite(p, arg, &b)?;
                        return Ok(0);
                    }
                }
                let st = dev.state.lock();
                self.fill_fmt(&st, &mut b);
                drop(st);
                uwrite(p, arg, &b)?;
                Ok(0)
            }
            VIDIOC_ENUM_FRAMESIZES => {
                let mut b = [0u8; 44];
                uread(p, arg, &mut b)?;
                let f = dev.desc.formats.iter().find(|f| f.pixfmt == get_u32(&b, 4)).ok_or(EINVAL)?;
                let fr = f.frames.get(get_u32(&b, 0) as usize).ok_or(EINVAL)?;
                put_u32(&mut b, 8, 1); // V4L2_FRMSIZE_TYPE_DISCRETE
                put_u32(&mut b, 12, fr.width as u32);
                put_u32(&mut b, 16, fr.height as u32);
                uwrite(p, arg, &b)?;
                Ok(0)
            }
            VIDIOC_ENUM_FRAMEINTERVALS => {
                let mut b = [0u8; 52];
                uread(p, arg, &mut b)?;
                let f = dev.desc.formats.iter().find(|f| f.pixfmt == get_u32(&b, 4)).ok_or(EINVAL)?;
                let fr = f.frames.iter().find(|fr| fr.width as u32 == get_u32(&b, 8) && fr.height as u32 == get_u32(&b, 12)).ok_or(EINVAL)?;
                let i = get_u32(&b, 0) as usize;
                match &fr.intervals {
                    Intervals::Discrete(v) => {
                        let iv = *v.get(i).ok_or(EINVAL)?;
                        put_u32(&mut b, 16, 1);
                        put_u32(&mut b, 20, iv);
                        put_u32(&mut b, 24, 10_000_000);
                    }
                    Intervals::Range(lo, hi, step) => {
                        if i != 0 {
                            return Err(EINVAL);
                        }
                        put_u32(&mut b, 16, 3); // STEPWISE
                        for (o, n) in [(20, *lo), (28, *hi), (36, *step)] {
                            put_u32(&mut b, o, n);
                            put_u32(&mut b, o + 4, 10_000_000);
                        }
                    }
                }
                uwrite(p, arg, &b)?;
                Ok(0)
            }
            VIDIOC_G_PARM | VIDIOC_S_PARM => {
                let mut b = [0u8; 204];
                uread(p, arg, &mut b)?;
                if get_u32(&b, 0) != V4L2_BUF_TYPE_VIDEO_CAPTURE {
                    return Err(EINVAL);
                }
                let mut st = dev.state.lock();
                if req == VIDIOC_S_PARM {
                    let (num, den) = (get_u32(&b, 12) as u64, get_u32(&b, 16) as u64);
                    if st.streaming {
                        return Err(EBUSY);
                    }
                    if num != 0 && den != 0 {
                        st.interval = (num * 10_000_000 / den).clamp(1, u32::MAX as u64) as u32;
                    }
                }
                let iv = dev.interval_for(&st);
                drop(st);
                b[4..].fill(0);
                put_u32(&mut b, 4, 0x1000); // V4L2_CAP_TIMEPERFRAME
                put_u32(&mut b, 12, iv);
                put_u32(&mut b, 16, 10_000_000);
                uwrite(p, arg, &b)?;
                Ok(0)
            }
            VIDIOC_ENUMINPUT => {
                let mut b = [0u8; 80];
                uread(p, arg, &mut b)?;
                if get_u32(&b, 0) != 0 {
                    return Err(EINVAL);
                }
                put_str(&mut b, 4, 32, "Camera 1");
                put_u32(&mut b, 36, 2); // V4L2_INPUT_TYPE_CAMERA
                uwrite(p, arg, &b)?;
                Ok(0)
            }
            VIDIOC_G_INPUT | VIDIOC_G_PRIORITY => uwrite(p, arg, &[0u8; 4]).map(|_| 0),
            VIDIOC_S_INPUT => {
                let mut b = [0u8; 4];
                uread(p, arg, &mut b)?;
                if u32::from_le_bytes(b) == 0 { Ok(0) } else { Err(EINVAL) }
            }
            VIDIOC_S_PRIORITY => Ok(0),
            VIDIOC_REQBUFS => {
                let mut b = [0u8; 20];
                uread(p, arg, &mut b)?;
                if get_u32(&b, 4) != V4L2_BUF_TYPE_VIDEO_CAPTURE || get_u32(&b, 8) != V4L2_MEMORY_MMAP {
                    return Err(EINVAL);
                }
                let count = (get_u32(&b, 0) as usize).min(MAX_BUFFERS);
                let mut st = dev.state.lock();
                if st.streaming {
                    return Err(EBUSY);
                }
                let old: Vec<Buf> = core::mem::take(&mut st.bufs);
                st.retired.extend(old.into_iter().map(|b| b.dma));
                st.queue.clear();
                st.done.clear();
                let size = dev.cur_frame(&st).1.max_frame_size as usize;
                let size = size.max(4096).div_ceil(BUF_STRIDE_ALIGN) * BUF_STRIDE_ALIGN;
                if count > 0 && size > MAX_BUFFER_BYTES {
                    return Err(EINVAL);
                }
                for _ in 0..count {
                    let dma = Dma::alloc(size / 4096)?;
                    st.bufs.push(Buf { dma, len: size, used: 0, state: BufState::Dequeued, error: false, sequence: 0, ts_ns: 0 });
                }
                put_u32(&mut b, 0, count as u32);
                put_u32(&mut b, 12, 1); // V4L2_BUF_CAP_SUPPORTS_MMAP
                drop(st);
                uwrite(p, arg, &b)?;
                Ok(0)
            }
            VIDIOC_QUERYBUF | VIDIOC_QBUF => {
                let mut b = [0u8; 88];
                uread(p, arg, &mut b)?;
                if get_u32(&b, 4) != V4L2_BUF_TYPE_VIDEO_CAPTURE {
                    return Err(EINVAL);
                }
                let i = get_u32(&b, 0) as usize;
                let mut st = dev.state.lock();
                if i >= st.bufs.len() {
                    return Err(EINVAL);
                }
                if req == VIDIOC_QBUF {
                    if get_u32(&b, 60) != V4L2_MEMORY_MMAP {
                        return Err(EINVAL);
                    }
                    if st.bufs[i].state != BufState::Dequeued {
                        return Err(EINVAL);
                    }
                    st.bufs[i].state = BufState::Queued;
                    st.queue.push_back(i);
                }
                self.buf_info(&st, i, &mut b);
                drop(st);
                uwrite(p, arg, &b)?;
                Ok(0)
            }
            VIDIOC_DQBUF => {
                let mut b = [0u8; 88];
                uread(p, arg, &mut b)?;
                if get_u32(&b, 4) != V4L2_BUF_TYPE_VIDEO_CAPTURE {
                    return Err(EINVAL);
                }
                loop {
                    {
                        let mut st = dev.state.lock();
                        if !st.streaming && st.done.is_empty() {
                            return Err(EINVAL);
                        }
                        if let Some(i) = st.done.pop_front() {
                            self.buf_info(&st, i, &mut b);
                            st.bufs[i].state = BufState::Dequeued;
                            drop(st);
                            uwrite(p, arg, &b)?;
                            return Ok(0);
                        }
                    }
                    if dev.gone.load(Ordering::Relaxed) {
                        return Err(ENODEV);
                    }
                    if self.nonblock {
                        return Err(EAGAIN);
                    }
                    if crate::task::signal::pending() {
                        return Err(EINTR);
                    }
                    dev.wq.sleep();
                }
            }
            VIDIOC_STREAMON | VIDIOC_STREAMOFF => {
                let mut b = [0u8; 4];
                uread(p, arg, &mut b)?;
                if u32::from_le_bytes(b) != V4L2_BUF_TYPE_VIDEO_CAPTURE {
                    return Err(EINVAL);
                }
                if req == VIDIOC_STREAMON {
                    dev.stream_on()?;
                } else {
                    dev.stream_off();
                }
                Ok(0)
            }
            VIDIOC_QUERYCTRL | VIDIOC_QUERYMENU | VIDIOC_G_CTRL | VIDIOC_S_CTRL | VIDIOC_G_EXT_CTRLS | VIDIOC_S_EXT_CTRLS | VIDIOC_TRY_EXT_CTRLS | VIDIOC_QUERY_EXT_CTRL | VIDIOC_CROPCAP | VIDIOC_G_SELECTION => Err(EINVAL),
            _ => Err(ENOTTY),
        }
    }
}

fn stride_of(len: usize) -> usize {
    len.div_ceil(BUF_STRIDE_ALIGN) * BUF_STRIDE_ALIGN
}

fn fourcc_name(p: u32) -> &'static str {
    match p {
        PIX_YUYV => "YUYV 4:2:2",
        PIX_UYVY => "UYVY 4:2:2",
        PIX_NV12 => "Y/UV 4:2:0",
        PIX_YU12 => "Planar YUV 4:2:0",
        PIX_GREY => "8-bit Greyscale",
        _ => "Video",
    }
}

/// Physical region behind an mmap of the device: (address, length).
pub fn mmap_region(f: &VideoFile, offset: u64, len: u64) -> Result<(u64, u64), Errno> {
    let st = f.dev.state.lock();
    let first = st.bufs.first().ok_or(EINVAL)?;
    let stride = stride_of(first.len) as u64;
    if offset % stride != 0 {
        return Err(EINVAL);
    }
    let b = st.bufs.get((offset / stride) as usize).ok_or(EINVAL)?;
    if len == 0 || len > b.len as u64 {
        return Err(EINVAL);
    }
    Ok((b.dma.phys(), b.len as u64))
}

impl FileObject for VideoFile {
    fn poll(&self) -> u32 {
        let st = self.dev.state.lock();
        let mut r = 0;
        if !st.done.is_empty() {
            r |= POLLIN | 0x40; // POLLRDNORM
        }
        if self.dev.gone.load(Ordering::Relaxed) {
            r |= POLLERR | POLLHUP;
        }
        r
    }

    fn mode(&self) -> u32 {
        0o020660
    }

    fn label(&self) -> &'static str {
        "/dev/video"
    }

    fn ioctl(&self, p: &Process, req: u64, arg: u64) -> Option<Result<u64, Errno>> {
        match self.ioctl_inner(p, req, arg) {
            Err(e) if e == ENOTTY => None,
            r => Some(r),
        }
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}
