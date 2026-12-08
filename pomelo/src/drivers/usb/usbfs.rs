// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Raw device access for user space: `/dev/bus/usb/BBB/DDD` with the usbfs
//! ioctl subset libusb 1.0 uses.  This is the base for running device drivers
//! (Bluetooth, webcams, ...) as isolated user-space processes.
//!
//! * `read()` returns the device descriptor followed by the configuration
//!   descriptor, `lseek` works.
//! * Control transfers (ioctl CONTROL and control URBs) are synchronous.
//! * Bulk/interrupt URBs are asynchronous, one per endpoint in flight (more are
//!   queued); the kernel keeps their buffers privately, copying in at submit
//!   and out at reap time.
//! * Isochronous transfers, port reset, alternate settings and streams are not
//!   supported.
//!
//! A user-space driver takes an interface with CLAIMINTERFACE; if a kernel class
//! driver owns it, DISCONNECT_CLAIM (or DISCONNECT) detaches that driver first.
//! Detached kernel drivers are not re-attached.

use super::xhci::{Xhci, BOUNCE_BYTES};
use super::{node_code, with_ctrl, NODE_USBFS};
use crate::errno::*;
use crate::fs::{FileObject, POLLERR, POLLHUP, POLLIN, POLLOUT};
use crate::sync::Spinlock;
use crate::task::{Process, WaitQueue};
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::any::Any;
use core::sync::atomic::{AtomicBool, Ordering};

const ENODATA: Errno = Errno(61);

const URB_ISO: u8 = 0;
const URB_INTERRUPT: u8 = 1;
const URB_CONTROL: u8 = 2;
const URB_BULK: u8 = 3;
const URB_SIZE: usize = 56;
const MAX_URBS: usize = 64;

const CAP_ZERO_PACKET: u32 = 1;
const CAP_NO_PACKET_SIZE_LIM: u32 = 4;
const CAP_REAP_AFTER_DISCONNECT: u32 = 0x10;

struct Urb {
    /// User-space address of the `struct usbdevfs_urb` (returned by REAPURB).
    user_ptr: u64,
    ty: u8,
    ep: u8,
    buffer: u64,
    length: usize,
    /// Data to send (OUT) / received data (IN) until it is copied to user space.
    data: Vec<u8>,
    status: i32,
    actual: usize,
}

#[derive(Default)]
struct State {
    queued: VecDeque<Urb>,
    inflight: Vec<Urb>,
    completed: VecDeque<Urb>,
    claimed: u32,
}

pub struct UsbFile {
    ctrl: u8,
    slot: u8,
    generation: u32,
    st: Spinlock<State>,
    pos: Spinlock<usize>,
    wq: WaitQueue,
    gone: AtomicBool,
}

static FILES: Spinlock<Vec<Arc<UsbFile>>> = Spinlock::new(Vec::new());
static NEW_NODES: Spinlock<Vec<(String, u32)>> = Spinlock::new(Vec::new());

/// A device was configured: its node appears under /dev/bus/usb.
pub fn device_added(ctrl: u8, slot: u8) {
    let (bus, dev) = (ctrl as u32 + 1, slot as u32);
    NEW_NODES.lock().push((alloc::format!("bus/usb/{:03}/{:03}", bus, dev), node_code(NODE_USBFS, bus, dev)));
}

pub fn take_new_nodes() -> Vec<(String, u32)> {
    core::mem::take(&mut *NEW_NODES.lock())
}

pub fn reset() {
    *FILES.lock() = Vec::new();
    *NEW_NODES.lock() = Vec::new();
}

pub fn open(bus: u8, dev: u8) -> Result<Arc<dyn FileObject>, Errno> {
    let ctrl = bus.checked_sub(1).ok_or(ENODEV)?;
    let generation = with_ctrl(ctrl, |hc| hc.slot(dev).map(|s| s.generation)).flatten().ok_or(ENODEV)?;
    let f = Arc::new(UsbFile {
        ctrl,
        slot: dev,
        generation,
        st: Spinlock::new(State::default()),
        pos: Spinlock::new(0),
        wq: WaitQueue::new(),
        gone: AtomicBool::new(false),
    });
    FILES.lock().push(f.clone());
    Ok(f)
}

fn le32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}

fn le64(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}

fn errno_status(e: Errno) -> i32 {
    -e.0
}

/// An asynchronous transfer finished (called from the event dispatcher with the controller locked).
pub fn urb_done(hc: &mut Xhci, slot: u8, generation: u32, dci: usize, cc: u8, data: Vec<u8>) {
    let files: Vec<Arc<UsbFile>> = FILES.lock().iter().filter(|f| f.ctrl == hc.index && f.slot == slot && f.generation == generation).cloned().collect();
    for f in files {
        let mut st = f.st.lock();
        let Some(i) = st.inflight.iter().position(|u| (u.ep & 0x0f) as usize * 2 + (u.ep >> 7) as usize == dci) else { continue };
        let mut u = st.inflight.swap_remove(i);
        u.status = match cc {
            1 | 13 => 0,
            6 => -32,  // EPIPE: stall
            4 | 3 => -71, // EPROTO / babble
            _ => -5,
        };
        u.actual = if u.ep & 0x80 != 0 { data.len() } else { data.len().min(u.length) };
        if u.ep & 0x80 != 0 {
            u.data = data;
        } else if u.status == 0 && cc != 13 {
            u.actual = u.length;
        }
        st.completed.push_back(u);
        start_next(hc, &f, &mut st);
        drop(st);
        f.wq.wake_all();
        crate::fs::notify();
        return;
    }
}

/// Start queued URBs whose endpoint is free.
fn start_next(hc: &mut Xhci, f: &UsbFile, st: &mut State) {
    let mut i = 0;
    while i < st.queued.len() {
        let ep = st.queued[i].ep;
        if st.inflight.iter().any(|u| u.ep == ep) || hc.endpoint_busy(f.slot, ep) {
            i += 1;
            continue;
        }
        let mut u = st.queued.remove(i).unwrap();
        match hc.submit_async(f.slot, ep, u.length, &u.data) {
            Ok(()) => st.inflight.push(u),
            Err(e) => {
                u.status = errno_status(e);
                st.completed.push_back(u);
            }
        }
    }
}

impl UsbFile {
    /// Run `f` on this file's controller if the device is still there.
    fn with_hc<R>(&self, f: impl FnOnce(&mut Xhci) -> Result<R, Errno>) -> Result<R, Errno> {
        if self.gone.load(Ordering::Relaxed) {
            return Err(ENODEV);
        }
        with_ctrl(self.ctrl, |hc| {
            if hc.slot_gen(self.slot, self.generation).is_none() {
                self.gone.store(true, Ordering::Relaxed);
                return Err(ENODEV);
            }
            f(hc)
        })
        .unwrap_or(Err(ENODEV))
    }

    fn check_claimed_ep(&self, hc: &Xhci, ep: u8) -> Result<(), Errno> {
        let s = hc.slot(self.slot).ok_or(ENODEV)?;
        let iface = s.info.interfaces.iter().find(|i| i.alt == 0 && i.eps.iter().any(|e| e.addr == ep)).ok_or(ENOENT)?;
        if self.st.lock().claimed & (1 << iface.number) == 0 {
            return Err(EINVAL);
        }
        Ok(())
    }

    fn submit(&self, p: &Process, arg: u64) -> Result<u64, Errno> {
        use crate::syscall::{uread, uwrite};
        let mut raw = [0u8; URB_SIZE];
        uread(p, arg, &mut raw)?;
        let (ty, ep) = (raw[0], raw[1]);
        let (buffer, length) = (le64(&raw, 16), le32(&raw, 24) as i32);
        if length < 0 || length as usize > BOUNCE_BYTES {
            return Err(EINVAL);
        }
        let length = length as usize;
        let mut urb = Urb { user_ptr: arg, ty, ep, buffer, length, data: Vec::new(), status: 0, actual: 0 };
        if ep & 0x80 == 0 && length > 0 {
            urb.data = alloc::vec![0u8; length];
            uread(p, buffer, &mut urb.data)?;
        }
        {
            let st = self.st.lock();
            if st.queued.len() + st.inflight.len() + st.completed.len() >= MAX_URBS {
                return Err(ENOMEM);
            }
        }
        match ty {
            URB_CONTROL => {
                if length < 8 {
                    return Err(EINVAL);
                }
                let mut setup = alloc::vec![0u8; length];
                uread(p, buffer, &mut setup)?;
                let (rt, req) = (setup[0], setup[1]);
                let (value, index) = (u16::from_le_bytes([setup[2], setup[3]]), u16::from_le_bytes([setup[4], setup[5]]));
                let wlen = u16::from_le_bytes([setup[6], setup[7]]) as usize;
                if wlen != length - 8 {
                    return Err(EINVAL);
                }
                let mut data = setup[8..].to_vec();
                let r = self.with_hc(|hc| hc.control(self.slot, rt, req, value, index, &mut data));
                match r {
                    Ok(n) => {
                        urb.status = 0;
                        urb.actual = n;
                        if rt & 0x80 != 0 {
                            urb.data = data[..n].to_vec();
                        }
                    }
                    Err(e) if e == ENODEV => return Err(e),
                    Err(e) => urb.status = errno_status(e),
                }
                if rt & 0x80 == 0 || urb.status != 0 {
                    // OUT (or failed): nothing to hand back; `urb.data` still holds the submitted setup+data, which `reap` would
                    // write to `buffer + 8` (8 bytes past the user's own buffer end).
                    urb.data.clear();
                }
                self.st.lock().completed.push_back(urb);
                self.wq.wake_all();
                crate::fs::notify();
            }
            URB_BULK | URB_INTERRUPT => {
                self.with_hc(|hc| {
                    self.check_claimed_ep(hc, ep)?;
                    let mut st = self.st.lock();
                    st.queued.push_back(urb);
                    start_next(hc, self, &mut st);
                    Ok(())
                })?;
            }
            URB_ISO => return Err(EOPNOTSUPP),
            _ => return Err(EINVAL),
        }
        let _ = uwrite;
        Ok(0)
    }

    fn reap(&self, p: &Process, arg: u64, nonblock: bool) -> Result<u64, Errno> {
        use crate::syscall::uwrite;
        loop {
            let urb = self.st.lock().completed.pop_front();
            if let Some(u) = urb {
                if u.ep & 0x80 != 0 || (u.ty == URB_CONTROL && !u.data.is_empty()) {
                    let at = if u.ty == URB_CONTROL { u.buffer + 8 } else { u.buffer };
                    uwrite(p, at, &u.data[..u.data.len().min(u.length)])?;
                }
                // status, actual_length (error_count stays 0)
                let actual = if u.ty == URB_CONTROL { u.actual } else { u.actual } as i32;
                uwrite(p, u.user_ptr + 4, &u.status.to_le_bytes())?;
                uwrite(p, u.user_ptr + 28, &actual.to_le_bytes())?;
                uwrite(p, arg, &u.user_ptr.to_le_bytes())?;
                return Ok(0);
            }
            if self.gone.load(Ordering::Relaxed) {
                return Err(ENODEV);
            }
            if nonblock {
                return Err(EAGAIN);
            }
            if crate::task::signal::pending() {
                return Err(EINTR);
            }
            self.wq.sleep();
        }
    }

    fn discard(&self, user_ptr: u64) -> Result<u64, Errno> {
        let mut st = self.st.lock();
        if let Some(i) = st.queued.iter().position(|u| u.user_ptr == user_ptr) {
            let mut u = st.queued.remove(i).unwrap();
            u.status = -2; // ENOENT: discarded
            st.completed.push_back(u);
            drop(st);
            self.wq.wake_all();
            crate::fs::notify();
            return Ok(0);
        }
        if let Some(i) = st.inflight.iter().position(|u| u.user_ptr == user_ptr) {
            let mut u = st.inflight.swap_remove(i);
            drop(st);
            let ep = u.ep;
            let _ = self.with_hc(|hc| {
                hc.cancel_async(self.slot, ep);
                Ok(())
            });
            u.status = -2;
            let mut st = self.st.lock();
            st.completed.push_back(u);
            let _ = with_ctrl(self.ctrl, |hc| start_next(hc, self, &mut st));
            drop(st);
            self.wq.wake_all();
            crate::fs::notify();
            return Ok(0);
        }
        Err(EINVAL)
    }

    fn do_ioctl(&self, p: &Process, req: u64, arg: u64) -> Result<u64, Errno> {
        use crate::syscall::{uread, uwrite};
        // _IOC(dir, 'U', nr, size): only 'U' ioctls are ours.
        if (req >> 8) & 0xff != b'U' as u64 {
            return Err(ENOTTY);
        }
        match req & 0xff {
            0 => {
                // CONTROL: { u8 type, u8 req, u16 value, u16 index, u16 len, u32 timeout, void *data }
                let mut c = [0u8; 24];
                uread(p, arg, &mut c)?;
                let (rt, rq) = (c[0], c[1]);
                let (value, index, len) = (u16::from_le_bytes([c[2], c[3]]), u16::from_le_bytes([c[4], c[5]]), u16::from_le_bytes([c[6], c[7]]) as usize);
                let ptr = le64(&c, 16);
                if len > BOUNCE_BYTES {
                    return Err(EINVAL);
                }
                let mut data = alloc::vec![0u8; len];
                if rt & 0x80 == 0 && len > 0 {
                    uread(p, ptr, &mut data)?;
                }
                let n = self.with_hc(|hc| hc.control(self.slot, rt, rq, value, index, &mut data))?;
                if rt & 0x80 != 0 && n > 0 {
                    uwrite(p, ptr, &data[..n])?;
                }
                Ok(n as u64)
            }
            2 => {
                // BULK: { u32 ep, u32 len, u32 timeout, void *data }
                let mut c = [0u8; 24];
                uread(p, arg, &mut c)?;
                let (ep, len, timeout, ptr) = (le32(&c, 0) as u8, le32(&c, 4) as usize, le32(&c, 8) as u64, le64(&c, 16));
                if len > 1 << 20 {
                    return Err(EINVAL);
                }
                let mut data = alloc::vec![0u8; len];
                let inbound = ep & 0x80 != 0;
                if !inbound && len > 0 {
                    uread(p, ptr, &mut data)?;
                }
                let timeout = if timeout == 0 { 5000 } else { timeout.min(10_000) };
                let mut done = 0;
                self.with_hc(|hc| {
                    self.check_claimed_ep(hc, ep)?;
                    while done < len || (len == 0 && done == 0) {
                        let n = (len - done).min(BOUNCE_BYTES);
                        let got = hc.bulk(self.slot, ep, &mut data[done..done + n], timeout)?;
                        done += got;
                        if got < n || len == 0 {
                            break; // short packet ends the transfer
                        }
                    }
                    Ok(())
                })?;
                if inbound && done > 0 {
                    uwrite(p, ptr, &data[..done])?;
                }
                Ok(done as u64)
            }
            3 => {
                let mut b = [0u8; 4];
                uread(p, arg, &mut b)?;
                let ep = u32::from_le_bytes(b) as u8;
                self.with_hc(|hc| hc.reset_ep(self.slot, ep)).map(|_| 0)
            }
            4 => {
                // SETINTERFACE { u32 interface, u32 altsetting }
                let mut b = [0u8; 8];
                uread(p, arg, &mut b)?;
                let (iface, alt) = (le32(&b, 0), le32(&b, 4));
                if iface > 255 || alt > 255 {
                    return Err(EINVAL);
                }
                self.with_hc(|hc| {
                    // A kernel driver's transfers would be pulled away under it.
                    if hc.slot(self.slot).is_some_and(|s| s.iface_drivers.iter().any(|d| d.0 as u32 == iface)) {
                        return Err(EBUSY);
                    }
                    hc.set_interface(self.slot, iface as u8, alt as u8)
                })
                .map(|_| 0)
            }
            5 => {
                let mut b = [0u8; 4];
                uread(p, arg, &mut b)?;
                let want = u32::from_le_bytes(b);
                let have = self.with_hc(|hc| Ok(hc.slot(self.slot).map(|s| s.info.config_value)))?.ok_or(ENODEV)?;
                if want == have as u32 { Ok(0) } else { Err(EINVAL) }
            }
            8 => {
                // GETDRIVER { u32 interface; char driver[256] }
                let mut b = [0u8; 260];
                uread(p, arg, &mut b[..4])?;
                let n = le32(&b, 0) as u8;
                let name = self.with_hc(|hc| Ok(hc.slot(self.slot).and_then(|s| s.iface_drivers.iter().find(|d| d.0 == n).map(|d| d.1.driver_name()))))?;
                let name = name.ok_or(ENODATA)?;
                b[4..4 + name.len()].copy_from_slice(name.as_bytes());
                uwrite(p, arg, &b).map(|_| 0)
            }
            10 => self.submit(p, arg),
            11 => self.discard(arg),
            12 => self.reap(p, arg, false),
            13 => self.reap(p, arg, true),
            15 | 16 => {
                let mut b = [0u8; 4];
                uread(p, arg, &mut b)?;
                let n = u32::from_le_bytes(b);
                if n >= 32 {
                    return Err(EINVAL);
                }
                let claim = req & 0xff == 15;
                self.with_hc(|hc| {
                    let s = hc.slot(self.slot).ok_or(ENODEV)?;
                    if claim {
                        if !s.info.interfaces.iter().any(|i| i.number as u32 == n) {
                            return Err(ENOENT);
                        }
                        if s.iface_drivers.iter().any(|d| d.0 as u32 == n) {
                            return Err(EBUSY); // a kernel driver owns it: DISCONNECT_CLAIM first
                        }
                        if !hc.claim(self.slot, n as u8) {
                            return Err(EBUSY);
                        }
                        self.st.lock().claimed |= 1 << n;
                    } else {
                        if self.st.lock().claimed & (1 << n) == 0 {
                            return Err(EINVAL);
                        }
                        hc.release_claim(self.slot, n as u8);
                        self.st.lock().claimed &= !(1 << n);
                    }
                    Ok(0)
                })
            }
            17 => {
                // CONNECTINFO { u32 devnum; u8 slow }
                let (devnum, slow) = self.with_hc(|hc| Ok((self.slot as u32, hc.slot(self.slot).is_some_and(|s| s.speed == 2))))?;
                let mut b = [0u8; 8];
                b[0..4].copy_from_slice(&devnum.to_le_bytes());
                b[4] = slow as u8;
                uwrite(p, arg, &b).map(|_| 0)
            }
            18 => {
                // IOCTL { int ifno; int ioctl_code; void *data }: only the (dis)connect codes.
                let mut b = [0u8; 16];
                uread(p, arg, &mut b)?;
                let (ifno, code) = (le32(&b, 0), le32(&b, 4) as u64);
                match code & 0xff {
                    22 => self.detach(ifno as u8),
                    23 => Ok(0),
                    _ => Err(ENOTTY),
                }
            }
            20 => Err(EOPNOTSUPP), // RESET (port reset + re-configuration is not implemented)
            21 => {
                let mut b = [0u8; 4];
                uread(p, arg, &mut b)?;
                let ep = u32::from_le_bytes(b) as u8;
                self.with_hc(|hc| hc.clear_halt(self.slot, ep)).map(|_| 0)
            }
            22 => Ok(0),
            23 => Ok(0),
            26 => uwrite(p, arg, &(CAP_NO_PACKET_SIZE_LIM | CAP_REAP_AFTER_DISCONNECT | 0 * CAP_ZERO_PACKET).to_le_bytes()).map(|_| 0),
            27 => {
                // DISCONNECT_CLAIM { u32 interface; u32 flags; char driver[256] }: detach the kernel driver, claim.
                let mut b = [0u8; 264];
                uread(p, arg, &mut b)?;
                let n = le32(&b, 0);
                if n >= 32 {
                    return Err(EINVAL);
                }
                self.detach(n as u8)?;
                self.with_hc(|hc| {
                    if !hc.claim(self.slot, n as u8) {
                        return Err(EBUSY);
                    }
                    self.st.lock().claimed |= 1 << n;
                    Ok(0)
                })
            }
            31 => {
                // GET_SPEED: xHCI speed id -> usb_device_speed
                let s = self.with_hc(|hc| Ok(hc.slot(self.slot).map_or(0, |s| s.speed)))?;
                Ok(match s {
                    1 => 2,
                    2 => 1,
                    3 => 3,
                    4 => 5,
                    5 => 6,
                    _ => 0,
                })
            }
            _ => Err(ENOTTY),
        }
    }

    /// Unbind the kernel driver of an interface (DISCONNECT).
    fn detach(&self, n: u8) -> Result<u64, Errno> {
        self.with_hc(|hc| {
            let s = hc.slot_mut(self.slot).ok_or(ENODEV)?;
            if let Some(i) = s.iface_drivers.iter().position(|d| d.0 == n) {
                let (_, class) = s.iface_drivers.remove(i);
                class.removed();
                s.classes.retain(|c| !Arc::ptr_eq(c, &class));
                let eps: Vec<u8> = s.info.interfaces.iter().filter(|f| f.number == n && f.alt == 0).flat_map(|f| f.eps.iter().map(|e| e.addr)).collect();
                for ep in eps {
                    hc.stop_continuous(self.slot, ep);
                }
                Ok(0)
            } else {
                Err(ENODATA)
            }
        })
    }
}

impl FileObject for UsbFile {
    fn read(&self, out: &mut [u8], _nonblock: bool) -> Result<usize, Errno> {
        let image = self.with_hc(|hc| {
            let s = hc.slot(self.slot).ok_or(ENODEV)?;
            let mut v = s.info.dev_desc.to_vec();
            v.extend_from_slice(&s.info.cfg_raw);
            Ok(v)
        })?;
        let mut pos = self.pos.lock();
        let n = out.len().min(image.len().saturating_sub(*pos));
        out[..n].copy_from_slice(&image[*pos..*pos + n]);
        *pos += n;
        Ok(n)
    }

    fn seek(&self, offset: i64, whence: u64) -> Result<u64, Errno> {
        let mut pos = self.pos.lock();
        let base = match whence {
            0 => 0,
            1 => *pos as i64,
            _ => return Err(EINVAL),
        };
        let new = base.checked_add(offset).filter(|&n| n >= 0).ok_or(EINVAL)?;
        *pos = new as usize;
        Ok(new as u64)
    }

    fn poll(&self) -> u32 {
        let mut r = 0;
        if !self.st.lock().completed.is_empty() {
            r |= POLLOUT | POLLIN;
        }
        if self.gone.load(Ordering::Relaxed) || with_ctrl(self.ctrl, |hc| hc.slot_gen(self.slot, self.generation).is_none()).unwrap_or(true) {
            r |= POLLERR | POLLHUP | POLLOUT;
        }
        r
    }

    fn mode(&self) -> u32 {
        0o020664
    }

    fn label(&self) -> &'static str {
        "/dev/bus/usb"
    }

    fn on_close(&self) {
        // Cancel what is still running and give the interfaces back.
        let (inflight, claimed) = {
            let mut st = self.st.lock();
            st.queued.clear();
            (core::mem::take(&mut st.inflight), st.claimed)
        };
        let _ = with_ctrl(self.ctrl, |hc| {
            if hc.slot_gen(self.slot, self.generation).is_some() {
                for u in &inflight {
                    hc.cancel_async(self.slot, u.ep);
                }
                for n in 0..32u8 {
                    if claimed & (1 << n) != 0 {
                        hc.release_claim(self.slot, n);
                    }
                }
            }
        });
        let me: *const UsbFile = self;
        FILES.lock().retain(|f| !core::ptr::eq(Arc::as_ptr(f), me));
    }

    fn ioctl(&self, p: &Process, req: u64, arg: u64) -> Option<Result<u64, Errno>> {
        match self.do_ioctl(p, req, arg) {
            Err(e) if e == ENOTTY => None,
            r => Some(r),
        }
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}
