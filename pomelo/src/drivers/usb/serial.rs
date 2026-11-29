// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! USB serial ports: FTDI FT232-compatible adapters (QEMU's `usb-serial`, GPS
//! receivers, ...) and CDC-ACM modems, exposed as raw tty-like devices
//! `/dev/ttyUSBn` and `/dev/ttyACMn` (open/read/write/poll, termios accepted).
//!
//! Received bytes arrive through a continuous bulk-IN reader on the timer
//! tick; writes are synchronous bulk-OUT transfers.  The line discipline is
//! always raw: the termios structure is stored and baud rates are programmed
//! into the adapter, but ICANON/ECHO and friends are not implemented.

use super::xhci::Xhci;
use super::{node_code, with_ctrl, Class, DevInfo, IfaceInfo, SlotId, NODE_TTYACM, NODE_TTYUSB};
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

const RX_MAX: usize = 1 << 16;
const WRITE_CHUNK: usize = 4096;
const FTDI_STATUS_BYTES: usize = 2;

#[derive(Clone, Copy, PartialEq)]
enum Proto {
    Ftdi,
    Acm,
}

pub struct SerialPort {
    kind: u32,
    proto: Proto,
    ctrl: u8,
    slot: SlotId,
    iface: u8,
    bulk_out: u8,
    rx: Spinlock<VecDeque<u8>>,
    wq: WaitQueue,
    gone: AtomicBool,
    termios: Spinlock<[u8; 44]>,
}

static USB_PORTS: Spinlock<Vec<Option<Arc<SerialPort>>>> = Spinlock::new(Vec::new());
static ACM_PORTS: Spinlock<Vec<Option<Arc<SerialPort>>>> = Spinlock::new(Vec::new());
static MADE: Spinlock<(usize, usize)> = Spinlock::new((0, 0));

pub fn reset() {
    *USB_PORTS.lock() = Vec::new();
    *ACM_PORTS.lock() = Vec::new();
    *MADE.lock() = (0, 0);
}

pub fn take_new_nodes() -> Vec<(String, u32)> {
    let (nu, na) = (USB_PORTS.lock().len(), ACM_PORTS.lock().len());
    let mut made = MADE.lock();
    let mut out: Vec<(String, u32)> = (made.0..nu).map(|n| (alloc::format!("ttyUSB{}", n), node_code(NODE_TTYUSB, 0, n as u32))).collect();
    out.extend((made.1..na).map(|n| (alloc::format!("ttyACM{}", n), node_code(NODE_TTYACM, 0, n as u32))));
    *made = (nu, na);
    out
}

pub fn open(kind: u32, index: usize, _flags: u32) -> Result<Arc<dyn FileObject>, Errno> {
    let list = if kind == NODE_TTYUSB { &USB_PORTS } else { &ACM_PORTS };
    let port = list.lock().get(index).cloned().flatten().ok_or(ENODEV)?;
    Ok(port)
}

fn baud_from_cflag(c: u32) -> u32 {
    const LOW: [u32; 16] = [0, 50, 75, 110, 134, 150, 200, 300, 600, 1200, 1800, 2400, 4800, 9600, 19200, 38400];
    const HIGH: [u32; 16] = [0, 57600, 115200, 230400, 460800, 500000, 576000, 921600, 1000000, 1152000, 1500000, 2000000, 2500000, 3000000, 3500000, 4000000];
    let b = c & 0x100f;
    if b & 0x1000 != 0 { HIGH[(b & 0xf) as usize] } else { LOW[(b & 0xf) as usize] }
}

/// FT232-style divisor for `baud` (3 MHz reference, integer + eighths approximated to integer).
fn ftdi_divisor(baud: u32) -> (u16, u16) {
    let d = (3_000_000u32 / baud.max(183)).clamp(1, 0x1_ffff);
    ((d & 0xffff) as u16, ((d >> 16) & 1) as u16)
}

pub fn bind(hc: &mut Xhci, id: SlotId, _gen: u32, info: &DevInfo, iface: &IfaceInfo) -> Option<Arc<dyn Class>> {
    let ftdi = info.vid == 0x0403 && matches!(info.pid, 0x6001 | 0x6010 | 0x6011 | 0x6014 | 0x6015) && iface.class == 0xff;
    let acm = iface.class == 0x0a; // CDC data interface; the control interface is its neighbour
    if !ftdi && !acm {
        return None;
    }
    let bulk_in = iface.eps.iter().find(|e| e.attrs & 3 == 2 && e.addr & 0x80 != 0)?.addr;
    let bulk_out = iface.eps.iter().find(|e| e.attrs & 3 == 2 && e.addr & 0x80 == 0)?.addr;
    let comm = if acm {
        info.interfaces.iter().find(|i| i.class == 2 && i.subclass == 2 && i.proto != 0xff).map(|i| i.number)?
    } else {
        iface.number
    };
    let kind = if ftdi { NODE_TTYUSB } else { NODE_TTYACM };
    let mut termios = [0u8; 44];
    termios[8..12].copy_from_slice(&0x8bdu32.to_le_bytes()); // B9600 CS8 CREAD CLOCAL
    termios[17 + 6] = 1; // VMIN
    termios[36..40].copy_from_slice(&9600u32.to_le_bytes());
    termios[40..44].copy_from_slice(&9600u32.to_le_bytes());
    let port = Arc::new(SerialPort {
        kind,
        proto: if ftdi { Proto::Ftdi } else { Proto::Acm },
        ctrl: hc.index,
        slot: id,
        iface: comm,
        bulk_out,
        rx: Spinlock::new(VecDeque::new()),
        wq: WaitQueue::new(),
        gone: AtomicBool::new(false),
        termios: Spinlock::new(termios),
    });
    if ftdi {
        // Reset, 8N1, no flow control, DTR+RTS up, 9600 baud.
        let idx = comm as u16;
        let _ = hc.control(id, 0x40, 0, 0, idx, &mut []);
        let _ = hc.control(id, 0x40, 2, 0, idx, &mut []);
        let _ = hc.control(id, 0x40, 4, 8, idx, &mut []);
        let _ = hc.control(id, 0x40, 1, 0x0303, idx, &mut []);
        let (v, i) = ftdi_divisor(9600);
        let _ = hc.control(id, 0x40, 3, v, i, &mut []);
    } else {
        let mut coding = [0u8; 7];
        coding[0..4].copy_from_slice(&9600u32.to_le_bytes());
        coding[6] = 8;
        let _ = hc.control(id, 0x21, 0x20, 0, comm as u16, &mut coding);
        let _ = hc.control(id, 0x21, 0x22, 3, comm as u16, &mut []);
    }
    hc.start_continuous(id, bulk_in, port.clone()).ok()?;
    let list = if ftdi { &USB_PORTS } else { &ACM_PORTS };
    let mut l = list.lock();
    let n = match l.iter().position(|p| p.is_none()) {
        Some(n) => {
            l[n] = Some(port.clone());
            n
        }
        None => {
            l.push(Some(port.clone()));
            l.len() - 1
        }
    };
    println!("usb: {} serial \"{}\" -> /dev/tty{}{}", if ftdi { "FTDI" } else { "CDC-ACM" }, info.product, if ftdi { "USB" } else { "ACM" }, n);
    Some(port)
}

impl Class for SerialPort {
    fn removed(&self) {
        self.gone.store(true, Ordering::Relaxed);
        let list = if self.kind == NODE_TTYUSB { &USB_PORTS } else { &ACM_PORTS };
        for p in list.lock().iter_mut() {
            if p.as_ref().is_some_and(|x| core::ptr::eq(Arc::as_ptr(x), self)) {
                *p = None;
            }
        }
        self.wq.wake_all();
        crate::fs::notify();
    }

    fn data(&self, _hc: &mut Xhci, _slot: SlotId, _dci: usize, data: &[u8]) {
        // FTDI prefixes every packet with two modem-status bytes.
        let payload = if self.proto == Proto::Ftdi { data.get(FTDI_STATUS_BYTES..).unwrap_or(&[]) } else { data };
        if payload.is_empty() {
            return;
        }
        {
            let mut rx = self.rx.lock();
            let room = RX_MAX.saturating_sub(rx.len());
            rx.extend(payload.iter().take(room).copied());
        }
        self.wq.wake_all();
        crate::fs::notify();
    }

    fn driver_name(&self) -> &'static str {
        "ftdi_sio"
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl FileObject for SerialPort {
    fn read(&self, out: &mut [u8], nonblock: bool) -> Result<usize, Errno> {
        if out.is_empty() {
            return Ok(0);
        }
        loop {
            {
                let mut rx = self.rx.lock();
                if !rx.is_empty() {
                    let n = out.len().min(rx.len());
                    for b in out.iter_mut().take(n) {
                        *b = rx.pop_front().unwrap_or(0);
                    }
                    return Ok(n);
                }
            }
            if self.gone.load(Ordering::Relaxed) {
                return Err(EIO);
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

    fn write(&self, buf: &[u8], _nonblock: bool) -> Result<usize, Errno> {
        if self.gone.load(Ordering::Relaxed) {
            return Err(EIO);
        }
        for chunk in buf.chunks(WRITE_CHUNK) {
            let mut tmp = chunk.to_vec();
            with_ctrl(self.ctrl, |hc| hc.bulk(self.slot, self.bulk_out, &mut tmp, 3000)).ok_or(EIO)??;
        }
        Ok(buf.len())
    }

    fn poll(&self) -> u32 {
        let mut r = POLLOUT;
        if !self.rx.lock().is_empty() {
            r |= POLLIN;
        }
        if self.gone.load(Ordering::Relaxed) {
            r |= POLLHUP | POLLERR;
        }
        r
    }

    fn mode(&self) -> u32 {
        0o020660
    }

    fn label(&self) -> &'static str {
        "/dev/ttyUSB"
    }

    fn readable_bytes(&self) -> Option<usize> {
        Some(self.rx.lock().len())
    }

    fn ioctl(&self, p: &Process, req: u64, arg: u64) -> Option<Result<u64, Errno>> {
        use crate::syscall::{uread, uwrite};
        const TCGETS: u64 = 0x5401;
        const TCSETS: u64 = 0x5402;
        const TCSETSF: u64 = 0x5404;
        const TIOCMGET: u64 = 0x5415;
        const TIOCMBIS: u64 = 0x5416;
        const TIOCMBIC: u64 = 0x5417;
        const TIOCMSET: u64 = 0x5418;
        const TCFLSH: u64 = 0x540b;
        const TCSBRK: u64 = 0x5409;
        const TIOCEXCL: u64 = 0x540c;
        const TIOCNXCL: u64 = 0x540d;
        const TCGETS2: u64 = 0x802c542a;
        const TCSETS2: u64 = 0x402c542b;
        const TCSETSW2: u64 = 0x402c542c;
        const TCSETSF2: u64 = 0x402c542d;
        let r = (|| -> Result<u64, Errno> {
            match req {
                TCGETS => uwrite(p, arg, &self.termios.lock()[..36]).map(|_| 0),
                TCGETS2 => uwrite(p, arg, &*self.termios.lock()).map(|_| 0),
                TCSETS..=TCSETSF | TCSETS2 | TCSETSW2 | TCSETSF2 => {
                    let two = req >= TCSETS2;
                    let mut raw = [0u8; 44];
                    uread(p, arg, &mut raw[..if two { 44 } else { 36 }])?;
                    let cflag = u32::from_le_bytes(raw[8..12].try_into().unwrap());
                    let mut baud = baud_from_cflag(cflag);
                    if two && cflag & 0x100f == 0x1000 {
                        baud = u32::from_le_bytes(raw[40..44].try_into().unwrap()); // BOTHER: explicit rate
                    }
                    {
                        let mut t = self.termios.lock();
                        let keep = if two { 0 } else { 36 };
                        t[..44 - if two { 0 } else { 8 }].copy_from_slice(&raw[..44 - if two { 0 } else { 8 }]);
                        let _ = keep;
                        t[36..40].copy_from_slice(&baud.to_le_bytes());
                        t[40..44].copy_from_slice(&baud.to_le_bytes());
                    }
                    if baud > 0 {
                        self.set_baud(baud);
                    }
                    if req == TCSETSF || req == TCSETSF2 {
                        self.rx.lock().clear();
                    }
                    Ok(0)
                }
                TIOCMGET => uwrite(p, arg, &(0x006u32 | 0x020 | 0x040).to_le_bytes()).map(|_| 0), // DTR RTS CTS CAR
                TIOCMBIS | TIOCMBIC | TIOCMSET => Ok(0),
                TCFLSH => {
                    self.rx.lock().clear();
                    Ok(0)
                }
                TCSBRK | TIOCEXCL | TIOCNXCL => Ok(0),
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

impl SerialPort {
    fn set_baud(&self, baud: u32) {
        let _ = with_ctrl(self.ctrl, |hc| match self.proto {
            Proto::Ftdi => {
                let (v, i) = ftdi_divisor(baud);
                let _ = hc.control(self.slot, 0x40, 3, v, i | self.iface as u16, &mut []);
            }
            Proto::Acm => {
                let mut coding = [0u8; 7];
                coding[0..4].copy_from_slice(&baud.to_le_bytes());
                coding[6] = 8;
                let _ = hc.control(self.slot, 0x21, 0x20, 0, self.iface as u16, &mut coding);
            }
        });
    }
}
