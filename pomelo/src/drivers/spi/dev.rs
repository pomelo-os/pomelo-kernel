// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! `/dev/spidevB.C`: user-space SPI access (drivers/spi/spidev.c), root only.
//!
//! `read`/`write` are half-duplex transfers, the `SPI_IOC_*` ioctls set the mode, word size and
//! speed of this open file and `SPI_IOC_MESSAGE(n)` runs n transfers as one message.  Every
//! pointer and length from user space is checked before use; a message is at most 4096 bytes in
//! total, as in Linux's default `bufsiz`.

use super::*;
use crate::fs::{self, FileObject, POLLIN, POLLOUT};
use crate::syscall::{uread, uwrite};
use crate::task::Process;

pub const RDEV_MAJOR: u64 = 153;
const BUFSIZ: usize = 4096;
const XFER_SIZE: usize = 32;

const RD_MODE: u32 = 0x8001_6b01;
const WR_MODE: u32 = 0x4001_6b01;
const RD_LSB_FIRST: u32 = 0x8001_6b02;
const WR_LSB_FIRST: u32 = 0x4001_6b02;
const RD_BITS: u32 = 0x8001_6b03;
const WR_BITS: u32 = 0x4001_6b03;
const RD_SPEED: u32 = 0x8004_6b04;
const WR_SPEED: u32 = 0x4004_6b04;
const RD_MODE32: u32 = 0x8004_6b05;
const WR_MODE32: u32 = 0x4004_6b05;

pub struct SpiFile {
    bus: Arc<Bus>,
    dev: SpiDevice,
    cfg: Spinlock<Cfg>,
}

pub fn open(minor: u16, flags: u32, path: String) -> Result<Arc<fs::File>, Errno> {
    if crate::task::current().cred.lock().euid != 0 {
        return Err(EACCES);
    }
    let (bus, dev) = Bus::device_by_minor(minor as u32).ok_or(ENXIO)?;
    if dev.bound {
        return Err(EBUSY);
    }
    let cfg = Spinlock::new(dev.cfg);
    Ok(fs::File::object_at(Arc::new(SpiFile { bus, dev, cfg }), flags, path))
}

impl SpiFile {
    fn run(&self, xfers: &mut [Xfer]) -> Result<(), Errno> {
        let cfg = *self.cfg.lock();
        self.bus.sync(self.dev.cs, &cfg, xfers)
    }

    fn message(&self, p: &Process, size: usize, arg: u64) -> Result<u64, Errno> {
        if size % XFER_SIZE != 0 {
            return Err(EINVAL);
        }
        let n = size / XFER_SIZE;
        if n == 0 {
            return Ok(0);
        }
        if n > MAX_XFERS {
            return Err(EINVAL);
        }
        let mut raw = alloc::vec![0u8; size];
        uread(p, arg, &mut raw)?;
        let mut xfers = Vec::with_capacity(n);
        let mut ptrs = Vec::with_capacity(n);
        let mut total = 0usize;
        for i in 0..n {
            let m = &raw[i * XFER_SIZE..(i + 1) * XFER_SIZE];
            let (txp, rxp) = (u64::from_le_bytes(m[0..8].try_into().unwrap()), u64::from_le_bytes(m[8..16].try_into().unwrap()));
            let len = u32::from_le_bytes(m[16..20].try_into().unwrap()) as usize;
            let speed = u32::from_le_bytes(m[20..24].try_into().unwrap());
            let delay = u16::from_le_bytes(m[24..26].try_into().unwrap());
            let (bits, cs_change, tx_nbits, rx_nbits) = (m[26], m[27], m[28], m[29]);
            // Single-wire only: dual/quad/octal are not implemented by any controller here.
            if tx_nbits > 1 || rx_nbits > 1 {
                return Err(EINVAL);
            }
            total = total.checked_add(len).ok_or(EMSGSIZE)?;
            if total > BUFSIZ {
                return Err(EMSGSIZE);
            }
            let mut x = Xfer { len, speed_hz: speed, bits, delay_us: delay, cs_change: cs_change != 0, ..Default::default() };
            if txp != 0 {
                let mut b = alloc::vec![0u8; len];
                uread(p, txp, &mut b)?;
                x.tx = Some(b);
            }
            if rxp != 0 {
                x.rx = Some(alloc::vec![0u8; len]);
            }
            ptrs.push(rxp);
            xfers.push(x);
        }
        self.run(&mut xfers)?;
        for (x, &rxp) in xfers.iter().zip(&ptrs) {
            if let (Some(r), true) = (&x.rx, rxp != 0) {
                uwrite(p, rxp, r)?;
            }
        }
        Ok(total as u64)
    }

    fn set_mode(&self, mode: u32) -> Result<(), Errno> {
        if mode & !(self.bus.ctlr.mode_bits() | MODE_LSB_FIRST) != 0 {
            return Err(EINVAL);
        }
        self.cfg.lock().mode = mode;
        Ok(())
    }
}

impl FileObject for SpiFile {
    fn read(&self, out: &mut [u8], _nonblock: bool) -> Result<usize, Errno> {
        if out.len() > BUFSIZ {
            return Err(EMSGSIZE);
        }
        if out.is_empty() {
            return Ok(0);
        }
        let mut x = [Xfer::read(out.len())];
        self.run(&mut x)?;
        out.copy_from_slice(x[0].rx.as_ref().unwrap());
        Ok(out.len())
    }

    fn write(&self, buf: &[u8], _nonblock: bool) -> Result<usize, Errno> {
        if buf.len() > BUFSIZ {
            return Err(EMSGSIZE);
        }
        if buf.is_empty() {
            return Ok(0);
        }
        self.run(&mut [Xfer::write(buf)])?;
        Ok(buf.len())
    }

    fn poll(&self) -> u32 {
        POLLIN | POLLOUT
    }
    fn mode(&self) -> u32 {
        0o020600
    }
    fn rdev(&self) -> u64 {
        (RDEV_MAJOR << 8) | (((self.dev.minor >> 8) as u64) << 4) | (self.dev.minor & 0xff) as u64
    }
    fn label(&self) -> &'static str {
        "/dev/spidev"
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }

    fn ioctl(&self, p: &Process, request: u64, arg: u64) -> Option<Result<u64, Errno>> {
        let req = request as u32;
        // SPI_IOC_MESSAGE(n): type 'k', number 0, direction write, size n * 32.
        if (req >> 8) & 0xff == 0x6b && req & 0xff == 0 && req >> 30 == 1 {
            return Some(self.message(p, ((req >> 16) & 0x3fff) as usize, arg));
        }
        let cfg = *self.cfg.lock();
        let r = match req {
            RD_MODE => uwrite(p, arg, &[(cfg.mode & 0xff) as u8]).map(|_| 0),
            RD_LSB_FIRST => uwrite(p, arg, &[(cfg.mode & MODE_LSB_FIRST != 0) as u8]).map(|_| 0),
            RD_BITS => uwrite(p, arg, &[if cfg.bits == 0 { 8 } else { cfg.bits }]).map(|_| 0),
            RD_SPEED => uwrite(p, arg, &cfg.speed_hz.to_le_bytes()).map(|_| 0),
            RD_MODE32 => uwrite(p, arg, &cfg.mode.to_le_bytes()).map(|_| 0),
            WR_MODE | WR_MODE32 | WR_LSB_FIRST => (|| {
                let mut b = [0u8; 4];
                let n = if req == WR_MODE32 { 4 } else { 1 };
                uread(p, arg, &mut b[..n])?;
                let v = u32::from_le_bytes(b);
                let new = match req {
                    WR_MODE => (cfg.mode & !0xff) | v,
                    WR_LSB_FIRST => (cfg.mode & !MODE_LSB_FIRST) | if v != 0 { MODE_LSB_FIRST } else { 0 },
                    _ => v,
                };
                self.set_mode(new).map(|_| 0)
            })(),
            WR_BITS => (|| {
                let mut b = [0u8; 1];
                uread(p, arg, &mut b)?;
                let bits = if b[0] == 0 { 8 } else { b[0] };
                let (lo, hi) = self.bus.ctlr.bits_range();
                if bits < lo || bits > hi {
                    return Err(EINVAL);
                }
                self.cfg.lock().bits = bits;
                Ok(0)
            })(),
            WR_SPEED => (|| {
                let mut b = [0u8; 4];
                uread(p, arg, &mut b)?;
                let hz = u32::from_le_bytes(b);
                // 0 means "the controller's maximum", as in spi_setup().
                self.cfg.lock().speed_hz = if hz == 0 { self.bus.ctlr.max_speed_hz() } else { hz };
                Ok(0)
            })(),
            _ => return None,
        };
        Some(r)
    }
}
