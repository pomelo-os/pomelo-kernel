// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! `/dev/i2c-N`: raw access to an I2C bus from user space (Linux's i2c-dev), root only.
//!
//! Every pointer and length from user space is validated before it is used; a device address
//! owned by a kernel driver needs `I2C_SLAVE_FORCE`, as in Linux.

use super::*;
use crate::fs::{self, FileObject, POLLIN, POLLOUT};
use crate::syscall::{uread, uwrite};
use crate::task::Process;
use core::sync::atomic::{AtomicU16, AtomicU32};

const I2C_RETRIES: u32 = 0x0701;
const I2C_TIMEOUT: u32 = 0x0702;
const I2C_SLAVE: u32 = 0x0703;
const I2C_TENBIT: u32 = 0x0704;
const I2C_FUNCS: u32 = 0x0705;
const I2C_SLAVE_FORCE: u32 = 0x0706;
const I2C_RDWR: u32 = 0x0707;
const I2C_PEC: u32 = 0x0708;
const I2C_SMBUS: u32 = 0x0720;
/// At most this many messages in one `I2C_RDWR` (I2C_RDWR_IOCTL_MAX_MSGS).
const RDWR_MAX_MSGS: usize = 42;

pub struct I2cFile {
    bus: Arc<Bus>,
    addr: AtomicU16,
    pec: AtomicU16,
    retries: AtomicU32,
    timeout: AtomicU32,
}

pub const RDEV_MAJOR: u64 = 89;

pub fn open(nr: u8, flags: u32, path: String) -> Result<Arc<fs::File>, Errno> {
    if crate::task::current().cred.lock().euid != 0 {
        return Err(EACCES);
    }
    let bus = bus(nr as u32).ok_or(ENXIO)?;
    // Addresses start out as "none": a read/write before I2C_SLAVE is EINVAL.
    Ok(fs::File::object_at(Arc::new(I2cFile { bus, addr: AtomicU16::new(0xffff), pec: AtomicU16::new(0), retries: AtomicU32::new(1), timeout: AtomicU32::new(100) }), flags, path))
}

impl I2cFile {
    fn addr(&self) -> Result<u16, Errno> {
        match self.addr.load(Ordering::Relaxed) {
            0xffff => Err(EINVAL),
            a => Ok(a),
        }
    }

    fn rdwr(&self, p: &Process, arg: u64) -> Result<u64, Errno> {
        let mut h = [0u8; 16];
        uread(p, arg, &mut h)?;
        let ptr = u64::from_le_bytes(h[0..8].try_into().unwrap());
        let n = u32::from_le_bytes(h[8..12].try_into().unwrap()) as usize;
        if n == 0 || n > RDWR_MAX_MSGS {
            return Err(EINVAL);
        }
        let mut raw = alloc::vec![0u8; n * 16];
        uread(p, ptr, &mut raw)?;
        let mut msgs = Vec::with_capacity(n);
        let mut bufs = Vec::with_capacity(n);
        let mut total = 0usize;
        for i in 0..n {
            let m = &raw[i * 16..i * 16 + 16];
            let (addr, flags, len) = (u16::from_le_bytes([m[0], m[1]]), u16::from_le_bytes([m[2], m[3]]), u16::from_le_bytes([m[4], m[5]]) as usize);
            let bptr = u64::from_le_bytes(m[8..16].try_into().unwrap());
            if flags & !(I2C_M_RD | I2C_M_TEN | I2C_M_RECV_LEN | I2C_M_NO_RD_ACK | I2C_M_IGNORE_NAK | I2C_M_REV_DIR_ADDR | I2C_M_NOSTART | I2C_M_STOP) != 0 {
                return Err(EINVAL);
            }
            if len > 8192 || flags & I2C_M_RECV_LEN != 0 && (flags & I2C_M_RD == 0 || len != 1) {
                return Err(EINVAL);
            }
            total += len;
            if total > 65536 {
                return Err(EINVAL);
            }
            let mut buf = alloc::vec![0u8; len];
            if flags & I2C_M_RD == 0 && len > 0 {
                uread(p, bptr, &mut buf)?;
            }
            // RECV_LEN: the device sends the length, which may grow the buffer to I2C_SMBUS_BLOCK_MAX + 1.
            if flags & I2C_M_RECV_LEN != 0 {
                buf = alloc::vec![0u8; SMBUS_BLOCK_MAX + 2];
                buf.truncate(1);
            }
            bufs.push(bptr);
            msgs.push(Msg { addr, flags, buf });
        }
        let r = self.bus.transfer(&mut msgs, self.retries.load(Ordering::Relaxed))?;
        for (m, &bptr) in msgs.iter().zip(&bufs).take(r) {
            if m.is_read() && !m.buf.is_empty() {
                uwrite(p, bptr, &m.buf)?;
            }
        }
        Ok(r as u64)
    }

    fn smbus(&self, p: &Process, arg: u64) -> Result<u64, Errno> {
        let mut h = [0u8; 16];
        uread(p, arg, &mut h)?;
        let (rw, cmd, size) = (h[0], h[1], u32::from_le_bytes(h[4..8].try_into().unwrap()));
        let dptr = u64::from_le_bytes(h[8..16].try_into().unwrap());
        if rw > 1 {
            return Err(EINVAL);
        }
        let write = rw == 0;
        if !matches!(size, SMBUS_QUICK | SMBUS_BYTE | SMBUS_BYTE_DATA | SMBUS_WORD_DATA | SMBUS_PROC_CALL | SMBUS_BLOCK_DATA | SMBUS_I2C_BLOCK_BROKEN | SMBUS_BLOCK_PROC_CALL | SMBUS_I2C_BLOCK_DATA) {
            return Err(EINVAL);
        }
        let addr = self.addr()?;
        let flags = if self.pec.load(Ordering::Relaxed) != 0 { I2C_CLIENT_PEC } else { 0 };
        let retries = self.retries.load(Ordering::Relaxed);
        // QUICK and a written BYTE carry no data.
        if size == SMBUS_QUICK || (size == SMBUS_BYTE && write) {
            let mut d = SmbusData::new();
            self.bus.smbus(addr, flags, write, cmd, size, &mut d, retries)?;
            return Ok(0);
        }
        if dptr == 0 {
            return Err(EINVAL);
        }
        let dsize = match size {
            SMBUS_BYTE | SMBUS_BYTE_DATA => 1,
            SMBUS_WORD_DATA | SMBUS_PROC_CALL => 2,
            _ => SMBUS_BLOCK_MAX + 2,
        };
        let mut d = SmbusData::new();
        uread(p, dptr, &mut d.block[..dsize])?;
        // Block lengths come from user space: bounded here, not trusted below.
        if matches!(size, SMBUS_BLOCK_DATA | SMBUS_I2C_BLOCK_DATA | SMBUS_I2C_BLOCK_BROKEN | SMBUS_BLOCK_PROC_CALL) && d.block[0] as usize > SMBUS_BLOCK_MAX {
            return Err(EINVAL);
        }
        let size = if size == SMBUS_I2C_BLOCK_BROKEN { SMBUS_I2C_BLOCK_DATA } else { size };
        self.bus.smbus(addr, flags, write, cmd, size, &mut d, retries)?;
        if !write || size == SMBUS_PROC_CALL || size == SMBUS_BLOCK_PROC_CALL {
            uwrite(p, dptr, &d.block[..dsize])?;
        }
        Ok(0)
    }
}

impl FileObject for I2cFile {
    /// Plain `read(2)`: one read message of `len` bytes from the selected address.
    fn read(&self, out: &mut [u8], _nonblock: bool) -> Result<usize, Errno> {
        let addr = self.addr()?;
        if out.len() > 8192 {
            return Err(EINVAL);
        }
        let mut m = [Msg::read(addr, out.len())];
        let n = self.bus.transfer(&mut m, self.retries.load(Ordering::Relaxed))?;
        if n != 1 {
            return Err(EREMOTEIO);
        }
        out.copy_from_slice(&m[0].buf);
        Ok(out.len())
    }

    fn write(&self, buf: &[u8], _nonblock: bool) -> Result<usize, Errno> {
        let addr = self.addr()?;
        if buf.len() > 8192 {
            return Err(EINVAL);
        }
        let mut m = [Msg::write(addr, buf)];
        let n = self.bus.transfer(&mut m, self.retries.load(Ordering::Relaxed))?;
        if n != 1 {
            return Err(EREMOTEIO);
        }
        Ok(buf.len())
    }

    fn poll(&self) -> u32 {
        POLLIN | POLLOUT
    }

    fn mode(&self) -> u32 {
        0o020600
    }

    fn rdev(&self) -> u64 {
        (RDEV_MAJOR << 8) | self.bus.nr as u64
    }

    fn label(&self) -> &'static str {
        "/dev/i2c"
    }

    fn ioctl(&self, p: &Process, request: u64, arg: u64) -> Option<Result<u64, Errno>> {
        let req = request as u32;
        let r = match req {
            I2C_SLAVE | I2C_SLAVE_FORCE => {
                // 7-bit addresses only (Linux checks nothing else here; i2cdetect scans 0x03-0x77).
                if arg > 0x7f {
                    Err(EINVAL)
                } else if req == I2C_SLAVE && self.bus.is_bound(arg as u16) {
                    Err(EBUSY)
                } else {
                    self.addr.store(arg as u16, Ordering::Relaxed);
                    Ok(0)
                }
            }
            I2C_TENBIT => {
                if arg != 0 { Err(EOPNOTSUPP) } else { Ok(0) }
            }
            I2C_PEC => {
                self.pec.store((arg != 0) as u16, Ordering::Relaxed);
                Ok(0)
            }
            I2C_FUNCS => uwrite(p, arg, &(self.bus.adap.funcs() as u64).to_le_bytes()).map(|_| 0),
            I2C_RETRIES => {
                // Linux takes any value; bounded here so a retry loop cannot be made endless.
                self.retries.store(arg.min(16) as u32, Ordering::Relaxed);
                Ok(0)
            }
            I2C_TIMEOUT => {
                self.timeout.store(arg.min(u32::MAX as u64) as u32, Ordering::Relaxed);
                Ok(0)
            }
            I2C_RDWR => self.rdwr(p, arg),
            I2C_SMBUS => self.smbus(p, arg),
            _ => return None,
        };
        Some(r)
    }

    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}
