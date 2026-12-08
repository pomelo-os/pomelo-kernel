// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! /dev/i2c-N: the Linux i2c-dev ABI.  read()/write() to the address set with I2C_SLAVE(_FORCE); ioctls I2C_RETRIES,
//! I2C_TIMEOUT (stored, the controllers use their own bounded timeouts), I2C_SLAVE, I2C_SLAVE_FORCE, I2C_TENBIT, I2C_FUNCS,
//! I2C_RDWR (up to 42 messages, flags RD and TEN only), I2C_PEC (accepted, ignored), I2C_SMBUS (quick, byte, byte/word data,
//! process call, block data, I2C block data).  Controller failures return the errnos of i2c-core (ENXIO address NACK,
//! EREMOTEIO data NACK, EAGAIN arbitration lost, ETIMEDOUT, EIO).

use crate::errno::*;
use crate::fs::{File, FileOps, POLLIN, POLLOUT, Stat, S_IFCHR};
use crate::i2c::{self, Adapter, XErr};
use crate::sched;
use crate::sync::Spinlock;
use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use i2c_core::{Msg, Op, smbus};

pub const I2C_RETRIES: u64 = 0x0701;
pub const I2C_TIMEOUT: u64 = 0x0702;
pub const I2C_SLAVE: u64 = 0x0703;
pub const I2C_TENBIT: u64 = 0x0704;
pub const I2C_FUNCS: u64 = 0x0705;
pub const I2C_SLAVE_FORCE: u64 = 0x0706;
pub const I2C_RDWR: u64 = 0x0707;
pub const I2C_PEC: u64 = 0x0708;
pub const I2C_SMBUS: u64 = 0x0720;
const I2C_M_RD: u16 = 1;
const I2C_M_TEN: u16 = 0x10;
const MAX_IO: usize = 8192;

struct St {
    addr: u16,
    set: bool,
    ten: bool,
    retries: u32,
    timeout: u32,
}

pub struct I2cFile {
    adapter: Arc<Adapter>,
    n: u8,
    st: Spinlock<St>,
}

pub fn open(n: u8) -> Result<Box<dyn FileOps>, Errno> {
    // raw access to a bus: any device on it can be read and written (sensors, EEPROMs, PMICs): root only
    crate::cred::require_for(crate::cred::Cap::SysRawio, "i2c-open").map_err(|_| EACCES)?;
    let adapter = i2c::get(n as usize).ok_or(ENODEV)?;
    Ok(Box::new(I2cFile { adapter, n, st: Spinlock::new(St { addr: 0, set: false, ten: false, retries: 1, timeout: 100 }) }))
}

fn x(e: XErr) -> Errno {
    e.errno()
}

impl FileOps for I2cFile {
    fn read(&self, _f: &File, buf: &mut [u8], _off: u64) -> Result<usize, Errno> {
        let (addr, ten, retries) = {
            let s = self.st.lock();
            if !s.set {
                return Err(EINVAL);
            }
            (s.addr, s.ten, s.retries)
        };
        let n = buf.len().min(MAX_IO);
        if n == 0 {
            return Ok(0);
        }
        let mut m = [Msg { addr, ten, op: Op::Read(&mut buf[..n]) }];
        self.adapter.transfer(&mut m, retries).map_err(x)?;
        Ok(n)
    }

    fn write(&self, _f: &File, buf: &[u8], _off: u64) -> Result<usize, Errno> {
        let (addr, ten, retries) = {
            let s = self.st.lock();
            if !s.set {
                return Err(EINVAL);
            }
            (s.addr, s.ten, s.retries)
        };
        let n = buf.len().min(MAX_IO);
        let mut m = [Msg { addr, ten, op: Op::Write(&buf[..n]) }];
        self.adapter.transfer(&mut m, retries).map_err(x)?;
        Ok(n)
    }

    fn poll(&self, _f: &File) -> u32 {
        POLLIN | POLLOUT
    }

    fn ioctl(&self, _f: &File, req: u64, arg: u64) -> Result<u64, Errno> {
        let mm = sched::cur().proc.mm();
        match req {
            I2C_RETRIES => {
                self.st.lock().retries = (arg as u32).min(100);
                Ok(0)
            }
            I2C_TIMEOUT => {
                self.st.lock().timeout = (arg as u32).min(100_000);
                Ok(0)
            }
            I2C_SLAVE | I2C_SLAVE_FORCE => {
                let mut s = self.st.lock();
                let max = if s.ten { 0x3ff } else { 0x7f };
                if arg > max {
                    return Err(EINVAL);
                }
                if req == I2C_SLAVE {
                    // reserved ranges (general call, CBUS, ..., 10-bit prefix) and addresses a kernel driver owns
                    if !s.ten && (arg < 0x08 || arg > 0x77) {
                        return Err(EINVAL);
                    }
                    if self.adapter.claimed(arg as u16).is_some() {
                        return Err(EBUSY);
                    }
                }
                s.addr = arg as u16;
                s.set = true;
                Ok(0)
            }
            I2C_TENBIT => {
                let mut s = self.st.lock();
                if arg != 0 && self.adapter.func.load(core::sync::atomic::Ordering::Relaxed) & i2c_core::func::TEN_BIT_ADDR == 0 {
                    return Err(EINVAL);
                }
                s.ten = arg != 0;
                Ok(0)
            }
            I2C_FUNCS => {
                let f = self.adapter.func.load(core::sync::atomic::Ordering::Relaxed) as u64;
                mm.write(arg, &f.to_le_bytes())?;
                Ok(0)
            }
            I2C_PEC => Ok(0),
            I2C_RDWR => self.rdwr(arg),
            I2C_SMBUS => self.smbus(arg),
            _ => Err(ENOTTY),
        }
    }

    fn stat(&self, _f: &File) -> Stat {
        Stat { dev: 5, mode: S_IFCHR | 0o600, nlink: 1, rdev: (89 << 8) | self.n as u64, blksize: 1024, ..Stat::default() }
    }
    fn label(&self) -> &'static str {
        "i2c-dev"
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

impl I2cFile {
    fn rdwr(&self, arg: u64) -> Result<u64, Errno> {
        let mm = sched::cur().proc.mm();
        let mut h = [0u8; 16];
        mm.read(arg, &mut h)?; // struct i2c_rdwr_ioctl_data { struct i2c_msg *msgs; __u32 nmsgs; }
        let ptr = u64::from_le_bytes(h[0..8].try_into().unwrap());
        let n = u32::from_le_bytes(h[8..12].try_into().unwrap()) as usize;
        if n == 0 || n > i2c_core::MAX_MSGS {
            return Err(EINVAL);
        }
        let mut raw = alloc::vec![0u8; n * 16];
        mm.read(ptr, &mut raw)?;
        // struct i2c_msg { __u16 addr; __u16 flags; __u16 len; __u16 pad; __u64 buf; }
        let mut hdr: Vec<(u16, u16, usize, u64)> = Vec::with_capacity(n);
        for r in raw.chunks_exact(16) {
            let (addr, flags, len) = (u16::from_le_bytes([r[0], r[1]]), u16::from_le_bytes([r[2], r[3]]), u16::from_le_bytes([r[4], r[5]]) as usize);
            if flags & !(I2C_M_RD | I2C_M_TEN) != 0 || len > MAX_IO {
                return Err(EINVAL);
            }
            hdr.push((addr, flags, len, u64::from_le_bytes(r[8..16].try_into().unwrap())));
        }
        let mut bufs: Vec<Vec<u8>> = Vec::with_capacity(n);
        for &(_, flags, len, p) in &hdr {
            let mut b = alloc::vec![0u8; len];
            if flags & I2C_M_RD == 0 && len > 0 {
                mm.read(p, &mut b)?;
            }
            bufs.push(b);
        }
        let retries = self.st.lock().retries;
        {
            let mut msgs: Vec<Msg> = hdr
                .iter()
                .zip(bufs.iter_mut())
                .map(|(&(addr, flags, _, _), b)| Msg { addr, ten: flags & I2C_M_TEN != 0, op: if flags & I2C_M_RD != 0 { Op::Read(b) } else { Op::Write(b) } })
                .collect();
            self.adapter.transfer(&mut msgs, retries).map_err(x)?;
        }
        for (&(_, flags, len, p), b) in hdr.iter().zip(bufs.iter()) {
            if flags & I2C_M_RD != 0 && len > 0 {
                mm.write(p, b)?;
            }
        }
        Ok(n as u64)
    }

    fn smbus(&self, arg: u64) -> Result<u64, Errno> {
        let mm = sched::cur().proc.mm();
        let mut h = [0u8; 16];
        mm.read(arg, &mut h)?; // struct i2c_smbus_ioctl_data { __u8 read_write; __u8 command; __u32 size; union i2c_smbus_data *data; }
        let (rw, cmd, size, dptr) = (h[0], h[1], u32::from_le_bytes(h[4..8].try_into().unwrap()), u64::from_le_bytes(h[8..16].try_into().unwrap()));
        if rw > 1 {
            return Err(EINVAL);
        }
        let (addr, ten, set, retries) = {
            let s = self.st.lock();
            (s.addr, s.ten, s.set, s.retries)
        };
        if !set {
            return Err(EINVAL);
        }
        let mut data = [0u8; 34];
        // the data union: read for writes, and for the I2C block read whose count is data[0]
        let needs_in = (rw == 0 && size != smbus::QUICK && !(size == smbus::BYTE)) || size == smbus::I2C_BLOCK_DATA || size == smbus::PROC_CALL;
        if needs_in && dptr != 0 {
            mm.read(dptr, &mut data)?;
        } else if needs_in {
            return Err(EINVAL);
        }
        let adapter = &self.adapter;
        let mut res: Result<(), i2c_core::I2cError> = Ok(());
        let mut attempt = 0;
        // run through the retry/stat path of the adapter by wrapping the SMBus emulation in a bus closure
        let r = loop {
            let mut tmp = data;
            let r = adapter.smbus(addr, ten, rw, cmd, size, &mut tmp);
            match r {
                Err(XErr::Bus(e)) if e.transient() && attempt < retries => attempt += 1,
                other => {
                    data = tmp;
                    break other;
                }
            }
        };
        if let Err(XErr::Bus(e)) = r {
            res = Err(e);
        } else if let Err(e) = r {
            return Err(x(e));
        }
        res.map_err(|e| Errno(e.errno()))?;
        if rw == 1 || size == smbus::PROC_CALL {
            if dptr == 0 {
                return Err(EINVAL);
            }
            mm.write(dptr, &data)?;
        }
        Ok(0)
    }
}
