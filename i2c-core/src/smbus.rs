// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! SMBus protocols emulated with plain I2C messages (the Linux `i2c_smbus_xfer_emulated` mapping), working directly on the
//! `i2c_smbus_data` union of the i2c-dev ABI: byte = data[0], word = data[0..2] little endian, block = data[0] length then bytes.
//! PEC is not supported.  `ReadBlockData` cannot use a variable-length read (`I2C_M_RECV_LEN`): it reads 33 bytes and trusts the first
//! as the count, which a device that dislikes an over-long read may reject.
use crate::{I2cBus, I2cError, Msg};

pub const QUICK: u32 = 0;
pub const BYTE: u32 = 1;
pub const BYTE_DATA: u32 = 2;
pub const WORD_DATA: u32 = 3;
pub const PROC_CALL: u32 = 4;
pub const BLOCK_DATA: u32 = 5;
pub const I2C_BLOCK_BROKEN: u32 = 6;
pub const BLOCK_PROC_CALL: u32 = 7;
pub const I2C_BLOCK_DATA: u32 = 8;
pub const BLOCK_MAX: usize = 32;

/// `read_write`: 1 = read, 0 = write (`I2C_SMBUS_READ` / `WRITE`).  For I2C block read the count is `data[0]` on entry.
pub fn smbus_xfer<B: I2cBus + ?Sized>(bus: &mut B, addr: u16, ten: bool, read_write: u8, command: u8, size: u32, data: &mut [u8; 34]) -> Result<(), I2cError> {
    let rd = read_write != 0;
    let mut wbuf = [0u8; 40];
    let mut rbuf = [0u8; 40];
    // (bytes to write, bytes to read)
    let (wl, rl): (usize, usize);
    match size {
        QUICK => {
            if rd {
                return Err(I2cError::Invalid); // a zero-length read does not exist on most controllers
            }
            return bus.transfer(&mut [Msg { addr, ten, op: crate::Op::Write(&[]) }]);
        }
        BYTE => {
            if rd {
                wl = 0;
                rl = 1;
            } else {
                wbuf[0] = command;
                wl = 1;
                rl = 0;
            }
        }
        BYTE_DATA => {
            wbuf[0] = command;
            if rd {
                wl = 1;
                rl = 1;
            } else {
                wbuf[1] = data[0];
                wl = 2;
                rl = 0;
            }
        }
        WORD_DATA => {
            wbuf[0] = command;
            if rd {
                wl = 1;
                rl = 2;
            } else {
                wbuf[1] = data[0];
                wbuf[2] = data[1];
                wl = 3;
                rl = 0;
            }
        }
        PROC_CALL => {
            wbuf[0] = command;
            wbuf[1] = data[0];
            wbuf[2] = data[1];
            wl = 3;
            rl = 2;
        }
        BLOCK_DATA => {
            wbuf[0] = command;
            if rd {
                wl = 1;
                rl = 1 + BLOCK_MAX;
            } else {
                let n = data[0] as usize;
                if n == 0 || n > BLOCK_MAX {
                    return Err(I2cError::Invalid);
                }
                wbuf[1] = n as u8;
                wbuf[2..2 + n].copy_from_slice(&data[1..1 + n]);
                wl = 2 + n;
                rl = 0;
            }
        }
        I2C_BLOCK_DATA | I2C_BLOCK_BROKEN => {
            let n = data[0] as usize;
            if n == 0 || n > BLOCK_MAX {
                return Err(I2cError::Invalid);
            }
            wbuf[0] = command;
            if rd {
                wl = 1;
                rl = n;
            } else {
                wbuf[1..1 + n].copy_from_slice(&data[1..1 + n]);
                wl = 1 + n;
                rl = 0;
            }
        }
        _ => return Err(I2cError::Invalid),
    }
    let wslice = &wbuf[..wl];
    {
        let rslice = &mut rbuf[..rl];
        match (wl > 0, rl > 0) {
            (true, true) => bus.transfer(&mut [Msg { addr, ten, op: crate::Op::Write(wslice) }, Msg { addr, ten, op: crate::Op::Read(rslice) }])?,
            (true, false) => bus.transfer(&mut [Msg { addr, ten, op: crate::Op::Write(wslice) }])?,
            (false, true) => bus.transfer(&mut [Msg { addr, ten, op: crate::Op::Read(rslice) }])?,
            _ => return Err(I2cError::Invalid),
        }
    }
    if rd || size == PROC_CALL {
        match size {
            BYTE | BYTE_DATA => data[0] = rbuf[0],
            WORD_DATA | PROC_CALL => {
                data[0] = rbuf[0];
                data[1] = rbuf[1];
            }
            BLOCK_DATA => {
                let n = rbuf[0] as usize;
                if n == 0 || n > BLOCK_MAX {
                    return Err(I2cError::Bus);
                }
                data[0] = n as u8;
                data[1..1 + n].copy_from_slice(&rbuf[1..1 + n]);
            }
            _ => {
                let n = rl;
                data[1..1 + n].copy_from_slice(&rbuf[..n]);
            }
        }
    }
    Ok(())
}
