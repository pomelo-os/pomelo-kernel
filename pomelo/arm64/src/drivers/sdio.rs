// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! SDIO function layer: CMD5 / CMD3 / CMD7 card bring-up, CMD52 (one register) and CMD53 (byte and block transfers), CCCR / FBR / CIS
//! access, function enable, block size, interrupt-pending poll.  This is the bus a Raspberry Pi's Cypress/Broadcom CYW43xxx Wi-Fi chip
//! (`brcmfmac`) sits on.
//!
//! The protocol is written against the small [`Transport`] trait so that the whole of it can be run, on the host, against a software model
//! of an SDIO card (`arm64/sdiotest`, `make test-arm64-sdio`).  The SDHCI controller driver (`sdhci.rs`) implements the trait for real
//! hardware.  QEMU's `sd-card` is a memory card only (QEMU 8.2 `hw/sd/sd.c` has no SDIO function), so the controller side was exercised under
//! QEMU only for the honest no-SDIO path; nothing here has talked to a real SDIO device.
//!
//! Not done: the card interrupt (DAT1 / the SDHCI card-interrupt status bit) is only polled through the CCCR pending register
//! ([`Sdio::irq_pending`]); no DMA (the controller is PIO); no UHS-I / 1.8 V; no CMD52 abort.

use crate::errno::*;

pub const CMD_SEND_REL_ADDR: u32 = 3;
pub const CMD_IO_SEND_OP_COND: u32 = 5;
pub const CMD_SELECT: u32 = 7;
pub const CMD_IO_RW_DIRECT: u32 = 52;
pub const CMD_IO_RW_EXTENDED: u32 = 53;

/// Response format the controller must expect.  `R3` stands for R3 and R4: 48 bits, no CRC, no index check (their index field is reserved).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Resp {
    None,
    R1,
    R1b,
    R2,
    R3,
}

/// What the controller has to provide.  `data_command` issues CMD53 and moves `blocks` x `blksz` bytes (`blocks == 0`: byte mode of `blksz` bytes).
pub trait Transport {
    fn command(&mut self, index: u32, arg: u32, resp: Resp) -> Result<u32, Errno>;
    fn data_command(&mut self, index: u32, arg: u32, blksz: usize, blocks: usize, write: bool, buf: &mut [u8]) -> Result<u32, Errno>;
    fn set_bus_width(&mut self, four_bit: bool);
    fn set_clock(&mut self, hz: u32) -> Result<(), Errno>;
    fn delay_ms(&mut self, ms: u32);
}

// R5 flags (bits 15:8 of the response).
const R5_COM_CRC: u32 = 1 << 15;
const R5_ILLEGAL: u32 = 1 << 14;
const R5_ERROR: u32 = 1 << 11;
const R5_FUNC_NUM: u32 = 1 << 9;
const R5_OUT_OF_RANGE: u32 = 1 << 8;

// CCCR registers (function 0).
pub const CCCR_REV: u32 = 0x00;
pub const CCCR_IO_ENABLE: u32 = 0x02;
pub const CCCR_IO_READY: u32 = 0x03;
pub const CCCR_INT_ENABLE: u32 = 0x04;
pub const CCCR_INT_PENDING: u32 = 0x05;
pub const CCCR_ABORT: u32 = 0x06;
pub const CCCR_BUS_IF: u32 = 0x07;
pub const CCCR_CARD_CAPS: u32 = 0x08;
pub const CCCR_SPEED: u32 = 0x13;
const CAP_LSC: u8 = 0x40;
const CAP_4BLS: u8 = 0x80;

pub const MAX_FUNCS: usize = 8;

/// A decoded CMD5 answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ocr {
    pub ready: bool,
    pub functions: u8,
    pub memory: bool,
    pub voltage: u32,
}

pub fn parse_r4(r: u32) -> Ocr {
    Ocr { ready: r >> 31 & 1 != 0, functions: (r >> 28 & 7) as u8, memory: r >> 27 & 1 != 0, voltage: r & 0x00ff_ffff }
}

/// CMD52 argument: R/W flag, function, RAW flag, 17-bit register address, write data.
pub fn cmd52_arg(write: bool, func: u32, raw: bool, addr: u32, data: u8) -> u32 {
    (write as u32) << 31 | (func & 7) << 28 | (raw as u32) << 27 | (addr & 0x1_ffff) << 9 | data as u32
}

/// CMD53 argument: `count` is 1..=511 (blocks in block mode, bytes in byte mode; 0 means 512 bytes).
pub fn cmd53_arg(write: bool, func: u32, block: bool, incr: bool, addr: u32, count: u32) -> u32 {
    (write as u32) << 31 | (func & 7) << 28 | (block as u32) << 27 | (incr as u32) << 26 | (addr & 0x1_ffff) << 9 | (count & 0x1ff)
}

/// An R5 response: error flags -> errno, otherwise the data byte.
pub fn check_r5(r: u32) -> Result<u8, Errno> {
    if r & R5_COM_CRC != 0 {
        return Err(EIO);
    }
    if r & (R5_ILLEGAL | R5_FUNC_NUM | R5_OUT_OF_RANGE) != 0 {
        return Err(EINVAL);
    }
    if r & R5_ERROR != 0 {
        return Err(EIO);
    }
    Ok(r as u8)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CardId {
    pub vendor: u16,
    pub device: u16,
}

pub struct Sdio<T: Transport> {
    pub t: T,
    pub rca: u32,
    pub functions: u8,
    pub sdio_rev: u8,
    pub cccr_rev: u8,
    pub four_bit: bool,
    pub clock_hz: u32,
    blksz: [u32; MAX_FUNCS],
}

impl<T: Transport> Sdio<T> {
    /// CMD0, CMD5 (probe, then with the voltage window), CMD3, CMD7, CCCR, bus width and speed.  `Err(ENODEV)`: nothing answered CMD5 (no card, or
    /// a memory-only card): not an SDIO device, nothing else was changed.
    pub fn probe(mut t: T) -> Result<Self, Errno> {
        let _ = t.command(0, 0, Resp::None);
        let r = t.command(CMD_IO_SEND_OP_COND, 0, Resp::R3).map_err(|_| ENODEV)?;
        let mut ocr = parse_r4(r);
        if ocr.functions == 0 {
            return Err(ENODEV);
        }
        let window = ocr.voltage & 0x00ff_8000;
        if window == 0 {
            return Err(EIO);
        }
        let mut tries = 0;
        while !ocr.ready {
            if tries >= 100 {
                return Err(ETIMEDOUT);
            }
            tries += 1;
            t.delay_ms(10);
            ocr = parse_r4(t.command(CMD_IO_SEND_OP_COND, window, Resp::R3)?);
        }
        let rca = t.command(CMD_SEND_REL_ADDR, 0, Resp::R1)? >> 16;
        t.command(CMD_SELECT, rca << 16, Resp::R1b)?;
        let mut s = Sdio { t, rca, functions: ocr.functions, sdio_rev: 0, cccr_rev: 0, four_bit: false, clock_hz: 400_000, blksz: [0; MAX_FUNCS] };
        let rev = s.readb(0, CCCR_REV)?;
        s.cccr_rev = rev & 0xf;
        s.sdio_rev = rev >> 4;
        // 4-bit bus unless the card is low speed without 4-bit support.
        let caps = s.readb(0, CCCR_CARD_CAPS)?;
        if caps & CAP_LSC == 0 || caps & CAP_4BLS != 0 {
            let bi = s.readb(0, CCCR_BUS_IF)?;
            s.writeb(0, CCCR_BUS_IF, bi & !3 | 2)?;
            s.t.set_bus_width(true);
            s.four_bit = true;
        }
        // High speed (CCCR >= 1.20) when the card says so, otherwise 25 MHz.
        let mut hz = 25_000_000;
        if s.cccr_rev >= 2 && s.readb(0, CCCR_SPEED)? & 1 != 0 {
            let sp = s.readb(0, CCCR_SPEED)?;
            s.writeb(0, CCCR_SPEED, sp & !0xe | 2)?;
            hz = 50_000_000;
        }
        s.t.set_clock(hz)?;
        s.clock_hz = hz;
        Ok(s)
    }

    /// One register (CMD52 read).  Function 0 addresses the CCCR, `func * 0x100` + offset in function 0 the FBRs.
    pub fn readb(&mut self, func: u32, addr: u32) -> Result<u8, Errno> {
        let r = self.t.command(CMD_IO_RW_DIRECT, cmd52_arg(false, func, false, addr, 0), Resp::R1)?;
        check_r5(r)
    }

    pub fn writeb(&mut self, func: u32, addr: u32, v: u8) -> Result<(), Errno> {
        let r = self.t.command(CMD_IO_RW_DIRECT, cmd52_arg(true, func, false, addr, v), Resp::R1)?;
        check_r5(r).map(|_| ())
    }

    /// Write then read back the register in one command (the RAW flag).
    pub fn write_raw(&mut self, func: u32, addr: u32, v: u8) -> Result<u8, Errno> {
        let r = self.t.command(CMD_IO_RW_DIRECT, cmd52_arg(true, func, true, addr, v), Resp::R1)?;
        check_r5(r)
    }

    pub fn enable_func(&mut self, func: u32) -> Result<(), Errno> {
        if func == 0 || func > self.functions as u32 {
            return Err(EINVAL);
        }
        let en = self.readb(0, CCCR_IO_ENABLE)?;
        self.writeb(0, CCCR_IO_ENABLE, en | 1 << func)?;
        for _ in 0..100 {
            if self.readb(0, CCCR_IO_READY)? & (1 << func) != 0 {
                return Ok(());
            }
            self.t.delay_ms(10);
        }
        Err(ETIMEDOUT)
    }

    pub fn disable_func(&mut self, func: u32) -> Result<(), Errno> {
        let en = self.readb(0, CCCR_IO_ENABLE)?;
        self.writeb(0, CCCR_IO_ENABLE, en & !(1 << func))
    }

    /// Function block size (FBR 0x10/0x11; function 0 = CCCR 0x10/0x11).
    pub fn set_block_size(&mut self, func: u32, size: u32) -> Result<(), Errno> {
        if func >= MAX_FUNCS as u32 || size == 0 || size > 2048 {
            return Err(EINVAL);
        }
        let base = func * 0x100 + 0x10;
        self.writeb(0, base, size as u8)?;
        self.writeb(0, base + 1, (size >> 8) as u8)?;
        self.blksz[func as usize] = size;
        Ok(())
    }

    /// Interrupt enable: master enable plus the function bits in `mask` (bit n = function n).
    pub fn irq_enable(&mut self, mask: u8) -> Result<(), Errno> {
        self.writeb(0, CCCR_INT_ENABLE, if mask & 0xfe == 0 { 0 } else { 1 | mask & 0xfe })
    }

    /// Bits of the functions that request service (CCCR INT pending; bit n = function n).  The SDHCI card-interrupt line (DAT1) is NOT used.
    pub fn irq_pending(&mut self) -> Result<u8, Errno> {
        Ok(self.readb(0, CCCR_INT_PENDING)? & 0xfe)
    }

    /// CMD53 read (`write == false`) or write of `buf` at register address `addr`; `incr` = incrementing address (false: FIFO).
    /// Whole blocks go in block mode (at most 511 per command), the rest in byte mode (at most 512 per command).
    pub fn rw_extended(&mut self, write: bool, func: u32, addr: u32, incr: bool, buf: &mut [u8]) -> Result<(), Errno> {
        let bs = self.blksz[func as usize & 7] as usize;
        let mut done = 0usize;
        let mut a = addr;
        while done < buf.len() {
            let left = buf.len() - done;
            let (blocks, bytes) = if bs != 0 && left >= bs {
                let n = (left / bs).min(511);
                (n, n * bs)
            } else {
                (0, left.min(512))
            };
            let count = if blocks != 0 { blocks as u32 } else { bytes as u32 };
            let arg = cmd53_arg(write, func, blocks != 0, incr, a, count);
            let (sz, nb) = if blocks != 0 { (bs, blocks) } else { (bytes, 0) };
            let r = self.t.data_command(CMD_IO_RW_EXTENDED, arg, sz, nb, write, &mut buf[done..done + bytes])?;
            check_r5(r)?;
            done += bytes;
            if incr {
                a += bytes as u32;
            }
        }
        Ok(())
    }

    /// Manufacturer id of function `func` from its CIS (CISTPL_MANFID, tuple 0x20).
    pub fn cis_manfid(&mut self, func: u32) -> Result<CardId, Errno> {
        let fbr = func * 0x100;
        let mut ptr = 0u32;
        for i in 0..3 {
            ptr |= (self.readb(0, fbr + 0x09 + i)? as u32) << (8 * i);
        }
        for _ in 0..32 {
            let code = self.readb(0, ptr)?;
            if code == 0xff {
                break;
            }
            let link = self.readb(0, ptr + 1)? as u32;
            if code == 0x20 && link >= 4 {
                let v = self.readb(0, ptr + 2)? as u16 | (self.readb(0, ptr + 3)? as u16) << 8;
                let d = self.readb(0, ptr + 4)? as u16 | (self.readb(0, ptr + 5)? as u16) << 8;
                return Ok(CardId { vendor: v, device: d });
            }
            if code == 0 {
                ptr += 1;
                continue;
            }
            ptr += 2 + link;
        }
        Err(ENODEV)
    }
}
