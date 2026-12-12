// SPDX-License-Identifier: GPL-2.0-only
//! COMPILE-CHECKED ONLY (no hardware), but register offsets and bit positions were checked against the ESP32-P4 TRM v1.0,
//! chapter 59 (SDHOST, base 0x5008_3000) on 2026-12-12: CTRL, CLKDIV (divisor 2*n, 0 = bypass), CLKSRC, CLKENA, TMOUT, CTYPE,
//! BLKSIZ/BYTCNT/CMDARG, CMD (all bits used), FIFOTH (TX_WMARK [11:0], RX_WMARK [27:16], MSIZE [30:28]), RINTSTS (bits 0..15),
//! STATUS (DATA_BUSY bit 9), RESP0..3 and FIFO 0x200 match.  Corrections from that check: the TRM has NO register at 0x04
//! (`PWREN` was removed), and RINTSTS bits 10 (HTO, FIFO starvation) and 11 (FRUN, FIFO under/overrun) are now errors.
//! Still NOT confirmed against hardware: the TRM gives WRTPRT only as "value of the sdhost_card_write_prt pin" (polarity is the
//! board's), whether RESP words carry the SDHCI layout, the FIFO depth behind the watermark values, and everything listed below.
//! Original header: SD/MMC host driver for the Synopsys DesignWare "mobile storage" controller that ESP32
//! SDMMC hosts are built on (the ESP32-P4 has one), as `sd_proto::Host` + `SdHost`, programmed I/O through the FIFO (no IDMAC).
//!
//! Where the numbers come from: the author's memory of the DW MSHC register map (CTRL 0x00 ... DATA 0x200) and of the ESP32/S3
//! SDMMC driver.  Nobody compared them with an ESP32-P4 TRM.  Things this file does NOT do and that a real bring-up needs: the
//! controller's base address, clock source and its enable/reset bits in the system registers, the GPIO matrix routing of CLK/CMD/DAT,
//! card-power GPIO, the "slot" delay/phase registers, 1.8 V switching, tuning, DMA.  Whether response words use the SDHCI layout
//! (register bit n = spec bit n+8, CRC dropped) that `sd_proto` expects is ASSUMED.  Listed in esp32/docs/ESP-UNVERIFIED.md.
use super::p4_spiflash::Delay;
use crate::sd::SdHost;
use sd_proto::{Error, Host, HostCaps, Resp, RespKind, SpeedMode};

// register offsets (checked against the TRM v1.0, ch. 59)
const CTRL: usize = 0x00;
const CLKDIV: usize = 0x08;
const CLKSRC: usize = 0x0C;
const CLKENA: usize = 0x10;
const TMOUT: usize = 0x14;
const CTYPE: usize = 0x18;
const BLKSIZ: usize = 0x1C;
const BYTCNT: usize = 0x20;
const INTMASK: usize = 0x24;
const CMDARG: usize = 0x28;
const CMDR: usize = 0x2C;
const RESP0: usize = 0x30;
const RINTSTS: usize = 0x44;
const STATUS: usize = 0x48;
const FIFOTH: usize = 0x4C;
const WRTPRT: usize = 0x54;
const FIFO: usize = 0x200;
// CTRL bits
const CTRL_RESET: u32 = 1 << 0;
const CTRL_FIFO_RESET: u32 = 1 << 1;
// CMD bits
const C_RESP_EXPECT: u32 = 1 << 6;
const C_RESP_LONG: u32 = 1 << 7;
const C_CHECK_CRC: u32 = 1 << 8;
const C_DATA: u32 = 1 << 9;
const C_WRITE: u32 = 1 << 10;
const C_AUTO_STOP: u32 = 1 << 12;
const C_WAIT_PREV: u32 = 1 << 13;
const C_INIT: u32 = 1 << 15;
const C_UPDATE_CLK: u32 = 1 << 21;
const C_START: u32 = 1 << 31;
// RINTSTS bits
const I_CD: u32 = 1 << 2; // "Command done" (CMDD); the card-detect bit is bit 0
const I_DTO: u32 = 1 << 3;
const I_TXDR: u32 = 1 << 4;
const I_RXDR: u32 = 1 << 5;
const I_RCRC: u32 = 1 << 6;
const I_DCRC: u32 = 1 << 7;
const I_RTO: u32 = 1 << 8;
const I_DRTO: u32 = 1 << 9;
const I_HTO: u32 = 1 << 10;
const I_FRUN: u32 = 1 << 11;
const I_HLE: u32 = 1 << 12;
const I_SBE: u32 = 1 << 13;
const I_EBE: u32 = 1 << 15;
const I_ERR: u32 = I_RCRC | I_DCRC | I_RTO | I_DRTO | I_HTO | I_FRUN | I_HLE | I_SBE | I_EBE;
// STATUS
const S_BUSY: u32 = 1 << 9;

pub struct P4SdHost<D: Delay> {
    base: usize,
    fifo_off: usize,
    src_hz: u32,
    caps: HostCaps,
    delay: D,
    app: bool,
    first: bool,
}

impl<D: Delay> P4SdHost<D> {
    /// # Safety
    /// `base` must be a SDMMC controller whose clock, reset and pins are set up; nothing else may use it.  `src_hz` is the
    /// controller's card-clock source frequency (unknown here: wrong value = wrong card clock).
    pub unsafe fn new(base: usize, src_hz: u32, four_bit: bool, delay: D) -> Self {
        let mut h = P4SdHost { base, fifo_off: FIFO, src_hz, caps: HostCaps { max_bus_width: if four_bit { 4 } else { 1 }, max_clock: 25_000_000, ..HostCaps::basic() }, delay, app: false, first: true };
        h.wr(CTRL, CTRL_RESET | CTRL_FIFO_RESET);
        let mut n = 0;
        while h.rd(CTRL) & (CTRL_RESET | CTRL_FIFO_RESET) != 0 && n < 100_000 {
            n += 1;
        }
        h.wr(CLKSRC, 0);
        h.wr(TMOUT, 0xFFFF_FF40);
        h.wr(INTMASK, 0);
        h.wr(RINTSTS, 0xFFFF_FFFF);
        h.wr(FIFOTH, 0x2 << 28 | 7 << 16 | 8); // burst / watermarks: a guess
        h
    }
    fn rd(&self, off: usize) -> u32 {
        // SAFETY: contract of `new`.
        unsafe { core::ptr::read_volatile((self.base + off) as *const u32) }
    }
    fn wr(&mut self, off: usize, v: u32) {
        // SAFETY: contract of `new`.
        unsafe { core::ptr::write_volatile((self.base + off) as *mut u32, v) }
    }
    fn start(&mut self, cmd: u32) -> Result<(), Error> {
        self.wr(CMDR, cmd | C_START);
        for _ in 0..100_000 {
            if self.rd(CMDR) & C_START == 0 {
                return Ok(());
            }
        }
        Err(Error::Timeout)
    }
    fn clock_update(&mut self) -> Result<(), Error> {
        self.start(C_UPDATE_CLK | C_WAIT_PREV)
    }
    fn wait_idle(&mut self) -> Result<(), Error> {
        for _ in 0..200_000 {
            if self.rd(STATUS) & S_BUSY == 0 {
                return Ok(());
            }
        }
        Err(Error::Timeout)
    }
    fn map_int(i: u32) -> Error {
        if i & I_RTO != 0 {
            Error::Timeout
        } else if i & (I_RCRC | I_DCRC) != 0 {
            Error::Crc
        } else {
            Error::Io
        }
    }
    /// Issue a command and wait for command-done; returns the response words.
    fn command(&mut self, index: u8, arg: u32, kind: RespKind, extra: u32) -> Result<Resp, Error> {
        self.wait_idle()?;
        self.wr(RINTSTS, 0xFFFF_FFFF);
        self.wr(CMDARG, arg);
        let mut c = index as u32 | extra | C_WAIT_PREV;
        match kind {
            RespKind::None => {}
            RespKind::R1 | RespKind::R1b => c |= C_RESP_EXPECT | C_CHECK_CRC,
            RespKind::R2 => c |= C_RESP_EXPECT | C_RESP_LONG | C_CHECK_CRC,
            RespKind::R3 => c |= C_RESP_EXPECT,
        }
        if self.first {
            c |= C_INIT; // 80 clocks of initialisation before the first command
            self.first = false;
        }
        self.start(c)?;
        let mut st = 0;
        for _ in 0..500_000 {
            st = self.rd(RINTSTS);
            if st & (I_CD | I_ERR) != 0 {
                break;
            }
        }
        if st & I_ERR != 0 {
            self.wr(RINTSTS, st);
            return Err(Self::map_int(st));
        }
        if st & I_CD == 0 {
            return Err(Error::Timeout);
        }
        let r = [self.rd(RESP0), self.rd(RESP0 + 4), self.rd(RESP0 + 8), self.rd(RESP0 + 12)];
        self.wr(RINTSTS, I_CD);
        if kind == RespKind::R1b {
            self.wait_idle()?;
        }
        Ok(r)
    }
    fn data_cmd(&mut self, index: u8, arg: u32, len: usize, write: bool, buf: *mut u8) -> Result<Resp, Error> {
        self.wr(BLKSIZ, 512.min(len) as u32);
        self.wr(BYTCNT, len as u32);
        let mut extra = C_DATA | if write { C_WRITE } else { 0 };
        if len > 512 {
            extra |= C_AUTO_STOP;
        }
        let r = self.command(index, arg, RespKind::R1, extra)?;
        let mut done = 0usize;
        let mut spins = 0u32;
        while done < len {
            let st = self.rd(RINTSTS);
            if st & I_ERR != 0 {
                self.wr(RINTSTS, st);
                return Err(Self::map_int(st));
            }
            let want = if write { I_TXDR } else { I_RXDR };
            if st & want != 0 || (!write && (self.rd(STATUS) >> 17 & 0x1FFF) != 0) {
                // SAFETY: `buf` points into the caller's slice of length `len`; `done + 4 <= len` is kept by the loop.
                unsafe {
                    if write {
                        let mut w = [0u8; 4];
                        core::ptr::copy_nonoverlapping(buf.add(done), w.as_mut_ptr(), 4.min(len - done));
                        self.wr(self.fifo_off, u32::from_le_bytes(w));
                    } else {
                        let w = self.rd(self.fifo_off).to_le_bytes();
                        core::ptr::copy_nonoverlapping(w.as_ptr(), buf.add(done), 4.min(len - done));
                    }
                }
                done += 4;
                spins = 0;
            } else {
                spins += 1;
                if spins > 2_000_000 {
                    return Err(Error::Timeout);
                }
            }
        }
        for _ in 0..2_000_000 {
            let st = self.rd(RINTSTS);
            if st & I_ERR != 0 {
                self.wr(RINTSTS, st);
                return Err(Self::map_int(st));
            }
            if st & I_DTO != 0 {
                self.wr(RINTSTS, 0xFFFF_FFFF);
                return Ok(r);
            }
        }
        Err(Error::Timeout)
    }
}

impl<D: Delay> Host for P4SdHost<D> {
    fn caps(&self) -> HostCaps {
        self.caps
    }
    fn cmd(&mut self, index: u8, arg: u32, kind: RespKind) -> Result<Resp, Error> {
        self.app = index == 55;
        self.command(index, arg, kind, 0)
    }
    fn read_data(&mut self, index: u8, arg: u32, buf: &mut [u8]) -> Result<(), Error> {
        self.data_cmd(index, arg, buf.len(), false, buf.as_mut_ptr()).map(|_| ())
    }
    fn set_clock(&mut self, hz: u32) -> Result<(), Error> {
        // card clock = src / (2 * CLKDIV); CLKDIV = 0 means bypass
        self.wr(CLKENA, 0);
        self.clock_update()?;
        let div = if hz >= self.src_hz { 0 } else { self.src_hz.div_ceil(2 * hz.max(1)) };
        self.wr(CLKDIV, div);
        self.clock_update()?;
        self.wr(CLKENA, 1);
        self.clock_update()
    }
    fn set_bus_width(&mut self, width: u8) -> Result<(), Error> {
        match width {
            1 => self.wr(CTYPE, 0),
            4 if self.caps.max_bus_width >= 4 => self.wr(CTYPE, 1),
            _ => return Err(Error::Unsupported),
        }
        Ok(())
    }
    fn set_speed_mode(&mut self, mode: SpeedMode) -> Result<(), Error> {
        if mode == SpeedMode::Default { Ok(()) } else { Err(Error::Unsupported) }
    }
    fn delay_us(&mut self, us: u32) {
        self.delay.delay_us(us)
    }
}

impl<D: Delay> SdHost for P4SdHost<D> {
    fn write_data(&mut self, index: u8, arg: u32, buf: &[u8]) -> Result<Resp, Error> {
        // the FIFO loop only reads from `buf`; the cast is for the shared helper
        let r = self.data_cmd(index, arg, buf.len(), true, buf.as_ptr() as *mut u8)?;
        self.wait_idle()?;
        Ok(r)
    }
    fn write_protected(&self) -> bool {
        // WRTPRT bit 0 set = write protected (UNVERIFIED polarity)
        self.rd(WRTPRT) & 1 != 0
    }
}
