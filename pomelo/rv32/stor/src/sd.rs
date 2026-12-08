// SPDX-License-Identifier: GPL-2.0-only
//! SD memory cards as block devices.
//!
//! * [`SdHost`] extends `sd_proto::Host` (which only reads: init, SCR, CMD6) with the data-write path.  Implemented by the mock
//!   card (`mock::MockSd`), by [`SpiSdHost`] (SPI mode over a generic [`Spi`]; the C3/C6 class has no SD controller) and by the
//!   P4 SDHOST driver (`dev::p4_sdhost`, UNVERIFIED).
//! * [`SdBlk`] runs `sd_proto::init` over the host and then does bounded, retried block I/O with the recovery policy of
//!   `sd_proto::recover` (stop command after a failed multi-block transfer, single-block mode after repeated failures).
//! * [`SpiSdHost`] translates the SD-bus command set that `sd_proto` speaks into SPI mode (CMD0 in idle, CMD8, ACMD41 + CMD58,
//!   CMD10/CMD9 for CID/CSD, fake RCA, data tokens, CRC16, busy wait).  Verified only against `mock::MockSpiCard`, a model written by
//!   the same author from the SD Physical Layer description: it proves consistency with that reading of the spec, not with real cards.
use crate::blk::{BlkError, BlkInfo, BlkKind, BlkResult, BlockDev, check_req};
use crate::crc::{crc16, crc7_frame};
use alloc::vec::Vec;
use sd_proto::recover::{self, Action, Counters};
use sd_proto::{Card, Error, Host, HostCaps, InitError, Resp, RespKind, SpeedMode};

pub const SECTOR: usize = 512;
/// Attempts per transfer before giving up (first try + retries).
pub const MAX_ATTEMPTS: u32 = 4;

pub trait SdHost: Host {
    /// R1 command followed by `buf.len()` bytes written to the card (CMD24: one block, CMD25: `len/512` blocks).  The host ends a
    /// CMD25 transfer itself (auto-CMD12 / stop token) and returns after the card released busy (bounded).  Likewise `read_data`
    /// with CMD18 returns only after the host stopped the transfer.
    fn write_data(&mut self, index: u8, arg: u32, buf: &[u8]) -> Result<Resp, Error>;
    /// Hardware write-protect switch.
    fn write_protected(&self) -> bool {
        false
    }
}

pub fn map_err(e: Error) -> BlkError {
    match e {
        Error::Timeout => BlkError::Timeout,
        Error::Crc => BlkError::Crc,
        Error::Io => BlkError::Io,
        Error::NoCard => BlkError::NoMedia,
        Error::Unsupported => BlkError::Unsupported,
        Error::Invalid => BlkError::Corrupt,
    }
}

pub struct SdBlk<H: SdHost> {
    h: H,
    pub card: Card,
    pub counters: Counters,
    sectors: u64,
}

impl<H: SdHost> SdBlk<H> {
    pub fn init(mut h: H) -> Result<Self, InitError> {
        let card = sd_proto::init(&mut h)?;
        let sectors = card.sectors;
        Ok(SdBlk { h, card, counters: Counters::new(), sectors })
    }
    pub fn host(&mut self) -> &mut H {
        &mut self.h
    }
    fn arg(&self, sector: u64) -> BlkResult<u32> {
        let a = if self.card.high_capacity { sector } else { sector * SECTOR as u64 };
        u32::try_from(a).map_err(|_| BlkError::OutOfRange)
    }
    /// Wait until the card is back in the transfer state (R1 READY_FOR_DATA, state TRAN).  Bounded.
    fn wait_ready(&mut self) -> Result<(), Error> {
        for _ in 0..200 {
            let r = self.h.cmd(13, self.card.rca << 16, RespKind::R1)?;
            recover::check_status(r[0])?;
            if r[0] & recover::R1_READY_FOR_DATA != 0 && recover::card_state(r[0]) == recover::STATE_TRAN {
                return Ok(());
            }
            self.h.delay_us(500);
        }
        Err(Error::Timeout)
    }
    fn stop(&mut self) {
        let _ = self.h.cmd(12, 0, RespKind::R1b);
    }
    fn read_run(&mut self, sector: u64, buf: &mut [u8]) -> Result<(), Error> {
        let n = buf.len() / SECTOR;
        let (idx, arg) = if n == 1 { (17, self.arg(sector).map_err(|_| Error::Invalid)?) } else { (18, self.arg(sector).map_err(|_| Error::Invalid)?) };
        // contract: a multi-block read is stopped by the host (auto CMD12 / SPI CMD12) before `read_data` returns
        self.h.read_data(idx, arg, buf)
    }
    fn write_run(&mut self, sector: u64, buf: &[u8]) -> Result<(), Error> {
        let n = buf.len() / SECTOR;
        let arg = self.arg(sector).map_err(|_| Error::Invalid)?;
        // contract: `write_data` ends a CMD25 transfer itself (auto CMD12 / stop token) and waits for the busy release
        let r = self.h.write_data(if n == 1 { 24 } else { 25 }, arg, buf)?;
        recover::check_status(r[0])?;
        self.wait_ready()
    }
    /// Generic retry driver: `f(self, first_sector, nsectors)`.
    fn run(&mut self, sector: u64, n: usize, write: bool, buf: &mut [u8]) -> BlkResult<()> {
        let mut done = 0usize;
        let mut single = false;
        let mut failures = 0u32;
        while done < n {
            let take = if single || n - done == 1 { 1 } else { n - done };
            let s = sector + done as u64;
            let sl = done * SECTOR..(done + take) * SECTOR;
            let r = if write {
                let tmp: Vec<u8> = buf[sl.clone()].to_vec();
                self.write_run(s, &tmp)
            } else {
                self.read_run(s, &mut buf[sl.clone()])
            };
            match r {
                Ok(()) => {
                    if failures > 0 {
                        self.counters.recovered += 1;
                        failures = 0;
                    }
                    done += take;
                }
                Err(e) => {
                    self.counters.record(e);
                    failures += 1;
                    match recover::data_action(e, failures, MAX_ATTEMPTS, take > 1) {
                        Action::Retry { stop, single: sg, .. } => {
                            self.counters.retries += 1;
                            if stop {
                                self.stop();
                            }
                            single |= sg;
                            self.h.delay_us(100);
                        }
                        Action::Abort => {
                            self.counters.failed += 1;
                            if take > 1 || write {
                                self.stop();
                            }
                            return Err(map_err(e));
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

impl<H: SdHost> BlockDev for SdBlk<H> {
    fn info(&self) -> BlkInfo {
        BlkInfo { sector_size: SECTOR as u32, sectors: self.sectors, erase_size: 0, write_protected: self.h.write_protected(), kind: BlkKind::Sd }
    }
    fn read(&mut self, sector: u64, buf: &mut [u8]) -> BlkResult<()> {
        let n = check_req(&self.info(), sector, buf.len())? as usize;
        self.run(sector, n, false, buf)
    }
    fn write(&mut self, sector: u64, buf: &[u8]) -> BlkResult<()> {
        if self.h.write_protected() {
            return Err(BlkError::WriteProtected);
        }
        let n = check_req(&self.info(), sector, buf.len())? as usize;
        let mut v = buf.to_vec();
        self.run(sector, n, true, &mut v)
    }
}

// ------------------------------------------------------------------------------------------------ SPI mode

/// A byte-wise SPI master (mode 0).  `xfer` clocks 8 bits out and returns the 8 bits that came in.
pub trait Spi {
    fn set_clock(&mut self, hz: u32);
    fn cs(&mut self, active: bool);
    fn xfer(&mut self, b: u8) -> u8;
    fn delay_us(&mut self, us: u32);
    /// Card-detect / write-protect switch of the socket, if wired.
    fn write_protected(&self) -> bool {
        false
    }
}

const TOKEN_SINGLE: u8 = 0xFE;
const TOKEN_MULTI_W: u8 = 0xFC;
const TOKEN_STOP: u8 = 0xFD;
/// Bytes to wait for a response / data token / end of busy (a bound, not a time: the card is clocked).
const NCR: u32 = 16;
const TOKEN_WAIT: u32 = 20_000;
const BUSY_WAIT: u32 = 400_000;

pub struct SpiSdHost<S: Spi> {
    spi: S,
    app: bool,
    rca: u32,
    ccs: bool,
    crc_on: bool,
    /// Counters for tests / diagnostics.
    pub crc_errors: u32,
    pub timeouts: u32,
}

impl<S: Spi> SpiSdHost<S> {
    pub fn new(spi: S) -> Self {
        SpiSdHost { spi, app: false, rca: 0, ccs: false, crc_on: false, crc_errors: 0, timeouts: 0 }
    }
    pub fn spi(&mut self) -> &mut S {
        &mut self.spi
    }
    fn wait_idle_bus(&mut self) -> Result<(), Error> {
        for _ in 0..BUSY_WAIT {
            if self.spi.xfer(0xFF) == 0xFF {
                return Ok(());
            }
        }
        self.timeouts += 1;
        Err(Error::Timeout)
    }
    /// Send a command frame, return R1.  CS stays active.
    fn send(&mut self, idx: u8, arg: u32) -> Result<u8, Error> {
        self.spi.cs(true);
        if idx != 0 && idx != 12 {
            // (CMD12 may be sent while the card is still streaming data: no idle wait)
            self.wait_idle_bus()?;
        }
        let mut f = [0x40 | idx, (arg >> 24) as u8, (arg >> 16) as u8, (arg >> 8) as u8, arg as u8, 0];
        f[5] = crc7_frame(&f[..5]);
        for b in f {
            self.spi.xfer(b);
        }
        if idx == 12 {
            self.spi.xfer(0xFF); // stuff byte
        }
        for _ in 0..NCR {
            let r = self.spi.xfer(0xFF);
            if r & 0x80 == 0 {
                return Ok(r);
            }
        }
        self.timeouts += 1;
        Err(Error::Timeout)
    }
    fn end(&mut self) {
        self.spi.cs(false);
        self.spi.xfer(0xFF);
    }
    fn r1_err(r1: u8) -> Result<(), Error> {
        // bit0 idle is fine; erase reset, illegal command, CRC error, erase seq, address, parameter are not
        if r1 & 0x08 != 0 {
            Err(Error::Crc)
        } else if r1 & 0x7E != 0 {
            Err(Error::Io)
        } else {
            Ok(())
        }
    }
    fn resp_r1(&self, r1: u8) -> Resp {
        let mut st = 4u32 << 9 | 1 << 8;
        if r1 & 1 != 0 {
            st = 1 << 9 | 1 << 8; // idle state
        }
        if r1 & 0x7E != 0 {
            st |= 1 << 19; // generic ERROR bit
        }
        [st, 0, 0, 0]
    }
    fn read_block(&mut self, out: &mut [u8]) -> Result<(), Error> {
        let mut tok = 0xFF;
        for _ in 0..TOKEN_WAIT {
            tok = self.spi.xfer(0xFF);
            if tok != 0xFF {
                break;
            }
        }
        if tok == 0xFF {
            self.timeouts += 1;
            return Err(Error::Timeout);
        }
        if tok != TOKEN_SINGLE {
            return Err(Error::Io); // data error token
        }
        for b in out.iter_mut() {
            *b = self.spi.xfer(0xFF);
        }
        let c = (self.spi.xfer(0xFF) as u16) << 8 | self.spi.xfer(0xFF) as u16;
        if c != crc16(out) {
            self.crc_errors += 1;
            return Err(Error::Crc);
        }
        Ok(())
    }
    fn reg_resp(d: &[u8; 16]) -> Resp {
        // 16 data bytes = register bits 127..0; the SDHCI layout puts register bit n+8 at response bit n (CRC byte dropped)
        let v = u128::from_be_bytes(*d) >> 8;
        [v as u32, (v >> 32) as u32, (v >> 64) as u32, (v >> 96) as u32]
    }
    fn read_reg(&mut self, cmd: u8) -> Result<Resp, Error> {
        let r1 = self.send(cmd, 0);
        let r = r1.and_then(Self::r1_err).and_then(|_| {
            let mut d = [0u8; 16];
            self.read_block(&mut d).map(|_| d)
        });
        self.end();
        r.map(|d| Self::reg_resp(&d))
    }
    fn write_block(&mut self, token: u8, d: &[u8]) -> Result<(), Error> {
        self.spi.xfer(token);
        for &b in d {
            self.spi.xfer(b);
        }
        let c = crc16(d);
        self.spi.xfer((c >> 8) as u8);
        self.spi.xfer(c as u8);
        let resp = self.spi.xfer(0xFF) & 0x1F;
        match resp {
            0x05 => {}
            0x0B => {
                self.crc_errors += 1;
                return Err(Error::Crc);
            }
            _ => return Err(Error::Io),
        }
        // busy: card holds DO low
        for _ in 0..BUSY_WAIT {
            if self.spi.xfer(0xFF) != 0 {
                return Ok(());
            }
        }
        self.timeouts += 1;
        Err(Error::Timeout)
    }
}

impl<S: Spi> Host for SpiSdHost<S> {
    fn caps(&self) -> HostCaps {
        HostCaps { max_clock: 25_000_000, ..HostCaps::basic() }
    }
    fn cmd(&mut self, index: u8, arg: u32, _kind: RespKind) -> Result<Resp, Error> {
        let was_app = core::mem::replace(&mut self.app, false);
        match (was_app, index) {
            (_, 0) => {
                // >= 74 clocks with CS high, then CMD0 with CS low enters SPI mode (and the idle state)
                self.spi.cs(false);
                for _ in 0..10 {
                    self.spi.xfer(0xFF);
                }
                self.crc_on = false;
                let mut r = Err(Error::Timeout);
                for _ in 0..3 {
                    r = self.send(0, 0);
                    self.end();
                    if r == Ok(1) {
                        break;
                    }
                }
                match r {
                    Ok(1) => Ok([0; 4]),
                    Ok(_) => Err(Error::Io),
                    Err(e) => Err(e),
                }
            }
            (_, 8) => {
                let r1 = self.send(8, arg);
                let r = r1.and_then(|r1| {
                    if r1 & 0x04 != 0 {
                        return Err(Error::Timeout); // illegal command: a v1 card, "no answer" for sd_proto
                    }
                    let mut r7 = [0u8; 4];
                    for b in r7.iter_mut() {
                        *b = self.spi.xfer(0xFF);
                    }
                    Ok([u32::from_be_bytes(r7) & 0xFFF, 0, 0, 0])
                });
                self.end();
                r
            }
            (_, 55) => {
                let r1 = self.send(55, 0);
                self.end();
                let r1 = r1?;
                self.app = true;
                Ok(self.resp_r1(r1))
            }
            (true, 41) => {
                // HCS travels in the argument; ready = R1 without the idle bit, then CMD58 gives the OCR
                let r1 = self.send(41, arg & 0x4000_0000);
                self.end();
                let r1 = r1?;
                if r1 & 1 != 0 {
                    return Ok([0x00ff_8000, 0, 0, 0]);
                }
                Self::r1_err(r1)?;
                let r1 = self.send(58, 0);
                let r = r1.and_then(|_| {
                    let mut o = [0u8; 4];
                    for b in o.iter_mut() {
                        *b = self.spi.xfer(0xFF);
                    }
                    Ok(u32::from_be_bytes(o))
                });
                self.end();
                let ocr = r?;
                self.ccs = ocr >> 30 & 1 != 0;
                if !self.crc_on {
                    let r = self.send(59, 1);
                    self.end();
                    if matches!(r, Ok(0)) {
                        self.crc_on = true;
                    }
                }
                Ok([ocr | 1 << 31, 0, 0, 0])
            }
            (_, 2) => self.read_reg(10),
            (_, 9) => self.read_reg(9),
            (_, 3) => {
                self.rca = 0x0001;
                Ok([self.rca << 16 | 1 << 8 | 3 << 9, 0, 0, 0])
            }
            (_, 7) => Ok([4 << 9 | 1 << 8, 0, 0, 0]),
            (_, 16) => {
                let r1 = self.send(16, arg);
                self.end();
                Self::r1_err(r1?)?;
                Ok(self.resp_r1(0))
            }
            (_, 13) => {
                let r1 = self.send(13, 0);
                let r = r1.map(|r1| {
                    let r2 = self.spi.xfer(0xFF);
                    if r1 & 0x7E != 0 || r2 != 0 { 4u32 << 9 | 1 << 8 | 1 << 19 } else { 4 << 9 | 1 << 8 }
                });
                self.end();
                Ok([r?, 0, 0, 0])
            }
            (_, 12) => {
                let r1 = self.send(12, 0);
                let r = if r1.is_ok() { self.wait_idle_bus() } else { Ok(()) };
                self.end();
                let _ = r1?;
                r?;
                Ok(self.resp_r1(0))
            }
            (_, 23) => Ok(self.resp_r1(0)), // SPI mode has no CMD23 pre-set
            (true, 6) => Ok(self.resp_r1(0)),
            _ => Err(Error::Unsupported),
        }
    }
    fn read_data(&mut self, index: u8, arg: u32, buf: &mut [u8]) -> Result<(), Error> {
        let was_app = core::mem::replace(&mut self.app, false);
        let r = (|| {
            let blocks = (buf.len() / SECTOR).max(1);
            let r1 = self.send(index, if was_app { 0 } else { arg })?;
            Self::r1_err(r1)?;
            if was_app && index == 13 {
                self.spi.xfer(0xFF); // R2's second byte
            }
            if buf.len() >= SECTOR {
                for i in 0..blocks {
                    self.read_block(&mut buf[i * SECTOR..(i + 1) * SECTOR])?;
                }
            } else {
                self.read_block(buf)?;
            }
            if index == 18 {
                self.send(12, 0)?;
                self.wait_idle_bus()?;
            }
            Ok(())
        })();
        self.end();
        r
    }
    fn set_clock(&mut self, hz: u32) -> Result<(), Error> {
        self.spi.set_clock(hz.min(25_000_000));
        Ok(())
    }
    fn set_bus_width(&mut self, width: u8) -> Result<(), Error> {
        if width == 1 { Ok(()) } else { Err(Error::Unsupported) }
    }
    fn set_speed_mode(&mut self, mode: SpeedMode) -> Result<(), Error> {
        if mode == SpeedMode::Default { Ok(()) } else { Err(Error::Unsupported) }
    }
    fn power_cycle(&mut self) -> Result<(), Error> {
        Err(Error::Unsupported)
    }
    fn delay_us(&mut self, us: u32) {
        self.spi.delay_us(us)
    }
}

impl<S: Spi> SdHost for SpiSdHost<S> {
    fn write_data(&mut self, index: u8, arg: u32, buf: &[u8]) -> Result<Resp, Error> {
        let multi = index == 25;
        let r = (|| {
            let r1 = self.send(index, arg)?;
            Self::r1_err(r1)?;
            self.spi.xfer(0xFF);
            for c in buf.chunks(SECTOR) {
                self.write_block(if multi { TOKEN_MULTI_W } else { TOKEN_SINGLE }, c)?;
            }
            if multi {
                self.spi.xfer(TOKEN_STOP);
                self.spi.xfer(0xFF);
                self.wait_idle_bus()?;
            }
            Ok(self.resp_r1(0))
        })();
        self.end();
        r
    }
    fn write_protected(&self) -> bool {
        self.spi.write_protected()
    }
}
