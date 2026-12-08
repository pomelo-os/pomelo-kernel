// SPDX-License-Identifier: GPL-2.0-only
//! RAM models of an SD card for tests (host and QEMU).  Written from the SD Physical Layer description by the same author as
//! the drivers they test: they prove consistency with that reading of the spec, not with silicon.
//!   * [`MockSd`]      card + controller behind `sd_proto::Host` / `SdHost` (SD-bus mode), data commands included.
//!   * [`MockSpiCard`] card behind the byte-wise [`Spi`] trait (SPI mode: CRC7 commands, tokens, CRC16, busy).
//! Fault injection: CRC errors, timeouts (no response), permanent bad sectors, busy delays, write protect, power cut with a
//! torn sector write.
use crate::crc::{crc16, crc7_frame};
use crate::sd::{SECTOR, SdHost, Spi};
use alloc::collections::VecDeque;
use alloc::vec;
use alloc::vec::Vec;
use sd_proto::bits::set_resp_bits;
use sd_proto::{Error, Host, HostCaps, Resp, RespKind, SpeedMode};

fn set_be(data: &mut [u8], hi: u32, lo: u32, v: u32) {
    let total = data.len() as u32 * 8;
    for b in lo..=hi {
        let idx = (total - 1 - b) as usize;
        let bit = (v >> (b - lo) & 1) as u8;
        data[idx / 8] = data[idx / 8] & !(0x80 >> (idx % 8)) | bit << (7 - idx % 8);
    }
}

#[derive(Clone, Debug, Default)]
pub struct SdFaults {
    /// Every Nth data transfer (read) fails with a CRC error (0 = never).
    pub read_crc_every: u32,
    /// The next N reads fail with CRC errors.
    pub read_crc_next: u32,
    pub write_crc_next: u32,
    /// The next N commands get no response.
    pub cmd_timeouts: u32,
    /// Reading / writing this sector always fails (card-side error).
    pub bad_sector: Option<u64>,
    /// After a write the card reports "busy" for this many CMD13 polls / busy bytes.
    pub busy_polls: u32,
    /// Busy forever after the next write.
    pub stuck_busy: bool,
    /// After this many more sector writes the next one is torn (first half new, rest old) and the card dies until `power_on`.
    pub power_cut_after_writes: Option<u32>,
    pub never_ready: bool,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct SdStats {
    pub reads: u32,
    pub writes: u32,
    pub crc_injected: u32,
    pub timeouts_injected: u32,
    pub stops: u32,
}

#[derive(Clone)]
struct Geo {
    sdhc: bool,
    c_size: u32,
    mult: u32,
}

impl Geo {
    fn sdsc(bytes: u32) -> Geo {
        let blocks = bytes / 512;
        let mut mult = 0;
        while (blocks >> (mult + 2)) > 4096 && mult < 7 {
            mult += 1;
        }
        let c_size = (blocks >> (mult + 2)).max(1) - 1;
        Geo { sdhc: false, c_size, mult }
    }
    fn bytes(&self) -> usize {
        if self.sdhc { (self.c_size as usize + 1) * 512 * 1024 } else { ((self.c_size as usize + 1) << (self.mult + 2)) * 512 }
    }
    fn csd(&self) -> Resp {
        let mut r: Resp = [0; 4];
        set_resp_bits(&mut r, 127, 126, if self.sdhc { 1 } else { 0 });
        set_resp_bits(&mut r, 103, 96, 0x32);
        set_resp_bits(&mut r, 95, 84, 0x5b5 | if self.sdhc { 1 << 10 } else { 0 });
        set_resp_bits(&mut r, 83, 80, 9);
        if self.sdhc {
            set_resp_bits(&mut r, 69, 48, self.c_size);
        } else {
            set_resp_bits(&mut r, 73, 62, self.c_size);
            set_resp_bits(&mut r, 49, 47, self.mult);
        }
        set_resp_bits(&mut r, 25, 22, 9);
        r
    }
}

fn cid_resp() -> Resp {
    let mut r: Resp = [0; 4];
    set_resp_bits(&mut r, 127, 120, 0x03);
    set_resp_bits(&mut r, 119, 104, u16::from_be_bytes(*b"SD") as u32);
    for (i, c) in b"MOCK1".iter().enumerate() {
        let hi = 103 - 8 * i as u32;
        set_resp_bits(&mut r, hi, hi - 7, *c as u32);
    }
    set_resp_bits(&mut r, 63, 56, 0x10);
    set_resp_bits(&mut r, 55, 24, 0x1234_0001);
    set_resp_bits(&mut r, 19, 8, (26 << 4) | 5);
    r
}

fn scr_bytes(sdhc: bool) -> [u8; 8] {
    let mut d = [0u8; 8];
    set_be(&mut d, 59, 56, if sdhc { 2 } else { 0 });
    set_be(&mut d, 51, 48, 1 | 4);
    set_be(&mut d, 47, 47, sdhc as u32);
    d
}

/// Bytes of a 128-bit register as sent in an SPI data block (the CRC7 byte is a don't-care here).
fn reg_bytes(r: &Resp) -> [u8; 16] {
    let v = (r[0] as u128 | (r[1] as u128) << 32 | (r[2] as u128) << 64 | (r[3] as u128) << 96) << 8;
    v.to_be_bytes()
}

// ------------------------------------------------------------------------------------------------ SD-bus mock

pub struct MockSd {
    pub data: Vec<u8>,
    geo: Geo,
    pub wp: bool,
    pub faults: SdFaults,
    pub stats: SdStats,
    pub caps: HostCaps,
    pub dead: bool,
    pub width: u8,
    pub clock: u32,
    app: bool,
    selected: bool,
    polls: u32,
    busy_left: u32,
    data_xfers: u32,
    writes_ok: u32,
    pub log: Vec<u8>,
}

impl MockSd {
    /// A byte-addressed (SDSC) card of `bytes` (multiple of 2048 up to a few MiB; small enough for the QEMU heap).
    pub fn sdsc(bytes: u32) -> Self {
        let geo = Geo::sdsc(bytes);
        Self::with(geo)
    }
    /// An SDHC card of `(c_size + 1) * 512 KiB`.
    pub fn sdhc(c_size: u32) -> Self {
        Self::with(Geo { sdhc: true, c_size, mult: 0 })
    }
    fn with(geo: Geo) -> Self {
        MockSd {
            data: vec![0; geo.bytes()],
            geo,
            wp: false,
            faults: SdFaults::default(),
            stats: SdStats::default(),
            caps: HostCaps::basic(),
            dead: false,
            width: 1,
            clock: 0,
            app: false,
            selected: false,
            polls: 0,
            busy_left: 0,
            data_xfers: 0,
            writes_ok: 0,
            log: Vec::new(),
        }
    }
    pub fn sectors(&self) -> u64 {
        (self.data.len() / SECTOR) as u64
    }
    pub fn power_on(&mut self) {
        self.dead = false;
        self.app = false;
        self.selected = false;
        self.polls = 0;
        self.busy_left = 0;
        self.faults.power_cut_after_writes = None;
    }
    fn addr(&self, arg: u32) -> usize {
        if self.geo.sdhc { arg as usize * SECTOR } else { arg as usize }
    }
    fn r1(state: u32) -> Resp {
        [state << 9 | 1 << 8, 0, 0, 0]
    }
    fn data_fault(&mut self) -> Result<(), Error> {
        self.data_xfers += 1;
        if self.faults.read_crc_next > 0 {
            self.faults.read_crc_next -= 1;
            self.stats.crc_injected += 1;
            return Err(Error::Crc);
        }
        if self.faults.read_crc_every != 0 && self.data_xfers % self.faults.read_crc_every == 0 {
            self.stats.crc_injected += 1;
            return Err(Error::Crc);
        }
        Ok(())
    }
}

impl Host for MockSd {
    fn caps(&self) -> HostCaps {
        self.caps
    }
    fn cmd(&mut self, index: u8, arg: u32, _kind: RespKind) -> Result<Resp, Error> {
        self.log.push(index);
        if self.dead {
            return Err(Error::Timeout);
        }
        if self.faults.cmd_timeouts > 0 {
            self.faults.cmd_timeouts -= 1;
            self.stats.timeouts_injected += 1;
            return Err(Error::Timeout);
        }
        let was_app = core::mem::replace(&mut self.app, false);
        match (was_app, index) {
            (_, 0) => {
                self.selected = false;
                self.polls = 0;
                Ok([0; 4])
            }
            (_, 8) => {
                if !self.geo.sdhc {
                    return Err(Error::Timeout);
                }
                Ok([arg & 0xfff, 0, 0, 0])
            }
            (_, 55) => {
                self.app = true;
                Ok(Self::r1(1))
            }
            (true, 41) => {
                self.polls += 1;
                if self.faults.never_ready || self.polls < 3 {
                    return Ok([0x00ff_8000, 0, 0, 0]);
                }
                let mut ocr = 0x80ff_8000u32;
                if self.geo.sdhc && arg >> 30 & 1 != 0 {
                    ocr |= 1 << 30;
                }
                Ok([ocr, 0, 0, 0])
            }
            (_, 2) => Ok(cid_resp()),
            (_, 3) => Ok([0x1234 << 16 | 1 << 8 | 3 << 9, 0, 0, 0]),
            (_, 9) => {
                if arg >> 16 != 0x1234 {
                    return Err(Error::Timeout);
                }
                Ok(self.geo.csd())
            }
            (_, 7) => {
                self.selected = arg >> 16 == 0x1234;
                if self.selected { Ok(Self::r1(4)) } else { Err(Error::Timeout) }
            }
            (_, 16) => Ok(Self::r1(4)),
            (true, 6) => Ok(Self::r1(4)),
            (_, 13) => {
                if self.faults.stuck_busy {
                    return Ok([7 << 9, 0, 0, 0]); // programming, not ready
                }
                if self.busy_left > 0 {
                    self.busy_left -= 1;
                    return Ok([7 << 9, 0, 0, 0]);
                }
                Ok(Self::r1(4))
            }
            (_, 12) => {
                self.stats.stops += 1;
                Ok(Self::r1(4))
            }
            _ => Err(Error::Timeout),
        }
    }
    fn read_data(&mut self, index: u8, arg: u32, buf: &mut [u8]) -> Result<(), Error> {
        self.log.push(index);
        if self.dead {
            return Err(Error::Timeout);
        }
        if self.faults.cmd_timeouts > 0 {
            self.faults.cmd_timeouts -= 1;
            self.stats.timeouts_injected += 1;
            return Err(Error::Timeout);
        }
        let was_app = core::mem::replace(&mut self.app, false);
        match (was_app, index) {
            (true, 51) => {
                buf.copy_from_slice(&scr_bytes(self.geo.sdhc));
                Ok(())
            }
            (true, 13) => {
                buf.fill(0);
                set_be(buf, 447, 440, 4);
                Ok(())
            }
            (_, 6) => {
                buf.fill(0);
                set_be(buf, 415, 400, 1);
                set_be(buf, 511, 496, 200);
                Ok(())
            }
            (_, 17) | (_, 18) => {
                if buf.is_empty() || buf.len() % SECTOR != 0 || (index == 17 && buf.len() != SECTOR) {
                    return Err(Error::Invalid);
                }
                let a = self.addr(arg);
                self.data_fault()?;
                if a + buf.len() > self.data.len() {
                    return Err(Error::Io);
                }
                if let Some(b) = self.faults.bad_sector {
                    let (s0, s1) = ((a / SECTOR) as u64, (a + buf.len()) as u64 / SECTOR as u64);
                    if (s0..s1).contains(&b) {
                        return Err(Error::Crc);
                    }
                }
                buf.copy_from_slice(&self.data[a..a + buf.len()]);
                self.stats.reads += buf.len() as u32 / SECTOR as u32;
                if index == 18 {
                    self.stats.stops += 1; // host-issued auto stop
                }
                Ok(())
            }
            _ => Err(Error::Timeout),
        }
    }
    fn set_clock(&mut self, hz: u32) -> Result<(), Error> {
        self.clock = hz;
        Ok(())
    }
    fn set_bus_width(&mut self, w: u8) -> Result<(), Error> {
        self.width = w;
        Ok(())
    }
    fn set_speed_mode(&mut self, _m: SpeedMode) -> Result<(), Error> {
        Ok(())
    }
    fn delay_us(&mut self, _us: u32) {}
}

impl SdHost for MockSd {
    fn write_data(&mut self, index: u8, arg: u32, buf: &[u8]) -> Result<Resp, Error> {
        self.log.push(index);
        if self.dead {
            return Err(Error::Timeout);
        }
        if self.faults.cmd_timeouts > 0 {
            self.faults.cmd_timeouts -= 1;
            self.stats.timeouts_injected += 1;
            return Err(Error::Timeout);
        }
        if (index != 24 && index != 25) || buf.is_empty() || buf.len() % SECTOR != 0 {
            return Err(Error::Invalid);
        }
        if self.wp {
            return Ok([7 << 9 | 1 << 26, 0, 0, 0]); // WP_VIOLATION is an R1 error bit (26)
        }
        if self.faults.write_crc_next > 0 {
            self.faults.write_crc_next -= 1;
            self.stats.crc_injected += 1;
            return Err(Error::Crc);
        }
        let a = self.addr(arg);
        if a + buf.len() > self.data.len() {
            return Ok([1 << 31, 0, 0, 0]); // OUT_OF_RANGE
        }
        for (i, c) in buf.chunks(SECTOR).enumerate() {
            let s = (a / SECTOR + i) as u64;
            if self.faults.bad_sector == Some(s) {
                return Err(Error::Io);
            }
            if let Some(n) = &mut self.faults.power_cut_after_writes {
                if *n == 0 {
                    // torn: the first half of the sector reached the cells
                    let o = s as usize * SECTOR;
                    self.data[o..o + SECTOR / 2].copy_from_slice(&c[..SECTOR / 2]);
                    self.dead = true;
                    return Err(Error::Timeout);
                }
                *n -= 1;
            }
            let o = s as usize * SECTOR;
            self.data[o..o + SECTOR].copy_from_slice(c);
            self.stats.writes += 1;
            self.writes_ok += 1;
        }
        self.busy_left = self.faults.busy_polls;
        Ok(Self::r1(4))
    }
    fn write_protected(&self) -> bool {
        self.wp
    }
}

// ------------------------------------------------------------------------------------------------ SPI-mode card

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WMode {
    Cmd,
    /// Waiting for the data token of block `sector`.
    Token { multi: bool, sector: u64 },
    Data { multi: bool, sector: u64 },
}

#[derive(Clone, Debug, Default)]
pub struct SpiFaults {
    /// The next N data blocks sent to the host carry a wrong CRC16.
    pub bad_crc_blocks: u32,
    /// The next N commands get no response at all.
    pub drop_cmds: u32,
    /// The next N written blocks are refused with a CRC-error token (0x0B).
    pub reject_writes_crc: u32,
    pub bad_sector: Option<u64>,
    /// Busy bytes (DO low) after each programmed block.
    pub busy_bytes: u32,
    pub stuck_busy: bool,
    pub never_ready: bool,
    pub power_cut_after_writes: Option<u32>,
}

pub struct MockSpiCard {
    pub data: Vec<u8>,
    geo: Geo,
    pub faults: SpiFaults,
    pub wp: bool,
    cs: bool,
    inbuf: Vec<u8>,
    out: VecDeque<u8>,
    idle: bool,
    app: bool,
    crc_on: bool,
    polls: u32,
    mode: WMode,
    wbuf: Vec<u8>,
    busy_left: u32,
    stream: Option<u64>,
    dead: bool,
    pub clock: u32,
    pub cmds: Vec<u8>,
    pub crc_cmd_errors: u32,
}

impl MockSpiCard {
    pub fn sdsc(bytes: u32) -> Self {
        Self::with(Geo::sdsc(bytes))
    }
    pub fn sdhc(c_size: u32) -> Self {
        Self::with(Geo { sdhc: true, c_size, mult: 0 })
    }
    fn with(geo: Geo) -> Self {
        MockSpiCard {
            data: vec![0; geo.bytes()],
            geo,
            faults: SpiFaults { busy_bytes: 3, ..SpiFaults::default() },
            wp: false,
            cs: false,
            inbuf: Vec::new(),
            out: VecDeque::new(),
            idle: false,
            app: false,
            crc_on: false,
            polls: 0,
            mode: WMode::Cmd,
            wbuf: Vec::new(),
            busy_left: 0,
            stream: None,
            dead: false,
            clock: 0,
            cmds: Vec::new(),
            crc_cmd_errors: 0,
        }
    }
    pub fn power_on(&mut self) {
        self.dead = false;
        self.faults.power_cut_after_writes = None;
        self.mode = WMode::Cmd;
        self.out.clear();
        self.inbuf.clear();
        self.stream = None;
        self.idle = false;
    }
    pub fn is_dead(&self) -> bool {
        self.dead
    }
    fn block(&mut self, tok: u8, d: &[u8]) {
        self.out.push_back(tok);
        let c = crc16(d);
        self.out.extend(d.iter().copied());
        let c = if self.faults.bad_crc_blocks > 0 {
            self.faults.bad_crc_blocks -= 1;
            c ^ 0x0101
        } else {
            c
        };
        self.out.push_back((c >> 8) as u8);
        self.out.push_back(c as u8);
    }
    fn r1(&mut self, extra: u8) {
        self.out.push_back(0xFF); // Ncr
        self.out.push_back(if self.idle { 1 } else { 0 } | extra);
    }
    fn byte_addr(&self, arg: u32) -> u64 {
        if self.geo.sdhc { arg as u64 } else { arg as u64 / SECTOR as u64 }
    }
    fn read_sector(&mut self, s: u64) {
        if (s as usize + 1) * SECTOR > self.data.len() || self.faults.bad_sector == Some(s) {
            self.out.push_back(0x08); // data error token: out of range / ECC failed
            return;
        }
        let d = self.data[s as usize * SECTOR..(s as usize + 1) * SECTOR].to_vec();
        self.block(0xFE, &d);
    }
    fn command(&mut self, f: [u8; 6]) {
        let idx = f[0] & 0x3F;
        let arg = u32::from_be_bytes([f[1], f[2], f[3], f[4]]);
        if self.cmds.len() < 512 {
            self.cmds.push(idx); // bounded log (the kernel heap is small)
        }
        if self.faults.drop_cmds > 0 {
            self.faults.drop_cmds -= 1;
            return;
        }
        let crc_ok = crc7_frame(&f[..5]) == f[5];
        if !crc_ok && (self.crc_on || idx == 0 || idx == 8) {
            self.crc_cmd_errors += 1;
            self.r1(0x08);
            return;
        }
        let was_app = core::mem::replace(&mut self.app, false);
        match (was_app, idx) {
            (_, 0) => {
                self.idle = true;
                self.crc_on = false;
                self.polls = 0;
                self.stream = None;
                self.r1(0);
            }
            (_, 8) => {
                if !self.geo.sdhc {
                    self.r1(0x04);
                } else {
                    self.r1(0);
                    self.out.extend([0, 0, (arg >> 8) as u8 & 0xF, arg as u8]);
                }
            }
            (_, 55) => {
                self.app = true;
                self.r1(0);
            }
            (true, 41) => {
                self.polls += 1;
                if self.idle && !self.faults.never_ready && self.polls >= 3 {
                    self.idle = false;
                }
                self.r1(0);
            }
            (_, 58) => {
                self.r1(0);
                let mut ocr = 0x00ff_8000u32;
                if !self.idle {
                    ocr |= 1 << 31;
                    if self.geo.sdhc {
                        ocr |= 1 << 30;
                    }
                }
                self.out.extend(ocr.to_be_bytes());
            }
            (_, 59) => {
                self.crc_on = arg & 1 != 0;
                self.r1(0);
            }
            (_, 10) | (_, 9) => {
                self.r1(0);
                let r = if idx == 10 { cid_resp() } else { self.geo.csd() };
                let b = reg_bytes(&r);
                self.out.push_back(0xFF);
                self.block(0xFE, &b);
            }
            (_, 16) => self.r1(0),
            (true, 13) => {
                self.r1(0);
                self.out.push_back(0);
                self.out.push_back(0xFF);
                let mut d = [0u8; 64];
                set_be(&mut d, 447, 440, 4);
                self.block(0xFE, &d);
            }
            (_, 13) => {
                self.r1(0);
                self.out.push_back(0);
            }
            (_, 17) => {
                if self.idle {
                    self.r1(0x04);
                    return;
                }
                let s = self.byte_addr(arg);
                if (s as usize + 1) * SECTOR > self.data.len() {
                    self.r1(0x20); // address error
                    return;
                }
                self.r1(0);
                self.out.push_back(0xFF);
                self.read_sector(s);
            }
            (_, 18) => {
                if self.idle {
                    self.r1(0x04);
                    return;
                }
                self.r1(0);
                self.stream = Some(self.byte_addr(arg));
            }
            (_, 12) => {
                self.stream = None;
                self.out.clear();
                self.out.push_back(0xFF);
                self.out.push_back(0xFF);
                self.out.push_back(0x00); // R1
                for _ in 0..self.faults.busy_bytes.max(1) {
                    self.out.push_back(0x00);
                }
            }
            (_, 24) | (_, 25) => {
                if self.idle {
                    self.r1(0x04);
                    return;
                }
                let s = self.byte_addr(arg);
                if self.wp {
                    self.r1(0x20 | 0x40);
                    return;
                }
                if (s as usize + 1) * SECTOR > self.data.len() {
                    self.r1(0x20);
                    return;
                }
                self.r1(0);
                self.mode = WMode::Token { multi: idx == 25, sector: s };
            }
            (true, 51) => {
                self.r1(0);
                self.out.push_back(0xFF);
                let d = scr_bytes(self.geo.sdhc);
                self.block(0xFE, &d);
            }
            (_, 6) => {
                self.r1(0);
                self.out.push_back(0xFF);
                let mut d = [0u8; 64];
                set_be(&mut d, 415, 400, 1);
                self.block(0xFE, &d);
            }
            _ => self.r1(0x04),
        }
    }
    fn block_written(&mut self, multi: bool, sector: u64, ok_crc: bool) {
        if !ok_crc || self.faults.reject_writes_crc > 0 {
            if ok_crc {
                self.faults.reject_writes_crc -= 1;
            }
            self.out.push_back(0x0B); // data response: CRC error (xxx0 1011)
            self.mode = if multi { WMode::Token { multi, sector } } else { WMode::Cmd };
            return;
        }
        if self.faults.bad_sector == Some(sector) {
            self.out.push_back(0x0D);
            self.mode = WMode::Cmd;
            return;
        }
        let o = sector as usize * SECTOR;
        if let Some(n) = &mut self.faults.power_cut_after_writes {
            if *n == 0 {
                let h = SECTOR / 2;
                let part = self.wbuf[..h].to_vec();
                self.data[o..o + h].copy_from_slice(&part);
                self.dead = true;
                self.out.clear();
                return;
            }
            *n -= 1;
        }
        let d = self.wbuf.clone();
        self.data[o..o + SECTOR].copy_from_slice(&d);
        self.out.push_back(0x05);
        if self.faults.stuck_busy {
            self.busy_left = 1_000_000; // counted down in xfer (no 1 MB queue: the kernel heap is small)
        } else {
            for _ in 0..self.faults.busy_bytes {
                self.out.push_back(0);
            }
        }
        self.mode = if multi && (sector as usize + 2) * SECTOR <= self.data.len() { WMode::Token { multi, sector: sector + 1 } } else { WMode::Cmd };
    }
}

impl Spi for MockSpiCard {
    fn set_clock(&mut self, hz: u32) {
        self.clock = hz;
    }
    fn cs(&mut self, active: bool) {
        if self.cs && !active {
            self.inbuf.clear(); // an incomplete frame is dropped when CS goes high
        }
        self.cs = active;
    }
    fn delay_us(&mut self, _us: u32) {}
    fn write_protected(&self) -> bool {
        self.wp
    }
    fn xfer(&mut self, b: u8) -> u8 {
        if self.dead || !self.cs {
            return 0xFF;
        }
        if self.out.is_empty() {
            if let Some(s) = self.stream {
                self.read_sector(s);
                self.stream = Some(s + 1);
            }
        }
        let ret = match self.out.pop_front() {
            Some(b) => b,
            None if self.busy_left > 0 => {
                self.busy_left -= 1;
                0
            }
            None => 0xFF,
        };
        match self.mode {
            WMode::Cmd => {
                if self.inbuf.is_empty() && b & 0xC0 != 0x40 {
                    return ret;
                }
                self.inbuf.push(b);
                if self.inbuf.len() == 6 {
                    let mut f = [0u8; 6];
                    f.copy_from_slice(&self.inbuf);
                    self.inbuf.clear();
                    self.command(f);
                }
            }
            WMode::Token { multi, sector } => {
                if b == 0xFE && !multi || b == 0xFC && multi {
                    self.wbuf.clear();
                    self.mode = WMode::Data { multi, sector };
                } else if multi && b == 0xFD {
                    for _ in 0..self.faults.busy_bytes.max(1) {
                        self.out.push_back(0);
                    }
                    self.mode = WMode::Cmd;
                }
            }
            WMode::Data { multi, sector } => {
                self.wbuf.push(b);
                if self.wbuf.len() == SECTOR + 2 {
                    let c = (self.wbuf[SECTOR] as u16) << 8 | self.wbuf[SECTOR + 1] as u16;
                    let ok = c == crc16(&self.wbuf[..SECTOR]);
                    self.wbuf.truncate(SECTOR);
                    self.block_written(multi, sector, ok);
                }
            }
        }
        ret
    }
}
