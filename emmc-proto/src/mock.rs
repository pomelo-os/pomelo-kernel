// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! A command-level model of an eMMC and of a host controller, for tests.  It models what a card *answers* to the commands
//! of this crate (state machine, EXT_CSD side effects of SWITCH, partitions, erase, CMD23 bookkeeping) and refuses data
//! transfers when the host's bus width / timing / clock disagree with what the card was told (like a real bus would
//! corrupt them).  It is not a model of any real device: timing, wear, caches, power loss are not modelled.
use crate::cmd;
use crate::ext_csd::card_type as ct;
use crate::regs::put_bits;
use crate::{Error, Host, HostCaps, Resp, RespKind, Timing, SECTOR};
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;

#[derive(Clone, Debug)]
pub struct MockConfig {
    pub user_sectors: u64,
    pub boot_mult: u8,
    pub rpmb_mult: u8,
    pub rev: u8,
    pub spec_vers: u8,
    pub card_type: u8,
    pub sector_mode: bool,
    pub cache_kib: u32,
    pub trim: bool,
    pub hc_erase_grp: u8,
    pub life_a: u8,
    pub life_b: u8,
    pub pre_eol: u8,
    pub initial_partition_config: u8,
    pub mid: u8,
    pub pnm: [u8; 6],
    pub psn: u32,
    // ---- faults ----
    pub reject_hs200: bool,
    pub cmd1_never_ready: bool,
    /// After the first SWITCH the card never reports ready-for-data again.
    pub stuck_busy: bool,
    pub garbage_ext_csd: bool,
    /// Data transfers on 8 data lines fail (a data line is open).
    pub broken_8bit: bool,
    /// CMD13 polls that show "busy" after a SWITCH / a write.
    pub busy_polls: u32,
}

impl MockConfig {
    /// A 4 GiB-class eMMC 5.1 with every speed mode.
    pub fn emmc51(user_sectors: u64) -> MockConfig {
        MockConfig {
            user_sectors,
            boot_mult: 32, // 4 MiB
            rpmb_mult: 32,
            rev: 8,
            spec_vers: 4,
            card_type: ct::HS26 | ct::HS52 | ct::DDR52_1V8_3V | ct::HS200_1V8 | ct::HS400_1V8,
            sector_mode: true,
            cache_kib: 512,
            trim: true,
            hc_erase_grp: 8,
            life_a: 2,
            life_b: 1,
            pre_eol: 1,
            initial_partition_config: 0,
            mid: 0x15,
            pnm: *b"MOCK16",
            psn: 0x1234_5678,
            reject_hs200: false,
            cmd1_never_ready: false,
            stuck_busy: false,
            garbage_ext_csd: false,
            broken_8bit: false,
            busy_polls: 2,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum St {
    Idle,
    Ready,
    Ident,
    Stby,
    Tran,
}

#[derive(Clone, Debug, Default)]
pub struct MockStats {
    pub cmd23: u32,
    pub multi_reads: u32,
    pub multi_writes: u32,
    pub multi_without_cmd23: u32,
    pub switches: u32,
    pub flushes: u32,
    pub erases: u32,
}

pub struct MockCard {
    pub cfg: MockConfig,
    st: St,
    rca: u16,
    pub ext: [u8; 512],
    data: BTreeMap<(u8, u64), Box<[u8; SECTOR]>>,
    cmd1_polls: u32,
    busy: u32,
    switch_error: bool,
    switched: bool,
    pending_count: Option<u32>,
    erase_start: Option<u32>,
    erase_end: Option<u32>,
    pub stats: MockStats,
}

fn status(state: u32, ready: bool, switch_error: bool) -> u32 {
    state << 9 | (ready as u32) << 8 | (switch_error as u32) << 7
}
const ADDR_OUT_OF_RANGE: u32 = 1 << 31;
const ERASE_PARAM: u32 = 1 << 27;
const ILLEGAL: u32 = 1 << 22;

impl MockCard {
    pub fn new(cfg: MockConfig) -> MockCard {
        let mut m = MockCard {
            ext: [0; 512],
            st: St::Idle,
            rca: 0,
            data: BTreeMap::new(),
            cmd1_polls: 0,
            busy: 0,
            switch_error: false,
            switched: false,
            pending_count: None,
            erase_start: None,
            erase_end: None,
            stats: MockStats::default(),
            cfg,
        };
        m.build_ext();
        m
    }

    fn build_ext(&mut self) {
        let c = &self.cfg;
        let e = &mut self.ext;
        *e = [0; 512];
        e[192] = c.rev;
        e[212..216].copy_from_slice(&(c.user_sectors as u32).to_le_bytes());
        e[196] = c.card_type;
        e[226] = c.boot_mult;
        e[168] = c.rpmb_mult;
        e[224] = c.hc_erase_grp;
        e[221] = 4;
        e[231] = if c.trim { 0x10 } else { 0 };
        e[249..253].copy_from_slice(&c.cache_kib.to_le_bytes());
        e[268] = c.life_a;
        e[269] = c.life_b;
        e[267] = c.pre_eol;
        e[248] = 10;
        e[179] = c.initial_partition_config;
        e[160] = 1;
        e[143..146].copy_from_slice(&[4, 0, 0]); // GP1: 4 * 4 * 8 * 512 KiB = 64 MiB (not backed by storage)
    }

    fn partition(&self) -> u8 {
        self.ext[179] & 7
    }
    pub fn part_sectors(&self, p: u8) -> u64 {
        match p {
            0 => self.cfg.user_sectors,
            1 | 2 => self.cfg.boot_mult as u64 * 128 * 1024 / 512,
            3 => self.cfg.rpmb_mult as u64 * 128 * 1024 / 512,
            _ => 0,
        }
    }
    /// Sector contents (zeros if never written).
    pub fn sector(&self, part: u8, s: u64) -> [u8; SECTOR] {
        self.data.get(&(part, s)).map_or([0; SECTOR], |b| **b)
    }
    pub fn set_sector(&mut self, part: u8, s: u64, d: &[u8; SECTOR]) {
        self.data.insert((part, s), Box::new(*d));
    }

    fn r2_cid(&self) -> Resp {
        let mut r = [0u32; 4];
        put_bits(&mut r, 127, 120, self.cfg.mid as u64);
        put_bits(&mut r, 113, 112, 1);
        put_bits(&mut r, 111, 104, 0x4d);
        let mut p = 0u64;
        for &b in &self.cfg.pnm {
            p = p << 8 | b as u64;
        }
        put_bits(&mut r, 103, 56, p);
        put_bits(&mut r, 55, 48, 0x12);
        put_bits(&mut r, 47, 16, self.cfg.psn as u64);
        put_bits(&mut r, 15, 8, 0x5a); // March, year code 10 (2007 or 2023)
        r
    }
    fn r2_csd(&self) -> Resp {
        let mut r = [0u32; 4];
        put_bits(&mut r, 127, 126, 3);
        put_bits(&mut r, 125, 122, self.cfg.spec_vers as u64);
        put_bits(&mut r, 103, 96, 0x32);
        put_bits(&mut r, 83, 80, 9);
        if self.cfg.sector_mode {
            put_bits(&mut r, 73, 62, 0xfff);
            put_bits(&mut r, 49, 47, 7);
        } else {
            put_bits(&mut r, 73, 62, (self.cfg.user_sectors / 512).saturating_sub(1).min(0xffe));
            put_bits(&mut r, 49, 47, 7);
        }
        r
    }

    fn state_code(&self) -> u32 {
        match self.st {
            St::Idle => 0,
            St::Ready => 1,
            St::Ident => 2,
            St::Stby => 3,
            St::Tran => 4,
        }
    }
    fn r1(&mut self, errors: u32) -> Resp {
        let ready = self.busy == 0;
        [status(if ready { self.state_code() } else { 7 }, ready, self.switch_error) | errors, 0, 0, 0]
    }

    fn switch(&mut self, arg: u32) -> Resp {
        self.stats.switches += 1;
        self.switch_error = false;
        let (access, idx, val) = (arg >> 24 & 3, (arg >> 16 & 0xff) as usize, (arg >> 8 & 0xff) as u8);
        let writable = matches!(idx, 32 | 33 | 34 | 179 | 183 | 185);
        if access != 3 || !writable || self.st != St::Tran {
            self.switch_error = true;
            return self.r1(0);
        }
        let ok = match idx {
            183 => matches!(val & 0x7f, 0 | 1 | 2 | 5 | 6),
            185 => {
                let t = val & 15;
                t <= 3 && !(t == 2 && self.cfg.reject_hs200) && !(t == 3 && !self.cfg.card_type & ct::HS400_1V8 != 0)
            }
            179 => val & 7 != 5 && val & 7 != 6 && val & 7 != 7 && val & 7 != 4,
            33 => self.cfg.cache_kib != 0 && val <= 1,
            32 => self.cfg.cache_kib != 0 && self.ext[33] == 1,
            _ => true,
        };
        if !ok {
            self.switch_error = true;
            let r = self.r1(0);
            self.switch_error = false; // reported once, in this response
            return r;
        }
        if idx == 32 {
            self.stats.flushes += 1;
        } else {
            self.ext[idx] = val;
        }
        self.switched = true;
        self.busy = self.cfg.busy_polls;
        self.r1(0)
    }

    pub fn cmd(&mut self, index: u8, arg: u32) -> Result<Resp, Error> {
        match (index, self.st) {
            (cmd::GO_IDLE, _) => {
                self.st = St::Idle;
                self.cmd1_polls = 0;
                self.busy = 0;
                self.switch_error = false;
                // A reset returns the card to its power-on EXT_CSD.
                self.build_ext();
                Ok([0; 4])
            }
            (cmd::SEND_OP_COND, St::Idle | St::Ready) => {
                self.cmd1_polls += 1;
                let done = !self.cfg.cmd1_never_ready && self.cmd1_polls > 2;
                if done {
                    self.st = St::Ready;
                }
                let mode = if self.cfg.sector_mode && arg >> 30 & 1 != 0 { 2u32 << 29 } else { 0 };
                Ok([(done as u32) << 31 | mode | 0x00ff_8000, 0, 0, 0])
            }
            (cmd::ALL_SEND_CID, St::Ready) => {
                self.st = St::Ident;
                Ok(self.r2_cid())
            }
            (cmd::SET_RELATIVE_ADDR, St::Ident) => {
                self.rca = (arg >> 16) as u16;
                self.st = St::Stby;
                Ok(self.r1(0))
            }
            (cmd::SEND_CSD, St::Stby) if (arg >> 16) as u16 == self.rca => Ok(self.r2_csd()),
            (cmd::SELECT_CARD, St::Stby) if (arg >> 16) as u16 == self.rca => {
                self.st = St::Tran;
                Ok(self.r1(0))
            }
            (cmd::SEND_STATUS, St::Stby | St::Tran) if (arg >> 16) as u16 == self.rca => {
                let stuck = self.cfg.stuck_busy && self.switched;
                if self.busy > 0 && !stuck {
                    self.busy -= 1;
                }
                let r = if stuck {
                    [status(7, false, self.switch_error), 0, 0, 0]
                } else {
                    self.r1(0)
                };
                self.switch_error = false;
                Ok(r)
            }
            (cmd::SWITCH, St::Tran) => Ok(self.switch(arg)),
            (cmd::SET_BLOCK_COUNT, St::Tran) => {
                self.stats.cmd23 += 1;
                self.pending_count = Some(arg & 0xffff);
                Ok(self.r1(0))
            }
            (cmd::ERASE_GROUP_START, St::Tran) => {
                self.erase_start = Some(arg);
                Ok(self.r1(0))
            }
            (cmd::ERASE_GROUP_END, St::Tran) => {
                self.erase_end = Some(arg);
                Ok(self.r1(0))
            }
            (cmd::ERASE, St::Tran) => Ok(self.erase(arg)),
            // No answer in this state: the host sees a time-out like on a real bus.
            _ => Err(Error::Timeout),
        }
    }

    fn sector_of(&self, arg: u32) -> u64 {
        if self.cfg.sector_mode { arg as u64 } else { arg as u64 / 512 }
    }

    fn erase(&mut self, arg: u32) -> Resp {
        let (Some(s), Some(e)) = (self.erase_start.take(), self.erase_end.take()) else { return self.r1(1 << 28) };
        let (s, e) = (self.sector_of(s), self.sector_of(e));
        if e < s || e >= self.part_sectors(self.partition()) {
            return self.r1(ADDR_OUT_OF_RANGE);
        }
        let g = self.cfg.hc_erase_grp as u64 * 1024;
        match arg {
            0 if g == 0 || s % g != 0 || (e + 1) % g != 0 => return self.r1(ERASE_PARAM),
            1 | 3 if !self.cfg.trim => return self.r1(ILLEGAL),
            0 | 1 | 3 => {}
            _ => return self.r1(ILLEGAL),
        }
        let p = self.partition();
        let keys: Vec<(u8, u64)> = self.data.range((p, s)..=(p, e)).map(|(k, _)| *k).collect();
        for k in keys {
            self.data.remove(&k);
        }
        self.stats.erases += 1;
        self.busy = self.cfg.busy_polls;
        self.r1(0)
    }

    fn data_range(&mut self, arg: u32, n: u64) -> Result<(u8, u64), Resp> {
        let p = self.partition();
        let s = self.sector_of(arg);
        if s.checked_add(n).is_none_or(|e| e > self.part_sectors(p)) {
            return Err(self.r1(ADDR_OUT_OF_RANGE));
        }
        Ok((p, s))
    }

    pub fn read(&mut self, index: u8, arg: u32, buf: &mut [u8]) -> Result<Resp, Error> {
        if self.st != St::Tran || buf.len() % SECTOR != 0 {
            return Err(Error::Timeout);
        }
        let n = (buf.len() / SECTOR) as u64;
        match index {
            cmd::SEND_EXT_CSD if n == 1 => {
                if self.cfg.garbage_ext_csd {
                    let mut x = 0x9e37_79b9u32;
                    for b in buf.iter_mut() {
                        x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                        *b = (x >> 24) as u8;
                    }
                } else {
                    buf.copy_from_slice(&self.ext);
                }
                Ok(self.r1(0))
            }
            cmd::READ_SINGLE | cmd::READ_MULTIPLE => {
                if index == cmd::READ_MULTIPLE {
                    self.stats.multi_reads += 1;
                    if self.pending_count.take().is_none() {
                        self.stats.multi_without_cmd23 += 1;
                    }
                } else if n != 1 {
                    return Err(Error::Io);
                }
                let (p, s) = match self.data_range(arg, n) {
                    Ok(v) => v,
                    Err(r) => return Ok(r),
                };
                for i in 0..n {
                    let d = self.sector(p, s + i);
                    buf[i as usize * SECTOR..(i as usize + 1) * SECTOR].copy_from_slice(&d);
                }
                Ok(self.r1(0))
            }
            _ => Err(Error::Timeout),
        }
    }

    pub fn write(&mut self, index: u8, arg: u32, buf: &[u8]) -> Result<Resp, Error> {
        if self.st != St::Tran || buf.len() % SECTOR != 0 {
            return Err(Error::Timeout);
        }
        let n = (buf.len() / SECTOR) as u64;
        match index {
            cmd::WRITE_SINGLE | cmd::WRITE_MULTIPLE => {
                if index == cmd::WRITE_MULTIPLE {
                    self.stats.multi_writes += 1;
                    if self.pending_count.take().is_none() {
                        self.stats.multi_without_cmd23 += 1;
                    }
                } else if n != 1 {
                    return Err(Error::Io);
                }
                let (p, s) = match self.data_range(arg, n) {
                    Ok(v) => v,
                    Err(r) => return Ok(r),
                };
                for i in 0..n {
                    let mut d = [0u8; SECTOR];
                    d.copy_from_slice(&buf[i as usize * SECTOR..(i as usize + 1) * SECTOR]);
                    self.data.insert((p, s + i), Box::new(d));
                }
                self.busy = self.cfg.busy_polls;
                Ok(self.r1(0))
            }
            _ => Err(Error::Timeout),
        }
    }
}

/// A host controller around a [`MockCard`] that checks the bus configuration against what the card was told.
pub struct MockHost {
    pub card: MockCard,
    pub caps: HostCaps,
    pub clock: u32,
    pub width: u8,
    pub timing: Timing,
    pub tuned: bool,
    pub tune_fails: bool,
    pub delayed_us: u64,
    /// Command indexes sent, oldest first (bounded; for sequence assertions).
    pub log: Vec<u8>,
    pub log_limit: usize,
}

impl MockHost {
    pub fn new(card: MockCard, caps: HostCaps) -> MockHost {
        MockHost { card, caps, clock: 0, width: 1, timing: Timing::Legacy, tuned: false, tune_fails: false, delayed_us: 0, log: Vec::new(), log_limit: 4096 }
    }
    /// A host that can do everything.
    pub fn full_caps() -> HostCaps {
        HostCaps { max_bus_width: 8, hs: true, ddr52: true, hs200: true, hs400: true, max_clock: 0, cmd23: true }
    }

    fn note(&mut self, i: u8) {
        if self.log.len() < self.log_limit {
            self.log.push(i);
        }
    }

    /// Would the data lines work with the current host setup, given what the card was configured to?
    fn bus_ok(&self) -> bool {
        let bw = self.card.ext[183] & 0x7f;
        let (cw, cddr) = match bw {
            0 => (1, false),
            1 => (4, false),
            2 => (8, false),
            5 => (4, true),
            _ => (8, true),
        };
        if cw != self.width || (self.width == 8 && self.card.cfg.broken_8bit) {
            return false;
        }
        let hs = self.card.ext[185] & 15;
        let (want, limit) = match (hs, cddr) {
            (0, false) => (Timing::Legacy, 26_000_000),
            (1, false) => (Timing::HighSpeed, 52_000_000),
            (1, true) => (Timing::Ddr52, 52_000_000),
            (2, false) => (Timing::Hs200, 200_000_000),
            (3, true) => (Timing::Hs400, 200_000_000),
            _ => return false,
        };
        want == self.timing && self.clock <= limit && (!matches!(want, Timing::Hs200 | Timing::Hs400) || self.tuned)
    }
}

impl Host for MockHost {
    fn caps(&self) -> HostCaps {
        self.caps
    }
    fn cmd(&mut self, index: u8, arg: u32, _kind: RespKind) -> Result<Resp, Error> {
        self.note(index);
        self.card.cmd(index, arg)
    }
    fn read_data(&mut self, index: u8, arg: u32, buf: &mut [u8]) -> Result<Resp, Error> {
        self.note(index);
        if !self.bus_ok() {
            return Err(Error::Io);
        }
        self.card.read(index, arg, buf)
    }
    fn write_data(&mut self, index: u8, arg: u32, buf: &[u8]) -> Result<Resp, Error> {
        self.note(index);
        if !self.bus_ok() {
            return Err(Error::Io);
        }
        self.card.write(index, arg, buf)
    }
    fn set_clock(&mut self, hz: u32) -> Result<(), Error> {
        if self.caps.max_clock != 0 && hz > self.caps.max_clock {
            return Err(Error::Unsupported);
        }
        self.clock = hz;
        Ok(())
    }
    fn set_bus_width(&mut self, width: u8) -> Result<(), Error> {
        if !matches!(width, 1 | 4 | 8) || width > self.caps.max_bus_width {
            return Err(Error::Unsupported);
        }
        self.width = width;
        Ok(())
    }
    fn set_timing(&mut self, t: Timing) -> Result<(), Error> {
        let ok = match t {
            Timing::Legacy => true,
            Timing::HighSpeed => self.caps.hs,
            Timing::Ddr52 => self.caps.ddr52,
            Timing::Hs200 => self.caps.hs200,
            Timing::Hs400 => self.caps.hs400,
        };
        if !ok {
            return Err(Error::Unsupported);
        }
        if t == Timing::Legacy {
            self.tuned = false; // tuning is kept across HS200 -> HS -> HS400, lost on a reset to legacy
        }
        self.timing = t;
        Ok(())
    }
    fn tune(&mut self) -> Result<(), Error> {
        self.note(cmd::SEND_TUNING_BLOCK_HS200);
        if self.tune_fails || !matches!(self.timing, Timing::Hs200 | Timing::Hs400) {
            return Err(Error::Io);
        }
        self.tuned = true;
        Ok(())
    }
    fn delay_us(&mut self, us: u32) {
        self.delayed_us += us as u64;
    }
}
