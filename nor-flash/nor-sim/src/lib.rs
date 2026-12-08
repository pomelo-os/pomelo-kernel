// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! RAM-backed NOR flash simulator with datasheet-style semantics and fault injection.
//!
//! * Program only clears bits (`new = old & data`); erase sets a unit to 0xFF; per-unit erase counters.
//! * Page program wraps inside the page and keeps only the last `page` bytes (datasheet behaviour).
//! * It speaks the SPI command set ([`SpiBus`]) *and* offers the direct [`NorFlash`] interface (which splits at page
//!   boundaries like a correct driver); both share the same fault machinery.
//! * Faults: power loss at any *step* (one step = one programmed byte, or 1/16 of an erase), torn bytes/slices,
//!   bit flips, stuck-busy, failed program/erase (silent or reported), read disturb.
//!
//! `no_std` + `alloc`.  Behaviour is a model built from datasheet knowledge, never checked against a chip:
//! see docs/NOR-ASSUMPTIONS.md.
#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;
use nor_core::{check_range, Error, NorFlash, Result};
use spi_nor::{Addr, Data, Op, ProtectModel, Qe, SpiBus};

/// Small deterministic xorshift generator (tests and fuzzing; not cryptographic).
#[derive(Clone)]
pub struct Rng(pub u64);
impl Rng {
    pub fn new(seed: u64) -> Self {
        Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }
    pub fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    pub fn below(&mut self, n: u64) -> u64 {
        if n == 0 { 0 } else { (self.next() >> 11) % n }
    }
    pub fn byte(&mut self) -> u8 {
        (self.next() >> 24) as u8
    }
    pub fn fill(&mut self, b: &mut [u8]) {
        for x in b {
            *x = self.byte();
        }
    }
}

/// Erase slices per erase operation; a power cut can land between any two.
pub const ERASE_SLICES: u32 = 16;

#[derive(Clone, Debug)]
pub enum SfdpMode {
    /// Generate a valid table from the configuration.
    Auto,
    /// The chip has no SFDP (command returns 0xFF).
    None,
    /// Use these bytes.
    Raw(Vec<u8>),
}

#[derive(Clone, Debug)]
pub struct Timings {
    pub page_us: u64,
    /// Erase time per erase size (bytes, microseconds); sizes not listed use the last entry.
    pub erase_us: Vec<(u32, u64)>,
    pub chip_erase_us: u64,
    pub wrsr_us: u64,
}

impl Default for Timings {
    fn default() -> Self {
        Timings { page_us: 700, erase_us: vec![(4096, 45_000), (32768, 120_000), (65536, 150_000)], chip_erase_us: 20_000_000, wrsr_us: 10_000 }
    }
}

#[derive(Clone, Debug)]
pub struct SimConfig {
    pub size: u32,
    pub page: u32,
    /// (erase size, opcode), ascending; the first is the unit of the direct interface.
    pub erase: Vec<(u32, u8)>,
    pub jedec: [u8; 3],
    pub sfdp: SfdpMode,
    pub qe: Qe,
    pub protect: ProtectModel,
    pub flag_status: bool,
    pub suspend: bool,
    pub deep_pd: bool,
    /// A one-byte WRSR (0x01) clears SR2 (some chips do).
    pub wrsr1_clears_sr2: bool,
    /// Dummy+mode clocks the chip expects for 0x3B, 0xBB, 0x6B, 0xEB.
    pub dummy_3b: u8,
    pub dummy_bb: u8,
    pub dummy_6b: u8,
    pub dummy_eb: u8,
    pub timings: Timings,
    /// Direct interface returns `ProgramFail`/`EraseFail` for injected failures instead of failing silently.
    pub report_failures: bool,
}

impl SimConfig {
    /// A W25Q-like chip: 256 B pages, 4K/32K/64K erase, quad with QE in SR2, SFDP present.
    pub fn w25q(size: u32) -> Self {
        let code = size.trailing_zeros() as u8;
        SimConfig {
            size,
            page: 256,
            erase: vec![(4096, 0x20), (32768, 0x52), (65536, 0xD8)],
            jedec: [0xEF, 0x40, code],
            sfdp: SfdpMode::Auto,
            qe: Qe::Sr2Bit1Wrsr,
            protect: ProtectModel::WINBOND,
            flag_status: false,
            suspend: true,
            deep_pd: true,
            wrsr1_clears_sr2: false,
            dummy_3b: 8,
            dummy_bb: 4,
            dummy_6b: 8,
            dummy_eb: 6,
            timings: Timings::default(),
            report_failures: false,
        }
    }
    /// Macronix-like: 4 BP bits, QE in SR1 bit 6, no SEC/TB.
    pub fn mx25l(size: u32) -> Self {
        let mut c = Self::w25q(size);
        c.jedec = [0xC2, 0x20, size.trailing_zeros() as u8];
        c.qe = Qe::Sr1Bit6;
        c.protect = ProtectModel::MACRONIX;
        c
    }
    /// Tiny chip for log/partition tests through the direct interface: erase unit `sector`, no SFDP use.
    pub fn small(size: u32, sector: u32, page: u32) -> Self {
        let mut c = Self::w25q(size);
        c.page = page;
        c.erase = vec![(sector, 0x20)];
        c.timings.erase_us = vec![(sector, 45_000)];
        c.sfdp = SfdpMode::None;
        c
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Torn {
    /// The interrupted step has no effect.
    Clean,
    /// The interrupted byte is half-programmed (random subset of its 0-bits applied); an interrupted erase slice is
    /// half-erased (random bits back to 1).
    Random,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailMode {
    /// Failed program/erase leaves the array untouched.
    NoChange,
    /// Failed program writes half of the data; failed erase erases the first half of the unit.
    Partial,
}

#[derive(Clone, Debug)]
pub struct Faults {
    /// Cut power when `steps_done == n`: the next step is the one that does not (fully) happen.
    pub cut_at: Option<u64>,
    pub torn: Torn,
    /// The chip stays busy forever once this many write-class commands have been issued.
    pub stuck_busy_at_op: Option<u64>,
    /// The n-th (1-based, absolute) page-program command fails.
    pub fail_program: Option<u64>,
    pub fail_erase: Option<u64>,
    pub fail_mode: FailMode,
    /// Every `n` read commands, flip one bit in the page next to the one read.
    pub read_disturb_every: Option<u64>,
    pub seed: u64,
    /// Record the step index of every erase slice in `erase_steps` (test aid).
    pub log_erase_steps: bool,
}

impl Default for Faults {
    fn default() -> Self {
        Faults {
            cut_at: None,
            torn: Torn::Clean,
            stuck_busy_at_op: None,
            fail_program: None,
            fail_erase: None,
            fail_mode: FailMode::NoChange,
            read_disturb_every: None,
            seed: 1,
            log_erase_steps: false,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub reads: u64,
    pub bytes_read: u64,
    pub program_ops: u64,
    pub bytes_programmed: u64,
    pub erase_ops: u64,
    pub erase_slices: u64,
    pub chip_erases: u64,
    pub sector_erases: u64,
    pub wrsr_ops: u64,
    pub ignored: u64,
    pub suspends: u64,
    pub disturbs: u64,
    pub elapsed_us: u64,
    pub busy_us: u64,
}

#[derive(Clone, Debug)]
enum JobKind {
    Erase { start: u32, len: u32, done: u32 },
    Delay,
}

#[derive(Clone, Debug)]
struct Job {
    kind: JobKind,
    total_us: u64,
    elapsed_us: u64,
}

#[derive(Clone)]
pub struct SimNor {
    cfg: SimConfig,
    mem: Vec<u8>,
    erase_counts: Vec<u32>,
    sr1: u8,
    sr2: u8,
    fsr: u8,
    wel: bool,
    addr4: bool,
    asleep: bool,
    suspended: bool,
    stuck: bool,
    powered: bool,
    job: Option<Job>,
    steps: u64,
    write_cmds: u64,
    pub faults: Faults,
    stats: Stats,
    rng: Rng,
    erase_steps: Vec<u64>,
}

impl SimNor {
    pub fn new(cfg: SimConfig) -> Self {
        assert!(cfg.size.is_power_of_two() && cfg.page.is_power_of_two() && !cfg.erase.is_empty());
        let unit = cfg.erase[0].0;
        assert!(cfg.size % unit == 0 && unit % cfg.page == 0);
        let n = (cfg.size / unit) as usize;
        SimNor {
            mem: vec![0xFF; cfg.size as usize],
            erase_counts: vec![0; n],
            sr1: 0,
            sr2: 0,
            fsr: 0x80,
            wel: false,
            addr4: false,
            asleep: false,
            suspended: false,
            stuck: false,
            powered: true,
            job: None,
            steps: 0,
            write_cmds: 0,
            faults: Faults::default(),
            stats: Stats::default(),
            rng: Rng::new(1),
            erase_steps: Vec::new(),
            cfg,
        }
    }

    pub fn config(&self) -> &SimConfig {
        &self.cfg
    }
    pub fn mem(&self) -> &[u8] {
        &self.mem
    }
    pub fn mem_mut(&mut self) -> &mut [u8] {
        &mut self.mem
    }
    pub fn stats(&self) -> &Stats {
        &self.stats
    }
    /// Step indices of erase slices (needs `faults.log_erase_steps`).
    pub fn erase_step_log(&self) -> &[u64] {
        &self.erase_steps
    }
    pub fn steps_done(&self) -> u64 {
        self.steps
    }
    pub fn write_cmds(&self) -> u64 {
        self.write_cmds
    }
    pub fn erase_count(&self, unit: u32) -> u32 {
        self.erase_counts[unit as usize]
    }
    pub fn erase_counts(&self) -> &[u32] {
        &self.erase_counts
    }
    pub fn unit(&self) -> u32 {
        self.cfg.erase[0].0
    }
    pub fn is_powered(&self) -> bool {
        self.powered
    }
    pub fn is_busy(&self) -> bool {
        self.stuck || (self.job.is_some() && !self.suspended)
    }
    pub fn set_stuck_busy(&mut self, on: bool) {
        self.stuck = on;
    }
    pub fn four_byte_mode(&self) -> bool {
        self.addr4
    }

    /// Restore power after a cut: volatile state (WEL, busy job, 4-byte mode, suspend, sleep) is lost, the array and the
    /// non-volatile status bits stay.  Clears the injected cut.
    pub fn power_on(&mut self) {
        self.powered = true;
        self.wel = false;
        self.addr4 = false;
        self.asleep = false;
        self.suspended = false;
        self.job = None;
        self.stuck = false;
        self.faults.cut_at = None;
        self.fsr = 0x80;
    }

    /// Flip one bit directly in the array (bit rot).
    pub fn flip_bit(&mut self, addr: u32, bit: u8) {
        if let Some(b) = self.mem.get_mut(addr as usize) {
            *b ^= 1 << (bit & 7);
        }
    }
    /// Flip `n` random bits anywhere in `lo..hi`.
    pub fn flip_random(&mut self, lo: u32, hi: u32, n: u32) {
        for _ in 0..n {
            let a = lo + self.rng.below((hi - lo) as u64) as u32;
            let b = self.rng.below(8) as u8;
            self.flip_bit(a, b);
        }
    }

    fn step_ctl(&mut self) -> Result<bool> {
        // returns Ok(true) if THIS step is the interrupted one
        if !self.powered {
            return Err(Error::PowerLoss);
        }
        if self.faults.cut_at == Some(self.steps) {
            self.powered = false;
            return Ok(true);
        }
        self.steps += 1;
        Ok(false)
    }

    fn rnd_mask(&mut self) -> u8 {
        self.rng.byte()
    }

    fn check_cmd_ok(&self) -> Result<()> {
        if !self.powered {
            return Err(Error::PowerLoss);
        }
        Ok(())
    }

    // ---- array operations --------------------------------------------------------------------------------------

    /// Apply a page program: `data` of at most one page worth of meaningful bytes, wrapping inside the page.
    fn page_program(&mut self, addr: u32, data: &[u8]) -> Result<()> {
        self.check_cmd_ok()?;
        let page = self.cfg.page as usize;
        if data.is_empty() {
            return Ok(());
        }
        // datasheet: more than a page of data -> only the last `page` bytes survive; bytes wrap inside the page
        let base = addr as usize / page * page;
        let off0 = addr as usize % page;
        let mut buf = vec![0xFFu8; page];
        let mut touched = vec![false; page];
        for (i, &b) in data.iter().enumerate() {
            let p = (off0 + i) % page;
            buf[p] = b;
            touched[p] = true;
        }
        self.write_cmds += 1;
        self.stats.program_ops += 1;
        if self.faults.stuck_busy_at_op == Some(self.write_cmds) {
            self.stuck = true;
        }
        let failing = self.faults.fail_program == Some(self.stats.program_ops);
        let protected = self.is_protected(base as u32, self.cfg.page);
        if protected {
            self.fsr |= 0x02;
            self.wel = false;
            return Ok(());
        }
        let nt = touched.iter().filter(|&&t| t).count();
        let mut done = 0usize;
        for p in 0..page {
            if !touched[p] {
                continue;
            }
            if failing {
                if self.faults.fail_mode == FailMode::NoChange || done >= nt / 2 {
                    done += 1;
                    continue;
                }
            }
            let cut = self.step_ctl()?;
            let a = base + p;
            if cut {
                if self.faults.torn == Torn::Random {
                    let m = self.rnd_mask();
                    self.mem[a] &= buf[p] | m;
                }
                return Err(Error::PowerLoss);
            }
            self.mem[a] &= buf[p];
            self.stats.bytes_programmed += 1;
            done += 1;
        }
        if failing {
            self.fsr |= 0x10;
        }
        self.wel = false;
        self.start_delay(self.cfg.timings.page_us);
        Ok(())
    }

    fn start_delay(&mut self, us: u64) {
        self.job = Some(Job { kind: JobKind::Delay, total_us: us, elapsed_us: 0 });
    }

    fn erase_time(&self, size: u32) -> u64 {
        let t = &self.cfg.timings.erase_us;
        t.iter().find(|(s, _)| *s == size).or(t.last()).map(|x| x.1).unwrap_or(45_000)
    }

    fn start_erase(&mut self, start: u32, len: u32, chip: bool) -> Result<()> {
        self.check_cmd_ok()?;
        self.write_cmds += 1;
        self.stats.erase_ops += 1;
        if chip {
            self.stats.chip_erases += 1;
        } else {
            self.stats.sector_erases += 1;
        }
        if self.faults.stuck_busy_at_op == Some(self.write_cmds) {
            self.stuck = true;
        }
        if self.is_protected(start, len) {
            self.fsr |= 0x02;
            self.wel = false;
            return Ok(());
        }
        let u = self.cfg.erase[0].0;
        for i in start / u..(start + len) / u {
            self.erase_counts[i as usize] = self.erase_counts[i as usize].wrapping_add(1);
        }
        let total = if chip { self.cfg.timings.chip_erase_us } else { self.erase_time(len) };
        if self.faults.fail_erase == Some(self.stats.erase_ops) {
            // failed erase: never runs the job; leaves the array per fail_mode
            if self.faults.fail_mode == FailMode::Partial {
                let half = (len / 2) as usize;
                for b in &mut self.mem[start as usize..start as usize + half] {
                    *b = 0xFF;
                }
            }
            self.fsr |= 0x20;
            self.wel = false;
            self.start_delay(total);
            return Ok(());
        }
        self.wel = false;
        self.job = Some(Job { kind: JobKind::Erase { start, len, done: 0 }, total_us: total.max(1), elapsed_us: 0 });
        Ok(())
    }

    /// Advance simulated time by `us`: progresses the running job (applying erase slices as they complete).
    fn advance(&mut self, us: u64) {
        self.stats.elapsed_us += us;
        if !self.powered || self.stuck || self.suspended {
            return;
        }
        let Some(mut job) = self.job.take() else { return };
        self.stats.busy_us += us.min(job.total_us - job.elapsed_us.min(job.total_us));
        job.elapsed_us = (job.elapsed_us + us).min(job.total_us);
        match &mut job.kind {
            JobKind::Delay => {
                if job.elapsed_us >= job.total_us {
                    return;
                }
            }
            JobKind::Erase { start, len, done } => {
                let target = if job.elapsed_us >= job.total_us { ERASE_SLICES } else { (job.elapsed_us * ERASE_SLICES as u64 / job.total_us) as u32 };
                let slice = (*len / ERASE_SLICES).max(1);
                while *done < target {
                    let at = self.steps;
                    match self.step_ctl() {
                        Ok(false) => {
                            if self.faults.log_erase_steps {
                                self.erase_steps.push(at);
                            }
                        }
                        Ok(true) => {
                            if self.faults.torn == Torn::Random {
                                let s = (*start + *done * slice) as usize;
                                let e = (s + slice as usize).min(self.mem.len());
                                for i in s..e {
                                    let m = self.rng.byte();
                                    self.mem[i] |= m;
                                }
                            }
                            return; // powered off, job dies
                        }
                        Err(_) => return,
                    }
                    let s = (*start + *done * slice) as usize;
                    let e = if *done + 1 == ERASE_SLICES { (*start + *len) as usize } else { s + slice as usize };
                    for b in &mut self.mem[s..e] {
                        *b = 0xFF;
                    }
                    *done += 1;
                    self.stats.erase_slices += 1;
                }
                if *done >= ERASE_SLICES {
                    return;
                }
            }
        }
        self.job = Some(job);
    }

    fn is_protected(&self, start: u32, len: u32) -> bool {
        match self.cfg.protect.range(self.sr1, self.cfg.size) {
            Some((s, e)) => start < e && start + len > s,
            None => false,
        }
    }

    fn disturb_after_read(&mut self, addr: u32) {
        if let Some(n) = self.faults.read_disturb_every {
            if n > 0 && self.stats.reads % n == 0 {
                let page = self.cfg.page;
                let np = (addr / page + 1) % (self.cfg.size / page);
                let a = np * page + self.rng.below(page as u64) as u32;
                let b = self.rng.below(8) as u8;
                self.mem[a as usize] &= !(1 << b);
                self.stats.disturbs += 1;
            }
        }
    }

    // ---- direct NorFlash view ----------------------------------------------------------------------------------

    fn direct_wait(&mut self) -> Result<()> {
        // run the pending job to completion
        if self.stuck {
            self.advance(1_000_000);
            return Err(Error::Timeout);
        }
        if let Some(j) = &self.job {
            let left = j.total_us - j.elapsed_us;
            self.advance(left);
            if !self.powered {
                return Err(Error::PowerLoss);
            }
        }
        Ok(())
    }

    // ---- SPI -------------------------------------------------------------------------------------------------

    fn busy_bits(&self) -> u8 {
        let mut s = self.sr1 & 0xFC;
        if self.wel {
            s |= 0x02;
        }
        if self.is_busy() {
            s |= 0x01;
        }
        s
    }

    fn addr_ok(&self, a: Option<Addr>) -> Result<u32> {
        let a = a.ok_or(Error::Bus)?;
        let want = if self.addr4 { 4 } else { 3 };
        if a.bytes != want {
            return Err(Error::Bus);
        }
        if a.bytes == 3 && a.value >= 1 << 24 {
            return Err(Error::Bus);
        }
        Ok(a.value % self.cfg.size)
    }

    fn do_read(&mut self, op: &mut Op<'_>, dummy: u8, al: u8, dl: u8, need_qe: bool) -> Result<()> {
        if op.dummy_clocks != dummy || op.addr_lines != al || op.data_lines != dl {
            return Err(Error::Bus);
        }
        if need_qe && !self.qe_set() {
            return Err(Error::Bus);
        }
        let addr = self.addr_ok(op.addr)?;
        let Data::In(buf) = &mut op.data else { return Err(Error::Bus) };
        if self.is_busy() {
            self.stats.ignored += 1;
            return Err(Error::Bus);
        }
        let len = buf.len();
        if self.suspended {
            if let Some(Job { kind: JobKind::Erase { start, len: elen, .. }, .. }) = &self.job {
                if (addr as usize) < (*start + *elen) as usize && addr as usize + len > *start as usize {
                    return Err(Error::Bus);
                }
            }
        }
        self.stats.reads += 1;
        self.stats.bytes_read += len as u64;
        for (i, b) in buf.iter_mut().enumerate() {
            *b = self.mem[(addr as usize + i) % self.mem.len()];
        }
        self.disturb_after_read(addr);
        Ok(())
    }

    fn qe_set(&self) -> bool {
        match self.cfg.qe {
            Qe::None => true,
            Qe::Sr1Bit6 => self.sr1 & 0x40 != 0,
            Qe::Sr2Bit1Wrsr | Qe::Sr2Bit1Cmd31 => self.sr2 & 0x02 != 0,
            Qe::Unsupported => false,
        }
    }

    fn sfdp_bytes(&self) -> Vec<u8> {
        match &self.cfg.sfdp {
            SfdpMode::None => Vec::new(),
            SfdpMode::Raw(v) => v.clone(),
            SfdpMode::Auto => build_sfdp(&self.cfg),
        }
    }
}

impl SpiBus for SimNor {
    fn delay_us(&mut self, us: u32) {
        self.advance(us as u64);
    }

    fn exec(&mut self, mut op: Op<'_>) -> Result<()> {
        self.check_cmd_ok()?;
        let c = op.opcode;
        if self.asleep {
            if c == 0xAB && self.cfg.deep_pd {
                self.asleep = false;
                return Ok(());
            }
            self.stats.ignored += 1;
            return Err(Error::Bus);
        }
        // commands allowed while busy
        let busy = self.is_busy();
        let allowed_busy = matches!(c, 0x05 | 0x35 | 0x70 | 0x75 | 0x7A | 0x50 | 0x9F);
        if busy && !allowed_busy {
            // a real chip silently ignores commands while busy; reads would return garbage: flag those as bus errors
            self.stats.ignored += 1;
            return if matches!(c, 0x03 | 0x0B | 0x3B | 0xBB | 0x6B | 0xEB | 0x5A) { Err(Error::Bus) } else { Ok(()) };
        }
        match c {
            0x9F => {
                let Data::In(b) = &mut op.data else { return Err(Error::Bus) };
                for (i, x) in b.iter_mut().enumerate() {
                    *x = *self.cfg.jedec.get(i).unwrap_or(&0);
                }
                Ok(())
            }
            0x05 | 0x35 | 0x70 => {
                let Data::In(b) = &mut op.data else { return Err(Error::Bus) };
                let v = match c {
                    0x05 => self.busy_bits(),
                    0x35 => {
                        let mut v = self.sr2;
                        if self.suspended {
                            v |= 0x80;
                        }
                        v
                    }
                    _ => {
                        if !self.cfg.flag_status {
                            return Err(Error::Bus);
                        }
                        self.fsr | if self.is_busy() { 0 } else { 0x80 }
                    }
                };
                for x in b.iter_mut() {
                    *x = v;
                }
                Ok(())
            }
            0x50 => {
                self.fsr = 0x80;
                Ok(())
            }
            0x06 => {
                self.wel = true;
                Ok(())
            }
            0x04 => {
                self.wel = false;
                Ok(())
            }
            0x01 | 0x31 => {
                let Data::Out(d) = &op.data else { return Err(Error::Bus) };
                if !self.wel {
                    self.stats.ignored += 1;
                    return Ok(());
                }
                self.wel = false;
                self.stats.wrsr_ops += 1;
                self.write_cmds += 1;
                if self.faults.stuck_busy_at_op == Some(self.write_cmds) {
                    self.stuck = true;
                }
                if c == 0x31 {
                    if d.len() != 1 {
                        return Err(Error::Bus);
                    }
                    self.sr2 = d[0] & 0x7E;
                } else {
                    match d.len() {
                        1 => {
                            self.sr1 = d[0] & 0xFC;
                            if self.cfg.wrsr1_clears_sr2 {
                                self.sr2 = 0;
                            }
                        }
                        2 => {
                            self.sr1 = d[0] & 0xFC;
                            self.sr2 = d[1] & 0x7E;
                        }
                        _ => return Err(Error::Bus),
                    }
                }
                self.start_delay(self.cfg.timings.wrsr_us);
                Ok(())
            }
            0x03 => self.do_read(&mut op, 0, 1, 1, false),
            0x0B => self.do_read(&mut op, 8, 1, 1, false),
            0x3B => self.do_read(&mut op, self.cfg.dummy_3b, 1, 2, false),
            0xBB => self.do_read(&mut op, self.cfg.dummy_bb, 2, 2, false),
            0x6B => self.do_read(&mut op, self.cfg.dummy_6b, 1, 4, true),
            0xEB => self.do_read(&mut op, self.cfg.dummy_eb, 4, 4, true),
            0x5A => {
                let a = op.addr.ok_or(Error::Bus)?;
                if a.bytes != 3 || op.dummy_clocks != 8 {
                    return Err(Error::Bus);
                }
                let Data::In(b) = &mut op.data else { return Err(Error::Bus) };
                let t = self.sfdp_bytes();
                for (i, x) in b.iter_mut().enumerate() {
                    *x = t.get(a.value as usize + i).copied().unwrap_or(0xFF);
                }
                Ok(())
            }
            0x02 | 0x32 => {
                if c == 0x32 && !self.qe_set() {
                    return Err(Error::Bus);
                }
                if !self.wel {
                    self.stats.ignored += 1;
                    return Ok(());
                }
                let addr = self.addr_ok(op.addr)?;
                let Data::Out(d) = &op.data else { return Err(Error::Bus) };
                let d = d.to_vec();
                self.page_program(addr, &d)
            }
            0x60 | 0xC7 => {
                if !self.wel {
                    self.stats.ignored += 1;
                    return Ok(());
                }
                let s = self.cfg.size;
                self.start_erase(0, s, true)
            }
            0xB7 => {
                self.addr4 = true;
                Ok(())
            }
            0xE9 => {
                self.addr4 = false;
                Ok(())
            }
            0xB9 if self.cfg.deep_pd => {
                self.asleep = true;
                Ok(())
            }
            0xAB => Ok(()),
            0x75 if self.cfg.suspend => {
                if matches!(self.job, Some(Job { kind: JobKind::Erase { .. }, .. })) && !self.suspended {
                    self.suspended = true;
                    self.stats.suspends += 1;
                }
                Ok(())
            }
            0x7A if self.cfg.suspend => {
                self.suspended = false;
                Ok(())
            }
            _ => {
                if let Some(&(size, _)) = self.cfg.erase.iter().find(|(_, o)| *o == c) {
                    if !self.wel {
                        self.stats.ignored += 1;
                        return Ok(());
                    }
                    let a = self.addr_ok(op.addr)?;
                    let start = a / size * size;
                    return self.start_erase(start, size, false);
                }
                Err(Error::Bus)
            }
        }
    }
}

impl NorFlash for SimNor {
    fn capacity(&self) -> u32 {
        self.cfg.size
    }
    fn erase_size(&self) -> u32 {
        self.cfg.erase[0].0
    }
    fn read(&mut self, addr: u32, buf: &mut [u8]) -> Result<()> {
        self.check_cmd_ok()?;
        check_range(addr, buf.len(), self.cfg.size)?;
        self.stats.reads += 1;
        self.stats.bytes_read += buf.len() as u64;
        buf.copy_from_slice(&self.mem[addr as usize..addr as usize + buf.len()]);
        self.disturb_after_read(addr);
        Ok(())
    }
    fn program(&mut self, addr: u32, data: &[u8]) -> Result<()> {
        self.check_cmd_ok()?;
        check_range(addr, data.len(), self.cfg.size)?;
        let page = self.cfg.page;
        let mut a = addr;
        let mut rest = data;
        while !rest.is_empty() {
            if self.stuck {
                return self.direct_wait();
            }
            let n = ((page - a % page) as usize).min(rest.len());
            let (c, t) = rest.split_at(n);
            let before = self.fsr;
            self.fsr &= !0x12;
            let prot = self.is_protected(a / page * page, page);
            self.page_program(a, c)?;
            self.direct_wait()?;
            let f = self.fsr;
            self.fsr = before;
            if prot {
                return Err(Error::WriteProtected);
            }
            if f & 0x10 != 0 && self.cfg.report_failures {
                return Err(Error::ProgramFail);
            }
            a += n as u32;
            rest = t;
        }
        Ok(())
    }
    fn erase(&mut self, addr: u32, len: u32) -> Result<()> {
        self.check_cmd_ok()?;
        let u = self.unit();
        check_range(addr, len as usize, self.cfg.size)?;
        if addr % u != 0 || len % u != 0 {
            return Err(Error::Unaligned);
        }
        let mut a = addr;
        while a < addr + len {
            if self.stuck {
                return self.direct_wait();
            }
            let prot = self.is_protected(a, u);
            let before = self.fsr;
            self.fsr &= !0x22;
            self.start_erase(a, u, false)?;
            self.direct_wait()?;
            let f = self.fsr;
            self.fsr = before;
            if prot {
                return Err(Error::WriteProtected);
            }
            if f & 0x20 != 0 && self.cfg.report_failures {
                return Err(Error::EraseFail);
            }
            a += u;
        }
        Ok(())
    }
}

/// Build a JESD216 SFDP image (header + one Basic Flash Parameter table of 16 DWORDs) from a configuration.
pub fn build_sfdp(c: &SimConfig) -> Vec<u8> {
    let mut d = [0u32; 16];
    let has = |sz: u32| c.erase.iter().find(|(s, _)| *s == sz).map(|x| x.1);
    d[0] = 0xFF00_0000; // placeholder bits set below
    d[0] = 0;
    if let Some(op) = has(4096) {
        d[0] |= 1 | (op as u32) << 8;
    } else {
        d[0] |= 3 | 0xFF << 8;
    }
    d[0] |= 1 << 2; // write granularity >= 64 B
    let rd = |op: u8| -> bool { matches!(op, 0x3B | 0xBB | 0x6B | 0xEB) };
    let _ = rd;
    d[0] |= 1 << 16 | 1 << 20 | 1 << 21 | 1 << 22;
    d[0] |= if c.size > 1 << 24 { 1 } else { 0 } << 17;
    d[1] = if (c.size as u64) * 8 - 1 < 1 << 31 { (c.size as u64 * 8 - 1) as u32 } else { 0x8000_0000 | (c.size as u64 * 8).trailing_zeros() };
    // 1-4-4: mode 2 clocks + dummy; 1-1-4
    let split = |total: u8, mode: u8| -> (u32, u32) { (total.saturating_sub(mode) as u32, mode as u32) };
    let (dm, mm) = split(c.dummy_eb, 2);
    let (dm2, mm2) = split(c.dummy_6b, 0);
    d[2] = dm | mm << 5 | 0xEB << 8 | dm2 << 16 | mm2 << 21 | 0x6B << 24;
    let (dm3, mm3) = split(c.dummy_3b, 0);
    let (dm4, mm4) = split(c.dummy_bb, 4.min(c.dummy_bb));
    d[3] = dm3 | mm3 << 5 | 0x3B << 8 | dm4 << 16 | mm4 << 21 | 0xBB << 24;
    d[4] = 0;
    let mut e = [0u32; 4];
    for (i, (sz, op)) in c.erase.iter().take(4).enumerate() {
        e[i] = sz.trailing_zeros() | (*op as u32) << 8;
    }
    d[7] = e[0] | e[1] << 16;
    d[8] = e[2] | e[3] << 16;
    // erase typical times: type1 unit 16 ms count 3 (48 ms), type2 unit 128 ms count 1, type3 128 ms count 1
    let tm = |cnt_m1: u32, unit: u32| cnt_m1 | unit << 5;
    d[9] = (tm(2, 1) << 4) | (tm(0, 2) << 11) | (tm(0, 2) << 18) | (tm(0, 2) << 25);
    let pn = c.page.trailing_zeros();
    d[10] = pn << 4 | 1 << 13 | 10 << 8 | 4 << 24 | 2 << 29;
    d[11] = if c.suspend { 0 } else { 1 << 31 };
    d[12] = if c.suspend { 0x7A | 0x75 << 8 | 0x7A << 16 | 0x75 << 24 } else { 0 };
    d[13] = if c.deep_pd { 0xB9 << 23 | 0xAB << 15 | 1 << 13 | 29 << 8 | 1 << 2 } else { 1 << 31 };
    if c.flag_status {
        d[13] |= 1 << 3;
    }
    let qer = match c.qe {
        Qe::None => 0,
        Qe::Sr2Bit1Wrsr => 1,
        Qe::Sr1Bit6 => 2,
        Qe::Sr2Bit1Cmd31 => 4,
        Qe::Unsupported => 3,
    };
    d[14] = qer << 20;
    d[15] = 2 << 24 | 1 << 14 | 1 << 15; // WREN+B7 to enter, E9 / WREN+E9 to exit
    let mut out = Vec::new();
    out.extend_from_slice(b"SFDP");
    out.extend_from_slice(&[6, 1, 0, 0xFF]);
    out.extend_from_slice(&[0x00, 6, 1, 16, 0x10, 0x00, 0x00, 0xFF]);
    for w in d {
        out.extend_from_slice(&w.to_le_bytes());
    }
    out
}
