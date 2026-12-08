// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! SPI NOR flash driver over a small [`SpiBus`] trait.  JEDEC ID, SFDP (basic parameter table), read-opcode
//! selection (slow/fast/dual/quad), page-split programming, erase planning over 4K/32K/64K/chip, status polling with
//! timeouts, block-protect handling, 4-byte addressing, erase suspend/resume and deep power-down.  A fallback table of
//! known chips is used only when SFDP is absent.  `no_std`, no `alloc`, no unsafe, no dependencies.
//!
//! Every address and length is checked against the device before a command is issued; erase/program into a range
//! protected by the BP bits or by [`SpiNor::sw_protect`] fails with `WriteProtected` without touching the chip.
//! Hardware-independent: the platform supplies the [`SpiBus`].
#![no_std]
#![forbid(unsafe_code)]

pub mod bus;
pub mod chips;
pub mod params;
pub mod sfdp;

pub use bus::{Addr, Data, Op, SpiBus};
pub use nor_core::{Error, NorFlash, Result};
pub use params::*;

use nor_core::check_range;

pub const OP_WREN: u8 = 0x06;
pub const OP_WRDI: u8 = 0x04;
pub const OP_RDSR1: u8 = 0x05;
pub const OP_RDSR2: u8 = 0x35;
pub const OP_WRSR1: u8 = 0x01;
pub const OP_WRSR2: u8 = 0x31;
pub const OP_RDID: u8 = 0x9F;
pub const OP_SFDP: u8 = 0x5A;
pub const OP_READ: u8 = 0x03;
pub const OP_FAST: u8 = 0x0B;
pub const OP_PP: u8 = 0x02;
pub const OP_QPP: u8 = 0x32;
pub const OP_CHIP_ERASE: u8 = 0xC7;
pub const OP_ENTER4: u8 = 0xB7;
pub const OP_EXIT4: u8 = 0xE9;
pub const OP_RDFSR: u8 = 0x70;
pub const OP_CLRFSR: u8 = 0x50;

pub const SR_WIP: u8 = 0x01;
pub const SR_WEL: u8 = 0x02;

#[derive(Clone, Copy, Debug)]
pub struct Options {
    /// Read back after program and erase (program: no bit that should be 0 may still be 1; erase: all 0xFF).
    pub verify: bool,
    /// Fastest read flavour allowed.  Quad flavours enable the QE bit on `probe`.
    pub max_read: ReadKind,
    /// Use 0x32 quad page program when the chip is quad-capable and QE is set.
    pub quad_program: bool,
    /// Accept a chip that is neither in SFDP nor in the table, with 3-byte generic parameters and capacity from the
    /// JEDEC capacity code.
    pub allow_unknown: bool,
    /// Read the status register after WREN and fail when WEL did not set.
    pub check_wel: bool,
    /// Allow whole-chip erase to be used when an erase covers the full device.
    pub allow_chip_erase: bool,
}

impl Default for Options {
    fn default() -> Self {
        Options { verify: true, max_read: ReadKind::Fast, quad_program: false, allow_unknown: false, check_wel: true, allow_chip_erase: true }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JedecId {
    pub mfr: u8,
    pub typ: u8,
    pub cap: u8,
}

#[derive(Clone, Copy)]
struct Pending {
    start: u32,
    len: u32,
    max_us: u64,
    waited_us: u64,
}

pub struct SpiNor<B: SpiBus> {
    bus: B,
    pub id: JedecId,
    pub params: Params,
    opts: Options,
    addr_bytes: u8,
    read_kind: ReadKind,
    quad_on: bool,
    asleep: bool,
    sw_prot: [Option<(u32, u32)>; 4],
    pending: Option<Pending>,
    suspended: bool,
}

const MAX_READ_CHUNK: usize = 4096;

impl<B: SpiBus> SpiNor<B> {
    /// Identify the chip, parse SFDP (falling back to the table), enter 4-byte mode when the chip needs it and enable
    /// quad mode when `opts.max_read` asks for it.
    pub fn probe(bus: B, opts: Options) -> Result<Self> {
        let mut s = SpiNor {
            bus,
            id: JedecId { mfr: 0, typ: 0, cap: 0 },
            params: chips::params_for(None, 1 << 12, Source::Generic),
            opts,
            addr_bytes: 3,
            read_kind: ReadKind::Slow,
            quad_on: false,
            asleep: false,
            sw_prot: [None; 4],
            pending: None,
            suspended: false,
        };
        let mut idb = [0u8; 3];
        s.read_reg(OP_RDID, &mut idb)?;
        s.id = JedecId { mfr: idb[0], typ: idb[1], cap: idb[2] };
        if idb.iter().all(|&b| b == 0) || idb.iter().all(|&b| b == 0xFF) || idb[0] == 0 || idb[0] == 0xFF {
            return Err(Error::NoDevice);
        }
        let sfdp = s.read_sfdp_params();
        let mut p = match sfdp {
            Ok(mut p) => {
                // vendor details SFDP does not carry
                if let Some(c) = chips::lookup(s.id.mfr, s.id.typ, s.id.cap) {
                    let t = chips::params_for(Some(c), p.capacity, Source::Table);
                    p.protect = t.protect;
                    p.flag_status = p.flag_status || t.flag_status;
                } else if s.id.mfr == 0xC2 {
                    p.protect = ProtectModel::MACRONIX;
                }
                p
            }
            Err(_) => {
                if let Some(c) = chips::lookup(s.id.mfr, s.id.typ, s.id.cap) {
                    let cap = chips::capacity_from_code(c.cap).ok_or(Error::NoDevice)?;
                    chips::params_for(Some(c), cap, Source::Table)
                } else if opts.allow_unknown {
                    let cap = chips::capacity_from_code(s.id.cap).ok_or(Error::NoDevice)?;
                    chips::params_for(None, cap, Source::Generic)
                } else {
                    return Err(Error::NoDevice);
                }
            }
        };
        p.quad_program = p.quad_program && opts.quad_program;
        s.params = p;
        s.enter_4byte_if_needed()?;
        s.select_read(opts.max_read)?;
        Ok(s)
    }

    /// Give the bus back, leaving the chip in 3-byte mode (ROM bootloaders expect that after a soft reset).
    pub fn release(mut self) -> B {
        let _ = self.leave_4byte();
        self.bus
    }
    pub fn bus(&mut self) -> &mut B {
        &mut self.bus
    }
    pub fn read_kind(&self) -> ReadKind {
        self.read_kind
    }
    pub fn addr_bytes(&self) -> u8 {
        self.addr_bytes
    }

    // ---- low level -------------------------------------------------------------------------------------------

    fn read_reg(&mut self, opcode: u8, buf: &mut [u8]) -> Result<()> {
        let mut op = Op::cmd(opcode);
        op.data = Data::In(buf);
        self.bus.exec(op)
    }
    fn write_reg(&mut self, opcode: u8, data: &[u8]) -> Result<()> {
        let mut op = Op::cmd(opcode);
        op.data = Data::Out(data);
        self.bus.exec(op)
    }
    pub fn sr1(&mut self) -> Result<u8> {
        let mut b = [0u8];
        self.read_reg(OP_RDSR1, &mut b)?;
        Ok(b[0])
    }
    pub fn sr2(&mut self) -> Result<u8> {
        let mut b = [0u8];
        self.read_reg(OP_RDSR2, &mut b)?;
        Ok(b[0])
    }
    fn wren(&mut self) -> Result<()> {
        self.bus.exec(Op::cmd(OP_WREN))?;
        if self.opts.check_wel {
            let sr = self.sr1()?;
            if sr & SR_WEL == 0 {
                // WREN is ignored while busy: report that as a timeout, anything else as a bus fault
                return Err(if sr & SR_WIP != 0 { Error::Timeout } else { Error::Bus });
            }
        }
        Ok(())
    }
    fn addr(&self, a: u32) -> Option<Addr> {
        Some(Addr { value: a, bytes: self.addr_bytes })
    }

    fn read_sfdp_params(&mut self) -> Result<Params> {
        let bus = &mut self.bus;
        sfdp::parse(|addr, buf| {
            let mut op = Op::cmd(OP_SFDP);
            op.addr = Some(Addr { value: addr, bytes: 3 });
            op.dummy_clocks = 8;
            op.data = Data::In(buf);
            bus.exec(op)
        })
    }

    /// Wait until the chip is no longer busy; `Timeout` after `timeout_us` of accumulated polling delay.
    pub fn wait_ready(&mut self, timeout_us: u64) -> Result<()> {
        let mut waited = 0u64;
        let mut step = 5u32;
        loop {
            if self.sr1()? & SR_WIP == 0 {
                return Ok(());
            }
            if waited >= timeout_us {
                return Err(Error::Timeout);
            }
            self.bus.delay_us(step);
            waited += step as u64;
            step = (step * 2).min(5000);
        }
    }

    fn check_fsr(&mut self, erase: bool) -> Result<()> {
        if !self.params.flag_status {
            return Ok(());
        }
        let mut b = [0u8];
        self.read_reg(OP_RDFSR, &mut b)?;
        let f = b[0];
        self.bus.exec(Op::cmd(OP_CLRFSR))?;
        if f & 0x02 != 0 {
            return Err(Error::WriteProtected);
        }
        if erase && f & 0x20 != 0 {
            return Err(Error::EraseFail);
        }
        if !erase && f & 0x10 != 0 {
            return Err(Error::ProgramFail);
        }
        Ok(())
    }

    // ---- addressing mode ---------------------------------------------------------------------------------------

    fn enter_4byte_if_needed(&mut self) -> Result<()> {
        if !self.params.needs_4byte() {
            self.addr_bytes = 3;
            return Ok(());
        }
        match self.params.enter4 {
            Enter4::Always => {}
            Enter4::B7 => self.bus.exec(Op::cmd(OP_ENTER4))?,
            Enter4::WrenB7 => {
                self.wren()?;
                self.bus.exec(Op::cmd(OP_ENTER4))?;
            }
            Enter4::None => return Err(Error::Unsupported),
        }
        self.addr_bytes = 4;
        Ok(())
    }

    fn leave_4byte(&mut self) -> Result<()> {
        if self.addr_bytes == 4 && self.params.exit4 && self.params.enter4 != Enter4::Always {
            if self.params.exit4_wren {
                self.wren()?;
            }
            self.bus.exec(Op::cmd(OP_EXIT4))?;
            self.addr_bytes = 3;
        }
        Ok(())
    }

    // ---- quad enable and read selection --------------------------------------------------------------------------

    /// Set the QE bit (idempotent, verified by read-back).
    pub fn enable_quad(&mut self) -> Result<()> {
        if self.quad_on {
            return Ok(());
        }
        match self.params.qe {
            Qe::None => {}
            Qe::Unsupported => return Err(Error::Unsupported),
            Qe::Sr1Bit6 => {
                let sr = self.sr1()?;
                if sr & 0x40 == 0 {
                    self.wren()?;
                    self.write_reg(OP_WRSR1, &[sr | 0x40])?;
                    self.wait_ready(self.params.page_prog_max_us.max(100_000))?;
                }
                if self.sr1()? & 0x40 == 0 {
                    return Err(Error::Unsupported);
                }
            }
            Qe::Sr2Bit1Wrsr | Qe::Sr2Bit1Cmd31 => {
                let sr1 = self.sr1()?;
                let sr2 = self.sr2()?;
                if sr2 & 0x02 == 0 {
                    self.wren()?;
                    if self.params.qe == Qe::Sr2Bit1Cmd31 {
                        self.write_reg(OP_WRSR2, &[sr2 | 0x02])?;
                    } else {
                        self.write_reg(OP_WRSR1, &[sr1, sr2 | 0x02])?;
                    }
                    self.wait_ready(self.params.page_prog_max_us.max(100_000))?;
                }
                if self.sr2()? & 0x02 == 0 {
                    return Err(Error::Unsupported);
                }
            }
        }
        self.quad_on = true;
        Ok(())
    }

    fn cmd_for(&self, k: ReadKind) -> Option<ReadCmd> {
        match k {
            ReadKind::Slow => Some(ReadCmd { opcode: OP_READ, dummy_clocks: 0, addr_lines: 1, data_lines: 1 }),
            ReadKind::Fast => Some(ReadCmd { opcode: OP_FAST, dummy_clocks: 8, addr_lines: 1, data_lines: 1 }),
            ReadKind::Dual112 => self.params.dual112,
            ReadKind::Dual122 => self.params.dual122,
            ReadKind::Quad114 => self.params.quad114,
            ReadKind::Quad144 => self.params.quad144,
        }
    }

    /// Choose the fastest supported read flavour not faster than `max`; enables quad mode when a quad flavour is
    /// wanted (falls back to dual/fast when the chip cannot).
    pub fn select_read(&mut self, max: ReadKind) -> Result<ReadKind> {
        let order = [ReadKind::Quad144, ReadKind::Quad114, ReadKind::Dual122, ReadKind::Dual112, ReadKind::Fast, ReadKind::Slow];
        for k in order {
            if k > max || self.cmd_for(k).is_none() {
                continue;
            }
            if k >= ReadKind::Quad114 && self.enable_quad().is_err() {
                continue;
            }
            self.read_kind = k;
            return Ok(k);
        }
        self.read_kind = ReadKind::Slow;
        Ok(ReadKind::Slow)
    }

    // ---- state guards ------------------------------------------------------------------------------------------

    fn guard(&self) -> Result<()> {
        if self.asleep {
            return Err(Error::Asleep);
        }
        Ok(())
    }

    fn guard_idle(&self) -> Result<()> {
        self.guard()?;
        if self.pending.is_some() {
            return Err(Error::Busy);
        }
        Ok(())
    }

    // ---- protection --------------------------------------------------------------------------------------------

    /// Currently protected range from the BP bits, if any.
    pub fn protected_range(&mut self) -> Result<Option<(u32, u32)>> {
        self.guard()?;
        let sr = self.sr1()?;
        Ok(self.params.protect.range(sr, self.params.capacity))
    }

    /// Software protection (in addition to the BP bits): `[start, start+len)` refuses program and erase.
    pub fn sw_protect(&mut self, start: u32, len: u32) -> Result<()> {
        check_range(start, len as usize, self.params.capacity)?;
        for slot in self.sw_prot.iter_mut() {
            if slot.is_none() {
                *slot = Some((start, start + len));
                return Ok(());
            }
        }
        Err(Error::NoSpace)
    }
    pub fn sw_unprotect_all(&mut self) {
        self.sw_prot = [None; 4];
    }

    /// Write the BP bits (and TB if the chip has it) of SR1.  `bp` is the raw BP field value.
    pub fn set_bp(&mut self, bp: u8, top_bottom: bool) -> Result<()> {
        self.guard_idle()?;
        let m = self.params.protect;
        if bp >= 1 << m.bp_bits {
            return Err(Error::InvalidArg);
        }
        let mut sr = self.sr1()? & !(m.bp_mask() | m.tb_mask);
        sr |= bp << 2;
        if top_bottom {
            sr |= m.tb_mask;
        }
        self.write_sr1(sr)
    }

    /// Clear all block-protect bits.
    pub fn unprotect(&mut self) -> Result<()> {
        self.guard_idle()?;
        let m = self.params.protect;
        let sr = self.sr1()?;
        if sr & m.bp_mask() == 0 && sr & m.sec_mask == 0 {
            return Ok(());
        }
        self.write_sr1(sr & !(m.bp_mask() | m.sec_mask))
    }

    fn write_sr1(&mut self, sr: u8) -> Result<()> {
        self.wren()?;
        if self.params.qe == Qe::Sr2Bit1Wrsr {
            // a one-byte WRSR clears SR2 on some chips: write both, preserving QE
            let sr2 = self.sr2()?;
            self.write_reg(OP_WRSR1, &[sr, sr2])?;
        } else {
            self.write_reg(OP_WRSR1, &[sr])?;
        }
        self.wait_ready(100_000)?;
        Ok(())
    }

    fn check_writable(&mut self, addr: u32, len: u32) -> Result<()> {
        if len == 0 {
            return Ok(());
        }
        let end = addr.checked_add(len).ok_or(Error::OutOfBounds)?;
        for (s, e) in self.sw_prot.iter().flatten() {
            if addr < *e && end > *s {
                return Err(Error::WriteProtected);
            }
        }
        let sr = self.sr1()?;
        if let Some((s, e)) = self.params.protect.range(sr, self.params.capacity) {
            if addr < e && end > s {
                return Err(Error::WriteProtected);
            }
        }
        Ok(())
    }

    // ---- read ------------------------------------------------------------------------------------------------

    pub fn read_data(&mut self, addr: u32, buf: &mut [u8]) -> Result<()> {
        self.guard()?;
        check_range(addr, buf.len(), self.params.capacity)?;
        if let Some(p) = self.pending {
            let end = addr + buf.len() as u32;
            if !self.suspended || (addr < p.start + p.len && end > p.start) {
                return Err(Error::Busy);
            }
        }
        let cmd = self.cmd_for(self.read_kind).ok_or(Error::Unsupported)?;
        let mut a = addr;
        for chunk in buf.chunks_mut(MAX_READ_CHUNK) {
            let mut op = Op::cmd(cmd.opcode);
            op.addr = self.addr(a);
            op.dummy_clocks = cmd.dummy_clocks;
            op.addr_lines = cmd.addr_lines;
            op.data_lines = cmd.data_lines;
            let n = chunk.len() as u32;
            op.data = Data::In(chunk);
            self.bus.exec(op)?;
            a += n;
        }
        Ok(())
    }

    // ---- program -----------------------------------------------------------------------------------------------

    /// Program `data` at `addr`, split at page boundaries.  Only clears bits.
    pub fn program_data(&mut self, addr: u32, data: &[u8]) -> Result<()> {
        self.guard_idle()?;
        check_range(addr, data.len(), self.params.capacity)?;
        self.check_writable(addr, data.len() as u32)?;
        let page = self.params.page_size;
        let mut a = addr;
        let mut rest = data;
        while !rest.is_empty() {
            let room = (page - a % page) as usize;
            let n = room.min(rest.len());
            let (chunk, tail) = rest.split_at(n);
            if chunk.iter().any(|&b| b != 0xFF) {
                self.program_page(a, chunk)?;
            }
            a += n as u32;
            rest = tail;
        }
        Ok(())
    }

    fn program_page(&mut self, addr: u32, chunk: &[u8]) -> Result<()> {
        self.wren()?;
        let quad = self.params.quad_program && self.quad_on;
        let mut op = Op::cmd(if quad { OP_QPP } else { OP_PP });
        op.addr = self.addr(addr);
        op.data_lines = if quad { 4 } else { 1 };
        op.data = Data::Out(chunk);
        self.bus.exec(op)?;
        self.wait_ready(self.params.page_prog_max_us)?;
        self.check_fsr(false)?;
        if self.opts.verify {
            self.verify_program(addr, chunk)?;
        }
        Ok(())
    }

    fn verify_program(&mut self, addr: u32, expect: &[u8]) -> Result<()> {
        let mut tmp = [0u8; 64];
        let mut off = 0usize;
        while off < expect.len() {
            let n = (expect.len() - off).min(tmp.len());
            self.read_data(addr + off as u32, &mut tmp[..n])?;
            for i in 0..n {
                if tmp[i] & !expect[off + i] != 0 {
                    return Err(Error::Verify);
                }
            }
            off += n;
        }
        Ok(())
    }

    // ---- erase -------------------------------------------------------------------------------------------------

    fn erase_unit(&self) -> u32 {
        self.params.min_erase().map(|e| e.size).unwrap_or(4096)
    }

    fn pick_erase(&self, addr: u32, remaining: u32) -> Option<EraseType> {
        self.params
            .erase
            .iter()
            .flatten()
            .filter(|e| addr % e.size == 0 && e.size <= remaining)
            .max_by_key(|e| e.size)
            .copied()
    }

    /// Erase `[addr, addr+len)`; both multiples of the smallest erase size.  Uses the largest erase that fits at each
    /// step; a whole-device range uses chip erase when allowed.
    pub fn erase_range(&mut self, addr: u32, len: u32) -> Result<()> {
        self.guard_idle()?;
        check_range(addr, len as usize, self.params.capacity)?;
        let unit = self.erase_unit();
        if addr % unit != 0 || len % unit != 0 {
            return Err(Error::Unaligned);
        }
        self.check_writable(addr, len)?;
        let mut a = addr;
        let mut remaining = len;
        if a == 0 && remaining == self.params.capacity && self.opts.allow_chip_erase {
            self.wren()?;
            self.bus.exec(Op::cmd(OP_CHIP_ERASE))?;
            self.wait_ready(self.params.chip_erase_max_us)?;
            self.check_fsr(true)?;
            if self.opts.verify {
                self.verify_blank(0, self.params.capacity)?;
            }
            return Ok(());
        }
        while remaining > 0 {
            let e = self.pick_erase(a, remaining).ok_or(Error::Unaligned)?;
            self.wren()?;
            let mut op = Op::cmd(e.opcode);
            op.addr = self.addr(a);
            self.bus.exec(op)?;
            self.wait_ready(e.max_us)?;
            self.check_fsr(true)?;
            if self.opts.verify {
                self.verify_blank(a, e.size)?;
            }
            a += e.size;
            remaining -= e.size;
        }
        Ok(())
    }

    fn verify_blank(&mut self, addr: u32, len: u32) -> Result<()> {
        let mut tmp = [0u8; 64];
        let mut off = 0u32;
        while off < len {
            let n = (len - off).min(64) as usize;
            self.read_data(addr + off, &mut tmp[..n])?;
            if tmp[..n].iter().any(|&b| b != 0xFF) {
                return Err(Error::EraseFail);
            }
            off += n as u32;
        }
        Ok(())
    }

    // ---- asynchronous erase with suspend/resume ----------------------------------------------------------------------

    /// Start erasing one minimal erase unit at `addr` without waiting.  Finish with [`Self::erase_poll`].
    pub fn erase_begin(&mut self, addr: u32) -> Result<()> {
        self.guard_idle()?;
        let e = self.params.min_erase().ok_or(Error::Unsupported)?;
        check_range(addr, e.size as usize, self.params.capacity)?;
        if addr % e.size != 0 {
            return Err(Error::Unaligned);
        }
        self.check_writable(addr, e.size)?;
        self.wren()?;
        let mut op = Op::cmd(e.opcode);
        op.addr = self.addr(addr);
        self.bus.exec(op)?;
        self.pending = Some(Pending { start: addr, len: e.size, max_us: e.max_us, waited_us: 0 });
        Ok(())
    }

    /// `Ok(true)` when the pending erase finished (verified), `Ok(false)` while busy or suspended.  Polls once and
    /// sleeps `wait_us` first; `Timeout` once the accumulated wait exceeds the erase's maximum time.
    pub fn erase_poll(&mut self, wait_us: u32) -> Result<bool> {
        self.guard()?;
        let p = self.pending.ok_or(Error::InvalidArg)?;
        if self.suspended {
            return Ok(false);
        }
        self.bus.delay_us(wait_us);
        let waited = p.waited_us + wait_us as u64;
        if self.sr1()? & SR_WIP != 0 {
            if waited >= p.max_us {
                self.pending = None;
                return Err(Error::Timeout);
            }
            self.pending = Some(Pending { waited_us: waited, ..p });
            return Ok(false);
        }
        self.pending = None;
        self.check_fsr(true)?;
        if self.opts.verify {
            self.verify_blank(p.start, p.len)?;
        }
        Ok(true)
    }

    pub fn can_suspend(&self) -> bool {
        self.params.suspend.is_some()
    }
    pub fn is_suspended(&self) -> bool {
        self.suspended
    }

    /// Suspend the pending erase so that reads outside its sector are possible.
    pub fn suspend(&mut self) -> Result<()> {
        self.guard()?;
        let s = self.params.suspend.ok_or(Error::Unsupported)?;
        if self.pending.is_none() || self.suspended {
            return Err(Error::InvalidArg);
        }
        self.bus.exec(Op::cmd(s.erase_suspend))?;
        // the chip needs up to ~20 us to settle; WIP clears when suspended (or when the erase had finished)
        self.wait_ready(1_000)?;
        self.suspended = true;
        Ok(())
    }

    pub fn resume(&mut self) -> Result<()> {
        self.guard()?;
        let s = self.params.suspend.ok_or(Error::Unsupported)?;
        if !self.suspended {
            return Err(Error::InvalidArg);
        }
        self.bus.exec(Op::cmd(s.erase_resume))?;
        self.suspended = false;
        Ok(())
    }

    // ---- power -------------------------------------------------------------------------------------------------

    pub fn deep_power_down(&mut self) -> Result<()> {
        self.guard_idle()?;
        let d = self.params.deep_pd.ok_or(Error::Unsupported)?;
        self.bus.exec(Op::cmd(d.enter))?;
        self.bus.delay_us(3);
        self.asleep = true;
        Ok(())
    }

    pub fn wake(&mut self) -> Result<()> {
        if !self.asleep {
            return Ok(());
        }
        let d = self.params.deep_pd.ok_or(Error::Unsupported)?;
        self.bus.exec(Op::cmd(d.exit))?;
        self.bus.delay_us(d.exit_delay_us.max(30));
        self.asleep = false;
        // volatile address mode does not survive deep power-down on all chips: re-enter
        self.enter_4byte_if_needed()?;
        Ok(())
    }
    pub fn is_asleep(&self) -> bool {
        self.asleep
    }

    /// Chip erase of the whole device regardless of `allow_chip_erase`.
    pub fn chip_erase(&mut self) -> Result<()> {
        let saved = self.opts.allow_chip_erase;
        self.opts.allow_chip_erase = true;
        let r = self.erase_range(0, self.params.capacity);
        self.opts.allow_chip_erase = saved;
        r
    }
}

impl<B: SpiBus> NorFlash for SpiNor<B> {
    fn capacity(&self) -> u32 {
        self.params.capacity
    }
    fn erase_size(&self) -> u32 {
        self.erase_unit()
    }
    fn read(&mut self, addr: u32, buf: &mut [u8]) -> Result<()> {
        self.read_data(addr, buf)
    }
    fn program(&mut self, addr: u32, data: &[u8]) -> Result<()> {
        self.program_data(addr, data)
    }
    fn erase(&mut self, addr: u32, len: u32) -> Result<()> {
        self.erase_range(addr, len)
    }
}
