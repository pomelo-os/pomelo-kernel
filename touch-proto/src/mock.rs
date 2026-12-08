// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! TEST-ONLY scripted controllers behind the [`I2cBus`] trait: a Goodix GT911 and a FocalTech FT5x06 that answer register
//! reads/writes like the real chips (as far as the protocol docs in `goodix` / `ft5x06` go) and are driven by inject commands:
//!   `D <id> <x> <y> [size]`  finger down      `M <id> <x> <y> [size]`  finger moves      `U <id>`  finger up    `C` all up
//!   `F nack|ok|garbage|stuck`  failure mode     `T <n>`  the next n transactions time out
//! The mock exists to test protocol logic and kernel plumbing; it is NOT a model of the electrical behaviour of a panel.
use crate::goodix::{CONFIG_LEN, config_checksum};
use alloc::vec::Vec;
use i2c_core::{I2cBus, I2cError, Msg, Op, validate};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fail {
    None,
    /// Every transaction is NACKed (controller gone).
    Nack,
    /// Status claims a frame with an impossible touch count.
    Garbage,
    /// The "buffer ready" flag never sets.
    Stuck,
}

#[derive(Clone, Copy, Default)]
struct Finger {
    x: u16,
    y: u16,
    size: u16,
    down: bool,
}

pub const NFING: usize = 10;

/// Parsed inject command (shared by both sims).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cmd {
    Down(u8, u16, u16, u16),
    Move(u8, u16, u16, u16),
    Up(u8),
    Clear,
    Fail(Fail),
    Timeouts(u32),
}

pub fn parse_cmd(line: &str) -> Result<Cmd, &'static str> {
    let mut it = line.split_ascii_whitespace();
    let op = it.next().ok_or("empty command")?;
    let mut n = |name: &'static str| -> Result<u32, &'static str> { it.next().ok_or(name)?.parse::<u32>().map_err(|_| name) };
    match op {
        "D" | "M" => {
            let id = n("id")?;
            let (x, y) = (n("x")?, n("y")?);
            let size = n("size").unwrap_or(30);
            if id as usize >= NFING || x > 0xffff || y > 0xffff || size > 0xffff {
                return Err("value out of range");
            }
            Ok(if op == "D" { Cmd::Down(id as u8, x as u16, y as u16, size as u16) } else { Cmd::Move(id as u8, x as u16, y as u16, size as u16) })
        }
        "U" => {
            let id = n("id")?;
            if id as usize >= NFING {
                return Err("value out of range");
            }
            Ok(Cmd::Up(id as u8))
        }
        "C" => Ok(Cmd::Clear),
        "T" => Ok(Cmd::Timeouts(n("count")?.min(1000))),
        "F" => match it.next() {
            Some("nack") => Ok(Cmd::Fail(Fail::Nack)),
            Some("ok") => Ok(Cmd::Fail(Fail::None)),
            Some("garbage") => Ok(Cmd::Fail(Fail::Garbage)),
            Some("stuck") => Ok(Cmd::Fail(Fail::Stuck)),
            _ => Err("F nack|ok|garbage|stuck"),
        },
        _ => Err("unknown command"),
    }
}

// ------------------------------------------------------------------ Goodix GT911

const GMEM_BASE: u16 = 0x8000;
const GMEM_LEN: usize = 0x200;

pub struct GoodixSim {
    pub addr: u16,
    mem: [u8; GMEM_LEN],
    f: [Finger; NFING],
    ptr: u16,
    pub fail: Fail,
    timeouts: u32,
    /// transactions seen / status acknowledges (writes of 0 to 0x814E) / frames the host read
    pub transactions: u32,
    pub acks: u32,
    pub status_reads: u32,
}

impl GoodixSim {
    pub fn new(addr: u16, x_max: u16, y_max: u16, touches: u8) -> Self {
        let mut s = GoodixSim { addr, mem: [0; GMEM_LEN], f: [Finger::default(); NFING], ptr: 0, fail: Fail::None, timeouts: 0, transactions: 0, acks: 0, status_reads: 0 };
        let m = |a: u16| (a - GMEM_BASE) as usize;
        s.mem[m(0x8140)..m(0x8144)].copy_from_slice(b"911\0");
        s.mem[m(0x8144)..m(0x8146)].copy_from_slice(&0x1060u16.to_le_bytes());
        s.mem[m(0x8146)..m(0x8148)].copy_from_slice(&x_max.to_le_bytes());
        s.mem[m(0x8148)..m(0x814A)].copy_from_slice(&y_max.to_le_bytes());
        let c = m(0x8047);
        s.mem[c] = 0x41; // config version
        s.mem[c + 1..c + 3].copy_from_slice(&x_max.to_le_bytes());
        s.mem[c + 3..c + 5].copy_from_slice(&y_max.to_le_bytes());
        s.mem[c + 5] = touches & 0x0f;
        let sum = config_checksum(&s.mem[c..c + CONFIG_LEN]);
        s.mem[m(0x80FF)] = sum;
        s.mem[m(0x8100)] = 1;
        s.mem[m(0x814E)] = 0x80; // a stale frame, as after power-up
        s
    }

    fn rebuild(&mut self) {
        let m = |a: u16| (a - GMEM_BASE) as usize;
        let mut n = 0u8;
        for (i, f) in self.f.iter().enumerate() {
            if f.down && n < 10 {
                let o = m(0x814F) + n as usize * 8;
                self.mem[o] = i as u8;
                self.mem[o + 1..o + 3].copy_from_slice(&f.x.to_le_bytes());
                self.mem[o + 3..o + 5].copy_from_slice(&f.y.to_le_bytes());
                self.mem[o + 5..o + 7].copy_from_slice(&f.size.to_le_bytes());
                self.mem[o + 7] = 0;
                n += 1;
            }
        }
        self.mem[m(0x814E)] = 0x80 | n;
    }

    pub fn inject(&mut self, c: Cmd) {
        match c {
            Cmd::Down(i, x, y, s) | Cmd::Move(i, x, y, s) => {
                self.f[i as usize] = Finger { x, y, size: s, down: true };
                self.rebuild();
            }
            Cmd::Up(i) => {
                self.f[i as usize].down = false;
                self.rebuild();
            }
            Cmd::Clear => {
                self.f = [Finger::default(); NFING];
                self.rebuild();
            }
            Cmd::Fail(f) => self.fail = f,
            Cmd::Timeouts(n) => self.timeouts = n,
        }
    }

    pub fn inject_line(&mut self, line: &str) -> Result<(), &'static str> {
        self.inject(parse_cmd(line)?);
        Ok(())
    }

    fn status_byte(&self) -> u8 {
        match self.fail {
            Fail::Garbage => 0x8f,
            Fail::Stuck => self.mem[(0x814E - GMEM_BASE) as usize] & 0x7f,
            _ => self.mem[(0x814E - GMEM_BASE) as usize],
        }
    }
}

impl I2cBus for GoodixSim {
    fn transfer(&mut self, msgs: &mut [Msg]) -> Result<(), I2cError> {
        validate(msgs)?;
        self.transactions += 1;
        if self.timeouts > 0 {
            self.timeouts -= 1;
            return Err(I2cError::Timeout);
        }
        if self.fail == Fail::Nack || msgs.iter().any(|m| m.addr != self.addr) {
            return Err(I2cError::AddrNack);
        }
        for m in msgs.iter_mut() {
            match &mut m.op {
                Op::Write(d) => {
                    if d.len() < 2 {
                        return Err(I2cError::DataNack);
                    }
                    let r = u16::from_be_bytes([d[0], d[1]]);
                    self.ptr = r;
                    for (i, b) in d[2..].iter().enumerate() {
                        let a = r.wrapping_add(i as u16);
                        if a < GMEM_BASE || (a - GMEM_BASE) as usize >= GMEM_LEN {
                            return Err(I2cError::DataNack);
                        }
                        if a == 0x814E {
                            if *b == 0 {
                                self.acks += 1;
                                // a new frame only appears after the old one was acknowledged
                                self.mem[(a - GMEM_BASE) as usize] = 0;
                            }
                        } else {
                            self.mem[(a - GMEM_BASE) as usize] = *b;
                        }
                    }
                }
                Op::Read(buf) => {
                    for (i, o) in buf.iter_mut().enumerate() {
                        let a = self.ptr.wrapping_add(i as u16);
                        if a < GMEM_BASE || (a - GMEM_BASE) as usize >= GMEM_LEN {
                            return Err(I2cError::DataNack);
                        }
                        *o = if a == 0x814E { self.status_byte() } else { self.mem[(a - GMEM_BASE) as usize] };
                        if a == 0x814E {
                            self.status_reads += 1;
                        }
                    }
                    self.ptr = self.ptr.wrapping_add(buf.len() as u16);
                }
            }
        }
        Ok(())
    }
    fn speed_hz(&self) -> u32 {
        400_000
    }
    fn name(&self) -> &str {
        "mock-goodix"
    }
}

// ------------------------------------------------------------------ FocalTech FT5x06

pub struct FtSim {
    pub addr: u16,
    f: [Finger; 5],
    /// fingers whose lift has not been reported yet
    up_pending: [bool; 5],
    announced: [bool; 5],
    ptr: u8,
    pub fail: Fail,
    timeouts: u32,
    pub transactions: u32,
}

impl FtSim {
    pub fn new(addr: u16) -> Self {
        FtSim { addr, f: [Finger::default(); 5], up_pending: [false; 5], announced: [false; 5], ptr: 0, fail: Fail::None, timeouts: 0, transactions: 0 }
    }

    pub fn inject(&mut self, c: Cmd) {
        match c {
            Cmd::Down(i, x, y, s) | Cmd::Move(i, x, y, s) => {
                if (i as usize) < 5 {
                    self.f[i as usize] = Finger { x, y, size: s, down: true };
                    self.up_pending[i as usize] = false;
                }
            }
            Cmd::Up(i) => {
                if (i as usize) < 5 && self.f[i as usize].down {
                    self.f[i as usize].down = false;
                    self.up_pending[i as usize] = true;
                }
            }
            Cmd::Clear => {
                for i in 0..5 {
                    if self.f[i].down {
                        self.f[i].down = false;
                        self.up_pending[i] = true;
                    }
                }
            }
            Cmd::Fail(f) => self.fail = f,
            Cmd::Timeouts(n) => self.timeouts = n,
        }
    }

    /// The register image as of a poll (consumes pending UP reports).
    fn block(&mut self) -> [u8; 33] {
        let mut b = [0u8; 33];
        let mut n = 0usize;
        for i in 0..5 {
            let rec = if self.f[i].down {
                let ev = if self.announced[i] { 2u8 } else { 0u8 };
                self.announced[i] = true;
                Some((ev, self.f[i]))
            } else if self.up_pending[i] {
                self.up_pending[i] = false;
                self.announced[i] = false;
                Some((1u8, self.f[i]))
            } else {
                None
            };
            if let Some((ev, f)) = rec {
                let o = 3 + n * 6;
                b[o] = (ev << 6) | ((f.x >> 8) as u8 & 0x0f);
                b[o + 1] = f.x as u8;
                b[o + 2] = ((i as u8) << 4) | ((f.y >> 8) as u8 & 0x0f);
                b[o + 3] = f.y as u8;
                b[o + 4] = f.size.min(255) as u8;
                b[o + 5] = 0x10;
                n += 1;
            }
        }
        b[2] = if self.fail == Fail::Garbage { 0x0f } else { n as u8 };
        b
    }
}

impl I2cBus for FtSim {
    fn transfer(&mut self, msgs: &mut [Msg]) -> Result<(), I2cError> {
        validate(msgs)?;
        self.transactions += 1;
        if self.timeouts > 0 {
            self.timeouts -= 1;
            return Err(I2cError::Timeout);
        }
        if self.fail == Fail::Nack || msgs.iter().any(|m| m.addr != self.addr) {
            return Err(I2cError::AddrNack);
        }
        for m in msgs.iter_mut() {
            match &mut m.op {
                Op::Write(d) => {
                    if d.is_empty() {
                        return Err(I2cError::DataNack);
                    }
                    self.ptr = d[0];
                }
                Op::Read(buf) => {
                    let img: Vec<u8> = if self.ptr == 0 {
                        self.block().to_vec()
                    } else {
                        let mut v = alloc::vec![0u8; 256];
                        v[0xA3] = 0x06;
                        v[0xA6] = 0x11;
                        v[0xA8] = 0x79;
                        v
                    };
                    let p = self.ptr as usize;
                    for (i, o) in buf.iter_mut().enumerate() {
                        *o = img.get(p + i).copied().unwrap_or(0);
                    }
                    self.ptr = self.ptr.wrapping_add(buf.len() as u8);
                }
            }
        }
        Ok(())
    }
    fn speed_hz(&self) -> u32 {
        400_000
    }
    fn name(&self) -> &str {
        "mock-ft5x06"
    }
}

/// Either mock behind one type (the kernel keeps one of these in a lock and lets bus and inject file share it).
pub enum Sim {
    Goodix(GoodixSim),
    Ft(FtSim),
}

impl Sim {
    pub fn inject_line(&mut self, line: &str) -> Result<(), &'static str> {
        let c = parse_cmd(line)?;
        match self {
            Sim::Goodix(g) => g.inject(c),
            Sim::Ft(f) => f.inject(c),
        }
        Ok(())
    }
}

impl I2cBus for Sim {
    fn transfer(&mut self, msgs: &mut [Msg]) -> Result<(), I2cError> {
        match self {
            Sim::Goodix(g) => g.transfer(msgs),
            Sim::Ft(f) => f.transfer(msgs),
        }
    }
    fn speed_hz(&self) -> u32 {
        400_000
    }
    fn name(&self) -> &str {
        match self {
            Sim::Goodix(_) => "mock-goodix",
            Sim::Ft(_) => "mock-ft5x06",
        }
    }
}
