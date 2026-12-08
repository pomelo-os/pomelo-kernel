// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Synopsys DesignWare I2C master (`snps,designware-i2c`) state machine: TX command FIFO with per-byte READ / STOP / RESTART
//! bits, so a multi-message transfer is a true repeated-start sequence; 7- and 10-bit addresses; 100k / 400k / 1M timing from
//! the input clock; abort sources classified.  Messages to different addresses are run as separate transactions.
//! Written from the public databook register list; NOT verified on real silicon.
use crate::{Env, I2cBus, I2cError, Msg, Op, Regs, bus_speed, validate, wait_for};

pub const CON: u32 = 0x00;
pub const TAR: u32 = 0x04;
pub const DATA_CMD: u32 = 0x10;
pub const SS_HCNT: u32 = 0x14;
pub const SS_LCNT: u32 = 0x18;
pub const FS_HCNT: u32 = 0x1c;
pub const FS_LCNT: u32 = 0x20;
pub const INTR_MASK: u32 = 0x30;
pub const RAW_INTR_STAT: u32 = 0x34;
pub const RX_TL: u32 = 0x38;
pub const TX_TL: u32 = 0x3c;
pub const CLR_INTR: u32 = 0x40;
pub const CLR_TX_ABRT: u32 = 0x54;
pub const ENABLE: u32 = 0x6c;
pub const STATUS: u32 = 0x70;
pub const TXFLR: u32 = 0x74;
pub const RXFLR: u32 = 0x78;
pub const TX_ABRT_SOURCE: u32 = 0x80;
pub const ENABLE_STATUS: u32 = 0x9c;
pub const COMP_PARAM_1: u32 = 0xf4;

const CON_MASTER: u32 = 1;
const CON_SPEED_SS: u32 = 1 << 1;
const CON_SPEED_FS: u32 = 2 << 1;
const CON_10BIT_MASTER: u32 = 1 << 4;
const CON_RESTART_EN: u32 = 1 << 5;
const CON_SLAVE_DISABLE: u32 = 1 << 6;
const RAW_TX_ABRT: u32 = 1 << 6;
const STATUS_ACTIVITY: u32 = 1;
const STATUS_TFE: u32 = 1 << 2;
const CMD_READ: u32 = 1 << 8;
const CMD_STOP: u32 = 1 << 9;
const CMD_RESTART: u32 = 1 << 10;

pub struct DesignWare<R: Regs, E: Env> {
    pub regs: R,
    pub env: E,
    speed: u32,
    clk_hz: u32,
    depth: u32,
    pub timeout_us: u32,
}

/// Classify TX_ABRT_SOURCE: bits 0-2 address NACK (7-bit, 10-bit 1st, 10-bit 2nd), bit 3 data NACK, bit 12 arbitration lost.
pub fn classify_abort(src: u32) -> I2cError {
    if src & 0x7 != 0 {
        I2cError::AddrNack
    } else if src & (1 << 3) != 0 {
        I2cError::DataNack
    } else if src & (1 << 12) != 0 {
        I2cError::ArbLost
    } else {
        I2cError::Bus
    }
}

impl<R: Regs, E: Env> DesignWare<R, E> {
    /// `clk_hz` = the controller's input clock (not given by `clock-frequency`, which is the bus speed).
    pub fn new(regs: R, env: E, clk_hz: u32, speed_hz: u32) -> Self {
        let mut d = DesignWare { regs, env, speed: bus_speed(speed_hz), clk_hz: clk_hz.max(1_000_000), depth: 8, timeout_us: 100_000 };
        let p = d.regs.rd(COMP_PARAM_1);
        let (tx, rx) = (((p >> 16) & 0xff) + 1, ((p >> 8) & 0xff) + 1);
        if p != 0 {
            d.depth = tx.min(rx).clamp(2, 64);
        }
        d
    }

    fn disable(&mut self) -> Result<(), I2cError> {
        self.regs.wr(ENABLE, 0);
        let regs = &mut self.regs;
        let r = wait_for(&mut self.env, self.timeout_us, || if regs.rd(ENABLE_STATUS) & 1 == 0 { Some(()) } else { None });
        r.ok_or(I2cError::Timeout)
    }

    fn setup(&mut self, addr: u16, ten: bool) -> Result<(), I2cError> {
        self.disable()?;
        // SCL high+low counts for a 50% duty cycle, minus the controller's internal spike/latency allowance
        let period = self.clk_hz / self.speed;
        let half = (period / 2).max(8);
        let (hc, lc) = (half - 3, half - 1);
        let fast = self.speed > 100_000;
        let speed = if fast { CON_SPEED_FS } else { CON_SPEED_SS };
        self.regs.wr(CON, CON_MASTER | CON_SLAVE_DISABLE | CON_RESTART_EN | speed | if ten { CON_10BIT_MASTER } else { 0 });
        if fast {
            self.regs.wr(FS_HCNT, hc);
            self.regs.wr(FS_LCNT, lc);
        } else {
            self.regs.wr(SS_HCNT, hc);
            self.regs.wr(SS_LCNT, lc);
        }
        self.regs.wr(TAR, addr as u32 | if ten { 1 << 12 } else { 0 });
        self.regs.wr(INTR_MASK, 0);
        self.regs.wr(RX_TL, 0);
        self.regs.wr(TX_TL, 0);
        self.regs.rd(CLR_INTR);
        self.regs.wr(ENABLE, 1);
        Ok(())
    }

    /// One transaction: all `msgs` share one address.
    fn run(&mut self, msgs: &mut [Msg]) -> Result<(), I2cError> {
        let (addr, ten) = (msgs[0].addr, msgs[0].ten);
        self.setup(addr, ten)?;
        let nmsg = msgs.len();
        let (mut wi, mut wpos) = (0usize, 0usize); // next command: message, byte
        let (mut ri, mut rpos) = (0usize, 0usize); // next received byte: message, byte
        let mut reads_out = 0u32;
        let end = self.env.now_us().saturating_add(self.timeout_us as u64);
        let res = loop {
            let mut progress = false;
            if self.regs.rd(RAW_INTR_STAT) & RAW_TX_ABRT != 0 {
                let src = self.regs.rd(TX_ABRT_SOURCE);
                self.regs.rd(CLR_TX_ABRT);
                break Err(classify_abort(src));
            }
            // issue commands
            while wi < nmsg {
                let used = self.regs.rd(TXFLR);
                if used >= self.depth {
                    break;
                }
                let m = &msgs[wi];
                let is_read = m.is_read();
                if is_read && reads_out >= self.depth {
                    break;
                }
                let last = wi + 1 == nmsg && wpos + 1 == m.len();
                let mut cmd = 0u32;
                if wpos == 0 && wi > 0 {
                    cmd |= CMD_RESTART;
                }
                if last {
                    cmd |= CMD_STOP;
                }
                match &m.op {
                    Op::Write(d) => cmd |= d[wpos] as u32,
                    Op::Read(_) => {
                        cmd |= CMD_READ;
                        reads_out += 1;
                    }
                }
                self.regs.wr(DATA_CMD, cmd);
                progress = true;
                wpos += 1;
                if wpos == m.len() {
                    wi += 1;
                    wpos = 0;
                }
            }
            // collect read data
            while reads_out > 0 && self.regs.rd(RXFLR) > 0 {
                while ri < nmsg && !msgs[ri].is_read() {
                    ri += 1;
                }
                if ri >= nmsg {
                    break;
                }
                let v = (self.regs.rd(DATA_CMD) & 0xff) as u8;
                if let Op::Read(b) = &mut msgs[ri].op {
                    b[rpos] = v;
                    rpos += 1;
                    if rpos == b.len() {
                        ri += 1;
                        rpos = 0;
                    }
                }
                reads_out -= 1;
                progress = true;
            }
            if wi >= nmsg && reads_out == 0 {
                let st = self.regs.rd(STATUS);
                if st & STATUS_TFE != 0 && st & STATUS_ACTIVITY == 0 {
                    // a late abort shows up before the bus goes idle: re-check once
                    if self.regs.rd(RAW_INTR_STAT) & RAW_TX_ABRT != 0 {
                        continue;
                    }
                    break Ok(());
                }
            }
            if !progress {
                if self.env.now_us() >= end {
                    break Err(I2cError::Timeout);
                }
                self.env.wait(100);
            }
        };
        let _ = self.disable();
        res
    }
}

impl<R: Regs + Send, E: Env + Send> I2cBus for DesignWare<R, E> {
    fn transfer(&mut self, msgs: &mut [Msg]) -> Result<(), I2cError> {
        validate(msgs)?;
        if msgs.iter().any(|m| m.is_empty()) {
            return Err(I2cError::Invalid); // zero-length messages: not supported by this driver
        }
        let mut start = 0;
        while start < msgs.len() {
            let (a, t) = (msgs[start].addr, msgs[start].ten);
            let mut end = start + 1;
            while end < msgs.len() && msgs[end].addr == a && msgs[end].ten == t {
                end += 1;
            }
            self.run(&mut msgs[start..end])?;
            start = end;
        }
        Ok(())
    }
    fn speed_hz(&self) -> u32 {
        self.speed
    }
    fn functionality(&self) -> u32 {
        crate::func::I2C | crate::func::TEN_BIT_ADDR | (crate::func::SMBUS_EMUL & !crate::func::SMBUS_QUICK)
    }
    fn name(&self) -> &str {
        "designware-i2c"
    }
}
