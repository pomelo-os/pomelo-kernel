// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Broadcom BSC (BCM2835 / BCM2711 "brcm,bcm2835-i2c") master state machine.  Registers: C 0x00, S 0x04, DLEN 0x08, A 0x0c,
//! FIFO 0x10, DIV 0x14, DEL 0x18, CLKT 0x1c.  7-bit addresses only; zero-length messages are not possible on this block.
//! Each message is a transfer of its own (the controller issues STOP at the end of DLEN), so a write-then-read pair is
//! stop+start on the wire, not a repeated start.  Interrupt use: the caller's [`Env::wait`] sleeps until the controller IRQ; the
//! machine arms INTD/INTT/INTR while waiting.  Written from the public register description; NOT verified on real silicon.
use crate::{Env, I2cBus, I2cError, Msg, Op, Regs, bus_speed, validate};

pub const C: u32 = 0x00;
pub const S: u32 = 0x04;
pub const DLEN: u32 = 0x08;
pub const A: u32 = 0x0c;
pub const FIFO: u32 = 0x10;
pub const DIV: u32 = 0x14;
pub const CLKT: u32 = 0x1c;

pub const C_I2CEN: u32 = 1 << 15;
pub const C_INTR: u32 = 1 << 10;
pub const C_INTT: u32 = 1 << 9;
pub const C_INTD: u32 = 1 << 8;
pub const C_ST: u32 = 1 << 7;
pub const C_CLEAR: u32 = 3 << 4;
pub const C_READ: u32 = 1;
pub const S_TA: u32 = 1 << 0;
pub const S_DONE: u32 = 1 << 1;
pub const S_TXW: u32 = 1 << 2;
pub const S_RXR: u32 = 1 << 3;
pub const S_TXD: u32 = 1 << 4;
pub const S_RXD: u32 = 1 << 5;
pub const S_TXE: u32 = 1 << 6;
pub const S_ERR: u32 = 1 << 8;
pub const S_CLKT: u32 = 1 << 9;
const S_CLEAR: u32 = S_CLKT | S_ERR | S_DONE;

pub struct Bsc<R: Regs, E: Env> {
    pub regs: R,
    pub env: E,
    speed: u32,
    /// Per-message timeout in microseconds.
    pub timeout_us: u32,
}

impl<R: Regs, E: Env> Bsc<R, E> {
    /// `core_clk_hz` is the BSC input clock (150 MHz on the Pi 1-3 and 4 unless the firmware changed it), `speed_hz` the bus clock.
    pub fn new(mut regs: R, env: E, core_clk_hz: u32, speed_hz: u32) -> Self {
        let speed = bus_speed(speed_hz);
        let div = ((core_clk_hz / speed) & !1).clamp(2, 0xffff);
        regs.wr(DIV, div);
        regs.wr(C, C_I2CEN | C_CLEAR);
        regs.wr(S, S_CLEAR);
        Bsc { regs, env, speed, timeout_us: 100_000 }
    }

    fn one(&mut self, addr: u16, op: &mut Op) -> Result<(), I2cError> {
        let len = match op {
            Op::Write(d) => d.len(),
            Op::Read(b) => b.len(),
        };
        if len == 0 || len > 0xffff {
            return Err(I2cError::Invalid);
        }
        let read = matches!(op, Op::Read(_));
        self.regs.wr(A, addr as u32);
        self.regs.wr(DLEN, len as u32);
        self.regs.wr(S, S_CLEAR);
        let irq = C_INTD | if read { C_INTR } else { C_INTT };
        self.regs.wr(C, C_I2CEN | C_CLEAR);
        let mut done_bytes = 0usize;
        // prefill the TX FIFO before the start (16 bytes): an address NACK then leaves it untouched
        if let Op::Write(d) = op {
            while done_bytes < d.len() && done_bytes < 16 {
                self.regs.wr(FIFO, d[done_bytes] as u32);
                done_bytes += 1;
            }
        }
        self.regs.wr(C, C_I2CEN | C_ST | irq | if read { C_READ } else { 0 });
        let end = self.env.now_us().saturating_add(self.timeout_us as u64);
        let res = loop {
            let st = self.regs.rd(S);
            let mut progress = false;
            if st & S_CLKT != 0 {
                break Err(I2cError::Timeout);
            }
            match op {
                Op::Write(d) => {
                    while done_bytes < d.len() && self.regs.rd(S) & S_TXD != 0 {
                        self.regs.wr(FIFO, d[done_bytes] as u32);
                        done_bytes += 1;
                        progress = true;
                    }
                }
                Op::Read(b) => {
                    while done_bytes < b.len() && self.regs.rd(S) & S_RXD != 0 {
                        b[done_bytes] = (self.regs.rd(FIFO) & 0xff) as u8;
                        done_bytes += 1;
                        progress = true;
                    }
                }
            }
            if st & S_ERR != 0 {
                // ERR = no ACK; before the first data byte went out it was the address
                // (the block has one ERR flag: a write whose FIFO was not drained at all never got past the address)
                let untouched = if read { done_bytes == 0 } else { self.regs.rd(S) & S_TXE == 0 && done_bytes <= 16 };
                break Err(if untouched { I2cError::AddrNack } else { I2cError::DataNack });
            }
            if st & S_DONE != 0 {
                if done_bytes == len { break Ok(()) } else if !progress {
                    break Err(I2cError::Bus); // DONE with bytes missing
                }
                continue;
            }
            if !progress {
                if self.env.now_us() >= end {
                    break Err(I2cError::Timeout);
                }
                // re-arm the interrupt (the handler masks it) and sleep until it fires or 200 us pass
                self.regs.wr(C, C_I2CEN | irq | if read { C_READ } else { 0 });
                self.env.wait(200);
            }
        };
        // disarm the interrupts, flush, clear flags
        self.regs.wr(C, C_I2CEN | C_CLEAR);
        self.regs.wr(S, S_CLEAR);
        res
    }
}

impl<R: Regs + Send, E: Env + Send> I2cBus for Bsc<R, E> {
    fn transfer(&mut self, msgs: &mut [Msg]) -> Result<(), I2cError> {
        validate(msgs)?;
        for m in msgs.iter_mut() {
            if m.ten {
                return Err(I2cError::Invalid);
            }
            self.one(m.addr, &mut m.op)?;
        }
        Ok(())
    }
    fn speed_hz(&self) -> u32 {
        self.speed
    }
    fn functionality(&self) -> u32 {
        // no zero-length messages, no 10-bit: SMBus quick is out
        crate::func::I2C | (crate::func::SMBUS_EMUL & !crate::func::SMBUS_QUICK)
    }
    fn name(&self) -> &str {
        "bcm2835-i2c"
    }
}
