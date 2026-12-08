// SPDX-License-Identifier: GPL-2.0-only
//! UNVERIFIED - COMPILE-CHECKED ONLY.  `spi_nor::SpiBus` over an ESP32 "GP-SPI" master in user-command mode, for a flash chip on
//! SPI2 (second chip, NOT the boot flash that holds the running code: that one sits behind the cache on SPI0/1 and needs code in
//! IRAM with the cache quiesced, which this file does not do).
//!
//! Where the numbers come from: the author's memory of the ESP32-C3/C6 GP-SPI register description (`spi2` block, the same one
//! `esp-regs` carries).  Nobody compared them with an ESP32-P4 TRM; the P4 base address, clock tree, GPIO matrix routing, the
//! SPI2 clock gate and reset in the system registers are NOT handled here at all (the caller passes a ready base address).
//! No register-level model exists either, so even "matches the author's belief" is untested.  Listed in esp32/docs/ESP-UNVERIFIED.md.
//!
//! Limits of this implementation: single-line only (no dual/quad), at most 64 data bytes out per transaction (the W0..W15 buffer;
//! no DMA), reads of any length are split into 64-byte reads with advancing address.
use nor_core::{Error, Result};
use spi_nor::{Data, Op, SpiBus};

// register offsets (UNVERIFIED)
const CMD: usize = 0x00;
const ADDR: usize = 0x04;
const USER: usize = 0x10;
const USER1: usize = 0x14;
const USER2: usize = 0x18;
const MS_DLEN: usize = 0x1C;
const W0: usize = 0x98;
// bits (UNVERIFIED)
const CMD_UPDATE: u32 = 1 << 23;
const CMD_USR: u32 = 1 << 24;
const USER_MOSI: u32 = 1 << 27;
const USER_MISO: u32 = 1 << 28;
const USER_DUMMY: u32 = 1 << 29;
const USER_ADDR: u32 = 1 << 30;
const USER_COMMAND: u32 = 1 << 31;

/// Time source for `delay_us` and the transaction timeout.
pub trait Delay {
    fn delay_us(&mut self, us: u32);
}

pub struct GpSpiBus<D: Delay> {
    base: usize,
    delay: D,
}

impl<D: Delay> GpSpiBus<D> {
    /// # Safety
    /// `base` must be the base address of a clocked, reset-released, pin-routed GP-SPI block that nothing else is using.
    pub unsafe fn new(base: usize, delay: D) -> Self {
        GpSpiBus { base, delay }
    }
    fn rd(&self, off: usize) -> u32 {
        // SAFETY: contract of `new`.
        unsafe { core::ptr::read_volatile((self.base + off) as *const u32) }
    }
    fn wr(&mut self, off: usize, v: u32) {
        // SAFETY: contract of `new`.
        unsafe { core::ptr::write_volatile((self.base + off) as *mut u32, v) }
    }
    fn run(&mut self) -> Result<()> {
        self.wr(CMD, CMD_UPDATE);
        let mut n = 0;
        while self.rd(CMD) & CMD_UPDATE != 0 {
            n += 1;
            if n > 10_000 {
                return Err(Error::Timeout);
            }
        }
        self.wr(CMD, CMD_USR);
        for _ in 0..200_000 {
            if self.rd(CMD) & CMD_USR == 0 {
                return Ok(());
            }
        }
        Err(Error::Timeout)
    }
    fn one(&mut self, opcode: u8, addr: Option<(u32, u8)>, dummy: u8, out: &[u8], inn: &mut [u8]) -> Result<()> {
        if out.len() > 64 || inn.len() > 64 {
            return Err(Error::Unsupported);
        }
        let mut user = USER_COMMAND;
        self.wr(USER2, 7 << 28 | opcode as u32); // command length 8 bits (bitlen-1 in [31:28]), value in [15:0]
        let mut user1 = 0;
        if let Some((a, bytes)) = addr {
            user |= USER_ADDR;
            let bits = bytes as u32 * 8;
            user1 |= (bits - 1) << 26;
            self.wr(ADDR, a << (32 - bits));
        }
        if dummy != 0 {
            user |= USER_DUMMY;
            user1 |= dummy as u32 - 1; // dummy cycles - 1 in [7:0]
        }
        self.wr(USER1, user1);
        if !out.is_empty() {
            user |= USER_MOSI;
            self.wr(MS_DLEN, out.len() as u32 * 8 - 1);
            for (i, c) in out.chunks(4).enumerate() {
                let mut w = [0u8; 4];
                w[..c.len()].copy_from_slice(c);
                self.wr(W0 + 4 * i, u32::from_le_bytes(w));
            }
        } else if !inn.is_empty() {
            user |= USER_MISO;
            self.wr(MS_DLEN, inn.len() as u32 * 8 - 1);
        }
        self.wr(USER, user);
        self.run()?;
        for (i, c) in inn.chunks_mut(4).enumerate() {
            let w = self.rd(W0 + 4 * i).to_le_bytes();
            c.copy_from_slice(&w[..c.len()]);
        }
        Ok(())
    }
}

impl<D: Delay> SpiBus for GpSpiBus<D> {
    fn exec(&mut self, op: Op<'_>) -> Result<()> {
        if op.addr_lines != 1 || op.data_lines != 1 {
            return Err(Error::Unsupported);
        }
        let addr = op.addr.map(|a| (a.value, a.bytes));
        match op.data {
            Data::None => self.one(op.opcode, addr, op.dummy_clocks, &[], &mut []),
            Data::Out(d) => self.one(op.opcode, addr, op.dummy_clocks, d, &mut []),
            Data::In(buf) => {
                let mut done = 0;
                while done < buf.len() {
                    let n = (buf.len() - done).min(64);
                    let a = addr.map(|(v, b)| (v.wrapping_add(done as u32), b));
                    self.one(op.opcode, a, op.dummy_clocks, &[], &mut buf[done..done + n])?;
                    done += n;
                }
                Ok(())
            }
        }
    }
    fn delay_us(&mut self, us: u32) {
        self.delay.delay_us(us)
    }
}
