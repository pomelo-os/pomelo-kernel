// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! BCM2835 SDHOST: the SD card controller of the Raspberry Pi 1-3 (`brcm,bcm2835-sdhost`; not SDHCI-compatible).  On
//! the Pi 3 the stock device tree gives the SD slot to this controller and the Arasan SDHCI one to the WiFi chip, so
//! without this driver the card of a Pi 3 is not reachable.
//!
//! Polled PIO through the 16-word data FIFO, no DMA, no interrupts, 1- and 4-bit buses.  Register layout and the
//! command / FIFO protocol follow the public Linux `bcm2835-sdhost.c` description, own code.  The card side is `mmc.rs`.
//!
//! Verified: QEMU `raspi3b`'s `bcm2835-sdhost` model with an SD card image on its bus (docs/arm64-pi.md).  NOT verified
//! on silicon.  Assumptions that a real board can falsify: the pin mux of GPIO 48-53 (ALT0) is set up by the firmware; the
//! core clock feeding the divider is taken as its maximum (400 MHz, `core_freq` of the Pi 3B+) so that the card clock never
//! exceeds the requested one (a Pi 3B at 250 MHz simply runs 1.6 times slower); no `SLOW_CARD` handling, no FIFO-error
//! recovery beyond failing the request.

use super::mmc::{self, Error as MErr, Resp, RespKind, Timing};
use super::sdhci::{recover_card, register_card_ex, Xfer, FAULT};
use core::sync::atomic::Ordering;
use crate::errno::*;
use crate::mm::paging;
use crate::platform::Region;
use alloc::boxed::Box;

const SDCMD: u64 = 0x00;
const SDARG: u64 = 0x04;
const SDTOUT: u64 = 0x08;
const SDCDIV: u64 = 0x0c;
const SDRSP0: u64 = 0x10; // .. SDRSP3 at 0x1c
const SDHSTS: u64 = 0x20;
const SDVDD: u64 = 0x30;
const SDEDM: u64 = 0x34;
const SDHCFG: u64 = 0x38;
const SDHBCT: u64 = 0x3c;
const SDDATA: u64 = 0x40;
const SDHBLC: u64 = 0x50;

const CMD_NEW: u32 = 0x8000;
const CMD_FAIL: u32 = 0x4000;
const CMD_BUSYWAIT: u32 = 0x800;
const CMD_NO_RESPONSE: u32 = 0x400;
const CMD_LONG_RESPONSE: u32 = 0x200;
const CMD_WRITE: u32 = 0x80;
const CMD_READ: u32 = 0x40;

const HSTS_ERRORS: u32 = 0x80 | 0x20 | 0x10 | 0x08; // REW time-out, CRC16, CRC7, FIFO
const HSTS_CMD_TIMEOUT: u32 = 0x40;
const HSTS_ALL: u32 = 0x7f8;
const HCFG_WIDE_INT: u32 = 0x02;
const HCFG_WIDE_EXT: u32 = 0x04;
const EDM_FSM_MASK: u32 = 0xf;
const FIFO_WORDS: u32 = 16;

/// Core clock assumed for the divider (see the file header).
const CORE_HZ: u32 = 400_000_000;

struct Host {
    base: u64,
    hcfg: u32,
    high_capacity: bool,
    rca: u32,
    cmd23: bool,
    /// Test hook (`sd.fault=N`): the first N transfers fail with EIO.
    fault: core::cell::Cell<u32>,
    marks: super::sdhci::Marks,
}

fn spin_ms(ms: u64, mut done: impl FnMut() -> bool) -> bool {
    let deadline = crate::timer::deadline_ms(ms);
    loop {
        if done() {
            return true;
        }
        if crate::timer::now() > deadline {
            return done();
        }
        core::hint::spin_loop();
    }
}

impl Host {
    fn rd(&self, reg: u64) -> u32 {
        unsafe { core::ptr::read_volatile((self.base + reg) as *const u32) }
    }
    fn wr(&self, reg: u64, v: u32) {
        unsafe { core::ptr::write_volatile((self.base + reg) as *mut u32, v) }
    }

    fn hard_reset(&mut self) {
        self.wr(SDVDD, 0);
        self.wr(SDCMD, 0);
        self.wr(SDARG, 0);
        self.wr(SDTOUT, 0x00f0_0000);
        self.wr(SDCDIV, 0);
        self.wr(SDHSTS, HSTS_ALL);
        self.wr(SDHCFG, 0);
        self.wr(SDHBCT, 0);
        self.wr(SDHBLC, 0);
        // FIFO thresholds: 4 words for read (bits 14..18) and write (bits 9..13).
        let edm = self.rd(SDEDM) & !((0x1f << 14) | (0x1f << 9));
        self.wr(SDEDM, edm | 4 << 14 | 4 << 9);
        // Power off, then on: 2 ms each (the SD specification asks for 1 ms of supply ramp; the Linux driver waits
        // 10 ms).  Not verified on hardware.
        spin_ms(2, || false);
        self.wr(SDVDD, 1);
        spin_ms(2, || false);
        self.hcfg = HCFG_WIDE_INT;
        self.wr(SDHCFG, self.hcfg);
        self.wr(SDCDIV, 0x7ff);
    }

    fn command(&self, index: u32, arg: u32, kind: RespKind, data: u32) -> Result<Resp, MErr> {
        if !spin_ms(100, || self.rd(SDCMD) & CMD_NEW == 0) {
            return Err(MErr::Io);
        }
        self.wr(SDHSTS, HSTS_ALL);
        self.wr(SDARG, arg);
        let mut c = index & 0x3f | CMD_NEW | data;
        match kind {
            RespKind::None => c |= CMD_NO_RESPONSE,
            RespKind::R2 => c |= CMD_LONG_RESPONSE,
            RespKind::R1b => c |= CMD_BUSYWAIT,
            RespKind::R1 | RespKind::R3 => {}
        }
        self.wr(SDCMD, c);
        let wait = if kind == RespKind::R1b { 3000 } else { 1000 };
        if !spin_ms(wait, || self.rd(SDCMD) & CMD_NEW == 0) {
            return Err(MErr::Timeout);
        }
        if self.rd(SDCMD) & CMD_FAIL != 0 {
            let hsts = self.rd(SDHSTS);
            self.wr(SDHSTS, HSTS_ALL);
            if hsts & HSTS_CMD_TIMEOUT != 0 {
                return Err(MErr::Timeout);
            }
            // R3 (OCR) carries no valid CRC7: the controller reports it, it is not an error.
            if !(kind == RespKind::R3 && hsts & HSTS_ERRORS == 0x10) {
                crate::println!("sdhost: CMD{} failed: SDHSTS {:#x}", index, hsts);
                return Err(MErr::Io);
            }
        }
        if kind == RespKind::R2 {
            // Linux layout (spec bit n = response bit n, CRC byte included) -> the SDHCI one (bit n-8).
            let v = (self.rd(SDRSP0 + 12) as u128) << 96
                | (self.rd(SDRSP0 + 8) as u128) << 64
                | (self.rd(SDRSP0 + 4) as u128) << 32
                | self.rd(SDRSP0) as u128;
            let v = v >> 8;
            return Ok([v as u32, (v >> 32) as u32, (v >> 64) as u32, (v >> 96) as u32]);
        }
        Ok([self.rd(SDRSP0), 0, 0, 0])
    }

    fn wait_idle(&self) -> bool {
        // FSM back in IDENT / DATA mode: the data phase, CRC status and busy are over.
        spin_ms(1000, || matches!(self.rd(SDEDM) & EDM_FSM_MASK, 0 | 1))
    }

    fn fail_data(&self, what: &str) -> Errno {
        crate::println!("sdhost: {} failed: SDHSTS {:#x} SDEDM {:#x}", what, self.rd(SDHSTS), self.rd(SDEDM));
        self.wr(SDHSTS, HSTS_ALL);
        // Abort whatever is in flight: stop the command state machine and flush the FIFO by resetting the block.
        let (hcfg, cdiv, tout) = (self.hcfg, self.rd(SDCDIV), self.rd(SDTOUT));
        self.wr(SDVDD, 0);
        spin_ms(5, || false);
        self.wr(SDVDD, 1);
        spin_ms(5, || false);
        self.wr(SDHCFG, hcfg);
        self.wr(SDCDIV, cdiv);
        self.wr(SDTOUT, tout);
        EIO
    }

    fn blocks(&self, write: bool, sector: u64, count: u32, pa: u64) -> Result<(), Errno> {
        if self.fault.get() > 0 {
            self.fault.set(self.fault.get() - 1);
            return Err(EIO);
        }
        let va = paging::phys_to_virt(pa);
        let arg = if self.high_capacity { sector as u32 } else { (sector * 512) as u32 };
        let index = match (write, count > 1) {
            (false, false) => 17,
            (false, true) => 18,
            (true, false) => 24,
            (true, true) => 25,
        };
        if count > 1 && self.cmd23 {
            // Block count in advance (CMD23): the card ends the transfer by itself, no CMD12.
            self.command(23, count, RespKind::R1, 0).map_err(|e| if e == MErr::Timeout { ETIMEDOUT } else { EIO })?;
        }
        self.wr(SDHBCT, 512);
        self.wr(SDHBLC, count);
        self.command(index, arg, RespKind::R1, if write { CMD_WRITE } else { CMD_READ }).map_err(|e| match e {
            MErr::Timeout => ETIMEDOUT,
            _ => EIO,
        })?;
        for w in 0..count as u64 * 128 {
            let p = (va + w * 4) as *mut u32;
            if write {
                if !spin_ms(1000, || (self.rd(SDEDM) >> 4 & 0x1f) < FIFO_WORDS || self.rd(SDHSTS) & HSTS_ERRORS != 0)
                    || self.rd(SDHSTS) & HSTS_ERRORS != 0
                {
                    return Err(self.fail_data("write"));
                }
                self.wr(SDDATA, unsafe { core::ptr::read_unaligned(p) });
            } else {
                if !spin_ms(1000, || (self.rd(SDEDM) >> 4 & 0x1f) > 0 || self.rd(SDHSTS) & HSTS_ERRORS != 0)
                    || self.rd(SDHSTS) & HSTS_ERRORS != 0
                {
                    return Err(self.fail_data("read"));
                }
                unsafe { core::ptr::write_unaligned(p, self.rd(SDDATA)) };
            }
        }
        if !self.wait_idle() || self.rd(SDHSTS) & HSTS_ERRORS != 0 {
            return Err(self.fail_data("end of transfer"));
        }
        if count > 1 && !self.cmd23 {
            // No automatic CMD12 on this controller.
            self.command(12, 0, RespKind::R1b, 0).map_err(|_| EIO)?;
        }
        Ok(())
    }
}

impl mmc::Host for Host {
    fn cmd(&mut self, index: u8, arg: u32, kind: RespKind) -> Result<Resp, MErr> {
        self.command(index as u32, arg, kind, 0)
    }
    fn read_block(&mut self, index: u8, arg: u32, buf: &mut [u8]) -> Result<(), MErr> {
        // Only the eMMC EXT_CSD read of the init sequence needs this.
        self.wr(SDHBCT, buf.len() as u32);
        self.wr(SDHBLC, 1);
        self.command(index as u32, arg, RespKind::R1, CMD_READ)?;
        for chunk in buf.chunks_exact_mut(4) {
            if !spin_ms(1000, || (self.rd(SDEDM) >> 4 & 0x1f) > 0 || self.rd(SDHSTS) & HSTS_ERRORS != 0) || self.rd(SDHSTS) & HSTS_ERRORS != 0 {
                self.fail_data("block read");
                return Err(MErr::Io);
            }
            chunk.copy_from_slice(&self.rd(SDDATA).to_le_bytes());
        }
        if !self.wait_idle() {
            self.fail_data("block read end");
            return Err(MErr::Io);
        }
        Ok(())
    }
    fn set_clock(&mut self, hz: u32) -> Result<(), MErr> {
        let mut div = CORE_HZ / hz;
        if div < 2 {
            div = 2;
        }
        if CORE_HZ / div > hz {
            div += 1;
        }
        let div = (div - 2).min(0x7ff);
        self.wr(SDCDIV, div);
        // Data time-out: half a second of card clocks.
        self.wr(SDTOUT, CORE_HZ / (div + 2) / 2);
        Ok(())
    }
    fn set_bus_width(&mut self, width: u8) -> Result<(), MErr> {
        self.hcfg = HCFG_WIDE_INT
            | match width {
                1 => 0,
                4 => HCFG_WIDE_EXT,
                _ => return Err(MErr::Unsupported),
            };
        self.wr(SDHCFG, self.hcfg);
        Ok(())
    }
    fn set_timing(&mut self, t: Timing) -> Result<(), MErr> {
        match t {
            Timing::Hs200 => Err(MErr::Unsupported),
            _ => Ok(()), // the clock divider alone sets the speed on this controller
        }
    }
    fn trace(&mut self, stage: &'static str) {
        self.marks.mark(stage);
    }
    fn delay_us(&mut self, us: u32) {
        let end = crate::timer::now() + crate::timer::frequency() * us as u64 / 1_000_000;
        while crate::timer::now() < end {
            core::hint::spin_loop();
        }
    }
}

impl Xfer for Host {
    fn transfer(&mut self, write: bool, sector: u64, count: u32, pa: u64) -> Result<(), Errno> {
        self.blocks(write, sector, count, pa)
    }
    fn sd_status(&mut self) -> Option<[u8; 64]> {
        let rca = self.rca;
        super::sdhci::read_sd_status(self, rca)
    }
    fn recover(&mut self, stop: bool) -> Result<(), Errno> {
        // Flush the FIFO and the state machine (the same reset as after a data error), then CMD12 / CMD13.
        let _ = self.fail_data("recover");
        let rca = self.rca;
        recover_card(self, rca, stop)
    }
}

/// Probe the controller; returns 1 if a card was found and registered as `mmcblk<n>`.
pub fn probe(region: Region, n: usize) -> usize {
    let Ok(base) = paging::ioremap(region.start, region.len.max(0x100)) else { return 0 };
    let mut host = Host { base, hcfg: 0, high_capacity: false, rca: 0, cmd23: false, fault: core::cell::Cell::new(0), marks: super::sdhci::Marks::new() };
    host.hard_reset();
    let cfg = mmc::Config { max_bus_width: 4, max_clock: 0, allow_hs: true, allow_hs200: false, allow_sd: true, allow_mmc: true };
    match mmc::init_ex(&mut host, &cfg) {
        Ok((card, sd)) => {
            host.high_capacity = card.high_capacity;
            host.rca = card.rca;
            host.cmd23 = sd.as_ref().is_some_and(|c| c.cmd23);
            host.fault.set(FAULT.swap(0, Ordering::SeqCst));
            let name = alloc::format!("mmcblk{n}");
            host.marks.report("sdhost");
            register_card_ex(&name, "sdhost", region.start, &card, sd, "", Box::new(host));
            1
        }
        Err(e) => {
            crate::println!("sdhost: controller at {:#x}: no usable card ({:?})", region.start, e);
            0
        }
    }
}
