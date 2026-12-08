// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! SD memory card and eMMC on an SD Host Controller (SDHCI 3.0 register layout), polled PIO, no DMA, no interrupts.
//! (DMA was considered and left out: QEMU 8.2's Arasan model advertises no SDMA/ADMA, there is no other SDHCI model
//! a kernel without PCI can reach, and DMA code that cannot be run is not shipped.  Hence no cache maintenance either.)
//!
//! The card side (SD or eMMC detection, SWITCH, bus width, HS / HS200) is `mmc.rs`; this file is the controller: it
//! implements `mmc::Host` and the data transfers.  See docs/arm64-pi.md for what was run and what was not.
//!
//! One driver for the Raspberry Pi flavours of the standard register set (docs/arm64-pi.md):
//! `brcm,bcm2835-mmc` (Pi 1-3, Arasan: 32-bit register accesses only), `brcm,bcm2711-emmc2` (Pi 4) and
//! `brcm,bcm2712-sdhci` (Pi 5, Broadcom STB), plus generic nodes (`arasan,sdhci-*`, `snps,dwcmshc-sdhci`,
//! `generic-sdhci`, ...) whose clocks / pads / PHY the firmware has set up.  All registers are read and written as 32-bit
//! words; the two-halves registers (block size/count, transfer mode/command) are written as one word, like Linux's
//! `sdhci_bcm2835` quirk does.
//!
//! Verified: QEMU `raspi3b` (its Arasan model, an SDHC card image): SD init, CSD capacity, multi-block reads and writes
//! in PIO.  The eMMC sequence is NOT run on any controller or device: only the
//! protocol layer against a software model (`make test-emmc-model`).  NOT verified on silicon: anything.
//! SD cards run at 3.3 V, 4-bit, 25 MHz (no SD high speed, no UHS).

use super::mmc::{self, Error as MErr, Resp, RespKind, Timing};
use super::BlockDev;
use crate::errno::*;
use crate::mm::{paging, phys};
use crate::platform::{Platform, SdhciDesc, SdhciKind};
use crate::sync::Spinlock;
use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

const BLOCK_SIZE: u64 = 0x04; // 16 bit size, 16 bit count (one word)
const ARGUMENT: u64 = 0x08;
const MODE_CMD: u64 = 0x0c; // 16 bit transfer mode, 16 bit command (one word)
const RESP: u64 = 0x10;
const BUFFER: u64 = 0x20;
const PRESENT: u64 = 0x24;
const HOST_CTRL: u64 = 0x28; // host control (8), power (8), block gap (8), wakeup (8)
const CLOCK_CTRL: u64 = 0x2c; // clock control (16), timeout (8), software reset (8)
const INT_STATUS: u64 = 0x30;
const INT_ENABLE: u64 = 0x34;
const SIGNAL_ENABLE: u64 = 0x38;
const CTRL2: u64 = 0x3c; // auto CMD12 error status (16), host control 2 (16)
const CAPS: u64 = 0x40;
const CAPS1: u64 = 0x44;
const VERSION: u64 = 0xfc; // slot interrupt status (16), host controller version (16)

const INT_CMD_DONE: u32 = 1 << 0;
const INT_XFER_DONE: u32 = 1 << 1;
const INT_BUF_WR: u32 = 1 << 4;
const INT_BUF_RD: u32 = 1 << 5;
const INT_ERROR: u32 = 1 << 15;
const INT_CMD_TIMEOUT: u32 = 1 << 16;

const CMD_RESP_R2: u32 = 1; // 136 bit, CRC check off in the register (stripped)
const CMD_RESP_R1: u32 = 2; // 48 bit
const CMD_RESP_R1B: u32 = 3; // 48 bit + busy
const CMD_CRC: u32 = 1 << 3;
const CMD_INDEX_CHECK: u32 = 1 << 4;
const CMD_DATA: u32 = 1 << 5;

/// Host control 2 (upper half of the `CTRL2` word).
const C2_UHS_MASK: u32 = 7 << 16;
const C2_1V8: u32 = 1 << 19;
const C2_EXEC_TUNING: u32 = 1 << 22;
const C2_SAMPLING: u32 = 1 << 23;

pub struct Host {
    base: u64,
    kind: SdhciKind,
    caps: u32,
    caps1: u32,
    version: u32,
    width: u8,
    hs200_ok: bool,
    high_capacity: bool,
    /// SD: `sd-uhs-*` of the device tree (1 SDR50, 2 SDR104, 4 DDR50) and whether the controller itself switches the
    /// board's signalling regulator (generic nodes only: on a Pi the 1.8 V regulator is behind the firmware).
    sd_uhs: u8,
    vs_capable: bool,
    cfg: mmc::Config,
    /// RCA of the card, CMD23 support, and whether the card-detect line is wired (it showed "inserted" at probe).
    rca: u32,
    cmd23: bool,
    cd_valid: bool,
    /// Test hook (boot argument `sd.fault=N`): the first N transfer attempts after the probe fail with EIO.
    fault: core::cell::Cell<u32>,
    marks: Marks,
}

/// Timestamps of the milestones of the card initialisation (microseconds since the start of the probe).
pub(super) struct Marks {
    t0: core::cell::Cell<u64>,
    v: core::cell::RefCell<Vec<(&'static str, u64)>>,
}

impl Marks {
    pub(super) fn new() -> Marks {
        Marks { t0: core::cell::Cell::new(crate::timer::now()), v: core::cell::RefCell::new(Vec::new()) }
    }
    pub(super) fn mark(&self, stage: &'static str) {
        let us = (crate::timer::now() - self.t0.get()) * 1_000_000 / crate::timer::frequency();
        self.v.borrow_mut().push((stage, us));
    }
    /// One log line: `tag: probe-to-ready N us (stage us, ...)`.
    pub(super) fn report(&self, tag: &str) {
        self.mark("ready");
        let mut s = String::new();
        for (i, (n, us)) in self.v.borrow().iter().enumerate() {
            if i > 0 {
                s.push_str(", ");
            }
            s.push_str(&alloc::format!("{n} {us}"));
        }
        let total = self.v.borrow().last().map_or(0, |l| l.1);
        crate::println!("{}: probe-to-ready {} us ({})", tag, total, s);
    }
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

fn errno_of(e: MErr) -> Errno {
    match e {
        MErr::Timeout => ETIMEDOUT,
        MErr::Io => EIO,
        MErr::Unsupported => EOPNOTSUPP,
        MErr::NoCard => ENODEV,
    }
}

impl Host {
    fn rd(&self, reg: u64) -> u32 {
        unsafe { core::ptr::read_volatile((self.base + reg) as *const u32) }
    }
    fn wr(&self, reg: u64, v: u32) {
        unsafe { core::ptr::write_volatile((self.base + reg) as *mut u32, v) }
        if self.kind == SdhciKind::Bcm2835 {
            // The Arasan wrapper of the Pi 1-3 needs about two SD clocks between writes (Linux: udelay of
            // 10 us at 400 kHz-class speeds); a short spin is enough here.
            for _ in 0..200 {
                core::hint::spin_loop();
            }
        }
    }
    /// Read-modify-write of a byte lane `shift` (0, 8, 16, 24) of a word register.
    fn wr8(&self, reg: u64, shift: u32, v: u8) {
        let w = self.rd(reg) & !(0xff << shift) | (v as u32) << shift;
        self.wr(reg, w);
    }
    fn modify(&self, reg: u64, clear: u32, set: u32) {
        self.wr(reg, self.rd(reg) & !clear | set);
    }

    fn reset(&self, mask: u8) -> bool {
        self.wr8(CLOCK_CTRL, 24, mask);
        spin_ms(100, || self.rd(CLOCK_CTRL) >> 24 & mask as u32 == 0)
    }

    fn base_clock(&self) -> u32 {
        let mut base_hz = (self.caps >> 8 & 0xff) * 1_000_000;
        if base_hz == 0 {
            base_hz = if self.kind == SdhciKind::Bcm2835 { 250_000_000 } else { 100_000_000 };
        }
        base_hz
    }

    fn program_clock(&self, hz: u32) -> Result<(), Errno> {
        let base_hz = self.base_clock();
        // Divided clock: version 3: SDCLK = base / (2 * N), 10 bit N, N = 0 means base / 1.  Version 1 / 2: 8 bit
        // power-of-two divisor (N = 1, 2, 4 .. 128 in the register).
        let (div_lo, div_hi) = if hz >= base_hz {
            (0, 0)
        } else if self.version >= 2 {
            let n = base_hz.div_ceil(2 * hz).min(1023);
            ((n & 0xff) << 8, (n >> 8 & 3) << 6)
        } else {
            let mut d = 1u32;
            while d < 256 && base_hz / (2 * d) > hz {
                d <<= 1;
            }
            ((d.min(128)) << 8 & 0xff00, 0)
        };
        // Clock off, program the divider, internal clock on, wait for it, then the card clock.
        let ctl = self.rd(CLOCK_CTRL) & 0xffff_0000;
        self.wr(CLOCK_CTRL, ctl);
        self.wr(CLOCK_CTRL, ctl | div_lo | div_hi | 1);
        if !spin_ms(150, || self.rd(CLOCK_CTRL) & 2 != 0) {
            return Err(ETIMEDOUT);
        }
        self.wr(CLOCK_CTRL, ctl | div_lo | div_hi | 1 | 4);
        Ok(())
    }

    /// Issue a command and wait for it; returns the response registers.
    fn command(&self, index: u32, arg: u32, kind: RespKind, extra: u32, mode: u32) -> Result<Resp, MErr> {
        if !spin_ms(100, || self.rd(PRESENT) & 3 == 0) {
            return Err(MErr::Io);
        }
        self.wr(INT_STATUS, 0xffff_ffff);
        self.wr(ARGUMENT, arg);
        let flags = match kind {
            RespKind::None => 0,
            RespKind::R2 => CMD_RESP_R2 | CMD_CRC,
            RespKind::R1 => CMD_RESP_R1 | CMD_CRC | CMD_INDEX_CHECK,
            RespKind::R1b => CMD_RESP_R1B | CMD_CRC | CMD_INDEX_CHECK,
            RespKind::R3 => CMD_RESP_R1,
        };
        self.wr(MODE_CMD, (index << 8 | flags | extra) << 16 | mode);
        let ok = spin_ms(1000, || self.rd(INT_STATUS) & (INT_CMD_DONE | INT_ERROR) != 0);
        let st = self.rd(INT_STATUS);
        if !ok || st & INT_ERROR != 0 {
            let timeout = !ok || st & INT_CMD_TIMEOUT != 0;
            if !timeout && index != 21 {
                crate::println!("sdhci: CMD{} failed: INT_STATUS {:#x} PRESENT {:#x}", index, st, self.rd(PRESENT));
            }
            self.reset(2 | 4);
            self.wr(INT_STATUS, 0xffff_ffff);
            return Err(if timeout { MErr::Timeout } else { MErr::Io });
        }
        self.wr(INT_STATUS, INT_CMD_DONE);
        if kind == RespKind::R1b && extra & CMD_DATA == 0 {
            // Busy on DAT0: wait for the transfer-complete interrupt of the busy signalling.
            if !spin_ms(3000, || self.rd(INT_STATUS) & (INT_XFER_DONE | INT_ERROR) != 0) {
                self.reset(2 | 4);
                return Err(MErr::Timeout);
            }
            let err = self.rd(INT_STATUS) & INT_ERROR != 0;
            self.wr(INT_STATUS, INT_XFER_DONE | INT_ERROR);
            if err {
                self.reset(2 | 4);
                self.wr(INT_STATUS, 0xffff_ffff);
                return Err(MErr::Io);
            }
        }
        Ok([self.rd(RESP), self.rd(RESP + 4), self.rd(RESP + 8), self.rd(RESP + 12)])
    }

    fn init_regs(&mut self) -> Result<(), Errno> {
        if !self.reset(1) {
            return Err(ETIMEDOUT);
        }
        self.caps = self.rd(CAPS);
        self.caps1 = self.rd(CAPS1);
        self.version = self.rd(VERSION) >> 16 & 0xff;
        // 3.3 V, bus power on; data timeout at its maximum; the status bits we poll on; no interrupt signals.
        self.wr(HOST_CTRL, 0x0f << 8);
        self.wr8(CLOCK_CTRL, 16, 0x0e);
        self.wr(INT_ENABLE, 0x00ff_00ff);
        self.wr(SIGNAL_ENABLE, 0);
        Ok(())
    }

    /// `count` blocks starting at `sector`, to / from the buffer at physical address `pa` (direct map).
    fn transfer_blocks(&self, write: bool, sector: u64, count: u32, pa: u64) -> Result<(), Errno> {
        if self.fault.get() > 0 {
            self.fault.set(self.fault.get() - 1);
            return Err(EIO);
        }
        let va = paging::phys_to_virt(pa);
        let arg = if self.high_capacity { sector as u32 } else { (sector * 512) as u32 };
        // Transfer mode: block count enable (2), auto CMD12 (4) and multi-block (32) for more than one block, read (16).
        // A card that supports CMD23 gets the block count in advance (no stop command; the card knows when it is
        // done); the others get the automatic CMD12.
        let mut mode = 2;
        if count > 1 {
            mode |= 32 | if self.cmd23 { 0 } else { 4 };
        }
        if !write {
            mode |= 16;
        }
        let index = match (write, count > 1) {
            (false, false) => 17,
            (false, true) => 18,
            (true, false) => 24,
            (true, true) => 25,
        };
        if count > 1 && self.cmd23 {
            self.command(23, count, RespKind::R1, 0, 0).map_err(errno_of)?;
        }
        self.wr(BLOCK_SIZE, count << 16 | 512);
        self.command(index, arg, RespKind::R1, CMD_DATA, mode).map_err(errno_of)?;
        for b in 0..count as u64 {
            let want = if write { INT_BUF_WR } else { INT_BUF_RD };
            if !spin_ms(1000, || self.rd(INT_STATUS) & (want | INT_ERROR) != 0) || self.rd(INT_STATUS) & INT_ERROR != 0 {
                crate::println!("sdhci: data wait failed: INT_STATUS {:#x} PRESENT {:#x}", self.rd(INT_STATUS), self.rd(PRESENT));
                self.reset(2 | 4);
                return Err(EIO);
            }
            self.wr(INT_STATUS, want);
            let blk = (va + b * 512) as *mut u32;
            for i in 0..128 {
                unsafe {
                    if write {
                        self.wr(BUFFER, core::ptr::read_unaligned(blk.add(i)));
                    } else {
                        core::ptr::write_unaligned(blk.add(i), self.rd(BUFFER));
                    }
                }
            }
        }
        if !spin_ms(1000, || self.rd(INT_STATUS) & (INT_XFER_DONE | INT_ERROR) != 0) || self.rd(INT_STATUS) & INT_ERROR != 0 {
            crate::println!("sdhci: transfer end failed: INT_STATUS {:#x} PRESENT {:#x}", self.rd(INT_STATUS), self.rd(PRESENT));
            self.reset(2 | 4);
            return Err(EIO);
        }
        self.wr(INT_STATUS, INT_XFER_DONE);
        Ok(())
    }
}

impl Host {
    /// Sampling-point tuning (SDHCI 3.0): Execute Tuning, CMD21 (eMMC SEND_TUNING_BLOCK_HS200) until the controller
    /// clears the bit, then check that it found a sampling clock.
    fn tune_cmd(&mut self, index: u32) -> Result<(), MErr> {
        let size = if self.width == 8 && index == 21 { 128 } else { 64 };
        self.modify(CTRL2, C2_SAMPLING, C2_EXEC_TUNING);
        for _ in 0..40 {
            self.wr(INT_STATUS, 0xffff_ffff);
            self.wr(BLOCK_SIZE, 1 << 16 | size);
            // CMD21 with a read data block; no CRC error counts as a failure of the whole tuning.
            let sent = self.command(index, 0, RespKind::R1, CMD_DATA, 16);
            if sent.is_ok() && spin_ms(50, || self.rd(INT_STATUS) & (INT_BUF_RD | INT_ERROR) != 0) {
                if self.rd(INT_STATUS) & INT_BUF_RD != 0 {
                    self.wr(INT_STATUS, INT_BUF_RD);
                    for _ in 0..size / 4 {
                        let _ = self.rd(BUFFER);
                    }
                } else {
                    self.reset(2 | 4);
                }
            } else {
                self.reset(2 | 4);
            }
            spin_ms(50, || self.rd(INT_STATUS) & INT_XFER_DONE != 0);
            self.wr(INT_STATUS, 0xffff_ffff);
            let c2 = self.rd(CTRL2);
            if c2 & C2_EXEC_TUNING == 0 {
                if c2 & C2_SAMPLING != 0 {
                    return Ok(());
                }
                break;
            }
        }
        self.modify(CTRL2, C2_EXEC_TUNING | C2_SAMPLING, 0);
        self.reset(2 | 4);
        Err(MErr::Io)
    }
}

impl mmc::Host for Host {
    fn cmd(&mut self, index: u8, arg: u32, kind: RespKind) -> Result<Resp, MErr> {
        self.command(index as u32, arg, kind, 0, 0)
    }

    /// One block by PIO (CMD8 EXT_CSD).
    fn read_block(&mut self, index: u8, arg: u32, buf: &mut [u8]) -> Result<(), MErr> {
        self.wr(BLOCK_SIZE, 1 << 16 | buf.len() as u32);
        self.command(index as u32, arg, RespKind::R1, CMD_DATA, 16)?;
        let fail = |h: &Host| {
            crate::println!("sdhci: CMD{} data failed: INT_STATUS {:#x}", index, h.rd(INT_STATUS));
            h.reset(2 | 4);
            h.wr(INT_STATUS, 0xffff_ffff);
            MErr::Io
        };
        if !spin_ms(1000, || self.rd(INT_STATUS) & (INT_BUF_RD | INT_ERROR) != 0) || self.rd(INT_STATUS) & INT_ERROR != 0 {
            return Err(fail(self));
        }
        self.wr(INT_STATUS, INT_BUF_RD);
        for chunk in buf.chunks_exact_mut(4) {
            chunk.copy_from_slice(&self.rd(BUFFER).to_le_bytes());
        }
        if !spin_ms(1000, || self.rd(INT_STATUS) & (INT_XFER_DONE | INT_ERROR) != 0) || self.rd(INT_STATUS) & INT_ERROR != 0 {
            return Err(fail(self));
        }
        self.wr(INT_STATUS, INT_XFER_DONE);
        Ok(())
    }

    fn set_clock(&mut self, hz: u32) -> Result<(), MErr> {
        self.program_clock(hz).map_err(|_| MErr::Timeout)
    }

    fn set_bus_width(&mut self, width: u8) -> Result<(), MErr> {
        // Host control bit 1: 4-bit, bit 5: 8-bit (wins over bit 1).
        self.modify(HOST_CTRL, 1 << 1 | 1 << 5, match width {
            8 => 1 << 5,
            4 => 1 << 1,
            _ => 0,
        });
        self.width = width;
        Ok(())
    }

    fn set_timing(&mut self, t: Timing) -> Result<(), MErr> {
        match t {
            Timing::Legacy | Timing::HighSpeed => {
                let hs = t == Timing::HighSpeed;
                let uhs = if self.version >= 2 && self.rd(CTRL2) & C2_1V8 != 0 { hs as u32 } else { 0 };
                self.modify(HOST_CTRL, 1 << 2, if hs { 1 << 2 } else { 0 });
                if self.version >= 2 {
                    self.modify(CTRL2, C2_UHS_MASK | C2_EXEC_TUNING | C2_SAMPLING, uhs << 16);
                }
                Ok(())
            }
            Timing::Hs200 => {
                // Needs a version 3 controller that advertises 1.8 V and SDR104 (Linux sets MMC_CAP2_HS200 from that),
                // and a board that allows it (the DT's mmc-hs200-1_8v: `hs200_ok`).
                if !self.hs200_ok || self.version < 2 || self.caps & 1 << 26 == 0 || self.caps1 & 2 == 0 {
                    return Err(MErr::Unsupported);
                }
                // Signalling voltage switch (SDHCI 3.0 flow): clock off, set 1.8 V, wait 5 ms, it must stick.
                self.modify(CLOCK_CTRL, 4, 0);
                self.modify(CTRL2, C2_UHS_MASK, C2_1V8);
                spin_ms(5, || false);
                if self.rd(CTRL2) & C2_1V8 == 0 {
                    return Err(MErr::Unsupported);
                }
                self.modify(HOST_CTRL, 1 << 2, 1 << 2);
                self.modify(CTRL2, C2_UHS_MASK, 3 << 16); // SDR104 timing = HS200
                self.modify(CLOCK_CTRL, 0, 4);
                Ok(())
            }
        }
    }

    fn tune(&mut self) -> Result<(), MErr> {
        self.tune_cmd(21)
    }

    fn trace(&mut self, stage: &'static str) {
        self.marks.mark(stage);
    }

    fn sd_caps(&self) -> sd_proto::HostCaps {
        let uhs = self.vs_capable && self.version >= 2 && self.caps & 1 << 26 != 0;
        sd_proto::HostCaps {
            max_bus_width: 4,
            max_clock: 0,
            high_speed: self.caps & 1 << 21 != 0,
            signal_1v8: uhs,
            sdr50: uhs && self.caps1 & 1 != 0 && self.sd_uhs & 1 != 0,
            sdr104: uhs && self.caps1 & 2 != 0 && self.sd_uhs & 2 != 0,
            ddr50: uhs && self.caps1 & 4 != 0 && self.sd_uhs & 4 != 0,
            ocr_window: 0x00ff_8000,
            xpc: false,
        }
    }

    fn sd_set_mode(&mut self, m: sd_proto::SpeedMode) -> Result<(), MErr> {
        use sd_proto::SpeedMode as M;
        let (hs, uhs) = match m {
            M::Default | M::Sdr12 => (false, 0),
            M::HighSpeed => (true, 0),
            M::Sdr25 => (false, 1),
            M::Sdr50 => (false, 2),
            M::Sdr104 => (false, 3),
            M::Ddr50 => (false, 4),
        };
        if uhs != 0 && self.version < 2 {
            return Err(MErr::Unsupported);
        }
        // The card clock is stopped while the mode changes; the caller programs the clock right after.
        self.modify(CLOCK_CTRL, 4, 0);
        self.modify(HOST_CTRL, 1 << 2, if hs { 1 << 2 } else { 0 });
        if self.version >= 2 {
            self.modify(CTRL2, C2_UHS_MASK | C2_EXEC_TUNING | C2_SAMPLING, uhs << 16);
        }
        Ok(())
    }

    /// CMD11 step 1: the card must hold DAT[3:0] low; stop the card clock.
    fn sd_vs_begin(&mut self) -> Result<(), MErr> {
        if self.rd(PRESENT) >> 20 & 0xf != 0 {
            return Err(MErr::Io);
        }
        self.modify(CLOCK_CTRL, 4, 0);
        Ok(())
    }

    /// Step 2: signalling regulator to 1.8 V, 5 ms, it must stick.
    fn sd_vs_set_voltage(&mut self) -> Result<(), MErr> {
        if !self.vs_capable || self.version < 2 {
            return Err(MErr::Unsupported);
        }
        self.modify(CTRL2, 0, C2_1V8);
        spin_ms(5, || false);
        if self.rd(CTRL2) & C2_1V8 == 0 {
            return Err(MErr::Io);
        }
        Ok(())
    }

    /// Step 3: clock on, 1 ms, DAT[3:0] must be high again.
    fn sd_vs_finish(&mut self) -> Result<(), MErr> {
        self.modify(CLOCK_CTRL, 0, 4);
        spin_ms(1, || false);
        if self.rd(PRESENT) >> 20 & 0xf != 0xf {
            return Err(MErr::Io);
        }
        Ok(())
    }

    fn sd_tune(&mut self) -> Result<(), MErr> {
        self.tune_cmd(19)
    }

    /// Bus power off and on again at 3.3 V.
    fn sd_power_cycle(&mut self) -> Result<(), MErr> {
        self.modify(CLOCK_CTRL, 4, 0);
        self.modify(CTRL2, C2_1V8 | C2_UHS_MASK, 0);
        self.wr8(HOST_CTRL, 8, 0);
        spin_ms(30, || false);
        self.wr8(HOST_CTRL, 8, 0x0f);
        spin_ms(30, || false);
        self.modify(HOST_CTRL, 1 << 1 | 1 << 2 | 1 << 5, 0);
        self.width = 1;
        Ok(())
    }

    fn delay_us(&mut self, us: u32) {
        let end = crate::timer::now() + crate::timer::frequency() * us as u64 / 1_000_000;
        while crate::timer::now() < end {
            core::hint::spin_loop();
        }
    }
}

/// What the block layer needs from a controller that has a card.
pub trait Xfer: Send {
    /// `count` (<= 64) blocks from `sector`, buffer at physical address `pa`.
    fn transfer(&mut self, write: bool, sector: u64, count: u32, pa: u64) -> Result<(), Errno>;
    /// After a failed transfer: reset the command / data lines, send CMD12 if `stop`, wait until the card is back in
    /// the transfer state.  Default: nothing to do.
    fn recover(&mut self, _stop: bool) -> Result<(), Errno> {
        Ok(())
    }
    /// Card detect: `Some(inserted)` if the controller has a working card-detect line, `None` if not.
    fn present(&mut self) -> Option<bool> {
        None
    }
    /// A card was inserted again: identify it, return its size in sectors.
    fn reprobe(&mut self) -> Result<u64, Errno> {
        Err(ENODEV)
    }
    /// The 64-byte SD status (ACMD13) of the card, read on demand for /proc/sd (not on the boot path).
    fn sd_status(&mut self) -> Option<[u8; 64]> {
        None
    }
}

/// ACMD13 on any controller.
pub fn read_sd_status<H: mmc::Host>(h: &mut H, rca: u32) -> Option<[u8; 64]> {
    let mut buf = [0u8; 64];
    h.cmd(55, rca << 16, RespKind::R1).ok()?;
    h.read_block(13, 0, &mut buf).ok()?;
    Some(buf)
}

impl Xfer for Host {
    fn transfer(&mut self, write: bool, sector: u64, count: u32, pa: u64) -> Result<(), Errno> {
        self.transfer_blocks(write, sector, count, pa)
    }
    fn recover(&mut self, stop: bool) -> Result<(), Errno> {
        self.reset(2 | 4);
        self.wr(INT_STATUS, 0xffff_ffff);
        let rca = self.rca;
        recover_card(self, rca, stop)
    }
    fn sd_status(&mut self) -> Option<[u8; 64]> {
        let rca = self.rca;
        read_sd_status(self, rca)
    }
    fn present(&mut self) -> Option<bool> {
        if self.cd_valid { Some(self.rd(PRESENT) & 1 << 16 != 0) } else { None }
    }
    fn reprobe(&mut self) -> Result<u64, Errno> {
        // Controller reset, power, then the whole identification again.
        self.init_regs()?;
        let cfg = self.cfg;
        match mmc::init_ex(self, &cfg) {
            Ok((card, sd)) => {
                self.high_capacity = card.high_capacity;
                self.rca = card.rca;
                self.cmd23 = sd.as_ref().is_some_and(|c| c.cmd23);
                Ok(card.sectors)
            }
            Err(e) => Err(errno_of(e)),
        }
    }
}

/// After a failed transfer on any controller: optional CMD12, then CMD13 until the card is ready for data in the
/// transfer state.  Bounded (about 100 ms).
pub fn recover_card<H: mmc::Host>(h: &mut H, rca: u32, stop: bool) -> Result<(), Errno> {
    if stop {
        let _ = h.cmd(12, 0, RespKind::R1b);
    }
    for _ in 0..50 {
        if let Ok(r) = h.cmd(13, rca << 16, RespKind::R1) {
            if sd_proto::recover::card_state(r[0]) == sd_proto::recover::STATE_TRAN && r[0] & sd_proto::recover::R1_READY_FOR_DATA != 0 {
                return if sd_proto::recover::check_status(r[0]).is_ok() { Ok(()) } else { Err(EIO) };
            }
        }
        h.delay_us(2000);
    }
    Err(EIO)
}

/// Blocks per command: 16 x 512 bytes keeps the PIO loop (interrupts masked while the controller lock is held) short.
const MAX_CHUNK: usize = 16;

/// Attempts of one transfer (the first one included) before the error is passed on.
const ATTEMPTS: u32 = 4;

/// Everything /proc/sd shows about a card.
struct Info {
    name: String,
    tag: String,
    base: u64,
    extra: String,
    kind: mmc::Kind,
    high_capacity: bool,
    bus_width: u8,
    clock: u32,
    timing: Timing,
    sd: Option<sd_proto::Card>,
}

pub struct Card {
    host: Spinlock<Box<dyn Xfer>>,
    sectors: AtomicU64,
    /// The card is in the slot and usable (card detect, where the controller has one).
    present: AtomicBool,
    stats: Spinlock<sd_proto::recover::Counters>,
    removals: AtomicU32,
    info: Spinlock<Option<Info>>,
}

static CARDS: Spinlock<Vec<Arc<Card>>> = Spinlock::new(Vec::new());

/// Boot argument `sd.fault=N`: failures to inject into the first card's transfers (consumed by the first probe).
pub(super) static FAULT: AtomicU32 = AtomicU32::new(0);

impl Card {
    pub fn new(host: Box<dyn Xfer>, sectors: u64) -> Card {
        Card {
            host: Spinlock::new(host),
            sectors: AtomicU64::new(sectors),
            present: AtomicBool::new(true),
            stats: Spinlock::new(sd_proto::recover::Counters::new()),
            removals: AtomicU32::new(0),
            info: Spinlock::new(None),
        }
    }

    /// One chunk (<= 64 blocks) with the recovery policy of `sd_proto::recover`: on an error stop / reset the card, retry
    /// (one block at a time from the second failure on), give up after `ATTEMPTS` failures.
    fn chunk(&self, host: &mut Box<dyn Xfer>, write: bool, sector: u64, n: u32, pa: u64) -> Result<(), Errno> {
        use sd_proto::recover::{data_action, Action};
        let mut failures = 0;
        let mut single = false;
        loop {
            let r = if single {
                (0..n as u64).try_for_each(|i| host.transfer(write, sector + i, 1, pa + i * 512))
            } else {
                host.transfer(write, sector, n, pa)
            };
            let Err(e) = r else {
                if failures > 0 {
                    self.stats.lock().recovered += 1;
                }
                return Ok(());
            };
            failures += 1;
            let kind = match e {
                ETIMEDOUT => sd_proto::Error::Timeout,
                EIO => sd_proto::Error::Io,
                _ => sd_proto::Error::Invalid,
            };
            self.stats.lock().record(kind);
            match data_action(kind, failures, ATTEMPTS, n > 1) {
                Action::Retry { stop, single: s, .. } => {
                    self.stats.lock().retries += 1;
                    single |= s;
                    let _ = host.recover(stop);
                }
                Action::Abort => {
                    let _ = host.recover(false);
                    self.stats.lock().failed += 1;
                    crate::println!("{}: {} of {} blocks at sector {} failed after {} attempts (errno {})", self.name(), if write { "write" } else { "read" }, n, sector, failures, e.0);
                    return Err(e);
                }
            }
        }
    }

    /// Read the SD status once, the first time /proc/sd is looked at (it is not needed to mount the root file system).
    fn refresh_status(&self) {
        let need = self.info.lock().as_ref().is_some_and(|i| i.sd.as_ref().is_some_and(|c| c.status.is_none()));
        if !need || !self.present.load(Ordering::SeqCst) {
            return;
        }
        let raw = self.host.lock().sd_status();
        if let Some(st) = raw.and_then(|b| sd_proto::regs::SdStatus::parse(&b).ok()) {
            if let Some(c) = self.info.lock().as_mut().and_then(|i| i.sd.as_mut()) {
                c.status = Some(st);
            }
        }
    }

    fn name(&self) -> String {
        self.info.lock().as_ref().map_or(String::from("mmc"), |i| i.name.clone())
    }

    /// Card detect: a removed card makes the I/O fail with ENODEV; a card that is back is identified again.
    fn check_present(&self, host: &mut Box<dyn Xfer>) -> Result<(), Errno> {
        match host.present() {
            Some(false) => {
                if self.present.swap(false, Ordering::SeqCst) {
                    self.removals.fetch_add(1, Ordering::SeqCst);
                    crate::println!("{}: card removed", self.name());
                }
                Err(ENODEV)
            }
            Some(true) if !self.present.load(Ordering::SeqCst) => {
                let sectors = host.reprobe()?;
                self.sectors.store(sectors, Ordering::SeqCst);
                self.present.store(true, Ordering::SeqCst);
                crate::println!("{}: card inserted again: {} MiB", self.name(), sectors >> 11);
                Ok(())
            }
            _ => Ok(()),
        }
    }

    fn io(&self, write: bool, sector: u64, segs: &[(u64, usize)]) -> Result<(), Errno> {
        {
            let mut host = self.host.lock();
            self.check_present(&mut host)?;
        }
        let total = self.sectors.load(Ordering::SeqCst);
        let mut sec = sector;
        for &(pa, len) in segs {
            if len % 512 != 0 {
                return Err(EINVAL);
            }
            // Past the end of the card: refuse here (the card would answer OUT_OF_RANGE and we would retry it).
            if sec.checked_add((len / 512) as u64).is_none_or(|end| end > total) {
                return Err(EINVAL);
            }
            let mut done = 0usize;
            while done < len {
                let n = ((len - done) / 512).min(MAX_CHUNK) as u32;
                // One chunk per lock hold: the lock keeps interrupts off while the PIO loop runs.
                let mut host = self.host.lock();
                self.chunk(&mut host, write, sec, n, pa + done as u64)?;
                sec += n as u64;
                done += n as usize * 512;
            }
        }
        Ok(())
    }

    /// The text of one card in /proc/sd.
    fn describe(&self, out: &mut String) {
        use core::fmt::Write;
        let g = self.info.lock();
        let Some(i) = g.as_ref() else { return };
        let sectors = self.sectors.load(Ordering::SeqCst);
        let _ = writeln!(out, "{}: {} at {:#x}{}", i.name, i.tag, i.base, i.extra);
        let _ = writeln!(out, "  present: {}  removals: {}", if self.present.load(Ordering::SeqCst) { "yes" } else { "no" }, self.removals.load(Ordering::SeqCst));
        let _ = writeln!(out, "  capacity: {} sectors = {} bytes ({} MiB)", sectors, sectors * 512, sectors >> 11);
        match &i.sd {
            Some(c) => {
                let kind = match c.csd.version {
                    1 => "SDSC",
                    2 if sectors > (32u64 << 30) / 512 => "SDXC",
                    2 => "SDHC",
                    _ => "SDUC",
                };
                let _ = writeln!(out, "  type: SD {} (CSD v{}, {} addressing)", kind, c.csd.version, if c.high_capacity { "block" } else { "byte" });
                let name = c.cid.product_name();
                let oem = c.cid.oem_name();
                let _ = writeln!(
                    out,
                    "  cid: manufacturer {:#04x} oem {} product {} revision {}.{} serial {:#010x} date {}-{:02}",
                    c.cid.manufacturer,
                    core::str::from_utf8(&oem).unwrap_or("??"),
                    core::str::from_utf8(&name).unwrap_or("?????"),
                    c.cid.revision_mn().0,
                    c.cid.revision_mn().1,
                    c.cid.serial,
                    c.cid.year,
                    c.cid.month
                );
                let _ = writeln!(
                    out,
                    "  csd: ccc {:#05x} tran_speed {} MHz write-protect perm {} tmp {}",
                    c.csd.ccc,
                    c.csd.max_clock / 1_000_000,
                    c.csd.perm_write_protect as u8,
                    c.csd.tmp_write_protect as u8
                );
                let v = c.scr.spec_version();
                let _ = writeln!(
                    out,
                    "  scr: spec {}.{:02} bus widths 1{} cmd23 {} cmd20 {}",
                    v / 100,
                    v % 100,
                    if c.scr.four_bit() { ",4" } else { "" },
                    if c.scr.cmd23() { "yes" } else { "no" },
                    if c.scr.cmd20() { "yes" } else { "no" }
                );
                if let Some(s) = &c.status {
                    let _ = writeln!(
                        out,
                        "  sd-status: speed class {} uhs grade U{} video class {} app perf class A{} au {} KiB",
                        s.speed_class,
                        s.uhs_grade,
                        s.video_class,
                        s.app_perf_class,
                        s.au_size / 1024
                    );
                }
                let _ = writeln!(
                    out,
                    "  bus: {}-bit {} MHz mode {} signalling {} V (fallbacks {}{})",
                    c.bus_width,
                    c.clock / 1_000_000,
                    c.speed.name(),
                    if c.signal_1v8 { "1.8" } else { "3.3" },
                    c.mode_fallbacks,
                    if c.vs_failed { ", voltage switch failed" } else { "" }
                );
                let _ = writeln!(out, "  multi-block: {}", if c.cmd23 { "CMD23 pre-defined count" } else { "open-ended with CMD12" });
            }
            None => {
                let _ = writeln!(out, "  type: {} ({} addressing)", if i.kind == mmc::Kind::Mmc { "eMMC" } else { "SD" }, if i.high_capacity { "block" } else { "byte" });
                let _ = writeln!(out, "  bus: {}-bit {} MHz mode {:?}", i.bus_width, i.clock / 1_000_000, i.timing);
            }
        }
        let st = *self.stats.lock();
        let _ = writeln!(
            out,
            "  errors: timeouts {} crc/io {} retries {} recovered {} failed {}",
            st.timeouts,
            st.crc + st.io,
            st.retries,
            st.recovered,
            st.failed
        );
    }
}

impl BlockDev for Card {
    fn capacity_sectors(&self) -> u64 {
        self.sectors.load(Ordering::SeqCst)
    }
    fn read(&self, sector: u64, segs: &[(u64, usize)]) -> Result<(), Errno> {
        self.io(false, sector, segs)
    }
    fn write(&self, sector: u64, segs: &[(u64, usize)]) -> Result<(), Errno> {
        self.io(true, sector, segs)
    }
    fn writable(&self) -> bool {
        true
    }
}

/// The contents of /proc/sd.
pub fn proc_sd() -> String {
    let cards = CARDS.lock().clone();
    for c in &cards {
        c.refresh_status();
    }
    let mut out = String::new();
    if cards.is_empty() {
        out.push_str("no SD / eMMC card\n");
    }
    for c in cards {
        c.describe(&mut out);
    }
    out
}

/// Describe the result of a probe in one log line and register the disk.
#[allow(dead_code)] // (API for other card drivers, e.g. eMMC)
pub fn register_card(name: &str, tag: &str, base: u64, card: &mmc::Card, extra: &str, xfer: Box<dyn Xfer>) {
    register_card_ex(name, tag, base, card, None, extra, xfer)
}

/// `register_card` with the decoded SD card (for /proc/sd).
pub fn register_card_ex(name: &str, tag: &str, base: u64, card: &mmc::Card, sd: Option<sd_proto::Card>, extra: &str, xfer: Box<dyn Xfer>) {
    match &sd {
        Some(c) => crate::println!(
            "{}: {} at {:#x}{}: {} MiB, {} addressing, SD v{}, {}-bit, {} MHz, {}, {} V",
            tag,
            name,
            base,
            extra,
            card.sectors >> 11,
            if card.high_capacity { "block" } else { "byte" },
            c.csd.version,
            card.bus_width,
            card.clock / 1_000_000,
            c.speed.name(),
            if c.signal_1v8 { "1.8" } else { "3.3" }
        ),
        None => crate::println!(
            "{}: {} at {:#x}{}: {} MiB, {} addressing, {}, {}-bit, {} MHz, {:?}",
            tag,
            name,
            base,
            extra,
            card.sectors >> 11,
            if card.high_capacity { "block" } else { "byte" },
            if card.kind == mmc::Kind::Mmc { "eMMC" } else { "SD" },
            card.bus_width,
            card.clock / 1_000_000,
            card.timing
        ),
    }
    let c = Arc::new(Card::new(xfer, card.sectors));
    *c.info.lock() = Some(Info {
        name: String::from(name),
        tag: String::from(tag),
        base,
        extra: String::from(extra),
        kind: card.kind,
        high_capacity: card.high_capacity,
        bus_width: card.bus_width,
        clock: card.clock,
        timing: card.timing,
        sd,
    });
    CARDS.lock().push(c.clone());
    super::register_disk(String::from(name), c);
}

/// Bring up every SD host controller of the tree that has a card in it.  They become `mmcblk0`, `mmcblk1`.
pub fn probe(p: &Platform) -> usize {
    let _ = phys::alloc_frame; // (linked for the bounce frame of drivers::read_bytes)
    // Test hook: `sd.fault=N` makes the first N transfer attempts on the first card fail (error recovery test).
    if let Some(n) = p.bootargs().split_ascii_whitespace().find_map(|w| w.strip_prefix("sd.fault=")).and_then(|v| v.parse().ok()) {
        FAULT.store(n, Ordering::SeqCst);
    }
    let mut n = 0;
    // The Pi 3's SD slot is on SDHOST, not on the Arasan controller (that one carries the WiFi chip).
    if let Some(region) = p.sdhost {
        n += super::sdhost::probe(region, n);
    }
    // The BCM2711 / BCM2712 / generic controllers first: on a Pi 4 the legacy Arasan block next to them carries the WiFi chip.
    let mut list = p.sdhci;
    list[..p.nsdhci].sort_by_key(|d| d.kind == SdhciKind::Bcm2835);
    for d in &list[..p.nsdhci] {
        n += probe_one(d, n);
    }
    n
}

fn probe_one(d: &SdhciDesc, n: usize) -> usize {
    let region = d.region;
    let Ok(base) = paging::ioremap(region.start, region.len.max(0x100)) else { return 0 };
    let mut host = Host {
        base,
        kind: d.kind,
        caps: 0,
        caps1: 0,
        version: 0,
        width: 1,
        hs200_ok: d.hs200 && !d.no_1_8v,
        high_capacity: false,
        sd_uhs: d.sd_uhs,
        // UHS-I only where the controller itself can switch the signalling regulator and the board says it is wired for
        // it; the Pi's 1.8 V supply is behind the firmware, which this kernel cannot ask.
        vs_capable: d.kind == SdhciKind::Generic && !d.no_1_8v,
        cfg: mmc::Config { max_bus_width: 4, max_clock: 0, allow_hs: true, allow_hs200: false, allow_sd: true, allow_mmc: true },
        rca: 0,
        cmd23: false,
        cd_valid: false,
        fault: core::cell::Cell::new(0),
        marks: Marks::new(),
    };
    if let Err(e) = host.init_regs() {
        crate::println!("sdhci: controller at {:#x} ({:?}): reset failed (errno {})", region.start, d.kind, e.0);
        return 0;
    }
    // Bus width: the board's (`bus-width`), else what the controller advertises (8-bit bit, else 4).
    let wide = if d.bus_width != 0 { d.bus_width } else if host.caps & 1 << 18 != 0 { 8 } else { 4 };
    let cfg = mmc::Config {
        max_bus_width: wide,
        max_clock: d.max_freq,
        allow_hs: true,
        allow_hs200: host.hs200_ok,
        allow_sd: !d.no_sd,
        allow_mmc: !d.no_mmc,
    };
    host.cfg = cfg;
    match mmc::init_ex(&mut host, &cfg) {
        Ok((card, sd)) => {
            host.high_capacity = card.high_capacity;
            host.rca = card.rca;
            host.cmd23 = sd.as_ref().is_some_and(|c| c.cmd23);
            // A card-detect line that reads "inserted" while a card works is wired; one that reads "empty" is not (the
            // Pi's slots have none): ignore it then.
            host.fault.set(FAULT.swap(0, Ordering::SeqCst));
            host.cd_valid = !d.non_removable && host.rd(PRESENT) & 1 << 16 != 0;
            let name = alloc::format!("mmcblk{n}");
            if card.kind == mmc::Kind::Mmc {
                super::emmc::attach(&name, region.start, &card, &cfg, Box::new(host));
                return 1;
            }
            let extra = alloc::format!(" ({:?}, PIO)", d.kind);
            host.marks.report("sdhci");
            register_card_ex(&name, "sdhci", region.start, &card, sd, &extra, Box::new(host));
            1
        }
        Err(e) => {
            crate::println!("sdhci: controller at {:#x} ({:?}): no usable card ({:?}, errno {})", region.start, d.kind, e, errno_of(e).0);
            0
        }
    }
}
