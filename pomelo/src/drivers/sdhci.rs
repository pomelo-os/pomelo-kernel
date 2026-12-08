// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! SD host controller (SDHCI, PCI class 08:05) and SD memory cards.
//!
//! A polled driver for standard-register-set controllers.  Data moves by ADMA2
//! (32-bit descriptors) when the controller offers it, else by programmed I/O;
//! DMA goes through one 64 KiB bounce buffer allocated from `Dma` (so the IOMMU
//! maps it).  A buffer above 4 GiB is out of reach of 32-bit ADMA2, so it
//! selects programmed I/O instead.  Plain SDMA is deliberately not implemented:
//! an attempt failed validation against QEMU's emulation (multi-block transfers
//! returned stale sectors) and every controller from the last decade has ADMA2.
//!
//! Card side: CMD0/8, ACMD41 (SDSC, SDHC/SDXC), CID/CSD/RCA, 4-bit bus when the
//! SCR allows it, high-speed (50 MHz) via CMD6 when the card supports it;
//! single and multi-block transfers (auto-CMD12).  Not implemented: eMMC/MMC
//! cards, UHS-I voltage switching (cards stay on 3.3 V, up to 50 MHz), card
//! hot-plug, vendor quirks of non-standard controllers (Ricoh, O2Micro, ...).
//!
//! Tested against QEMU's `sdhci-pci` with an `sd-card`; real controllers
//! have not been tried (UNTESTED ON REAL HARDWARE).

use super::block::{self, BlockDevice, SECTOR_SIZE};
use super::igb::{pause_us, wait_for};
use super::pci::{self, Bar};
use super::virtio::{Dma, Mmio};
use crate::errno::*;
use crate::sync::Spinlock;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{Ordering, fence};

// Registers.
const BLOCK_SIZE: u64 = 0x04;
const BLOCK_COUNT: u64 = 0x06;
const ARGUMENT: u64 = 0x08;
const TRANSFER_MODE: u64 = 0x0c;
const COMMAND: u64 = 0x0e;
const RESPONSE: u64 = 0x10;
const BUFFER_PORT: u64 = 0x20;
const PRESENT_STATE: u64 = 0x24;
const HOST_CONTROL: u64 = 0x28;
const POWER_CONTROL: u64 = 0x29;
const CLOCK_CONTROL: u64 = 0x2c;
const TIMEOUT_CONTROL: u64 = 0x2e;
const SOFTWARE_RESET: u64 = 0x2f;
const INT_STATUS: u64 = 0x30;
const ERR_STATUS: u64 = 0x32;
const INT_ENABLE: u64 = 0x34;
const ERR_ENABLE: u64 = 0x36;
const SIGNAL_ENABLE: u64 = 0x38;
const CAPABILITIES: u64 = 0x40;
const ADMA_ERROR: u64 = 0x54;
const ADMA_ADDR: u64 = 0x58;
const HOST_VERSION: u64 = 0xfe;

const STATE_CMD_INHIBIT: u32 = 1 << 0;
const STATE_DAT_INHIBIT: u32 = 1 << 1;
const STATE_CARD_INSERTED: u32 = 1 << 16;
const STATE_WRITE_ENABLED: u32 = 1 << 19;

const INT_CMD_DONE: u16 = 1 << 0;
const INT_XFER_DONE: u16 = 1 << 1;
const INT_WRITE_READY: u16 = 1 << 4;
const INT_READ_READY: u16 = 1 << 5;
const INT_ERROR: u16 = 1 << 15;

const RESET_ALL: u8 = 1;
const RESET_CMD: u8 = 2;
const RESET_DAT: u8 = 4;

const CAP_ADMA2: u32 = 1 << 19;
const CAP_HS: u32 = 1 << 21;
const CAP_V33: u32 = 1 << 24;
const CAP_V30: u32 = 1 << 25;
const CAP_V18: u32 = 1 << 26;

// Command flags.
const R_NONE: u16 = 0;
const R_136: u16 = 1 | 8; // with CRC
const R1: u16 = 2 | 8 | 16;
const R1B: u16 = 3 | 8 | 16;
const R3: u16 = 2;
const DATA_PRESENT: u16 = 1 << 5;

const BOUNCE_PAGES: usize = 16;
const BOUNCE: usize = BOUNCE_PAGES * 4096;
const MAX_SECTORS: usize = BOUNCE / SECTOR_SIZE;
const MAX_SLOTS: usize = 4;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Mode {
    Adma2,
    Pio,
}

struct Host {
    regs: Mmio,
    version: u8,
    base_hz: u64,
    mode: Mode,
    bounce: Dma,
    table: Dma,
    rca: u32,
    high_capacity: bool,
    sectors: u64,
    read_only: bool,
    requests: u64,
    quiet: bool,
}

pub struct SdCard {
    name: String,
    host: Spinlock<Host>,
    sectors: u64,
    read_only: bool,
}

/// What a command moves, if anything.
enum Data<'a> {
    None,
    /// Small control reads (SCR, switch status) always use programmed I/O.
    ReadPio(&'a mut [u8]),
    /// Bulk transfer through the bounce buffer: sector count and direction.
    Bulk { sectors: usize, write: bool },
}

impl Host {
    fn reset(&self, mask: u8) {
        self.regs.write8(SOFTWARE_RESET, mask);
        wait_for(100, || self.regs.read8(SOFTWARE_RESET) & mask == 0);
    }

    /// Program the SD clock.  Base clock and divider rules differ between
    /// spec 1/2 (power-of-two divisors) and spec 3 (10-bit divided mode).
    fn set_clock(&self, hz: u64) -> bool {
        self.regs.write16(CLOCK_CONTROL, 0);
        let field: u16 = if self.version >= 2 {
            // Divided clock mode: f = base / (2 * N), N = 0 means no division.
            let n = if self.base_hz <= hz { 0 } else { self.base_hz.div_ceil(2 * hz) };
            let n = n.min(0x3ff) as u16;
            (n & 0xff) << 8 | (n >> 8 & 3) << 6
        } else {
            let mut div = 1u64;
            while div < 256 && self.base_hz / div > hz {
                div *= 2;
            }
            ((div / 2) as u16) << 8
        };
        self.regs.write16(CLOCK_CONTROL, field | 1);
        if !wait_for(20, || self.regs.read16(CLOCK_CONTROL) & 2 != 0) {
            return false;
        }
        self.regs.write16(CLOCK_CONTROL, field | 5);
        true
    }

    /// Recover from a failed command: reset the command and data circuits and
    /// forget pending status.
    fn recover(&self) {
        self.reset(RESET_CMD);
        self.reset(RESET_DAT);
        self.regs.write16(INT_STATUS, 0xffff);
        self.regs.write16(ERR_STATUS, 0xffff);
    }

    /// Wait for `bit` in the interrupt status; an error summary or time-out is a failure.
    fn wait_int(&self, bit: u16, ms: u64) -> Result<(), Errno> {
        let mut status = 0;
        let ok = wait_for(ms, || {
            status = self.regs.read16(INT_STATUS);
            status & (bit | INT_ERROR) != 0
        });
        if !ok {
            return Err(ETIMEDOUT);
        }
        if status & INT_ERROR != 0 {
            return Err(EIO);
        }
        Ok(())
    }

    /// Issue one command and, if it has a data phase, run it.  Returns the response words.
    fn command(&mut self, index: u8, arg: u32, flags: u16, data: Data) -> Result<[u32; 4], Errno> {
        let has_data = !matches!(data, Data::None);
        let busy = flags & 3 == 3;
        let mut inhibit = STATE_CMD_INHIBIT;
        if has_data || busy {
            inhibit |= STATE_DAT_INHIBIT;
        }
        if !wait_for(100, || self.regs.read32(PRESENT_STATE) & inhibit == 0) {
            self.recover();
            return Err(ETIMEDOUT);
        }
        self.regs.write16(INT_STATUS, 0xffff);
        self.regs.write16(ERR_STATUS, 0xffff);

        let mut mode: u16 = 0;
        let mut cmd_flags = flags;
        match &data {
            Data::None => {}
            Data::ReadPio(buf) => {
                self.regs.write16(BLOCK_SIZE, buf.len() as u16);
                self.regs.write16(BLOCK_COUNT, 1);
                mode = 1 << 4;
                cmd_flags |= DATA_PRESENT;
            }
            Data::Bulk { sectors, write } => {
                self.regs.write16(BLOCK_SIZE, 7 << 12 | SECTOR_SIZE as u16); // 512 KiB DMA boundary
                self.regs.write16(BLOCK_COUNT, *sectors as u16);
                if self.mode != Mode::Pio {
                    mode |= 1;
                }
                if *sectors > 1 {
                    mode |= 1 << 1 | 1 << 2 | 1 << 5; // block count, auto CMD12, multiple blocks
                }
                if !*write {
                    mode |= 1 << 4;
                }
                cmd_flags |= DATA_PRESENT;
                self.prepare_dma(*sectors * SECTOR_SIZE);
            }
        }
        self.regs.write8(TIMEOUT_CONTROL, 0x0e); // longest data time-out
        self.regs.write32(ARGUMENT, arg);
        self.regs.write16(TRANSFER_MODE, mode);
        fence(Ordering::SeqCst);
        self.regs.write16(COMMAND, (index as u16) << 8 | cmd_flags);

        if let Err(e) = self.wait_int(INT_CMD_DONE, 500) {
            self.recover();
            return Err(e);
        }
        self.regs.write16(INT_STATUS, INT_CMD_DONE);
        let mut resp = [0u32; 4];
        for (i, r) in resp.iter_mut().enumerate() {
            *r = self.regs.read32(RESPONSE + 4 * i as u64);
        }

        let result = match data {
            Data::None if busy => self.wait_int(INT_XFER_DONE, 2000),
            Data::None => Ok(()),
            Data::ReadPio(buf) => self.pio_read(buf),
            Data::Bulk { sectors, write } => self.bulk(sectors, write),
        };
        if let Err(e) = result {
            self.recover();
            return Err(e);
        }
        self.regs.write16(INT_STATUS, 0xffff);
        Ok(resp)
    }

    fn pio_read(&self, buf: &mut [u8]) -> Result<(), Errno> {
        self.wait_int(INT_READ_READY, 500)?;
        self.regs.write16(INT_STATUS, INT_READ_READY);
        for chunk in buf.chunks_mut(4) {
            let w = self.regs.read32(BUFFER_PORT).to_le_bytes();
            chunk.copy_from_slice(&w[..chunk.len()]);
        }
        self.wait_int(INT_XFER_DONE, 500)
    }

    fn prepare_dma(&self, bytes: usize) {
        let pa = self.bounce.phys();
        let ctrl = self.regs.read8(HOST_CONTROL) & !(3 << 3);
        match self.mode {
            Mode::Adma2 => {
                // One descriptor: valid | end | transfer; a length of 0 means 64 KiB.
                let len = if bytes >= 65536 { 0 } else { bytes as u32 };
                self.table.write32(0, 0x23 | len << 16);
                self.table.write32(4, pa as u32);
                fence(Ordering::Release);
                self.regs.write8(HOST_CONTROL, ctrl | 2 << 3);
                self.regs.write32(ADMA_ADDR, self.table.phys() as u32);
                self.regs.write32(ADMA_ADDR + 4, 0);
            }
            Mode::Pio => self.regs.write8(HOST_CONTROL, ctrl),
        }
    }

    /// Data phase of a bulk transfer (the command was accepted).
    fn bulk(&self, sectors: usize, write: bool) -> Result<(), Errno> {
        let ms = 1000 + sectors as u64 * 20;
        match self.mode {
            Mode::Adma2 => {
                let r = self.wait_int(INT_XFER_DONE, ms);
                if r.is_err() && self.regs.read32(ADMA_ERROR) & 7 != 0 {
                    return Err(EIO);
                }
                r
            }
            Mode::Pio => {
                let (ready, _) = if write { (INT_WRITE_READY, ()) } else { (INT_READ_READY, ()) };
                for s in 0..sectors {
                    self.wait_int(ready, 500)?;
                    self.regs.write16(INT_STATUS, ready);
                    for w in 0..SECTOR_SIZE / 4 {
                        let at = s * SECTOR_SIZE + w * 4;
                        if write {
                            self.regs.write32(BUFFER_PORT, self.bounce.read32(at));
                        } else {
                            self.bounce.write32(at, self.regs.read32(BUFFER_PORT));
                        }
                    }
                }
                self.wait_int(INT_XFER_DONE, 1000)
            }
        }
    }

    fn app_command(&mut self, index: u8, arg: u32, flags: u16, data: Data) -> Result<[u32; 4], Errno> {
        self.command(55, self.rca << 16, R1, Data::None)?;
        self.command(index, arg, flags, data)
    }

    /// Card status (R1) error bits that make a transfer unusable.
    fn status_ok(status: u32) -> bool {
        status & 0xfdf9_8008 == 0
    }

    /// Wait until the card is back in the transfer state and ready for data.
    fn wait_ready(&mut self, ms: u64) -> Result<(), Errno> {
        let mut deadline = super::Deadline::after_ms(ms);
        loop {
            let r = self.command(13, self.rca << 16, R1, Data::None)?;
            let state = (r[0] >> 9) & 0xf;
            if r[0] & (1 << 8) != 0 && state == 4 {
                return if Self::status_ok(r[0]) { Ok(()) } else { Err(EIO) };
            }
            if deadline.expired() {
                return Err(ETIMEDOUT);
            }
            pause_us(200);
        }
    }

    /// Move `sectors` sectors between the card and the bounce buffer.
    fn transfer(&mut self, lba: u64, sectors: usize, write: bool) -> Result<(), Errno> {
        debug_assert!(sectors >= 1 && sectors <= MAX_SECTORS);
        let arg = if self.high_capacity { lba } else { lba * SECTOR_SIZE as u64 };
        let arg = u32::try_from(arg).map_err(|_| EINVAL)?;
        let index = match (write, sectors > 1) {
            (false, false) => 17,
            (false, true) => 18,
            (true, false) => 24,
            (true, true) => 25,
        };
        self.requests += 1;
        let r = self.command(index, arg, R1, Data::Bulk { sectors, write })?;
        if !Self::status_ok(r[0]) {
            return Err(EIO);
        }
        self.wait_ready(if write { 1000 } else { 200 })
    }

    fn init_card(&mut self) -> Result<(), Errno> {
        self.command(0, 0, R_NONE, Data::None)?;
        pause_us(2000);
        // Voltage check: a v2.0+ card echoes the pattern.
        let v2 = match self.command(8, 0x1aa, R1, Data::None) {
            Ok(r) if r[0] & 0xfff == 0x1aa => true,
            Ok(_) => return Err(ENODEV),
            Err(_) => {
                self.recover();
                false
            }
        };
        let mut ocr = 0u32;
        let mut deadline = super::Deadline::after_ms(1500);
        loop {
            let arg = 0x00ff_8000 | if v2 { 1 << 30 } else { 0 };
            let r = match self.app_command(41, arg, R3, Data::None) {
                Ok(r) => r,
                Err(_) => {
                    // No answer to CMD55/ACMD41: not an SD card (MMC cards are not supported).
                    return Err(ENODEV);
                }
            };
            if r[0] & (1 << 31) != 0 {
                ocr = r[0];
                break;
            }
            if deadline.expired() {
                return Err(ETIMEDOUT);
            }
            pause_us(10_000);
        }
        self.high_capacity = ocr & (1 << 30) != 0;
        self.command(2, 0, R_136, Data::None)?; // CID (identification not used)
        let r = self.command(3, 0, R1, Data::None)?;
        self.rca = r[0] >> 16;
        if self.rca == 0 {
            return Err(EIO);
        }
        let r = self.command(9, self.rca << 16, R_136, Data::None)?;
        // The controller strips the CRC byte: realign to spec bit numbering.
        let csd = ((r[3] as u128) << 96 | (r[2] as u128) << 64 | (r[1] as u128) << 32 | r[0] as u128) << 8;
        let bits = |hi: u32, lo: u32| ((csd >> lo) & ((1u128 << (hi - lo + 1)) - 1)) as u64;
        self.sectors = match bits(127, 126) {
            0 => {
                let c_size = bits(73, 62);
                let mult = bits(49, 47);
                let len = bits(83, 80);
                if len < 9 || len > 12 {
                    return Err(EIO);
                }
                (c_size + 1) << (mult + 2) << (len - 9)
            }
            1 => (bits(69, 48) + 1) * 1024,
            _ => return Err(ENODEV),
        };
        if self.sectors == 0 {
            return Err(EIO);
        }
        self.command(7, self.rca << 16, R1B, Data::None)?;

        // SCR: supported bus widths and spec version.
        let mut scr = [0u8; 8];
        self.app_command(51, 0, R1, Data::ReadPio(&mut scr))?;
        let spec = scr[0] & 0xf;
        let four_bit = scr[1] & 4 != 0;
        if four_bit {
            self.app_command(6, 2, R1, Data::None)?;
            self.regs.write8(HOST_CONTROL, self.regs.read8(HOST_CONTROL) | 2);
        }
        self.command(16, SECTOR_SIZE as u32, R1, Data::None)?;

        // Default speed first, then high speed if both sides can.
        let mut hz = 25_000_000;
        if spec >= 1 && self.regs.read32(CAPABILITIES) & CAP_HS != 0 && self.high_speed().unwrap_or(false) {
            hz = 50_000_000;
        }
        if !self.set_clock(hz) {
            return Err(EIO);
        }
        Ok(())
    }

    /// CMD6: switch the card to high speed.  Ok(false) if it declines.
    fn high_speed(&mut self) -> Result<bool, Errno> {
        let mut status = [0u8; 64];
        self.command(6, 0x00ff_fff1, R1, Data::ReadPio(&mut status))?; // check function support
        let supported = (status[12] as u16) << 8 | status[13] as u16;
        if supported & 2 == 0 {
            return Ok(false);
        }
        self.command(6, 0x80ff_fff1, R1, Data::ReadPio(&mut status))?; // switch
        if status[16] & 0xf != 1 {
            return Ok(false);
        }
        // The card switched: let the card settle, then tell the host.
        pause_us(10_000);
        self.regs.write8(HOST_CONTROL, self.regs.read8(HOST_CONTROL) | 4);
        Ok(true)
    }

    fn power_down(&mut self) {
        if self.quiet {
            return;
        }
        self.quiet = true;
        self.regs.write16(CLOCK_CONTROL, 0);
        self.regs.write8(POWER_CONTROL, 0);
        self.reset(RESET_ALL);
        // The DMA engine is idle after a reset; the buffers can go.
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        self.power_down();
    }
}

impl BlockDevice for SdCard {
    fn name(&self) -> &str {
        &self.name
    }

    fn capacity_sectors(&self) -> u64 {
        self.sectors
    }

    fn read_only(&self) -> bool {
        self.read_only
    }

    fn read(&self, offset: u64, buf: &mut [u8]) -> Result<(), Errno> {
        if offset.checked_add(buf.len() as u64).is_none_or(|e| e > self.sectors * SECTOR_SIZE as u64) {
            return Err(EINVAL);
        }
        let mut host = self.host.lock();
        let mut done = 0;
        while done < buf.len() {
            let at = offset + done as u64;
            let first = at / SECTOR_SIZE as u64;
            let skip = (at % SECTOR_SIZE as u64) as usize;
            let want = (buf.len() - done).min(MAX_SECTORS * SECTOR_SIZE - skip);
            let n = (skip + want).div_ceil(SECTOR_SIZE);
            host.transfer(first, n, false)?;
            host.bounce.read(skip, &mut buf[done..done + want]);
            done += want;
        }
        Ok(())
    }

    fn write(&self, offset: u64, buf: &[u8]) -> Result<(), Errno> {
        if self.read_only {
            return Err(EROFS);
        }
        if offset.checked_add(buf.len() as u64).is_none_or(|e| e > self.sectors * SECTOR_SIZE as u64) {
            return Err(EINVAL);
        }
        let mut host = self.host.lock();
        let mut done = 0;
        while done < buf.len() {
            let at = offset + done as u64;
            let first = at / SECTOR_SIZE as u64;
            let skip = (at % SECTOR_SIZE as u64) as usize;
            let want = (buf.len() - done).min(MAX_SECTORS * SECTOR_SIZE - skip);
            let n = (skip + want).div_ceil(SECTOR_SIZE);
            if skip != 0 || (skip + want) % SECTOR_SIZE != 0 {
                // Partial sectors at either end: merge into what the card holds.
                host.transfer(first, n, false)?;
            }
            host.bounce.write(skip, &buf[done..done + want]);
            host.transfer(first, n, true)?;
            done += want;
        }
        Ok(())
    }

    fn requests(&self) -> u64 {
        self.host.lock().requests
    }
}

static HOSTS: Spinlock<Vec<Arc<SdCard>>> = Spinlock::new(Vec::new());

fn start(dev: pci::Device, slot: u8, bar: u8) -> Result<Host, Errno> {
    let Some(Bar::Memory { addr, size, .. }) = dev.bar(bar) else { return Err(ENODEV) };
    if size < 0x100 {
        return Err(ENODEV);
    }
    // Safety: the range is inside a memory BAR of this device.
    let regs = unsafe { Mmio::map_bar(addr, 0x100)? };
    let version = (regs.read16(HOST_VERSION) & 0xff) as u8;
    let caps = regs.read32(CAPABILITIES);
    if regs.read16(HOST_VERSION) == 0xffff || caps == !0 {
        return Err(ENODEV);
    }
    let _ = slot;
    let base_mhz = if version >= 2 { caps >> 8 & 0xff } else { caps >> 8 & 0x3f } as u64;
    if base_mhz == 0 {
        println!("sdhci: base clock not reported by the controller (needs a platform quirk)");
        return Err(ENODEV);
    }
    dev.enable(true, false, true);
    // Reset everything, then see whether there is a card at all.
    regs.write8(SOFTWARE_RESET, RESET_ALL);
    if !wait_for(100, || regs.read8(SOFTWARE_RESET) & RESET_ALL == 0) {
        return Err(ETIMEDOUT);
    }
    if regs.read32(PRESENT_STATE) & STATE_CARD_INSERTED == 0 {
        return Err(ENXIO);
    }
    let bounce = Dma::alloc(BOUNCE_PAGES)?;
    let table = Dma::alloc(1)?;
    let reachable = bounce.phys() + BOUNCE as u64 <= 1 << 32 && table.phys() + 4096 <= 1 << 32;
    let mode = if !reachable {
        Mode::Pio
    } else if caps & CAP_ADMA2 != 0 {
        Mode::Adma2
    } else {
        Mode::Pio
    };
    let mut host = Host {
        regs,
        version,
        base_hz: base_mhz * 1_000_000,
        mode,
        bounce,
        table,
        rca: 0,
        high_capacity: false,
        sectors: 0,
        read_only: false,
        requests: 0,
        quiet: false,
    };
    // Status bits on, interrupt signals off (polled).
    host.regs.write16(INT_ENABLE, 0x00ff);
    host.regs.write16(ERR_ENABLE, 0x03ff);
    host.regs.write16(SIGNAL_ENABLE, 0);
    host.regs.write16(0x3e, 0); // host control 2: legacy signalling, default speed
    // Power: the highest voltage the controller offers, in the order a card expects first.
    let vsel = if caps & CAP_V33 != 0 {
        7
    } else if caps & CAP_V30 != 0 {
        6
    } else if caps & CAP_V18 != 0 {
        5
    } else {
        return Err(ENODEV);
    };
    host.regs.write8(POWER_CONTROL, vsel << 1);
    host.regs.write8(POWER_CONTROL, vsel << 1 | 1);
    pause_us(10_000);
    if !host.set_clock(400_000) {
        return Err(EIO);
    }
    pause_us(2000); // 74+ clocks before the first command
    host.init_card()?;
    host.read_only = host.regs.read32(PRESENT_STATE) & STATE_WRITE_ENABLED == 0;
    Ok(host)
}

pub fn init() {
    let mut index = 0;
    for dev in pci::devices() {
        if (dev.class, dev.subclass) != (0x08, 0x05) {
            continue;
        }
        // Slot information: number of slots and the BAR of the first.
        let info = dev.read8(0x40);
        let slots = ((info >> 4 & 7) as usize + 1).min(MAX_SLOTS);
        let first_bar = info & 7;
        for slot in 0..slots {
            let name = alloc::format!("mmcblk{}", index);
            match start(dev, slot as u8, first_bar + slot as u8) {
                Ok(host) => {
                    index += 1;
                    let card = Arc::new(SdCard { name: name.clone(), sectors: host.sectors, read_only: host.read_only, host: Spinlock::new(host) });
                    {
                        let h = card.host.lock();
                        println!(
                            "{}: SD {}, {} MiB, {}-bit bus, {} via {:?}{}",
                            name,
                            if h.high_capacity { "HC/XC" } else { "SC" },
                            h.sectors / 2048,
                            if h.regs.read8(HOST_CONTROL) & 2 != 0 { 4 } else { 1 },
                            if h.regs.read8(HOST_CONTROL) & 4 != 0 { "50 MHz" } else { "25 MHz" },
                            h.mode,
                            if h.read_only { ", write-protected" } else { "" }
                        );
                    }
                    HOSTS.lock().push(card.clone());
                    block::register(card);
                }
                Err(e) if e == ENXIO => println!("sdhci {:02x}:{:02x}.{} slot {}: no card", dev.bus, dev.dev, dev.func, slot),
                Err(e) => println!("sdhci {:02x}:{:02x}.{} slot {}: cannot start (errno {})", dev.bus, dev.dev, dev.func, slot, e.0),
            }
        }
    }
}

/// Power the controllers down and free their buffers (after `block::clear`).
pub fn shutdown() {
    let hosts = core::mem::take(&mut *HOSTS.lock());
    for card in hosts {
        if Arc::strong_count(&card) != 1 {
            println!("{}: still in use at shutdown", card.name);
        }
        card.host.lock().power_down();
    }
}

// ---------------------------------------------------------------------------
// Self-test (kernel command line: `sd.selftest=<disk name>`, e.g. `mmcblk0`).
// ---------------------------------------------------------------------------

fn fnv(data: &[u8]) -> u64 {
    data.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, &b| (h ^ b as u64).wrapping_mul(0x100_0000_01b3))
}

/// Destructive: random reads and writes (unaligned, spanning transfer chunks)
/// against a shadow copy in RAM, then the FNV-1a hash of the first 2 MiB (and
/// of a region at 3 GiB on big cards) is printed for the host to compare with
/// the image file.  `tools/sd-test.py` runs it.
pub fn boot_args(cmdline: &str) {
    for word in cmdline.split_ascii_whitespace() {
        if let Some(name) = word.strip_prefix("sd.selftest=") {
            self_test(name);
        }
    }
}

fn self_test(name: &str) {
    let names = block::node_names();
    let Some(dev) = block::devices().into_iter().zip(names).find(|(_, n)| n == name).map(|(d, _)| d) else {
        println!("sd-selftest: no disk named {}", name);
        return;
    };
    const REGION: usize = 2 << 20;
    let mut rng = 0x1234_5678_9abc_def1u64;
    let mut next = move || {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    };
    let mut fail = 0;
    let mut check = |ok: bool, what: &str| {
        if !ok {
            println!("sd-selftest: FAIL {}", what);
            fail += 1;
        }
    };
    let mut shadow: Vec<u8> = (0..REGION).map(|i| (i * 131 + 9 * 7 + (i >> 8)) as u8).collect();
    check(dev.write(0, &shadow).is_ok(), "initial fill");
    for n in 0..300 {
        let len = match next() % 4 {
            0 => 1 + (next() % 20) as usize,
            1 => 1 + (next() % 1500) as usize,
            2 => 1 + (next() % 70_000) as usize,
            _ => 1 + (next() % 200_000) as usize,
        };
        let at = (next() % (REGION - len) as u64) as usize;
        let data: Vec<u8> = (0..len).map(|i| (i as u64 ^ next()) as u8).collect();
        shadow[at..at + len].copy_from_slice(&data);
        let w = dev.write(at as u64, &data);
        if let Err(e) = w {
            println!("sd-selftest: write at {} len {} failed: errno {}", at, len, e.0);
        }
        check(w.is_ok(), "random write");
        if n % 25 == 0 {
            let rlen = 1 + (next() % 150_000) as usize;
            let rat = (next() % (REGION - rlen) as u64) as usize;
            let mut back = alloc::vec![0u8; rlen];
            let ok = dev.read(rat as u64, &mut back).is_ok() && back == shadow[rat..rat + rlen];
            check(ok, "random read");
        }
    }
    let mut all = alloc::vec![0u8; REGION];
    check(dev.read(0, &mut all).is_ok() && all == shadow, "full read-back");
    println!("sd-selftest: shadow {:016x}", fnv(&shadow));
    let cap = dev.capacity_sectors() * SECTOR_SIZE as u64;
    check(dev.read(cap - 100, &mut [0u8; 200]).is_err(), "read past the end is refused");
    if cap > (3u64 << 30) + (1 << 20) {
        let high: Vec<u8> = (0..70_000usize).map(|i| (i * 17 + 5) as u8).collect();
        check(dev.write((3 << 30) + 5, &high).is_ok(), "high write");
        let mut back = alloc::vec![0u8; high.len()];
        check(dev.read((3 << 30) + 5, &mut back).is_ok() && back == high, "high read-back");
        println!("sd-selftest: high {:016x}", fnv(&high));
    }
    // Sequential throughput (8 MiB each way, in 64 KiB requests).
    let mut chunk = alloc::vec![0x5au8; 64 << 10];
    let t0 = crate::arch::pic::now_ns();
    for i in 0..128u64 {
        let _ = dev.write((8 << 20) + i * chunk.len() as u64, &chunk);
    }
    let t1 = crate::arch::pic::now_ns();
    for i in 0..128u64 {
        let _ = dev.read((8 << 20) + i * chunk.len() as u64, &mut chunk);
    }
    let t2 = crate::arch::pic::now_ns();
    // MiB/s in tenths: 8 MiB over `ns` nanoseconds.
    let rate = |ns: u64| 80_000_000_000 / ns.max(1);
    println!(
        "sd-selftest: sequential write {}.{} MiB/s, read {}.{} MiB/s (8 MiB, 64 KiB requests)",
        rate(t1 - t0) / 10, rate(t1 - t0) % 10, rate(t2 - t1) / 10, rate(t2 - t1) % 10
    );
    println!("sd-selftest: {} ({} requests)", if fail == 0 { "PASSED" } else { "FAILED" }, dev.requests());
}
