// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! AHCI: Serial ATA disks behind an AHCI 1.x host bus adapter (HBA).
//!
//! The HBA is a PCI function of class 01:06:01 whose registers ("ABAR") sit
//! in BAR5.  Each of its up to 32 ports talks to one device through three
//! pieces of DMA memory that the driver provides:
//!
//! * the **command list**: 32 command headers, one per command slot;
//! * the **received-FIS area**, where the HBA stores what the device sends;
//! * a **command table** per slot: the command FIS (the ATA task file) and
//!   the PRDT, a scatter list of physical data buffers.
//!
//! This driver is synchronous and polled, like virtio-blk: one command is in
//! flight per port (slot 0 only), the caller spins on `PxCI` until the HBA
//! clears the slot's bit.  Interrupts stay disabled at every level (`GHC.IE`,
//! `PxIE`, PCI INTx).  Data is bounced through DMA memory owned by the port,
//! because callers' buffers are not physically contiguous; the bounce buffer
//! is a handful of separately allocated chunks, one PRDT entry each, so no
//! large contiguous allocation is needed.
//!
//! The device and the HBA are not trusted: port counts, IDENTIFY data,
//! transferred byte counts and task-file status are all validated, every wait
//! is bounded by a [`Deadline`], and a command that fails or hangs puts the
//! port through error recovery instead of wedging it.
//!
//! Not implemented: NCQ (and any queueing - one command at a time), port
//! multipliers, hot-plug, link/device power management, ATAPI (such devices
//! are skipped), TRIM, SMART, 28-bit-only or PIO-only disks.

use super::Deadline;
use super::block::{self, BlockDevice, SECTOR_SIZE};
use super::pci::{self, Bar};
use super::virtio::Dma;
use crate::arch::cpu;
use crate::errno::*;
use crate::mm::paging::{self, PAGE_SIZE};
use crate::sync::Spinlock;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{Ordering, fence};

// --- HBA registers (AHCI 1.3.1 section 3.1) ---------------------------------
const HBA_CAP: u64 = 0x00;
const HBA_GHC: u64 = 0x04;
const HBA_IS: u64 = 0x08;
const HBA_PI: u64 = 0x0c;
const HBA_VS: u64 = 0x10;
const HBA_CAP2: u64 = 0x24;
const HBA_BOHC: u64 = 0x28;

const CAP_SCLO: u32 = 1 << 24;
const CAP_S64A: u32 = 1 << 31;
const CAP2_BOH: u32 = 1 << 0;
const GHC_HR: u32 = 1 << 0;
const GHC_IE: u32 = 1 << 1;
const GHC_AE: u32 = 1 << 31;
const BOHC_BOS: u32 = 1 << 0;
const BOHC_OOS: u32 = 1 << 1;
const BOHC_BB: u32 = 1 << 4;

// --- Port registers (section 3.3), relative to the port's block -------------
const PORT_BASE: u64 = 0x100;
const PORT_SIZE: u64 = 0x80;
const MAX_PORTS: u64 = 32;

const PX_CLB: u64 = 0x00;
const PX_CLBU: u64 = 0x04;
const PX_FB: u64 = 0x08;
const PX_FBU: u64 = 0x0c;
const PX_IS: u64 = 0x10;
const PX_IE: u64 = 0x14;
const PX_CMD: u64 = 0x18;
const PX_TFD: u64 = 0x20;
const PX_SIG: u64 = 0x24;
const PX_SSTS: u64 = 0x28;
const PX_SCTL: u64 = 0x2c;
const PX_SERR: u64 = 0x30;
const PX_CI: u64 = 0x38;

const CMD_ST: u32 = 1 << 0;
const CMD_ATAPI: u32 = 1 << 24;
const CMD_SUD: u32 = 1 << 1;
const CMD_POD: u32 = 1 << 2;
const CMD_CLO: u32 = 1 << 3;
const CMD_FRE: u32 = 1 << 4;
const CMD_FR: u32 = 1 << 14;
const CMD_CR: u32 = 1 << 15;
const CMD_ICC_MASK: u32 = 0xf << 28;
const CMD_ICC_ACTIVE: u32 = 1 << 28;

/// Interrupt status bits that mean the command in flight is lost: overflow,
/// interface fatal, host bus data, host bus fatal, task file error.
const IS_OFS: u32 = 1 << 24;
const IS_IFS: u32 = 1 << 27;
const IS_HBDS: u32 = 1 << 28;
const IS_HBFS: u32 = 1 << 29;
const IS_TFES: u32 = 1 << 30;
const IS_ERRORS: u32 = IS_OFS | IS_IFS | IS_HBDS | IS_HBFS | IS_TFES;

// Task file (PxTFD): status in bits 7:0, error register in bits 15:8.
const TFD_ERR: u32 = 1 << 0;
const TFD_DRQ: u32 = 1 << 3;
const TFD_DF: u32 = 1 << 5;
const TFD_BSY: u32 = 1 << 7;

const SSTS_DET_MASK: u32 = 0xf;
const SSTS_DET_NONE: u32 = 0;
const SSTS_DET_READY: u32 = 3;
const SSTS_DET_OFFLINE: u32 = 4;
const SSTS_IPM_ACTIVE: u32 = 1;

const SIG_ATA: u32 = 0x0000_0101;
const SIG_ATAPI: u32 = 0xeb14_0101;
const SIG_ENCLOSURE: u32 = 0xc33c_0101;
const SIG_MULTIPLIER: u32 = 0x9669_0101;

// --- ATA ---------------------------------------------------------------------
const ATA_READ_DMA_EXT: u8 = 0x25;
const ATA_WRITE_DMA_EXT: u8 = 0x35;
const ATA_FLUSH_CACHE: u8 = 0xe7;
const ATA_FLUSH_CACHE_EXT: u8 = 0xea;
const ATA_IDENTIFY: u8 = 0xec;
const FIS_H2D: u8 = 0x27;
/// "This FIS carries a command" (as opposed to a device-control update).
const FIS_H2D_COMMAND: u8 = 0x80;
/// Device register: LBA addressing.
const DEVICE_LBA: u8 = 0x40;
const IDENTIFY_BYTES: usize = 512;
// --- ATAPI (optical drives, read-only) ---------------------------------------------
/// PACKET command; the 12-byte SCSI command block goes to the command table at +0x40.
const ATA_PACKET: u8 = 0xa0;
const ATA_IDENTIFY_PACKET: u8 = 0xa1;
const SCSI_TEST_UNIT_READY: u8 = 0x00;
const SCSI_READ_CAPACITY_10: u8 = 0x25;
const SCSI_READ_10: u8 = 0x28;
/// ATAPI logical block size of CD/DVD media.
const ATAPI_BLOCK: usize = 2048;
/// Command header flag "A": the command table holds an ATAPI command.
const HDR_ATAPI: u32 = 1 << 5;
const ACMD_OFFSET: usize = 0x40;

// --- Per-port DMA memory -------------------------------------------------------
// One page holds everything the HBA needs besides the data: only slot 0 is
// used, so one command table is enough.
/// Command list: 32 headers of 32 bytes, 1 KiB-aligned.
const LIST_OFFSET: usize = 0x000;
/// Received-FIS area: 256 bytes, 256-byte aligned.
const RFIS_OFFSET: usize = 0x400;
/// Command table of slot 0, 128-byte aligned: command FIS at +0, ATAPI
/// command at +0x40 (unused), PRDT at +0x80.
const TABLE_OFFSET: usize = 0x800;
const TABLE_PRDT: usize = 0x80;
const PRD_SIZE: usize = 16;
const CFIS_LEN: usize = 20;

/// The bounce buffer: `BOUNCE_CHUNKS` separately allocated runs of
/// `CHUNK_PAGES` frames.  Their sum bounds the size of one command (1 MiB).
const CHUNK_PAGES: usize = 32;
const CHUNK_BYTES: usize = CHUNK_PAGES * PAGE_SIZE as usize;
const BOUNCE_CHUNKS: usize = 8;
const BOUNCE_BYTES: usize = CHUNK_BYTES * BOUNCE_CHUNKS;
/// A PRDT entry describes at most 4 MiB (22-bit byte count).
const PRD_MAX_BYTES: usize = 4 << 20;
const _: () = assert!(CHUNK_BYTES <= PRD_MAX_BYTES && CHUNK_BYTES % 4096 == 0);
const _: () = assert!(TABLE_OFFSET + TABLE_PRDT + BOUNCE_CHUNKS * PRD_SIZE <= PAGE_SIZE as usize);
// A command's sector count must fit the 16-bit count field even for the
// smallest sectors.
const _: () = assert!(BOUNCE_BYTES / 512 <= 0xffff);

// --- Time-outs -------------------------------------------------------------------
/// Reads, writes, IDENTIFY.  A healthy disk answers in milliseconds; a real
/// one may need seconds for its internal retries on a bad sector.
const COMMAND_TIMEOUT_MS: u64 = 10_000;
/// Writing out a large cache can legitimately take long.
const FLUSH_TIMEOUT_MS: u64 = 30_000;
/// For the command and FIS engines to stop (the specification allows 500 ms).
const STOP_TIMEOUT_MS: u64 = 500;
/// For the link to come up after a reset or spin-up.
const LINK_TIMEOUT_MS: u64 = 1000;
/// For a device that was just detected to appear at all.
const PRESENCE_TIMEOUT_MS: u64 = 25;
/// For the device to drop BSY/DRQ after power-on or reset (spin-up).
const READY_TIMEOUT_MS: u64 = 10_000;
const HANDOFF_TIMEOUT_MS: u64 = 25;
const HANDOFF_BUSY_TIMEOUT_MS: u64 = 2000;

/// Failed commands reported on the console (per disk) before going quiet.
const MAX_LOGGED_ERRORS: u64 = 16;
/// More controllers than this are ignored.
const MAX_CONTROLLERS: usize = 8;

// ---------------------------------------------------------------------------
// Registers.
// ---------------------------------------------------------------------------

/// The mapped ABAR.  Accesses are volatile and bounds-checked; offsets are
/// driver constants, or port offsets validated with [`Mmio::covers`] when the
/// ports are enumerated, so an out-of-range access is a driver bug.
#[derive(Clone, Copy)]
struct Mmio {
    base: u64,
    len: u64,
}

impl Mmio {
    fn covers(&self, offset: u64, size: u64) -> bool {
        offset.checked_add(size).is_some_and(|end| end <= self.len)
    }

    fn at(&self, offset: u64) -> u64 {
        assert!(self.covers(offset, 4) && offset % 4 == 0, "ahci: register access at {offset:#x} outside the ABAR");
        self.base + offset
    }

    fn read32(&self, offset: u64) -> u32 {
        // Safety: `at` proved the access lies inside the mapping created by
        // `ioremap` in `start_controller`, which stays valid forever.
        unsafe { (self.at(offset) as *const u32).read_volatile() }
    }

    fn write32(&self, offset: u64, value: u32) {
        // Safety: as for `read32`.
        unsafe { (self.at(offset) as *mut u32).write_volatile(value) }
    }
}

/// The register block of one port.
#[derive(Clone, Copy)]
struct PortRegs {
    mmio: Mmio,
    base: u64,
}

impl PortRegs {
    fn read(&self, reg: u64) -> u32 {
        self.mmio.read32(self.base + reg)
    }

    fn write(&self, reg: u64, value: u32) {
        self.mmio.write32(self.base + reg, value)
    }

    fn det(&self) -> u32 {
        self.read(PX_SSTS) & SSTS_DET_MASK
    }

    /// True while the device holds BSY or DRQ (it owns the task file).
    fn busy(&self) -> bool {
        self.read(PX_TFD) & (TFD_BSY | TFD_DRQ) != 0
    }
}

/// Poll `cond` for at most `ms` milliseconds.  The condition is tried before
/// any clock is set up: on the common path (it already holds) this costs one
/// register read, which keeps probing empty ports free.
fn wait_until(ms: u64, mut cond: impl FnMut() -> bool) -> bool {
    if cond() {
        return true;
    }
    let mut deadline = Deadline::after_ms(ms);
    loop {
        if cond() {
            return true;
        }
        if deadline.expired() {
            return cond();
        }
        core::hint::spin_loop();
    }
}

fn delay_ms(ms: u64) {
    let mut deadline = Deadline::after_ms(ms);
    while !deadline.expired() {
        core::hint::spin_loop();
    }
}

/// DMA memory the HBA can address: anywhere if it does 64-bit addressing
/// (`CAP.S64A`), below 4 GiB otherwise.  The frame allocator has no notion of
/// zones, so on a 32-bit-only HBA memory that happens to lie higher is
/// refused rather than silently truncated.
fn alloc_dma(pages: usize, s64a: bool) -> Result<Dma, Errno> {
    let dma = Dma::alloc(pages)?;
    let end = dma.phys().checked_add(dma.len() as u64).ok_or(ENOMEM)?;
    if !s64a && end > 1 << 32 {
        return Err(ENOMEM);
    }
    Ok(dma)
}

// ---------------------------------------------------------------------------
// IDENTIFY DEVICE.
// ---------------------------------------------------------------------------

/// What the driver needs to know from the 512 bytes of IDENTIFY DEVICE data.
struct Identity {
    model: [u8; 40],
    serial: [u8; 20],
    firmware: [u8; 8],
    /// Number of logical sectors (48-bit).
    sectors: u64,
    /// Bytes per logical sector: 512 or 4096.
    sector_size: usize,
    /// The flush command the device implements, if any.
    flush: Option<u8>,
}

fn id_word(data: &[u8; IDENTIFY_BYTES], index: usize) -> u16 {
    match (data.get(index * 2), data.get(index * 2 + 1)) {
        (Some(&lo), Some(&hi)) => u16::from_le_bytes([lo, hi]),
        _ => 0,
    }
}

/// Copy an ATA string: big-endian byte pairs in little-endian words, padded
/// with spaces.  Whatever the device put there comes out as printable ASCII.
fn id_string(data: &[u8; IDENTIFY_BYTES], first_word: usize, out: &mut [u8]) {
    for (i, slot) in out.iter_mut().enumerate() {
        let b = data.get(first_word * 2 + (i ^ 1)).copied().unwrap_or(b' ');
        *slot = if (0x20..=0x7e).contains(&b) { b } else { b' ' };
    }
}

/// A sanitised ATA string as text, without the padding.
fn text(s: &[u8]) -> &str {
    core::str::from_utf8(s).unwrap_or("").trim()
}

/// Validate IDENTIFY DEVICE data and extract the interesting parts.
fn parse_identify(data: &[u8; IDENTIFY_BYTES]) -> Result<Identity, &'static str> {
    // Word 255: an optional signature + checksum over the whole structure.
    if data[510] == 0xa5 && data.iter().fold(0u8, |sum, &b| sum.wrapping_add(b)) != 0 {
        return Err("IDENTIFY data fails its checksum");
    }
    if id_word(data, 0) & 0x8000 != 0 {
        return Err("not an ATA disk");
    }
    let caps = id_word(data, 49);
    if caps & (1 << 9) == 0 {
        return Err("no LBA addressing");
    }
    if caps & (1 << 8) == 0 {
        return Err("no DMA support");
    }
    // Words 83/86 are valid only with bit 14 set and bit 15 clear.
    let features = id_word(data, 83);
    if features & 0xc000 != 0x4000 || features & (1 << 10) == 0 {
        return Err("no LBA48 support");
    }
    let sectors = (id_word(data, 100) as u64)
        | (id_word(data, 101) as u64) << 16
        | (id_word(data, 102) as u64) << 32
        | (id_word(data, 103) as u64) << 48;
    // LBAs are 48 bits wide; this also keeps every byte offset inside u64.
    if sectors == 0 || sectors > 1 << 48 {
        return Err("implausible capacity");
    }
    // Word 106 (if valid, as above) says whether logical sectors are larger
    // than 512 bytes; words 117-118 then give their size in 16-bit words.
    let layout = id_word(data, 106);
    let sector_size = if layout & 0xc000 == 0x4000 && layout & (1 << 12) != 0 {
        let words = (id_word(data, 117) as u64) | (id_word(data, 118) as u64) << 16;
        words * 2
    } else {
        512
    };
    let sector_size = match sector_size {
        512 => 512,
        4096 => 4096,
        _ => return Err("unsupported logical sector size"),
    };
    let flush = if features & (1 << 13) != 0 {
        Some(ATA_FLUSH_CACHE_EXT)
    } else if features & (1 << 12) != 0 {
        Some(ATA_FLUSH_CACHE)
    } else {
        None
    };
    let mut id = Identity { model: [b' '; 40], serial: [b' '; 20], firmware: [b' '; 8], sectors, sector_size, flush };
    id_string(data, 27, &mut id.model);
    id_string(data, 10, &mut id.serial);
    id_string(data, 23, &mut id.firmware);
    Ok(id)
}

// ---------------------------------------------------------------------------
// A port with a device.
// ---------------------------------------------------------------------------

/// One ATA command for slot 0.
struct Command {
    command: u8,
    lba: u64,
    /// Sector count register (16 bits; 0 for commands without one).
    count: u16,
    /// Data phase: `bytes` bytes at offset `offset` of the bounce buffer,
    /// towards the device if `write`.
    offset: usize,
    bytes: usize,
    write: bool,
    timeout_ms: u64,
    /// ATAPI: the SCSI command block (then `command` is `ATA_PACKET`, DMA data phase).
    packet: Option<[u8; 12]>,
}

/// Why a command failed.
enum Failure {
    /// The device reported an error (the task-file data is attached).
    Device(u32),
    /// The HBA reported a fatal condition (PxIS attached).
    Hba(u32),
    /// The slot was still busy when the time ran out.
    Timeout,
    /// The command completed but moved the wrong number of bytes.
    Length(u32),
}

struct Port {
    name: String,
    regs: PortRegs,
    /// `CAP.SCLO`: the HBA can force BSY/DRQ clear (command list override).
    sclo: bool,
    /// Command list, received-FIS area and command table.
    mem: Dma,
    bounce: Vec<Dma>,
    /// Logical sector size and count of the device (512/1 until identified).
    sector_size: usize,
    sectors: u64,
    flush: Option<u8>,
    /// An optical drive (ATAPI): 2048-byte blocks, read-only.
    atapi: bool,
    /// Set when error recovery failed; all further commands fail.
    dead: bool,
    requests: u64,
    errors: u64,
}

impl Port {
    /// Stop the command engine and FIS reception.  The HBA must not touch the
    /// port's memory afterwards; `false` if it refuses to stop.
    fn stop(&self) -> bool {
        quiesce(self.regs)
    }

    /// COMRESET: hard-reset the link and the device.  The command engine
    /// should be stopped.  True if the link came back.
    fn comreset(&self) -> bool {
        let regs = self.regs;
        let sctl = regs.read(PX_SCTL) & !0xf;
        regs.write(PX_SCTL, sctl | 1);
        // The reset must be asserted for at least 1 ms.
        delay_ms(2);
        regs.write(PX_SCTL, sctl);
        wait_until(LINK_TIMEOUT_MS, || regs.det() == SSTS_DET_READY)
    }

    /// Wait for the device to release the task file; as a last resort ask the
    /// HBA to override it.
    fn wait_ready(&self, ms: u64) -> bool {
        let regs = self.regs;
        if wait_until(ms, || !regs.busy()) {
            return true;
        }
        if !self.sclo {
            return false;
        }
        regs.write(PX_CMD, regs.read(PX_CMD) | CMD_CLO);
        wait_until(STOP_TIMEOUT_MS, || regs.read(PX_CMD) & CMD_CLO == 0) && !regs.busy()
    }

    /// Start the command engine.  FIS reception must be on and the device
    /// idle.
    fn start_engine(&self) -> bool {
        let regs = self.regs;
        if !wait_until(STOP_TIMEOUT_MS, || regs.read(PX_CMD) & CMD_CR == 0) {
            return false;
        }
        regs.write(PX_CMD, regs.read(PX_CMD) | CMD_ST);
        true
    }

    /// Bring the port back to a state where slot 0 can be issued again after
    /// a failed command: stop the engine (which discards the command), reset
    /// the link if the device is stuck or `hard` is set, clear the error
    /// state and restart.  False if the port is beyond help.
    fn recover(&mut self, mut hard: bool) -> bool {
        let regs = self.regs;
        regs.write(PX_CMD, regs.read(PX_CMD) & !CMD_ST);
        if !wait_until(STOP_TIMEOUT_MS, || regs.read(PX_CMD) & CMD_CR == 0) {
            hard = true;
        }
        let mut reset = false;
        if hard || regs.busy() {
            if !self.comreset() {
                return false;
            }
            reset = true;
        }
        if regs.read(PX_CMD) & CMD_FRE == 0 {
            regs.write(PX_CMD, regs.read(PX_CMD) | CMD_FRE);
        }
        // Both registers are write-one-to-clear.
        regs.write(PX_SERR, !0);
        regs.write(PX_IS, !0);
        // After a reset the device answers with its signature once it is up.
        // Only a reset makes the device send its signature; without one PxSIG may hold the register FIS of the failed command.
        if !self.wait_ready(READY_TIMEOUT_MS) || (reset && regs.read(PX_SIG) != if self.atapi { SIG_ATAPI } else { SIG_ATA }) {
            return false;
        }
        regs.write(PX_SERR, !0);
        regs.write(PX_IS, !0);
        self.start_engine()
    }

    /// Run one command in slot 0 and wait for it.
    fn exec(&mut self, c: &Command) -> Result<(), Errno> {
        if self.dead {
            return Err(EIO);
        }
        let regs = self.regs;
        // The slot must be free and the device idle; anything else is left
        // over from a state the driver did not create.
        if (regs.read(PX_CI) & 1 != 0 || regs.busy() || regs.read(PX_CMD) & CMD_ST == 0) && !self.recover(true) {
            return Err(self.disable());
        }

        // Command table: the register FIS host -> device ...
        let l = c.lba.to_le_bytes();
        let n = c.count.to_le_bytes();
        let mut fis = [0u8; CFIS_LEN];
        fis[0] = FIS_H2D;
        fis[1] = FIS_H2D_COMMAND;
        fis[2] = c.command;
        fis[4..7].copy_from_slice(&l[0..3]);
        fis[7] = DEVICE_LBA;
        fis[8..11].copy_from_slice(&l[3..6]);
        fis[12] = n[0];
        fis[13] = n[1];
        if c.packet.is_some() {
            fis[3] = 1; // features: the data phase uses DMA
            fis[7] = 0;
        }
        self.mem.write(TABLE_OFFSET, &fis);
        if let Some(packet) = &c.packet {
            let mut acmd = [0u8; 16];
            acmd[..12].copy_from_slice(packet);
            self.mem.write(TABLE_OFFSET + ACMD_OFFSET, &acmd);
        }
        // ... and the PRDT: one entry per bounce chunk the data touches.
        // Byte counts are stored minus one and must be even.
        if c.bytes % 2 != 0 || c.offset.checked_add(c.bytes).is_none_or(|end| end > BOUNCE_BYTES) {
            return Err(EINVAL);
        }
        let mut prds = 0usize;
        let (mut pos, mut left) = (c.offset, c.bytes);
        while left > 0 {
            let within = pos % CHUNK_BYTES;
            let len = (CHUNK_BYTES - within).min(left);
            let Some(chunk) = self.bounce.get(pos / CHUNK_BYTES) else { return Err(EINVAL) };
            if prds >= BOUNCE_CHUNKS {
                return Err(EINVAL);
            }
            let entry = TABLE_OFFSET + TABLE_PRDT + prds * PRD_SIZE;
            self.mem.write64(entry, chunk.phys() + within as u64);
            self.mem.write32(entry + 8, 0);
            self.mem.write32(entry + 12, (len - 1) as u32);
            prds += 1;
            pos += len;
            left -= len;
        }
        // Command header 0: FIS length in dwords, direction, PRDT length;
        // then the byte count (filled in by the HBA) and the table address.
        let flags = (CFIS_LEN / 4) as u32 | if c.write { 1 << 6 } else { 0 } | if c.packet.is_some() { HDR_ATAPI } else { 0 };
        self.mem.write32(LIST_OFFSET, flags | (prds as u32) << 16);
        self.mem.write32(LIST_OFFSET + 4, 0);
        self.mem.write64(LIST_OFFSET + 8, self.mem.phys() + TABLE_OFFSET as u64);

        regs.write(PX_IS, !0);
        self.requests += 1;
        // The HBA reads the structures above once the slot's bit is set.
        fence(Ordering::SeqCst);
        regs.write(PX_CI, 1);

        let mut deadline = Deadline::after_ms(c.timeout_ms);
        let failure = loop {
            let is = regs.read(PX_IS);
            if is & IS_TFES != 0 {
                break Some(Failure::Device(regs.read(PX_TFD)));
            }
            if is & IS_ERRORS != 0 {
                break Some(Failure::Hba(is));
            }
            if regs.read(PX_CI) & 1 == 0 {
                // Completed.  Errors raised together with the completion,
                // or left in the task file, still count.
                let (is, tfd) = (regs.read(PX_IS), regs.read(PX_TFD));
                let moved = self.mem.read32(LIST_OFFSET + 4);
                break if is & IS_TFES != 0 || tfd & (TFD_ERR | TFD_DF) != 0 {
                    Some(Failure::Device(tfd))
                } else if is & IS_ERRORS != 0 {
                    Some(Failure::Hba(is))
                } else if moved as usize != c.bytes {
                    Some(Failure::Length(moved))
                } else {
                    None
                };
            }
            if deadline.expired() {
                break Some(Failure::Timeout);
            }
            core::hint::spin_loop();
        };
        let Some(failure) = failure else {
            regs.write(PX_IS, !0);
            return Ok(());
        };

        // A failed command does not take the disk down: the next one
        // (elsewhere on the disk) may well succeed.  A program retrying a bad
        // sector must not flood the console, though.
        self.errors += 1;
        if self.errors <= MAX_LOGGED_ERRORS {
            print!("{}: command {:#04x}, {} sectors at LBA {}: ", self.name, c.command, c.count, c.lba);
            match failure {
                Failure::Device(tfd) => println!("device error (status {:#04x}, error {:#04x})", tfd & 0xff, (tfd >> 8) & 0xff),
                Failure::Hba(is) => println!("controller error (PxIS {:#010x}, PxSERR {:#010x})", is, regs.read(PX_SERR)),
                Failure::Timeout => println!("no answer within {} ms", c.timeout_ms),
                Failure::Length(moved) => println!("{} of {} bytes transferred", moved, c.bytes),
            }
        }
        // A plain device error leaves the link fine: restarting the engine is
        // enough.  Everything else gets the link reset, which also makes the
        // device abandon a command it may still be working on.
        if !self.recover(!matches!(failure, Failure::Device(_))) {
            return Err(self.disable());
        }
        Err(EIO)
    }

    /// Take the disk out of service after a failed recovery.
    fn disable(&mut self) -> Errno {
        if !self.dead {
            self.dead = true;
            println!("{}: the port does not recover, disabling the disk", self.name);
        }
        EIO
    }

    /// Read or write `count` whole sectors at `lba` from/to the bounce buffer
    /// at `offset`.  The caller validated the range against the device size
    /// and the buffer size.
    fn transfer(&mut self, lba: u64, count: u64, offset: usize, write: bool) -> Result<(), Errno> {
        let bytes = usize::try_from(count).ok().and_then(|c| c.checked_mul(self.sector_size)).ok_or(EINVAL)?;
        if count == 0 || bytes > BOUNCE_BYTES {
            return Err(EINVAL);
        }
        if self.atapi {
            if write {
                return Err(EROFS);
            }
            // READ (10): 32-bit block address, 16-bit count (BOUNCE_BYTES / 2048 fits).
            let (Ok(lba32), Ok(n16)) = (u32::try_from(lba), u16::try_from(count)) else { return Err(EINVAL) };
            let mut p = [0u8; 12];
            p[0] = SCSI_READ_10;
            p[2..6].copy_from_slice(&lba32.to_be_bytes());
            p[7..9].copy_from_slice(&n16.to_be_bytes());
            return self.exec(&Command {
                command: ATA_PACKET,
                lba: 0,
                count: 0,
                offset,
                bytes,
                write: false,
                timeout_ms: COMMAND_TIMEOUT_MS,
                packet: Some(p),
            });
        }
        self.exec(&Command {
            command: if write { ATA_WRITE_DMA_EXT } else { ATA_READ_DMA_EXT },
            lba,
            count: count as u16, // at most BOUNCE_BYTES / 512, see the assertion above
            offset,
            bytes,
            write,
            timeout_ms: COMMAND_TIMEOUT_MS,
            packet: None,
        })
    }

    /// Optical drive: wait for the medium (TEST UNIT READY), then READ CAPACITY (10).
    /// Returns (blocks, model); the model comes from IDENTIFY PACKET DEVICE.
    fn atapi_probe(&mut self) -> Result<(u64, [u8; 40]), &'static str> {
        let cmd = |this: &mut Port, command: u8, packet: Option<[u8; 12]>, bytes: usize| {
            this.exec(&Command { command, lba: 0, count: 0, offset: 0, bytes, write: false, timeout_ms: COMMAND_TIMEOUT_MS, packet })
        };
        let mut model = [b' '; 40];
        if cmd(self, ATA_IDENTIFY_PACKET, None, IDENTIFY_BYTES).is_ok() {
            let mut data = [0u8; IDENTIFY_BYTES];
            self.copy_out(0, &mut data);
            id_string(&data, 27, &mut model);
        }
        // A drive that has just been reset reports "medium may have changed" once; try a few times.
        let mut ready = false;
        for _ in 0..5 {
            if cmd(self, ATA_PACKET, Some([SCSI_TEST_UNIT_READY, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]), 0).is_ok() {
                ready = true;
                break;
            }
            // REQUEST SENSE: "medium not present" (NOT READY, ASC 3Ah) will not change by waiting.
            let mut rs = [0u8; 12];
            rs[0] = 0x03;
            rs[4] = 18;
            if cmd(self, ATA_PACKET, Some(rs), 18).is_ok() {
                let mut sense = [0u8; 18];
                self.copy_out(0, &mut sense);
                if sense[2] & 0x0f == 2 && sense[12] == 0x3a {
                    break;
                }
            }
            delay_ms(100);
        }
        if !ready {
            return Err("ATAPI drive without a readable medium, skipped");
        }
        let mut p = [0u8; 12];
        p[0] = SCSI_READ_CAPACITY_10;
        cmd(self, ATA_PACKET, Some(p), 8).map_err(|_| "ATAPI READ CAPACITY failed, skipped")?;
        let mut d = [0u8; 8];
        self.copy_out(0, &mut d);
        let last = u32::from_be_bytes([d[0], d[1], d[2], d[3]]) as u64;
        let block = u32::from_be_bytes([d[4], d[5], d[6], d[7]]) as usize;
        if block != ATAPI_BLOCK {
            return Err("ATAPI medium with a block size other than 2048, skipped");
        }
        Ok((last + 1, model))
    }

    /// IDENTIFY DEVICE into the bounce buffer, validated.
    fn identify(&mut self) -> Result<Identity, &'static str> {
        let c = Command {
            command: ATA_IDENTIFY,
            lba: 0,
            count: 0,
            offset: 0,
            bytes: IDENTIFY_BYTES,
            write: false,
            timeout_ms: COMMAND_TIMEOUT_MS,
            packet: None,
        };
        if self.exec(&c).is_err() {
            return Err("IDENTIFY DEVICE failed");
        }
        let mut data = [0u8; IDENTIFY_BYTES];
        self.copy_out(0, &mut data);
        parse_identify(&data)
    }

    /// Make the device write its cache to the medium.
    fn flush_cache(&mut self) -> Result<(), Errno> {
        let Some(command) = self.flush else { return Ok(()) };
        self.exec(&Command { command, lba: 0, count: 0, offset: 0, bytes: 0, write: false, timeout_ms: FLUSH_TIMEOUT_MS, packet: None })
    }

    /// Copy out of the bounce buffer, which is split into chunks.
    fn copy_out(&self, mut pos: usize, mut out: &mut [u8]) {
        while !out.is_empty() {
            let within = pos % CHUNK_BYTES;
            let (head, rest) = out.split_at_mut((CHUNK_BYTES - within).min(out.len()));
            self.bounce[pos / CHUNK_BYTES].read(within, head);
            pos += head.len();
            out = rest;
        }
    }

    fn copy_in(&self, mut pos: usize, mut data: &[u8]) {
        while !data.is_empty() {
            let within = pos % CHUNK_BYTES;
            let (head, rest) = data.split_at((CHUNK_BYTES - within).min(data.len()));
            self.bounce[pos / CHUNK_BYTES].write(within, head);
            pos += head.len();
            data = rest;
        }
    }
}

impl Drop for Port {
    fn drop(&mut self) {
        if !self.dead {
            // Nothing to be done about a failure here; `exec` logged it.
            let _ = self.flush_cache();
        }
        // The HBA must be off the memory before it is freed; if the port
        // cannot be stopped even after a reset, the memory is given up.
        if !self.stop() && !(self.comreset() && self.stop()) {
            println!("{}: the port does not stop, leaking its DMA memory", self.name);
            core::mem::replace(&mut self.mem, Dma::empty()).leak();
            for chunk in self.bounce.drain(..) {
                chunk.leak();
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Byte-granular I/O on top of whole sectors.
// ---------------------------------------------------------------------------

/// Sector-level access with a bounce buffer, as [`read_bytes`] and
/// [`write_bytes`] need it.  A trait only so that the self-test can run the
/// same code over a view of the disk with larger sectors.
trait SectorIo {
    fn sector_size(&self) -> usize;
    /// Number of sectors on the device.
    fn sectors(&self) -> u64;
    /// Most sectors one `transfer` may move (bounce buffer size).
    fn max_sectors(&self) -> u64;
    fn transfer(&mut self, lba: u64, count: u64, bounce_offset: usize, write: bool) -> Result<(), Errno>;
    fn copy_out(&self, bounce_offset: usize, out: &mut [u8]);
    fn copy_in(&self, bounce_offset: usize, data: &[u8]);
}

impl SectorIo for Port {
    fn sector_size(&self) -> usize {
        self.sector_size
    }

    fn sectors(&self) -> u64 {
        self.sectors
    }

    fn max_sectors(&self) -> u64 {
        (BOUNCE_BYTES / self.sector_size) as u64
    }

    fn transfer(&mut self, lba: u64, count: u64, bounce_offset: usize, write: bool) -> Result<(), Errno> {
        Port::transfer(self, lba, count, bounce_offset, write)
    }

    fn copy_out(&self, bounce_offset: usize, out: &mut [u8]) {
        Port::copy_out(self, bounce_offset, out)
    }

    fn copy_in(&self, bounce_offset: usize, data: &[u8]) {
        Port::copy_in(self, bounce_offset, data)
    }
}

/// `EINVAL` unless `[offset, offset + len)` lies on the device.
fn check_range<T: SectorIo>(io: &T, offset: u64, len: usize) -> Result<(), Errno> {
    let end = offset.checked_add(len as u64).ok_or(EINVAL)?;
    // `sectors` is at most 2^48 and sectors at most 4 KiB (`parse_identify`),
    // so the product cannot overflow.
    if end > io.sectors() * io.sector_size() as u64 { Err(EINVAL) } else { Ok(()) }
}

fn read_bytes<T: SectorIo>(io: &mut T, offset: u64, buf: &mut [u8]) -> Result<(), Errno> {
    check_range(io, offset, buf.len())?;
    let size = io.sector_size();
    let mut done = 0usize;
    while done < buf.len() {
        let at = offset + done as u64;
        let (lba, skip) = (at / size as u64, (at % size as u64) as usize);
        let want = buf.len() - done;
        let count = ((skip + want).div_ceil(size) as u64).min(io.max_sectors());
        io.transfer(lba, count, 0, false)?;
        let n = (count as usize * size - skip).min(want);
        io.copy_out(skip, &mut buf[done..done + n]);
        done += n;
    }
    Ok(())
}

fn write_bytes<T: SectorIo>(io: &mut T, offset: u64, buf: &[u8]) -> Result<(), Errno> {
    check_range(io, offset, buf.len())?;
    let size = io.sector_size();
    let mut done = 0usize;
    while done < buf.len() {
        let at = offset + done as u64;
        let (lba, skip) = (at / size as u64, (at % size as u64) as usize);
        let want = buf.len() - done;
        let count = ((skip + want).div_ceil(size) as u64).min(io.max_sectors());
        let span = count as usize * size;
        let n = (span - skip).min(want);
        // Sectors that are only partly overwritten are read first, into the
        // place in the bounce buffer they will be written back from: the
        // first one if the data starts inside it, the last one if the data
        // ends inside it (unless it is the same sector, already read).
        if skip != 0 {
            io.transfer(lba, 1, 0, false)?;
        }
        if skip + n < span && (count > 1 || skip == 0) {
            io.transfer(lba + count - 1, 1, span - size, false)?;
        }
        io.copy_in(skip, &buf[done..done + n]);
        io.transfer(lba, count, 0, true)?;
        done += n;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Disks.
// ---------------------------------------------------------------------------

/// A SATA disk.
pub struct Disk {
    name: String,
    port: Spinlock<Port>,
    /// Capacity in 512-byte units.
    capacity: u64,
    /// Logical sector size of the device.
    sector_size: usize,
    /// Optical drive (ATAPI): reads only.
    read_only: bool,
}

impl Disk {
    /// Logical sector size of the device in bytes (512 or 4096).  Reads and
    /// writes aligned to it avoid the read-modify-write of partial sectors.
    /// (Not used yet: `BlockDevice` has no way to pass the hint on.)
    #[allow(dead_code)]
    pub fn sector_size(&self) -> usize {
        self.sector_size
    }

    /// Make the device write its cache to the medium (FLUSH CACHE EXT).
    /// (Not used yet, for the same reason; `shutdown` flushes.)
    #[allow(dead_code)]
    pub fn flush(&self) -> Result<(), Errno> {
        self.port.lock().flush_cache()
    }
}

impl BlockDevice for Disk {
    fn name(&self) -> &str {
        &self.name
    }

    fn capacity_sectors(&self) -> u64 {
        self.capacity
    }

    /// ATA has no notion of a write-protected disk: writes to one simply fail.  An optical drive is read-only.
    fn read_only(&self) -> bool {
        self.read_only
    }

    fn read(&self, offset: u64, buf: &mut [u8]) -> Result<(), Errno> {
        read_bytes(&mut *self.port.lock(), offset, buf)
    }

    fn write(&self, offset: u64, buf: &[u8]) -> Result<(), Errno> {
        write_bytes(&mut *self.port.lock(), offset, buf)
    }

    fn requests(&self) -> u64 {
        self.port.lock().requests
    }
}

/// All SATA disks, for `shutdown` (and the self-test).
static DISKS: Spinlock<Vec<Arc<Disk>>> = Spinlock::new(Vec::new());

// ---------------------------------------------------------------------------
// Bring-up.
// ---------------------------------------------------------------------------

/// What the controller offers, shared by its ports.
#[derive(Clone, Copy)]
struct Hba {
    mmio: Mmio,
    s64a: bool,
    sclo: bool,
}

enum Probe {
    /// Nothing attached.
    Empty,
    /// Something is there but will not be used.
    Skipped(&'static str),
    Disk(Disk),
}

/// Stop a port's command engine, then its FIS reception (in that order).
fn quiesce(regs: PortRegs) -> bool {
    if regs.read(PX_CMD) & (CMD_ST | CMD_CR | CMD_FRE | CMD_FR) == 0 {
        return true;
    }
    regs.write(PX_CMD, regs.read(PX_CMD) & !CMD_ST);
    if !wait_until(STOP_TIMEOUT_MS, || regs.read(PX_CMD) & CMD_CR == 0) {
        return false;
    }
    regs.write(PX_CMD, regs.read(PX_CMD) & !CMD_FRE);
    wait_until(STOP_TIMEOUT_MS, || regs.read(PX_CMD) & CMD_FR == 0)
}

/// Set up one implemented port and identify the device on it.
fn probe_port(hba: &Hba, index: u64, name: String) -> Probe {
    let regs = PortRegs { mmio: hba.mmio, base: PORT_BASE + index * PORT_SIZE };
    regs.write(PX_IE, 0);
    // The firmware may have left the port running on its own memory.
    if !quiesce(regs) {
        return Probe::Skipped("the port does not stop");
    }
    // Presence.  A port that was already spun up shows its device right
    // away; one that is powered up only now needs a moment.
    let cmd = regs.read(PX_CMD);
    if cmd & CMD_SUD == 0 {
        regs.write(PX_CMD, cmd | CMD_SUD | CMD_POD);
        wait_until(PRESENCE_TIMEOUT_MS, || regs.det() != SSTS_DET_NONE);
    }
    match regs.det() {
        SSTS_DET_NONE => return Probe::Empty,
        SSTS_DET_READY => {}
        SSTS_DET_OFFLINE => return Probe::Skipped("the link is disabled"),
        _ => {
            // A device is there but the link is not up (yet).
            if !wait_until(LINK_TIMEOUT_MS, || regs.det() == SSTS_DET_READY) {
                return Probe::Skipped("device detected but the link does not come up");
            }
        }
    }
    // Power management is not implemented: the link has to be active.
    let ipm = |regs: PortRegs| (regs.read(PX_SSTS) >> 8) & 0xf;
    if ipm(regs) != SSTS_IPM_ACTIVE {
        regs.write(PX_CMD, (regs.read(PX_CMD) & !CMD_ICC_MASK) | CMD_ICC_ACTIVE);
        if !wait_until(PRESENCE_TIMEOUT_MS, || ipm(regs) == SSTS_IPM_ACTIVE) {
            return Probe::Skipped("the link is in a power-saving state");
        }
    }

    let Ok(mem) = alloc_dma(1, hba.s64a) else {
        return Probe::Skipped("no DMA memory the controller can address");
    };
    // From here on `port` owns the memory; dropping it stops the port first.
    let mut port = Port {
        name,
        regs,
        sclo: hba.sclo,
        mem,
        bounce: Vec::new(),
        sector_size: 512,
        sectors: 1,
        flush: None,
        atapi: false,
        dead: false,
        requests: 0,
        errors: 0,
    };
    let (list, rfis) = (port.mem.phys() + LIST_OFFSET as u64, port.mem.phys() + RFIS_OFFSET as u64);
    regs.write(PX_CLB, list as u32);
    regs.write(PX_CLBU, (list >> 32) as u32);
    regs.write(PX_FB, rfis as u32);
    regs.write(PX_FBU, (rfis >> 32) as u32);
    // With FIS reception on, the device's first FIS (its signature) can
    // arrive; until then the task file reads as busy.
    regs.write(PX_CMD, regs.read(PX_CMD) | CMD_FRE);
    regs.write(PX_SERR, !0);
    regs.write(PX_IS, !0);
    if !port.wait_ready(READY_TIMEOUT_MS) {
        return Probe::Skipped("the device stays busy");
    }
    match regs.read(PX_SIG) {
        SIG_ATA => {}
        SIG_ATAPI => {
            port.atapi = true;
            regs.write(PX_CMD, regs.read(PX_CMD) | CMD_ATAPI); // PxCMD.ATAPI: the device is an optical drive
        }
        SIG_MULTIPLIER => return Probe::Skipped("port multiplier (not supported), skipped"),
        SIG_ENCLOSURE => return Probe::Skipped("enclosure management bridge, skipped"),
        _ => return Probe::Skipped("unknown device signature, skipped"),
    }
    for _ in 0..BOUNCE_CHUNKS {
        match alloc_dma(CHUNK_PAGES, hba.s64a) {
            Ok(chunk) => port.bounce.push(chunk),
            Err(_) => return Probe::Skipped("no DMA memory the controller can address"),
        }
    }
    if !port.start_engine() {
        return Probe::Skipped("the port does not start");
    }
    if port.atapi {
        let (blocks, model) = match port.atapi_probe() {
            Ok(r) => r,
            Err(msg) => return Probe::Skipped(msg),
        };
        port.sector_size = ATAPI_BLOCK;
        port.sectors = blocks;
        let capacity = blocks * (ATAPI_BLOCK / SECTOR_SIZE) as u64;
        println!("{}: optical drive {}, {} blocks of {} bytes ({} MiB), read-only", port.name, text(&model), blocks, ATAPI_BLOCK, capacity / 2048);
        return Probe::Disk(Disk { name: port.name.clone(), port: Spinlock::new(port), capacity, sector_size: ATAPI_BLOCK, read_only: true });
    }
    let id = match port.identify() {
        Ok(id) => id,
        Err(msg) => return Probe::Skipped(msg),
    };
    port.sector_size = id.sector_size;
    port.sectors = id.sectors;
    port.flush = id.flush;
    // Cannot overflow: at most 2^48 sectors of 8 units (`parse_identify`).
    let capacity = id.sectors * (id.sector_size / SECTOR_SIZE) as u64;
    println!(
        "{}: {} (firmware {}, serial {}), {} sectors of {} bytes ({} MiB)",
        port.name,
        text(&id.model),
        text(&id.firmware),
        text(&id.serial),
        id.sectors,
        id.sector_size,
        capacity / 2048
    );
    Probe::Disk(Disk { name: port.name.clone(), port: Spinlock::new(port), capacity, sector_size: id.sector_size, read_only: false })
}

/// Take the controller over from the firmware if it asks for that protocol
/// (`CAP2.BOH`).  Time-outs as given in section 10.6.3.
fn handoff(mmio: &Mmio) {
    if mmio.read32(HBA_CAP2) & CAP2_BOH == 0 || mmio.read32(HBA_BOHC) & BOHC_BOS == 0 {
        return;
    }
    mmio.write32(HBA_BOHC, mmio.read32(HBA_BOHC) | BOHC_OOS);
    if !wait_until(HANDOFF_TIMEOUT_MS, || mmio.read32(HBA_BOHC) & (BOHC_BOS | BOHC_BB) == 0) {
        // The firmware announced it needs longer to finish its commands.
        // If it never lets go the driver carries on regardless.
        wait_until(HANDOFF_BUSY_TIMEOUT_MS, || mmio.read32(HBA_BOHC) & (BOHC_BOS | BOHC_BB) == 0);
    }
}

fn start_controller(dev: &pci::Device, number: usize) -> Result<(), &'static str> {
    let Some(Bar::Memory { addr, size, .. }) = dev.bar(5) else { return Err("no register BAR (ABAR)") };
    if size < PORT_BASE + PORT_SIZE {
        return Err("register BAR too small");
    }
    dev.enable(true, false, true);
    let len = size.min(PORT_BASE + MAX_PORTS * PORT_SIZE);
    // Safety: the range lies inside a memory BAR of a PCI device, i.e. it is
    // device memory, not RAM.
    let base = unsafe { paging::ioremap(addr, len) }.ok_or("cannot map the registers")?;
    let mmio = Mmio { base, len };

    handoff(&mmio);
    // AHCI mode on (some HBAs start in legacy IDE mode), interrupts off.  No
    // HBA reset: the firmware's port configuration and spin-up are kept.
    mmio.write32(HBA_GHC, (mmio.read32(HBA_GHC) | GHC_AE) & !(GHC_IE | GHC_HR));
    if mmio.read32(HBA_GHC) & GHC_AE == 0 {
        return Err("cannot switch to AHCI mode");
    }
    let cap = mmio.read32(HBA_CAP);
    let version = mmio.read32(HBA_VS);
    let hba = Hba { mmio, s64a: cap & CAP_S64A != 0, sclo: cap & CAP_SCLO != 0 };
    let slots = ((cap >> 8) & 0x1f) + 1;
    // Which ports exist is a bitmap; firmware that left it empty gets the
    // port count from CAP instead.
    let mut implemented = mmio.read32(HBA_PI);
    if implemented == 0 {
        implemented = u32::MAX >> (31 - (cap & 0x1f));
    }

    let (mut ports, mut disks) = (0u32, 0u32);
    // Optical drives are registered after the hard disks of the controller, so that a drive on port 0 does not take the name of the first disk.
    let mut optical: Vec<Arc<Disk>> = Vec::new();
    for index in 0..MAX_PORTS {
        // Ports whose registers would lie outside the BAR do not exist,
        // whatever the bitmap says.
        if implemented & (1 << index) == 0 || !mmio.covers(PORT_BASE + index * PORT_SIZE, PORT_SIZE) {
            continue;
        }
        ports += 1;
        let name = if number == 0 { alloc::format!("sata{}", index) } else { alloc::format!("sata{}.{}", number, index) };
        match probe_port(&hba, index, name) {
            Probe::Empty => {}
            Probe::Skipped(why) => {
                println!("ahci {:02x}:{:02x}.{}: port {}: {}", dev.bus, dev.dev, dev.func, index, why)
            }
            Probe::Disk(disk) => {
                disks += 1;
                let disk = Arc::new(disk);
                if disk.read_only {
                    optical.push(disk);
                    continue;
                }
                block::register(disk.clone());
                DISKS.lock().push(disk);
            }
        }
    }
    for disk in optical {
        block::register(disk.clone());
        DISKS.lock().push(disk);
    }
    // Nothing is left pending for whoever enables interrupts one day.
    mmio.write32(HBA_IS, !0);
    println!(
        "ahci {:02x}:{:02x}.{}: AHCI {}.{}.{}, {} ports, {} command slots, {}-bit DMA: {} disk{}",
        dev.bus,
        dev.dev,
        dev.func,
        version >> 16,
        (version >> 8) & 0xff,
        version & 0xff,
        ports,
        slots,
        if hba.s64a { 64 } else { 32 },
        disks,
        if disks == 1 { "" } else { "s" }
    );
    Ok(())
}

/// Find all AHCI controllers and register the disks behind them.
pub fn init() {
    let controllers = pci::devices().into_iter().filter(|d| d.class == 0x01 && d.subclass == 0x06 && d.prog_if == 0x01);
    for (number, dev) in controllers.take(MAX_CONTROLLERS).enumerate() {
        if let Err(why) = start_controller(&dev, number) {
            println!("ahci {:02x}:{:02x}.{}: {}", dev.bus, dev.dev, dev.func, why);
        }
    }
}

/// Flush and stop every disk and free the driver's memory.
pub fn shutdown() {
    let disks = core::mem::take(&mut *DISKS.lock());
    for disk in disks {
        if Arc::strong_count(&disk) != 1 {
            println!("{}: disk still in use at shutdown", disk.name);
        }
        // Dropping the last reference flushes the cache and stops the port.
    }
}

// ---------------------------------------------------------------------------
// Self-tests, run from the kernel command line.
// ---------------------------------------------------------------------------

/// Act on the driver's words on the kernel command line (after the disks are
/// mounted):
///
/// * `ahci.selftest` - write test on every SATA disk without a file system
///   (**destroys data** on such disks);
/// * `ahci.scan` - read every SATA disk end to end, twice, counting errors;
/// * `ahci.bench` - time a sequential read of every block device.
pub fn boot_args(cmdline: &str) {
    for word in cmdline.split_ascii_whitespace() {
        match word {
            "ahci.selftest" => self_test(),
            "ahci.scan" => scan(),
            "ahci.bench" => bench(),
            _ => {}
        }
    }
}

/// A view of a 512-byte-sector disk as one with 4096-byte sectors, so that
/// the byte-granular I/O paths can be tested for both sizes on hardware (or
/// emulators) that only offer one.
struct Emulated4k<'a>(&'a mut Port);

const EMULATED_RATIO: u64 = 8;

impl SectorIo for Emulated4k<'_> {
    fn sector_size(&self) -> usize {
        self.0.sector_size * EMULATED_RATIO as usize
    }

    fn sectors(&self) -> u64 {
        self.0.sectors / EMULATED_RATIO
    }

    fn max_sectors(&self) -> u64 {
        SectorIo::max_sectors(self.0) / EMULATED_RATIO
    }

    fn transfer(&mut self, lba: u64, count: u64, bounce_offset: usize, write: bool) -> Result<(), Errno> {
        self.0.transfer(lba * EMULATED_RATIO, count * EMULATED_RATIO, bounce_offset, write)
    }

    fn copy_out(&self, bounce_offset: usize, out: &mut [u8]) {
        self.0.copy_out(bounce_offset, out)
    }

    fn copy_in(&self, bounce_offset: usize, data: &[u8]) {
        self.0.copy_in(bounce_offset, data)
    }
}

const MIB: u64 = 1 << 20;
/// Smallest disk the write test runs on.
const TEST_MIN_BYTES: u64 = 32 * MIB;
/// Each pass of the write test works in its own area of this size.
const TEST_AREA: u64 = 12 * MIB;

/// The write test's regions as (offset in the pass's area, length): single
/// bytes, sector and page boundaries, unaligned starts and ends, an overlap
/// with an earlier region, and sizes that need several PRDT entries (more
/// than 128 KiB) and several commands (more than 1 MiB).
/// `tools/ahci-selftest-verify.py` has the same table.
const TEST_REGIONS: [(u64, usize); 9] = [
    (1000, 5000),
    (0, 1),
    (511, 2),
    (4095, 3),
    (65536, 4096),
    (MIB - 7, 3 * MIB as usize + 13),
    (2 * MIB + 100, 300),
    (8 * MIB + 4096, 2 * MIB as usize + 513),
    (5 * MIB + 123, MIB as usize),
];
/// One more region per pass, as (distance of its start from the end of the
/// disk, length): the very last bytes, and an unaligned piece close to them.
const TEST_TAIL: [(u64, usize); 2] = [(513, 513), (8292, 4200)];

/// The byte the write test puts at absolute disk offset `offset`.
fn pattern(offset: u64, seed: u64) -> u8 {
    (offset.wrapping_add(seed.wrapping_mul(0x1_0000_0001)).wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 56) as u8
}

fn test_buffer(len: usize) -> Result<Vec<u8>, &'static str> {
    let mut v = Vec::new();
    v.try_reserve_exact(len).map_err(|_| "out of memory")?;
    v.resize(len, 0);
    Ok(v)
}

/// One pass of the write test: write every region, read each back at once,
/// then read them all again (overlaps resolved in favour of the later
/// write), then check that out-of-range requests are refused.
fn test_pass<T: SectorIo>(io: &mut T, pass: usize) -> Result<u64, &'static str> {
    let size = io.sectors() * io.sector_size() as u64;
    let base = pass as u64 * TEST_AREA;
    let mut regions = [(0u64, 0usize, 0u64); TEST_REGIONS.len() + 1];
    for (i, slot) in regions.iter_mut().enumerate() {
        let seed = (pass * 16 + i + 1) as u64;
        *slot = match TEST_REGIONS.get(i) {
            Some(&(offset, len)) => (base + offset, len, seed),
            None => (size - TEST_TAIL[pass % 2].0, TEST_TAIL[pass % 2].1, seed),
        };
    }
    let mut total = 0u64;
    for &(offset, len, seed) in regions.iter() {
        let mut data = test_buffer(len)?;
        for (i, b) in data.iter_mut().enumerate() {
            *b = pattern(offset + i as u64, seed);
        }
        write_bytes(io, offset, &data).map_err(|_| "write failed")?;
        let mut back = test_buffer(len)?;
        read_bytes(io, offset, &mut back).map_err(|_| "read failed")?;
        if back != data {
            return Err("data read back differs from the data written");
        }
        total += len as u64;
    }
    for &(offset, len, _) in regions.iter() {
        let mut back = test_buffer(len)?;
        read_bytes(io, offset, &mut back).map_err(|_| "read failed")?;
        for (i, &b) in back.iter().enumerate() {
            let at = offset + i as u64;
            // The last region written over this byte decides its value.
            let seed = regions.iter().rev().find(|r| at >= r.0 && at - r.0 < r.1 as u64).map_or(0, |r| r.2);
            if b != pattern(at, seed) {
                return Err("data changed after later writes");
            }
        }
    }
    let mut two = [0u8; 2];
    let refused = [
        read_bytes(io, size - 1, &mut two),
        read_bytes(io, size, &mut two[..1]),
        read_bytes(io, u64::MAX - 1, &mut two),
        write_bytes(io, size - 1, &two),
        write_bytes(io, size, &two[..1]),
        write_bytes(io, u64::MAX, &two[..1]),
    ];
    if refused.iter().any(|r| *r != Err(EINVAL)) {
        return Err("out-of-range request not refused with EINVAL");
    }
    if read_bytes(io, size, &mut []).is_err() || read_bytes(io, size - 1, &mut two[..1]).is_err() {
        return Err("request ending at the end of the disk refused");
    }
    Ok(total)
}

fn test_disk(disk: &Disk) -> Result<u64, &'static str> {
    if disk.capacity < TEST_MIN_BYTES / SECTOR_SIZE as u64 {
        return Err("skipped, smaller than 32 MiB");
    }
    // Never scribble over something that looks like a file system.
    let mut magic = [0u8; 2];
    disk.read(1024 + 56, &mut magic).map_err(|_| "read failed")?;
    if magic == [0x53, 0xef] {
        return Err("skipped, carries an ext2 file system");
    }
    let mut port = disk.port.lock();
    let mut total = test_pass(&mut *port, 0)?;
    // The same again in another area through the 4096-byte-sector view
    // (unless the disk has such sectors anyway).
    if port.sector_size == 512 {
        total += test_pass(&mut Emulated4k(&mut port), 1)?;
    }
    port.flush_cache().map_err(|_| "cache flush failed")?;
    Ok(total)
}

/// Check the IDENTIFY parser against hand-made data, including the cases
/// QEMU's disks cannot produce.
fn test_identify() -> Result<(), &'static str> {
    fn set(data: &mut [u8; IDENTIFY_BYTES], word: usize, value: u16) {
        data[word * 2..word * 2 + 2].copy_from_slice(&value.to_le_bytes());
    }
    let mut data = [0u8; IDENTIFY_BYTES];
    set(&mut data, 49, 0x0300);
    set(&mut data, 83, 0x7400);
    set(&mut data, 100, 0x5678);
    set(&mut data, 101, 0x1234);
    // "oPemol\x01" byte-swapped: non-printable bytes must be replaced.
    data[54..62].copy_from_slice(b"oPemol\x01 ");
    let id = parse_identify(&data)?;
    if id.sectors != 0x1234_5678 || id.sector_size != 512 || id.flush != Some(ATA_FLUSH_CACHE_EXT) {
        return Err("basic IDENTIFY data misparsed");
    }
    if text(&id.model) != "Pomelo" || text(&id.serial) != "" {
        return Err("IDENTIFY strings misparsed");
    }
    // 4096-byte logical sectors: word 106 bit 12, size in words 117-118.
    set(&mut data, 106, 0x5000);
    set(&mut data, 117, 2048);
    if parse_identify(&data)?.sector_size != 4096 {
        return Err("4096-byte sectors not recognised");
    }
    set(&mut data, 117, 1024);
    let mut bad = [data; 5];
    set(&mut bad[1], 49, 0x0200); // no DMA
    set(&mut bad[2], 83, 0x7000); // no LBA48
    set(&mut bad[3], 100, 0); // no capacity
    set(&mut bad[3], 101, 0);
    set(&mut bad[4], 255, 0x00a5); // checksum signature, wrong sum
    if bad.iter().any(|d| parse_identify(d).is_ok()) {
        return Err("invalid IDENTIFY data accepted");
    }
    Ok(())
}

fn self_test() {
    match test_identify() {
        Ok(()) => println!("ahci: self-test: IDENTIFY parser PASSED"),
        Err(why) => println!("ahci: self-test: IDENTIFY parser FAILED: {}", why),
    }
    let disks = DISKS.lock().clone();
    for disk in disks.iter() {
        let start = cpu::rdtsc();
        match test_disk(disk) {
            Ok(bytes) => println!(
                "ahci: self-test: {} PASSED ({} bytes written and verified, {} ms, {} commands)",
                disk.name,
                bytes,
                super::tsc_to_us(cpu::rdtsc().wrapping_sub(start)) / 1000,
                disk.requests()
            ),
            Err(why) if why.starts_with("skipped") => println!("ahci: self-test: {} {}", disk.name, why),
            Err(why) => println!("ahci: self-test: {} FAILED: {}", disk.name, why),
        }
    }
}

/// Read every SATA disk end to end, twice: the second pass shows that the
/// errors of the first did not leave the port in a bad state.
fn scan() {
    const STEP: usize = 64 * 1024;
    let Ok(mut buf) = test_buffer(STEP) else { return };
    let disks = DISKS.lock().clone();
    for disk in disks.iter() {
        let size = disk.capacity * SECTOR_SIZE as u64;
        for pass in 1..=2 {
            let (mut reads, mut failed, mut first) = (0u64, 0u64, None);
            let mut at = 0u64;
            while at < size {
                let n = ((size - at).min(STEP as u64)) as usize;
                reads += 1;
                if disk.read(at, &mut buf[..n]).is_err() {
                    failed += 1;
                    first.get_or_insert(at);
                }
                at += n as u64;
            }
            match first {
                None => println!("ahci: scan {} pass {}: {} reads, none failed", disk.name, pass, reads),
                Some(at) => {
                    println!("ahci: scan {} pass {}: {} reads, {} failed (first at byte {})", disk.name, pass, reads, failed, at)
                }
            }
        }
    }
}

/// Time a sequential read (up to 64 MiB in 1 MiB requests) of every block
/// device, whatever its driver.
fn bench() {
    let Ok(mut buf) = test_buffer(MIB as usize) else { return };
    for disk in block::devices() {
        let bytes = (disk.capacity_sectors().saturating_mul(SECTOR_SIZE as u64)).min(64 * MIB) & !(MIB - 1);
        let (before, start) = (disk.requests(), cpu::rdtsc());
        let mut at = 0;
        while at < bytes {
            if disk.read(at, &mut buf).is_err() {
                break;
            }
            at += MIB;
        }
        let us = super::tsc_to_us(cpu::rdtsc().wrapping_sub(start)).max(1);
        let requests = disk.requests() - before;
        // After an error, see whether the disk survived it.
        let verdict = match at < bytes {
            false => "",
            true if disk.read(0, &mut buf[..SECTOR_SIZE]).is_ok() => " - stopped by an error; a small read afterwards works",
            true => " - stopped by an error; a small read afterwards fails too",
        };
        println!(
            "ahci: bench {}: {} MiB read in {} ms ({} MiB/s, {} requests){}",
            disk.name(),
            at / MIB,
            us / 1000,
            at * 1_000_000 / us / MIB,
            requests,
            verdict
        );
    }
}

/// System sleep: write back the drives' caches (the controller is reset by S3 itself).
pub fn pm_suspend_all() -> Result<(), Errno> {
    let disks: Vec<Arc<Disk>> = DISKS.lock().clone();
    for d in disks {
        BlockDevice::flush(&*d)?;
    }
    Ok(())
}

/// System resume after S3: the HBA lost its configuration.  Switch to AHCI mode again and bring each port back
/// the way `probe_port` first did (same command list and FIS memory, which is still in RAM).
pub fn pm_resume_all() {
    let disks: Vec<Arc<Disk>> = DISKS.lock().clone();
    for d in disks {
        let mut port = d.port.lock();
        if port.dead {
            continue;
        }
        let regs = port.regs;
        regs.mmio.write32(HBA_GHC, (regs.mmio.read32(HBA_GHC) | GHC_AE) & !(GHC_IE | GHC_HR));
        regs.write(PX_IE, 0);
        if !quiesce(regs) {
            port.dead = true;
            continue;
        }
        let cmd = regs.read(PX_CMD);
        regs.write(PX_CMD, cmd | CMD_SUD | CMD_POD);
        if !wait_until(PRESENCE_TIMEOUT_MS, || regs.det() == SSTS_DET_READY) {
            println!("{}: link did not come back after the sleep", port.name);
            port.dead = true;
            continue;
        }
        let (list, rfis) = (port.mem.phys() + LIST_OFFSET as u64, port.mem.phys() + RFIS_OFFSET as u64);
        regs.write(PX_CLB, list as u32);
        regs.write(PX_CLBU, (list >> 32) as u32);
        regs.write(PX_FB, rfis as u32);
        regs.write(PX_FBU, (rfis >> 32) as u32);
        regs.write(PX_CMD, regs.read(PX_CMD) | CMD_FRE);
        regs.write(PX_SERR, !0);
        regs.write(PX_IS, !0);
        if !port.wait_ready(READY_TIMEOUT_MS) || !port.start_engine() {
            println!("{}: drive did not come back after the sleep", port.name);
            port.dead = true;
            continue;
        }
        regs.mmio.write32(HBA_IS, !0);
    }
}
