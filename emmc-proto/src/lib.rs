// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! eMMC card protocol (JEDEC JESD84-B51, "5.1"), independent of the host controller and of the kernel.
//!
//! * [`regs`]: OCR / CID / CSD decoding.   * [`ext_csd`]: the 512-byte EXT_CSD register, validated (it is device data).
//! * [`cmd`]: command builders (SWITCH, erase, block count, ...), R1 status checks.
//! * [`init`]: the bring-up sequence as a sequential state machine over the [`Host`] trait, with speed-mode selection.
//! * [`io`]: bounds-checked block I/O, partition access switching, erase / trim / discard, cache flush.
//! * [`mock`]: a command-level model of an eMMC (and of a host) used by the host tests and, selected by a kernel
//!   command line option, by the kernel's test-only RAM card.  It models the card's *protocol*, nothing else.
//!
//! Nothing here was run against a real eMMC device or a real controller.  Every loop is bounded; every failure is an `Err`.
#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;

pub mod cmd;
pub mod ext_csd;
pub mod init;
pub mod io;
pub mod mock;
pub mod regs;

pub use ext_csd::ExtCsd;
pub use init::{init, Card, InitConfig, InitError, Stage};
pub use regs::{Cid, Csd};

/// Response words in the SDHCI RESPONSE register layout: response bit n = spec bit n + 8 (R2: CID/CSD bits 127..8;
/// R1/R3: word 0 is the 32-bit status / OCR).
pub type Resp = [u32; 4];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// No response / busy never ended within the bounded wait.
    Timeout,
    /// CRC, index or data error on the bus, or an error bit in the card status.
    Io,
    /// The host or the card cannot do it.
    Unsupported,
    /// Nothing answered.
    NoCard,
    /// The card sent data that makes no sense (garbage EXT_CSD / CSD / OCR).
    Invalid,
    /// Sector range outside the partition.
    OutOfRange,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RespKind {
    None,
    R1,
    /// R1 with busy on DAT0 (the host waits for it, bounded).
    R1b,
    R2,
    R3,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Timing {
    /// Backwards compatible, up to 26 MHz.
    Legacy,
    /// High speed SDR, up to 52 MHz.
    HighSpeed,
    /// High speed DDR, up to 52 MHz.
    Ddr52,
    /// 200 MHz SDR, 1.8 V, needs tuning.
    Hs200,
    /// 200 MHz DDR, 8-bit only.
    Hs400,
}

/// What the controller (and the board) can do; reported by the host driver from its capability registers, never assumed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostCaps {
    /// Widest data bus wired and supported: 1, 4 or 8.
    pub max_bus_width: u8,
    pub hs: bool,
    pub ddr52: bool,
    pub hs200: bool,
    pub hs400: bool,
    /// Highest card clock the board allows; 0 = no limit.
    pub max_clock: u32,
    /// The controller can send CMD23 before a multi-block transfer (and then must not auto-stop with CMD12).
    pub cmd23: bool,
}

pub trait Host {
    fn caps(&self) -> HostCaps;
    /// A command without data; the response words as in [`Resp`].  Must give up (Timeout) rather than wait forever.
    fn cmd(&mut self, index: u8, arg: u32, kind: RespKind) -> Result<Resp, Error>;
    /// An R1 command followed by `buf.len()` bytes (a multiple of 512) read from the card (CMD8, CMD17, CMD18).
    /// A multi-block read without a preceding CMD23 is stopped by the host (CMD12).
    fn read_data(&mut self, index: u8, arg: u32, buf: &mut [u8]) -> Result<Resp, Error>;
    /// Same for writes (CMD24, CMD25); returns after the data was sent.
    fn write_data(&mut self, index: u8, arg: u32, buf: &[u8]) -> Result<Resp, Error>;
    fn set_clock(&mut self, hz: u32) -> Result<(), Error>;
    fn set_bus_width(&mut self, width: u8) -> Result<(), Error>;
    fn set_timing(&mut self, t: Timing) -> Result<(), Error>;
    /// Sampling-point tuning for HS200 / HS400 (CMD21 loop).
    fn tune(&mut self) -> Result<(), Error> {
        Err(Error::Unsupported)
    }
    fn delay_us(&mut self, us: u32);
}

pub const SECTOR: usize = 512;
