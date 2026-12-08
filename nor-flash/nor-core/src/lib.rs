// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Shared vocabulary of the NOR-flash crates: the [`NorFlash`] trait every layer is written against, the common
//! [`Error`], a bounds-checked [`Region`] view, and the two checksums the on-flash formats need (CRC-32 and MD5).
//! `no_std`, no `alloc`, no unsafe, no dependencies.
#![no_std]
#![forbid(unsafe_code)]

pub mod crc;
pub mod md5;

/// Errors of all NOR layers.  Flat on purpose so that layers can pass them through unchanged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Address/length outside the device or region.
    OutOfBounds,
    /// Address or length not a multiple of the erase size (erase) or otherwise misaligned.
    Unaligned,
    /// Target overlaps a write-protected range (block-protect bits or software protection).
    WriteProtected,
    /// The chip stayed busy longer than the allowed time.
    Timeout,
    ProgramFail,
    EraseFail,
    /// Read-back after program/erase did not match.
    Verify,
    /// SPI/bus level failure or protocol violation.
    Bus,
    /// No chip answered (JEDEC ID all-zero/all-one) or the chip is unknown and fallback is not allowed.
    NoDevice,
    /// SFDP data is malformed.
    BadSfdp,
    Unsupported,
    InvalidArg,
    /// The (simulated) supply is gone; only the simulator returns this.
    PowerLoss,
    /// On-flash data failed validation.
    Corrupt,
    NoSpace,
    NotFound,
    /// The chip is in deep power-down (call `wake`).
    Asleep,
    /// An operation is in progress / suspended and conflicts with the request.
    Busy,
    /// Image verification refused the image.
    VerifyRejected,
    /// No slot passed verification.
    NoBootable,
    /// A counter would overflow.
    Overflow,
}

pub type Result<T> = core::result::Result<T, Error>;

/// A NOR flash array: byte-addressable reads, program only clears bits (1 -> 0), erase sets a whole erase unit to 0xFF.
///
/// Contract for implementors: every method bounds-checks and returns [`Error::OutOfBounds`] instead of touching
/// anything outside `0..capacity()`.  `erase` takes `addr` and `len` aligned to `erase_size()`.
pub trait NorFlash {
    fn capacity(&self) -> u32;
    /// The unit `erase` works in (smallest erase size).
    fn erase_size(&self) -> u32;
    /// Granule `program` addresses/lengths should respect (1 for SPI NOR).
    fn write_size(&self) -> u32 {
        1
    }
    fn read(&mut self, addr: u32, buf: &mut [u8]) -> Result<()>;
    fn program(&mut self, addr: u32, data: &[u8]) -> Result<()>;
    fn erase(&mut self, addr: u32, len: u32) -> Result<()>;
}

impl<T: NorFlash + ?Sized> NorFlash for &mut T {
    fn capacity(&self) -> u32 {
        (**self).capacity()
    }
    fn erase_size(&self) -> u32 {
        (**self).erase_size()
    }
    fn write_size(&self) -> u32 {
        (**self).write_size()
    }
    fn read(&mut self, addr: u32, buf: &mut [u8]) -> Result<()> {
        (**self).read(addr, buf)
    }
    fn program(&mut self, addr: u32, data: &[u8]) -> Result<()> {
        (**self).program(addr, data)
    }
    fn erase(&mut self, addr: u32, len: u32) -> Result<()> {
        (**self).erase(addr, len)
    }
}

/// `addr..addr+len` inside `0..cap`?  Overflow-safe.
pub fn check_range(addr: u32, len: usize, cap: u32) -> Result<()> {
    let len = u32::try_from(len).map_err(|_| Error::OutOfBounds)?;
    match addr.checked_add(len) {
        Some(end) if end <= cap => Ok(()),
        _ => Err(Error::OutOfBounds),
    }
}

/// A window `base..base+len` of a flash: partitions, the area of a store.  All accesses are relative to `base` and
/// bounds-checked against `len`; `read_only` regions refuse program and erase.
pub struct Region<F: NorFlash> {
    inner: F,
    base: u32,
    len: u32,
    read_only: bool,
}

impl<F: NorFlash> Region<F> {
    /// `base` must be erase-aligned and `base+len` inside the device; `len` is rounded down to erase units.
    pub fn new(inner: F, base: u32, len: u32, read_only: bool) -> Result<Self> {
        let es = inner.erase_size();
        if es == 0 || base % es != 0 {
            return Err(Error::Unaligned);
        }
        check_range(base, len as usize, inner.capacity())?;
        Ok(Region { inner, base, len: len - len % es, read_only })
    }
    pub fn into_inner(self) -> F {
        self.inner
    }
    pub fn base(&self) -> u32 {
        self.base
    }
}

impl<F: NorFlash> NorFlash for Region<F> {
    fn capacity(&self) -> u32 {
        self.len
    }
    fn erase_size(&self) -> u32 {
        self.inner.erase_size()
    }
    fn write_size(&self) -> u32 {
        self.inner.write_size()
    }
    fn read(&mut self, addr: u32, buf: &mut [u8]) -> Result<()> {
        check_range(addr, buf.len(), self.len)?;
        self.inner.read(self.base + addr, buf)
    }
    fn program(&mut self, addr: u32, data: &[u8]) -> Result<()> {
        if self.read_only {
            return Err(Error::WriteProtected);
        }
        check_range(addr, data.len(), self.len)?;
        self.inner.program(self.base + addr, data)
    }
    fn erase(&mut self, addr: u32, len: u32) -> Result<()> {
        if self.read_only {
            return Err(Error::WriteProtected);
        }
        check_range(addr, len as usize, self.len)?;
        self.inner.erase(self.base + addr, len)
    }
}

/// True when every byte is 0xFF.
pub fn is_blank(b: &[u8]) -> bool {
    b.iter().all(|&x| x == 0xFF)
}
