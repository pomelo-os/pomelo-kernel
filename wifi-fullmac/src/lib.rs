// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Host side of a Broadcom/Cypress FullMAC WiFi chip (CYW43455 class, `brcmfmac` protocol) on SDIO: the firmware does 802.11 and the WPA
//! supplicant, the host only speaks SDPCM (framing on SDIO function 2), BCDC (ioctl/iovar and data headers) and reads firmware events.
//!
//! Everything here is pure and host-testable; the hardware is reached through the [`chip::Sdio`] trait.  [`mock::MockChip`] is a scripted
//! software model of the chip behind the same trait, used by the host tests and by the kernel's `wifi.mock=1` backend.
//!
//! HONESTY NOTE: the wire formats (offsets, numbers) were written from knowledge of the Linux brcmfmac driver, without a chip or a Broadcom
//! datasheet at hand.  The mock is built from the same understanding, so a passing test proves self-consistency of this code, NOT that a real
//! CYW43455 accepts it.  Places most likely to need adjustment on hardware are marked "unverified" in the sources.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
#[cfg(test)]
extern crate std;

pub mod chanspec;
pub mod chip;
pub mod conn;
pub mod driver;
pub mod escan;
pub mod event;
pub mod iovar;
pub mod mock;
pub mod regulatory;
pub mod sdpcm;

/// Everything that can go wrong; the kernel maps it to an errno.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The bus failed (CMD52/CMD53 error).
    Io,
    /// The chip did not answer in time.
    Timeout,
    /// Malformed data from the chip (untrusted input).
    Protocol,
    /// Not a chip this code knows.
    UnsupportedChip(u32),
    /// A bad argument from the caller (passphrase length, country code, ...).
    Invalid,
    /// The firmware refused a command (status from the BCDC header).
    Firmware(i32),
    /// No SDPCM transmit credit right now.
    NoCredit,
    /// Operation does not fit the current state.
    State,
    /// The firmware image is empty or does not fit the chip RAM.
    BadFirmware,
}

pub(crate) fn le16(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(o..o.checked_add(2)?)?.try_into().ok()?))
}
pub(crate) fn le32(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o.checked_add(4)?)?.try_into().ok()?))
}
pub(crate) fn be16(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_be_bytes(b.get(o..o.checked_add(2)?)?.try_into().ok()?))
}
pub(crate) fn be32(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(o..o.checked_add(4)?)?.try_into().ok()?))
}
