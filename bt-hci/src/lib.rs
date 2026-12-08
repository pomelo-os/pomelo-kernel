// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Bluetooth HCI over a UART (H4 framing), hardware independent: `no_std` + `alloc`, no unsafe code, no dependencies.
//!
//! * [`h4`]: packet types and a stream [`h4::Reassembler`] that takes arbitrary byte chunks and resynchronises on garbage;
//! * [`cmd`]: command builders (standard HCI, LE, and the Broadcom/Cypress vendor commands of the Raspberry Pi);
//! * [`event`]: event parsers (Command Complete/Status, Disconnection Complete, Number of Completed Packets, LE Meta);
//! * [`hcd`]: parser of Broadcom `.hcd` patchram files;
//! * [`init`]: the controller initialisation state machine (sans-IO: the caller moves bytes and time).
//!
//! All input is treated as untrusted: every parser is bounds checked and returns an [`Error`], none panics.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
#[cfg(test)]
extern crate std;

pub mod cmd;
pub mod event;
pub mod h4;
pub mod hcd;
pub mod init;
pub mod uart;
#[cfg(test)]
mod tests;

/// Errors of the encoders and parsers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The input ends before the structure does.
    Truncated,
    /// A field has a value the specification does not allow.
    Invalid(&'static str),
    /// The data does not fit the field it is meant for (parameter block over 255 bytes, advertising data over 31, ...).
    TooLong,
}

/// A Bluetooth device address in the over-the-air (little endian) byte order, as HCI carries it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct BdAddr(pub [u8; 6]);

impl BdAddr {
    /// "AA:BB:CC:DD:EE:FF" (most significant byte first).
    pub fn display(&self) -> alloc::string::String {
        let b = &self.0;
        alloc::format!("{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}", b[5], b[4], b[3], b[2], b[1], b[0])
    }
}
