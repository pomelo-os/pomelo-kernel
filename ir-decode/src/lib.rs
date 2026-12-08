// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Infrared remote control: pulse/space (mark/space) duration decoders and encoders for NEC (standard, extended, 32 bit, repeat
//! code), RC-5 (incl. extended), RC-6 mode 0 and Sony SIRC (12/15/20 bit), a streaming decoder with glitch rejection and
//! end-of-frame handling, and a keymap from scancodes to Linux KEY_* numbers.  No I/O, no unsafe, no architecture dependence:
//! the kernels (x86_64, aarch64, riscv64) supply the edge capture and the delivery.
//!
//! Durations are microseconds.  A frame is a list of alternating durations that starts with a pulse (IR carrier present).

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod decode;
pub mod encode;
pub mod keymap;

pub use decode::Decoder;
pub use keymap::Keymap;

/// A remote control protocol (and variant).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protocol {
    /// NEC, 8 bit address and command, both with a complement byte.
    Nec,
    /// NEC with a 16 bit address (no address complement).
    NecExt,
    /// NEC framing, 32 bits without any complement relation.
    Nec32,
    /// RC-5 (S2 = 1: command 0..63).
    Rc5,
    /// Extended RC-5 (S2 = 0: command bit 6 set, command 64..127).
    Rc5x,
    /// RC-6 mode 0.
    Rc6Mode0,
    Sony12,
    Sony15,
    Sony20,
}

/// The protocol families that keymaps are kept per (a NEC remote is a NEC remote whatever the complement bytes are).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    Nec,
    Rc5,
    Rc6,
    Sony,
}

impl Protocol {
    pub fn family(self) -> Family {
        match self {
            Protocol::Nec | Protocol::NecExt | Protocol::Nec32 => Family::Nec,
            Protocol::Rc5 | Protocol::Rc5x => Family::Rc5,
            Protocol::Rc6Mode0 => Family::Rc6,
            Protocol::Sony12 | Protocol::Sony15 | Protocol::Sony20 => Family::Sony,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Protocol::Nec => "nec",
            Protocol::NecExt => "necx",
            Protocol::Nec32 => "nec32",
            Protocol::Rc5 => "rc-5",
            Protocol::Rc5x => "rc-5x",
            Protocol::Rc6Mode0 => "rc-6-0",
            Protocol::Sony12 => "sony12",
            Protocol::Sony15 => "sony15",
            Protocol::Sony20 => "sony20",
        }
    }
}

/// A decoded frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Event {
    pub protocol: Protocol,
    pub address: u32,
    pub command: u32,
    /// The key is still held: a NEC repeat code, a toggle bit that did not change, or the same Sony frame again soon after.
    pub repeat: bool,
    /// The toggle bit (RC-5, RC-6); false for the others.
    pub toggle: bool,
}

impl Event {
    /// The number a keymap is indexed by: address << 8 | command (NEC32: the four bytes as sent).
    pub fn scancode(&self) -> u32 {
        match self.protocol {
            Protocol::Nec32 => self.address << 16 | self.command,
            _ => self.address << 8 | self.command,
        }
    }
}

#[cfg(test)]
mod tests;
