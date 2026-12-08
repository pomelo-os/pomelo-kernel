// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! OCR, ACMD41 and CMD8 (interface condition) negotiation.

/// OCR bit 31: the card finished its power-up.
pub const OCR_READY: u32 = 1 << 31;
/// OCR bit 30: card capacity status (block addressing: SDHC / SDXC / SDUC).
pub const OCR_CCS: u32 = 1 << 30;
/// OCR bit 29 (UHS-II status) and bit 27 (over 2 TB, SDUC).
pub const OCR_UHS2: u32 = 1 << 29;
pub const OCR_CO2T: u32 = 1 << 27;
/// OCR bit 24: the card accepted the switch to 1.8 V signalling (S18A).
pub const OCR_S18A: u32 = 1 << 24;
/// The 2.7 - 3.6 V window (bits 15..23).
pub const OCR_WINDOW_3V3: u32 = 0x00ff_8000;

/// CMD8 argument: VHS = 2.7 - 3.6 V (0x1), check pattern 0xAA.
pub const CMD8_ARG: u32 = 0x1aa;

/// Result of CMD8.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IfCond {
    /// Echoed correctly: a version 2.00 or later card.
    V2,
    /// The card did not answer (version 1.x or not an SD card).
    NoAnswer,
    /// Answered with another pattern or voltage: not usable.
    Bad,
}

pub fn check_if_cond(resp: Option<u32>) -> IfCond {
    match resp {
        None => IfCond::NoAnswer,
        Some(r) if r & 0xfff == CMD8_ARG => IfCond::V2,
        Some(_) => IfCond::Bad,
    }
}

/// ACMD41 argument.  `hcs`: the host supports high capacity (only sent after a CMD8 answer); `xpc`: extended power;
/// `s18r`: ask for 1.8 V signalling.  The window is restricted to bits 15..23.
pub fn acmd41_arg(window: u32, hcs: bool, xpc: bool, s18r: bool) -> u32 {
    (window & OCR_WINDOW_3V3) | (hcs as u32) << 30 | (xpc as u32) << 28 | (s18r as u32) << 24
}

/// Parsed OCR as returned by ACMD41 / READ_OCR.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ocr(pub u32);

impl Ocr {
    pub fn ready(self) -> bool {
        self.0 & OCR_READY != 0
    }
    /// Block addressing (CCS).
    pub fn high_capacity(self) -> bool {
        self.0 & OCR_CCS != 0
    }
    pub fn s18a(self) -> bool {
        self.0 & OCR_S18A != 0
    }
    /// Card needs more than 2 TB addressing (SDUC): not supported here.
    pub fn uc2(self) -> bool {
        self.0 & OCR_CO2T != 0
    }
    pub fn window(self) -> u32 {
        self.0 & OCR_WINDOW_3V3
    }
}
