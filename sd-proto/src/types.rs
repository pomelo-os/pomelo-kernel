// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Types shared by the modules: errors, response kinds, host capabilities, speed modes.

/// Response words in the SDHCI `RESPONSE` register layout: response bit n = specification bit n+8 (the CRC byte of
/// R2 is stripped).  For R1 / R3 the status / OCR is word 0.
pub type Resp = [u32; 4];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RespKind {
    None,
    R1,
    /// R1 followed by busy on DAT0 (the host waits).
    R1b,
    /// 136 bit (CID / CSD).
    R2,
    /// 48 bit without CRC / index check (OCR).
    R3,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// No response within the time-out.
    Timeout,
    /// CRC error on command or data.
    Crc,
    /// Other transfer error, or the card reported an error in its status.
    Io,
    /// The card or the host cannot do what was asked.
    Unsupported,
    /// No card answered (or it never finished its power-up).
    NoCard,
    /// A register read from the card holds values the specification does not allow.
    Invalid,
}

/// Bus speed modes of the SD Physical Layer.  `Default` is the 3.3 V default speed (25 MHz), `HighSpeed` the 3.3 V
/// high speed (50 MHz); the rest are UHS-I modes at 1.8 V.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum SpeedMode {
    Default,
    HighSpeed,
    Sdr12,
    Sdr25,
    Sdr50,
    Ddr50,
    Sdr104,
}

impl SpeedMode {
    /// Maximum card clock of the mode in Hz.
    pub fn max_clock(self) -> u32 {
        match self {
            SpeedMode::Default | SpeedMode::Sdr12 => 25_000_000,
            SpeedMode::HighSpeed | SpeedMode::Sdr25 | SpeedMode::Ddr50 => 50_000_000,
            SpeedMode::Sdr50 => 100_000_000,
            SpeedMode::Sdr104 => 208_000_000,
        }
    }
    /// The access-mode function number of CMD6 function group 1 (0 = default / SDR12, 1 = high speed / SDR25, 2 = SDR50,
    /// 3 = SDR104, 4 = DDR50).
    pub fn function(self) -> u8 {
        match self {
            SpeedMode::Default | SpeedMode::Sdr12 => 0,
            SpeedMode::HighSpeed | SpeedMode::Sdr25 => 1,
            SpeedMode::Sdr50 => 2,
            SpeedMode::Sdr104 => 3,
            SpeedMode::Ddr50 => 4,
        }
    }
    pub fn is_uhs(self) -> bool {
        !matches!(self, SpeedMode::Default | SpeedMode::HighSpeed)
    }
    /// SDR50 / SDR104 need sampling-point tuning (CMD19).
    pub fn needs_tuning(self) -> bool {
        matches!(self, SpeedMode::Sdr50 | SpeedMode::Sdr104)
    }
    pub fn name(self) -> &'static str {
        match self {
            SpeedMode::Default => "default speed",
            SpeedMode::HighSpeed => "high speed",
            SpeedMode::Sdr12 => "SDR12",
            SpeedMode::Sdr25 => "SDR25",
            SpeedMode::Sdr50 => "SDR50",
            SpeedMode::Ddr50 => "DDR50",
            SpeedMode::Sdr104 => "SDR104",
        }
    }
}

/// What the host controller (and the board) can do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostCaps {
    /// 1 or 4.
    pub max_bus_width: u8,
    /// Highest card clock the board / controller allows; 0 = no limit.
    pub max_clock: u32,
    /// 3.3 V high speed (50 MHz).
    pub high_speed: bool,
    /// The signalling voltage can be switched to 1.8 V (controller capability AND board regulator).
    pub signal_1v8: bool,
    pub sdr50: bool,
    pub sdr104: bool,
    pub ddr50: bool,
    /// Voltage window the host supplies, OCR bit layout (bits 15..23 = 2.7 - 3.6 V).
    pub ocr_window: u32,
    /// Ask for the extended-power (XPC, > 150 mA) state in ACMD41.
    pub xpc: bool,
}

impl HostCaps {
    /// Plain 3.3 V host: 1-bit, default speed, 2.7 - 3.6 V.
    pub const fn basic() -> HostCaps {
        HostCaps {
            max_bus_width: 1,
            max_clock: 0,
            high_speed: false,
            signal_1v8: false,
            sdr50: false,
            sdr104: false,
            ddr50: false,
            ocr_window: 0x00ff_8000,
            xpc: false,
        }
    }
    /// Any UHS-I mode usable (a switch to 1.8 V is only worth it then).
    pub fn uhs(&self) -> bool {
        self.signal_1v8 && (self.sdr50 || self.sdr104 || self.ddr50)
    }
}
