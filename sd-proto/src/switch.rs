// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! CMD6 SWITCH_FUNC: argument construction, the 64-byte switch-function status, and speed-mode selection.

use crate::bits::be_bits;
use crate::types::{Error, HostCaps, SpeedMode};

/// CMD6 argument: `switch` false = check mode, true = switch mode; group 1 (access mode) function `access`; all the
/// other groups unchanged (0xf).
pub fn cmd6_arg(switch: bool, access: u8) -> u32 {
    (switch as u32) << 31 | 0x00ff_fff0 | (access as u32 & 0xf)
}

/// The 512-bit status block CMD6 returns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SwitchStatus {
    /// Maximum current / power consumption in mA (0 = not reported).
    pub max_current_ma: u16,
    /// Group 1 (access mode) function support: bit n = function n.
    pub access_support: u16,
    /// Group 1 function the card selected (0xf = switch failed / not selected).
    pub access_selected: u8,
    /// Group 1 function is busy (the switch needs more time).
    pub access_busy: bool,
    pub version: u8,
}

impl SwitchStatus {
    pub fn parse(data: &[u8]) -> Result<SwitchStatus, Error> {
        if data.len() != 64 {
            return Err(Error::Invalid);
        }
        Ok(SwitchStatus {
            max_current_ma: be_bits(data, 511, 496) as u16,
            access_support: be_bits(data, 415, 400) as u16,
            access_selected: be_bits(data, 379, 376) as u8,
            // Busy status of group 1: bits 287..272 (data structure version 1 and later).
            access_busy: be_bits(data, 375, 368) >= 1 && be_bits(data, 287, 272) != 0,
            version: be_bits(data, 375, 368) as u8,
        })
    }
    pub fn supports(&self, function: u8) -> bool {
        function < 16 && self.access_support & 1 << function != 0
    }
}

/// Pick the fastest speed mode both sides support.
///
/// `support`: group 1 support bits from the card (bit 0 = default / SDR12 is always set by a conforming card, bit 1 =
/// high speed / SDR25, 2 = SDR50, 3 = SDR104, 4 = DDR50); `s1v8`: the signalling is at 1.8 V already.
/// At 3.3 V only default / high speed can be chosen; at 1.8 V the UHS-I modes in the order of Linux: SDR104, DDR50,
/// SDR50, SDR25, SDR12.  Modes whose maximum clock lies below `host.max_clock` do not matter; modes above are used at
/// the host limit.
pub fn select_speed(support: u16, host: &HostCaps, s1v8: bool) -> SpeedMode {
    let has = |f: u8| support & 1 << f != 0;
    if s1v8 {
        if host.sdr104 && has(3) {
            return SpeedMode::Sdr104;
        }
        if host.ddr50 && has(4) {
            return SpeedMode::Ddr50;
        }
        if host.sdr50 && has(2) {
            return SpeedMode::Sdr50;
        }
        if host.high_speed && has(1) {
            return SpeedMode::Sdr25;
        }
        return SpeedMode::Sdr12;
    }
    if host.high_speed && has(1) { SpeedMode::HighSpeed } else { SpeedMode::Default }
}

/// The next slower candidate after `m` failed (tuning, read-back ...), for the same signalling voltage.
pub fn fallback(m: SpeedMode, s1v8: bool) -> Option<SpeedMode> {
    match m {
        SpeedMode::Sdr104 => Some(SpeedMode::Ddr50),
        SpeedMode::Ddr50 => Some(SpeedMode::Sdr50),
        SpeedMode::Sdr50 => Some(SpeedMode::Sdr25),
        SpeedMode::Sdr25 => Some(SpeedMode::Sdr12),
        SpeedMode::HighSpeed => Some(SpeedMode::Default),
        SpeedMode::Sdr12 | SpeedMode::Default => {
            let _ = s1v8;
            None
        }
    }
}

/// The clock to run `mode` at: its maximum, limited by the host (0 = no limit) and by TRAN_SPEED for the default
/// speed (high speed and UHS modes ignore TRAN_SPEED).
pub fn mode_clock(mode: SpeedMode, host: &HostCaps, csd_max: u32) -> u32 {
    let mut hz = mode.max_clock();
    if matches!(mode, SpeedMode::Default | SpeedMode::Sdr12) && csd_max != 0 {
        hz = hz.min(csd_max);
    }
    if host.max_clock != 0 {
        hz = hz.min(host.max_clock);
    }
    hz
}
