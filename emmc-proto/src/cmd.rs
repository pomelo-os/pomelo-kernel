// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Command builders and R1 status handling.
use crate::{Error, Host, RespKind};

pub const GO_IDLE: u8 = 0;
pub const SEND_OP_COND: u8 = 1;
pub const ALL_SEND_CID: u8 = 2;
pub const SET_RELATIVE_ADDR: u8 = 3;
pub const SWITCH: u8 = 6;
pub const SELECT_CARD: u8 = 7;
pub const SEND_EXT_CSD: u8 = 8;
pub const SEND_CSD: u8 = 9;
pub const STOP_TRANSMISSION: u8 = 12;
pub const SEND_STATUS: u8 = 13;
pub const READ_SINGLE: u8 = 17;
pub const READ_MULTIPLE: u8 = 18;
pub const SEND_TUNING_BLOCK_HS200: u8 = 21;
pub const SET_BLOCK_COUNT: u8 = 23;
pub const WRITE_SINGLE: u8 = 24;
pub const WRITE_MULTIPLE: u8 = 25;
pub const ERASE_GROUP_START: u8 = 35;
pub const ERASE_GROUP_END: u8 = 36;
pub const ERASE: u8 = 38;

/// R1 error bits (out of range, misalign, block len, erase seq / param, WP violation, CRC, illegal command, ECC,
/// CC error, error) and SWITCH_ERROR; "card is locked" (bit 25) is not an error of the command.
pub const R1_ERRORS: u32 = 0xfdf8_0000 | 1 << 7;
pub const R1_READY_FOR_DATA: u32 = 1 << 8;
pub const STATE_TRAN: u32 = 4;

pub fn r1_state(status: u32) -> u32 {
    status >> 9 & 15
}

/// Check an R1 status word for error bits.
pub fn r1_check(status: u32) -> Result<(), Error> {
    if status & R1_ERRORS != 0 { Err(Error::Io) } else { Ok(()) }
}

/// CMD6 argument: access = write byte (3), index, value, command set 0.
pub fn switch_arg(index: u8, value: u8) -> u32 {
    3 << 24 | (index as u32) << 16 | (value as u32) << 8
}

/// BUS_WIDTH value for `width` (1, 4, 8) and DDR; None for an impossible combination (DDR needs 4 or 8 bits).
pub fn bus_width_value(width: u8, ddr: bool) -> Option<u8> {
    match (width, ddr) {
        (1, false) => Some(0),
        (4, false) => Some(1),
        (8, false) => Some(2),
        (4, true) => Some(5),
        (8, true) => Some(6),
        _ => None,
    }
}

/// HS_TIMING value of a timing mode (HS400 = 3, HS200 = 2, everything at 26..52 MHz: 1 or 0).
pub fn hs_timing_value(t: crate::Timing) -> u8 {
    match t {
        crate::Timing::Legacy => 0,
        crate::Timing::HighSpeed | crate::Timing::Ddr52 => 1,
        crate::Timing::Hs200 => 2,
        crate::Timing::Hs400 => 3,
    }
}

/// CMD23 argument: block count (16 bit) with the reliable-write bit 31 clear.
pub fn set_block_count_arg(count: u32) -> u32 {
    count & 0xffff
}

/// Erase CMD38 arguments.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EraseKind {
    /// Erase whole erase groups.
    Erase,
    /// Trim: write blocks (512 B) become "don't care" (needs SEC_GB_CL_EN).
    Trim,
    /// Discard: the card may or may not erase; reads return old or erased data (rev >= 6).
    Discard,
    /// Secure erase (SEC_ER_EN).
    SecureErase,
}

pub fn erase_arg(k: EraseKind) -> u32 {
    match k {
        EraseKind::Erase => 0,
        EraseKind::Trim => 1,
        EraseKind::Discard => 3,
        EraseKind::SecureErase => 0x8000_0000,
    }
}

/// Wait (bounded: `budget_ms` polls one millisecond apart) until CMD13 shows the card in transfer state and ready.
/// An error bit in any status (SWITCH_ERROR, ...) is reported at once.
pub fn poll_ready(h: &mut dyn Host, rca: u16, budget_ms: u32) -> Result<(), Error> {
    for _ in 0..budget_ms.max(1) {
        let s = h.cmd(SEND_STATUS, (rca as u32) << 16, RespKind::R1)?[0];
        r1_check(s)?;
        if s & R1_READY_FOR_DATA != 0 && r1_state(s) == STATE_TRAN {
            return Ok(());
        }
        h.delay_us(1000);
    }
    Err(Error::Timeout)
}

/// CMD6 SWITCH of one EXT_CSD byte, the R1 error check, then the CMD13 poll.  `poll`: false only for the HS200 /
/// HS400 timing switch, where the card answers CMD13 reliably only once the host is tuned (the caller polls after tuning).
pub fn switch(h: &mut dyn Host, rca: u16, index: u8, value: u8, budget_ms: u32, poll: bool) -> Result<(), Error> {
    let r = h.cmd(SWITCH, switch_arg(index, value), RespKind::R1b)?;
    r1_check(r[0])?;
    if poll { poll_ready(h, rca, budget_ms) } else { Ok(()) }
}

/// Address argument for sector `s`: the sector number on a sector-addressed card, else the byte offset (must fit 32 bits).
pub fn addr_arg(sector_mode: bool, s: u64) -> Result<u32, Error> {
    if sector_mode {
        u32::try_from(s).map_err(|_| Error::OutOfRange)
    } else {
        s.checked_mul(512).and_then(|b| u32::try_from(b).ok()).ok_or(Error::OutOfRange)
    }
}
