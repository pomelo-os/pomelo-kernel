// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Error classification, bounded retries and the recovery policy for failed data transfers.

use crate::types::Error;

/// R1 card-status error bits (OUT_OF_RANGE .. ERASE_PARAM, WP_VIOLATION, CARD_ECC_FAILED, CC_ERROR, ERROR, AKE_SEQ_ERROR);
/// CARD_IS_LOCKED (bit 25) is not an error of the command.
pub const R1_ERRORS: u32 = 0xfdf8_0000 | 1 << 3;
pub const R1_READY_FOR_DATA: u32 = 1 << 8;

pub const STATE_IDLE: u32 = 0;
pub const STATE_READY: u32 = 1;
pub const STATE_IDENT: u32 = 2;
pub const STATE_STBY: u32 = 3;
pub const STATE_TRAN: u32 = 4;
pub const STATE_DATA: u32 = 5;
pub const STATE_RCV: u32 = 6;
pub const STATE_PRG: u32 = 7;
pub const STATE_DIS: u32 = 8;

/// CURRENT_STATE of an R1 status.
pub fn card_state(status: u32) -> u32 {
    status >> 9 & 0xf
}

/// `Err(Io)` if the card reports an error in its status.
pub fn check_status(status: u32) -> Result<(), Error> {
    if status & R1_ERRORS != 0 { Err(Error::Io) } else { Ok(()) }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    /// Transient: try again (possibly after a stop command / reset).
    Retry,
    /// Will not get better: report it.
    Fatal,
    /// The card is gone.
    NoCard,
}

pub fn classify(e: Error) -> Class {
    match e {
        Error::Timeout | Error::Crc | Error::Io => Class::Retry,
        Error::Unsupported | Error::Invalid => Class::Fatal,
        Error::NoCard => Class::NoCard,
    }
}

/// Run `f(attempt)` up to `max` times (at least once) while it fails with a retryable error; the last error is returned.
pub fn retry<T>(max: u32, mut f: impl FnMut(u32) -> Result<T, Error>) -> Result<T, Error> {
    let mut n = 0;
    loop {
        match f(n) {
            Ok(v) => return Ok(v),
            Err(e) => {
                n += 1;
                if n >= max.max(1) || classify(e) != Class::Retry {
                    return Err(e);
                }
            }
        }
    }
}

/// What to do after a data transfer failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// Retry the transfer; `stop`: send CMD12 first (a multi-block transfer may still be open); `single`: from now
    /// on one block per command (isolate the bad block); `reset`: reset the controller's command / data lines.
    Retry { stop: bool, single: bool, reset: bool },
    Abort,
}

/// `failures`: how many attempts of this transfer failed so far including this one (1 = first failure);
/// `max`: attempts allowed; `multi`: the failed transfer was a multi-block one.
pub fn data_action(e: Error, failures: u32, max: u32, multi: bool) -> Action {
    if failures >= max || classify(e) != Class::Retry {
        return Action::Abort;
    }
    Action::Retry { stop: multi, single: failures >= 2, reset: true }
}

/// Error counters shown in /proc.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counters {
    pub timeouts: u32,
    pub crc: u32,
    pub io: u32,
    pub retries: u32,
    /// Transfers that failed at first and succeeded on a retry.
    pub recovered: u32,
    /// Transfers given up on.
    pub failed: u32,
}

impl Counters {
    pub const fn new() -> Counters {
        Counters { timeouts: 0, crc: 0, io: 0, retries: 0, recovered: 0, failed: 0 }
    }
    pub fn record(&mut self, e: Error) {
        match e {
            Error::Timeout => self.timeouts = self.timeouts.saturating_add(1),
            Error::Crc => self.crc = self.crc.saturating_add(1),
            _ => self.io = self.io.saturating_add(1),
        }
    }
}
