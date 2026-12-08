// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Hooks to hardware that the engine cannot provide itself.
//!
//! * [`RollbackGuard`]: a monotonic counter that survives restoring the disk
//!   (a TPM NV counter).  The superblock records the counter value; a disk
//!   whose recorded value is *below* the counter has been rolled back to an
//!   older state, and mounting it is refused.  The counter is advanced at
//!   mount, at unmount and at most once per `BUMP_INTERVAL` seconds while
//!   mounted, so an attacker who restores an image can only return to a state
//!   no older than the last advance.  (A TPM NV counter has limited write
//!   endurance; that is why the interval exists.)
//! * [`KeyStore`]: seals a small secret to the state of the machine (a TPM
//!   policy bound to PCR values), so an encrypted subvolume can be unlocked
//!   without a passphrase on the machine that created it, running the
//!   software it was sealed to.

use crate::error::Result;
use alloc::vec::Vec;

pub trait RollbackGuard: Send {
    /// The counter's current value.
    fn read(&mut self) -> Result<u64>;
    /// Advance by one; returns the new value.
    fn increment(&mut self) -> Result<u64>;
}

pub trait KeyStore: Send {
    fn seal(&mut self, secret: &[u8; 32]) -> Result<Vec<u8>>;
    fn unseal(&mut self, blob: &[u8]) -> Result<[u8; 32]>;
}

/// Seconds between counter advances while a volume stays mounted.
pub const BUMP_INTERVAL: u64 = 60;
