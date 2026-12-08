// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! ESP-style partition table (read / write / validate, MD5 entry checksum) and A/B OTA slot management with an
//! `otadata` sector pair (sequence counter + CRC as ESP-IDF), rollback of unconfirmed images, and a verification hook
//! that cannot be skipped: the only ways to obtain a bootable [`ota::Boot`] or a settable [`ota::VerifiedSlot`] go
//! through a caller-supplied [`ota::Verifier`].  SHA-256 / signatures are the caller's business.
//!
//! `no_std`, no `alloc`, no unsafe, bounded stack (a table is 95 entries of 40 bytes).  Everything read from flash is
//! untrusted: parsing returns `Err`, never panics, never indexes out of range.
#![no_std]
#![forbid(unsafe_code)]

pub mod ota;
pub mod table;

pub use table::{Entry, PartError, Table};
