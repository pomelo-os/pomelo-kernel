// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! SD memory card protocol (SD Physical Layer 3.x / 4.x era: SDSC, SDHC, SDXC, UHS-I), independent of the host
//! controller and of the architecture: register decoding (CSD v1/v2/v3, CID, SCR, SD status, CMD6 switch status),
//! speed-mode selection, the CMD11 voltage-switch sequence as a state machine, the initialisation sequence over a
//! [`Host`] trait, and error classification with bounded retries.
//!
//! `no_std`, no unsafe code, no dependencies.  Everything that comes from the card is untrusted: parsers return
//! `Err` for values the specification does not allow and never index out of range.  Written from the public SD
//! Physical Layer Simplified Specification; own code.
#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;

pub mod bits;
pub mod init;
pub mod ocr;
pub mod recover;
pub mod regs;
pub mod switch;
pub mod types;

pub use init::{init, init_detected, read_status, Card, Host, InitError, VoltageSwitch, VsState};
pub use types::{Error, HostCaps, Resp, RespKind, SpeedMode};
