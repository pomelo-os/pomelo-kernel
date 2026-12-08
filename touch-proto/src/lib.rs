// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Hardware-independent touchscreen logic: register-level protocols of the Goodix GT9xx and FocalTech FT5x06 controllers
//! (and the Raspberry Pi firmware's shared-memory copy of the FT5406), a slot based (evdev protocol B) multitouch tracker,
//! the coordinate transform (swap / invert / scale / 3-point affine calibration), the `touch=` kernel argument parser,
//! and scripted mock controllers for host and kernel tests.  All device data is untrusted: every parser bounds-checks.
#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;

pub mod ft5x06;
pub mod goodix;
pub mod mock;
pub mod panel;
pub mod spec;
pub mod tracker;
pub mod transform;

use alloc::string::String;
use alloc::vec::Vec;
use i2c_core::{I2cBus, I2cError};

/// One finger as reported by a controller (raw panel coordinates).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RawPoint {
    /// The controller's track id of the finger.
    pub id: u8,
    pub x: u16,
    pub y: u16,
    /// Touch size / weight (0 if unknown).
    pub size: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TouchError {
    Bus(I2cError),
    /// The controller's answer makes no sense (bad product id, garbage).
    Protocol(&'static str),
    /// The frame announced more touches than the controller can have: dropped.
    BadCount(u8),
}

impl From<I2cError> for TouchError {
    fn from(e: I2cError) -> Self {
        TouchError::Bus(e)
    }
}

/// What probe learned about the panel.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Info {
    pub controller: String,
    pub product_id: String,
    pub fw_version: u16,
    /// Raw coordinate range (max value of x / y), 0 if the controller does not tell.
    pub x_max: u16,
    pub y_max: u16,
    pub max_touches: u8,
    /// Config block checksum verified (Goodix) / not applicable.
    pub cfg_checksum_ok: Option<bool>,
}

/// Result of one poll.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Poll {
    /// Nothing new (controller had no fresh frame).
    NoData,
    /// A frame: the fingers currently down (possibly none = all lifted).
    Frame(Vec<RawPoint>),
}

/// A controller driver: probe once, then poll.
pub trait Controller {
    fn probe(&mut self, bus: &mut dyn I2cBus) -> Result<Info, TouchError>;
    fn poll(&mut self, bus: &mut dyn I2cBus) -> Result<Poll, TouchError>;
}

#[cfg(test)]
mod tests;
