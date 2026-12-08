// SPDX-License-Identifier: GPL-2.0-only
//! ESP32-C3 / C5 / C6 / P4 register maps for the Pomelo RV32 kernel.
//!
//! Everything here was written from the author's memory of Espressif's TRMs, esp-idf headers and esptool, with NO network
//! access and NO hardware.  Each peripheral base carries a [`chip::Conf`] confidence; see `docs/ESP-UNVERIFIED.md`.
//! Drivers are verified only against mock register models (feature `mock`), never against silicon.
#![no_std]
#[cfg(any(feature = "mock", test))]
extern crate alloc;
#[cfg(test)]
extern crate std;

pub mod chip;
pub mod mmio;
pub mod regs;
#[cfg(any(feature = "mock", test))]
pub mod mock;

pub use chip::{Chip, Conf, MemMap, Periph, Platform, Region};
pub use mmio::{Field, Hw, Mmio, bit};
