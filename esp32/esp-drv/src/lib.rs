// SPDX-License-Identifier: GPL-2.0-only
//! Drivers for the Pomelo RV32 kernel on ESP32-C3/C5/C6/P4, generic over [`esp_regs::Mmio`].
//!
//! HONESTY: every driver here was exercised only against *mock register models written by the same author from the same
//! (remembered) documentation*.  Nothing has run on silicon or in an emulator.  Register layouts marked in
//! `docs/ESP-UNVERIFIED.md` must be checked against Espressif's TRM and headers before real hardware use.
//!
//! Concurrency: drivers take `&mut self` and use no atomics (the C3 has none).  The kernel must provide mutual exclusion
//! (IRQ-off critical section) when an interrupt handler and thread code share a driver.
#![no_std]
#![cfg_attr(not(test), forbid(unsafe_code))]
#[cfg(test)]
#[macro_use]
extern crate std;

pub mod clock;
pub mod efuse;
pub mod gpio;
pub mod i2c;
pub mod intc;
pub mod ring;
pub mod rng;
pub mod spi;
pub mod systimer;
pub mod uart;
pub mod wdt;

#[cfg(test)]
mod testutil;

pub use esp_regs::{Chip, Conf, Mmio, Periph, Platform};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// A bounded wait ran out.
    Timeout,
    /// Argument out of range (pin, line, length, baud...).
    InvalidArg,
    /// This chip/peripheral combination has no (trusted) register map.
    Unsupported,
    /// Register readback did not show the expected state.
    Hardware,
    /// Controller reported NACK / bus error / arbitration loss (I2C, details in the I2C error).
    Bus,
    /// Entropy source not declared healthy.
    NotHealthy,
}

/// Blocking delay for drivers that need to pace accesses.
pub trait DelayUs {
    fn delay_us(&mut self, us: u32);
}
