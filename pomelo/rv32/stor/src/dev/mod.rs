// SPDX-License-Identifier: GPL-2.0-only
//! Chip-specific register drivers.  EVERYTHING in this directory is UNVERIFIED: register offsets and bit layouts were written from
//! memory of the Synopsys DesignWare MSHC / ESP32 GP-SPI/SPIMEM designs, never checked against an ESP32-P4 TRM, never run on
//! hardware, not even against a register-level model.  They are compile-checked only.  See esp32/docs/ESP-UNVERIFIED.md section 7.
pub mod p4_sdhost;
pub mod p4_spiflash;
