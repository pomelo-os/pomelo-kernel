// SPDX-License-Identifier: GPL-2.0-only
//! Storage stack of the Pomelo rv32 kernel (docs/RV32-STORAGE.md).
//!
//! * [`blk`]     `BlockDev` trait, bounded LRU sector cache, registry of at most 4 devices.
//! * [`nor_blk`] NOR flash as a block device / MTD-like device, partitions, OTA service, KV store.
//! * [`sd`]      SD card over `sd_proto::Host` (block I/O, retries, error counters) and the SPI-mode SD host (`Spi` trait).
//! * [`emmc`]    eMMC over `emmc_proto::Host`.
//! * [`pfs`]     PFS: tiny log-structured, CRC-protected, wear-levelled, power-fail-safe file system on any `NorFlash`.
//! * [`mock`]    RAM models of an SD card (SD-bus host and SPI-mode card) with fault injection.
//! * [`dev`]     Chip-specific register drivers.  UNVERIFIED, compile-checked only.
//!
//! `no_std` + `alloc`, no atomics (builds for riscv32imc), no `unsafe` outside `dev`.
#![no_std]
extern crate alloc;
#[cfg(test)]
extern crate std;

pub mod blk;
pub mod crc;
pub mod dev;
pub mod emmc;
pub mod mock;
pub mod nor_blk;
pub mod pfs;
pub mod ramnor;
pub mod sd;
pub mod selftest;
