// SPDX-License-Identifier: GPL-2.0-only
//! Boot-image support for Pomelo on ESP32 RISC-V chips: app-image format, partition table, ELF reader, SHA-256 / MD5,
//! and the `FlashDev` boundary trait.  Written from memory of esp-idf's `esp_image_format.h`, `esp_partition.h` and esptool;
//! NOT validated against the real ESP-IDF bootloader (no bootloader binary or tool was available).  All parsers take
//! untrusted bytes and return errors instead of panicking (checked by the fuzz tests).
#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;
#[cfg(test)]
#[macro_use]
extern crate std;

pub mod elf;
pub mod flash;
pub mod image;
pub mod md5;
pub mod partition;
pub mod sha256;

#[cfg(test)]
mod fuzz;
