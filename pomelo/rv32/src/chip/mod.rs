// SPDX-License-Identifier: GPL-2.0-only
//! Chip support surface.  Everything the portable kernel needs from the SoC is in the module re-exported here; a new chip
//! (ESP32-C3/C5/C6/P4) adds `chip/<name>.rs` with the same items and a `chips/<name>.x` memory map, and a `chip-<name>` feature.
//!
//! Required items: `NAME`, `TIMEBASE_HZ`, `NUM_HARTS`, `PMP_ENTRIES`, `console_init()`, `console_putc(u8)`, `console_getc() -> Option<u8>`,
//! `instret() -> u32`, `cycles() -> u32`, `irq_init()`, `is_tick(code) -> bool`, `timer_now() -> u64`, `timer_arm(deadline: u64)` (machine timer interrupt at that time), `timer_ack()`, `hw_random() -> Option<u32>`,
//! `poweroff(code: u32) -> !`.  Interrupts other than the tick are not used yet (console input is polled from the tick).
#[cfg(feature = "chip-qemu-virt")]
mod qemu_virt;
#[cfg(feature = "chip-qemu-virt")]
pub use qemu_virt::*;
