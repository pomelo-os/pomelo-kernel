// SPDX-License-Identifier: GPL-2.0-only
//! Chip support surface.  Everything the portable kernel needs from the SoC is in the module re-exported here; a new chip
//! (ESP32-C3/C5/C6/P4) adds `chip/<name>.rs` with the same items and a `chips/<name>.x` memory map, and a `chip-<name>` feature.
//!
//! Required items: `NAME`, `TIMEBASE_HZ`, `NUM_HARTS`, `PMP_ENTRIES`, `console_init()`, `console_putc(u8)`, `console_getc() -> Option<u8>`,
//! `instret() -> u32`, `cycles() -> u32`, `irq_init()` (tick + IPI of the calling hart), `is_tick(code) -> bool`, `is_ipi(code) -> bool`,
//! `ipi_send(hart)`, `ipi_clear()`, `start_hart(hart)`, `timer_now() -> u64`, `timer_arm(deadline: u64)` (tick of the calling hart at that
//! time), `timer_ack()`, `hw_random() -> Option<u32>`, `psram() -> Option<(start, end)>`, `early_init()` (optional hook, runs first in
//! rust_main), `poweroff(code: u32) -> !`.  Interrupts other than tick and IPI are not used yet (console input is polled from the tick).
//!
//! The device-level pieces are traits with backends in the submodules (`uart`, `timer`, `timer_systimer`, `intc`); all backends are
//! compiled into every build so the unverified ones are at least type-checked, but only the selected chip file uses them.
pub mod intc;
pub mod timer;
pub mod timer_systimer;
pub mod uart;

#[cfg(feature = "chip-qemu-virt")]
mod qemu_virt;
#[cfg(feature = "chip-qemu-virt")]
pub use qemu_virt::*;
#[cfg(feature = "chip-p4")]
mod p4;
#[cfg(feature = "chip-p4")]
pub use p4::*;

#[cfg(not(feature = "chip-p4"))]
pub fn early_init() {}
