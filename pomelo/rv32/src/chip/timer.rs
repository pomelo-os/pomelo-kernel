// SPDX-License-Identifier: GPL-2.0-only
//! Tick timer abstraction.  The kernel needs: a free-running 64-bit counter (`now`, units of the chip's TIMEBASE_HZ), a one-shot
//! compare (`arm(deadline)`), acknowledging the compare interrupt, and per-hart operation (every hart arms its own compare).
//! Backends: `Clint` (QEMU virt, the test target; verified in QEMU only) and `timer_systimer::SysTimer` (ESP32-P4, UNVERIFIED,
//! compiled but never run).
use core::ptr::{read_volatile, write_volatile};

pub trait TickTimer {
    /// Counter ticks per second.
    const HZ: u64;
    fn now(&self) -> u64;
    /// Interrupt at counter value `deadline` on hart `hart` (the calling hart).
    fn arm(&self, hart: usize, deadline: u64);
    /// Acknowledge the compare interrupt of `hart` (CLINT: nothing, re-arming clears it).
    fn ack(&self, hart: usize);
}

pub struct Clint {
    pub base: usize,
}
impl Clint {
    pub const MSIP: usize = 0x0000; // + 4 * hart
    pub const MTIMECMP: usize = 0x4000; // + 8 * hart
    pub const MTIME: usize = 0xBFF8;
}
impl TickTimer for Clint {
    const HZ: u64 = 10_000_000;
    fn now(&self) -> u64 {
        let m = self.base + Self::MTIME;
        // SAFETY: MMIO; hi/lo/hi loop for a torn-free read on RV32.
        unsafe {
            loop {
                let hi = read_volatile((m + 4) as *const u32);
                let lo = read_volatile(m as *const u32);
                if read_volatile((m + 4) as *const u32) == hi {
                    return (hi as u64) << 32 | lo as u64;
                }
            }
        }
    }
    fn arm(&self, hart: usize, deadline: u64) {
        let c = self.base + Self::MTIMECMP + 8 * hart;
        // SAFETY: MMIO; write hi = MAX first so that no spurious compare match happens while the halves differ.
        unsafe {
            write_volatile((c + 4) as *mut u32, u32::MAX);
            write_volatile(c as *mut u32, deadline as u32);
            write_volatile((c + 4) as *mut u32, (deadline >> 32) as u32);
        }
    }
    fn ack(&self, _hart: usize) {}
}
