// SPDX-License-Identifier: GPL-2.0-only
//! UART abstraction for the console.  A chip file picks one backend and forwards `console_*` to it.
//!
//! * `Ns16550`: QEMU `virt` (verified in QEMU only), also what many SiFive-style boards use.
//! * `EspUart`: ESP32 C-series/P4 UART block (FIFO register + STATUS.TXFIFO_CNT).  UNVERIFIED: offsets are the same ones as
//!   `esp32/esp-regs/src/regs.rs::uart` (author's memory of the C3 TRM, assumed identical on the P4); the baud rate and the
//!   UART source clock are left as the ROM/bootloader configured them (typically 115200 8N1 on UART0): see docs/P4.md.
use core::ptr::{read_volatile, write_volatile};

pub trait Uart {
    /// One-time setup.  Must be callable with the line already configured by a bootloader.
    fn init(&self);
    /// Blocking transmit of one byte.
    fn putc(&self, c: u8);
    /// Non-blocking receive.
    fn getc(&self) -> Option<u8>;
}

pub struct Ns16550 {
    pub base: usize,
}
impl Uart for Ns16550 {
    fn init(&self) {
        // SAFETY: MMIO of the virt machine.  8N1, FIFO on; QEMU ignores the divisor.
        unsafe {
            write_volatile((self.base + 1) as *mut u8, 0); // IER: no UART interrupts (console input is polled)
            write_volatile((self.base + 2) as *mut u8, 1); // FCR: FIFO enable
            write_volatile((self.base + 3) as *mut u8, 3); // LCR: 8N1
        }
    }
    #[inline]
    fn putc(&self, c: u8) {
        // SAFETY: MMIO; wait for THR empty (LSR bit 5).
        unsafe {
            while read_volatile((self.base + 5) as *const u8) & 0x20 == 0 {}
            write_volatile(self.base as *mut u8, c);
        }
    }
    fn getc(&self) -> Option<u8> {
        // SAFETY: MMIO; LSR bit 0 = data ready.
        unsafe { if read_volatile((self.base + 5) as *const u8) & 1 != 0 { Some(read_volatile(self.base as *const u8)) } else { None } }
    }
}

/// ESP32-family UART (UNVERIFIED, see module doc).  Never executed in any test: QEMU virt has no such device.
pub struct EspUart {
    pub base: usize,
}
impl EspUart {
    pub const FIFO: usize = 0x00; // UNVERIFIED: write = TX byte, read = RX byte
    pub const STATUS: usize = 0x1C; // UNVERIFIED: RXFIFO_CNT [9:0], TXFIFO_CNT [25:16]
    pub const TX_FIFO_DEPTH: u32 = 128; // UNVERIFIED (Medium): FIFO depth
}
impl Uart for EspUart {
    fn init(&self) {
        // Nothing: the ROM bootloader leaves UART0 configured (UNVERIFIED assumption, docs/P4.md).  Baud/clock setup would need the
        // clock tree, which is not touched here.
    }
    fn putc(&self, c: u8) {
        // SAFETY: MMIO; wait until the TX FIFO has room, then push the byte.
        unsafe {
            while (read_volatile((self.base + Self::STATUS) as *const u32) >> 16) & 0x3ff >= Self::TX_FIFO_DEPTH - 1 {}
            write_volatile((self.base + Self::FIFO) as *mut u32, c as u32);
        }
    }
    fn getc(&self) -> Option<u8> {
        // SAFETY: MMIO; RX count nonzero -> pop one byte from the FIFO register.
        unsafe {
            if read_volatile((self.base + Self::STATUS) as *const u32) & 0x3ff != 0 {
                Some(read_volatile((self.base + Self::FIFO) as *const u32) as u8)
            } else {
                None
            }
        }
    }
}
