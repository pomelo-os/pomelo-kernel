// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! 16550 UART on COM1: the kernel console.

use super::cpu::{inb, outb};

const COM1: u16 = 0x3f8;

pub fn init() {
    unsafe {
        outb(COM1 + 1, 0x00); // no interrupts
        outb(COM1 + 3, 0x80); // DLAB
        outb(COM1, 0x01); // 115200 baud
        outb(COM1 + 1, 0x00);
        outb(COM1 + 3, 0x03); // 8N1
        outb(COM1 + 2, 0xc7); // FIFO on, cleared
        outb(COM1 + 4, 0x03); // DTR | RTS
    }
}

fn put(b: u8) {
    unsafe {
        let mut spins = 0u32;
        while inb(COM1 + 5) & 0x20 == 0 && spins < 1_000_000 {
            spins += 1;
            core::hint::spin_loop();
        }
        outb(COM1, b);
    }
}

pub fn write_bytes(bytes: &[u8]) {
    for &b in bytes {
        if b == b'\n' {
            put(b'\r');
        }
        put(b);
    }
}

/// Raise an interrupt (ISA IRQ 4) when a byte arrives.
pub fn enable_rx_interrupt() {
    unsafe {
        outb(COM1 + 1, 0x01); // IER: received data available
        outb(COM1 + 4, 0x0b); // MCR: DTR | RTS | OUT2 (OUT2 gates the interrupt line on PCs)
    }
}

/// Non-blocking read of one received byte.
pub fn read_byte() -> Option<u8> {
    unsafe {
        if inb(COM1 + 5) & 0x01 != 0 { Some(inb(COM1)) } else { None }
    }
}
