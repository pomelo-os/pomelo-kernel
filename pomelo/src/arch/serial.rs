// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! 16550 UART on COM1: the kernel console.
//!
//! Many laptops have no COM1 at all: the I/O ports then read as a floating bus (0xff), so "data ready" is always set
//! and a polling reader sees an endless stream of 0xff bytes.  `init` therefore probes for a real 16550 first (scratch
//! register round trip, no all-ones registers) and an absent port reads nothing and writes nothing.

use super::cpu::{inb, outb};
use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};

const COM1: u16 = 0x3f8;

/// A UART answered the probe.  True until `init` has looked (output before that goes out as it always did).
static PRESENT: AtomicBool = AtomicBool::new(true);
/// Test hook `serial.stuckff=1|2`: 1 = the port reads as a floating bus at probe time (the probe must reject it),
/// 2 = the UART "dies" after the probe: every read returns 0xff (the polling code must stay bounded).
/// The UART reported a working 16-byte transmit FIFO (IIR bits 7:6 = 11) after `init` enabled it.
static FIFO_OFF: AtomicBool = AtomicBool::new(false);
static FIFO: AtomicBool = AtomicBool::new(false);
static STUCK: AtomicU8 = AtomicU8::new(0);

fn rd(reg: u16) -> u8 {
    if STUCK.load(Ordering::Relaxed) != 0 {
        return 0xff;
    }
    // Safety: legacy UART register read; a missing UART reads as 0xff.
    unsafe { inb(COM1 + reg) }
}

fn wr(reg: u16, v: u8) {
    // Safety: legacy UART register write; a missing UART ignores it.
    unsafe { outb(COM1 + reg, v) }
}

/// Is there a 16550 behind COM1?
fn probe() -> bool {
    let (lsr, msr, iir) = (rd(5), rd(6), rd(2));
    if lsr == 0xff || (msr == 0xff && iir == 0xff) {
        return false; // floating bus
    }
    // The scratch register holds whatever is written to it.
    wr(7, 0xa5);
    let a = rd(7);
    wr(7, 0x5a);
    let b = rd(7);
    a == 0xa5 && b == 0x5a
}

pub fn init() {
    let present = probe();
    PRESENT.store(present, Ordering::Relaxed);
    if !present {
        return;
    }
    wr(1, 0x00); // no interrupts
    wr(3, 0x80); // DLAB
    wr(0, 0x01); // 115200 baud
    wr(1, 0x00);
    wr(3, 0x03); // 8N1
    wr(2, 0xc7); // FIFO on, cleared
    FIFO.store(rd(2) & 0xc0 == 0xc0 && !FIFO_OFF.load(Ordering::Relaxed), Ordering::Relaxed);
    wr(4, 0x03); // DTR | RTS
}

pub fn early_options(cmdline: &str) {
    // `serial.off=1`: never touch COM1 again (each byte is an inb + an outb, two VM exits in a virtual machine; a slow or
    // odd UART emulation turns a 30 KiB boot log into seconds).  The log stays in the kernel ring buffer and on the display.
    // `serial.fifo=0`: one status read per byte again (the old behaviour; the default sends up to 16 bytes per status read).
    FIFO_OFF.store(cmdline.split_ascii_whitespace().any(|w| w == "serial.fifo=0"), Ordering::Relaxed);
    if FIFO_OFF.load(Ordering::Relaxed) {
        FIFO.store(false, Ordering::Relaxed);
    }
    if cmdline.split_ascii_whitespace().any(|w| w == "serial.off=1") {
        PRESENT.store(false, Ordering::Relaxed);
        return;
    }
}

/// `serial.stuckff=N` from the command line (test hook, see `STUCK`).
pub fn set_options(cmdline: &str) {
    let n = cmdline.split_ascii_whitespace().find_map(|w| w.strip_prefix("serial.stuckff=")).and_then(|v| v.parse::<u8>().ok()).unwrap_or(0);
    if n == 0 {
        return;
    }
    STUCK.store(n, Ordering::Relaxed);
    if n == 1 {
        init(); // probes again, through the floating bus: must come out "absent"
        println!("serial: stuckff=1: COM1 {}", if present() { "STILL PRESENT (probe failed to reject it)" } else { "absent, ignored" });
    }
}

pub fn present() -> bool {
    PRESENT.load(Ordering::Relaxed)
}

/// Wait until the transmitter can take a byte (with a FIFO: until it is empty).  False = gave up, the port is now off.
fn wait_thre() -> bool {
    let mut spins = 0u32;
    while rd(5) & 0x20 == 0 {
        spins += 1;
        if spins >= 100_000 {
            // The transmitter never became ready: stop using the port (each byte would cost this long again).
            PRESENT.store(false, Ordering::Relaxed);
            return false;
        }
        core::hint::spin_loop();
    }
    true
}

fn put(b: u8) {
    if wait_thre() {
        wr(0, b);
    }
}

pub fn write_bytes(bytes: &[u8]) {
    if !present() {
        return;
    }
    if FIFO.load(Ordering::Relaxed) {
        // THRE (LSR bit 5) with a FIFO means the whole 16-byte FIFO is empty: after one status read up to 16 bytes can go
        // out back to back.  In a virtual machine every port access is a VM exit, so this nearly halves the cost of a log line.
        let mut left = 0u32;
        for &b in bytes {
            for c in if b == b'\n' { [b'\r', b] } else { [b, 0] }.iter().take(if b == b'\n' { 2 } else { 1 }) {
                if left == 0 {
                    if !wait_thre() {
                        return;
                    }
                    left = 16;
                }
                wr(0, *c);
                left -= 1;
            }
        }
        return;
    }
    for &b in bytes {
        if b == b'\n' {
            put(b'\r');
        }
        put(b);
    }
}

/// Raise an interrupt (ISA IRQ 4) when a byte arrives.
pub fn enable_rx_interrupt() {
    if !present() {
        return;
    }
    wr(1, 0x01); // IER: received data available
    wr(4, 0x0b); // MCR: DTR | RTS | OUT2 (OUT2 gates the interrupt line on PCs)
}

/// Non-blocking read of one received byte.
pub fn read_byte() -> Option<u8> {
    if !present() {
        return None;
    }
    let lsr = rd(5);
    // Bit 0 = data ready; an all-ones status is a bus with nothing on it, not a UART with every flag raised.
    if lsr == 0xff {
        if STUCK.load(Ordering::Relaxed) == 2 {
            return Some(0xff); // the hook feeds the polling loops what a floating bus would
        }
        return None;
    }
    if lsr & 0x01 != 0 { Some(rd(0)) } else { None }
}
