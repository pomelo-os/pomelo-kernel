// SPDX-License-Identifier: GPL-2.0-only
//! Kernel console: `print!`/`println!` over the chip UART.  Output is serialised by masking interrupts (no lock needed on one hart).
use crate::chip;
use core::fmt::{self, Write};

pub struct Console;
impl Write for Console {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for b in s.bytes() {
            if b == b'\n' {
                chip::console_putc(b'\r');
            }
            chip::console_putc(b);
        }
        Ok(())
    }
}

pub fn print(args: fmt::Arguments) {
    let g = crate::csr::irq_save();
    let _ = Console.write_fmt(args);
    crate::csr::irq_restore(g);
}

pub fn write_bytes(b: &[u8]) {
    let g = crate::csr::irq_save();
    for &c in b {
        if c == b'\n' {
            chip::console_putc(b'\r');
        }
        chip::console_putc(c);
    }
    crate::csr::irq_restore(g);
}

#[macro_export]
macro_rules! print { ($($a:tt)*) => { $crate::console::print(format_args!($($a)*)) }; }
#[macro_export]
macro_rules! println { () => { $crate::print!("\n") }; ($($a:tt)*) => { $crate::print!("{}\n", format_args!($($a)*)) }; }
