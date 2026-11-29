// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Kernel console (serial) and the `print!`/`println!` macros.

use crate::arch::serial;
use crate::sync::Spinlock;
use core::fmt::{self, Write};

static CONSOLE: Spinlock<()> = Spinlock::new(());

/// Console output from before a display is available, replayed onto the
/// screen once the frame-buffer console starts.
struct Backlog {
    data: [u8; 4096],
    len: usize,
}

static BACKLOG: Spinlock<Backlog> = Spinlock::new(Backlog { data: [0; 4096], len: 0 });

/// Everything ever printed (kernel messages and what programs write to the console), newest last, kept in a
/// ring: `/proc/kmsg`, `dmesg`, and the replay when the boot splash gives way to the text console.
const KMSG_SIZE: usize = 256 * 1024;
struct Ring {
    data: [u8; KMSG_SIZE],
    /// Total bytes ever written (the write position is `head % KMSG_SIZE`).
    head: usize,
}

static KMSG: Spinlock<Ring> = Spinlock::new(Ring { data: [0; KMSG_SIZE], head: 0 });

fn ring_push(bytes: &[u8]) {
    let mut r = KMSG.lock();
    for &b in bytes {
        let at = r.head % KMSG_SIZE;
        r.data[at] = b;
        r.head += 1;
    }
}

/// The last `max` bytes of the log (all of it if it is shorter), oldest first.
pub fn kmsg(max: usize) -> alloc::vec::Vec<u8> {
    let r = KMSG.lock();
    let n = r.head.min(KMSG_SIZE).min(max);
    let start = r.head - n;
    (start..r.head).map(|i| r.data[i % KMSG_SIZE]).collect()
}

/// The frame buffer of a display that is not shown as a text console because the boot splash owns it.
static DEFERRED: Spinlock<Option<crate::drivers::display::Framebuffer>> = Spinlock::new(None);

/// The retained console text, oldest byte first (VBOX2 name for `kmsg`).
pub fn log_text() -> alloc::vec::Vec<u8> {
    kmsg(usize::MAX)
}

/// Send `bytes` to every console device.
fn emit(bytes: &[u8]) {
    serial::write_bytes(bytes);
    ring_push(bytes);
    if crate::fbcon::active() {
        crate::fbcon::write(bytes);
    } else {
        let mut log = BACKLOG.lock();
        let n = bytes.len().min(log.data.len() - log.len);
        let start = log.len;
        log.data[start..start + n].copy_from_slice(&bytes[..n]);
        log.len += n;
    }
}

/// Start showing the console on `fb`, including what was printed so far.
pub fn attach_display(fb: crate::drivers::display::Framebuffer) {
    if crate::splash::quiet() {
        *DEFERRED.lock() = Some(fb);
        return;
    }
    let _guard = CONSOLE.lock();
    let log = BACKLOG.lock();
    crate::fbcon::init(fb, &log.data[..log.len]);
}

/// The boot splash gives the display up (Esc, `pomelo.verbose`, panic): show the console, with the recent log.
pub fn show_log() {
    let Some(fb) = DEFERRED.lock().take() else { return };
    let tail = kmsg(24 * 1024);
    let _guard = CONSOLE.lock();
    crate::fbcon::init(fb, &tail);
}

struct Writer;

impl Write for Writer {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        emit(s.as_bytes());
        Ok(())
    }
}

pub fn _print(args: fmt::Arguments) {
    let _guard = CONSOLE.lock();
    let _ = Writer.write_fmt(args);
}

/// Raw byte output, used for user-space writes to stdout/stderr.
pub fn write_bytes(bytes: &[u8]) {
    let _guard = CONSOLE.lock();
    emit(bytes);
}

/// Panic-path printing: never blocks on the console lock.
pub fn _print_panic(args: fmt::Arguments) {
    struct SerialOnly;
    impl Write for SerialOnly {
        fn write_str(&mut self, s: &str) -> fmt::Result {
            serial::write_bytes(s.as_bytes());
            Ok(())
        }
    }
    unsafe { CONSOLE.force_unlock() };
    // The serial port first and without any locks: it must work even if the
    // panic happened inside the display code.
    let _ = SerialOnly.write_fmt(args);
}

#[macro_export]
macro_rules! print {
    ($($arg:tt)*) => { $crate::console::_print(format_args!($($arg)*)) };
}

#[macro_export]
macro_rules! println {
    () => { $crate::print!("\n") };
    ($($arg:tt)*) => { $crate::console::_print(format_args!("{}\n", format_args!($($arg)*))) };
}
