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

/// Log bytes from stream position `from` (bytes since boot) on, at most `max`; returns them, their start and end position.  Bytes
/// the ring already overwrote are skipped.  Used by `bootlog` to append to the file on the boot stick.
pub fn kmsg_since(from: usize, max: usize) -> (alloc::vec::Vec<u8>, usize, usize) {
    let r = KMSG.lock();
    let start = from.max(r.head.saturating_sub(KMSG_SIZE));
    let end = r.head.min(start.saturating_add(max)).max(start);
    ((start..end).map(|i| r.data[i % KMSG_SIZE]).collect(), start, end)
}

/// Total bytes ever logged.
pub fn kmsg_head() -> usize {
    KMSG.lock().head
}

/// The end of the log copied into `out` without waiting for any lock (panic path); returns the length.
pub fn kmsg_tail(out: &mut [u8]) -> usize {
    let Some(r) = KMSG.try_lock() else { return 0 };
    let n = r.head.min(KMSG_SIZE).min(out.len());
    let start = r.head - n;
    for (k, i) in (start..r.head).enumerate() {
        out[k] = r.data[i % KMSG_SIZE];
    }
    n
}

/// The frame buffer of a display that is not shown as a text console because the boot splash owns it.
static DEFERRED: Spinlock<Option<crate::drivers::display::Framebuffer>> = Spinlock::new(None);

/// The retained console text, oldest byte first (VBOX2 name for `kmsg`).
pub fn log_text() -> alloc::vec::Vec<u8> {
    kmsg(usize::MAX)
}

/// Send `bytes` to every console device.
fn emit(bytes: &[u8]) {
    let t0 = crate::arch::cpu::rdtsc();
    serial::write_bytes(bytes);
    let t1 = crate::arch::cpu::rdtsc();
    SERIAL_CYC.fetch_add(t1.wrapping_sub(t0), Ordering::Relaxed);
    SERIAL_BYTES.fetch_add(bytes.len() as u64, Ordering::Relaxed);
    ring_push(bytes);
    if crate::fbcon::active() {
        crate::fbcon::write(bytes);
        FB_CYC.fetch_add(crate::arch::cpu::rdtsc().wrapping_sub(t1), Ordering::Relaxed);
        FB_BYTES.fetch_add(bytes.len() as u64, Ordering::Relaxed);
    } else {
        let mut log = BACKLOG.lock();
        let n = bytes.len().min(log.data.len() - log.len);
        let start = log.len;
        log.data[start..start + n].copy_from_slice(&bytes[..n]);
        log.len += n;
        drop(log);
        // Not on the screen yet (console not attached, failed to attach, or kept off by the splash): with
        // `pomelo.verbose=1` the early text area shows the log anyway.
        let t2 = crate::arch::cpu::rdtsc();
        crate::arch::earlyfb::log(bytes);
        FB_CYC.fetch_add(crate::arch::cpu::rdtsc().wrapping_sub(t2), Ordering::Relaxed);
        FB_BYTES.fetch_add(bytes.len() as u64, Ordering::Relaxed);
    }
}

use core::sync::atomic::{AtomicU64, Ordering};
// Time the console sinks cost (TSC cycles) and the bytes sent, for the `console:` line before init starts.
static SERIAL_CYC: AtomicU64 = AtomicU64::new(0);
static SERIAL_BYTES: AtomicU64 = AtomicU64::new(0);
static FB_CYC: AtomicU64 = AtomicU64::new(0);
static FB_BYTES: AtomicU64 = AtomicU64::new(0);

/// One line: how much printing cost so far (serial port, frame-buffer text), so a slow sink shows up in the log.
pub fn sink_report() -> alloc::string::String {
    let us = |c: &AtomicU64| crate::drivers::tsc_to_us(c.load(Ordering::Relaxed));
    alloc::format!(
        "console: serial {} bytes {} us ({}), frame-buffer text {} bytes {} us, ring {} KiB",
        SERIAL_BYTES.load(Ordering::Relaxed),
        us(&SERIAL_CYC),
        if serial::present() { "present" } else { "absent or off" },
        FB_BYTES.load(Ordering::Relaxed),
        us(&FB_CYC),
        KMSG.lock().head.min(KMSG_SIZE) >> 10
    )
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
