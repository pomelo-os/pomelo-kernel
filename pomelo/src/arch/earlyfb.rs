// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Boot progress squares on the firmware frame buffer.
//!
//! A hang before the text console exists leaves a blank screen and no clue where the boot stopped
//! (a PC without a serial port gives nothing else).  Each early stage paints one more white
//! square in the top-left corner, so a photo of the screen says how far the kernel got.  Only
//! plain pixel stores: no allocation, no locks, usable before the memory manager is up.

use core::sync::atomic::{AtomicU64, Ordering};

/// Kernel-virtual address of the first pixel (0 = no frame buffer known).
static BASE: AtomicU64 = AtomicU64::new(0);
static STRIDE_PX: AtomicU64 = AtomicU64::new(0);
static LIMIT_PX: AtomicU64 = AtomicU64::new(0);
static PHYS: AtomicU64 = AtomicU64::new(0);
/// The boot splash owns the screen: the progress squares stay off (panic text still prints).
static QUIET: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

pub fn set_quiet(on: bool) {
    QUIET.store(on, Ordering::Relaxed);
}

const SQUARE: u64 = 12;
const PITCH: u64 = 16;
/// First row of the squares: below the loader's own text lines, which fill the top of the screen.
const Y0: u64 = 200;
/// The loader paints squares 0..=4 (before the final memory map, after it, after ExitBootServices,
/// after the page-table switch, after the segment reload); the kernel continues at 5.
const FIRST: u64 = 5;
const TEXT_Y: u64 = Y0 + 32;
const TEXT_ROWS: u64 = 16;

/// Remember the frame buffer.  `phys` must be reachable through the loader's direct map.
pub fn set(phys: u64, stride_px: u32, width: u32, height: u32) {
    if phys == 0 || stride_px == 0 || height < (TEXT_Y + TEXT_ROWS * 16) as u32 || (width as u64) < 16 * PITCH {
        return;
    }
    STRIDE_PX.store(stride_px as u64, Ordering::Relaxed);
    LIMIT_PX.store(width as u64, Ordering::Relaxed);
    PHYS.store(phys, Ordering::Relaxed);
    BASE.store(crate::mm::paging::phys_to_virt(phys), Ordering::Relaxed);
}

/// Stop touching the frame buffer: the kernel is about to replace the loader's page tables (the loader's direct map, which `BASE`
/// points into, is gone from then until [`remap`]).  Writes in between would fault, and with `pomelo.verbose=1` the log mirror
/// writes on every print.
pub fn pause() {
    BASE.store(0, Ordering::Relaxed);
}

/// Map the first rows again once the kernel has its own page tables (the loader's direct map is
/// gone).  Drops the squares for good if the mapping cannot be made.
pub fn remap() {
    let phys = PHYS.load(Ordering::Relaxed);
    if phys == 0 {
        return;
    }
    let bytes = (STRIDE_PX.load(Ordering::Relaxed) * (TEXT_Y + TEXT_ROWS * 16) * 4 + 0xfff) & !0xfff;
    // Safety: the range is the first rows of the firmware's frame buffer.
    match unsafe { crate::mm::paging::ioremap_wc(phys, bytes) } {
        Some(v) => BASE.store(v, Ordering::Relaxed),
        None => BASE.store(0, Ordering::Relaxed),
    }
    // What was printed while the screen was off limits (`pause`): show the log again from the top.
    if LOG_ON.load(Ordering::Relaxed) && BASE.load(Ordering::Relaxed) != 0 {
        let mut tail = [0u8; 2048];
        let n = crate::console::kmsg_tail(&mut tail);
        LOG_CURSOR.store(0, Ordering::Relaxed);
        log(&tail[..n]);
    }
}

/// Paint square number `n` (0..10) of the kernel's part of the row.
pub fn mark(n: u64) {
    let base = BASE.load(Ordering::Relaxed);
    if base == 0 || n >= 10 || QUIET.load(Ordering::Relaxed) {
        return;
    }
    let stride = STRIDE_PX.load(Ordering::Relaxed);
    let x0 = 2 + (FIRST + n) * PITCH;
    for y in Y0..Y0 + SQUARE {
        for x in x0..x0 + SQUARE {
            // Safety: `set`/`rebase` were given a mapped frame buffer covering the rows up to
            // TEXT_Y + TEXT_ROWS * 16 and at least 16 squares wide (checked in `set`).
            unsafe { ((base + (y * stride + x) * 4) as *mut u32).write_volatile(0xffff_ffff) };
        }
    }
}

/// Text cursor (column, row) for [`print`].
static CURSOR: AtomicU64 = AtomicU64::new(0);

/// Write `args` below the squares with the console font (white on black).  For panics and
/// other last words: no allocation, no locks, silently does nothing without a frame buffer.
pub fn print(args: core::fmt::Arguments) {
    use core::fmt::Write;
    struct W;
    impl Write for W {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            for b in s.bytes() {
                put(b);
            }
            Ok(())
        }
    }
    let _ = W.write_fmt(args);
}

fn put(ch: u8) {
    put_at(&CURSOR, ch, false);
}

/// Draw one character at the cursor `cursor`; with `page` a full text area is cleared and starts again at the top.
fn put_at(cursor: &AtomicU64, ch: u8, page: bool) {
    let base = BASE.load(Ordering::Relaxed);
    if base == 0 {
        return;
    }
    let (stride, width) = (STRIDE_PX.load(Ordering::Relaxed), LIMIT_PX.load(Ordering::Relaxed));
    let cols = width / 8;
    let cur = cursor.load(Ordering::Relaxed);
    let (mut col, mut row) = (cur % 1000, cur / 1000);
    if ch == b'\n' {
        col = 0;
        row += 1;
    } else {
        if col >= cols {
            col = 0;
            row += 1;
        }
        if row >= TEXT_ROWS {
            if !page {
                return;
            }
            clear_text_area(base, stride, width);
            row = 0;
        }
        let glyph = crate::fbcon::glyph(ch);
        for (r, bits) in glyph.iter().enumerate() {
            let y = TEXT_Y + row * 16 + r as u64;
            for c in 0..8u64 {
                let px = if bits & (0x80 >> c) != 0 { 0xffff_ffffu32 } else { 0 };
                // Safety: row < TEXT_ROWS and col < width / 8, inside the mapped rows (see `set`).
                unsafe { ((base + (y * stride + col * 8 + c) * 4) as *mut u32).write_volatile(px) };
            }
        }
        col += 1;
    }
    cursor.store(row * 1000 + col, Ordering::Relaxed);
}

fn clear_text_area(base: u64, stride: u64, width: u64) {
    for y in TEXT_Y..TEXT_Y + TEXT_ROWS * 16 {
        for x in 0..width {
            // Safety: inside the rows `set`/`remap` mapped.
            unsafe { ((base + (y * stride + x) * 4) as *mut u32).write_volatile(0) };
        }
    }
}

/// Forget what is on the text area and start at the top (panic: one readable message).
pub fn clear_text() {
    let base = BASE.load(Ordering::Relaxed);
    if base == 0 {
        return;
    }
    clear_text_area(base, STRIDE_PX.load(Ordering::Relaxed), LIMIT_PX.load(Ordering::Relaxed));
    CURSOR.store(0, Ordering::Relaxed);
}

/// Mirror the kernel log into the text area (`pomelo.verbose=1` / `pomelo.bootstep=1`) while the real console is not up:
/// a machine whose console never attaches (unusable pixel format, mapping failure) still shows progress.  Pages instead of
/// scrolling (reading a write-combining frame buffer is slow).
static LOG_ON: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static LOG_CURSOR: AtomicU64 = AtomicU64::new(0);

pub fn set_log(on: bool) {
    LOG_ON.store(on, Ordering::Relaxed);
}

pub fn log(bytes: &[u8]) {
    if !LOG_ON.load(Ordering::Relaxed) {
        return;
    }
    for &b in bytes {
        if b == b'\r' || b >= 0x80 {
            continue;
        }
        put_at(&LOG_CURSOR, b, true);
    }
}
