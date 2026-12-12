// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! VideoCore frame buffer text console of the Raspberry Pi 3 / 4 (HDMI): the kernel log and tty output are drawn on the screen too, so a
//! board without a serial adapter shows what the kernel does.
//!
//! The frame buffer comes from the firmware through the property mailbox (one message: size, depth, allocate, pitch); the text is drawn with
//! the 8x16 font of the x86 console (`font8x16.bin`).  Everything printed before the screen existed is replayed from the kernel log ring.
//! There is no scrolling (the screen is device memory: a scroll would copy three megabytes per line).  When the last row is full, drawing starts
//! again at the top, over the oldest line, and the row below the cursor is cleared: the newest line is the one above the blank row, the oldest
//! one is right below it, so the last ~46 lines stay on the screen when the kernel stops.
//!
//! Exercised under QEMU `raspi3b` only; never on silicon.  The mailbox is given the uncached bus alias (0xc0000000), the other two aliases are
//! tried when the firmware does not answer.  Not for the Pi 5 (another SoC, no such bus alias).

use crate::platform::{Platform, Soc};
use crate::sync::Spinlock;
use core::cell::UnsafeCell;
use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{AtomicBool, Ordering};

static FONT: &[u8; 4096] = include_bytes!("../font8x16.bin"); // 256 glyphs x 16 rows, Latin-1

const WIDTH: u32 = 1024;
const HEIGHT: u32 = 768;
const FG: u32 = 0x00e0_e0e0;
const BG: u32 = 0x0010_1018;

const READ: u64 = 0x00;
const STATUS: u64 = 0x18;
const WRITE: u64 = 0x20;
const FULL: u32 = 0x8000_0000;
const EMPTY: u32 = 0x4000_0000;

/// The property message: 16-byte aligned for the mailbox, 64-byte aligned for the cache maintenance below.
#[repr(C, align(64))]
struct MsgBuf(UnsafeCell<[u32; 32]>);
// Safety: only `init` touches it, once, at boot on the boot CPU.
unsafe impl Sync for MsgBuf {}
static MSG: MsgBuf = MsgBuf(UnsafeCell::new([0; 32]));

struct Fb {
    base: u64,
    pitch: u32,
    cols: u32,
    rows: u32,
    col: u32,
    row: u32,
    /// 0 = text, 1 = after ESC, 2 = inside ESC [ ... (swallowed up to its final byte)
    esc: u8,
}

static FB: Spinlock<Fb> = Spinlock::new(Fb { base: 0, pitch: 0, cols: 0, rows: 0, col: 0, row: 0, esc: 0 });
static ON: AtomicBool = AtomicBool::new(false);

fn clean_inv(p: *const u32, words: usize) {
    let mut a = p as usize & !63;
    let end = p as usize + words * 4;
    while a < end {
        unsafe { core::arch::asm!("dc civac, {0}", in(reg) a, options(nostack)) };
        a += 64;
    }
    unsafe { core::arch::asm!("dsb sy", options(nostack)) };
}

/// Send the message at physical address `phys` (virtual `msg`) on channel 8 through the mailbox at `mb`; true when the firmware answered it.
fn mailbox(mb: u64, msg: *mut u32, phys: u64) -> bool {
    let rd = |r: u64| unsafe { read_volatile((mb + r) as *const u32) };
    for alias in [0xc000_0000u32, 0x4000_0000, 0] {
        let word = ((phys as u32 | alias) & !0xf) | 8;
        clean_inv(msg, 32);
        let mut spin = 0u32;
        while rd(STATUS) & FULL != 0 {
            spin += 1;
            if spin > 2_000_000 {
                return false;
            }
        }
        unsafe { write_volatile((mb + WRITE) as *mut u32, word) };
        spin = 0;
        let mut got = false;
        'wait: loop {
            while rd(STATUS) & EMPTY != 0 {
                spin += 1;
                if spin > 3_000_000 {
                    break 'wait;
                }
            }
            if rd(READ) == word {
                got = true;
                break;
            }
        }
        clean_inv(msg, 32); // the firmware wrote behind the caches
        if got && unsafe { read_volatile(msg.add(1)) } == 0x8000_0000 {
            return true;
        }
    }
    false
}

/// Ask the firmware for the frame buffer and start drawing.  After `paging::init`; needs no heap.
pub fn init(p: &Platform) {
    let Some(mbox) = p.mbox else { return };
    if !matches!(p.soc, Soc::Bcm283x | Soc::Bcm2711) {
        return;
    }
    let Ok(mb) = crate::mm::paging::ioremap(mbox.start, mbox.len.max(0x24)) else { return };
    MB.store(mb, Ordering::Release);
    let msg = MSG.0.get() as *mut u32;
    let req: [u32; 26] = [
        26 * 4, 0,
        0x0004_8003, 8, 0, WIDTH, HEIGHT, // physical size
        0x0004_8004, 8, 0, WIDTH, HEIGHT, // virtual size
        0x0004_8005, 4, 0, 32, // depth
        0x0004_0001, 8, 0, 16, 0, // allocate: alignment in, address and size out
        0x0004_0008, 4, 0, 0, // pitch
        0,
    ];
    for (i, v) in req.iter().enumerate() {
        unsafe { write_volatile(msg.add(i), *v) };
    }
    for i in req.len()..32 {
        unsafe { write_volatile(msg.add(i), 0) };
    }
    let phys = crate::mm::paging::kernel_virt_to_phys(msg as u64);
    if !mailbox(mb, msg, phys) {
        crate::println!("vcfb: the firmware gave no frame buffer (mailbox at {:#x} did not answer)", mbox.start);
        return;
    }
    let (alloc_code, addr, size, pitch) = unsafe { (read_volatile(msg.add(18)), read_volatile(msg.add(19)), read_volatile(msg.add(20)), read_volatile(msg.add(24))) };
    let fb_phys = (addr & 0x3fff_ffff) as u64; // bus address -> ARM physical
    if alloc_code & 0x8000_0000 == 0 || addr == 0 || size < pitch.saturating_mul(HEIGHT) || pitch < WIDTH * 4 {
        crate::println!("vcfb: unusable frame buffer answer (addr {:#x}, size {}, pitch {})", addr, size, pitch);
        return;
    }
    let Ok(va) = crate::mm::paging::ioremap(fb_phys, size as u64) else { return };
    {
        let mut f = FB.lock();
        *f = Fb { base: va, pitch, cols: WIDTH / 8, rows: HEIGHT / 16, col: 0, row: 0, esc: 0 };
        clear(&mut f);
    }
    // Everything printed so far, then switch the console hook on.
    crate::console::replay(put_locked);
    ON.store(true, Ordering::Release);
    crate::println!("vcfb: {}x{} frame buffer at {:#x} (pitch {}, {} KiB), text console on HDMI", WIDTH, HEIGHT, fb_phys, pitch, size / 1024);
}

static MB: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Ask the firmware to power a device (property tag 0x28001: 3 = the USB host controller) and wait for it.  After `init`, one caller at a time.
pub fn power_on(device: u32) -> Option<u32> {
    let mb = MB.load(Ordering::Acquire);
    if mb == 0 {
        return None;
    }
    let msg = MSG.0.get() as *mut u32;
    let req: [u32; 8] = [32, 0, 0x0002_8001, 8, 0, device, 3, 0];
    for i in 0..32 {
        unsafe { write_volatile(msg.add(i), req.get(i).copied().unwrap_or(0)) };
    }
    let phys = crate::mm::paging::kernel_virt_to_phys(msg as u64);
    if mailbox(mb, msg, phys) { Some(unsafe { read_volatile(msg.add(6)) }) } else { None }
}

fn clear_row(f: &Fb, row: u32) {
    for y in row * 16..row * 16 + 16 {
        let line = f.base + y as u64 * f.pitch as u64;
        for x in 0..f.cols * 8 {
            unsafe { write_volatile((line + x as u64 * 4) as *mut u32, BG) };
        }
    }
}

/// Start a new line: the next row (wrapping to the top), cleared, and the row below it cleared as the blank separator.
fn newline(f: &mut Fb) {
    f.col = 0;
    f.row = (f.row + 1) % f.rows;
    clear_row(f, f.row);
    clear_row(f, (f.row + 1) % f.rows);
}

fn clear(f: &mut Fb) {
    for y in 0..f.rows * 16 {
        let line = f.base + y as u64 * f.pitch as u64;
        for x in 0..f.cols * 8 {
            unsafe { write_volatile((line + x as u64 * 4) as *mut u32, BG) };
        }
    }
    f.col = 0;
    f.row = 0;
}

fn glyph(f: &Fb, col: u32, row: u32, ch: u8) {
    for gy in 0..16u32 {
        let bits = FONT[ch as usize * 16 + gy as usize];
        let line = f.base + (row * 16 + gy) as u64 * f.pitch as u64 + col as u64 * 32;
        for gx in 0..8u32 {
            let px = if bits & (0x80 >> gx) != 0 { FG } else { BG };
            unsafe { write_volatile((line + gx as u64 * 4) as *mut u32, px) };
        }
    }
}

fn put_locked(b: u8) {
    put_byte(&mut FB.lock(), b);
}

fn put_byte(f: &mut Fb, b: u8) {
    if f.base == 0 {
        return;
    }
    match f.esc {
        1 => {
            f.esc = if b == b'[' { 2 } else { 0 };
            return;
        }
        2 => {
            if (0x40..=0x7e).contains(&b) {
                f.esc = 0;
            }
            return;
        }
        _ => {}
    }
    match b {
        0x1b => f.esc = 1,
        b'\r' => f.col = 0,
        b'\n' => newline(f),
        0x08 => f.col = f.col.saturating_sub(1),
        b'\t' => f.col = (f.col + 8) & !7,
        0..=0x1f => {}
        _ => {
            if f.col >= f.cols {
                newline(f);
            }
            glyph(f, f.col, f.row, b);
            f.col += 1;
        }
    }
}

/// Console hook: one byte of kernel log or tty output (the console lock is held by the caller).
#[inline]
pub fn put(b: u8) {
    if ON.load(Ordering::Acquire) {
        put_locked(b);
    }
}
