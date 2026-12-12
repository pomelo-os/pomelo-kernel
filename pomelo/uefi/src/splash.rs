// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Boot splash of the loader (docs/BOOT.md): the Pomelo mark, a spinner and a progress bar on the GOP
//! frame buffer from the very first moment, instead of firmware text.
//!
//! * `start()` paints the splash and starts a UEFI timer event (TPL_NOTIFY, so it also fires while the
//!   FAT driver holds its TPL_CALLBACK lock during a read) that advances the spinner every 80 ms.  The
//!   callback only stores into the frame buffer; it calls no firmware service.
//! * While the splash is up the loader's `say!` text goes to the serial port only (a text console
//!   write would scribble over the logo).  Esc at boot (or `pomelo.verbose=1` in cmdline.txt)
//!   calls `stop()`: the screen is cleared and the old behaviour (text on ConOut) is back.
//! * `begin_kernel`/`advance` feed the progress bar with the bytes of kernel.elf read so far.
//! * `hand_over` stops the timer and tells the kernel (through the command line, so the hand-off block
//!   layout does not change) to keep the splash: `pomelo.splash=1 pomelo.tsc=<start>,<read done>`.
//!   The spinner phase continues in the kernel, which draws with the same code (`arch/splash_draw.rs`).

use crate::sys::*;
use crate::handoff;
use crate::Out;
use core::fmt::Write;
use core::ffi::c_void;
use core::ptr::null_mut;

#[path = "../../src/arch/splash_draw.rs"]
mod draw;
pub use draw::Stage;

static mut FB: Option<draw::Fb> = None;
static mut ACTIVE: bool = false;
static mut TIMER: *mut c_void = null_mut();
static mut PHASE: u32 = 0;
static mut TOTAL: u64 = 0;
static mut DONE: u64 = 0;
static mut LAST_PM: u32 = u32::MAX;
static mut LAST_PCT: u32 = u32::MAX;
static mut TSC_START: u64 = 0;
static mut TSC_READ: u64 = 0;
/// A key press ended the splash: the kernel is told to show its log too.
static mut USER_VERBOSE: bool = false;

const EVT_TIMER: u32 = 0x8000_0000;
const EVT_NOTIFY_SIGNAL: u32 = 0x0000_0200;
const TPL_NOTIFY: usize = 16;
const TIMER_PERIODIC: u32 = 1;
/// 100 ns units: 80 ms per spinner step.
const TICK: u64 = 800_000;

fn rdtsc() -> u64 {
    // Safety: reads the time stamp counter.
    unsafe { core::arch::x86_64::_rdtsc() }
}

/// True while the splash owns the screen: `say!` must not touch the text console.
pub fn quiet() -> bool {
    // Safety: single-threaded except for the timer callback, which never touches this.
    unsafe { ACTIVE }
}

#[repr(C)]
struct InputKey {
    scan: u16,
    unicode: u16,
}

#[repr(C)]
struct TextIn {
    reset: usize,
    read_key_stroke: unsafe extern "efiapi" fn(*mut TextIn, *mut InputKey) -> Status,
}

/// SimpleTextOutput with the slots we need beyond `sys::SimpleTextOutput`.
#[repr(C)]
struct TextOutFull {
    reset: usize,
    output_string: usize,
    test_string: usize,
    query_mode: usize,
    set_mode: usize,
    set_attribute: usize,
    clear_screen: unsafe extern "efiapi" fn(*mut TextOutFull) -> Status,
    set_cursor_position: usize,
    enable_cursor: unsafe extern "efiapi" fn(*mut TextOutFull, u8) -> Status,
}

type CreateEvent = unsafe extern "efiapi" fn(u32, usize, Option<unsafe extern "efiapi" fn(*mut c_void, *mut c_void)>, *mut c_void, *mut *mut c_void) -> Status;
type SetTimer = unsafe extern "efiapi" fn(*mut c_void, u32, u64) -> Status;
type CloseEvent = unsafe extern "efiapi" fn(*mut c_void) -> Status;

unsafe extern "efiapi" fn tick(_e: *mut c_void, _ctx: *mut c_void) {
    // Safety: only this callback writes PHASE; the frame buffer is plain memory.
    unsafe {
        PHASE = PHASE.wrapping_add(1);
        if let Some(fb) = FB {
            draw::spinner(&fb, PHASE);
        }
    }
}

/// Paint the splash (if there is a usable GOP frame buffer) and start the animation.
/// `off` = the user disabled it; the loader then behaves as before.
pub fn start() {
    // Safety: boot services are available; single-threaded.
    unsafe {
        TSC_START = rdtsc();
        let info = crate::find_framebuffer();
        let Some(fb) = draw::Fb::new(
            info.base as usize,
            info.width,
            info.height,
            info.stride_px,
            match info.format {
                handoff::FB_RGBX => draw::FMT_RGBX,
                handoff::FB_BGRX => draw::FMT_BGRX,
                handoff::FB_MASK => draw::FMT_MASK,
                _ => 0,
            },
            info.red_mask,
            info.green_mask,
            info.blue_mask,
        ) else {
            return; // no GOP: serial only, exactly as before
        };
        FB = Some(fb);
        ACTIVE = true;
        // Hide the firmware's text cursor, then paint over whatever the firmware left on the screen.
        let out = (*crate::SYSTEM_TABLE).con_out as *mut TextOutFull;
        if !out.is_null() {
            ((*out).enable_cursor)(out, 0);
        }
        draw::paint_all(&fb, Stage::Loading, true);
        let b = crate::bs();
        let create: CreateEvent = core::mem::transmute(b.events[0]);
        let set_timer: SetTimer = core::mem::transmute(b.events[1]);
        let mut ev: *mut c_void = null_mut();
        if !is_error(create(EVT_TIMER | EVT_NOTIFY_SIGNAL, TPL_NOTIFY, Some(tick), null_mut(), &mut ev)) {
            if is_error(set_timer(ev, TIMER_PERIODIC, TICK)) {
                let close: CloseEvent = core::mem::transmute(b.events[4]);
                close(ev);
            } else {
                TIMER = ev;
            }
        }
    }
}

fn stop_timer() {
    // Safety: see `start`.
    unsafe {
        if !TIMER.is_null() {
            let b = crate::bs();
            let set_timer: SetTimer = core::mem::transmute(b.events[1]);
            set_timer(TIMER, 0, 0);
            let close: CloseEvent = core::mem::transmute(b.events[4]);
            close(TIMER);
            TIMER = null_mut();
        }
    }
}

/// Give the screen back to the text console (any key, `pomelo.verbose=1`): clear it and print again.
pub fn stop() {
    // Safety: see `start`.
    unsafe {
        if !ACTIVE {
            return;
        }
        stop_timer();
        ACTIVE = false;
        if let Some(fb) = FB {
            fb.fill(0);
        }
        let out = (*crate::SYSTEM_TABLE).con_out as *mut TextOutFull;
        if !out.is_null() {
            ((*out).clear_screen)(out);
            ((*out).enable_cursor)(out, 1);
        }
    }
    say!("pomelo-efi: boot log requested, splash off");
}

/// Wait up to `ms` for any key (the boot menu window).  A key ends the splash (the text menu follows).
pub fn key_window(ms: usize) -> bool {
    // Safety: ConIn and Stall are firmware services valid while boot services run.
    unsafe {
        let inp = (*crate::SYSTEM_TABLE).con_in as *mut TextIn;
        if inp.is_null() || !ACTIVE {
            return false;
        }
        for _ in 0..ms / 50 {
            let mut k = InputKey { scan: 0, unicode: 0 };
            if ((*inp).read_key_stroke)(inp, &mut k) == SUCCESS {
                stop();
                return true;
            }
            (crate::bs().stall)(50_000);
        }
    }
    false
}

/// Poll the keyboard (without blocking): Esc ends the splash.  Returns true if it did.
pub fn poll_key() -> bool {
    // Safety: the console input protocol is valid while boot services run.
    unsafe {
        if !ACTIVE {
            return false;
        }
        let st = crate::SYSTEM_TABLE;
        let inp = (*st).con_in as *mut TextIn;
        if inp.is_null() {
            return false;
        }
        let mut k = InputKey { scan: 0, unicode: 0 };
        if ((*inp).read_key_stroke)(inp, &mut k) == SUCCESS && (k.scan == 0x17 || k.unicode == 0x1b) {
            USER_VERBOSE = true;
            stop();
            return true;
        }
        false
    }
}

pub fn set_stage(stage: Stage, percent: Option<u32>) {
    // Safety: see `start`.
    unsafe {
        if let (true, Some(fb)) = (ACTIVE, FB) {
            draw::status(&fb, stage, percent);
        }
    }
}

/// kernel.elf is about to be read: its size drives the progress bar.
pub fn begin_kernel(total: u64) {
    // Safety: see `start`.
    unsafe {
        TOTAL = total;
        DONE = 0;
        LAST_PM = u32::MAX;
        LAST_PCT = u32::MAX;
        if let (true, Some(fb)) = (ACTIVE, FB) {
            draw::status(&fb, Stage::LoadKernel, Some(0));
            draw::progress(&fb, Some(0));
        }
    }
}

/// `n` more bytes of kernel.elf arrived.
pub fn advance(n: usize) {
    // Safety: see `start`.
    unsafe {
        if TOTAL == 0 {
            return;
        }
        DONE += n as u64;
        if poll_key() {
            return;
        }
        let Some(fb) = FB else { return };
        if !ACTIVE {
            return;
        }
        let pm = ((DONE.min(TOTAL) * 1000) / TOTAL) as u32;
        if pm != LAST_PM {
            LAST_PM = pm;
            draw::progress(&fb, Some(pm));
            let pct = pm / 10;
            if pct != LAST_PCT {
                LAST_PCT = pct;
                draw::status(&fb, Stage::LoadKernel, Some(pct));
            }
        }
    }
}

/// kernel.elf is in memory.
pub fn kernel_read_done() {
    // Safety: see `start`.
    unsafe {
        TSC_READ = rdtsc();
        TOTAL = 0;
        if let (true, Some(fb)) = (ACTIVE, FB) {
            draw::progress(&fb, Some(1000));
            draw::status(&fb, Stage::KernelInit, None);
        }
    }
}

/// Last step before ExitBootServices: stop the timer, erase the bar and tell the kernel to carry on.
/// `verbose` (cmdline) or a key press cancel the splash earlier, in which case nothing is added.
pub fn hand_over(h: &mut handoff::Handoff) {
    // Safety: see `start`.
    unsafe {
        let mut s = [0u8; 80];
        let mut n = 0;
        let mut put = |b: &[u8]| {
            for &c in b {
                if n < s.len() {
                    s[n] = c;
                    n += 1;
                }
            }
        };
        if !ACTIVE {
            if USER_VERBOSE {
                put(b" pomelo.verbose=1");
            }
        } else {
        stop_timer();
        if let Some(fb) = FB {
            draw::progress(&fb, None);
        }
        // pomelo.splash=1:<spinner phase>:<TSC at loader start>:<TSC when kernel.elf was in memory> (hex)
        put(b" pomelo.splash=1:");
        put_hex(&mut put, PHASE as u64);
        put(b":");
        put_hex(&mut put, TSC_START);
        put(b":");
        put_hex(&mut put, TSC_READ);
        }
        let len = h.cmdline_len as usize;
        if len + n < handoff::CMDLINE_MAX - 1 {
            h.cmdline[len..len + n].copy_from_slice(&s[..n]);
            h.cmdline_len = (len + n) as u32;
        }
    }
}

/// The user asked for text: `pomelo.verbose=1` / `pomelo.splash=0` in the command line.
pub fn wanted(cmdline: &[u8]) -> bool {
    !cmdline.split(|&b| b == b' ').any(|w| w == b"pomelo.verbose=1" || w == b"pomelo.splash=0")
}

fn put_hex(put: &mut impl FnMut(&[u8]), v: u64) {
    let mut b = [0u8; 16];
    let mut i = 16;
    let mut x = v;
    loop {
        i -= 1;
        b[i] = b"0123456789abcdef"[(x & 15) as usize];
        x >>= 4;
        if x == 0 {
            break;
        }
    }
    put(&b[i..]);
}

/// Serial mirror of `say!` while the splash is up.
pub fn log_serial(s: &str) {
    for b in s.bytes() {
        if b == b'\n' {
            crate::serial_puts(b"\r");
        }
        crate::serial_puts(&[b]);
    }
}
