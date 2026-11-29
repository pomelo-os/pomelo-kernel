// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Boot splash in the kernel (docs/BOOT.md).
//!
//! The UEFI loader paints the Pomelo mark, a ring-of-dots spinner and a status line on the GOP frame
//! buffer (`uefi/src/splash.rs`) and tells the kernel to carry on with `pomelo.splash=<phase>:<tsc0>:<tsc1>`.
//! From then on:
//!  * the kernel console does NOT draw its log on the screen (`quiet()`); everything still goes to the
//!    serial port and to the ring buffer behind `/proc/kmsg` and `dmesg`,
//!  * the timer tick advances the spinner (same drawing code as the loader, `arch/splash_draw.rs`),
//!  * the status line follows the boot stage (`set_stage`),
//!  * the first graphics-mode switch of a program (the compositor taking the display, `fbcon::set_graphics`)
//!    stops the animation: from then on the screen is the compositor's,
//!  * when the display comes back (compositor gone) the splash is repainted with the current stage,
//!    which is "shutting down" after `echo shutdown > /proc/pomelo_splash` (or reboot(2)),
//!  * Esc (PS/2 or USB keyboard) or `pomelo.verbose=1` or `echo log > /proc/pomelo_splash` shows the log.
//! Without `pomelo.splash` on the command line (PVH boot, no GOP, `pomelo.splash=0`) none of this exists.

use crate::arch::handoff::{FB_BGRX, FB_MASK, FB_RGBX};
use crate::arch::splash_draw as draw;
pub use crate::arch::splash_draw::Stage;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering};

/// The splash was requested and not cancelled: the console keeps its log off the display.
static QUIET: AtomicBool = AtomicBool::new(false);
/// The spinner may draw (false while a program owns the display).
static ACTIVE: AtomicBool = AtomicBool::new(false);
/// A drawing routine is running (the tick and `set_stage` exclude each other, `stop` waits for it).
static BUSY: AtomicBool = AtomicBool::new(false);
static PHASE: AtomicU32 = AtomicU32::new(0);
static LAST_SLOT: AtomicU64 = AtomicU64::new(u64::MAX);
static STAGE: AtomicU8 = AtomicU8::new(Stage::KernelInit as u8);
static mut FB: Option<draw::Fb> = None;

fn fb() -> Option<draw::Fb> {
    // Safety: written once in `init` before QUIET/ACTIVE are set; read-only afterwards.
    unsafe { FB }
}

/// True while the console must keep text off the display.
pub fn quiet() -> bool {
    QUIET.load(Ordering::Relaxed)
}

pub fn active() -> bool {
    ACTIVE.load(Ordering::Relaxed)
}

fn lock() {
    while BUSY.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
        core::hint::spin_loop();
    }
}

fn unlock() {
    BUSY.store(false, Ordering::Release);
}

/// Set up from the command line the loader passed on; maps the whole frame buffer.
pub fn init(boot: &crate::arch::pvh::BootInfo) {
    let Some(arg) = boot.arg("pomelo.splash") else { return };
    if arg == "0" || boot.arg("pomelo.verbose") == Some("1") {
        return;
    }
    let Some(info) = boot.fb else { return };
    let mut it = arg.split(':');
    let _ = it.next();
    let phase = it.next().and_then(|s| u32::from_str_radix(s, 16).ok()).unwrap_or(0);
    // Safety: the firmware described this range as the display's linear frame buffer.
    let Some(virt) = (unsafe { crate::mm::paging::ioremap_wc(info.base, info.size) }) else { return };
    let format = match info.format {
        FB_RGBX => draw::FMT_RGBX,
        FB_BGRX => draw::FMT_BGRX,
        FB_MASK => draw::FMT_MASK,
        _ => return,
    };
    let Some(f) = draw::Fb::new(virt as usize, info.width, info.height, info.stride_px, format, info.red_mask, info.green_mask, info.blue_mask)
    else {
        return;
    };
    // Safety: see `fb`.
    unsafe { FB = Some(f) };
    PHASE.store(phase, Ordering::Relaxed);
    QUIET.store(true, Ordering::Relaxed);
    ACTIVE.store(true, Ordering::Release);
}

/// Called from the timer interrupt: advance the spinner every 80 ms.
pub fn tick(now: u64) {
    if !ACTIVE.load(Ordering::Relaxed) {
        return;
    }
    let slot = now / 8;
    if LAST_SLOT.swap(slot, Ordering::Relaxed) == slot {
        return;
    }
    if BUSY.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
        return;
    }
    if ACTIVE.load(Ordering::Relaxed) {
        if let Some(f) = fb() {
            draw::spinner(&f, PHASE.fetch_add(1, Ordering::Relaxed).wrapping_add(1));
        }
    }
    unlock();
}

/// Change the status line (only redrawn when the stage really changes).
pub fn set_stage(stage: Stage) {
    if STAGE.swap(stage as u8, Ordering::Relaxed) == stage as u8 {
        return;
    }
    if !ACTIVE.load(Ordering::Relaxed) {
        return;
    }
    lock();
    if ACTIVE.load(Ordering::Relaxed) {
        if let Some(f) = fb() {
            draw::status(&f, stage, None);
        }
    }
    unlock();
}

/// A program took the display (compositor): stop drawing.
pub fn stop() {
    if !ACTIVE.swap(false, Ordering::Relaxed) {
        return;
    }
    lock(); // waits for a tick in flight
    unlock();
}

/// The display is back in the kernel's hands (the program that owned it is gone): repaint the splash with the
/// stage that is current (shutting down, or "starting the desktop" between two sessions).
pub fn resume() {
    if !QUIET.load(Ordering::Relaxed) || ACTIVE.load(Ordering::Relaxed) {
        return;
    }
    let Some(f) = fb() else { return };
    lock();
    draw::paint_all(&f, Stage::from_u8(STAGE.load(Ordering::Relaxed)), false);
    ACTIVE.store(true, Ordering::Release);
    unlock();
}

/// Show the log on the display from now on (Esc, `pomelo.verbose` at run time, panic).
pub fn show_log() {
    if !QUIET.swap(false, Ordering::Relaxed) {
        return;
    }
    stop();
    crate::console::show_log();
}

/// Panic: wipe the splash (the panic message is drawn by `arch::earlyfb`).
pub fn on_panic() {
    if !QUIET.swap(false, Ordering::Relaxed) {
        return;
    }
    // no waiting: the panic may have happened inside a drawing routine
    ACTIVE.store(false, Ordering::Relaxed);
    if let Some(f) = fb() {
        f.fill(0);
    }
}

/// An Esc key press from a keyboard driver.
pub fn key_esc() {
    if ACTIVE.load(Ordering::Relaxed) {
        show_log();
    }
}

/// Commands written to `/proc/pomelo_splash`: `desktop`, `shutdown`, `restart`, `log`, `mark <stage name>`.
pub fn control(cmd: &[u8]) {
    let s = core::str::from_utf8(cmd).unwrap_or("").trim();
    match s {
        "desktop" => set_stage(Stage::Desktop),
        "shutdown" | "restart" => {
            let st = if s == "restart" { Stage::Restart } else { Stage::Shutdown };
            if ACTIVE.load(Ordering::Relaxed) {
                set_stage(st);
            } else {
                STAGE.store(st as u8, Ordering::Relaxed);
                if !crate::fbcon::graphics() {
                    resume();
                }
            }
        }
        "log" | "off" => show_log(),
        _ => {
            if let Some(name) = s.strip_prefix("mark ") {
                crate::boottime::stamp_dyn(name);
            }
        }
    }
}
