// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Power, sleep and lid buttons: evdev devices plus the signal to init.
//!
//! A power button press is announced three ways: a KEY_POWER event on a "Power Button" evdev
//! device (desktop sessions handle it), SIGUSR2 to PID 1 when it has a handler for it (pinit's
//! poweroff convention), and a log line.  `acpi.powerbtn=none` suppresses the signal.

use crate::drivers::input::{self, InputHandle, InputInfo};
use crate::sync::Spinlock;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

const KEY_POWER: u16 = 116;
const KEY_SLEEP: u16 = 142;
const SW_LID: u16 = 0;
const BUS_HOST: u16 = 0x19;

static POWER_DEV: Spinlock<Option<InputHandle>> = Spinlock::new(None);
static SLEEP_DEV: Spinlock<Option<InputHandle>> = Spinlock::new(None);
static LID_DEV: Spinlock<Option<InputHandle>> = Spinlock::new(None);
pub static POWER_PRESSES: AtomicU32 = AtomicU32::new(0);
pub static SIGNAL_INIT: AtomicBool = AtomicBool::new(true);
static LAST_PRESS_NS: AtomicU64 = AtomicU64::new(0);
pub static LID_OPEN: AtomicU32 = AtomicU32::new(1);

fn key_device(name: &str, phys: &str, key: u16) -> Option<InputHandle> {
    let mut info = InputInfo::new(name, BUS_HOST);
    info.phys = phys.into();
    info.set_key(key);
    input::register_device(info).ok()
}

/// Event devices shift the numbering of /dev/input/event*, which VM test setups rely on: under a
/// hypervisor they are only created with `acpi.buttons=1`.
pub static EVDEV: AtomicBool = AtomicBool::new(true);

pub fn init() {
    if !EVDEV.load(Ordering::Relaxed) {
        return;
    }
    *POWER_DEV.lock() = key_device("Power Button", "LNXPWRBN/button/input0", KEY_POWER);
    *SLEEP_DEV.lock() = key_device("Sleep Button", "LNXSLPBN/button/input0", KEY_SLEEP);
}

/// A lid switch device, created when the namespace has a PNP0C0D device.
pub fn init_lid(open: bool) {
    if !EVDEV.load(Ordering::Relaxed) {
        LID_OPEN.store(open as u32, Ordering::Relaxed);
        return;
    }
    let mut info = InputInfo::new("Lid Switch", BUS_HOST);
    info.phys = "PNP0C0D/button/input0".into();
    info.ev |= 1 << input::EV_SW;
    info.sw |= 1 << SW_LID;
    if let Ok(h) = input::register_device(info) {
        LID_OPEN.store(open as u32, Ordering::Relaxed);
        h.report(input::EV_SW, SW_LID, !open as i32);
        h.sync();
        *LID_DEV.lock() = Some(h);
    }
}

pub fn lid_changed(open: bool) {
    LID_OPEN.store(open as u32, Ordering::Relaxed);
    println!("acpi: lid {}", if open { "opened" } else { "closed" });
    if let Some(h) = LID_DEV.lock().as_ref() {
        h.report(input::EV_SW, SW_LID, !open as i32);
        h.sync();
    }
}

pub fn shutdown() {
    *POWER_DEV.lock() = None;
    *SLEEP_DEV.lock() = None;
    *LID_DEV.lock() = None;
}

fn click(dev: &Spinlock<Option<InputHandle>>, key: u16) {
    if let Some(h) = dev.lock().as_ref() {
        h.report(input::EV_KEY, key, 1);
        h.sync();
        h.report(input::EV_KEY, key, 0);
        h.sync();
    }
}

pub fn power_pressed(source: &str) {
    // Contact bounce and the double notification some firmware sends (fixed event + device).
    let now = crate::arch::pic::now_ns();
    let last = LAST_PRESS_NS.swap(now, Ordering::Relaxed);
    if last != 0 && now.wrapping_sub(last) < 300_000_000 {
        return;
    }
    if crate::pm::sleeping() {
        crate::pm::wake_event("power button");
        return;
    }
    POWER_PRESSES.fetch_add(1, Ordering::Relaxed);
    println!("acpi: power button pressed ({source})");
    click(&POWER_DEV, KEY_POWER);
    if SIGNAL_INIT.load(Ordering::Relaxed) {
        if let Some(p) = crate::task::find_process(1) {
            crate::task::signal::send(&p, 12); // SIGUSR2: pinit powers the machine off
        }
    }
}

static LAST_SLEEP_NS: AtomicU64 = AtomicU64::new(0);

pub fn sleep_pressed() {
    let now = crate::arch::pic::now_ns();
    let last = LAST_SLEEP_NS.swap(now, Ordering::Relaxed);
    if last != 0 && now.wrapping_sub(last) < 300_000_000 {
        return;
    }
    if crate::pm::sleeping() {
        crate::pm::wake_event("sleep button");
        return;
    }
    println!("acpi: sleep button pressed");
    click(&SLEEP_DEV, KEY_SLEEP);
}

/// Ask init for an orderly power-off (critical temperature, low battery).
pub fn request_shutdown() {
    if let Some(p) = crate::task::find_process(1) {
        crate::task::signal::send(&p, 12);
    }
    // If init does not power the machine off within 30 s, the kernel does it: sync, then S5.
    FORCE_AT.store(crate::arch::pic::ticks() + 30 * crate::arch::pic::HZ, Ordering::Relaxed);
}

static FORCE_AT: AtomicU64 = AtomicU64::new(0);

/// Timer tick: carry out a critical shutdown that init did not.
pub fn check_forced_shutdown() {
    let at = FORCE_AT.load(Ordering::Relaxed);
    if at != 0 && crate::arch::pic::ticks() >= at {
        FORCE_AT.store(0, Ordering::Relaxed);
        println!("acpi: init did not shut the system down after a critical event: syncing and powering off");
        let _ = crate::fs::mount::sync_all();
        super::power::power_off(false, false);
    }
}
