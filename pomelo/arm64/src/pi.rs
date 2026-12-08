// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Raspberry Pi specifics that are not part of a generic ARM machine (docs/arm64-pi.md): reset and power off
//! through the BCM2835 power-management / watchdog block on boards whose firmware offers no PSCI (Pi 3, Pi 4).
//!
//! Written from the Linux driver drivers/watchdog/bcm2835_wdt.c and drivers/soc/bcm/bcm2835-power.c knowledge
//! (register offsets, password, partition encoding); the register behaviour is exercised under QEMU `raspi3b` only,
//! never on silicon.

use crate::platform::Platform;
use core::sync::atomic::{AtomicU64, Ordering};

const PM_RSTC: u64 = 0x1c;
const PM_RSTS: u64 = 0x20;
const PM_WDOG: u64 = 0x24;
const PM_PASSWORD: u32 = 0x5a00_0000;
const PM_RSTC_WRCFG_CLR: u32 = 0xffff_ffcf;
const PM_RSTC_WRCFG_FULL_RESET: u32 = 0x0000_0020;
/// RSTS partition field: all partition bits set (partition 63) makes the boot ROM halt instead of booting.
const PM_RSTS_HALT: u32 = 0x555;
const PM_RSTS_PARTITION_CLR: u32 = 0xffff_faaa;

static PM: AtomicU64 = AtomicU64::new(0);

/// Map the power-management block of the tree, if it has one.  After `paging::init`.
pub fn init(p: &Platform) {
    if let Some(r) = p.pm {
        if let Ok(va) = crate::mm::paging::ioremap(r.start, r.len.max(0x30)) {
            PM.store(va, Ordering::Release);
        }
    }
}

pub fn have_pm() -> bool {
    PM.load(Ordering::Acquire) != 0
}

fn rd(base: u64, reg: u64) -> u32 {
    unsafe { core::ptr::read_volatile((base + reg) as *const u32) }
}

fn wr(base: u64, reg: u64, v: u32) {
    unsafe { core::ptr::write_volatile((base + reg) as *mut u32, v) }
}

fn watchdog_reset(base: u64) {
    // A watchdog timeout of 10 ticks (~150 us), then a full reset (bcm2835_restart in Linux).
    wr(base, PM_WDOG, PM_PASSWORD | 10);
    let rstc = rd(base, PM_RSTC);
    wr(base, PM_RSTC, PM_PASSWORD | (rstc & PM_RSTC_WRCFG_CLR) | PM_RSTC_WRCFG_FULL_RESET);
}

/// Reset the board.  Returns only when there is no PM block.
pub fn reset() {
    let base = PM.load(Ordering::Acquire);
    if base != 0 {
        watchdog_reset(base);
        for _ in 0..10_000_000 {
            core::hint::spin_loop();
        }
    }
}

/// "Power off": reboot into partition 63, which the firmware treats as halt (Linux bcm2835_power_off).
pub fn power_off() {
    let base = PM.load(Ordering::Acquire);
    if base != 0 {
        let rsts = rd(base, PM_RSTS);
        wr(base, PM_RSTS, PM_PASSWORD | (rsts & PM_RSTS_PARTITION_CLR) | PM_RSTS_HALT);
    }
    reset();
}
