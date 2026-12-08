// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Clocks: CLOCK_MONOTONIC is the generic counter, CLOCK_REALTIME is the PL031 RTC read once at boot (QEMU
//! virt maps it at 0x0901_0000) plus the counter.  Without an RTC the wall clock starts at a fixed date.

use crate::sched::now_ns;
use core::sync::atomic::{AtomicU64, Ordering};

const RTC_PA: u64 = 0x0901_0000;
/// 2026-01-01 00:00:00 UTC, used when there is no RTC.
const FALLBACK_EPOCH: u64 = 1_767_225_600;

/// Wall-clock nanoseconds at monotonic time zero.
static BOOT_REAL_NS: AtomicU64 = AtomicU64::new(FALLBACK_EPOCH * 1_000_000_000);

pub fn init() {
    if let Ok(va) = crate::mm::paging::ioremap(RTC_PA, 0x1000) {
        let id = unsafe { core::ptr::read_volatile((va + 0xfe0) as *const u32) } & 0xff;
        let secs = unsafe { core::ptr::read_volatile(va as *const u32) } as u64;
        if id == 0x31 && secs > 1_000_000_000 {
            BOOT_REAL_NS.store(secs * 1_000_000_000 - now_ns(), Ordering::Relaxed);
        }
    }
}

pub fn realtime_ns() -> u64 {
    BOOT_REAL_NS.load(Ordering::Relaxed) + now_ns()
}

pub fn realtime_secs() -> u64 {
    realtime_ns() / 1_000_000_000
}

pub fn set_realtime_ns(ns: u64) {
    BOOT_REAL_NS.store(ns.wrapping_sub(now_ns()), Ordering::Relaxed);
}
