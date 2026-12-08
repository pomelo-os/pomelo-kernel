// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Timer-tick work for PCI: AER polling and (see `hotplug.rs`) slot polling.

use super::aer::{self, Counters};
use super::{caps, Device};
use crate::sync::Spinlock;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

struct AerDev {
    dev: Device,
    /// Offset of the AER extended capability.
    off: u16,
    counters: Counters,
    logged: u32,
}

static AER: Spinlock<Vec<AerDev>> = Spinlock::new(Vec::new());
static LAST: AtomicU64 = AtomicU64::new(0);

/// (Re)build the list of functions with an AER capability, keeping counters of known ones.
pub fn aer_rescan() {
    let mut list = AER.lock();
    let mut fresh = Vec::new();
    for d in super::devices_all() {
        if d.pcie().is_none() {
            continue;
        }
        let Some(off) = caps::find_ext_cap(&d, caps::ECAP_AER) else { continue };
        let old = list.iter().position(|a| (a.dev.seg, a.dev.bus, a.dev.dev, a.dev.func) == (d.seg, d.bus, d.dev, d.func));
        let (counters, logged) = old.map_or((Counters::default(), 0), |i| (list[i].counters, list[i].logged));
        fresh.push(AerDev { dev: d, off, counters, logged });
    }
    *list = fresh;
}

pub fn aer_counters(d: &Device) -> Option<Counters> {
    AER.lock().iter().find(|a| (a.dev.seg, a.dev.bus, a.dev.dev, a.dev.func) == (d.seg, d.bus, d.dev, d.func)).map(|a| a.counters)
}

pub fn aer_has(d: &Device) -> bool {
    aer_counters(d).is_some()
}

fn aer_poll() {
    let Some(mut list) = AER.try_lock() else { return };
    for a in list.iter_mut() {
        let d = a.dev;
        let o = a.off;
        let unc = d.cfg_read32(o + aer::UNC_STATUS);
        let cor = d.cfg_read32(o + aer::COR_STATUS);
        // All ones = device gone (surprise removal): not an error report.
        if unc == !0 || cor == !0 || (unc == 0 && cor == 0) {
            continue;
        }
        let unc_m = unc & !d.cfg_read32(o + aer::UNC_MASK);
        let cor_m = cor & !d.cfg_read32(o + aer::COR_MASK);
        let sev = d.cfg_read32(o + aer::UNC_SEVERITY);
        // Write-1-to-clear what was seen (masked bits too, or they would be seen again every tick).
        if unc != 0 {
            d.cfg_write32(o + aer::UNC_STATUS, unc);
        }
        if cor != 0 {
            d.cfg_write32(o + aer::COR_STATUS, cor);
        }
        let ev = a.counters.account(cor_m, unc_m, sev);
        if (ev.cor | ev.unc_nonfatal | ev.unc_fatal) == 0 || a.logged >= 32 {
            continue;
        }
        a.logged += 1;
        let mut text = String::new();
        let _ = core::fmt::Write::write_str(&mut text, "");
        if ev.cor != 0 {
            let _ = aer::decode(&aer::COR_NAMES, ev.cor, &mut text);
            text.push_str(" (corrected)");
        }
        for (v, kind) in [(ev.unc_nonfatal, " (uncorrectable non-fatal)"), (ev.unc_fatal, " (uncorrectable fatal)")] {
            if v != 0 {
                if !text.is_empty() {
                    text.push_str("; ");
                }
                let _ = aer::decode(&aer::UNC_NAMES, v, &mut text);
                text.push_str(kind);
            }
        }
        let hdr: [u32; 4] = core::array::from_fn(|i| d.cfg_read32(o + aer::HEADER_LOG + 4 * i as u16));
        println!(
            "pcieport {:04x}:{:02x}:{:02x}.{} [{:04x}:{:04x}]: AER: {} (status cor {:#x} unc {:#x}, header {:08x} {:08x} {:08x} {:08x}); no recovery attempted",
            d.seg, d.bus, d.dev, d.func, d.vendor, d.device, text, cor, unc, hdr[0], hdr[1], hdr[2], hdr[3]
        );
    }
}

/// Called from the timer tick (interrupt context).  Rate limited here.
pub fn on_tick() {
    let now = crate::arch::pic::ticks();
    let hz = crate::arch::pic::HZ;
    super::hotplug::on_tick(now);
    if now / hz == LAST.load(Ordering::Relaxed) / hz && LAST.load(Ordering::Relaxed) != 0 {
        return;
    }
    LAST.store(now.max(1), Ordering::Relaxed);
    if !super::NO_AER.load(Ordering::Relaxed) {
        aer_poll();
    }
}

pub fn forget() {
    *AER.lock() = Vec::new();
}
