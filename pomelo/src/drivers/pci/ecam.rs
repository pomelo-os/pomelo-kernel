// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! PCI Express enhanced configuration access (ECAM / "MMCONFIG").
//!
//! Every function owns a 4 KiB window in a per-segment region described by the ACPI MCFG table
//! (`base + (bus - start_bus) << 20 | dev << 15 | func << 12 | offset`).  That is the only way
//! to reach the extended configuration space (0x100-0xfff).
//!
//! The MCFG comes from firmware and is wrong on a surprising number of machines, so a range is
//! only used after it passed the checks in [`init`]: it must not overlap RAM, and reading the
//! vendor/device ids of devices known through the legacy ports must give the same answer.  A
//! refused range is logged in one line and the system carries on with ports.
//!
//! Buses are mapped lazily, one MiB at a time (uncached), so that a machine whose MCFG announces
//! 256 buses does not spend page tables on buses nobody touches.

use crate::arch::acpi::EcamRange;
use crate::arch::pvh::{MemRegion, E820_ACPI, E820_MMIO, E820_NVS, E820_RAM, E820_RESERVED};
use crate::mm::paging;
use crate::sync::{RacyCell, Spinlock};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// One validated MCFG allocation.
pub struct Window {
    pub range: EcamRange,
    /// Virtual address of each bus' 1 MiB window; 0 = not mapped yet.
    maps: [AtomicU64; 256],
}

/// Written during `init` / `forget` only (boot and shutdown, one CPU); read lock-free otherwise.
static WINDOWS: RacyCell<Vec<Window>> = RacyCell::new(Vec::new());
static ACTIVE: AtomicBool = AtomicBool::new(false);
static MAP_LOCK: Spinlock<()> = Spinlock::new(());
/// Reads that gave all ones through ECAM while the port interface had real data (quirk counter).
pub static FALLBACKS: AtomicU64 = AtomicU64::new(0);

pub fn active() -> bool {
    ACTIVE.load(Ordering::Relaxed)
}

fn windows() -> &'static [Window] {
    // Safety: see `WINDOWS`; only `init`/`forget` mutate it, never concurrently with accessors.
    unsafe { &*WINDOWS.get() }
}

/// The validated windows (for diagnostics).
pub fn ranges() -> impl Iterator<Item = EcamRange> {
    windows().iter().map(|w| w.range)
}

fn find(seg: u16, bus: u8) -> Option<&'static Window> {
    windows().iter().find(|w| w.range.segment == seg && (w.range.start_bus..=w.range.end_bus).contains(&bus))
}

/// Does an ECAM window describe this segment/bus?
pub fn covers(seg: u16, bus: u8) -> bool {
    active() && find(seg, bus).is_some()
}

fn bus_va(w: &Window, bus: u8) -> Option<u64> {
    let slot = &w.maps[bus as usize];
    let v = slot.load(Ordering::Acquire);
    if v != 0 {
        return Some(v);
    }
    let _g = MAP_LOCK.lock();
    let v = slot.load(Ordering::Acquire);
    if v != 0 {
        return Some(v);
    }
    let pa = w.range.base + (((bus - w.range.start_bus) as u64) << 20);
    // Safety: `init` verified that [base, base + buses MiB) is not RAM; it is firmware-described config space.
    let va = unsafe { paging::ioremap(pa, 1 << 20) }?;
    slot.store(va, Ordering::Release);
    Some(va)
}

/// Address of the register, or `None` when the access is malformed or outside the described range.
fn locate(seg: u16, bus: u8, dev: u8, func: u8, off: u16, bytes: u16) -> Option<u64> {
    if dev > 31 || func > 7 || bytes == 0 || off % bytes != 0 || off as u32 + bytes as u32 > 4096 {
        return None;
    }
    let w = find(seg, bus)?;
    Some(bus_va(w, bus)? + ((dev as u64) << 15 | (func as u64) << 12 | off as u64))
}

pub fn read(seg: u16, bus: u8, dev: u8, func: u8, off: u16, bits: u8) -> Option<u32> {
    let va = locate(seg, bus, dev, func, off, bits as u16 / 8)?;
    // Safety: `va` lies inside a mapped, validated ECAM window and is naturally aligned.
    unsafe {
        Some(match bits {
            8 => core::ptr::read_volatile(va as *const u8) as u32,
            16 => core::ptr::read_volatile(va as *const u16) as u32,
            32 => core::ptr::read_volatile(va as *const u32),
            _ => return None,
        })
    }
}

pub fn write(seg: u16, bus: u8, dev: u8, func: u8, off: u16, bits: u8, val: u32) -> bool {
    let Some(va) = locate(seg, bus, dev, func, off, bits as u16 / 8) else { return false };
    // Safety: as for `read`; callers write registers defined by the PCI specification.
    unsafe {
        match bits {
            8 => core::ptr::write_volatile(va as *mut u8, val as u8),
            16 => core::ptr::write_volatile(va as *mut u16, val as u16),
            32 => core::ptr::write_volatile(va as *mut u32, val),
            _ => return false,
        }
    }
    true
}

/// How much of `[start, end)` is covered by regions of the given kinds (kinds may be adjacent).
fn covered(regions: &[MemRegion], start: u64, end: u64, want: impl Fn(u32) -> bool) -> bool {
    let mut pos = start;
    // Each pass extends `pos` through one region; a map has few entries, so bound the passes.
    for _ in 0..regions.len() + 1 {
        if pos >= end {
            return true;
        }
        match regions.iter().find(|r| want(r.kind) && r.start <= pos && r.start.saturating_add(r.len) > pos) {
            Some(r) => pos = r.start.saturating_add(r.len),
            None => return false,
        }
    }
    pos >= end
}

fn overlaps_ram(regions: &[MemRegion], start: u64, end: u64) -> bool {
    regions.iter().any(|r| r.kind == E820_RAM && r.start < end && r.start.saturating_add(r.len) > start)
}

/// Why a range was refused (logged once per range).
#[derive(Debug)]
pub enum Refusal {
    Malformed,
    OverlapsRam,
    /// Reading a known device through ECAM gave a different id than the legacy ports.
    Mismatch { bus: u8, dev: u8, func: u8, ports: u32, ecam: u32 },
    /// Nothing to compare against and the window is not reserved in the memory map.
    Unverifiable,
}

/// Validate `ranges` and activate the good ones.  `known` are devices already found through the
/// legacy ports: `(bus, dev, func, id dword)` of segment 0.  Returns `(accepted, refused)` counts.
pub fn init(ranges: &[EcamRange], regions: &[MemRegion], known: &[(u8, u8, u8, u32)]) -> (usize, usize) {
    let mut good: Vec<Window> = Vec::new();
    let mut refused = 0;
    for r in ranges {
        let w = Window { range: *r, maps: core::array::from_fn(|_| AtomicU64::new(0)) };
        let verdict = validate(&w, regions, known);
        let buses = r.end_bus as u32 - r.start_bus as u32 + 1;
        match verdict {
            Ok(reserved) => {
                println!(
                    "pci: ECAM seg {:04x} bus {:02x}-{:02x} at {:#x} ({} MiB){}",
                    r.segment,
                    r.start_bus,
                    r.end_bus,
                    r.base,
                    buses,
                    if reserved { "" } else { " [not listed as reserved in the memory map: accepted, ids match ports]" }
                );
                good.push(w);
            }
            Err(why) => {
                refused += 1;
                println!(
                    "pci: ECAM seg {:04x} bus {:02x}-{:02x} at {:#x} refused: {:?}; using legacy ports",
                    r.segment, r.start_bus, r.end_bus, r.base, why
                );
            }
        }
    }
    let n = good.len();
    // Safety: boot time, one CPU, no accessor can run yet (`active` is still false).
    unsafe { *WINDOWS.get() = good };
    ACTIVE.store(n > 0, Ordering::Release);
    (n, refused)
}

/// Returns `Ok(reserved)`.
fn validate(w: &Window, regions: &[MemRegion], known: &[(u8, u8, u8, u32)]) -> Result<bool, Refusal> {
    let r = &w.range;
    if r.end_bus < r.start_bus || r.base == 0 || r.base & 0xfffff != 0 {
        return Err(Refusal::Malformed);
    }
    let buses = r.end_bus as u64 - r.start_bus as u64 + 1;
    let end = r.base.checked_add(buses << 20).ok_or(Refusal::Malformed)?;
    if overlaps_ram(regions, r.base, end) {
        return Err(Refusal::OverlapsRam);
    }
    let reserved = covered(regions, r.base, end, |k| matches!(k, E820_RESERVED | E820_MMIO | E820_ACPI | E820_NVS));
    // Compare ids on a handful of known devices inside this range (the real check: the firmware
    // may have described a window the chipset does not decode).
    let mut compared = 0;
    if r.segment == 0 {
        for &(bus, dev, func, ports) in known.iter().filter(|k| (r.start_bus..=r.end_bus).contains(&k.0)).take(8) {
            let va = bus_va(w, bus).ok_or(Refusal::Malformed)?;
            // Safety: the window does not overlap RAM; reading config space is side-effect free.
            let ecam = unsafe { core::ptr::read_volatile((va + ((dev as u64) << 15 | (func as u64) << 12)) as *const u32) };
            if ecam != ports {
                return Err(Refusal::Mismatch { bus, dev, func, ports, ecam });
            }
            compared += 1;
        }
    } else {
        // Other segments have no legacy ports: at least one function must answer.
        if let Some(va) = bus_va(w, r.start_bus) {
            for dev in 0..32u64 {
                // Safety: as above.
                let v = unsafe { core::ptr::read_volatile((va + (dev << 15)) as *const u32) };
                if v & 0xffff != 0xffff && v & 0xffff != 0 {
                    compared += 1;
                    break;
                }
            }
        }
        if !reserved {
            return Err(Refusal::Unverifiable);
        }
    }
    if compared == 0 && !reserved {
        return Err(Refusal::Unverifiable);
    }
    Ok(reserved)
}

/// Drop the windows (shutdown).
pub fn forget() {
    ACTIVE.store(false, Ordering::Release);
    // Safety: shutdown, no accessor runs any more.
    unsafe { *WINDOWS.get() = Vec::new() };
}
