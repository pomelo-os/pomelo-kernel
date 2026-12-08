// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! DMA remapping: the vendor-neutral front end.
//!
//! Without an IOMMU any device that can do DMA can read and write all of
//! physical memory.  With one, a device's accesses go through page tables the
//! kernel controls, and a device that was not given a mapping cannot touch
//! memory at all.
//!
//! Two backends implement the same policy (see `vtd.rs` for its description):
//! Intel VT-d (found through the ACPI DMAR table) and AMD-Vi (IVRS table,
//! `amdvi.rs`).  The firmware tells which one exists; both never run together.
//! Everything else in the kernel talks only to this file.
//!
//! Kernel command line:
//! * `iommu=off`            no DMA remapping at all
//! * `intel_iommu=off`      no VT-d
//! * `amd_iommu=off`        no AMD-Vi (`amd_iommu=debug` logs every command and event)
//! * `iommu.selftest=withhold` (handled by `main`) maps no DMA buffers at all, so every
//!   device access must fault.

use super::{amdvi, pci, vtd};
use crate::arch::acpi;
use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};

const NONE: u8 = 0;
const VTD: u8 = 1;
const AMD: u8 = 2;

static BACKEND: AtomicU8 = AtomicU8::new(NONE);
/// Self-test switch: when set, DMA buffers are *not* mapped, so every device
/// access must be blocked (and reported as a fault).
static WITHHOLD: AtomicBool = AtomicBool::new(false);
static OFF_ALL: AtomicBool = AtomicBool::new(false);
static OFF_INTEL: AtomicBool = AtomicBool::new(false);
static OFF_AMD: AtomicBool = AtomicBool::new(false);

/// Read the IOMMU options of the kernel command line (before [`init`]).
pub fn boot_args(cmdline: &str) {
    for word in cmdline.split_ascii_whitespace() {
        let Some((key, value)) = word.split_once('=') else { continue };
        let has = |v: &str| value.split(',').any(|x| x == v);
        match key {
            "iommu" if has("off") => OFF_ALL.store(true, Ordering::Relaxed),
            "amd_iommu_exp" => amdvi::EXPERIMENT.store(value.parse().unwrap_or(0), Ordering::Relaxed),
            "intel_iommu" if has("off") => OFF_INTEL.store(true, Ordering::Relaxed),
            "amd_iommu" => {
                if has("off") {
                    OFF_AMD.store(true, Ordering::Relaxed);
                }
                if has("debug") {
                    amdvi::set_debug();
                }
            }
            _ => {}
        }
    }
}

/// True while the self-test that withholds all mappings is active.
pub(super) fn withheld() -> bool {
    WITHHOLD.load(Ordering::Relaxed)
}

/// Withhold all future mappings (see [`WITHHOLD`]).
pub fn withhold_mappings() {
    WITHHOLD.store(true, Ordering::Relaxed);
}

pub fn active() -> bool {
    BACKEND.load(Ordering::Acquire) != NONE
}

/// Pick the backend the firmware describes and turn on DMA remapping.  Until
/// drivers attach devices and map buffers, all DMA is blocked.
pub fn init() {
    if OFF_ALL.load(Ordering::Relaxed) {
        println!("iommu: disabled on the command line (iommu=off)");
        return;
    }
    let intel = acpi::info().is_some_and(|i| i.nr_iommus > 0);
    if intel {
        if OFF_INTEL.load(Ordering::Relaxed) {
            println!("iommu: Intel VT-d disabled on the command line");
        } else {
            vtd::init();
            if vtd::active() {
                BACKEND.store(VTD, Ordering::Release);
            }
        }
        return;
    }
    if acpi::ivrs().is_some() {
        if OFF_AMD.load(Ordering::Relaxed) {
            println!("iommu: AMD-Vi disabled on the command line");
        } else if amdvi::init() {
            BACKEND.store(AMD, Ordering::Release);
        }
    }
}

macro_rules! dispatch {
    ($vtd:expr, $amd:expr, $none:expr) => {
        match BACKEND.load(Ordering::Acquire) {
            VTD => $vtd,
            AMD => $amd,
            _ => $none,
        }
    };
}

/// One past the highest physical address the DMA remapping tables can map 1:1 (`u64::MAX` without an IOMMU).  A unit that
/// only supports 39-bit page tables reaches 512 GiB: DMA buffers must not be placed above that.
pub fn addr_limit() -> u64 {
    dispatch!(vtd::addr_limit(), amdvi::addr_limit(), u64::MAX)
}

/// Allow `dev` to perform DMA, within the kernel DMA domain.
pub fn attach(dev: &pci::Device) {
    dispatch!(vtd::attach(dev), amdvi::attach(dev), ())
}

/// Make `pages` frames starting at `pa` reachable by attached devices (1:1).
pub fn map(pa: u64, pages: usize) {
    dispatch!(vtd::map(pa, pages), amdvi::map(pa, pages), ())
}

/// Revoke device access to the frames again (before they are freed).
pub fn unmap(pa: u64, pages: usize) {
    dispatch!(vtd::unmap(pa, pages), amdvi::unmap(pa, pages), ())
}

/// Report (and clear) recorded DMA faults.  Called periodically and by
/// drivers when a request fails.
pub fn poll_faults() {
    dispatch!(vtd::poll_faults(), amdvi::poll_faults(), ())
}

/// Turn remapping off and free the tables (after every driver has shut down).
pub fn shutdown() {
    dispatch!(vtd::shutdown(), amdvi::shutdown(), ());
    BACKEND.store(NONE, Ordering::Release);
}

/// Give `dev` a translation domain of its own, initially empty: the device
/// can reach no memory at all until [`domain_map`] adds buffers.  Returns the
/// domain id, or `None` without an IOMMU (the caller must then refuse to hand
/// the device to user space) or when out of ids/memory.
pub fn create_domain(dev: &pci::Device) -> Option<u16> {
    dispatch!(vtd::create_domain(dev), amdvi::create_domain(dev), None)
}

/// Map `pages` frames at `pa` to I/O addresses starting at `iova` in domain `id`
/// (read and write).  Fails if any page of the range is already mapped.
pub fn domain_map(id: u16, iova: u64, pa: u64, pages: usize) -> Result<(), crate::errno::Errno> {
    dispatch!(vtd::domain_map(id, iova, pa, pages), amdvi::domain_map(id, iova, pa, pages), Err(crate::errno::ENODEV))
}

/// Remove the mapping of `pages` pages at `iova` from domain `id` (no-op if the domain is gone).
pub fn domain_unmap(id: u16, iova: u64, pages: usize) {
    dispatch!(vtd::domain_unmap(id, iova, pages), amdvi::domain_unmap(id, iova, pages), ())
}

/// Detach the device from its private domain and free the domain: the device
/// is blocked again.
pub fn destroy_domain(id: u16) {
    dispatch!(vtd::destroy_domain(id), amdvi::destroy_domain(id), ())
}

/// Number of blocked DMA accesses recorded for the device with the given address.
pub fn fault_count(bus: u8, dev: u8, func: u8) -> u64 {
    dispatch!(vtd::fault_count(bus, dev, func), amdvi::fault_count(bus, dev, func), 0)
}

/// Contents of `/proc/iommu`.
pub fn proc_text() -> alloc::string::String {
    use alloc::string::String;
    dispatch!(vtd::proc_text(), amdvi::proc_text(), String::from("backend: none\n"))
}

/// System sleep: is resuming this IOMMU supported?  (VT-d yes; AMD-Vi not yet: the caller refuses S3.)
pub fn pm_supported() -> bool {
    BACKEND.load(Ordering::Acquire) != AMD
}

/// System resume: re-enable DMA remapping before any device is started again.
pub fn pm_resume() -> bool {
    match BACKEND.load(Ordering::Acquire) {
        VTD => vtd::pm_resume(),
        _ => true,
    }
}
