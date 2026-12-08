// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! A bounds-checked window onto a device's memory-mapped registers.
//!
//! Offsets are driver constants, but a wrong one must stop the kernel loudly
//! instead of touching memory next to the BAR, so every access is range-checked.

use crate::mm::paging;

#[derive(Clone, Copy)]
pub struct Mmio {
    base: u64,
    len: u64,
}

impl Mmio {
    /// Map `len` bytes of the memory BAR at physical address `pa`.
    ///
    /// # Safety
    /// `[pa, pa+len)` must lie inside a memory BAR of the device being driven.
    pub unsafe fn map(pa: u64, len: u64) -> Option<Mmio> {
        // Safety: forwarded from the caller.
        let base = unsafe { paging::ioremap(pa, len) }?;
        Some(Mmio { base, len })
    }

    fn at(&self, offset: u64, size: u64) -> u64 {
        assert!(offset.checked_add(size).is_some_and(|end| end <= self.len) && offset % size == 0, "mmio: register {offset:#x} outside the BAR");
        self.base + offset
    }

    // Safety for all accessors: `at` proved the (aligned) access lies inside
    // the `ioremap` mapping, which stays valid forever and is uncached.
    pub fn read8(&self, offset: u64) -> u8 {
        unsafe { (self.at(offset, 1) as *const u8).read_volatile() }
    }
    pub fn read16(&self, offset: u64) -> u16 {
        unsafe { (self.at(offset, 2) as *const u16).read_volatile() }
    }
    pub fn read32(&self, offset: u64) -> u32 {
        unsafe { (self.at(offset, 4) as *const u32).read_volatile() }
    }
    pub fn write8(&self, offset: u64, value: u8) {
        unsafe { (self.at(offset, 1) as *mut u8).write_volatile(value) }
    }
    pub fn write16(&self, offset: u64, value: u16) {
        unsafe { (self.at(offset, 2) as *mut u16).write_volatile(value) }
    }
    pub fn write32(&self, offset: u64, value: u32) {
        unsafe { (self.at(offset, 4) as *mut u32).write_volatile(value) }
    }
}
