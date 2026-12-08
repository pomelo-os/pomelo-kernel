// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! PVH boot information (`hvm_start_info`) parsing.
//!
//! Everything here comes from the loader, so it is copied into kernel-owned
//! storage and validated before the memory allocator is brought up.

use crate::mm::paging::phys_to_virt;

const HVM_START_MAGIC: u32 = 0x336e_c578;
// A real PC's UEFI map has dozens of entries even after merging neighbours.
pub const MAX_REGIONS: usize = 256;
pub const E820_RAM: u32 = 1;
/// ACPI tables (reclaimable) and ACPI non-volatile storage: real memory the
/// kernel must be able to read but never allocates.
pub const E820_ACPI: u32 = 3;
pub const E820_NVS: u32 = 4;
pub const E820_RESERVED: u32 = 2;
pub const E820_PMEM: u32 = 7;
// Kinds that only the UEFI map can tell apart (outside the E820 number space).
/// Memory-mapped I/O or I/O port space claimed by the firmware.
pub const E820_MMIO: u32 = 0x100;
/// The UEFI loader's hand-off memory: read during boot, never given to the allocator.
pub const E820_LOADER: u32 = 0x101;

#[derive(Clone, Copy, Default)]
pub struct MemRegion {
    pub start: u64,
    pub len: u64,
    pub kind: u32,
}

/// The kernel command line, kept for /proc/cmdline.
static CMDLINE: crate::sync::RacyCell<([u8; 256], usize)> = crate::sync::RacyCell::new(([0; 256], 0));

/// The command line the loader passed.
pub fn boot_cmdline() -> alloc::string::String {
    // Safety: written once during boot before anything reads it.
    let (bytes, len) = unsafe { &*CMDLINE.get() };
    alloc::string::String::from_utf8_lossy(&bytes[..*len]).into_owned()
}

pub struct BootInfo {
    pub regions: [MemRegion; MAX_REGIONS],
    pub nr_regions: usize,
    cmdline: [u8; 256],
    cmdline_len: usize,
    /// Physical address of the ACPI root pointer (0 if the loader gave none).
    pub rsdp: u64,
    /// Linear frame buffer set up by the firmware (UEFI GOP), if any.
    pub fb: Option<super::handoff::FbInfo>,
    /// How the machine was started: "PVH" or "UEFI".
    pub method: &'static str,
}

impl BootInfo {
    pub fn empty(method: &'static str) -> BootInfo {
        BootInfo {
            regions: [MemRegion::default(); MAX_REGIONS],
            nr_regions: 0,
            cmdline: [0; 256],
            cmdline_len: 0,
            rsdp: 0,
            fb: None,
            method,
        }
    }

    /// Store the command line (truncated to 255 bytes) here and for /proc/cmdline.
    pub fn set_cmdline(&mut self, bytes: &[u8]) {
        let n = bytes.len().min(self.cmdline.len() - 1);
        self.cmdline[..n].copy_from_slice(&bytes[..n]);
        self.cmdline_len = n;
        // Safety: written during boot before anything reads it.
        unsafe { *CMDLINE.get() = (self.cmdline, n) };
    }

    pub fn regions(&self) -> &[MemRegion] {
        &self.regions[..self.nr_regions]
    }

    pub fn cmdline(&self) -> &str {
        core::str::from_utf8(&self.cmdline[..self.cmdline_len]).unwrap_or("")
    }

    /// Value of a `key=value` word on the kernel command line.
    pub fn arg(&self, key: &str) -> Option<&str> {
        self.cmdline().split_ascii_whitespace().find_map(|w| w.strip_prefix(key)?.strip_prefix('='))
    }
}

unsafe fn rd32(pa: u64) -> u32 {
    unsafe { (phys_to_virt(pa) as *const u32).read_unaligned() }
}

unsafe fn rd64(pa: u64) -> u64 {
    unsafe { (phys_to_virt(pa) as *const u64).read_unaligned() }
}

/// ACPI 5.2.5.1: the RSDP is 16-byte aligned in the BIOS read-only area 0xE0000..0x100000, signature "RSD PTR ", the first 20 bytes sum to 0
/// (and the whole structure for revision >= 2).  Returns 0 when there is none.
unsafe fn scan_rsdp() -> u64 {
    unsafe {
        let mut pa = 0xE0000u64;
        while pa < 0x100000 {
            if rd64(pa) == u64::from_le_bytes(*b"RSD PTR ") {
                let b = |n: u64| *(phys_to_virt(pa + n) as *const u8);
                let sum = |len: u64| (0..len).fold(0u8, |a, i| a.wrapping_add(b(i)));
                let rev = b(15);
                if sum(20) == 0 && (rev < 2 || (rd32(pa + 20) as u64 >= 36 && rd32(pa + 20) <= 4096 && sum(rd32(pa + 20) as u64) == 0)) {
                    return pa;
                }
            }
            pa += 16;
        }
        0
    }
}

/// # Safety
/// `start_info` must be the physical address handed over by a PVH loader, and
/// the boot page tables (first 1 GiB direct-mapped) must be active.
pub unsafe fn parse(start_info: u64) -> BootInfo {
    const BOOT_MAP_LIMIT: u64 = 1 << 30;
    let mut info = BootInfo::empty("PVH");
    unsafe {
        assert!(start_info != 0 && start_info < BOOT_MAP_LIMIT - 64, "bad start_info pointer");
        assert!(rd32(start_info) == HVM_START_MAGIC, "not booted via PVH");
        let version = rd32(start_info + 4);
        assert!(version >= 1, "PVH start_info v0 has no memory map");
        info.rsdp = rd64(start_info + 32);
        if info.rsdp == 0 {
            // Some loaders (QEMU 9.2 -kernel) leave rsdp_paddr zero: look for the RSDP the firmware left in the BIOS area.
            info.rsdp = scan_rsdp();
        }
        let cmdline = rd64(start_info + 24);
        if cmdline != 0 && cmdline < BOOT_MAP_LIMIT - 256 {
            while info.cmdline_len < info.cmdline.len() {
                let b = *(phys_to_virt(cmdline + info.cmdline_len as u64) as *const u8);
                if b == 0 {
                    break;
                }
                info.cmdline[info.cmdline_len] = b;
                info.cmdline_len += 1;
            }
        }
        *CMDLINE.get() = (info.cmdline, info.cmdline_len);
        let memmap = rd64(start_info + 40);
        let entries = rd32(start_info + 48) as u64;
        assert!(entries > 0, "empty memory map");
        assert!(
            memmap < BOOT_MAP_LIMIT && entries <= 4096 && memmap + entries * 24 < BOOT_MAP_LIMIT,
            "memory map outside the boot mapping"
        );
        for i in 0..entries {
            if info.nr_regions == MAX_REGIONS {
                break;
            }
            let e = memmap + i * 24;
            info.regions[info.nr_regions] =
                MemRegion { start: rd64(e), len: rd64(e + 8), kind: rd32(e + 16) };
            info.nr_regions += 1;
        }
    }
    info
}
