// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Hand-off block between the UEFI loader (`uefi/`) and the kernel.
//!
//! This file is compiled into BOTH programs (the loader includes it with
//! `#[path]`), so it must stay free of kernel dependencies.  The loader fills
//! a `Handoff` in memory it owns, exits boot services, switches to its own
//! page tables and jumps to the kernel's `_start_uefi` with the physical
//! address of the block in `%rdi`.  The kernel validates the block before
//! trusting any pointer inside it (see `arch::uefi`).
//!
//! All integers are fixed width and every field is naturally aligned, so both
//! sides agree on the layout without `packed`.

// Each side uses a different subset of the constants.
#![allow(dead_code)]

pub const MAGIC: u64 = 0x3130_4645_4c4d_4f50; // "POMLEF01" little endian
pub const VERSION: u32 = 1;

/// Memory type the loader gives to its own long-lived allocation (hand-off
/// block, boot page tables, copy of the memory map, SMBIOS copy).  The range
/// 0x8000_0000.. is reserved by the UEFI specification for OS loaders.
pub const MEM_TYPE_POMELO_BOOT: u32 = 0x8000_504d;

pub const CMDLINE_MAX: usize = 512;

/// `FbInfo::format` values.
pub const FB_NONE: u32 = 0;
/// 32 bits per pixel, red in the lowest byte (UEFI `PixelRedGreenBlueReserved8BitPerColor`).
pub const FB_RGBX: u32 = 1;
/// 32 bits per pixel, blue in the lowest byte (UEFI `PixelBlueGreenRedReserved8BitPerColor`).
pub const FB_BGRX: u32 = 2;
/// 32 bits per pixel, channel positions given by the masks (UEFI `PixelBitMask`).
pub const FB_MASK: u32 = 3;

/// `Handoff::sb_flags`.
/// kernel.elf was checked against the signature key embedded in the (firmware-verified) loader.
pub const SB_KERNEL_VERIFIED: u32 = 1 << 0;
/// The command line came from a signed cmdline.txt (else it is the built-in default).
pub const SB_CMDLINE_SIGNED: u32 = 1 << 1;
/// A cmdline.txt / load options existed and was ignored because Secure Boot is on and it was not signed.
pub const SB_CMDLINE_IGNORED: u32 = 1 << 2;
/// The loader was started by shim (ShimLock protocol present).
pub const SB_SHIM: u32 = 1 << 3;
/// shim's MokSBState says signature validation was switched off in MokManager.
pub const SB_SHIM_VALIDATION_OFF: u32 = 1 << 4;

/// `Handoff::cmdline_source`.
pub const CMDLINE_NONE: u32 = 0;
pub const CMDLINE_FILE: u32 = 1;
pub const CMDLINE_LOAD_OPTIONS: u32 = 2;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct FbInfo {
    /// Physical address of the first pixel (0 = no linear frame buffer).
    pub base: u64,
    pub size: u64,
    pub width: u32,
    pub height: u32,
    /// Pixels (not bytes) per scan line, as GOP reports it.
    pub stride_px: u32,
    pub format: u32,
    pub red_mask: u32,
    pub green_mask: u32,
    pub blue_mask: u32,
    pub reserved_mask: u32,
}

/// The partition the loader came from (from its UEFI device path).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct BootDisk {
    /// 1 when the fields below are valid.
    pub valid: u32,
    pub partition_number: u32,
    pub start_lba: u64,
    pub size_lba: u64,
    /// 1 = MBR (signature in the first 4 bytes), 2 = GPT (partition GUID, mixed endian as in UEFI).
    pub signature_type: u32,
    pub _pad: u32,
    pub signature: [u8; 16],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Handoff {
    pub magic: u64,
    pub version: u32,
    /// `size_of::<Handoff>()` as the loader saw it.
    pub size: u32,

    /// Physical address the kernel image was loaded at: where the byte linked
    /// at `__kernel_phys_start` now lives.  The kernel is position dependent
    /// in virtual space only; this only moves its physical backing.
    pub kernel_phys_base: u64,
    pub kernel_size: u64,

    /// Copy of the firmware memory map: `mmap_size` bytes of descriptors,
    /// `mmap_desc_size` bytes apart (may exceed the structure size known here).
    pub mmap: u64,
    pub mmap_size: u64,
    pub mmap_desc_size: u64,
    pub mmap_desc_version: u32,
    /// `SB_*` bits: what the loader established about Secure Boot (zero from older loaders).
    pub sb_flags: u32,

    /// The loader-owned allocation (type `MEM_TYPE_POMELO_BOOT`).
    pub chunk_base: u64,
    pub chunk_size: u64,

    pub cmdline_source: u32,
    pub cmdline_len: u32,
    pub cmdline: [u8; CMDLINE_MAX],

    /// ACPI root pointer; `acpi_revision` is 2 when it came from the ACPI 2.0+ table.
    pub acpi_rsdp: u64,
    pub acpi_revision: u32,
    /// How many ExitBootServices attempts were needed (1 = the map key was fresh the first time).
    pub exit_attempts: u32,

    /// SMBIOS: a copy of the structure table (the entry point itself is not
    /// needed once the table has been located).
    pub smbios_table: u64,
    pub smbios_len: u32,
    pub smbios_major: u8,
    pub smbios_minor: u8,
    pub _pad2: u16,

    pub fb: FbInfo,
    pub boot_disk: BootDisk,

    /// `SecureBoot` / `SetupMode` variables: 1, 0, or -1 when unreadable.
    pub secure_boot: i32,
    pub setup_mode: i32,

    pub system_table: u64,
    /// Physical address of the EFI System Resource Table (0 = none).
    pub esrt: u64,
    pub fw_revision: u32,
    /// Revision of the UEFI system table (e.g. 0x0002_0046 = 2.70).
    pub uefi_revision: u32,
    /// Firmware vendor string, converted to ASCII, NUL padded.
    pub fw_vendor: [u8; 64],
}
