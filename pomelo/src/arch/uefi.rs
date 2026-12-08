// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! UEFI boot path: validate the loader's hand-off block and turn it into the
//! same `BootInfo` the PVH path produces.
//!
//! The loader (`uefi/`) has already left boot services, so everything here is
//! a plain memory read.  The block is checked before use anyway: a loader
//! bug should stop the boot with a clear message, not corrupt memory.

use super::handoff::{self, Handoff};
use super::pvh::{
    BootInfo, E820_ACPI, E820_LOADER, E820_MMIO, E820_NVS, E820_PMEM, E820_RAM, E820_RESERVED, MAX_REGIONS, MemRegion,
};
use crate::mm::paging::{self, phys_to_virt};
use crate::sync::RacyCell;

/// `EFI_MEMORY_TYPE` names, for the boot log and /proc/firmware.
const TYPE_NAMES: [&str; 16] = [
    "Reserved",
    "LoaderCode",
    "LoaderData",
    "BootServicesCode",
    "BootServicesData",
    "RuntimeServicesCode",
    "RuntimeServicesData",
    "Conventional",
    "Unusable",
    "ACPIReclaim",
    "ACPINVS",
    "MMIO",
    "MMIOPortSpace",
    "PalCode",
    "Persistent",
    "Unaccepted",
];

/// What the firmware told the loader, kept for the log and /proc/firmware.
#[derive(Clone, Copy)]
pub struct Info {
    pub fw_vendor: [u8; 64],
    pub fw_revision: u32,
    pub uefi_revision: u32,
    /// -1 = variable not readable.
    pub secure_boot: i32,
    pub setup_mode: i32,
    /// `handoff::SB_*` bits set by the loader.
    pub sb_flags: u32,
    /// Command line words dropped by the Secure Boot lockdown (blank separated, for the boot log).
    pub dropped: [u8; 96],
    pub acpi_revision: u32,
    pub exit_attempts: u32,
    pub esrt: u64,
    #[allow(dead_code)]
    pub system_table: u64,
    pub boot_disk: handoff::BootDisk,
    #[allow(dead_code)]
    pub cmdline_source: u32,
    /// Pages per EFI memory type (index = type; the loader's own allocation is counted as type 15+1 below).
    pub pages_by_type: [u64; 16],
    pub loader_pages: u64,
    pub descriptors: u32,
    pub fb: Option<handoff::FbInfo>,
}

static INFO: RacyCell<Option<Info>> = RacyCell::new(None);

/// True when the hand-off block came from the legacy BIOS loader (boot/bios/).
pub fn is_bios() -> bool {
    info().is_some_and(|i| i.system_table == 0 && i.uefi_revision == 0)
}

/// Present only when the machine was started through UEFI or the BIOS loader.
pub fn info() -> Option<Info> {
    // Safety: written once during early boot, read-only afterwards.
    unsafe { *INFO.get() }
}

unsafe extern "C" {
    static __kernel_phys_start: u8;
}

fn kind_of(efi_type: u32) -> u32 {
    match efi_type {
        // Loader and boot-services memory is free once boot services are gone.
        1..=4 | 7 => E820_RAM,
        9 => E820_ACPI,
        10 => E820_NVS,
        11 | 12 => E820_MMIO,
        14 => E820_PMEM,
        handoff::MEM_TYPE_POMELO_BOOT => E820_LOADER,
        // Reserved, runtime services (never called), unusable, PAL code, unaccepted ...
        _ => E820_RESERVED,
    }
}

/// Remove `[cut.0, cut.1)` from the interval `[start, end)`; calls `emit` for what is left.
fn subtract(start: u64, end: u64, cuts: &[(u64, u64)], emit: &mut impl FnMut(u64, u64)) {
    let mut cur = start;
    // `cuts` is sorted by start.
    for &(cs, ce) in cuts {
        if ce <= cur || cs >= end {
            continue;
        }
        if cs > cur {
            emit(cur, cs);
        }
        cur = cur.max(ce);
    }
    if cur < end {
        emit(cur, end);
    }
}

/// Convert the UEFI map into `regions`: types mapped to kinds, neighbours
/// merged, and `reserve` ranges taken out of RAM.
fn convert_map(map: &[u8], desc_size: usize, reserve: &[(u64, u64)], info: &mut BootInfo, stats: &mut Info) {
    const MAX_DESC: usize = 512;
    let mut raw = [(0u64, 0u64, 0u32); MAX_DESC];
    let mut n = 0;
    for d in map.chunks_exact(desc_size) {
        let t = u32::from_le_bytes(d[0..4].try_into().unwrap());
        let start = u64::from_le_bytes(d[8..16].try_into().unwrap());
        let pages = u64::from_le_bytes(d[24..32].try_into().unwrap());
        stats.descriptors += 1;
        if t < 16 {
            stats.pages_by_type[t as usize] += pages;
        } else if t == handoff::MEM_TYPE_POMELO_BOOT {
            stats.loader_pages += pages;
        }
        let Some(end) = pages.checked_mul(4096).and_then(|len| start.checked_add(len)) else { continue };
        if pages == 0 || n == MAX_DESC {
            continue;
        }
        raw[n] = (start, end, kind_of(t));
        n += 1;
    }
    raw[..n].sort_unstable_by_key(|r| r.0);
    for &(start, end, kind) in &raw[..n] {
        let mut push = |s: u64, e: u64| {
            if info.nr_regions > 0 {
                let last = &mut info.regions[info.nr_regions - 1];
                if last.kind == kind && last.start + last.len == s {
                    last.len += e - s;
                    return;
                }
            }
            if info.nr_regions < MAX_REGIONS {
                info.regions[info.nr_regions] = MemRegion { start: s, len: e - s, kind };
                info.nr_regions += 1;
            }
        };
        if kind == E820_RAM {
            subtract(start, end, reserve, &mut push);
        } else {
            push(start, end);
        }
    }
}

/// Parse the hand-off block at physical address `pa`.
///
/// # Safety
/// `pa` must be what the UEFI loader passed in `%rdi`, with the loader's page
/// tables (identity + direct map of its allocation) still active.
pub unsafe fn parse(pa: u64) -> BootInfo {
    assert!(pa != 0 && pa % 8 == 0, "uefi: bad hand-off pointer {pa:#x}");
    // Safety: see above; the block is `repr(C)` plain data.
    let h: Handoff = unsafe { (phys_to_virt(pa) as *const Handoff).read() };
    assert!(h.magic == handoff::MAGIC, "uefi: hand-off magic mismatch");
    assert!(
        h.version == handoff::VERSION && h.size as usize == core::mem::size_of::<Handoff>(),
        "uefi: loader and kernel disagree about the hand-off layout (version {}, size {})",
        h.version,
        h.size
    );
    let in_chunk = |p: u64, len: u64| {
        p >= h.chunk_base && p.checked_add(len).is_some_and(|e| e <= h.chunk_base.saturating_add(h.chunk_size))
    };
    assert!(in_chunk(pa, core::mem::size_of::<Handoff>() as u64), "uefi: hand-off block outside the loader allocation");
    assert!(
        h.mmap_desc_size >= 40 && h.mmap_size > 0 && in_chunk(h.mmap, h.mmap_size),
        "uefi: bad memory map ({} bytes, descriptor size {})",
        h.mmap_size,
        h.mmap_desc_size
    );

    super::earlyfb::mark(2);

    // The image may have been loaded away from its link address.
    let delta = h.kernel_phys_base.wrapping_sub(&raw const __kernel_phys_start as u64);
    paging::set_kernel_phys_delta(delta);

    // The legacy BIOS loader (boot/bios/) uses the same block; it has no UEFI system table.
    let mut boot = BootInfo::empty(if h.system_table == 0 && h.uefi_revision == 0 { "BIOS" } else { "UEFI" });
    let cmdline_len = (h.cmdline_len as usize).min(handoff::CMDLINE_MAX);
    // With Secure Boot on, words that weaken protections are dropped even from a signed command line.
    let mut dropped = [0u8; 96];
    let mut filtered = [0u8; handoff::CMDLINE_MAX];
    let n = if h.secure_boot == 1 {
        lockdown_filter(&h.cmdline[..cmdline_len], &mut filtered, &mut dropped)
    } else {
        filtered[..cmdline_len].copy_from_slice(&h.cmdline[..cmdline_len]);
        cmdline_len
    };
    boot.set_cmdline(&filtered[..n]);
    boot.rsdp = h.acpi_rsdp;

    let mut stats = Info {
        fw_vendor: h.fw_vendor,
        fw_revision: h.fw_revision,
        uefi_revision: h.uefi_revision,
        secure_boot: h.secure_boot,
        setup_mode: h.setup_mode,
        sb_flags: h.sb_flags,
        dropped,
        acpi_revision: h.acpi_revision,
        exit_attempts: h.exit_attempts,
        esrt: h.esrt,
        system_table: h.system_table,
        boot_disk: h.boot_disk,
        cmdline_source: h.cmdline_source,
        pages_by_type: [0; 16],
        loader_pages: 0,
        descriptors: 0,
        fb: None,
    };

    // Frame buffer: usable only if the described memory really holds the pixels.
    let fb = h.fb;
    // The loader's allocation (hand-off block, its page tables, the memory map copy) is plain
    // EfiLoaderData to the firmware, so the kernel keeps it out of the allocator by itself.
    let mut reserve = [(0u64, 0u64); 2];
    let mut nreserve = 1;
    reserve[0] = (h.chunk_base & !0xfff, (h.chunk_base + h.chunk_size + 0xfff) & !0xfff);
    stats.loader_pages = h.chunk_size.div_ceil(4096);
    if fb.base != 0 && fb.format != handoff::FB_NONE {
        let need = (fb.stride_px as u64).saturating_mul(fb.height as u64).saturating_mul(4);
        if fb.width >= 320 && fb.height >= 200 && fb.stride_px >= fb.width && fb.size >= (fb.height as u64 - 1) * fb.stride_px as u64 * 4 + fb.width as u64 * 4 && fb.base.checked_add(fb.size).is_some() {
            boot.fb = Some(fb);
            stats.fb = Some(fb);
            // Some firmware (e.g. QEMU's ramfb) allocates the frame buffer from ordinary
            // memory; it must not be handed to the allocator.
            reserve[1] = (fb.base & !0xfff, (fb.base + fb.size + 0xfff) & !0xfff);
            nreserve = 2;
        }
    }

    // Safety: bounds were checked against the loader's allocation above.
    let map = unsafe { core::slice::from_raw_parts(phys_to_virt(h.mmap) as *const u8, h.mmap_size as usize) };
    reserve[..nreserve].sort_unstable_by_key(|r| r.0);
    convert_map(map, h.mmap_desc_size as usize, &reserve[..nreserve], &mut boot, &mut stats);
    assert!(boot.nr_regions > 0, "uefi: empty memory map");

    if h.smbios_table != 0 && h.smbios_len > 0 && in_chunk(h.smbios_table, h.smbios_len as u64) {
        // Safety: inside the loader's allocation (checked).
        let t = unsafe { core::slice::from_raw_parts(phys_to_virt(h.smbios_table) as *const u8, h.smbios_len as usize) };
        super::smbios::parse(t, h.smbios_major, h.smbios_minor);
    }
    // Safety: boot-time single writer.
    unsafe { *INFO.get() = Some(stats) };
    boot
}

fn vendor_str(v: &[u8; 64]) -> &str {
    let end = v.iter().position(|&b| b == 0).unwrap_or(v.len());
    core::str::from_utf8(&v[..end]).unwrap_or("?")
}

/// Command line words that would weaken a Secure Boot system (turning off DMA remapping, CPU
/// hardening or address randomisation).  Most are not implemented by Pomelo yet: the list makes
/// sure that adding them later cannot open a hole on a locked-down boot.
fn weakening(word: &[u8]) -> bool {
    const EXACT: [&[u8]; 6] = [b"nosmap", b"nosmep", b"nopti", b"nokaslr", b"noibrs", b"noibpb"];
    const PREFIX: [&[u8]; 5] = [b"iommu=", b"intel_iommu=", b"amd_iommu=", b"mitigations=", b"lockdown="];
    EXACT.contains(&word) || PREFIX.iter().any(|p| word.starts_with(p))
}

/// Copy `src` to `out` without the weakening words; names of dropped words go to `dropped`.
fn lockdown_filter(src: &[u8], out: &mut [u8], dropped: &mut [u8; 96]) -> usize {
    let (mut n, mut d) = (0usize, 0usize);
    for w in src.split(|&b| b == b' ').filter(|w| !w.is_empty()) {
        if weakening(w) {
            if d + w.len() + 1 <= dropped.len() {
                dropped[d..d + w.len()].copy_from_slice(w);
                d += w.len();
                dropped[d] = b' ';
                d += 1;
            }
            continue;
        }
        if n + w.len() + 1 > out.len() {
            break;
        }
        if n > 0 {
            out[n] = b' ';
            n += 1;
        }
        out[n..n + w.len()].copy_from_slice(w);
        n += w.len();
    }
    n
}

/// "integrity" only when firmware Secure Boot is on, the loader verified kernel.elf against its
/// embedded key, and shim's signature validation was not switched off.
fn lockdown(i: &Info) -> &'static str {
    if i.secure_boot == 1 && i.sb_flags & handoff::SB_KERNEL_VERIFIED != 0 && i.sb_flags & handoff::SB_SHIM_VALIDATION_OFF == 0 {
        "integrity"
    } else {
        "none"
    }
}

fn tri(v: i32) -> &'static str {
    match v {
        0 => "0",
        1 => "1",
        _ => "unknown",
    }
}

fn guid_text(sig: &[u8; 16]) -> alloc::string::String {
    alloc::format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        sig[3], sig[2], sig[1], sig[0], sig[5], sig[4], sig[7], sig[6], sig[8], sig[9], sig[10], sig[11], sig[12], sig[13], sig[14], sig[15]
    )
}

/// The partition the loader was started from: (start LBA, sectors, PARTUUID text when GPT).
pub fn boot_partition() -> Option<(u64, u64, Option<alloc::string::String>)> {
    let d = info()?.boot_disk;
    (d.valid != 0).then(|| (d.start_lba, d.size_lba, (d.signature_type == 2).then(|| guid_text(&d.signature))))
}

/// Multi-line description of what the firmware handed over, for /proc/firmware.
pub fn describe() -> alloc::string::String {
    use core::fmt::Write;
    let mut s = alloc::string::String::new();
    let Some(i) = info() else {
        let _ = writeln!(s, "boot: PVH (no UEFI)");
        return s;
    };
    if is_bios() {
        let _ = writeln!(s, "boot: BIOS (legacy)\nloader: {}", vendor_str(&i.fw_vendor));
        let _ = writeln!(s, "SecureBoot: unknown\nSetupMode: unknown");
        let _ = writeln!(s, "acpi: revision {}", i.acpi_revision);
    } else {
        let _ = writeln!(s, "boot: UEFI");
        let _ = writeln!(
            s,
            "firmware: {} revision {:#x}, UEFI {}.{}",
            vendor_str(&i.fw_vendor),
            i.fw_revision,
            i.uefi_revision >> 16,
            (i.uefi_revision & 0xffff) / 10
        );
        let _ = writeln!(s, "SecureBoot: {}\nSetupMode: {}", tri(i.secure_boot), tri(i.setup_mode));
        let f = i.sb_flags;
        let _ = writeln!(s, "lockdown: {}", lockdown(&i));
        let yn = |b: u32| if f & b != 0 { 1 } else { 0 };
        let _ = writeln!(
            s,
            "kernel_signature_verified: {}\ncmdline_signed: {}\ncmdline_ignored: {}\nshim: {}\nshim_validation_disabled: {}",
            yn(handoff::SB_KERNEL_VERIFIED),
            yn(handoff::SB_CMDLINE_SIGNED),
            yn(handoff::SB_CMDLINE_IGNORED),
            yn(handoff::SB_SHIM),
            yn(handoff::SB_SHIM_VALIDATION_OFF)
        );
        let _ = writeln!(s, "acpi: revision {}", i.acpi_revision);
        let _ = writeln!(s, "exit_boot_services_attempts: {}", i.exit_attempts);
        let _ = writeln!(s, "esrt: {:#x}", i.esrt);
        let _ = writeln!(s, "system_table: {:#x}", i.system_table);
    }
    if let Some(f) = i.fb {
        let _ = writeln!(
            s,
            "framebuffer: {:#x} {}x{} stride {} px, format {}",
            f.base,
            f.width,
            f.height,
            f.stride_px,
            match f.format {
                handoff::FB_RGBX => "RGBX",
                handoff::FB_BGRX => "BGRX",
                _ => "bitmask",
            }
        );
    }
    let d = i.boot_disk;
    if d.valid != 0 {
        let _ = write!(s, "boot_partition: {} start {} sectors {} ", d.partition_number, d.start_lba, d.size_lba);
        if d.signature_type == 2 {
            let _ = writeln!(s, "GPT {}", guid_text(&d.signature));
        } else {
            let _ = writeln!(s, "MBR {:02x}{:02x}{:02x}{:02x}", d.signature[3], d.signature[2], d.signature[1], d.signature[0]);
        }
    }
    let _ = writeln!(s, "memory map: {} descriptors", i.descriptors);
    for (t, &pages) in i.pages_by_type.iter().enumerate() {
        if pages != 0 {
            let _ = writeln!(s, "  {:<20} {:>8} KiB", TYPE_NAMES[t], pages * 4);
        }
    }
    if i.loader_pages != 0 {
        let _ = writeln!(s, "  {:<20} {:>8} KiB", "PomeloBoot", i.loader_pages * 4);
    }
    if let Some(m) = super::smbios::info() {
        let _ = writeln!(s, "smbios: {}.{}", m.major, m.minor);
        let _ = writeln!(s, "bios: {} {} {}", m.bios_vendor.as_str(), m.bios_version.as_str(), m.bios_date.as_str());
        let _ = writeln!(s, "system_manufacturer: {}", m.sys_vendor.as_str());
        let _ = writeln!(s, "product_name: {}", m.product_name.as_str());
        let _ = writeln!(s, "product_version: {}", m.product_version.as_str());
        let _ = writeln!(s, "product_serial: {}", m.product_serial.as_str());
        let _ = writeln!(s, "product_uuid: {}", super::smbios::format_uuid(&m.uuid));
        let _ = writeln!(s, "board: {} {}", m.board_vendor.as_str(), m.board_name.as_str());
        let _ = writeln!(s, "chassis_type: {}", m.chassis_type);
    }
    s
}

/// Print the boot log lines about the firmware.
pub fn log() {
    let Some(i) = info() else { return };
    if is_bios() {
        let kib = |t: usize| i.pages_by_type[t] * 4;
        println!(
            "bios: legacy BIOS boot, ACPI {}.0 tables, memory map {} ranges: conventional {} KiB, ACPI reclaim {} KiB, ACPI NVS {} KiB, loader {} KiB",
            i.acpi_revision.max(1),
            i.descriptors,
            kib(7),
            kib(9),
            kib(10),
            i.loader_pages * 4
        );
        match i.fb {
            Some(f) => println!(
                "bios: VBE frame buffer {}x{} at {:#x}, stride {} px, {}",
                f.width,
                f.height,
                f.base,
                f.stride_px,
                match f.format {
                    handoff::FB_RGBX => "RGBX8888",
                    handoff::FB_BGRX => "BGRX8888",
                    _ => "bitmask",
                }
            ),
            None => println!("bios: no VBE frame buffer"),
        }
        log_smbios();
        return;
    }
    println!(
        "uefi: firmware \"{}\" rev {:#x}, UEFI {}.{}, ACPI {}.0 tables, SecureBoot={} SetupMode={}",
        vendor_str(&i.fw_vendor),
        i.fw_revision,
        i.uefi_revision >> 16,
        (i.uefi_revision & 0xffff) / 10,
        i.acpi_revision.max(1),
        tri(i.secure_boot),
        tri(i.setup_mode)
    );
    println!("uefi: lockdown: {} (kernel signature verified by loader: {})", lockdown(&i), i.sb_flags & handoff::SB_KERNEL_VERIFIED != 0);
    if i.dropped[0] != 0 {
        let end = i.dropped.iter().position(|&b| b == 0).unwrap_or(i.dropped.len());
        // Names only, never the values: the log goes to the (unencrypted) boot stick and a value may be a secret.
        let names: alloc::vec::Vec<&str> = core::str::from_utf8(&i.dropped[..end]).unwrap_or("?").split_ascii_whitespace().map(|w| w.split('=').next().unwrap_or("")).collect();
        println!("uefi: lockdown: ignored command line option(s): {}", names.join(" "));
    }
    println!("uefi: ExitBootServices succeeded after {} attempt(s)", i.exit_attempts);
    let kib = |t: usize| i.pages_by_type[t] * 4;
    println!(
        "uefi: memory map {} descriptors: conventional {} KiB, boot services {} KiB, loader {} KiB, runtime {} KiB, ACPI reclaim {} KiB, ACPI NVS {} KiB, MMIO {} KiB",
        i.descriptors,
        kib(7),
        kib(3) + kib(4),
        kib(1) + kib(2) + i.loader_pages * 4,
        kib(5) + kib(6),
        kib(9),
        kib(10),
        kib(11) + kib(12)
    );
    match i.fb {
        Some(f) => println!(
            "uefi: GOP frame buffer {}x{} at {:#x}, stride {} px, {}",
            f.width,
            f.height,
            f.base,
            f.stride_px,
            match f.format {
                handoff::FB_RGBX => "RGBX8888",
                handoff::FB_BGRX => "BGRX8888",
                _ => "bitmask",
            }
        ),
        None => println!("uefi: no GOP frame buffer"),
    }
    let d = i.boot_disk;
    if d.valid != 0 {
        if d.signature_type == 2 {
            println!("uefi: booted from partition {} (GPT {}) at sector {}", d.partition_number, guid_text(&d.signature), d.start_lba);
        } else {
            println!("uefi: booted from partition {} (MBR) at sector {}", d.partition_number, d.start_lba);
        }
    }
    log_smbios();
}

fn log_smbios() {
    if let Some(m) = super::smbios::info() {
        println!(
            "smbios {}.{}: {} {} (version \"{}\", serial \"{}\"), BIOS {} {}",
            m.major,
            m.minor,
            m.sys_vendor.as_str(),
            m.product_name.as_str(),
            m.product_version.as_str(),
            m.product_serial.as_str(),
            m.bios_vendor.as_str(),
            m.bios_version.as_str()
        );
    }
}

/// First thing the kernel does with the hand-off block: find the frame buffer for the boot
/// progress squares, before any check that could panic.  Reads only the fields it needs.
///
/// # Safety
/// `pa` is the loader's hand-off block, mapped through the loader's direct map.
pub unsafe fn early_fb(pa: u64) {
    if pa == 0 || pa % 8 != 0 {
        return;
    }
    // Safety: see above; plain data.
    let h: Handoff = unsafe { (phys_to_virt(pa) as *const Handoff).read() };
    if h.magic == handoff::MAGIC && h.fb.base != 0 {
        let cl = &h.cmdline[..(h.cmdline_len as usize).min(handoff::CMDLINE_MAX)];
        super::earlyfb::set_quiet(cl.windows(15).any(|w| w == b"pomelo.splash=1"));
        super::earlyfb::set(h.fb.base, h.fb.stride_px, h.fb.width, h.fb.height);
        super::earlyfb::mark(0);
    }
}
