// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! PCI bus enumeration and configuration access: ECAM (MMCONFIG, `pci/ecam.rs`) when the ACPI
//! MCFG validates, configuration mechanism #1 (I/O ports 0xCF8/0xCFC) otherwise and for the
//! first scan.  Capability decoding is in `pci/caps.rs`, MSI/MSI-X in `pci/msi.rs`.
//!
//! Just enough for drivers to find their device, learn where its registers
//! live (BARs, capability list) and switch on decoding and bus mastering.
//! Resource assignment is left to the firmware: a BAR the firmware did not
//! program is reported as absent rather than being assigned here.

// Parts of this API exist for drivers that are not written yet.
#![allow(dead_code)]

use crate::arch::cpu;
use crate::arch::pvh::MemRegion;
use crate::sync::Spinlock;
use alloc::vec::Vec;
use core::arch::asm;
use core::sync::atomic::{AtomicBool, Ordering};

pub mod aer;
pub mod caps;
pub mod ecam;
pub mod hotplug;
pub mod msi;
pub mod poll;
/// `pci::msix::enable(dev, n)`: MSI-X flavour of [`msi`].
pub mod msix {
    pub use super::msi::enable_msix as enable;
}

/// Kernel command line switches (`pci=noecam`, `pci.nomsi`, `pci.verbose=1`, `pci.hotplug=off`,
/// `pcie_aspm=off`).
pub static NO_ECAM: AtomicBool = AtomicBool::new(false);
/// pci=fullscan: probe all 256 buses of segment 0 instead of following the bridges.
static FULL_SCAN: AtomicBool = AtomicBool::new(false);
pub static NO_MSI: AtomicBool = AtomicBool::new(false);
pub static VERBOSE: AtomicBool = AtomicBool::new(false);
pub static NO_HOTPLUG: AtomicBool = AtomicBool::new(false);
pub static ASPM_OFF: AtomicBool = AtomicBool::new(false);
pub static NO_AER: AtomicBool = AtomicBool::new(false);

/// The firmware memory map, kept for the ECAM sanity check.
static REGIONS: Spinlock<Vec<MemRegion>> = Spinlock::new(Vec::new());

/// Does `[pa, pa + len)` overlap RAM in the firmware memory map?  (A BAR must never be mapped over RAM.)
pub fn overlaps_ram(pa: u64, len: u64) -> bool {
    let end = pa.saturating_add(len);
    REGIONS.lock().iter().any(|r| r.kind == crate::arch::pvh::E820_RAM && r.start < end && r.start.saturating_add(r.len) > pa)
}

/// Parse the PCI options of the kernel command line (before `drivers::init`).
pub fn boot_args(cmdline: &str, regions: &[MemRegion]) {
    *REGIONS.lock() = regions.to_vec();
    for word in cmdline.split_ascii_whitespace() {
        match word {
            "pci.nomsi" => NO_MSI.store(true, Ordering::Relaxed),
            "pci.verbose=1" | "pci.verbose" => VERBOSE.store(true, Ordering::Relaxed),
            "pci.hotplug=off" => NO_HOTPLUG.store(true, Ordering::Relaxed),
            "pci.aer=off" => NO_AER.store(true, Ordering::Relaxed),
            "pcie_aspm=off" => ASPM_OFF.store(true, Ordering::Relaxed),
            "nommconf" => NO_ECAM.store(true, Ordering::Relaxed),
            w => {
                if let Some(list) = w.strip_prefix("pci=") {
                    for opt in list.split(',') {
                        match opt {
                            "noecam" | "nommconf" => NO_ECAM.store(true, Ordering::Relaxed),
                            "nomsi" => NO_MSI.store(true, Ordering::Relaxed),
                            "fullscan" => FULL_SCAN.store(true, Ordering::Relaxed),
                            _ => {}
                        }
                    }
                }
            }
        }
    }
}

const CONFIG_ADDRESS: u16 = 0xcf8;
const CONFIG_DATA: u16 = 0xcfc;

pub const CFG_VENDOR: u8 = 0x00;
pub const CFG_DEVICE: u8 = 0x02;
pub const CFG_COMMAND: u8 = 0x04;
pub const CFG_STATUS: u8 = 0x06;
pub const CFG_REVISION: u8 = 0x08;
pub const CFG_HEADER_TYPE: u8 = 0x0e;
pub const CFG_BAR0: u8 = 0x10;
pub const CFG_SUBSYSTEM_ID: u8 = 0x2e;
pub const CFG_CAP_PTR: u8 = 0x34;

pub const CMD_IO: u16 = 1 << 0;
pub const CMD_MEMORY: u16 = 1 << 1;
pub const CMD_BUS_MASTER: u16 = 1 << 2;
/// Masks the legacy INTx line (drivers here poll).
pub const CMD_INTX_DISABLE: u16 = 1 << 10;

const STATUS_CAP_LIST: u16 = 1 << 4;

/// Capability ID of vendor-specific capabilities (used by virtio).
pub const CAP_VENDOR: u8 = 0x09;

/// `inl` lives here because `arch::cpu` only has the output half.
///
/// # Safety
/// Port I/O has device-specific side effects; the caller must own the port.
#[inline]
unsafe fn inl(port: u16) -> u32 {
    let v: u32;
    unsafe { asm!("in eax, dx", in("dx") port, out("eax") v, options(nomem, nostack, preserves_flags)) }
    v
}

/// One PCI function.
#[derive(Clone, Copy, Debug)]
pub struct Device {
    /// PCI segment (domain); 0 on every machine without multiple host-bridge groups.
    pub seg: u16,
    pub bus: u8,
    pub dev: u8,
    pub func: u8,
    pub vendor: u16,
    pub device: u16,
    pub class: u8,
    pub subclass: u8,
    pub prog_if: u8,
    pub revision: u8,
    /// Header type without the multi-function bit (0 = device, 1 = bridge).
    pub header_type: u8,
}

/// A decoded base address register.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bar {
    /// Memory-mapped registers at physical address `addr`.
    Memory { addr: u64, size: u64, prefetchable: bool },
    /// I/O ports.
    Io { port: u32, size: u32 },
}

fn address(bus: u8, dev: u8, func: u8, offset: u8) -> u32 {
    0x8000_0000 | (bus as u32) << 16 | ((dev & 31) as u32) << 11 | ((func & 7) as u32) << 8 | (offset & 0xfc) as u32
}

/// 0xCF8/0xCFC are an address/data pair: two CPUs must not interleave.
static PORT_LOCK: Spinlock<()> = Spinlock::new(());

fn read32(bus: u8, dev: u8, func: u8, offset: u8) -> u32 {
    let _g = PORT_LOCK.lock();
    // Safety: 0xCF8/0xCFC are the PCI configuration ports; reading
    // configuration space has no side effects.  The lock keeps the pair together.
    unsafe {
        cpu::outl(CONFIG_ADDRESS, address(bus, dev, func, offset));
        inl(CONFIG_DATA)
    }
}

fn write32(bus: u8, dev: u8, func: u8, offset: u8, value: u32) {
    let _g = PORT_LOCK.lock();
    // Safety: as for `read32`; callers only write registers defined by the
    // PCI specification (command, BARs during sizing).
    unsafe {
        cpu::outl(CONFIG_ADDRESS, address(bus, dev, func, offset));
        cpu::outl(CONFIG_DATA, value);
    }
}

/// Sized write through the ports: the data port accepts byte and word accesses, which avoids a
/// read-modify-write that would write back write-1-to-clear status bits.
fn write_sized(bus: u8, dev: u8, func: u8, offset: u8, bits: u8, value: u32) {
    let _g = PORT_LOCK.lock();
    // Safety: as for `write32`.
    unsafe {
        cpu::outl(CONFIG_ADDRESS, address(bus, dev, func, offset));
        let port = CONFIG_DATA + (offset & 3) as u16;
        match bits {
            8 => cpu::outb(port, value as u8),
            16 => cpu::outw(port, value as u16),
            _ => cpu::outl(CONFIG_DATA, value),
        }
    }
}

fn ones(bits: u8) -> u32 {
    if bits >= 32 { u32::MAX } else { (1u32 << bits) - 1 }
}

/// Read `bits` (8/16/32) at `off` (naturally aligned) of any function.  Unreachable or malformed
/// accesses read as all ones, like an absent device.  Extended offsets (>= 256) need ECAM.
pub fn cfg_read(seg: u16, bus: u8, dev: u8, func: u8, off: u16, bits: u8) -> u32 {
    let n = bits as u16 / 8;
    if !matches!(bits, 8 | 16 | 32) || off % n != 0 || off as u32 + n as u32 > 4096 || dev > 31 || func > 7 {
        return ones(bits);
    }
    if ecam::covers(seg, bus) {
        if let Some(v) = ecam::read(seg, bus, dev, func, off, bits) {
            if v == ones(bits) && seg == 0 && off < 256 {
                // The chipset may not decode ECAM for this bus (hot-added bridge, quirk): ask the ports.
                let p = port_read(bus, dev, func, off, bits);
                if p != v {
                    ecam::FALLBACKS.fetch_add(1, Ordering::Relaxed);
                    return p;
                }
            }
            return v;
        }
    }
    if seg == 0 && off < 256 {
        return port_read(bus, dev, func, off, bits);
    }
    ones(bits)
}

fn port_read(bus: u8, dev: u8, func: u8, off: u16, bits: u8) -> u32 {
    let w = read32(bus, dev, func, (off & 0xfc) as u8);
    match bits {
        8 => (w >> ((off & 3) * 8)) & 0xff,
        16 => (w >> ((off & 2) * 8)) & 0xffff,
        _ => w,
    }
}

/// Write counterpart of [`cfg_read`]; `false` if the access cannot be made.
pub fn cfg_write(seg: u16, bus: u8, dev: u8, func: u8, off: u16, bits: u8, val: u32) -> bool {
    let n = bits as u16 / 8;
    if !matches!(bits, 8 | 16 | 32) || off % n != 0 || off as u32 + n as u32 > 4096 || dev > 31 || func > 7 {
        return false;
    }
    if ecam::covers(seg, bus) && ecam::write(seg, bus, dev, func, off, bits, val) {
        return true;
    }
    if seg == 0 && off < 256 {
        if bits == 32 {
            write32(bus, dev, func, off as u8, val);
        } else {
            write_sized(bus, dev, func, off as u8, bits, val);
        }
        return true;
    }
    false
}

impl Device {
    pub fn read32(&self, offset: u8) -> u32 {
        cfg_read(self.seg, self.bus, self.dev, self.func, (offset & 0xfc) as u16, 32)
    }

    pub fn read16(&self, offset: u8) -> u16 {
        (self.read32(offset) >> ((offset & 2) * 8)) as u16
    }

    pub fn read8(&self, offset: u8) -> u8 {
        (self.read32(offset) >> ((offset & 3) * 8)) as u8
    }

    /// Write configuration space.  Public so that `devhost` can apply its own
    /// whitelist on top; every other caller is a kernel driver.
    pub fn write32(&self, offset: u8, value: u32) {
        cfg_write(self.seg, self.bus, self.dev, self.func, (offset & 0xfc) as u16, 32, value);
    }

    /// Extended-offset accessors (0..4096); all ones where the space is not reachable.
    pub fn cfg_read32(&self, off: u16) -> u32 {
        cfg_read(self.seg, self.bus, self.dev, self.func, off & !3, 32)
    }
    pub fn cfg_read16(&self, off: u16) -> u16 {
        cfg_read(self.seg, self.bus, self.dev, self.func, off & !1, 16) as u16
    }
    pub fn cfg_read8(&self, off: u16) -> u8 {
        cfg_read(self.seg, self.bus, self.dev, self.func, off, 8) as u8
    }
    pub fn cfg_write32(&self, off: u16, v: u32) -> bool {
        cfg_write(self.seg, self.bus, self.dev, self.func, off & !3, 32, v)
    }
    /// Sized writes do not touch the neighbouring bytes (status registers are write-1-to-clear).
    pub fn cfg_write16(&self, off: u16, v: u16) -> bool {
        cfg_write(self.seg, self.bus, self.dev, self.func, off & !1, 16, v as u32)
    }
    pub fn cfg_write8(&self, off: u16, v: u8) -> bool {
        cfg_write(self.seg, self.bus, self.dev, self.func, off, 8, v as u32)
    }

    /// Capability pointers and decoded capabilities (see `caps.rs`).
    pub fn find_cap(&self, id: u8) -> Option<u8> {
        caps::find_cap(self, id)
    }
    pub fn find_ext_cap(&self, id: u16) -> Option<u16> {
        caps::find_ext_cap(self, id)
    }
    pub fn pcie(&self) -> Option<caps::Pcie> {
        caps::pcie(self)
    }

    /// Set and clear bits in the command register.
    pub fn set_command(&self, set: u16, clear: u16) {
        let cmd = (self.read16(CFG_COMMAND) | set) & !clear;
        // The upper half of this dword is the status register, whose bits are
        // cleared by writing one: write zeros there to leave it alone.
        self.write32(CFG_COMMAND, cmd as u32);
    }

    /// Enable register decoding (memory and/or I/O) and bus mastering (DMA),
    /// and mask the INTx line since nothing here handles device interrupts.
    pub fn enable(&self, memory: bool, io: bool, bus_master: bool) {
        claim(self);
        let mut set = CMD_INTX_DISABLE;
        if memory {
            set |= CMD_MEMORY;
        }
        if io {
            set |= CMD_IO;
        }
        if bus_master {
            set |= CMD_BUS_MASTER;
            // A device may only do DMA once a driver has taken charge of it.
            super::iommu::attach(self);
        }
        self.set_command(set, 0);
    }

    /// Decode BAR `index` (0..=5).  `None` if the BAR is not implemented, was
    /// left unassigned by the firmware, or is the upper half of a 64-bit BAR.
    pub fn bar(&self, index: u8) -> Option<Bar> {
        let count = match self.header_type {
            0 => 6,
            1 => 2,
            _ => 0,
        };
        if index >= count {
            return None;
        }
        // The upper half of a 64-bit BAR is not a BAR of its own.  Whether a
        // register is an upper half depends on everything before it.
        let mut i = 0;
        while i < index {
            let v = self.read32(CFG_BAR0 + i * 4);
            let wide = v & 1 == 0 && (v >> 1) & 3 == 2;
            if wide && i + 1 == index {
                return None;
            }
            i += if wide { 2 } else { 1 };
        }
        let offset = CFG_BAR0 + index * 4;
        let low = self.read32(offset);
        let is_io = low & 1 != 0;
        let is_64 = !is_io && (low >> 1) & 3 == 2;
        if is_64 && index + 1 >= count {
            return None; // malformed: no room for the upper half
        }
        let high = if is_64 { self.read32(offset + 4) } else { 0 };

        // Size the BAR: write all ones, read back the mask, restore.  Decoding
        // is switched off meanwhile so the device never responds at the
        // temporary address.
        let command = self.read16(CFG_COMMAND);
        self.set_command(0, CMD_IO | CMD_MEMORY);
        self.write32(offset, 0xffff_ffff);
        let mask_low = self.read32(offset);
        self.write32(offset, low);
        let mask_high = if is_64 {
            self.write32(offset + 4, 0xffff_ffff);
            let m = self.read32(offset + 4);
            self.write32(offset + 4, high);
            m
        } else {
            0xffff_ffff
        };
        self.set_command(command & (CMD_IO | CMD_MEMORY), 0);

        if is_io {
            let mask = mask_low & !3;
            let port = low & !3;
            if mask == 0 || port == 0 {
                return None;
            }
            // I/O BARs may implement only the low 16 bits.
            let size = (!mask).wrapping_add(1) & 0xffff;
            Some(Bar::Io { port: port & 0xffff, size })
        } else {
            let mask = (mask_high as u64) << 32 | (mask_low & !0xf) as u64;
            let addr = (high as u64) << 32 | (low & !0xf) as u64;
            if mask == 0 || addr == 0 {
                return None;
            }
            let size = (!mask).wrapping_add(1);
            // A valid BAR is a power of two in size and naturally aligned.
            if !size.is_power_of_two() || addr & (size - 1) != 0 || addr.checked_add(size).is_none() {
                return None;
            }
            Some(Bar::Memory { addr, size, prefetchable: low & 8 != 0 })
        }
    }

    /// The capability list as `(capability id, configuration-space offset)`.
    ///
    /// The list is a linked structure provided by the device, so the walk is
    /// capped: a loop or a pointer into the standard header ends it.
    pub fn capabilities(&self) -> Capabilities {
        let has_list = self.read16(CFG_STATUS) & STATUS_CAP_LIST != 0;
        let next = if has_list { self.read8(CFG_CAP_PTR) & 0xfc } else { 0 };
        Capabilities { dev: *self, next, budget: 48 }
    }
}

impl caps::Cfg for Device {
    fn read32(&self, off: u16) -> u32 {
        self.cfg_read32(off)
    }
}

pub struct Capabilities {
    dev: Device,
    next: u8,
    budget: u8,
}

impl Iterator for Capabilities {
    type Item = (u8, u8);

    fn next(&mut self) -> Option<(u8, u8)> {
        if self.next < 0x40 || self.budget == 0 {
            return None;
        }
        self.budget -= 1;
        let offset = self.next;
        let id = self.dev.read8(offset);
        // `offset` is a multiple of 4 and at most 0xfc, so `offset + 1` fits.
        self.next = self.dev.read8(offset + 1) & 0xfc;
        Some((id, offset))
    }
}

/// Functions an in-kernel driver has taken over (it enabled them).  A user-space
/// driver host may only bind functions that are not in here.
static CLAIMED: Spinlock<Vec<(u8, u8, u8)>> = Spinlock::new(Vec::new());

fn claim(d: &Device) {
    let mut c = CLAIMED.lock();
    if !c.contains(&(d.bus, d.dev, d.func)) {
        c.push((d.bus, d.dev, d.func));
    }
}

/// Has an in-kernel driver enabled this function?
pub fn is_claimed(bus: u8, dev: u8, func: u8) -> bool {
    CLAIMED.lock().contains(&(bus, dev, func))
}

/// Devices found by [`scan`].
static DEVICES: Spinlock<Vec<Device>> = Spinlock::new(Vec::new());

pub(crate) fn probe(seg: u16, bus: u8, dev: u8, func: u8) -> Option<(Device, bool)> {
    let id = cfg_read(seg, bus, dev, func, CFG_VENDOR as u16, 32);
    let vendor = id as u16;
    if vendor == 0xffff || vendor == 0 {
        return None;
    }
    let class = cfg_read(seg, bus, dev, func, CFG_REVISION as u16, 32);
    let header = (cfg_read(seg, bus, dev, func, 0x0c, 32) >> 16) as u8;
    let device = Device {
        seg,
        bus,
        dev,
        func,
        vendor,
        device: (id >> 16) as u16,
        class: (class >> 24) as u8,
        subclass: (class >> 16) as u8,
        prog_if: (class >> 8) as u8,
        revision: class as u8,
        header_type: header & 0x7f,
    };
    Some((device, header & 0x80 != 0))
}

/// All functions of one bus on segment 0 (functions 1..7 only on multi-function devices).
fn scan_bus_flat(found: &mut Vec<Device>, bus: u8) {
    for dev in 0..32u8 {
        let Some((device, multi)) = probe(0, bus, dev, 0) else { continue };
        found.push(device);
        if multi {
            for func in 1..8u8 {
                if let Some((device, _)) = probe(0, bus, dev, func) {
                    found.push(device);
                }
            }
        }
    }
}

/// Enumerate all buses.  Segment 0 is scanned by brute force through the legacy ports (256 buses
/// x 32 devices; functions 1..7 only on multi-function devices): slower than following bridges
/// but needs no knowledge of the topology.  Then the MCFG is validated and, for other segments
/// (which only ECAM can reach), the bridges are followed.  Returns the number of functions found.
pub fn scan() -> usize {
    let mut found = Vec::new();
    // Following the bridges from the root buses needs ~dozens of probes; the brute force over all 256 buses is
    // 8192 probes, and under a hypervisor every one is two port accesses that exit (136 ms of boot time in QEMU).
    // pci=fullscan restores the brute force (a root bus that no bridge leads to and no MCFG entry starts at).
    if FULL_SCAN.load(Ordering::Relaxed) {
        for bus in 0..=255u8 {
            scan_bus_flat(&mut found, bus);
        }
    } else {
        let mut roots = alloc::vec![0u8];
        if let Some(info) = crate::arch::acpi::info() {
            for e in &info.ecam[..info.nr_ecam] {
                if e.segment == 0 && !roots.contains(&e.start_bus) {
                    roots.push(e.start_bus);
                }
            }
        }
        let mut visited = [false; 256];
        let mut stack = roots;
        while let Some(bus) = stack.pop() {
            if visited[bus as usize] {
                continue;
            }
            visited[bus as usize] = true;
            let before = found.len();
            scan_bus_flat(&mut found, bus);
            for d in &found[before..] {
                if d.header_type == 1 || d.header_type == 2 {
                    let sec = d.cfg_read8(0x19);
                    if sec != 0 && !visited[sec as usize] {
                        stack.push(sec);
                    }
                }
            }
        }
        // Same order as the brute force: by bus, device, function.
        found.sort_by_key(|d| (d.bus, d.dev, d.func));
    }
    let seg0 = found.len();
    if NO_ECAM.load(Ordering::Relaxed) {
        println!("pci: ECAM disabled (pci=noecam)");
    } else if let Some(info) = crate::arch::acpi::info() {
        if info.nr_ecam > 0 {
            let known: Vec<(u8, u8, u8, u32)> =
                found.iter().map(|d| (d.bus, d.dev, d.func, (d.device as u32) << 16 | d.vendor as u32)).collect();
            let regions = REGIONS.lock().clone();
            ecam::init(&info.ecam[..info.nr_ecam], &regions, &known);
        } else {
            println!("pci: no MCFG table: legacy configuration ports only (no extended config space)");
        }
    }
    // Other segments (only ECAM reaches them): follow the bridges down from each window's first bus.
    let windows: Vec<crate::arch::acpi::EcamRange> = ecam::ranges().filter(|r| r.segment != 0).collect();
    for r in windows {
        let mut stack = alloc::vec![r.start_bus];
        let mut visited = [false; 256];
        while let Some(bus) = stack.pop() {
            if visited[bus as usize] || bus < r.start_bus || bus > r.end_bus {
                continue;
            }
            visited[bus as usize] = true;
            for dev in 0..32u8 {
                let Some((d0, multi)) = probe(r.segment, bus, dev, 0) else { continue };
                let funcs = if multi { 8 } else { 1 };
                for func in 0..funcs {
                    let probed = if func == 0 { Some((d0, multi)) } else { probe(r.segment, bus, dev, func) };
                    let Some((d, _)) = probed else { continue };
                    if d.header_type == 1 {
                        stack.push(d.cfg_read8(0x19));
                    }
                    found.push(d);
                }
            }
        }
    }
    let count = found.len();
    if count > seg0 {
        println!("pci: {} function(s) in other segments (not visible to drivers or /sys)", count - seg0);
    }
    *DEVICES.lock() = found;
    poll::aer_rescan();
    hotplug::init();
    count
}

/// Boot summary: counts, and with `pci.verbose=1` one line per function with a decoded summary.
pub fn log_summary() {
    let all = DEVICES.lock().clone();
    let (mut pcie_n, mut msi_n, mut msix_n, mut ext_n) = (0, 0, 0, 0);
    for d in &all {
        pcie_n += d.pcie().is_some() as usize;
        msi_n += caps::msi(d).is_some() as usize;
        msix_n += caps::msix(d).is_some() as usize;
        ext_n += caps::ext_caps(d).next().is_some() as usize;
        if VERBOSE.load(Ordering::Relaxed) {
            let mut line = alloc::string::String::new();
            let _ = caps::summary(d, &mut line);
            println!(
                "pci {:04x}:{:02x}:{:02x}.{} [{:04x}:{:04x}] class {:02x}{:02x}{:02x} rev {:02x}: {}",
                d.seg, d.bus, d.dev, d.func, d.vendor, d.device, d.class, d.subclass, d.prog_if, d.revision, line
            );
        } else if all.len() <= 64 {
            // Always a compact inventory: a boot log from a machine we cannot look at (VirtualBox) must say what hardware it saw.
            println!("pci {:02x}:{:02x}.{} [{:04x}:{:04x}] class {:02x}{:02x}{:02x}", d.bus, d.dev, d.func, d.vendor, d.device, d.class, d.subclass, d.prog_if);
        }
    }
    println!(
        "pci: {} functions, {} PCIe, {} MSI, {} MSI-X, {} with extended capabilities; config space {}{}",
        all.len(),
        pcie_n,
        msi_n,
        msix_n,
        ext_n,
        if ecam::active() { "4096 bytes (ECAM)" } else { "256 bytes (ports)" },
        if VERBOSE.load(Ordering::Relaxed) { "" } else { " (pci.verbose=1 for details)" }
    );
}

/// Functions set aside for user-space driver hosts (`devhost.reserve=bb:dd.f[,...]` on the
/// kernel command line): in-kernel drivers never see them in [`devices`] / [`find`].
static RESERVED: Spinlock<Vec<(u8, u8, u8)>> = Spinlock::new(Vec::new());

pub fn reserve(bus: u8, dev: u8, func: u8) {
    RESERVED.lock().push((bus, dev, func));
}

fn reserved(d: &Device) -> bool {
    RESERVED.lock().contains(&(d.bus, d.dev, d.func))
}

/// Snapshot of the devices found by the last [`scan`] (without reserved ones).
pub fn devices() -> Vec<Device> {
    let only = PROBE_ONLY.lock().clone();
    DEVICES.lock().iter().filter(|d| d.seg == 0 && !reserved(d) && visible(&only, d)).copied().collect()
}

/// While a late probe runs (`drivers::probe_new_devices`), drivers must only see the new functions:
/// their `init` functions scan `devices()` and would otherwise start every device a second time.
static PROBE_ONLY: Spinlock<Option<Vec<(u8, u8, u8)>>> = Spinlock::new(None);

fn visible(only: &Option<Vec<(u8, u8, u8)>>, d: &Device) -> bool {
    only.as_ref().is_none_or(|v| v.contains(&(d.bus, d.dev, d.func)))
}

pub fn set_probe_filter(only: Option<Vec<(u8, u8, u8)>>) {
    *PROBE_ONLY.lock() = only;
}

/// Hot-plug: a function appeared / vanished.
pub fn add_device(d: Device) {
    let mut list = DEVICES.lock();
    if !list.iter().any(|x| (x.seg, x.bus, x.dev, x.func) == (d.seg, d.bus, d.dev, d.func)) {
        list.push(d);
    }
}

pub fn remove_device(d: &Device) {
    DEVICES.lock().retain(|x| (x.seg, x.bus, x.dev, x.func) != (d.seg, d.bus, d.dev, d.func));
    CLAIMED.lock().retain(|c| *c != (d.bus, d.dev, d.func));
}

/// Every function of every segment (diagnostics, AER, hot-plug).
pub fn devices_all() -> Vec<Device> {
    DEVICES.lock().clone()
}

/// First device matching `pred` (reserved functions are invisible).
pub fn find(pred: impl Fn(&Device) -> bool) -> Option<Device> {
    let only = PROBE_ONLY.lock().clone();
    DEVICES.lock().iter().filter(|d| d.seg == 0 && !reserved(d) && visible(&only, d)).find(|d| pred(d)).copied()
}

/// A function by its address, reserved or not (for the driver-host interface).
pub fn lookup(bus: u8, dev: u8, func: u8) -> Option<Device> {
    DEVICES.lock().iter().find(|d| d.seg == 0 && (d.bus, d.dev, d.func) == (bus, dev, func)).copied()
}

/// First device with the given vendor and device id.
pub fn find_id(vendor: u16, device: u16) -> Option<Device> {
    find(|d| d.vendor == vendor && d.device == device)
}

/// Drop the device list (shutdown: the kernel heap must end up empty).
pub fn forget() {
    *DEVICES.lock() = Vec::new();
    ecam::forget();
    msi::forget();
    poll::forget();
    hotplug::forget();
    *REGIONS.lock() = Vec::new();
    *CLAIMED.lock() = Vec::new();
    *RESERVED.lock() = Vec::new();
}

/// Configuration-space access for ACPI operation regions (segment 0; extended offsets with ECAM).
pub fn config_read(bus: u8, dev: u8, func: u8, off: u16, bits: u8) -> Option<u64> {
    if off >= 4096 || dev > 31 || func > 7 || !matches!(bits, 8 | 16 | 32) || off % (bits as u16 / 8) != 0 {
        return None;
    }
    if off >= 256 && !ecam::covers(0, bus) {
        return None;
    }
    Some(cfg_read(0, bus, dev, func, off, bits) as u64)
}

pub fn config_write(bus: u8, dev: u8, func: u8, off: u16, bits: u8, val: u64) -> bool {
    if off >= 4096 || dev > 31 || func > 7 || bits > 32 {
        return false;
    }
    cfg_write(0, bus, dev, func, off, bits, val as u32)
}

/// Modify the PCIe Link Control register with a sized 16-bit write (Link Status next to it has
/// write-1-to-clear bits).  Returns `(before, after)`, `None` for a function without PCIe capability.
pub fn pcie_link_ctl_modify(dev: &Device, clear: u16, set: u16) -> Option<(u16, u16)> {
    let p = dev.pcie()?;
    if !p.has_link {
        return None;
    }
    let off = p.off as u16 + 0x10;
    let before = dev.cfg_read16(off);
    let after = (before & !clear) | set;
    if after != before {
        dev.cfg_write16(off, after);
    }
    Some((before, dev.cfg_read16(off)))
}

/// Switch ASPM (L0s and L1) off for a device that misbehaves with it.  Policy `pcie_aspm=default`
/// leaves the firmware's setting alone; drivers with known problems call this.  Quirk hook:
/// [`aspm_quirk`] lists devices to switch off without driver help.
pub fn pcie_aspm_disable(dev: &Device) -> Option<(u16, u16)> {
    pcie_link_ctl_modify(dev, 0x0003, 0)
}

/// Known-bad devices (`vendor, device`) whose ASPM is turned off at boot even for `pcie_aspm=default`.
const ASPM_QUIRKS: &[(u16, u16)] = &[
    (0x10ec, 0x8168), // Realtek RTL8111/8168: L1 breaks link-up on several boards (driver also handles it)
    (0x10ec, 0x8136),
];

pub fn aspm_quirk(dev: &Device) -> bool {
    ASPM_QUIRKS.contains(&(dev.vendor, dev.device))
}

/// Boot-time ASPM policy: `pcie_aspm=off` clears it everywhere, quirk devices always.
pub fn apply_aspm_policy() {
    let off = ASPM_OFF.load(Ordering::Relaxed);
    for d in devices_all() {
        if off || aspm_quirk(&d) {
            if let Some((before, after)) = pcie_aspm_disable(&d) {
                if before != after {
                    println!("pci {:02x}:{:02x}.{}: ASPM {:#x} -> {:#x}", d.bus, d.dev, d.func, before & 3, after & 3);
                }
            }
        }
    }
}
