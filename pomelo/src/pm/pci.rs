// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! PCI configuration space (and MSI-X table) save and restore for system sleep.  The chipset forgets bridge
//! windows, BARs, the command register and every device's MSI state in S3; the first 256 bytes of each function
//! are kept and written back, bridges first so that the buses behind them can be reached again.

use crate::drivers::pci::{self, Bar, Device};
use crate::sync::Spinlock;
use alloc::vec::Vec;

// Configuration space is read and written through the 0xCF8/0xCFC ports, never through ECAM: the chipset's
// ECAM window (PCIEXBAR of the host bridge) is one of the things that is lost in S3, and until it is restored
// ECAM reads return zeros instead of all ones.

fn port_addr(d: &Device, off: u16) -> u32 {
    0x8000_0000 | (d.bus as u32) << 16 | ((d.dev & 31) as u32) << 11 | ((d.func & 7) as u32) << 8 | (off & 0xfc) as u32
}

fn port_in(d: &Device, off: u16) -> u32 {
    let v: u32;
    // Safety: the PCI configuration mechanism #1 ports; the machine is single-threaded while it sleeps.
    unsafe {
        crate::arch::cpu::outl(0xcf8, port_addr(d, off));
        core::arch::asm!("in eax, dx", in("dx") 0xcfcu16, out("eax") v, options(nomem, nostack, preserves_flags));
    }
    v
}

fn port_out(d: &Device, off: u16, v: u32) {
    unsafe {
        crate::arch::cpu::outl(0xcf8, port_addr(d, off));
        crate::arch::cpu::outl(0xcfc, v);
    }
}

fn port_out16(d: &Device, off: u16, v: u16) {
    unsafe {
        crate::arch::cpu::outl(0xcf8, port_addr(d, off));
        crate::arch::cpu::outw(0xcfc + (off & 2), v);
    }
}

struct Saved {
    dev: Device,
    cfg: [u32; 64],
    msix: Vec<u32>,
}

static SAVED: Spinlock<Vec<Saved>> = Spinlock::new(Vec::new());

fn msix_table(d: &Device, cap: u8) -> Option<(u64, usize)> {
    let ctl = d.cfg_read16(cap as u16 + 2);
    let n = (ctl & 0x7ff) as usize + 1;
    let t = d.cfg_read32(cap as u16 + 4);
    let (bir, off) = ((t & 7) as u8, (t & !7) as u64);
    match d.bar(bir)? {
        Bar::Memory { addr, size, .. } if off + n as u64 * 16 <= size => Some((addr + off, n)),
        _ => None,
    }
}

fn with_table(pa: u64, n: usize, f: impl FnOnce(*mut u32)) {
    let page = pa & !0xfff;
    let len = (pa & 0xfff) + n as u64 * 16;
    // Safety: the table lies inside a memory BAR of the device (checked by `msix_table`).
    if let Some(va) = unsafe { crate::mm::paging::ioremap(page, len.div_ceil(4096) * 4096) } {
        f((va + (pa & 0xfff)) as *mut u32);
    }
}

pub fn save() {
    let mut v = SAVED.lock();
    v.clear();
    for d in pci::devices_all().into_iter().filter(|d| d.seg == 0) {
        let mut cfg = [0u32; 64];
        for (i, w) in cfg.iter_mut().enumerate() {
            *w = port_in(&d, i as u16 * 4);
        }
        let mut msix = Vec::new();
        if let Some(cap) = d.find_cap(0x11) {
            if let Some((pa, n)) = msix_table(&d, cap) {
                with_table(pa, n, |p| {
                    for i in 0..n * 4 {
                        // Safety: inside the mapped table.
                        msix.push(unsafe { p.add(i).read_volatile() });
                    }
                });
            }
        }
        v.push(Saved { dev: d, cfg, msix });
    }
    // Bridges first, then by bus: the order the restore walks.
    v.sort_by_key(|s| (s.dev.header_type != 1, s.dev.bus, s.dev.dev, s.dev.func));
}

pub fn restore() {
    let v = SAVED.lock();
    let mut changed = 0;
    for s in v.iter() {
        let d = &s.dev;
        if port_in(d, 0) as u16 == 0xffff {
            continue;
        }
        if port_in(d, 0x10) != s.cfg[4] || port_in(d, 4) as u16 != (s.cfg[1] & 0xffff) as u16 {
            changed += 1;
        }
        // Everything but the identity, the command/status pair and the cache line word, which come last.
        for i in 4..64 {
            // Offsets 0x34 (capability pointer) and 0x3c/0x3d are fine to rewrite; read-only bits ignore the write.
            port_out(d, i as u16 * 4, s.cfg[i]);
        }
        port_out(d, 0x0c, s.cfg[3]);
        port_out16(d, 4, (s.cfg[1] & 0xffff) as u16);
        if port_in(d, 4) as u16 != (s.cfg[1] & 0xffff) as u16 || port_in(d, 0x10) != s.cfg[4] {
            println!("pm: pci {:02x}:{:02x}.{}: restore did not stick (command {:#x} want {:#x})", d.bus, d.dev, d.func, port_in(d, 4) & 0xffff, s.cfg[1] & 0xffff);
        }
    }
    // MSI-X tables live in BARs: reachable only once every function's BARs and command register are back.
    for s in v.iter() {
        let d = &s.dev;
        if !s.msix.is_empty() {
            if let Some(cap) = d.find_cap(0x11) {
                if let Some((pa, n)) = msix_table(d, cap) {
                    let words = &s.msix;
                    with_table(pa, n, |p| {
                        for (i, w) in words.iter().enumerate().take(n * 4) {
                            // Safety: inside the mapped table.
                            unsafe { p.add(i).write_volatile(*w) };
                        }
                    });
                }
            }
        }
    }
    println!("pm: PCI configuration of {} function(s) restored ({} had lost BAR0 or the command register)", v.len(), changed);
}

pub fn forget() {
    *SAVED.lock() = Vec::new();
}

pub fn count() -> usize {
    SAVED.lock().len()
}
