// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Raw hardware access shared by the ACPI code: port I/O, physical memory windows, short waits.

use crate::arch::cpu;
use crate::mm::paging;
use crate::sync::Spinlock;
use alloc::collections::BTreeMap;
use core::arch::asm;
use core::sync::atomic::{AtomicU64, Ordering};

pub fn inb(port: u16) -> u8 {
    // Safety: callers pass ports they own or that the AML allow-list vetted.
    unsafe { cpu::inb(port) }
}
pub fn outb(port: u16, v: u8) {
    unsafe { cpu::outb(port, v) }
}
pub fn inw(port: u16) -> u16 {
    let v: u16;
    unsafe { asm!("in ax, dx", in("dx") port, out("ax") v, options(nomem, nostack, preserves_flags)) }
    v
}
pub fn outw(port: u16, v: u16) {
    unsafe { cpu::outw(port, v) }
}
pub fn inl(port: u16) -> u32 {
    let v: u32;
    unsafe { asm!("in eax, dx", in("dx") port, out("eax") v, options(nomem, nostack, preserves_flags)) }
    v
}
pub fn outl(port: u16, v: u32) {
    unsafe { cpu::outl(port, v) }
}

pub fn io_read(port: u16, bits: u8) -> u64 {
    match bits {
        8 => inb(port) as u64,
        16 => inw(port) as u64,
        _ => inl(port) as u64,
    }
}
pub fn io_write(port: u16, bits: u8, v: u64) {
    match bits {
        8 => outb(port, v as u8),
        16 => outw(port, v as u16),
        _ => outl(port, v as u32),
    }
}

/// Busy-wait `us` microseconds on the TSC (usable from interrupt context).
pub fn stall_us(us: u64) {
    let hz = crate::drivers::tsc_hz().max(1_000_000);
    let start = cpu::rdtsc();
    let cycles = (us as u128 * hz as u128 / 1_000_000) as u64;
    let mut guard = 0u64;
    while cpu::rdtsc().wrapping_sub(start) < cycles {
        core::hint::spin_loop();
        guard += 1;
        if guard > 2_000_000_000 {
            break; // a TSC that does not advance must not hang the machine
        }
    }
}

/// Is a hypervisor present (CPUID.1:ECX bit 31)?
pub fn hypervisor() -> bool {
    cpu::cpuid(1, 0).2 & (1 << 31) != 0
}

/// Uncached 4 KiB windows onto device/firmware memory, created on demand and kept (the
/// mappings are permanent anyway).  Bounded so hostile AML cannot exhaust address space.
static WINDOWS: Spinlock<BTreeMap<u64, u64>> = Spinlock::new(BTreeMap::new());
const MAX_WINDOWS: usize = 512;
static MAPPED: AtomicU64 = AtomicU64::new(0);

pub fn window(pa: u64) -> Option<u64> {
    let page = pa & !0xfff;
    let mut w = WINDOWS.lock();
    if let Some(&va) = w.get(&page) {
        return Some(va);
    }
    if w.len() >= MAX_WINDOWS {
        return None;
    }
    // Safety: the caller (memory region policy) established that this is not RAM.
    let va = unsafe { paging::ioremap(page, 4096) }?;
    w.insert(page, va);
    MAPPED.fetch_add(1, Ordering::Relaxed);
    Some(va)
}

pub fn mem_read(pa: u64, bits: u8) -> Option<u64> {
    let n = bits as u64 / 8;
    if pa & 0xfff > 4096 - n || pa % n != 0 {
        return None;
    }
    let va = window(pa)? + (pa & 0xfff);
    // Safety: `va` lies inside a window just created for this page; alignment checked above.
    Some(unsafe {
        match bits {
            8 => (va as *const u8).read_volatile() as u64,
            16 => (va as *const u16).read_volatile() as u64,
            32 => (va as *const u32).read_volatile() as u64,
            _ => (va as *const u64).read_volatile(),
        }
    })
}

pub fn mem_write(pa: u64, bits: u8, v: u64) -> bool {
    let n = bits as u64 / 8;
    if pa & 0xfff > 4096 - n || pa % n != 0 {
        return false;
    }
    let Some(base) = window(pa) else { return false };
    let va = base + (pa & 0xfff);
    // Safety: as in `mem_read`.
    unsafe {
        match bits {
            8 => (va as *mut u8).write_volatile(v as u8),
            16 => (va as *mut u16).write_volatile(v as u16),
            32 => (va as *mut u32).write_volatile(v as u32),
            _ => (va as *mut u64).write_volatile(v),
        }
    }
    true
}

/// Generic Address Structure of the FADT: where a register lives.
#[derive(Clone, Copy, Default, Debug)]
pub struct Gas {
    /// 0 = system memory, 1 = system I/O, 2 = PCI configuration.
    pub space: u8,
    pub addr: u64,
}

impl Gas {
    pub fn valid(&self) -> bool {
        self.addr != 0
    }
    pub fn read(&self, off: u64, bits: u8) -> Option<u64> {
        match self.space {
            1 => Some(io_read(self.addr.checked_add(off)? as u16, bits)),
            0 => mem_read(self.addr.checked_add(off)?, bits),
            _ => None,
        }
    }
    pub fn write(&self, off: u64, bits: u8, v: u64) -> bool {
        match self.space {
            1 => match self.addr.checked_add(off) {
                Some(a) => {
                    io_write(a as u16, bits, v);
                    true
                }
                None => false,
            },
            0 => mem_write(self.addr.checked_add(off).unwrap_or(0), bits, v),
            _ => false,
        }
    }
}


/// Drop the window table (the mappings themselves are permanent).
pub fn forget() {
    *WINDOWS.lock() = BTreeMap::new();
}
