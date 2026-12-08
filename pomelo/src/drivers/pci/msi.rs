// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! MSI and MSI-X for in-kernel drivers.
//!
//! ```ignore
//! let mut v = pci::msi::enable_any(&dev, 2)?;      // MSI-X if the device has it, else MSI
//! v.register(0, rx_handler, ctx)?;                  // handlers are `fn(usize)`
//! v.start();                                        // device may interrupt from here on
//! // MSI-X: route a queue to vector i by writing `i` (the table index) into the device;
//! ...
//! v.disable();                                      // (also on drop)
//! ```
//!
//! Vectors come from the kernel's dynamic vector space through `arch::apic::alloc_vector`, which
//! hands out vectors but never takes them back: a fixed pool of [`POOL`] trampolines is allocated
//! once, on first use, and recycled between devices (hot-plug).  Every message targets the boot
//! processor (fixed delivery, edge, physical destination): that is `apic::msi_message`.
//!
//! Handlers run in interrupt context with the same rules as the timer tick: keep them tiny
//! (acknowledge the device, set a flag, wake somebody).  They only ever interrupt user mode or the
//! idle `hlt`, never kernel code, so they may take the same locks as `on_tick` does.
//!
//! Interrupt remapping: neither VT-d nor AMD-Vi interrupt remapping is enabled in this kernel, so
//! messages are in compatibility format (`0xFEExxxxx`, vector in the data register) and a
//! compromised device can raise any vector.  `iommu.rs` passes the interrupt address range
//! through in DMA remapping mode.

use super::{caps, Bar, Device, CMD_INTX_DISABLE, CMD_MEMORY};
use crate::arch::apic;
use crate::sync::Spinlock;
use alloc::vec::Vec;
use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

/// Trampolines (and so vectors) set aside for kernel MSI users.
pub const POOL: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// `pci.nomsi` on the command line.
    Disabled,
    /// The function has no MSI / MSI-X capability.
    NoCapability,
    /// No local APIC (PIC-only system): there is nowhere to deliver messages.
    NoApic,
    /// Out of vectors.
    NoVectors,
    /// Count zero, too many for the device, not a power of two (MSI), or already enabled.
    BadCount,
    /// MSI-X table or PBA outside its BAR, BAR unusable (I/O, unassigned, overlapping RAM).
    BadTable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Msi,
    Msix,
}

// ---------------------------------------------------------------------------------------------
// Vector pool
// ---------------------------------------------------------------------------------------------

static VEC: [AtomicUsize; POOL] = [const { AtomicUsize::new(0) }; POOL];
static HANDLER: [AtomicUsize; POOL] = [const { AtomicUsize::new(0) }; POOL];
static CTX: [AtomicUsize; POOL] = [const { AtomicUsize::new(0) }; POOL];
static COUNT: [AtomicU64; POOL] = [const { AtomicU64::new(0) }; POOL];
/// Pool bookkeeping: whether the vectors exist yet and which slots are taken.
static POOL_STATE: Spinlock<(bool, [bool; POOL])> = Spinlock::new((false, [false; POOL]));

fn fire(slot: usize) {
    COUNT[slot].fetch_add(1, Ordering::Relaxed);
    let h = HANDLER[slot].load(Ordering::Acquire);
    if h != 0 {
        // Safety: only `register` stores here, always a valid `fn(usize)`.
        let f: fn(usize) = unsafe { core::mem::transmute(h) };
        f(CTX[slot].load(Ordering::Relaxed));
    }
}

fn tramp<const I: usize>() {
    fire(I)
}

macro_rules! tramps {
    ($($i:literal)*) => { [$(tramp::<$i> as fn()),*] };
}
static TRAMPS: [fn(); POOL] =
    tramps!(0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31);

/// Reserve `n` slots.  `contiguous`: consecutive vectors aligned to `n` (multi-message MSI).
fn claim(n: usize, contiguous: bool) -> Result<Vec<usize>, Error> {
    let mut st = POOL_STATE.lock();
    if !st.0 {
        if !apic::active() {
            return Err(Error::NoApic);
        }
        for i in 0..POOL {
            match apic::alloc_vector(TRAMPS[i]) {
                Some(v) => VEC[i].store(v as usize, Ordering::Relaxed),
                None => break, // vector space exhausted: the rest stays unavailable
            }
        }
        st.0 = true;
    }
    let usable = |i: usize| VEC[i].load(Ordering::Relaxed) != 0 && !st.1[i];
    let mut picked = Vec::new();
    if contiguous {
        'outer: for s in 0..POOL {
            if s + n > POOL {
                break;
            }
            let base = VEC[s].load(Ordering::Relaxed);
            // The device ORs the vector index into the low bits of the data register.
            if base == 0 || base % n != 0 {
                continue;
            }
            for k in 0..n {
                if !usable(s + k) || VEC[s + k].load(Ordering::Relaxed) != base + k {
                    continue 'outer;
                }
            }
            picked = (s..s + n).collect();
            break;
        }
    } else {
        picked = (0..POOL).filter(|&i| usable(i)).take(n).collect();
    }
    if picked.len() != n {
        return Err(Error::NoVectors);
    }
    for &i in &picked {
        st.1[i] = true;
        HANDLER[i].store(0, Ordering::Release);
        COUNT[i].store(0, Ordering::Relaxed);
    }
    Ok(picked)
}

fn release(slots: &[usize]) {
    let mut st = POOL_STATE.lock();
    for &i in slots {
        HANDLER[i].store(0, Ordering::Release);
        st.1[i] = false;
    }
}

/// Interrupts delivered per pool slot with a handler claimed: `(vector, count)` (diagnostics).
pub fn counts() -> Vec<(u8, u64)> {
    let st = POOL_STATE.lock();
    (0..POOL).filter(|&i| st.1[i]).map(|i| (VEC[i].load(Ordering::Relaxed) as u8, COUNT[i].load(Ordering::Relaxed))).collect()
}

// ---------------------------------------------------------------------------------------------
// MSI-X table mappings (ioremap is permanent: remember them so hot-plug cycles do not leak)
// ---------------------------------------------------------------------------------------------

static MAPS: Spinlock<Vec<(u64, u64, u64)>> = Spinlock::new(Vec::new()); // (pa, len, va)

fn iomap(pa: u64, len: u64) -> Option<u64> {
    let mut m = MAPS.lock();
    if let Some(&(_, _, va)) = m.iter().find(|&&(p, l, _)| p == pa && l == len) {
        return Some(va);
    }
    // Safety: the caller checked that the range lies inside a memory BAR and not in RAM.
    let va = unsafe { crate::mm::paging::ioremap(pa, len) }?;
    m.push((pa, len, va));
    Some(va)
}

/// Shutdown: forget the cached mappings (the virtual space itself is permanent).
pub fn forget() {
    *MAPS.lock() = Vec::new();
}

// ---------------------------------------------------------------------------------------------
// The handle
// ---------------------------------------------------------------------------------------------

pub struct MsiVectors {
    dev: Device,
    kind: Kind,
    cap: u8,
    /// Pool slot per vector index.
    slots: Vec<usize>,
    /// MSI-X: virtual address of the table.
    table: u64,
    registered: u32,
    started: bool,
    is64: bool,
    masking: bool,
}

/// MSI (not MSI-X) with `nvecs` vectors (1, 2, 4, 8, 16 or 32).  Programs address and data but
/// does not enable it: `register` handlers, then `start`.
pub fn enable(dev: &Device, nvecs: u16) -> Result<MsiVectors, Error> {
    if super::NO_MSI.load(Ordering::Relaxed) {
        return Err(Error::Disabled);
    }
    let m = caps::msi(dev).ok_or(Error::NoCapability)?;
    let n = nvecs as usize;
    if n == 0 || !n.is_power_of_two() || n > (1usize << m.max_log2) || n > POOL || m.enabled {
        return Err(Error::BadCount);
    }
    let slots = claim(n, true)?;
    let base = VEC[slots[0]].load(Ordering::Relaxed) as u8;
    let Some((addr, data)) = apic::msi_message(base) else {
        release(&slots);
        return Err(Error::NoApic);
    };
    let o = m.off as u16;
    // Capability layout: +4 address low, 64-bit: +8 address high, +12 data, +16 mask; else +8 data, +12 mask.
    dev.cfg_write32(o + 4, addr as u32);
    let data_off = if m.is64 {
        dev.cfg_write32(o + 8, (addr >> 32) as u32);
        o + 12
    } else {
        o + 8
    };
    dev.cfg_write16(data_off, data as u16);
    if m.per_vector_mask {
        // Mask everything until `start`.
        dev.cfg_write32(data_off + 4, u32::MAX);
    }
    let log2 = n.trailing_zeros() as u16;
    // Message control: multiple-message-enable, still disabled.
    dev.cfg_write16(o + 2, (dev.cfg_read16(o + 2) & !0x71) | log2 << 4);
    Ok(MsiVectors { dev: *dev, kind: Kind::Msi, cap: m.off, slots, table: 0, registered: 0, started: false, is64: m.is64, masking: m.per_vector_mask })
}

/// MSI-X with `nvecs` table entries (1..=table size).  Entries are programmed and left masked.
pub fn enable_msix(dev: &Device, nvecs: u16) -> Result<MsiVectors, Error> {
    if super::NO_MSI.load(Ordering::Relaxed) {
        return Err(Error::Disabled);
    }
    let x = caps::msix(dev).ok_or(Error::NoCapability)?;
    let n = nvecs as usize;
    if n == 0 || n > x.size as usize || n > POOL || x.enabled {
        return Err(Error::BadCount);
    }
    // The table and the pending-bit array live in BARs the device describes: confine every
    // access to the BAR, and refuse a BAR that overlaps RAM.
    let table_len = x.size as u64 * 16;
    let pba_len = (x.size as u64).div_ceil(64) * 8;
    let table_bar = dev.bar(x.table_bir);
    let pba_bar = dev.bar(x.pba_bir);
    let (Some(Bar::Memory { addr, size, .. }), Some(Bar::Memory { size: pba_size, .. })) = (table_bar, pba_bar) else {
        return Err(Error::BadTable);
    };
    let fits = |off: u32, len: u64, bar: u64| (off as u64).checked_add(len).is_some_and(|e| e <= bar);
    if !fits(x.table_off, table_len, size) || !fits(x.pba_off, pba_len, pba_size) || x.table_off % 8 != 0 {
        return Err(Error::BadTable);
    }
    let pa = addr + x.table_off as u64;
    if super::overlaps_ram(pa, table_len) {
        return Err(Error::BadTable);
    }
    if dev.read16(super::CFG_COMMAND) & CMD_MEMORY == 0 {
        dev.set_command(CMD_MEMORY, 0);
    }
    let table = iomap(pa, table_len).ok_or(Error::BadTable)?;
    let slots = claim(n, false)?;
    let o = x.off as u16;
    // Function-masked and enabled while the table is filled in.
    dev.cfg_write16(o + 2, (dev.cfg_read16(o + 2) & 0x7ff) | 0xc000);
    for e in 0..x.size as usize {
        // Entries beyond `n` stay masked.
        let ent = table + e as u64 * 16;
        // Safety: `ent .. ent + 16` lies inside the validated, mapped table.
        unsafe {
            if let Some(&slot) = slots.get(e) {
                let vector = VEC[slot].load(Ordering::Relaxed) as u8;
                match apic::msi_message(vector) {
                    Some((addr, data)) => {
                        write_volatile(ent as *mut u32, addr as u32);
                        write_volatile((ent + 4) as *mut u32, (addr >> 32) as u32);
                        write_volatile((ent + 8) as *mut u32, data);
                    }
                    None => {
                        dev.cfg_write16(o + 2, dev.cfg_read16(o + 2) & 0x7ff);
                        release(&slots);
                        return Err(Error::NoApic);
                    }
                }
            }
            write_volatile((ent + 12) as *mut u32, 1); // masked
        }
    }
    Ok(MsiVectors { dev: *dev, kind: Kind::Msix, cap: x.off, slots, table, registered: 0, started: false, is64: true, masking: true })
}

/// MSI-X if the device has it, MSI otherwise.
pub fn enable_any(dev: &Device, nvecs: u16) -> Result<MsiVectors, Error> {
    match enable_msix(dev, nvecs) {
        Err(Error::NoCapability) => {
            // MSI wants a power of two.
            enable(dev, (nvecs as usize).next_power_of_two() as u16)
        }
        r => r,
    }
}

impl MsiVectors {
    pub fn kind(&self) -> Kind {
        self.kind
    }

    pub fn count(&self) -> usize {
        self.slots.len()
    }

    /// The IDT vector of table index `i`.
    pub fn vector(&self, i: usize) -> Option<u8> {
        self.slots.get(i).map(|&s| VEC[s].load(Ordering::Relaxed) as u8)
    }

    /// Interrupts received on vector `i` so far.
    pub fn received(&self, i: usize) -> u64 {
        self.slots.get(i).map_or(0, |&s| COUNT[s].load(Ordering::Relaxed))
    }

    /// Install the handler of vector `i` (`ctx` is passed back).  Call before `start`.
    pub fn register(&mut self, i: usize, handler: fn(usize), ctx: usize) -> Result<(), Error> {
        let &slot = self.slots.get(i).ok_or(Error::BadCount)?;
        CTX[slot].store(ctx, Ordering::Relaxed);
        HANDLER[slot].store(handler as usize, Ordering::Release);
        self.registered |= 1 << i;
        Ok(())
    }

    /// Let the device interrupt: unmask the vectors with a handler, enable the capability and turn
    /// the legacy INTx line off.
    pub fn start(&mut self) {
        let o = self.cap as u16;
        match self.kind {
            Kind::Msix => {
                for i in 0..self.slots.len() {
                    if self.registered & (1 << i) != 0 {
                        self.set_masked(i, false);
                    }
                }
                self.dev.cfg_write16(o + 2, (self.dev.cfg_read16(o + 2) & 0x7ff) | 0x8000); // enable, unmask function
            }
            Kind::Msi => {
                if self.masking {
                    let mask_off = o + if self.is64 { 16 } else { 12 };
                    self.dev.cfg_write32(mask_off, !self.registered);
                }
                self.dev.cfg_write16(o + 2, self.dev.cfg_read16(o + 2) | 1);
            }
        }
        self.dev.set_command(CMD_INTX_DISABLE, 0);
        self.started = true;
    }

    /// Mask or unmask one vector at the device (MSI-X entries; MSI only with per-vector masking).
    pub fn set_masked(&self, i: usize, masked: bool) {
        if i >= self.slots.len() {
            return;
        }
        match self.kind {
            Kind::Msix => {
                // Safety: entry `i` is inside the table validated in `enable_msix`.
                unsafe {
                    let p = (self.table + i as u64 * 16 + 12) as *mut u32;
                    let v = read_volatile(p);
                    write_volatile(p, if masked { v | 1 } else { v & !1 });
                }
            }
            Kind::Msi if self.masking => {
                let off = self.cap as u16 + if self.is64 { 16 } else { 12 };
                let v = self.dev.cfg_read32(off);
                self.dev.cfg_write32(off, if masked { v | 1 << i } else { v & !(1 << i) });
            }
            Kind::Msi => {}
        }
    }

    /// Turn the interrupts off and give the vectors back.
    pub fn disable(&mut self) {
        if self.slots.is_empty() {
            return;
        }
        let o = self.cap as u16;
        match self.kind {
            Kind::Msix => {
                // Function mask first, then enable off; entries stay programmed but masked.
                self.dev.cfg_write16(o + 2, (self.dev.cfg_read16(o + 2) & 0x7ff) | 0x4000);
                for i in 0..self.slots.len() {
                    self.set_masked(i, true);
                }
                self.dev.cfg_write16(o + 2, self.dev.cfg_read16(o + 2) & 0x3fff);
            }
            Kind::Msi => {
                self.dev.cfg_write16(o + 2, self.dev.cfg_read16(o + 2) & !0x71);
            }
        }
        release(&self.slots);
        self.slots.clear();
        self.started = false;
    }
}

impl Drop for MsiVectors {
    fn drop(&mut self) {
        self.disable();
    }
}
