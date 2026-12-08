// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! PCIe native hot-plug, polled from the timer tick (no slot interrupts are enabled).
//!
//! Per hot-plug capable downstream/root port a small state machine runs every [`POLL_TICKS`]:
//!
//! ```text
//! Empty --presence--> WaitLink --link up--> Settle --100 ms--> enumerate --> Present
//! Present --presence lost / attention button--> remove drivers, entries, power off --> Empty
//! ```
//!
//! New functions get their BARs from the memory windows the firmware left open in the port
//! (QEMU: `-device pcie-root-port,...,mem-reserve=...,pref64-reserve=...`): nothing here moves
//! other bridges' windows, and a port without a window cannot take devices that need memory.
//! Hot-plugged bridges (switches) are not supported.  Drivers: `drivers::probe_new_devices`.
//!
//! Slot registers (PCIe cap +0x14..): capabilities, control (+0x18), status (+0x1a, RW1C bits).

use super::{caps, Device, CMD_BUS_MASTER, CMD_MEMORY};
use crate::sync::Spinlock;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

const POLL_TICKS: u64 = 10;
/// Ticks to wait for the data link layer to come up after power-on.
const LINK_WAIT: u64 = 300;
const SETTLE: u64 = 10;
/// A device may answer "configuration retry" for a while after the link came up.
const CRS_WAIT: u64 = 100;

// Slot capability bits.
const SLTCAP_PCP: u32 = 1 << 1; // power controller present
const SLTCAP_AIP: u32 = 1 << 3; // attention indicator
const SLTCAP_PIP: u32 = 1 << 4; // power indicator
// Slot control bits.
const SLTCTL_PIC_ON: u16 = 1 << 8; // power indicator: 01 on, 11 off (bits 9:8)
const SLTCTL_PIC_OFF: u16 = 3 << 8;
const SLTCTL_AIC_OFF: u16 = 3 << 6;
const SLTCTL_PCC: u16 = 1 << 10; // 1 = power off
// Slot status bits.
const SLTSTA_ABP: u16 = 1 << 0;
const SLTSTA_PFD: u16 = 1 << 1;
const SLTSTA_PDC: u16 = 1 << 3;
const SLTSTA_PDS: u16 = 1 << 6;
const SLTSTA_DLLSC: u16 = 1 << 8;
const SLTSTA_RW1C: u16 = 0x011f;
const LNKSTA_DLLLA: u16 = 1 << 13;

enum State {
    Empty,
    WaitLink { since: u64 },
    Settle { since: u64 },
    Present(Vec<Device>),
    /// Something is there but could not be brought up: wait for it to go away before retrying.
    Failed,
}

struct Slot {
    port: Device,
    pcie: caps::Pcie,
    state: State,
    cycles: u32,
    last_sta: u16,
}

static SLOTS: Spinlock<Vec<Slot>> = Spinlock::new(Vec::new());
pub static ADDED: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
pub static REMOVED: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// Find the hot-plug capable ports (after the boot scan).
pub fn init() {
    let mut slots = Vec::new();
    if super::NO_HOTPLUG.load(Ordering::Relaxed) {
        println!("pci: hot-plug disabled (pci.hotplug=off)");
        *SLOTS.lock() = slots;
        return;
    }
    let all = super::devices_all();
    for d in &all {
        if d.header_type != 1 {
            continue;
        }
        let Some(p) = d.pcie() else { continue };
        if !p.hotplug_capable() {
            continue;
        }
        let sec = d.cfg_read8(0x19);
        let present = p.slot_sta & SLTSTA_PDS != 0;
        let funcs: Vec<Device> = if present && sec != 0 { all.iter().filter(|c| c.seg == d.seg && c.bus == sec).copied().collect() } else { Vec::new() };
        let state = if present && !funcs.is_empty() { State::Present(funcs) } else { State::Empty };
        // Keep the slot quiet: no interrupts (we poll), forget stale events.
        let ctl = d.cfg_read16(p.off as u16 + 0x18);
        d.cfg_write16(p.off as u16 + 0x18, ctl & !0x103f);
        d.cfg_write16(p.off as u16 + 0x1a, SLTSTA_RW1C);
        slots.push(Slot { port: *d, pcie: p, state, cycles: 0, last_sta: 0 });
    }
    if !slots.is_empty() {
        println!("pci: {} hot-plug slot(s): {}", slots.len(), {
            let mut s = alloc::string::String::new();
            for sl in &slots {
                use core::fmt::Write;
                let _ = write!(
                    s,
                    "{:02x}:{:02x}.{}{} ",
                    sl.port.bus,
                    sl.port.dev,
                    sl.port.func,
                    if matches!(sl.state, State::Present(_)) { "(occupied)" } else { "" }
                );
            }
            s
        });
    }
    *SLOTS.lock() = slots;
}

pub fn forget() {
    *SLOTS.lock() = Vec::new();
}

/// Slots found (diagnostics).
pub fn slot_count() -> usize {
    SLOTS.lock().len()
}

fn power(slot: &Slot, on: bool) {
    let d = &slot.port;
    let o = slot.pcie.off as u16;
    let mut ctl = d.cfg_read16(o + 0x18);
    if slot.pcie.slot_cap & SLTCAP_PCP != 0 {
        ctl = if on { ctl & !SLTCTL_PCC } else { ctl | SLTCTL_PCC };
    }
    if slot.pcie.slot_cap & SLTCAP_PIP != 0 {
        ctl = (ctl & !SLTCTL_PIC_OFF) | if on { SLTCTL_PIC_ON } else { SLTCTL_PIC_OFF };
    }
    if slot.pcie.slot_cap & SLTCAP_AIP != 0 {
        ctl |= SLTCTL_AIC_OFF;
    }
    d.cfg_write16(o + 0x18, ctl);
}

fn link_up(slot: &Slot) -> bool {
    slot.port.cfg_read16(slot.pcie.off as u16 + 0x12) & LNKSTA_DLLLA != 0
}

/// Called every tick (interrupt context).
pub fn on_tick(now: u64) {
    if now % POLL_TICKS != 0 {
        return;
    }
    let Some(mut slots) = SLOTS.try_lock() else { return };
    for slot in slots.iter_mut() {
        step(slot, now);
    }
}

fn step(slot: &mut Slot, now: u64) {
    let d = slot.port;
    let o = slot.pcie.off as u16;
    let sta = d.cfg_read16(o + 0x1a);
    if sta == 0xffff {
        return; // the port itself is gone
    }
    if super::VERBOSE.load(Ordering::Relaxed) && sta != slot.last_sta {
        println!("pciehp {:02x}:{:02x}.{}: slot status {:#06x} control {:#06x} cap {:#x} link status {:#06x}", d.bus, d.dev, d.func, sta, d.cfg_read16(o + 0x18), slot.pcie.slot_cap, d.cfg_read16(o + 0x12));
    }
    slot.last_sta = sta;
    if sta & SLTSTA_RW1C != 0 {
        d.cfg_write16(o + 0x1a, sta & SLTSTA_RW1C);
    }
    let present = sta & SLTSTA_PDS != 0;
    let name = alloc::format!("{:04x}:{:02x}:{:02x}.{}", d.seg, d.bus, d.dev, d.func);
    if sta & SLTSTA_PFD != 0 {
        println!("pciehp {}: power fault detected", name);
    }
    match &mut slot.state {
        State::Empty => {
            if present {
                println!("pciehp {}: card present, powering on", name);
                power(slot, true);
                slot.state = State::WaitLink { since: now };
            }
        }
        State::WaitLink { since } => {
            let since = *since;
            if !present {
                slot.state = State::Empty;
            } else if link_up(slot) || (!slot.pcie.link_active_reporting() && now - since >= 100) {
                slot.state = State::Settle { since: now };
            } else if now - since > LINK_WAIT {
                println!("pciehp {}: link did not come up", name);
                slot.state = State::Failed;
            }
        }
        State::Settle { since } => {
            let since = *since;
            if !present {
                slot.state = State::Empty;
                return;
            }
            if now - since < SETTLE {
                return;
            }
            let sec = d.cfg_read8(0x19);
            // Vendor id 0x0001: the device answers "configuration request retry"; give it time.
            if sec != 0 && super::cfg_read(d.seg, sec, 0, 0, 0, 16) == 0x0001 && now - since < SETTLE + CRS_WAIT {
                return;
            }
            let funcs = enumerate(slot);
            if funcs.is_empty() {
                slot.state = State::Failed;
            } else {
                slot.cycles += 1;
                slot.state = State::Present(funcs);
            }
        }
        State::Present(_) => {
            let button = sta & SLTSTA_ABP != 0;
            if !present || button || (sta & SLTSTA_DLLSC != 0 && slot.pcie.link_active_reporting() && !link_up(slot)) {
                let State::Present(funcs) = core::mem::replace(&mut slot.state, State::Empty) else { return };
                println!(
                    "pciehp {}: {} of {} function(s)",
                    name,
                    if !present { "surprise removal" } else if button { "attention button, orderly removal" } else { "link down" },
                    funcs.len()
                );
                for f in &funcs {
                    detach(f);
                }
                power(slot, false);
                REMOVED.fetch_add(1, Ordering::Relaxed);
                super::poll::aer_rescan();
                crate::drivers::devreg::touch();
            }
        }
        State::Failed => {
            if !present {
                slot.state = State::Empty;
                power(slot, false);
            }
        }
    }
}

fn detach(f: &Device) {
    crate::drivers::remove_pci_device(f);
    super::remove_device(f);
}

// ---------------------------------------------------------------------------------------------
// Enumeration and resource assignment
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
struct Window {
    base: u64,
    /// Inclusive.
    limit: u64,
    /// Next free address.
    next: u64,
}

fn windows(port: &Device) -> (Option<Window>, Option<Window>) {
    let m = port.cfg_read32(0x20);
    let mem_base = ((m & 0xfff0) as u64) << 16;
    let mem_limit = (((m >> 16) & 0xfff0) as u64) << 16 | 0xfffff;
    let mem = (mem_base <= mem_limit).then_some(Window { base: mem_base, limit: mem_limit, next: mem_base });
    let p = port.cfg_read32(0x24);
    let is64 = p & 0xf == 1 && (p >> 16) & 0xf == 1;
    let hi = |off| if is64 { port.cfg_read32(off) as u64 } else { 0 };
    let pbase = hi(0x28) << 32 | ((p & 0xfff0) as u64) << 16;
    let plimit = hi(0x2c) << 32 | (((p >> 16) & 0xfff0) as u64) << 16 | 0xfffff;
    let pref = (pbase <= plimit && (p & 0xfff0 != 0 || p >> 16 & 0xfff0 != 0 || pbase != 0)).then_some(Window { base: pbase, limit: plimit, next: pbase });
    (mem, pref)
}

/// Push `next` past everything already assigned inside the window by functions below this port.
fn skip_used(w: &mut Window, below: &[Device]) {
    for f in below {
        for i in 0..6 {
            if let Some(super::Bar::Memory { addr, size, .. }) = f.bar(i) {
                if addr >= w.base && addr + size - 1 <= w.limit && addr + size > w.next {
                    w.next = addr + size;
                }
            }
        }
    }
}

fn assign_bars(f: &Device, mem: &mut Option<Window>, pref: &mut Option<Window>) {
    let mut i = 0u8;
    while i < 6 {
        let off = 0x10 + 4 * i;
        let orig = f.read32(off);
        if orig & 1 != 0 {
            i += 1; // I/O BARs are not assigned
            continue;
        }
        let is64 = (orig >> 1) & 3 == 2 && i < 5;
        let prefetch = orig & 8 != 0;
        let orig_hi = if is64 { f.read32(off + 4) } else { 0 };
        // Size it with decoding off (it is off for a fresh device).
        f.write32(off, !0);
        let lo = f.read32(off);
        let hi = if is64 {
            f.write32(off + 4, !0);
            let h = f.read32(off + 4);
            f.write32(off + 4, orig_hi);
            h
        } else {
            !0
        };
        f.write32(off, orig);
        let mask = (hi as u64) << 32 | (lo & !0xf) as u64;
        let step = if is64 { 2 } else { 1 };
        if mask == 0 || lo == !0 {
            i += step;
            continue;
        }
        let size = (!mask).wrapping_add(1) & if is64 { u64::MAX } else { 0xffff_ffff };
        if !size.is_power_of_two() {
            i += step;
            continue;
        }
        // 32-bit non-prefetchable BARs and 64-bit non-prefetchable ones live in the memory window.
        let win = if prefetch { pref.as_mut().or(None) } else { mem.as_mut() };
        let Some(w) = win else {
            println!("pciehp: {:02x}:{:02x}.{} BAR{} ({:#x} bytes): the port has no {} window", f.bus, f.dev, f.func, i, size, if prefetch { "prefetchable" } else { "memory" });
            i += step;
            continue;
        };
        let at = (w.next + size - 1) & !(size - 1);
        if at.checked_add(size).is_none_or(|e| e - 1 > w.limit) || (!is64 && at + size > 1 << 32) {
            println!("pciehp: {:02x}:{:02x}.{} BAR{} ({:#x} bytes) does not fit the bridge window", f.bus, f.dev, f.func, i, size);
            i += step;
            continue;
        }
        w.next = at + size;
        f.write32(off, (at as u32 & !0xf) | (orig & 0xf));
        if is64 {
            f.write32(off + 4, (at >> 32) as u32);
        }
        i += step;
    }
}

fn enumerate(slot: &Slot) -> Vec<Device> {
    let port = slot.port;
    let sec = port.cfg_read8(0x19);
    let sub = port.cfg_read8(0x1a);
    if sec == 0 {
        println!("pciehp {:02x}:{:02x}.{}: no secondary bus number assigned (reserve buses with bus-reserve=)", port.bus, port.dev, port.func);
        return Vec::new();
    }
    let mut funcs = Vec::new();
    if let Some((d0, multi)) = super::probe(port.seg, sec, 0, 0) {
        funcs.push(d0);
        if multi {
            for fnn in 1..8 {
                if let Some((d, _)) = super::probe(port.seg, sec, 0, fnn) {
                    funcs.push(d);
                }
            }
        }
    }
    if funcs.is_empty() {
        println!("pciehp {:02x}:{:02x}.{}: nothing answers on bus {:02x}", port.bus, port.dev, port.func, sec);
        return funcs;
    }
    // What is already assigned below this port (other functions on the bus range).
    let existing: Vec<Device> = super::devices_all().into_iter().filter(|c| c.seg == port.seg && c.bus >= sec && c.bus <= sub.max(sec)).collect();
    let (mut mem, mut pref) = windows(&port);
    if let Some(w) = mem.as_mut() {
        skip_used(w, &existing);
    }
    if let Some(w) = pref.as_mut() {
        skip_used(w, &existing);
    }
    for f in &funcs {
        if f.header_type == 0 {
            assign_bars(f, &mut mem, &mut pref);
        } else {
            println!("pciehp: {:02x}:{:02x}.{} is a bridge: hot-plugged bridges are not supported, left unconfigured", f.bus, f.dev, f.func);
        }
    }
    port.set_command(CMD_MEMORY | CMD_BUS_MASTER, 0);
    for f in &funcs {
        super::add_device(*f);
        println!(
            "pciehp: added {:04x}:{:02x}:{:02x}.{} [{:04x}:{:04x}] class {:02x}{:02x}{:02x}",
            f.seg, f.bus, f.dev, f.func, f.vendor, f.device, f.class, f.subclass, f.prog_if
        );
    }
    ADDED.fetch_add(1, Ordering::Relaxed);
    super::poll::aer_rescan();
    crate::drivers::devreg::touch();
    crate::drivers::probe_new_devices(&funcs);
    funcs
}
