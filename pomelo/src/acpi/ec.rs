// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Embedded controller (PNP0C09) driver: the byte-wide access protocol on ports 0x62/0x66, the
//! EmbeddedControl operation region and `_Qxx` event dispatch.
//!
//! The port protocol (ACPI spec 12.3) is implemented by polling with hard time-outs; after three
//! consecutive time-outs the EC is declared dead and AML sees refused accesses instead of a hang.
//! With `acpi.ecsim=1` a 256-byte memory EC replaces the ports (used to test the AML side in QEMU,
//! which has no EC); the wire protocol itself can only be tested on real hardware.

use super::hw;
use super::tables::TableRec;
use super::{aml, events};
use crate::sync::{RacyCell, Spinlock};
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

const OBF: u8 = 1 << 0;
const IBF: u8 = 1 << 1;
const SCI_EVT: u8 = 1 << 5;
const RD_EC: u8 = 0x80;
const WR_EC: u8 = 0x81;
const QR_EC: u8 = 0x84;

#[derive(Clone, Copy)]
pub struct Ec {
    ctrl: u16,
    data: u16,
    pub gpe: Option<u16>,
    pub node: aml::NodeId,
}

static EC: RacyCell<Option<Ec>> = RacyCell::new(None);
static FAILS: AtomicU32 = AtomicU32::new(0);
static DEAD: AtomicBool = AtomicBool::new(false);
static SIM: AtomicBool = AtomicBool::new(false);
static SIM_MEM: Spinlock<[u8; 256]> = Spinlock::new([0; 256]);
static SIM_QUERIES: Spinlock<Vec<u8>> = Spinlock::new(Vec::new());
pub static READS: AtomicU64 = AtomicU64::new(0);
pub static WRITES: AtomicU64 = AtomicU64::new(0);
pub static QUERIES: AtomicU64 = AtomicU64::new(0);
static POLLED: AtomicBool = AtomicBool::new(false);

pub fn present() -> bool {
    unsafe { (*EC.get()).is_some() }
}

pub fn set_sim(on: bool) {
    SIM.store(on, Ordering::Relaxed);
}

/// Test hook: seed simulated EC memory.
pub fn sim_poke(off: u8, v: u8) {
    SIM_MEM.lock()[off as usize] = v;
}
pub fn sim_peek(off: u8) -> u8 {
    SIM_MEM.lock()[off as usize]
}
/// Test hook: queue an EC query event (what the firmware would report with SCI_EVT set).
pub fn sim_query(q: u8) {
    SIM_QUERIES.lock().push(q);
}

fn status(ec: &Ec) -> u8 {
    if SIM.load(Ordering::Relaxed) {
        return if SIM_QUERIES.lock().is_empty() { 0 } else { SCI_EVT };
    }
    hw::inb(ec.ctrl)
}

fn wait(ec: &Ec, mask: u8, want: bool) -> bool {
    for _ in 0..4000 {
        if (hw::inb(ec.ctrl) & mask != 0) == want {
            return true;
        }
        hw::stall_us(5);
    }
    false
}

fn failed(what: &str) {
    let n = FAILS.fetch_add(1, Ordering::Relaxed) + 1;
    if n == 1 {
        println!("acpi: EC {what} timed out");
    }
    if n >= 3 && !DEAD.swap(true, Ordering::Relaxed) {
        println!("acpi: EC does not respond, embedded controller accesses are refused from now on");
    }
}

fn command(ec: &Ec, cmd: u8) -> bool {
    if !wait(ec, IBF, false) {
        failed("input buffer full");
        return false;
    }
    hw::outb(ec.ctrl, cmd);
    true
}

pub fn read(off: u8) -> Option<u8> {
    let ec = unsafe { (*EC.get())? };
    if DEAD.load(Ordering::Relaxed) {
        return None;
    }
    READS.fetch_add(1, Ordering::Relaxed);
    if SIM.load(Ordering::Relaxed) {
        return Some(SIM_MEM.lock()[off as usize]);
    }
    if !command(&ec, RD_EC) || !wait(&ec, IBF, false) {
        return None;
    }
    hw::outb(ec.data, off);
    if !wait(&ec, OBF, true) {
        failed("read");
        return None;
    }
    FAILS.store(0, Ordering::Relaxed);
    Some(hw::inb(ec.data))
}

pub fn write(off: u8, v: u8) -> bool {
    let Some(ec) = (unsafe { *EC.get() }) else { return false };
    if DEAD.load(Ordering::Relaxed) {
        return false;
    }
    WRITES.fetch_add(1, Ordering::Relaxed);
    if SIM.load(Ordering::Relaxed) {
        SIM_MEM.lock()[off as usize] = v;
        return true;
    }
    if !command(&ec, WR_EC) || !wait(&ec, IBF, false) {
        return false;
    }
    hw::outb(ec.data, off);
    if !wait(&ec, IBF, false) {
        failed("write address");
        return false;
    }
    hw::outb(ec.data, v);
    if !wait(&ec, IBF, false) {
        failed("write data");
        return false;
    }
    FAILS.store(0, Ordering::Relaxed);
    true
}

/// Ask the EC which event it wants serviced (0 = none).
fn query(ec: &Ec) -> Option<u8> {
    QUERIES.fetch_add(1, Ordering::Relaxed);
    if SIM.load(Ordering::Relaxed) {
        let mut q = SIM_QUERIES.lock();
        return Some(if q.is_empty() { 0 } else { q.remove(0) });
    }
    if !command(ec, QR_EC) || !wait(ec, OBF, true) {
        failed("query");
        return None;
    }
    Some(hw::inb(ec.data))
}

/// Service pending EC events: every `_Qxx` the controller asks for.
pub fn handle_events(i: &mut aml::Interp) {
    let Some(ec) = (unsafe { *EC.get() }) else { return };
    if DEAD.load(Ordering::Relaxed) {
        return;
    }
    for _ in 0..16 {
        if status(&ec) & SCI_EVT == 0 {
            break;
        }
        let Some(q) = query(&ec) else { break };
        if q == 0 {
            break;
        }
        let name = alloc::format!("_Q{q:02X}");
        match i.child(ec.node, &name) {
            Some(m) => {
                if super::debug() > 0 {
                    println!("acpi: EC query {q:#04x}");
                }
                let _ = i.eval(m, &[]);
            }
            None => println!("acpi: EC query {q:#04x} has no {name} method"),
        }
    }
}

/// Timer-tick fallback for an EC without a usable GPE.
pub fn poll() {
    if !POLLED.load(Ordering::Relaxed) {
        return;
    }
    let Some(ec) = (unsafe { *EC.get() }) else { return };
    if !DEAD.load(Ordering::Relaxed) && status(&ec) & SCI_EVT != 0 {
        let _ = super::try_with_tick(|i| handle_events(i));
    }
}

fn gpe_of(i: &mut aml::Interp, dev: aml::NodeId) -> Option<u16> {
    match i.eval_child(dev, "_GPE", &[])?.ok()? {
        aml::Val::Int(n) => Some(n as u16),
        aml::Val::Pkg(p) => p.borrow().get(1).and_then(|v| v.as_int()).map(|n| n as u16),
        _ => None,
    }
}

/// Find the EC (ECDT first, then the namespace) and connect its operation region space.
pub fn setup(i: &mut aml::Interp, tables: &[TableRec]) {
    let mut found: Option<Ec> = None;
    if let Some(t) = tables.iter().find(|t| &t.sig == b"ECDT") {
        let d = &t.data;
        let gas = |o: usize| -> Option<(u8, u64)> { Some((*d.get(o)?, u64::from_le_bytes(d.get(o + 4..o + 12)?.try_into().ok()?))) };
        if let (Some((s1, ctrl)), Some((s2, data)), Some(&gpe)) = (gas(36), gas(48), d.get(64)) {
            let path: String = d.get(65..).map(|p| p.iter().take_while(|&&c| c != 0).map(|&c| c as char).collect()).unwrap_or_default();
            let node = i.find(aml::ROOT, &path).unwrap_or(aml::ROOT);
            if s1 == 1 && s2 == 1 && ctrl < 0x10000 && data < 0x10000 {
                found = Some(Ec { ctrl: ctrl as u16, data: data as u16, gpe: Some(gpe as u16), node });
                println!("acpi: EC from ECDT: control {ctrl:#x}, data {data:#x}, GPE {gpe:#x}, device {path}");
            }
        }
    }
    if found.is_none() {
        for dev in i.devices() {
            let is_ec = |s: Option<String>| s.as_deref() == Some("PNP0C09");
            if !(is_ec(i.id_string(dev, "_HID")) || is_ec(i.id_string(dev, "_CID"))) || i.sta(dev) & 1 == 0 {
                continue;
            }
            let Some(Ok(aml::Val::Buf(b))) = i.eval_child(dev, "_CRS", &[]) else { continue };
            let res = aml::resource::parse(&b.borrow());
            let ports: Vec<u16> = res.iter().filter_map(|r| if let aml::resource::Resource::Io { min, .. } = r { Some(*min) } else { None }).collect();
            if ports.len() >= 2 {
                let gpe = gpe_of(i, dev);
                println!("acpi: EC {}: data {:#x}, control {:#x}, GPE {:?}", i.path_of(dev), ports[0], ports[1], gpe);
                found = Some(Ec { data: ports[0], ctrl: ports[1], gpe, node: dev });
                break;
            }
        }
    }
    let Some(ec) = found else { return };
    // Safety: boot-time, interpreter locked by the caller.
    unsafe { *EC.get() = Some(ec) };
    if SIM.load(Ordering::Relaxed) {
        println!("acpi: EC is simulated (acpi.ecsim)");
    }
    i.connect_space(aml::space::EC, Some(ec.node));
    if ec.node == aml::ROOT {
        i.connect_space(aml::space::EC, None);
    }
    let mut gpe_ok = false;
    if let Some(g) = ec.gpe {
        gpe_ok = events::enable_gpe(g, false, true);
    }
    // Without a GPE (or in simulation) the tick looks at the status register.
    POLLED.store(!gpe_ok || SIM.load(Ordering::Relaxed), Ordering::Relaxed);
}

pub fn shutdown() {
    unsafe { *EC.get() = None };
    POLLED.store(false, Ordering::Relaxed);
    DEAD.store(false, Ordering::Relaxed);
    FAILS.store(0, Ordering::Relaxed);
    SIM_QUERIES.lock().clear();
    *SIM_QUERIES.lock() = Vec::new();
}

/// `acpi.ecsim=selftest`: drive the simulated EC and report what AML did (tools/acpi-test.py reads the lines).
pub fn selftest() {
    sim_poke(0x10, 0x34);
    sim_poke(0x11, 0x12);
    for (k, v) in [(0x30u8, 0x58u8), (0x31, 0x02), (0x32, 0xb0), (0x33, 0x04), (0x34, 0xe8), (0x35, 0x1c)] {
        sim_poke(k, v);
    }
    sim_query(7);
    sim_query(7);
    sim_query(9);
    let r = super::with(|i| {
        let val0 = i.find(aml::ROOT, "\\_SB.EC0.VAL").map(|n| i.eval(n, &[]));
        handle_events(i);
        let val1 = i.find(aml::ROOT, "\\_SB.EC0.VAL").map(|n| i.eval(n, &[]));
        let regd = i.find(aml::ROOT, "\\_SB.EC0.REGD").map(|n| i.eval(n, &[]));
        // A field wider than a byte goes through byte accesses; 32-bit write/read round trip.
        let big = i.find(aml::ROOT, "\\_SB.EC0.BIG").map(|n| {
            let _ = i.eval(n, &[]);
            n
        });
        (val0, val1, regd, big.is_some())
    });
    let show = |v: &Option<aml::Res<aml::Val>>| match v {
        Some(Ok(x)) => alloc::format!("{x}"),
        Some(Err(e)) => alloc::format!("error {e}"),
        None => String::from("missing"),
    };
    if let Some((v0, v1, regd, _)) = r {
        println!("acpi: ecsim selftest: VAL before {} after {} _REG-connected {} Q7C {} queries {}", show(&v0), show(&v1), show(&regd), sim_peek(0x20), QUERIES.load(Ordering::Relaxed));
    }
}
