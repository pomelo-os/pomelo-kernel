// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! AC adapter (ACPI0003) and control-method battery (PNP0C0A) as /sys/class/power_supply.

use super::aml::{self, NodeId, Val};
use super::devices;
use crate::drivers::devreg::{self, DeviceInfo};
use crate::sync::Spinlock;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

const UNKNOWN: u64 = 0xffff_ffff;

#[derive(Clone, Default)]
struct BatInfo {
    /// 0 = mW/mWh, 1 = mA/mAh.
    unit: u64,
    design_cap: u64,
    full_cap: u64,
    tech: u64,
    design_voltage: u64,
    warn: u64,
    low: u64,
    cycles: Option<u64>,
    model: String,
    serial: String,
    kind: String,
    oem: String,
}

#[derive(Clone, Default)]
struct BatState {
    state: u64,
    rate: u64,
    remaining: u64,
    voltage: u64,
}

struct Supply {
    node: NodeId,
    name: String,
    ac: bool,
    devpath: String,
    info: Option<BatInfo>,
    last_poll: u64,
    state: Option<BatState>,
}

static SUPPLIES: Spinlock<Vec<Supply>> = Spinlock::new(Vec::new());

fn int_at(p: &[Val], i: usize) -> u64 {
    p.get(i).and_then(|v| v.as_int()).unwrap_or(UNKNOWN)
}
fn str_at(p: &[Val], i: usize) -> String {
    match p.get(i) {
        Some(Val::Str(s)) => String::from_utf8_lossy(s).trim().to_string(),
        Some(Val::Buf(b)) => String::from_utf8_lossy(&b.borrow()).trim_matches('\0').trim().to_string(),
        _ => String::new(),
    }
}

fn read_info(i: &mut aml::Interp, node: NodeId) -> Option<BatInfo> {
    if let Some(Ok(Val::Pkg(p))) = i.eval_child(node, "_BIX", &[]) {
        let p = p.borrow();
        return Some(BatInfo {
            unit: int_at(&p, 1),
            design_cap: int_at(&p, 2),
            full_cap: int_at(&p, 3),
            tech: int_at(&p, 4),
            design_voltage: int_at(&p, 5),
            warn: int_at(&p, 6),
            low: int_at(&p, 7),
            cycles: Some(int_at(&p, 8)).filter(|c| *c != UNKNOWN),
            model: str_at(&p, 16),
            serial: str_at(&p, 17),
            kind: str_at(&p, 18),
            oem: str_at(&p, 19),
        });
    }
    if let Some(Ok(Val::Pkg(p))) = i.eval_child(node, "_BIF", &[]) {
        let p = p.borrow();
        return Some(BatInfo {
            unit: int_at(&p, 0),
            design_cap: int_at(&p, 1),
            full_cap: int_at(&p, 2),
            tech: int_at(&p, 3),
            design_voltage: int_at(&p, 4),
            warn: int_at(&p, 5),
            low: int_at(&p, 6),
            cycles: None,
            model: str_at(&p, 9),
            serial: str_at(&p, 10),
            kind: str_at(&p, 11),
            oem: str_at(&p, 12),
        });
    }
    None
}

fn read_state(i: &mut aml::Interp, node: NodeId) -> Option<BatState> {
    let Some(Ok(Val::Pkg(p))) = i.eval_child(node, "_BST", &[]) else { return None };
    let p = p.borrow();
    Some(BatState { state: int_at(&p, 0), rate: int_at(&p, 1), remaining: int_at(&p, 2), voltage: int_at(&p, 3) })
}

/// Snapshot of one supply as (attribute, value) pairs in sysfs units.
fn snapshot(idx: usize) -> Vec<(&'static str, String)> {
    snapshot_in(idx, None)
}

/// Run `f` on the interpreter the caller already holds (boot-time scan, which runs inside `acpi::with`), or take it.
/// Taking it again from inside `with` would spin for a full second per call and then give up.
fn run<R>(held: &mut Option<&mut aml::Interp>, f: impl FnOnce(&mut aml::Interp) -> R) -> Option<R> {
    match held {
        Some(i) => Some(f(i)),
        None => super::with(f),
    }
}

fn snapshot_in(idx: usize, mut held: Option<&mut aml::Interp>) -> Vec<(&'static str, String)> {
    let (node, ac, fresh) = {
        let s = SUPPLIES.lock();
        let Some(x) = s.get(idx) else { return Vec::new() };
        let now = crate::arch::pic::ticks();
        (x.node, x.ac, now.wrapping_sub(x.last_poll) < crate::arch::pic::HZ && x.state.is_some())
    };
    if ac {
        let online = run(&mut held, |i| i.eval_int(node, "_PSR")).flatten().unwrap_or(0);
        return alloc::vec![("type", "Mains".into()), ("online", (online != 0).to_string().replace("true", "1").replace("false", "0"))];
    }
    let mut present = true;
    if !fresh {
        let r = run(&mut held, |i| {
            let sta = i.sta(node);
            let info = if sta & 0x10 != 0 { read_info(i, node) } else { None };
            let st = if sta & 0x10 != 0 { read_state(i, node) } else { None };
            (sta, info, st)
        });
        if let Some((sta, info, st)) = r {
            present = sta & 0x10 != 0;
            let mut s = SUPPLIES.lock();
            if let Some(x) = s.get_mut(idx) {
                if info.is_some() || !present {
                    x.info = info;
                }
                x.state = if present { st } else { None };
                x.last_poll = crate::arch::pic::ticks();
            }
        }
    }
    let s = SUPPLIES.lock();
    let Some(x) = s.get(idx) else { return Vec::new() };
    let mut v: Vec<(&'static str, String)> = alloc::vec![("type", "Battery".into())];
    let (Some(info), Some(st)) = (&x.info, &x.state) else {
        v.push(("present", "0".into()));
        return v;
    };
    v.push(("present", "1".into()));
    let known = |x: u64| x != UNKNOWN && x != 0;
    let full = if known(info.full_cap) { info.full_cap } else { info.design_cap };
    let rem = if st.remaining == UNKNOWN { 0 } else { st.remaining };
    let cap = if known(full) { (rem * 100 / full).min(100) } else { 0 };
    let status = if st.state & 1 != 0 {
        "Discharging"
    } else if st.state & 2 != 0 {
        "Charging"
    } else if known(full) && rem >= full * 95 / 100 {
        "Full"
    } else {
        "Not charging"
    };
    v.push(("status", status.into()));
    v.push(("technology", if info.kind.to_ascii_lowercase().contains("nimh") { "NiMH" } else if info.tech == 1 { "Li-ion" } else { "Unknown" }.into()));
    v.push(("capacity", cap.to_string()));
    let level = if st.state & 4 != 0 || (info.low != UNKNOWN && known(info.low) && rem <= info.low) {
        "Critical"
    } else if info.warn != UNKNOWN && known(info.warn) && rem <= info.warn {
        "Low"
    } else if status == "Full" {
        "Full"
    } else {
        "Normal"
    };
    v.push(("capacity_level", level.into()));
    let mv = if st.voltage != UNKNOWN { st.voltage } else { 0 };
    v.push(("voltage_now", (mv * 1000).to_string()));
    if info.design_voltage != UNKNOWN {
        v.push(("voltage_min_design", (info.design_voltage * 1000).to_string()));
    }
    let design_v = if info.design_voltage != UNKNOWN && info.design_voltage != 0 { info.design_voltage } else { mv };
    let rate = if st.rate == UNKNOWN { 0 } else { st.rate };
    let sign_rate = rate; // sysfs reports magnitudes; direction is in `status`
    // mWh batteries report energy/power; mAh ones charge/current; the other family is derived.
    let (e_now, e_full, e_design, p_now, c_now, c_full, c_design, i_now);
    if info.unit == 0 {
        e_now = rem * 1000;
        e_full = full * 1000;
        e_design = info.design_cap * 1000;
        p_now = sign_rate * 1000;
        let vv = mv.max(1);
        c_now = rem * 1_000_000 / vv;
        c_full = full * 1_000_000 / vv;
        c_design = info.design_cap * 1_000_000 / design_v.max(1);
        i_now = sign_rate * 1_000_000 / vv;
    } else {
        c_now = rem * 1000;
        c_full = full * 1000;
        c_design = info.design_cap * 1000;
        i_now = sign_rate * 1000;
        e_now = rem * mv;
        e_full = full * design_v;
        e_design = info.design_cap * design_v;
        p_now = sign_rate * mv;
    }
    for (k, val) in [
        ("energy_now", e_now),
        ("energy_full", e_full),
        ("energy_full_design", e_design),
        ("power_now", p_now),
        ("charge_now", c_now),
        ("charge_full", c_full),
        ("charge_full_design", c_design),
        ("current_now", i_now),
    ] {
        v.push((k, val.to_string()));
    }
    if let Some(c) = info.cycles {
        v.push(("cycle_count", c.to_string()));
    }
    v.push(("model_name", info.model.clone()));
    v.push(("manufacturer", info.oem.clone()));
    v.push(("serial_number", info.serial.clone()));
    v
}

fn make_info(idx: usize, devpath: &str, name: &str, ac: bool, held: Option<&mut aml::Interp>) -> DeviceInfo {
    let mut d = DeviceInfo::new(&format!("{devpath}/power_supply/{name}"), "power_supply");
    let boot_scan = held.is_some();
    let snap = snapshot_in(idx, held);
    if boot_scan {
        // Read while the firmware may not be fully up (EC regions are connected later): show it in the uevent environment, but
        // do not let the sysfs attributes serve this first reading for a second afterwards.
        if let Some(x) = SUPPLIES.lock().get_mut(idx) {
            x.last_poll = 0;
            x.state = None;
            x.info = None;
        }
    }
    d = d.env("POWER_SUPPLY_NAME", name);
    for (k, v) in &snap {
        d = d.env(&format!("POWER_SUPPLY_{}", k.to_ascii_uppercase()), v.clone());
    }
    let mut names: Vec<&'static str> = snap.iter().map(|x| x.0).collect();
    if ac && names.is_empty() {
        names = alloc::vec!["type", "online"];
    }
    // Present attributes follow the supply's kind; those a battery lacks (no battery inserted) read as errors.
    let all: &[&'static str] = if ac {
        &["type", "online"]
    } else {
        &[
            "type", "present", "status", "technology", "capacity", "capacity_level", "voltage_now", "voltage_min_design", "energy_now", "energy_full", "energy_full_design", "power_now", "charge_now", "charge_full",
            "charge_full_design", "current_now", "cycle_count", "model_name", "manufacturer", "serial_number",
        ]
    };
    for &a in all {
        d = d.dynattr(a, move || snapshot(idx).into_iter().find(|x| x.0 == a).map(|x| x.1).unwrap_or_default());
    }
    d
}

pub fn scan(i: &mut aml::Interp) {
    let mut list = SUPPLIES.lock();
    let mut nbat = 0;
    for d in devices::devices().iter() {
        let ac = d.hid == "ACPI0003";
        if !ac && d.hid != "PNP0C0A" {
            continue;
        }
        let name = if ac { "AC".to_string() } else { format!("BAT{nbat}") };
        if !ac {
            nbat += 1;
        }
        list.push(Supply { node: d.node, name, ac, devpath: d.devpath.clone(), info: None, last_poll: 0, state: None });
    }
    let n = list.len();
    let meta: Vec<(usize, String, String, bool)> = list.iter().enumerate().map(|(k, s)| (k, s.devpath.clone(), s.name.clone(), s.ac)).collect();
    drop(list);
    for (k, p, name, ac) in meta {
        devreg::register(make_info(k, &p, &name, ac, Some(&mut *i)));
    }
    if n > 0 {
        println!("acpi: {n} power supply device(s): /sys/class/power_supply");
    }
}

/// A notification arrived for `node` (or for something that may change every supply).
pub fn changed(node: Option<NodeId>) {
    let metas: Vec<(usize, String, String, bool)> = {
        let mut s = SUPPLIES.lock();
        let mut m = Vec::new();
        for (k, x) in s.iter_mut().enumerate() {
            if node.is_none_or(|n| n == x.node) || x.ac != (node == Some(x.node)) && node.is_some() {
                x.last_poll = 0;
                x.info = None;
                m.push((k, x.devpath.clone(), x.name.clone(), x.ac));
            }
        }
        m
    };
    for (k, p, name, ac) in metas {
        let info = make_info(k, &p, &name, ac, None);
        devreg::register(info.clone());
        devreg::emit("change", &info);
    }
}

static BATTERY_CRITICAL_SENT: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Every few seconds: a battery that is discharging and at its critical level (the firmware's own flag or the
/// `low` design capacity) starts an orderly power-off, unless `thermal.nocrt` is set.
pub fn poll_critical() {
    if super::thermal::NOCRT.load(Ordering::Relaxed) || BATTERY_CRITICAL_SENT.load(Ordering::Relaxed) {
        return;
    }
    let nodes: Vec<NodeId> = SUPPLIES.lock().iter().filter(|x| !x.ac).map(|x| x.node).collect();
    for node in nodes {
        let Some(Some((Some(info), Some(st)))) = super::try_with_tick(|i| if i.sta(node) & 0x10 == 0 { None } else { Some((read_info(i, node), read_state(i, node))) }) else { continue };
        let rem = if st.remaining == UNKNOWN { u64::MAX } else { st.remaining };
        let known = |x: u64| x != UNKNOWN && x != 0;
        let critical = st.state & 4 != 0 || (known(info.low) && rem <= info.low);
        if st.state & 1 != 0 && critical && !BATTERY_CRITICAL_SENT.swap(true, Ordering::Relaxed) {
            println!("acpi: battery is critically low while discharging: requesting shutdown");
            super::button::request_shutdown();
        }
    }
}

pub fn shutdown() {
    BATTERY_CRITICAL_SENT.store(false, Ordering::Relaxed);
    *SUPPLIES.lock() = Vec::new();
}

#[allow(dead_code)]
fn _a(_: Arc<()>) {}
