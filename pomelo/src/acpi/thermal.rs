// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! ACPI thermal zones and fans as /sys/class/thermal, with the critical-trip shutdown request.

use super::aml::{self, NodeId};
use super::devices;
use crate::drivers::devreg::{self, DeviceInfo};
use crate::sync::Spinlock;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

struct Zone {
    node: NodeId,
    last_mc: Option<i64>,
}

static ZONES: Spinlock<Vec<Zone>> = Spinlock::new(Vec::new());
static CRITICAL_SENT: AtomicBool = AtomicBool::new(false);
/// `thermal.nocrt=1` on the command line: log the critical trip but do not shut down (debugging).
pub static NOCRT: AtomicBool = AtomicBool::new(false);

/// Deci-Kelvin to millidegrees Celsius.
fn dk_to_mc(dk: u64) -> i64 {
    dk as i64 * 100 - 273_150
}

fn trips(i: &mut aml::Interp, node: NodeId) -> Vec<(&'static str, i64)> {
    let mut v = Vec::new();
    for (m, t) in [("_CRT", "critical"), ("_HOT", "hot"), ("_PSV", "passive")] {
        if let Some(x) = i.eval_int(node, m) {
            v.push((t, dk_to_mc(x)));
        }
    }
    for n in 0..10 {
        if let Some(x) = i.eval_int(node, &format!("_AC{n}")) {
            v.push(("active", dk_to_mc(x)));
        }
    }
    v
}

fn temp_of(node: NodeId) -> Option<i64> {
    super::with(|i| i.eval_int(node, "_TMP")).flatten().map(dk_to_mc)
}

pub fn scan(i: &mut aml::Interp) {
    let mut zones = ZONES.lock();
    let mut infos = Vec::new();
    let mut n = 0;
    let tz: Vec<NodeId> = (0..i.nodes_len()).filter(|&k| matches!(i.kind(k), Some(aml::Kind::Obj(aml::DevKind::Thermal)))).collect();
    for node in tz {
        if i.child(node, "_TMP").is_none() {
            continue;
        }
        let parent_path = devices::dev_path_of(i.parent_of(node)).unwrap_or_else(|| "/devices/LNXSYSTM:00".into());
        let name = format!("thermal_zone{n}");
        let mut d = DeviceInfo::new(&format!("{parent_path}/{name}"), "thermal")
            .attr("type", "acpitz")
            .attr("mode", "enabled")
            .attr("policy", "step_wise")
            .dynattr("temp", move || temp_of(node).map(|t| t.to_string()).unwrap_or_default());
        for (k, (t, v)) in trips(i, node).into_iter().enumerate() {
            d = d.attr(&format!("trip_point_{k}_type"), t).attr(&format!("trip_point_{k}_temp"), v.to_string());
        }
        infos.push(d);
        zones.push(Zone { node, last_mc: None });
        n += 1;
    }
    // Fans: PNP0C0B (on/off through power resources) and ACPI4000 (fine-grained _FST).
    let mut nfan = 0;
    for d in devices::devices().iter().filter(|d| d.hid == "PNP0C0B" || d.hid == "INT3404" || d.hid == "ACPI0006") {
        let node = d.node;
        let max = i.eval_child(node, "_FPS", &[]).and_then(|r| r.ok()).and_then(|v| if let aml::Val::Pkg(p) = v { Some(p.borrow().len().saturating_sub(1)) } else { None }).unwrap_or(1);
        let info = DeviceInfo::new(&format!("{}/cooling_device{nfan}", d.devpath), "thermal")
            .attr("type", "Fan")
            .attr("max_state", max.to_string())
            .dynattr("cur_state", move || {
                super::with(|i| match i.eval_child(node, "_FST", &[]) {
                    Some(Ok(aml::Val::Pkg(p))) => p.borrow().get(2).and_then(|v| v.as_int()).map(|s| s.to_string()),
                    _ => i.eval_int(node, "_STA").map(|s| (s & 1).to_string()),
                })
                .flatten()
                .unwrap_or_default()
            });
        infos.push(info);
        nfan += 1;
    }
    drop(zones);
    for d in &infos {
        devreg::register(d.clone());
    }
    if n + nfan > 0 {
        println!("acpi: {n} thermal zone(s), {nfan} fan(s): /sys/class/thermal");
    }
}

/// Look at every zone: log changes and ask for an orderly shutdown at the critical trip.
pub fn poll() {
    let nodes: Vec<NodeId> = ZONES.lock().iter().map(|z| z.node).collect();
    for (k, node) in nodes.into_iter().enumerate() {
        let Some(t) = super::try_with_tick(|i| {
            let tmp = i.eval_int(node, "_TMP").map(dk_to_mc);
            (tmp, i.eval_int(node, "_CRT").map(dk_to_mc))
        }) else {
            return;
        };
        let (Some(t), crt) = t else { continue };
        let mut z = ZONES.lock();
        if let Some(zone) = z.get_mut(k) {
            if zone.last_mc.is_none_or(|l| (l - t).abs() >= 5000) {
                zone.last_mc = Some(t);
                if super::debug() > 0 {
                    println!("acpi: thermal zone {k}: {} mC", t);
                }
            }
        }
        if let Some(c) = crt {
            if t >= c && NOCRT.load(Ordering::Relaxed) {
                if !CRITICAL_SENT.swap(true, Ordering::Relaxed) {
                    println!("acpi: thermal zone {k} at {t} mC reached the critical trip ({c} mC): thermal.nocrt set, not shutting down");
                }
            } else if t >= c && !CRITICAL_SENT.swap(true, Ordering::Relaxed) {
                println!("acpi: thermal zone {k} at {t} mC reached the critical trip ({c} mC): requesting shutdown");
                super::button::request_shutdown();
            }
        }
    }
}

pub fn changed() {
    // Trips may have moved: re-register is not needed for temperatures (evaluated on read); tell userspace.
    let _ = String::new();
}

pub fn shutdown() {
    *ZONES.lock() = Vec::new();
    CRITICAL_SENT.store(false, Ordering::Relaxed);
}
