// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Enumeration of ACPI-described devices and their /sys/devices/LNXSYSTM:00 tree.
//!
//! `devices()` / `resources()` are the API for drivers that need firmware descriptions (I2C-HID
//! touchpads: the `I2c` resource names the controller and the slave address, the `Gpio`
//! resource the interrupt line).

use super::aml::{self, resource::Resource, NodeId};
use crate::drivers::devreg::{self, DeviceInfo};
use crate::sync::Spinlock;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;

#[derive(Clone, Debug)]
pub struct AcpiDevice {
    /// Handle for `resources()`.
    pub node: NodeId,
    /// Namespace path, `\_SB_.PCI0.I2C1.TPD0`.
    pub path: String,
    pub hid: String,
    pub cids: Vec<String>,
    pub uid: Option<String>,
    pub adr: Option<u64>,
    pub status: u32,
    /// Directory name below /sys/devices/LNXSYSTM:00 (`PNP0C0A:00`).
    pub dirname: String,
    /// Full devpath.
    pub devpath: String,
    pub resources: Vec<Resource>,
}

static DEVICES: Spinlock<Option<Arc<Vec<AcpiDevice>>>> = Spinlock::new(None);
static REGISTERED: Spinlock<Vec<String>> = Spinlock::new(Vec::new());

/// All devices the firmware describes and reports present.
pub fn devices() -> Arc<Vec<AcpiDevice>> {
    DEVICES.lock().clone().unwrap_or_default()
}

/// Decoded `_CRS` of a device from `devices()`.
pub fn resources(node: NodeId) -> Vec<Resource> {
    devices().iter().find(|d| d.node == node).map(|d| d.resources.clone()).unwrap_or_default()
}

pub fn find_hid(hid: &str) -> Vec<AcpiDevice> {
    devices().iter().filter(|d| d.hid == hid || d.cids.iter().any(|c| c == hid)).cloned().collect()
}

fn show_res(r: &Resource) -> String {
    match r {
        Resource::Irq { mask, .. } => format!("irq mask {mask:#06x}"),
        Resource::ExtIrq { irqs, edge, active_low, .. } => format!("irq {irqs:?} {} {}", if *edge { "edge" } else { "level" }, if *active_low { "low" } else { "high" }),
        Resource::Dma { mask } => format!("dma mask {mask:#04x}"),
        Resource::Io { min, max, len } => format!("io {min:#06x}-{:#06x}", (*max as u32 + *len as u32).saturating_sub(1)),
        Resource::Mem { min, len, .. } => format!("mem {min:#010x}-{:#010x}", min + len.saturating_sub(1)),
        Resource::Address { kind, min, len, .. } => format!("addr kind {kind} {min:#x} len {len:#x}"),
        Resource::Gpio { interrupt, pins, source, .. } => format!("gpio {} pins {pins:?} on {source}", if *interrupt { "interrupt" } else { "io" }),
        Resource::I2c { addr, speed, source, .. } => format!("i2c addr {addr:#04x} {speed} Hz on {source}"),
        Resource::Spi { speed, select, source, .. } => format!("spi cs {select} {speed} Hz on {source}"),
        Resource::Uart { baud, source } => format!("uart {baud} baud on {source}"),
        Resource::Vendor(t) => format!("vendor {t:#x}"),
    }
}

/// Build the device list and register it with the device registry.
pub fn scan(i: &mut aml::Interp) {
    let mut out: Vec<AcpiDevice> = Vec::new();
    let mut counters: BTreeMap<String, u32> = BTreeMap::new();
    let mut dirs: BTreeMap<NodeId, String> = BTreeMap::new();
    for n in i.devices() {
        let sta = i.sta(n);
        if sta & 1 == 0 && sta & 8 == 0 {
            continue;
        }
        let hid = i.id_string(n, "_HID");
        let adr = i.eval_int(n, "_ADR");
        if hid.is_none() && adr.is_none() {
            continue;
        }
        let mut cids = Vec::new();
        match i.eval_child(n, "_CID", &[]) {
            Some(Ok(aml::Val::Pkg(p))) => {
                for v in p.borrow().iter() {
                    cids.extend(aml::id_from_val(v));
                }
            }
            Some(Ok(v)) => cids.extend(aml::id_from_val(&v)),
            _ => {}
        }
        let uid = i.eval_child(n, "_UID", &[]).and_then(|r| r.ok()).map(|v| match v {
            aml::Val::Int(x) => x.to_string(),
            other => other.as_string().unwrap_or_default(),
        });
        let hid_s = hid.clone().unwrap_or_else(|| "device".to_string());
        let c = counters.entry(hid_s.clone()).or_insert(0);
        let dirname = format!("{hid_s}:{:02x}", *c);
        *c += 1;
        // The parent directory is the nearest ancestor that is itself listed.
        let mut parent = i.parent_of(n);
        let mut base = String::from("/devices/LNXSYSTM:00");
        let mut guard = 0;
        while parent != aml::ROOT && guard < 64 {
            if let Some(d) = dirs.get(&parent) {
                base = out.iter().find(|x| x.node == parent).map(|x| x.devpath.clone()).unwrap_or_else(|| format!("{base}/{d}"));
                break;
            }
            parent = i.parent_of(parent);
            guard += 1;
        }
        let resources = match i.eval_child(n, "_CRS", &[]) {
            Some(Ok(aml::Val::Buf(b))) => aml::resource::parse(&b.borrow()),
            _ => Vec::new(),
        };
        dirs.insert(n, dirname.clone());
        out.push(AcpiDevice {
            node: n,
            path: i.path_of(n),
            hid: hid_s,
            cids,
            uid,
            adr,
            status: sta,
            devpath: format!("{base}/{dirname}"),
            dirname,
            resources,
        });
    }
    let mut reg = REGISTERED.lock();
    for d in &out {
        let res_text: String = d.resources.iter().map(|r| format!("{}\n", show_res(r))).collect();
        let mut info = DeviceInfo::new(&d.devpath, "acpi")
            .attr("path", d.path.clone())
            .attr("hid", d.hid.clone())
            .attr("status", d.status.to_string())
            .attr("modalias", format!("acpi:{}:{}", d.hid, d.cids.join(":")))
            .attr("resources", res_text)
            .env("MODALIAS", format!("acpi:{}:{}", d.hid, d.cids.join(":")));
        if let Some(u) = &d.uid {
            info = info.attr("uid", u.clone());
        }
        if let Some(a) = d.adr {
            info = info.attr("adr", format!("{a:#x}"));
        }
        reg.push(d.devpath.clone());
        devreg::register(info);
    }
    println!("acpi: {} device(s) in the namespace are present", out.len());
    if super::debug() > 0 {
        for d in &out {
            println!("acpi:   {} {} uid={:?} sta={:#x} {} resource(s)", d.path, d.hid, d.uid, d.status, d.resources.len());
        }
    }
    *DEVICES.lock() = Some(Arc::new(out));
}

pub fn dev_path_of(node: NodeId) -> Option<String> {
    devices().iter().find(|d| d.node == node).map(|d| d.devpath.clone())
}

pub fn shutdown() {
    let paths = core::mem::take(&mut *REGISTERED.lock());
    for p in paths {
        devreg::unregister(&p);
    }
    *DEVICES.lock() = None;
}
