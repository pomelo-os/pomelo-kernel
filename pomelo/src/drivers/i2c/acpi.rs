// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! ACPI-driven I2C: platform DesignWare controllers and the clients firmware describes.
//!
//! UNTESTED ON REAL HARDWARE.  Verified only against synthetic SSDTs on QEMU (tools/i2cgpio-test.py)
//! and the software models in selftest.rs.
//!
//! Firmware describes a touchpad as `Device (TPD0) { _HID "ELAN0001", _CID "PNP0C50", _CRS {
//! I2cSerialBusV2 (0x15, ..., "\\_SB.PCI0.I2C1"), GpioInt (...) } }` and the HID descriptor
//! register through `_DSM`.  This file resolves the controller path to an adapter, adds the client
//! and, for HID-over-I2C, hands the description to `hid::register_platform`.
//!
//! References: drivers/i2c/i2c-core-acpi.c, drivers/hid/i2c-hid/i2c-hid-acpi.c,
//! drivers/acpi/acpi_lpss.c (LPSS reset release), drivers/i2c/busses/i2c-designware-platdrv.c.

use super::*;
use crate::acpi::{self, aml, AcpiDevice};
use alloc::rc::Rc;
use alloc::string::ToString;
use core::cell::RefCell;
use core::sync::atomic::AtomicBool;

/// `acpi.noi2c=1`: do not enumerate anything from ACPI.
pub static NO_ACPI: AtomicBool = AtomicBool::new(false);

/// ACPI ids of platform DesignWare I2C controllers (acpi_lpss.c / i2c-designware-platdrv.c).
pub const DW_HIDS: &[&str] = &[
    "INT33C2", "INT33C3", "INT3432", "INT3433", "INT3442", "INT3443", "INT3444", "INT3445", "INT3446", "INT3447", "INT34B0", "INT34B1", "INT34B2", "INT34B3", "INT34B4", "INT34B5", "INT34B6", "INT34B7",
    "80860F41", "808622C1", "AMD0010", "AMDI0010", "AMDI0510", "APMC0D0F", "HISI02A1", "HISI02A2", "HYGO0010", "MSFT8000",
];

/// Devices whose `_CID` makes them HID-over-I2C.
pub const HID_I2C_IDS: &[&str] = &["PNP0C50", "ACPI0C50"];

/// LPSS private "reset" register (acpi_lpss.c LPSS_PRIV_RESETS): both bits set = out of reset.
const LPSS_PRIV: u32 = 0x800;
const LPSS_RESETS: u32 = 0x04;

static PCI_ADAPTERS: Spinlock<Vec<(u32, (u8, u8, u8))>> = Spinlock::new(Vec::new());
static NODE_ADAPTERS: Spinlock<Vec<(u32, aml::NodeId)>> = Spinlock::new(Vec::new());

/// A PCI-attached adapter (`dw`, `i801`): firmware refers to it by `_ADR`.
pub fn note_pci(nr: u32, bdf: (u8, u8, u8)) {
    PCI_ADAPTERS.lock().push((nr, bdf));
}

/// Canonical ACPI path of a controller -> adapter number, for AML operation regions (the
/// interpreter cannot be re-entered from a region handler, so this is prepared in advance).
static PATH_MAP: Spinlock<Vec<(String, u32)>> = Spinlock::new(Vec::new());
static EVAL_HOOKS: Spinlock<Vec<String>> = Spinlock::new(Vec::new());

/// `acpi.eval=<path>[,<path>...]`: evaluate these objects at the end of ACPI enumeration and
/// print the result (test and diagnostics aid, e.g. a method that reads a sensor through AML).
pub fn add_eval_hooks(v: &str) {
    for p in v.split(',').filter(|p| !p.is_empty()) {
        EVAL_HOOKS.lock().push(p.to_string());
    }
}

fn run_eval_hooks() {
    let hooks = core::mem::take(&mut *EVAL_HOOKS.lock());
    for h in hooks {
        let r = acpi::with(|i| match i.find(aml::ROOT, &h) {
            Some(n) => match i.eval(n, &[]) {
                Ok(aml::Val::Buf(b)) => {
                    let b = b.borrow();
                    alloc::format!("Buffer({}) {}", b.len(), b.iter().take(24).map(|x| alloc::format!("{x:02x}")).collect::<Vec<_>>().join(" "))
                }
                Ok(v) => alloc::format!("{v}"),
                Err(e) => alloc::format!("error: {e}"),
            },
            None => "not found".to_string(),
        });
        println!("acpi-eval: {h} = {}", r.unwrap_or_else(|| "interpreter busy".to_string()));
    }
}

/// Rebuild `PATH_MAP`: every ACPI device that is an adapter (platform controller or PCI function).
fn refresh_map() {
    let devs = acpi::devices();
    let map: Vec<(String, u32)> = acpi::with(|i| {
        let mut out = Vec::new();
        for d in devs.iter() {
            if let Some(&(nr, _)) = NODE_ADAPTERS.lock().iter().find(|(_, n)| *n == d.node) {
                out.push((d.path.clone(), nr));
            } else if d.adr.is_some() {
                if let Some(bdf) = pci_of_node(i, d.node, 0) {
                    if let Some(&(nr, _)) = PCI_ADAPTERS.lock().iter().find(|(_, b)| *b == bdf) {
                        out.push((d.path.clone(), nr));
                    }
                }
            }
        }
        out
    })
    .unwrap_or_default();
    *PATH_MAP.lock() = map;
}

/// Operation region access (SMBus / GenericSerialBus): Linux i2c-core-acpi.c
/// `i2c_acpi_space_handler`; the status byte gets the negative errno like there.
pub fn aml_serial(req: &aml::SerialReq, buf: &mut [u8]) -> Option<()> {
    let nr = PATH_MAP.lock().iter().find(|(p, _)| *p == req.controller).map(|(_, n)| *n)?;
    let bus = bus(nr)?;
    if buf.len() < 2 {
        return None;
    }
    let (addr, cmd) = if req.space == aml::space::SMBUS { ((req.command >> 8) as u16 & 0x7f, req.command as u8) } else { (req.addr, req.command as u8) };
    if req.ten_bit || addr > 0x7f {
        buf[0] = (-(EOPNOTSUPP.0 as i32)) as u8;
        return Some(());
    }
    let write = req.write;
    let mut d = SmbusData::new();
    let r: Result<(), Errno> = match req.attrib {
        0x02 => bus.smbus(addr, 0, write, 0, SMBUS_QUICK, &mut d, 1),
        0x04 | 0x06 => {
            let size = if req.attrib == 0x04 { SMBUS_BYTE } else { SMBUS_BYTE_DATA };
            d.block[0] = buf.get(2).copied().unwrap_or(0);
            let r = bus.smbus(addr, 0, write, cmd, size, &mut d, 1);
            if r.is_ok() && !write {
                buf[1] = 1;
                if let Some(b) = buf.get_mut(2) {
                    *b = d.byte();
                }
            }
            r
        }
        0x08 | 0x0c => {
            let size = if req.attrib == 0x08 { SMBUS_WORD_DATA } else { SMBUS_PROC_CALL };
            if buf.len() >= 4 {
                d.set_word(u16::from_le_bytes([buf[2], buf[3]]));
            }
            let r = bus.smbus(addr, 0, write, cmd, size, &mut d, 1);
            if r.is_ok() && (!write || req.attrib == 0x0c) && buf.len() >= 4 {
                buf[1] = 2;
                buf[2..4].copy_from_slice(&d.word().to_le_bytes());
            }
            r
        }
        0x0a => {
            let n = buf[1] as usize;
            if write {
                if n == 0 || n > SMBUS_BLOCK_MAX || buf.len() < 2 + n {
                    Err(EINVAL)
                } else {
                    d.block[0] = n as u8;
                    d.block[1..1 + n].copy_from_slice(&buf[2..2 + n]);
                    bus.smbus(addr, 0, true, cmd, SMBUS_BLOCK_DATA, &mut d, 1)
                }
            } else {
                let r = bus.smbus(addr, 0, false, cmd, SMBUS_BLOCK_DATA, &mut d, 1);
                if r.is_ok() {
                    let n = (d.block[0] as usize).min(SMBUS_BLOCK_MAX).min(buf.len() - 2);
                    buf[1] = n as u8;
                    buf[2..2 + n].copy_from_slice(&d.block[1..1 + n]);
                }
                r
            }
        }
        0x0b => {
            // AttribBytes(n): register pointer then n bytes (Linux acpi_gsb_i2c_{read,write}_bytes).
            let n = req.acc_len as usize;
            if n == 0 || buf.len() < 2 + n {
                Err(EINVAL)
            } else if write {
                let mut w = Vec::with_capacity(n + 1);
                w.push(cmd);
                w.extend_from_slice(&buf[2..2 + n]);
                let mut m = [Msg::write(addr, &w)];
                bus.transfer(&mut m, 1).and_then(|k| if k == 1 { Ok(()) } else { Err(EIO) })
            } else {
                let mut m = [Msg::write(addr, &[cmd]), Msg::read(addr, n)];
                bus.transfer(&mut m, 1).and_then(|k| if k == 2 { Ok(()) } else { Err(EIO) }).map(|_| {
                    buf[1] = n as u8;
                    buf[2..2 + n].copy_from_slice(&m[1].buf);
                })
            }
        }
        // Linux does not implement these for I2C either.
        _ => return None,
    };
    buf[0] = match r {
        Ok(()) => 0,
        Err(e) => (-(e.0 as i32)) as u8,
    };
    Some(())
}

pub fn shutdown() {
    *PATH_MAP.lock() = Vec::new();
    *EVAL_HOOKS.lock() = Vec::new();
    *PCI_ADAPTERS.lock() = Vec::new();
    *NODE_ADAPTERS.lock() = Vec::new();
}

/// UUID 3CDFF6F7-4267-4555-AD05-B30A3D8938DE in `_DSM` byte order.
pub const HID_I2C_DSM_UUID: [u8; 16] = [0xf7, 0xf6, 0xdf, 0x3c, 0x67, 0x42, 0x55, 0x45, 0xad, 0x05, 0xb3, 0x0a, 0x3d, 0x89, 0x38, 0xde];

/// `_DSM(uuid, rev, func, {})` as an integer.
pub fn dsm_int(i: &mut aml::Interp, node: aml::NodeId, uuid: &[u8; 16], rev: u64, func: u64) -> Option<u64> {
    let args = [
        aml::Val::Buf(Rc::new(RefCell::new(uuid.to_vec()))),
        aml::Val::Int(rev),
        aml::Val::Int(func),
        aml::Val::Pkg(Rc::new(RefCell::new(Vec::new()))),
    ];
    match i.eval_child(node, "_DSM", &args)? {
        Ok(v) => v.as_int(),
        Err(e) => {
            println!("acpi-i2c: {}._DSM({func}) failed: {e}", i.path_of(node));
            None
        }
    }
}

/// PCI (bus, dev, func) of an ACPI device with an `_ADR`, following its parents up to the host
/// bridge (bridges: the secondary bus number is read from configuration space).
pub fn pci_of_node(i: &mut aml::Interp, node: aml::NodeId, depth: u32) -> Option<(u8, u8, u8)> {
    if depth > 8 {
        return None;
    }
    let adr = i.eval_int(node, "_ADR")?;
    let (dev, func) = (((adr >> 16) & 0x1f) as u8, (adr & 7) as u8);
    let parent = i.parent_of(node);
    if parent == aml::ROOT {
        return None;
    }
    let hid = i.id_string(parent, "_HID").unwrap_or_default();
    let cid = i.id_string(parent, "_CID").unwrap_or_default();
    let is_host = ["PNP0A03", "PNP0A08"].iter().any(|h| *h == hid || *h == cid);
    let bus = if is_host {
        i.eval_int(parent, "_BBN").unwrap_or(0) as u8
    } else {
        let (pb, pd, pf) = pci_of_node(i, parent, depth + 1)?;
        crate::drivers::pci::config_read(pb, pd, pf, 0x19, 8)? as u8
    };
    Some((bus, dev, func))
}

/// The adapter a controller path (as in a `ResourceSource`) names.
pub fn adapter_for_path(i: &mut aml::Interp, path: &str) -> Option<u32> {
    let node = i.find(aml::ROOT, path)?;
    if let Some(&(nr, _)) = NODE_ADAPTERS.lock().iter().find(|(_, n)| *n == node) {
        return Some(nr);
    }
    let bdf = pci_of_node(i, node, 0)?;
    PCI_ADAPTERS.lock().iter().find(|(_, b)| *b == bdf).map(|(nr, _)| *nr)
}

fn has_id(d: &AcpiDevice, ids: &[&str]) -> bool {
    ids.iter().any(|h| d.hid == *h || d.cids.iter().any(|c| c == h))
}

/// Start the DesignWare controllers described as ACPI platform devices.
fn probe_controllers(devs: &[AcpiDevice]) {
    for d in devs {
        if !has_id(d, DW_HIDS) {
            continue;
        }
        let Some((addr, len)) = d.resources.iter().find_map(|r| match r {
            aml::resource::Resource::Mem { min, len, .. } if *len >= 0x100 => Some((*min, *len)),
            _ => None,
        }) else {
            println!("acpi-i2c: {} ({}) has no memory resource", d.path, d.hid);
            continue;
        };
        // Power the function up the way the OS would (`_PS0`), best effort.
        acpi::with(|i| {
            if let Some(ps0) = i.child(d.node, "_PS0") {
                if let Err(e) = i.eval(ps0, &[]) {
                    println!("acpi-i2c: {}._PS0 failed: {e}", d.path);
                }
            }
        });
        let map_len = len.min(0x1000);
        // Safety: a range the firmware assigned to this device; AML region checks do not apply
        // because this is a driver mapping, the same trust as a PCI BAR.
        let Some(base) = (unsafe { crate::mm::paging::ioremap(addr, map_len) }) else {
            println!("acpi-i2c: {}: cannot map {addr:#x}+{map_len:#x}", d.path);
            continue;
        };
        let regs: Arc<dyn dw::Regs> = Arc::new(dw::Mmio::new(base, map_len));
        let lpss = matches!(d.hid.as_str(), "80860F41" | "808622C1" | "INT33C2" | "INT33C3");
        if lpss && regs.read(dw::IC_COMP_TYPE) != dw::COMP_TYPE_DW && map_len >= (LPSS_PRIV + 8) as u64 {
            // Baytrail/Haswell LPSS: the block sits in reset until its private register is written.
            println!("acpi-i2c: {} ({}): releasing LPSS reset", d.path, d.hid);
            regs.write(LPSS_PRIV + LPSS_RESETS, 3);
        }
        let name = alloc::format!("Synopsys DesignWare I2C adapter ({} {})", d.hid, d.dirname);
        match dw::DesignWare::new(regs.clone(), &name, &d.devpath) {
            Ok(dwc) => {
                println!("acpi-i2c: {} ({}) mem {addr:#x}+{len:#x}: DesignWare controller (untested hardware)", d.path, d.hid);
                let bus = add_adapter(Arc::new(dwc));
                NODE_ADAPTERS.lock().push((bus.nr, d.node));
            }
            Err(_) => println!("acpi-i2c: {} ({}) mem {addr:#x}: not a DesignWare block (type register {:#x})", d.path, d.hid, regs.read(dw::IC_COMP_TYPE)),
        }
    }
}

/// The attention line of a device: the first GpioInt (or its Interrupt) in `_CRS`.
fn attn_of(d: &AcpiDevice) -> (Option<(String, u16, bool)>, String) {
    for r in &d.resources {
        match r {
            aml::resource::Resource::Gpio { interrupt: true, pins, source, edge, active_low, .. } if !pins.is_empty() => {
                return (Some((source.clone(), pins[0], *active_low)), alloc::format!("GpioInt pin {} on {} {} {}", pins[0], source, if *edge { "edge" } else { "level" }, if *active_low { "low" } else { "high" }));
            }
            aml::resource::Resource::ExtIrq { irqs, .. } if !irqs.is_empty() => return (None, alloc::format!("interrupt GSI {}", irqs[0])),
            _ => {}
        }
    }
    (None, "no interrupt resource".to_string())
}

/// Look at every ACPI device with an I2C serial bus resource and bind it.  Called once after the
/// namespace is scanned (adapters from PCI exist by then).
pub fn enumerate() {
    if NO_ACPI.load(Ordering::Relaxed) {
        println!("acpi-i2c: disabled by acpi.noi2c=1");
        return;
    }
    probe_controllers(&acpi::devices());
    refresh_map();
    enumerate_clients();
    // Handlers for the bus regions are in place: tell the firmware (`_REG`).
    acpi::with(|i| {
        i.connect_space(aml::space::SMBUS, None);
        i.connect_space(aml::space::SERIAL, None);
    });
    run_eval_hooks();
}

/// Test aid (`i2c.selftest=acpi`): declare that the ACPI device at `path` is adapter `nr`.
pub fn note_path(nr: u32, path: &str) -> bool {
    match acpi::with(|i| i.find(aml::ROOT, path)).flatten() {
        Some(node) => {
            NODE_ADAPTERS.lock().push((nr, node));
            refresh_map();
            true
        }
        None => false,
    }
}

/// Bind the I2C clients firmware describes.  Safe to repeat: known clients are skipped.
pub fn enumerate_clients() {
    let devs = acpi::devices();
    let (mut seen, mut bound) = (0, 0);
    for d in devs.iter() {
        for r in &d.resources {
            let aml::resource::Resource::I2c { addr, speed, ten_bit, slave, source } = r else { continue };
            if *slave {
                continue;
            }
            seen += 1;
            let (attn, attn_text) = attn_of(d);
            let is_hid = has_id(d, HID_I2C_IDS);
            let nr = acpi::with(|i| adapter_for_path(i, source)).flatten();
            let Some(nr) = nr else {
                println!("acpi-i2c: {} {} addr {addr:#04x} {speed} Hz on {source}: no adapter for that controller ({})", d.path, d.hid, attn_text);
                continue;
            };
            let Some(bus) = bus(nr) else { continue };
            println!("acpi-i2c: {} {} addr {addr:#04x}{} {speed} Hz on {source} -> i2c-{nr}; {attn_text}{}", d.path, d.hid, if *ten_bit { " (10-bit)" } else { "" }, if is_hid { "; HID over I2C" } else { "" });
            if *ten_bit || *addr > 0x7f {
                println!("acpi-i2c: {}: 10-bit addresses are not supported, not bound", d.path);
                continue;
            }
            if bus.clients.lock().iter().any(|c| c.addr == *addr) {
                continue; // a device cannot be described twice
            }
            if !is_hid {
                bus.add_client(*addr, &d.hid, false);
                println!("acpi-i2c: {}-{:04x} {}: no kernel driver for this ACPI id (reachable through /dev/i2c-{nr})", nr, addr, d.hid);
                continue;
            }
            let reg = acpi::with(|i| dsm_int(i, d.node, &HID_I2C_DSM_UUID, 1, 1)).flatten();
            match reg {
                Some(reg) if reg <= 0xffff => {
                    hid::register_platform(hid::Platform { adapter: nr, addr: *addr, hid_reg: reg as u16, path: d.path.clone(), attn });
                    bound += 1;
                }
                other => println!("acpi-i2c: {}: _DSM for the HID descriptor address returned {:?}; not bound", d.path, other),
            }
        }
    }
    println!("acpi-i2c: {seen} I2C client(s) described by firmware, {bound} handed to i2c-hid");
}

