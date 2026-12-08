// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! ACPI-driven SPI: DesignWare controllers described as platform devices, and the clients firmware
//! describes with `SpiSerialBusV2` (drivers/spi/spi.c acpi_spi_add_resource).
//!
//! UNTESTED ON REAL HARDWARE.  Clients without a kernel driver get `/dev/spidevB.C` (root only),
//! like Linux's `spidev` with an ACPI id would.  Nothing here touches SPI flash controllers.

use super::*;
use crate::acpi::{self, aml, AcpiDevice};

static DW_CLOCK: AtomicU32 = AtomicU32::new(100_000_000);

/// `spi.dw_clock=<Hz>`: the DesignWare input clock (Linux gets it from a clk; ACPI has no portable way).
pub fn set_clock(v: &str) {
    match v.parse::<u32>() {
        Ok(hz) if hz >= 1_000_000 => DW_CLOCK.store(hz, Ordering::Relaxed),
        _ => println!("spi: spi.dw_clock={v} ignored (want Hz, at least 1000000)"),
    }
}

pub fn dw_clock() -> u32 {
    DW_CLOCK.load(Ordering::Relaxed)
}

static NODE_BUS: Spinlock<Vec<(u32, aml::NodeId)>> = Spinlock::new(Vec::new());

pub fn note_controller(nr: u32, node: aml::NodeId) {
    NODE_BUS.lock().push((nr, node));
}

/// Test aid (`spi.selftest=acpi`): declare that the ACPI device at `path` is bus `nr`.
pub fn note_path(nr: u32, path: &str) -> bool {
    match acpi::with(|i| i.find(aml::ROOT, path)).flatten() {
        Some(n) => {
            note_controller(nr, n);
            true
        }
        None => false,
    }
}

pub fn shutdown() {
    *NODE_BUS.lock() = Vec::new();
}

/// Mode bits of a `SpiSerialBusV2` descriptor (acpi_spi_parse_resource).
pub fn mode_of(phase: u8, polarity: u8, cs_high: bool, three_wire: bool) -> u32 {
    let mut m = 0;
    if phase != 0 {
        m |= MODE_CPHA;
    }
    if polarity != 0 {
        m |= MODE_CPOL;
    }
    if cs_high {
        m |= MODE_CS_HIGH;
    }
    if three_wire {
        m |= MODE_3WIRE;
    }
    m
}

pub fn enumerate() {
    if crate::drivers::i2c::acpi::NO_ACPI.load(Ordering::Relaxed) {
        return;
    }
    for d in acpi::devices().iter() {
        let ids: Vec<&str> = core::iter::once(d.hid.as_str()).chain(d.cids.iter().map(|c| c.as_str())).collect();
        if let Some(ip) = ids.iter().find_map(|h| dw::is_dw_hid(h)) {
            dw::probe(d, ip);
        } else if ids.iter().any(|h| dw::is_pxa2xx_hid(h)) {
            println!("spi: {} ({}) is an Intel LPSS SSP controller (spi-pxa2xx); not supported", d.path, d.hid);
        }
    }
    enumerate_clients();
}

/// Add the clients described by `SpiSerialBusV2` resources.  Safe to repeat.
pub fn enumerate_clients() {
    let devs = acpi::devices();
    let (mut seen, mut added) = (0, 0);
    for d in devs.iter() {
        add_client(d, &mut seen, &mut added);
    }
    if seen > 0 {
        println!("spi-acpi: {seen} SPI client(s) described by firmware, {added} added");
    }
}

fn add_client(d: &AcpiDevice, seen: &mut u32, added: &mut u32) {
    for r in &d.resources {
        let aml::resource::Resource::Spi { speed, bits, phase, polarity, select, source, three_wire, cs_high, slave } = r else { continue };
        if *slave {
            continue;
        }
        *seen += 1;
        let node = acpi::with(|i| i.find(aml::ROOT, source)).flatten();
        let nr = node.and_then(|n| NODE_BUS.lock().iter().find(|(_, x)| *x == n).map(|(nr, _)| *nr));
        let Some(bus) = nr.and_then(bus) else {
            println!("spi-acpi: {} {} cs {select} on {source}: no controller for that path", d.path, d.hid);
            continue;
        };
        if bus.devices().iter().any(|x| x.cs == *select) {
            continue;
        }
        let mode = mode_of(*phase, *polarity, *cs_high, *three_wire);
        let cfg = Cfg { mode, bits: if *bits == 0 { 8 } else { *bits }, speed_hz: if *speed == 0 { bus.ctlr.max_speed_hz() } else { *speed } };
        match bus.add_device(*select, &d.hid, cfg, false) {
            Ok(_) => {
                *added += 1;
                println!("spi-acpi: {} {} on {source} -> spi{}.{select}: no kernel driver for this ACPI id (reachable through /dev/spidev{}.{select})", d.path, d.hid, bus.nr, bus.nr);
            }
            Err(e) => println!("spi-acpi: {} {} cs {select}: cannot add (errno {}; mode {mode:#x} not supported by {}?)", d.path, d.hid, e.0, bus.ctlr.name()),
        }
    }
}
