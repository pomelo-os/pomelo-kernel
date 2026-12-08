// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! USB hubs (2.0 and, untested, 3.x): port power, change detection through the
//! status-change endpoint, reset and recursive enumeration of what is attached.

use super::xhci::{Xhci, delay_ms};
use super::{Class, DevInfo, IfaceInfo, SlotId};
use crate::errno::*;
use alloc::sync::Arc;
use core::any::Any;

pub struct Hub {
    slot: SlotId,
    ports: u8,
}

impl Class for Hub {
    fn removed(&self) {}

    fn data(&self, hc: &mut Xhci, slot: SlotId, _dci: usize, data: &[u8]) {
        // Bit n of the bitmap: port n changed (bit 0: the hub itself).
        for p in 1..=self.ports {
            let byte = data.get(p as usize / 8).copied().unwrap_or(0);
            if byte & (1 << (p % 8)) != 0 && !hc.hub_ports.contains(&(slot, p)) {
                hc.hub_ports.push_back((slot, p)); // looked at by the worker, one port per step
            }
        }
    }

    fn driver_name(&self) -> &'static str {
        "hub"
    }

    fn heavy(&self) -> bool {
        true // a status change leads to control transfers, port resets and enumeration
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

const PORT_CONNECTION: u16 = 1 << 0;
const PORT_ENABLE: u16 = 1 << 1;
const PORT_LOW_SPEED: u16 = 1 << 9;
const PORT_HIGH_SPEED: u16 = 1 << 10;

/// Class request to a hub port: GET_STATUS.
fn port_status(hc: &mut Xhci, hub: SlotId, port: u8) -> Result<(u16, u16), Errno> {
    let mut b = [0u8; 4];
    if hc.control(hub, 0xa3, 0, 0, port as u16, &mut b)? < 4 {
        return Err(EIO);
    }
    Ok((u16::from_le_bytes([b[0], b[1]]), u16::from_le_bytes([b[2], b[3]])))
}

fn port_feature(hc: &mut Xhci, hub: SlotId, port: u8, set: bool, feature: u16) -> Result<(), Errno> {
    hc.control(hub, 0x23, if set { 3 } else { 1 }, feature, port as u16, &mut []).map(|_| ())
}

pub fn bind(hc: &mut Xhci, id: SlotId, _gen: u32, iface: &IfaceInfo) -> Option<Arc<dyn Class>> {
    let (speed, depth) = {
        let s = hc.slot(id)?;
        (s.speed, s.depth)
    };
    if depth > 4 {
        println!("usb: hub too deep, ignored");
        return None;
    }
    let superspeed = speed >= 4;
    let mut d = [0u8; 16];
    let (ty, want) = if superspeed { (0x2a, 12) } else { (0x29, 9) };
    let n = hc.control(id, 0xa0, 6, ty << 8, 0, &mut d[..want]).ok()?;
    if n < 7 || d[2] == 0 {
        return None;
    }
    let ports = d[2].min(15);
    let think = if superspeed { 0 } else { ((u16::from_le_bytes([d[3], d[4]]) >> 5) & 3) as u8 };
    let pwr_good = (d[5] as u64 * 2).clamp(20, 500);
    hc.set_hub_info(id, ports, think).ok()?;
    if superspeed {
        let _ = hc.control(id, 0x20, 12, depth as u16, 0, &mut []);
    }
    for p in 1..=ports {
        let _ = port_feature(hc, id, p, true, 8); // PORT_POWER
    }
    delay_ms(pwr_good);
    let ep = iface.eps.iter().find(|e| e.attrs & 3 == 3 && e.addr & 0x80 != 0)?;
    let hub: Arc<dyn Class> = Arc::new(Hub { slot: id, ports });
    hc.start_continuous(id, ep.addr, hub.clone()).ok()?;
    // Whatever was plugged in before the hub came up.
    for p in 1..=ports {
        hc.hub_ports.push_back((id, p));
    }
    Some(hub)
}

/// Look at one downstream port: handle connect, disconnect and finished resets.
pub fn port_event(hc: &mut Xhci, hub: SlotId, port: u8) {
    let Ok((status, change)) = port_status(hc, hub, port) else { return };
    for bit in 0..5u16 {
        if change & (1 << bit) != 0 {
            let _ = port_feature(hc, hub, port, false, 16 + bit);
        }
    }
    let Some(h) = hc.slot(hub) else { return };
    let existing = h.children.get(port as usize - 1).copied().flatten();
    let connected = status & PORT_CONNECTION != 0;
    if existing.is_some() && (!connected || change & PORT_CONNECTION != 0) {
        if let Some(c) = existing {
            hc.remove_device(c);
        }
    } else if existing.is_some() {
        return;
    }
    if !connected {
        return;
    }
    // Reset the port and wait for the controller to report it done.
    if port_feature(hc, hub, port, true, 4).is_err() {
        return;
    }
    let mut status = status;
    let mut ok = false;
    for _ in 0..50 {
        delay_ms(10);
        let Ok((s, c)) = port_status(hc, hub, port) else { return };
        if c & (1 << 4) != 0 {
            status = s;
            ok = true;
            let _ = port_feature(hc, hub, port, false, 20);
            break;
        }
    }
    delay_ms(10);
    let (root, route, depth, hub_speed) = match hc.slot(hub) {
        Some(h) => (h.port, h.route, h.depth, h.speed),
        None => return,
    };
    if !ok || status & PORT_ENABLE == 0 {
        println!("usb: hub {}: port {} did not come up", hub, port);
        return;
    }
    let speed = if hub_speed >= 4 {
        4
    } else if status & PORT_HIGH_SPEED != 0 {
        3
    } else if status & PORT_LOW_SPEED != 0 {
        2
    } else {
        1
    };
    let route = route | (port as u32) << (4 * depth as u32);
    if let Err(e) = hc.enumerate(root, speed, route, depth + 1, Some((hub, port))) {
        println!("usb: hub {} port {}: enumeration failed (errno {})", hub, port, e.0);
    }
}

#[allow(dead_code)]
fn _unused(_: &DevInfo) {}
