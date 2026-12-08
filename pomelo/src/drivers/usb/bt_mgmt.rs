// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 The Pomelo OS authors
//! Bluetooth management interface (`HCI_CHANNEL_CONTROL`): what `bluetoothd` and `btmgmt` talk to.
//!
//! Implemented (see `mgmt_proto::SUPPORTED_COMMANDS`): version/commands/index list/info, power,
//! connectable/discoverable/bondable/link security/SSP/LE/advertising settings, local name and
//! class, UUIDs (accepted, no EIR rebuild), key loading (accepted; link keys are used for the
//! Link Key Request), discovery (BR/EDR inquiry and LE scan) with Device Found events, connection
//! list and disconnect, classic pairing with Secure Simple Pairing (IO capability exchange,
//! numeric comparison confirmations through `User Confirm Reply`, link key notification).
//!
//! NOT implemented: LE pairing (there is no SMP: Pair Device on an LE address answers Not Supported),
//! Secure Connections, advertising instances, privacy / resolvable addresses, whitelist /
//! auto-connect (Add Device is accepted and ignored), Read Extended Info and the experimental
//! features, name resolving (Device Found never asks for a name confirmation).
//!
//! NOT TESTED WITH REAL CONTROLLERS OR REAL `bluetoothd`.

use super::bt::{self, HciDev, HciSocket};
use super::hci_proto::*;
use super::mgmt_proto::*;
use crate::errno::*;
use crate::sync::Spinlock;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

const VERSION: u8 = 1;
const REVISION: u16 = 14;

/// Default BR/EDR event mask (what the Linux core enables) and LE event mask.
const EVENT_MASK: [u8; 8] = [0xff, 0xff, 0xfb, 0xff, 0x07, 0xf8, 0xbf, 0x3d];
const LE_EVENT_MASK: [u8; 8] = [0x1f, 0, 0, 0, 0, 0, 0, 0];

#[derive(Clone)]
struct Conn {
    handle: u16,
    bdaddr: [u8; 6],
    addr_type: u8,
}

struct Pairing {
    bdaddr: [u8; 6],
    /// The socket that asked (pointer identity), for the deferred Command Complete.
    sock: usize,
    handle: Option<u16>,
    peer_io: u8,
}

struct MgmtDev {
    id: u16,
    settings: u32,
    class: [u8; 3],
    name: String,
    short_name: String,
    discovering: u8, // address type mask of the running discovery, 0 = none
    io_cap: u8,
    conns: Vec<Conn>,
    pairing: Option<Pairing>,
    link_keys: Vec<([u8; 6], [u8; 16], u8)>,
    uuids: Vec<[u8; 16]>,
    /// Withdrawn from management because a HCI_CHANNEL_USER socket owns the controller.
    user_owned: bool,
}

static DEVS: Spinlock<Vec<MgmtDev>> = Spinlock::new(Vec::new());

/// Forget everything (USB shutdown: the kernel's leak check runs right after).
pub fn reset() {
    *DEVS.lock() = Vec::new();
}

fn supported_settings(d: &HciDev) -> u32 {
    let f = d.info().features;
    let mut s = S_POWERED | S_CONNECTABLE | S_FAST_CONNECTABLE | S_DISCOVERABLE | S_BONDABLE | S_LINK_SECURITY | S_BREDR;
    if f[6] & 0x08 != 0 || f == [0; 8] {
        s |= S_SSP; // secure simple pairing (feature bit 51); unknown before the controller was queried
    }
    if f[4] & 0x40 != 0 || f == [0; 8] {
        s |= S_LE | S_ADVERTISING; // LE supported (controller) bit 38
    }
    s
}

fn current(d: &MgmtDev) -> u32 {
    d.settings
}

fn bcast(index: u16, ev: u16, data: &[u8], skip: Option<*const HciSocket>) {
    bt::control_broadcast(&event_frame(ev, index, data), skip);
}

fn new_settings(index: u16, settings: u32, skip: Option<*const HciSocket>) {
    bcast(index, EV_NEW_SETTINGS, &settings.to_le_bytes(), skip);
}

pub fn index_added(d: &HciDev) {
    let mut v = DEVS.lock();
    if v.iter().any(|m| m.id == d.id) {
        return;
    }
    v.push(MgmtDev {
        id: d.id,
        settings: S_BREDR | S_SSP | S_LE | S_BONDABLE,
        class: [0, 0, 0],
        name: alloc::format!("pomelo-{}", d.id),
        short_name: String::new(),
        discovering: 0,
        io_cap: 3, // NoInputNoOutput until bluetoothd says otherwise
        conns: Vec::new(),
        pairing: None,
        link_keys: Vec::new(),
        uuids: Vec::new(),
        user_owned: false,
    });
    drop(v);
    bcast(d.id, EV_INDEX_ADDED, &[], None);
}

pub fn index_removed(d: &HciDev) {
    let was = {
        let mut v = DEVS.lock();
        let n = v.len();
        v.retain(|m| m.id != d.id);
        v.len() != n
    };
    if was {
        bcast(d.id, EV_INDEX_REMOVED, &[], None);
    }
}

pub fn user_channel_claimed(d: &HciDev) {
    let was = DEVS.lock().iter_mut().find(|m| m.id == d.id).map(|m| core::mem::replace(&mut m.user_owned, true)) == Some(false);
    if was {
        bcast(d.id, EV_INDEX_REMOVED, &[], None);
    }
}

pub fn user_channel_released(d: &HciDev) {
    let was = DEVS.lock().iter_mut().find(|m| m.id == d.id).map(|m| core::mem::replace(&mut m.user_owned, false)) == Some(true);
    if was {
        bcast(d.id, EV_INDEX_ADDED, &[], None);
    }
}

/// The controller was powered on or off (by HCIDEVUP/DOWN or Set Powered).
pub fn powered(d: &HciDev, on: bool) {
    let changed = {
        let mut v = DEVS.lock();
        let Some(m) = v.iter_mut().find(|m| m.id == d.id) else { return };
        let before = m.settings;
        if on {
            m.settings |= S_POWERED;
        } else {
            m.settings &= !(S_POWERED | S_DISCOVERABLE);
            m.discovering = 0;
            m.conns.clear();
            m.pairing = None;
        }
        (before != m.settings).then_some(m.settings)
    };
    if let Some(s) = changed {
        new_settings(d.id, s, None);
    }
}

// ---------------------------------------------------------------------------
// HCI events -> management events.
// ---------------------------------------------------------------------------

fn conn_event(m: &MgmtDev, c: &Conn) -> Vec<u8> {
    let _ = m;
    let mut v = addr_info(&c.bdaddr, c.addr_type).to_vec();
    v.extend_from_slice(&0u32.to_le_bytes()); // flags
    v.extend_from_slice(&0u16.to_le_bytes()); // eir_len
    v
}

fn pair_status_from_hci(status: u8) -> u8 {
    match status {
        0 => ST_SUCCESS,
        0x04 | 0x08 => ST_TIMEOUT,
        0x05 | 0x06 | 0x0d..=0x0f => ST_AUTH_FAILED,
        0x0b => ST_ALREADY_CONNECTED,
        0x0c => ST_REJECTED,
        _ => ST_CONNECT_FAILED,
    }
}

/// Complete a pending Pair Device: Command Complete to the socket that asked.
fn finish_pairing(d: &HciDev, p: Pairing, status: u8) {
    let a = addr_info(&p.bdaddr, ADDR_BREDR);
    bt::control_send_to(p.sock, event_frame(EV_CMD_COMPLETE, d.id, &[OP_PAIR_DEVICE.to_le_bytes().as_slice(), &[status], &a].concat()));
    if status != ST_SUCCESS {
        let mut ev = a.to_vec();
        ev.push(status);
        bcast(d.id, EV_AUTH_FAILED, &ev, None);
    }
}

/// Called for every HCI event of the controller (event-dispatch context: no blocking USB calls).
pub fn on_event(d: &HciDev, ev: &[u8]) {
    if ev.len() < 2 || ev[1] as usize + 2 != ev.len() {
        return;
    }
    let p = &ev[2..];
    let mut v = DEVS.lock();
    let Some(m) = v.iter_mut().find(|m| m.id == d.id) else { return };
    if let Some(c) = parse_conn_complete(ev) {
        if c.link_type != 1 {
            return; // SCO/eSCO
        }
        if c.status == 0 {
            let conn = Conn { handle: c.handle, bdaddr: c.bdaddr, addr_type: ADDR_BREDR };
            if !m.conns.iter().any(|x| x.handle == c.handle) {
                m.conns.push(conn.clone());
                let data = conn_event(m, &conn);
                let id = m.id;
                // the pairing that waited for the link goes on with authentication
                if let Some(pr) = m.pairing.as_mut().filter(|pr| pr.bdaddr == c.bdaddr && pr.handle.is_none()) {
                    pr.handle = Some(c.handle);
                    d.queue(PKT_COMMAND, command_packet(opcode(1, 0x11), &c.handle.to_le_bytes()));
                }
                drop(v);
                bcast(id, EV_DEVICE_CONNECTED, &data, None);
                return;
            }
        } else {
            let id = m.id;
            let pr = m.pairing.take_if(|pr| pr.bdaddr == c.bdaddr);
            let mut data = addr_info(&c.bdaddr, ADDR_BREDR).to_vec();
            data.push(pair_status_from_hci(c.status));
            drop(v);
            bcast(id, EV_CONNECT_FAILED, &data, None);
            if let Some(pr) = pr {
                finish_pairing(d, pr, pair_status_from_hci(c.status));
            }
        }
        return;
    }
    if let Some((st, h, reason)) = parse_disconn_complete(ev) {
        if st == 0 {
            if let Some(i) = m.conns.iter().position(|c| c.handle == h) {
                let c = m.conns.remove(i);
                let mut data = addr_info(&c.bdaddr, c.addr_type).to_vec();
                data.push(match reason {
                    0x16 => 2, // local host terminated
                    0x13 | 0x14 | 0x15 => 3, // remote terminated
                    0x08 => 1, // connection timeout
                    _ => 0,
                });
                let id = m.id;
                let pr = m.pairing.take_if(|pr| pr.handle == Some(h));
                drop(v);
                bcast(id, EV_DEVICE_DISCONNECTED, &data, None);
                if let Some(pr) = pr {
                    finish_pairing(d, pr, ST_DISCONNECTED);
                }
            }
        }
        return;
    }
    match ev[0] {
        0x01 => {
            // Inquiry Complete: a BR/EDR-only discovery is over
            if m.discovering == 1 {
                m.discovering = 0;
                let id = m.id;
                drop(v);
                bcast(id, EV_DISCOVERING, &[ADDR_BREDR, 0], None);
            }
        }
        0x02 | 0x22 | 0x2f | 0x3e => {
            if ev[0] == 0x3e && p.first() == Some(&0x01) || ev[0] == 0x3e && p.first() == Some(&0x0a) {
                // LE Connection Complete
                if let Some((st, h, _role, ty, a)) = parse_le_conn_complete(ev) {
                    if st == 0 {
                        let conn = Conn { handle: h, bdaddr: a, addr_type: le_addr_type(ty) };
                        if !m.conns.iter().any(|x| x.handle == h) {
                            m.conns.push(conn.clone());
                            let data = conn_event(m, &conn);
                            let id = m.id;
                            drop(v);
                            bcast(id, EV_DEVICE_CONNECTED, &data, None);
                        }
                    } else {
                        let mut data = addr_info(&a, le_addr_type(ty)).to_vec();
                        data.push(pair_status_from_hci(st));
                        let id = m.id;
                        drop(v);
                        bcast(id, EV_CONNECT_FAILED, &data, None);
                    }
                }
                return;
            }
            if m.discovering == 0 {
                return;
            }
            let id = m.id;
            drop(v);
            for f in found_from_event(ev) {
                bcast(id, EV_DEVICE_FOUND, &device_found(&f.bdaddr, f.addr_type, f.rssi, 0, &f.eir), None);
            }
        }
        0x16 => {
            // PIN Code Request: ask bluetoothd (legacy pairing)
            if p.len() >= 6 {
                let mut data = addr_info(&p[..6].try_into().unwrap(), ADDR_BREDR).to_vec();
                data.push(0); // secure
                let id = m.id;
                drop(v);
                bcast(id, EV_PIN_CODE_REQUEST, &data, None);
            }
        }
        0x17 => {
            // Link Key Request: answer from the loaded keys
            if p.len() >= 6 {
                let a: [u8; 6] = p[..6].try_into().unwrap();
                match m.link_keys.iter().find(|k| k.0 == a) {
                    Some(k) => {
                        let mut par = a.to_vec();
                        par.extend_from_slice(&k.1);
                        d.queue(PKT_COMMAND, command_packet(opcode(1, 0x0b), &par));
                    }
                    None => d.queue(PKT_COMMAND, command_packet(opcode(1, 0x0c), &a)),
                }
            }
        }
        0x31 => {
            // IO Capability Request: reply with ours (general bonding when bondable)
            if p.len() >= 6 {
                let a: [u8; 6] = p[..6].try_into().unwrap();
                let auth = if m.settings & S_BONDABLE != 0 { 0x04 } else { 0x00 };
                let mut par = a.to_vec();
                par.extend_from_slice(&[m.io_cap, 0, auth]);
                d.queue(PKT_COMMAND, command_packet(opcode(1, 0x2b), &par));
            }
        }
        0x32 => {
            if p.len() >= 8 {
                let a: [u8; 6] = p[..6].try_into().unwrap();
                if let Some(pr) = m.pairing.as_mut().filter(|pr| pr.bdaddr == a) {
                    pr.peer_io = p[6];
                }
            }
        }
        0x33 => {
            // User Confirmation Request: numeric comparison; a NoInputNoOutput device confirms by itself
            if p.len() >= 10 {
                let a: [u8; 6] = p[..6].try_into().unwrap();
                let value = u32::from_le_bytes([p[6], p[7], p[8], p[9]]);
                if m.io_cap == 3 {
                    d.queue(PKT_COMMAND, command_packet(opcode(1, 0x2c), &a));
                } else {
                    let mut data = addr_info(&a, ADDR_BREDR).to_vec();
                    data.push(0); // confirm_hint: 0 = compare the numbers
                    data.extend_from_slice(&value.to_le_bytes());
                    let id = m.id;
                    drop(v);
                    bcast(id, EV_USER_CONFIRM_REQUEST, &data, None);
                }
            }
        }
        0x18 => {
            // Link Key Notification: remember it and tell bluetoothd to store it
            if p.len() >= 23 {
                let a: [u8; 6] = p[..6].try_into().unwrap();
                let key: [u8; 16] = p[6..22].try_into().unwrap();
                m.link_keys.retain(|k| k.0 != a);
                if m.link_keys.len() < 32 {
                    m.link_keys.push((a, key, p[22]));
                }
                let mut data = alloc::vec![1u8];
                data.extend_from_slice(&addr_info(&a, ADDR_BREDR));
                data.push(p[22]);
                data.extend_from_slice(&key);
                data.push(0); // pin_len
                let id = m.id;
                drop(v);
                bcast(id, EV_NEW_LINK_KEY, &data, None);
            }
        }
        0x36 | 0x06 => {
            // Simple Pairing Complete {status, bdaddr} / Authentication Complete {status, handle}
            let (status, who) = if ev[0] == 0x36 && p.len() >= 7 {
                (p[0], Some(<[u8; 6]>::try_from(&p[1..7]).unwrap()))
            } else if ev[0] == 0x06 && p.len() >= 3 {
                let h = u16::from_le_bytes([p[1], p[2]]) & 0x0fff;
                (p[0], m.conns.iter().find(|c| c.handle == h).map(|c| c.bdaddr))
            } else {
                return;
            };
            // SSP completion comes first, then authentication: finish on whichever arrives (once)
            if let (Some(who), Some(_)) = (who, m.pairing.as_ref().filter(|pr| Some(pr.bdaddr) == who)) {
                if status != 0 || ev[0] == 0x06 {
                    let pr = m.pairing.take().unwrap();
                    drop(v);
                    finish_pairing(d, pr, pair_status_from_hci(status));
                }
            }
        }
        _ => {}
    }
}

// ---------------------------------------------------------------------------
// Commands.
// ---------------------------------------------------------------------------

fn status_frame(op: u16, idx: u16, status: u8) -> Vec<u8> {
    cmd_status(op, idx, status)
}

fn ok_settings(op: u16, idx: u16, settings: u32) -> Vec<u8> {
    cmd_complete(op, idx, ST_SUCCESS, &settings.to_le_bytes())
}

/// Controller info the way `Read Info` reports it; a controller that was never powered is asked
/// for its address and features without being powered on (the USB link is up anyway).
fn probe(d: &HciDev) {
    if d.info().bdaddr == [0; 6] && !d.is_up() && !d.is_gone() {
        d.probe_info();
    }
}

fn hci_ok(d: &HciDev, op: u16, params: &[u8]) -> bool {
    matches!(d.command(op, params), Ok((0, _)))
}

fn scan_value(settings: u32) -> u8 {
    (if settings & (S_CONNECTABLE | S_DISCOVERABLE) != 0 { 2 } else { 0 }) | (if settings & S_DISCOVERABLE != 0 { 1 } else { 0 })
}

/// Write the stored settings to a controller that just powered on.
fn apply_all(d: &HciDev, s: u32, class: [u8; 3], name: &str) {
    let _ = d.command(opcode(3, 1), &EVENT_MASK);
    if s & S_SSP != 0 {
        let _ = d.command(opcode(3, 0x56), &[1]);
    }
    if s & S_LE != 0 {
        let _ = d.command(opcode(3, 0x6d), &[1, 0]);
        let _ = d.command(opcode(8, 1), &LE_EVENT_MASK);
    }
    if s & S_LINK_SECURITY != 0 {
        let _ = d.command(opcode(3, 0x20), &[1]);
    }
    let mut n = [0u8; 248];
    let k = name.len().min(247);
    n[..k].copy_from_slice(&name.as_bytes()[..k]);
    let _ = d.command(opcode(3, 0x13), &n);
    if class != [0; 3] {
        let _ = d.command(opcode(3, 0x24), &class);
    }
    let _ = d.command(opcode(3, 0x45), &[2]); // inquiry mode: extended results with RSSI
    let _ = d.command(opcode(3, 0x1a), &[scan_value(s)]);
}

fn with<R>(idx: u16, f: impl FnOnce(&mut MgmtDev) -> R) -> Option<R> {
    DEVS.lock().iter_mut().find(|m| m.id == idx && !m.user_owned).map(f)
}

fn set_flag(s: &HciSocket, op: u16, idx: u16, params: &[u8], bit: u32, hci: impl Fn(&HciDev, u32)) -> Vec<u8> {
    if params.len() != 1 || params[0] > 2 {
        return status_frame(op, idx, ST_INVALID_PARAMS);
    }
    let Ok(d) = bt::device(idx as u64) else { return status_frame(op, idx, ST_INVALID_INDEX) };
    let on = params[0] != 0;
    let r = with(idx, |m| {
        let before = m.settings;
        if on {
            m.settings |= bit;
        } else {
            m.settings &= !bit;
        }
        (before != m.settings, m.settings)
    });
    let Some((changed, now)) = r else { return status_frame(op, idx, ST_INVALID_INDEX) };
    if now & S_POWERED != 0 {
        hci(&d, now);
    }
    if changed {
        new_settings(idx, now, Some(s as *const _));
    }
    ok_settings(op, idx, now)
}

fn handle(s: &HciSocket, op: u16, idx: u16, p: &[u8]) -> Vec<u8> {
    match op {
        OP_READ_VERSION if idx == INDEX_NONE => {
            let mut d = alloc::vec![VERSION];
            d.extend_from_slice(&REVISION.to_le_bytes());
            return cmd_complete(op, idx, ST_SUCCESS, &d);
        }
        OP_READ_COMMANDS if idx == INDEX_NONE => {
            let mut d = Vec::new();
            d.extend_from_slice(&(SUPPORTED_COMMANDS.len() as u16).to_le_bytes());
            d.extend_from_slice(&(SUPPORTED_EVENTS.len() as u16).to_le_bytes());
            for c in SUPPORTED_COMMANDS.iter().chain(SUPPORTED_EVENTS) {
                d.extend_from_slice(&c.to_le_bytes());
            }
            return cmd_complete(op, idx, ST_SUCCESS, &d);
        }
        OP_READ_INDEX_LIST if idx == INDEX_NONE => {
            let ids: Vec<u16> = DEVS.lock().iter().filter(|m| !m.user_owned).map(|m| m.id).collect();
            let mut d = (ids.len() as u16).to_le_bytes().to_vec();
            for i in ids {
                d.extend_from_slice(&i.to_le_bytes());
            }
            return cmd_complete(op, idx, ST_SUCCESS, &d);
        }
        OP_READ_VERSION | OP_READ_COMMANDS | OP_READ_INDEX_LIST => return status_frame(op, idx, ST_INVALID_INDEX),
        _ => {}
    }
    if !SUPPORTED_COMMANDS.contains(&op) {
        return status_frame(op, idx, ST_UNKNOWN_COMMAND);
    }
    if idx == INDEX_NONE || with(idx, |_| ()).is_none() {
        return status_frame(op, idx, ST_INVALID_INDEX);
    }
    let Ok(d) = bt::device(idx as u64) else { return status_frame(op, idx, ST_INVALID_INDEX) };
    let powered_now = || with(idx, |m| m.settings & S_POWERED != 0).unwrap_or(false);
    match op {
        OP_READ_INFO => {
            probe(&d);
            let (inf, sup) = (d.info(), supported_settings(&d));
            with(idx, |m| cmd_complete(op, idx, ST_SUCCESS, &read_info(&inf.bdaddr, inf.hci_ver, inf.manufacturer, sup, current(m), m.class, &m.name, &m.short_name))).unwrap_or_default()
        }
        OP_SET_POWERED => {
            if p.len() != 1 || p[0] > 1 {
                return status_frame(op, idx, ST_INVALID_PARAMS);
            }
            let on = p[0] == 1;
            if on == powered_now() {
                return ok_settings(op, idx, with(idx, |m| m.settings).unwrap_or(0));
            }
            if on {
                match d.power_on() {
                    Ok(()) => {
                        let (st, class, name) = with(idx, |m| (m.settings, m.class, m.name.clone())).unwrap();
                        apply_all(&d, st, class, &name);
                    }
                    Err(e) if e == EALREADY_E => powered(&d, true),
                    Err(e) => {
                        println!("bt: hci{}: Set Powered failed: errno {}", idx, e.0);
                        return status_frame(op, idx, if e == ENOENT { ST_NOT_SUPPORTED } else { ST_FAILED });
                    }
                }
            } else if d.power_off().is_err() {
                return status_frame(op, idx, ST_FAILED);
            }
            // power_on/off updated the settings and broadcast to everyone; the requester gets the reply
            ok_settings(op, idx, with(idx, |m| m.settings).unwrap_or(0))
        }
        OP_SET_CONNECTABLE => {
            if p.len() != 1 {
                return status_frame(op, idx, ST_INVALID_PARAMS);
            }
            set_flag(s, op, idx, p, S_CONNECTABLE, |d, st| {
                let _ = d.command(opcode(3, 0x1a), &[scan_value(st)]);
            })
        }
        OP_SET_DISCOVERABLE => {
            // { u8 mode (0 off, 1 general, 2 limited), u16 timeout }
            if p.len() != 3 || p[0] > 2 {
                return status_frame(op, idx, ST_INVALID_PARAMS);
            }
            set_flag(s, op, idx, &p[..1], S_DISCOVERABLE, |d, st| {
                let _ = d.command(opcode(3, 0x1a), &[scan_value(st)]);
            })
        }
        OP_SET_FAST_CONNECTABLE => set_flag(s, op, idx, p, S_FAST_CONNECTABLE, |_, _| {}),
        OP_SET_BONDABLE => set_flag(s, op, idx, p, S_BONDABLE, |_, _| {}),
        OP_SET_LINK_SECURITY => set_flag(s, op, idx, p, S_LINK_SECURITY, |d, st| {
            let _ = d.command(opcode(3, 0x20), &[(st & S_LINK_SECURITY != 0) as u8]);
        }),
        OP_SET_SSP => set_flag(s, op, idx, p, S_SSP, |d, st| {
            let _ = d.command(opcode(3, 0x56), &[(st & S_SSP != 0) as u8]);
        }),
        OP_SET_LE => set_flag(s, op, idx, p, S_LE, |d, st| {
            let _ = d.command(opcode(3, 0x6d), &[(st & S_LE != 0) as u8, 0]);
        }),
        OP_SET_BREDR => set_flag(s, op, idx, p, S_BREDR, |_, _| {}),
        OP_SET_ADVERTISING => set_flag(s, op, idx, p, S_ADVERTISING, |d, st| {
            if st & S_ADVERTISING != 0 {
                // connectable undirected advertising, 100 ms, all channels
                let _ = d.command(opcode(8, 6), &[0x80, 0x00, 0x80, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7, 0]);
            }
            let _ = d.command(opcode(8, 0x0a), &[(st & S_ADVERTISING != 0) as u8]);
        }),
        OP_SET_DEV_CLASS => {
            if p.len() != 2 {
                return status_frame(op, idx, ST_INVALID_PARAMS);
            }
            let class = [p[1] & 0xfc, p[0] & 0x1f, 0];
            let _ = with(idx, |m| m.class = class);
            if powered_now() {
                let _ = d.command(opcode(3, 0x24), &class);
            }
            bcast(idx, EV_CLASS_OF_DEV_CHANGED, &class, Some(s as *const _));
            cmd_complete(op, idx, ST_SUCCESS, &class)
        }
        OP_SET_LOCAL_NAME => {
            if p.len() != 260 {
                return status_frame(op, idx, ST_INVALID_PARAMS);
            }
            let cut = |b: &[u8]| String::from_utf8_lossy(&b[..b.iter().position(|&c| c == 0).unwrap_or(b.len())]).into_owned();
            let (name, short) = (cut(&p[..249]), cut(&p[249..260]));
            let _ = with(idx, |m| {
                m.name = name.clone();
                m.short_name = short.clone();
            });
            if powered_now() {
                let mut n = [0u8; 248];
                let k = name.len().min(247);
                n[..k].copy_from_slice(&name.as_bytes()[..k]);
                let _ = d.command(opcode(3, 0x13), &n);
            }
            bcast(idx, EV_LOCAL_NAME_CHANGED, p, Some(s as *const _));
            cmd_complete(op, idx, ST_SUCCESS, p)
        }
        OP_ADD_UUID | OP_REMOVE_UUID => {
            if p.len() < 16 {
                return status_frame(op, idx, ST_INVALID_PARAMS);
            }
            let u: [u8; 16] = p[..16].try_into().unwrap();
            let _ = with(idx, |m| {
                if op == OP_ADD_UUID {
                    if m.uuids.len() < 64 && !m.uuids.contains(&u) {
                        m.uuids.push(u);
                    }
                } else if u == [0; 16] {
                    m.uuids.clear();
                } else {
                    m.uuids.retain(|x| *x != u);
                }
            });
            let class = with(idx, |m| m.class).unwrap_or_default();
            cmd_complete(op, idx, ST_SUCCESS, &class)
        }
        OP_LOAD_LINK_KEYS => {
            // { debug_keys u8, key_count u16, keys[]: addr_info(7) type(1) val(16) pin_len(1) } = 25 each
            if p.len() < 3 {
                return status_frame(op, idx, ST_INVALID_PARAMS);
            }
            let n = u16::from_le_bytes([p[1], p[2]]) as usize;
            if p.len() != 3 + 25 * n || n > 64 {
                return status_frame(op, idx, ST_INVALID_PARAMS);
            }
            let _ = with(idx, |m| {
                m.link_keys.clear();
                for k in 0..n {
                    let r = &p[3 + 25 * k..3 + 25 * (k + 1)];
                    if r[6] == ADDR_BREDR {
                        m.link_keys.push((r[..6].try_into().unwrap(), r[8..24].try_into().unwrap(), r[7]));
                    }
                }
            });
            cmd_complete(op, idx, ST_SUCCESS, &[])
        }
        OP_LOAD_LTKS | OP_LOAD_IRKS | OP_LOAD_CONN_PARAM | OP_SET_BLOCKED_KEYS | OP_SET_DEVICE_ID | OP_ADD_DEVICE | OP_REMOVE_DEVICE => {
            // accepted and ignored (no SMP, no auto-connect list, no EIR device id)
            let data: Vec<u8> = if matches!(op, OP_ADD_DEVICE | OP_REMOVE_DEVICE) { p.iter().take(7).copied().collect() } else { Vec::new() };
            cmd_complete(op, idx, ST_SUCCESS, &data)
        }
        OP_READ_EXP_FEATURES => cmd_complete(op, idx, ST_SUCCESS, &0u16.to_le_bytes()),
        OP_SET_IO_CAPABILITY => {
            if p.len() != 1 || p[0] > 4 {
                return status_frame(op, idx, ST_INVALID_PARAMS);
            }
            let _ = with(idx, |m| m.io_cap = p[0]);
            cmd_complete(op, idx, ST_SUCCESS, &[])
        }
        OP_GET_CONNECTIONS => {
            let v = with(idx, |m| m.conns.clone()).unwrap_or_default();
            let mut data = (v.len() as u16).to_le_bytes().to_vec();
            for c in v {
                data.extend_from_slice(&addr_info(&c.bdaddr, c.addr_type));
            }
            cmd_complete(op, idx, ST_SUCCESS, &data)
        }
        OP_DISCONNECT => {
            if p.len() != 7 {
                return status_frame(op, idx, ST_INVALID_PARAMS);
            }
            if !powered_now() {
                return cmd_complete(op, idx, ST_NOT_POWERED, p);
            }
            let a: [u8; 6] = p[..6].try_into().unwrap();
            let Some(h) = with(idx, |m| m.conns.iter().find(|c| c.bdaddr == a).map(|c| c.handle)).flatten() else {
                return cmd_complete(op, idx, ST_NOT_CONNECTED, p);
            };
            let mut par = h.to_le_bytes().to_vec();
            par.push(0x13); // remote user terminated connection
            match d.command_status(opcode(1, 6), &par) {
                Ok(0) => cmd_complete(op, idx, ST_SUCCESS, p),
                _ => cmd_complete(op, idx, ST_FAILED, p),
            }
        }
        OP_START_DISCOVERY => {
            if p.len() != 1 || p[0] & 7 == 0 {
                return status_frame(op, idx, ST_INVALID_PARAMS);
            }
            if !powered_now() {
                return cmd_complete(op, idx, ST_NOT_POWERED, p);
            }
            if with(idx, |m| m.discovering != 0).unwrap_or(false) {
                return cmd_complete(op, idx, ST_BUSY, p);
            }
            let mask = p[0] & 7;
            // results can arrive the moment the commands are accepted: the state must be there first
            let _ = with(idx, |m| m.discovering = mask);
            let mut ok = true;
            if mask & 1 != 0 {
                // general inquiry access code, 8 x 1.28 s, unlimited responses
                ok &= matches!(d.command_status(opcode(1, 1), &[0x33, 0x8b, 0x9e, 8, 0]), Ok(0));
            }
            if ok && mask & 6 != 0 {
                ok &= hci_ok(&d, opcode(8, 0x0b), &[1, 0x60, 0x00, 0x30, 0x00, 0, 0]);
                ok &= hci_ok(&d, opcode(8, 0x0c), &[1, 0]);
            }
            if !ok {
                let _ = with(idx, |m| m.discovering = 0);
                return cmd_complete(op, idx, ST_FAILED, p);
            }
            bcast(idx, EV_DISCOVERING, &[mask, 1], None);
            cmd_complete(op, idx, ST_SUCCESS, p)
        }
        OP_STOP_DISCOVERY => {
            if p.len() != 1 {
                return status_frame(op, idx, ST_INVALID_PARAMS);
            }
            let cur = with(idx, |m| m.discovering).unwrap_or(0);
            if cur == 0 {
                return cmd_complete(op, idx, ST_REJECTED, p);
            }
            if cur & 1 != 0 {
                let _ = d.command(opcode(1, 2), &[]);
            }
            if cur & 6 != 0 {
                let _ = d.command(opcode(8, 0x0c), &[0, 0]);
            }
            let _ = with(idx, |m| m.discovering = 0);
            bcast(idx, EV_DISCOVERING, &[cur, 0], None);
            cmd_complete(op, idx, ST_SUCCESS, p)
        }
        OP_PAIR_DEVICE => {
            if p.len() != 8 || p[7] > 4 {
                return status_frame(op, idx, ST_INVALID_PARAMS);
            }
            if !powered_now() {
                return cmd_complete(op, idx, ST_NOT_POWERED, &p[..7]);
            }
            if p[6] != ADDR_BREDR {
                // LE pairing needs the Security Manager Protocol: not implemented
                return cmd_complete(op, idx, ST_NOT_SUPPORTED, &p[..7]);
            }
            let a: [u8; 6] = p[..6].try_into().unwrap();
            let sock = s as *const HciSocket as usize;
            let known = with(idx, |m| {
                if m.pairing.is_some() {
                    return Err(ST_BUSY);
                }
                let h = m.conns.iter().find(|c| c.bdaddr == a).map(|c| c.handle);
                m.io_cap = p[7];
                m.pairing = Some(Pairing { bdaddr: a, sock, handle: h, peer_io: 0 });
                Ok(h)
            });
            match known {
                Some(Ok(Some(h))) => {
                    let _ = d.command_status(opcode(1, 0x11), &h.to_le_bytes());
                }
                Some(Ok(None)) => {
                    // Create Connection: BD_ADDR, packet types, page scan repetition mode, reserved, clock offset, allow role switch
                    let mut par = a.to_vec();
                    par.extend_from_slice(&[0x18, 0xcc, 0x02, 0x00, 0x00, 0x00, 0x01]);
                    if !matches!(d.command_status(opcode(1, 5), &par), Ok(0)) {
                        let _ = with(idx, |m| m.pairing = None);
                        return cmd_complete(op, idx, ST_CONNECT_FAILED, &p[..7]);
                    }
                }
                Some(Err(st)) => return cmd_complete(op, idx, st, &p[..7]),
                None => return status_frame(op, idx, ST_INVALID_INDEX),
            }
            Vec::new() // the Command Complete comes when the pairing is over
        }
        OP_CANCEL_PAIR_DEVICE => {
            let pr = with(idx, |m| m.pairing.take()).flatten();
            match pr {
                Some(pr) => {
                    finish_pairing(&d, pr, ST_CANCELLED);
                    cmd_complete(op, idx, ST_SUCCESS, p)
                }
                None => cmd_complete(op, idx, ST_INVALID_PARAMS, p),
            }
        }
        OP_UNPAIR_DEVICE => {
            if p.len() != 8 {
                return status_frame(op, idx, ST_INVALID_PARAMS);
            }
            let a: [u8; 6] = p[..6].try_into().unwrap();
            let had = with(idx, |m| {
                let n = m.link_keys.len();
                m.link_keys.retain(|k| k.0 != a);
                (m.link_keys.len() != n, m.conns.iter().find(|c| c.bdaddr == a).map(|c| c.handle))
            })
            .unwrap_or((false, None));
            if p[7] != 0 {
                if let Some(h) = had.1 {
                    let mut par = h.to_le_bytes().to_vec();
                    par.push(0x13);
                    let _ = d.command_status(opcode(1, 6), &par);
                }
            }
            if had.0 {
                bcast(idx, EV_DEVICE_UNPAIRED, &p[..7], Some(s as *const _));
            }
            cmd_complete(op, idx, if had.0 { ST_SUCCESS } else { ST_NOT_PAIRED }, &p[..7])
        }
        OP_USER_CONFIRM_REPLY | OP_USER_CONFIRM_NEG_REPLY => {
            if p.len() < 7 {
                return status_frame(op, idx, ST_INVALID_PARAMS);
            }
            let hop = if op == OP_USER_CONFIRM_REPLY { opcode(1, 0x2c) } else { opcode(1, 0x2d) };
            let ok = d.command(hop, &p[..6]).is_ok();
            cmd_complete(op, idx, if ok { ST_SUCCESS } else { ST_FAILED }, &p[..7])
        }
        OP_PIN_CODE_REPLY | OP_PIN_CODE_NEG_REPLY => {
            if p.len() < 7 {
                return status_frame(op, idx, ST_INVALID_PARAMS);
            }
            let ok = if op == OP_PIN_CODE_REPLY && p.len() >= 24 {
                let mut par = p[..6].to_vec();
                par.push(p[7].min(16));
                par.extend_from_slice(&p[8..24]);
                d.command(opcode(1, 0x0d), &par).is_ok()
            } else {
                d.command(opcode(1, 0x0e), &p[..6]).is_ok()
            };
            cmd_complete(op, idx, if ok { ST_SUCCESS } else { ST_FAILED }, &p[..7])
        }
        OP_SET_HS | OP_SET_SECURE_CONN | OP_SET_DEBUG_KEYS => status_frame(op, idx, ST_NOT_SUPPORTED),
        _ => status_frame(op, idx, ST_UNKNOWN_COMMAND),
    }
}

const EALREADY_E: Errno = Errno(114);

/// A frame written to a CONTROL socket.
pub fn write(s: &HciSocket, buf: &[u8]) -> Result<usize, Errno> {
    let Some((op, idx, params)) = parse_command(buf) else { return Err(EINVAL) };
    let reply = handle(s, op, idx, params);
    if !reply.is_empty() {
        s.push_frame(reply);
    }
    crate::fs::notify();
    Ok(buf.len())
}

/// Keep the unused-import checker quiet when the file is built without every path.
#[allow(dead_code)]
fn _keep(_: Arc<HciDev>) {}
