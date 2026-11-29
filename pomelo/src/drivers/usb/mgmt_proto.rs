// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 The Pomelo OS authors
//! Wire formats of the Bluetooth management interface (HCI_CHANNEL_CONTROL), as pure functions:
//! command and event framing, the settings bits, reply structures, and the translation of HCI
//! inquiry / advertising reports into MGMT "Device Found" events.  Written from the BlueZ
//! `lib/bluetooth/mgmt.h` ABI description and the Bluetooth Core specification.
//!
//! No kernel types: `tools/usbproto` compiles this very file for host-side tests.  Every length
//! comes from user space or from a radio and is checked.

use alloc::vec::Vec;

pub const HDR: usize = 6;
pub const INDEX_NONE: u16 = 0xffff;

// commands (the ones this implementation answers)
pub const OP_READ_VERSION: u16 = 0x0001;
pub const OP_READ_COMMANDS: u16 = 0x0002;
pub const OP_READ_INDEX_LIST: u16 = 0x0003;
pub const OP_READ_INFO: u16 = 0x0004;
pub const OP_SET_POWERED: u16 = 0x0005;
pub const OP_SET_DISCOVERABLE: u16 = 0x0006;
pub const OP_SET_CONNECTABLE: u16 = 0x0007;
pub const OP_SET_FAST_CONNECTABLE: u16 = 0x0008;
pub const OP_SET_BONDABLE: u16 = 0x0009;
pub const OP_SET_LINK_SECURITY: u16 = 0x000a;
pub const OP_SET_SSP: u16 = 0x000b;
pub const OP_SET_HS: u16 = 0x000c;
pub const OP_SET_LE: u16 = 0x000d;
pub const OP_SET_DEV_CLASS: u16 = 0x000e;
pub const OP_SET_LOCAL_NAME: u16 = 0x000f;
pub const OP_ADD_UUID: u16 = 0x0010;
pub const OP_REMOVE_UUID: u16 = 0x0011;
pub const OP_LOAD_LINK_KEYS: u16 = 0x0012;
pub const OP_LOAD_LTKS: u16 = 0x0013;
pub const OP_DISCONNECT: u16 = 0x0014;
pub const OP_GET_CONNECTIONS: u16 = 0x0015;
pub const OP_PIN_CODE_REPLY: u16 = 0x0016;
pub const OP_PIN_CODE_NEG_REPLY: u16 = 0x0017;
pub const OP_SET_IO_CAPABILITY: u16 = 0x0018;
pub const OP_PAIR_DEVICE: u16 = 0x0019;
pub const OP_CANCEL_PAIR_DEVICE: u16 = 0x001a;
pub const OP_UNPAIR_DEVICE: u16 = 0x001b;
pub const OP_USER_CONFIRM_REPLY: u16 = 0x001c;
pub const OP_USER_CONFIRM_NEG_REPLY: u16 = 0x001d;
pub const OP_START_DISCOVERY: u16 = 0x0023;
pub const OP_STOP_DISCOVERY: u16 = 0x0024;
pub const OP_SET_DEVICE_ID: u16 = 0x0028;
pub const OP_SET_ADVERTISING: u16 = 0x0029;
pub const OP_SET_BREDR: u16 = 0x002a;
pub const OP_SET_SECURE_CONN: u16 = 0x002d;
pub const OP_SET_DEBUG_KEYS: u16 = 0x002e;
pub const OP_LOAD_IRKS: u16 = 0x0030;
pub const OP_ADD_DEVICE: u16 = 0x0033;
pub const OP_REMOVE_DEVICE: u16 = 0x0034;
pub const OP_LOAD_CONN_PARAM: u16 = 0x0035;
pub const OP_SET_BLOCKED_KEYS: u16 = 0x0046;
pub const OP_READ_EXP_FEATURES: u16 = 0x0049;

pub const SUPPORTED_COMMANDS: &[u16] = &[
    OP_READ_VERSION,
    OP_READ_COMMANDS,
    OP_READ_INDEX_LIST,
    OP_READ_INFO,
    OP_SET_POWERED,
    OP_SET_DISCOVERABLE,
    OP_SET_CONNECTABLE,
    OP_SET_FAST_CONNECTABLE,
    OP_SET_BONDABLE,
    OP_SET_LINK_SECURITY,
    OP_SET_SSP,
    OP_SET_LE,
    OP_SET_DEV_CLASS,
    OP_SET_LOCAL_NAME,
    OP_ADD_UUID,
    OP_REMOVE_UUID,
    OP_LOAD_LINK_KEYS,
    OP_LOAD_LTKS,
    OP_DISCONNECT,
    OP_GET_CONNECTIONS,
    OP_PIN_CODE_REPLY,
    OP_PIN_CODE_NEG_REPLY,
    OP_SET_IO_CAPABILITY,
    OP_PAIR_DEVICE,
    OP_CANCEL_PAIR_DEVICE,
    OP_UNPAIR_DEVICE,
    OP_USER_CONFIRM_REPLY,
    OP_USER_CONFIRM_NEG_REPLY,
    OP_START_DISCOVERY,
    OP_STOP_DISCOVERY,
    OP_SET_DEVICE_ID,
    OP_SET_ADVERTISING,
    OP_SET_BREDR,
    OP_LOAD_IRKS,
    OP_ADD_DEVICE,
    OP_REMOVE_DEVICE,
    OP_LOAD_CONN_PARAM,
    OP_SET_BLOCKED_KEYS,
    OP_READ_EXP_FEATURES,
];

// events
pub const EV_CMD_COMPLETE: u16 = 0x0001;
pub const EV_CMD_STATUS: u16 = 0x0002;
pub const EV_INDEX_ADDED: u16 = 0x0004;
pub const EV_INDEX_REMOVED: u16 = 0x0005;
pub const EV_NEW_SETTINGS: u16 = 0x0006;
pub const EV_CLASS_OF_DEV_CHANGED: u16 = 0x0007;
pub const EV_LOCAL_NAME_CHANGED: u16 = 0x0008;
pub const EV_NEW_LINK_KEY: u16 = 0x0009;
pub const EV_DEVICE_CONNECTED: u16 = 0x000b;
pub const EV_DEVICE_DISCONNECTED: u16 = 0x000c;
pub const EV_CONNECT_FAILED: u16 = 0x000d;
pub const EV_PIN_CODE_REQUEST: u16 = 0x000e;
pub const EV_USER_CONFIRM_REQUEST: u16 = 0x000f;
pub const EV_AUTH_FAILED: u16 = 0x0011;
pub const EV_DEVICE_FOUND: u16 = 0x0012;
pub const EV_DISCOVERING: u16 = 0x0013;
pub const EV_DEVICE_UNPAIRED: u16 = 0x0016;

pub const SUPPORTED_EVENTS: &[u16] = &[
    EV_CMD_COMPLETE,
    EV_CMD_STATUS,
    EV_INDEX_ADDED,
    EV_INDEX_REMOVED,
    EV_NEW_SETTINGS,
    EV_CLASS_OF_DEV_CHANGED,
    EV_LOCAL_NAME_CHANGED,
    EV_NEW_LINK_KEY,
    EV_DEVICE_CONNECTED,
    EV_DEVICE_DISCONNECTED,
    EV_CONNECT_FAILED,
    EV_PIN_CODE_REQUEST,
    EV_USER_CONFIRM_REQUEST,
    EV_AUTH_FAILED,
    EV_DEVICE_FOUND,
    EV_DISCOVERING,
    EV_DEVICE_UNPAIRED,
];

// status codes
pub const ST_SUCCESS: u8 = 0x00;
pub const ST_UNKNOWN_COMMAND: u8 = 0x01;
pub const ST_NOT_CONNECTED: u8 = 0x02;
pub const ST_FAILED: u8 = 0x03;
pub const ST_CONNECT_FAILED: u8 = 0x04;
pub const ST_AUTH_FAILED: u8 = 0x05;
pub const ST_NOT_PAIRED: u8 = 0x06;
pub const ST_NO_RESOURCES: u8 = 0x07;
pub const ST_TIMEOUT: u8 = 0x08;
pub const ST_ALREADY_CONNECTED: u8 = 0x09;
pub const ST_BUSY: u8 = 0x0a;
pub const ST_REJECTED: u8 = 0x0b;
pub const ST_NOT_SUPPORTED: u8 = 0x0c;
pub const ST_INVALID_PARAMS: u8 = 0x0d;
pub const ST_DISCONNECTED: u8 = 0x0e;
pub const ST_NOT_POWERED: u8 = 0x0f;
pub const ST_CANCELLED: u8 = 0x10;
pub const ST_INVALID_INDEX: u8 = 0x11;

// settings bits
pub const S_POWERED: u32 = 1 << 0;
pub const S_CONNECTABLE: u32 = 1 << 1;
pub const S_FAST_CONNECTABLE: u32 = 1 << 2;
pub const S_DISCOVERABLE: u32 = 1 << 3;
pub const S_BONDABLE: u32 = 1 << 4;
pub const S_LINK_SECURITY: u32 = 1 << 5;
pub const S_SSP: u32 = 1 << 6;
pub const S_BREDR: u32 = 1 << 7;
pub const S_HS: u32 = 1 << 8;
pub const S_LE: u32 = 1 << 9;
pub const S_ADVERTISING: u32 = 1 << 10;
pub const S_SECURE_CONN: u32 = 1 << 11;

pub const ADDR_BREDR: u8 = 0;
pub const ADDR_LE_PUBLIC: u8 = 1;
pub const ADDR_LE_RANDOM: u8 = 2;

pub const MAX_PARAMS: usize = 1024;

/// A command frame from user space: (opcode, controller index, parameters).
pub fn parse_command(buf: &[u8]) -> Option<(u16, u16, &[u8])> {
    if buf.len() < HDR {
        return None;
    }
    let (op, index, len) = (u16::from_le_bytes([buf[0], buf[1]]), u16::from_le_bytes([buf[2], buf[3]]), u16::from_le_bytes([buf[4], buf[5]]) as usize);
    if buf.len() != HDR + len || len > MAX_PARAMS {
        return None;
    }
    Some((op, index, &buf[HDR..]))
}

pub fn event_frame(ev: u16, index: u16, data: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(HDR + data.len());
    v.extend_from_slice(&ev.to_le_bytes());
    v.extend_from_slice(&index.to_le_bytes());
    v.extend_from_slice(&(data.len().min(u16::MAX as usize) as u16).to_le_bytes());
    v.extend_from_slice(data);
    v
}

pub fn cmd_complete(op: u16, index: u16, status: u8, data: &[u8]) -> Vec<u8> {
    let mut d = Vec::with_capacity(3 + data.len());
    d.extend_from_slice(&op.to_le_bytes());
    d.push(status);
    d.extend_from_slice(data);
    event_frame(EV_CMD_COMPLETE, index, &d)
}

pub fn cmd_status(op: u16, index: u16, status: u8) -> Vec<u8> {
    let mut d = Vec::with_capacity(3);
    d.extend_from_slice(&op.to_le_bytes());
    d.push(status);
    event_frame(EV_CMD_STATUS, index, &d)
}

/// `struct mgmt_rp_read_info` (280 bytes).
pub fn read_info(bdaddr: &[u8; 6], version: u8, manufacturer: u16, supported: u32, current: u32, class: [u8; 3], name: &str, short_name: &str) -> Vec<u8> {
    let mut v = Vec::with_capacity(280);
    v.extend_from_slice(bdaddr);
    v.push(version);
    v.extend_from_slice(&manufacturer.to_le_bytes());
    v.extend_from_slice(&supported.to_le_bytes());
    v.extend_from_slice(&current.to_le_bytes());
    v.extend_from_slice(&class);
    let mut n = [0u8; 249];
    let k = name.len().min(248);
    n[..k].copy_from_slice(&name.as_bytes()[..k]);
    v.extend_from_slice(&n);
    let mut s = [0u8; 11];
    let k = short_name.len().min(10);
    s[..k].copy_from_slice(&short_name.as_bytes()[..k]);
    v.extend_from_slice(&s);
    v
}

pub fn addr_info(bdaddr: &[u8; 6], ty: u8) -> [u8; 7] {
    let mut a = [0u8; 7];
    a[..6].copy_from_slice(bdaddr);
    a[6] = ty;
    a
}

/// Append one EIR field (length, type, data).
pub fn eir_field(eir: &mut Vec<u8>, ty: u8, data: &[u8]) {
    if data.len() < 255 {
        eir.push(data.len() as u8 + 1);
        eir.push(ty);
        eir.extend_from_slice(data);
    }
}

/// `struct mgmt_ev_device_found` payload.
pub fn device_found(bdaddr: &[u8; 6], addr_type: u8, rssi: i8, flags: u32, eir: &[u8]) -> Vec<u8> {
    let eir = &eir[..eir.len().min(1024)];
    let mut v = Vec::with_capacity(14 + eir.len());
    v.extend_from_slice(&addr_info(bdaddr, addr_type));
    v.push(rssi as u8);
    v.extend_from_slice(&flags.to_le_bytes());
    v.extend_from_slice(&(eir.len() as u16).to_le_bytes());
    v.extend_from_slice(eir);
    v
}

/// One device a discovery found: (address, address type, rssi, EIR data).
pub struct Found {
    pub bdaddr: [u8; 6],
    pub addr_type: u8,
    pub rssi: i8,
    pub eir: Vec<u8>,
}

/// Translate an HCI inquiry result event (Inquiry Result 0x02, with RSSI 0x22, Extended 0x2f)
/// or an LE Advertising Report (LE meta 0x3e / sub-event 2) into discovered devices.  Anything
/// malformed yields fewer (or no) devices, never a panic.
pub fn found_from_event(ev: &[u8]) -> Vec<Found> {
    let mut out = Vec::new();
    if ev.len() < 3 || ev[1] as usize + 2 != ev.len() {
        return out;
    }
    let p = &ev[2..];
    match ev[0] {
        0x02 => {
            // num; per device: bdaddr(6) pscan_rep(1) period(1) mode(1) class(3) clock(2) = 14 bytes
            let n = p[0] as usize;
            for i in 0..n.min((p.len() - 1) / 14) {
                let r = &p[1 + 14 * i..1 + 14 * (i + 1)];
                let mut eir = Vec::new();
                eir_field(&mut eir, 0x0d, &r[9..12]);
                out.push(Found { bdaddr: r[..6].try_into().unwrap(), addr_type: ADDR_BREDR, rssi: 0, eir });
            }
        }
        0x22 => {
            // per device: bdaddr(6) pscan_rep(1) period(1) class(3) clock(2) rssi(1) = 14 bytes
            let n = p[0] as usize;
            for i in 0..n.min((p.len() - 1) / 14) {
                let r = &p[1 + 14 * i..1 + 14 * (i + 1)];
                let mut eir = Vec::new();
                eir_field(&mut eir, 0x0d, &r[8..11]);
                out.push(Found { bdaddr: r[..6].try_into().unwrap(), addr_type: ADDR_BREDR, rssi: r[13] as i8, eir });
            }
        }
        0x2f => {
            // one device: bdaddr(6) pscan_rep(1) reserved(1) class(3) clock(2) rssi(1) eir(240)
            if p.len() >= 1 + 15 && p[0] >= 1 {
                let r = &p[1..];
                let mut eir = Vec::new();
                eir_field(&mut eir, 0x0d, &r[8..11]);
                let data = &r[14..];
                // the EIR data is a sequence of fields ending at the first zero length
                let mut at = 0;
                while at < data.len() && data[at] != 0 && at + 1 + data[at] as usize <= data.len() {
                    eir.extend_from_slice(&data[at..at + 1 + data[at] as usize]);
                    at += 1 + data[at] as usize;
                }
                out.push(Found { bdaddr: r[..6].try_into().unwrap(), addr_type: ADDR_BREDR, rssi: r[13] as i8, eir });
            }
        }
        0x3e if p.len() >= 2 && p[0] == 0x02 => {
            // sub-event, num_reports, then per report: evt_type(1) addr_type(1) bdaddr(6) len(1) data rssi(1)
            let n = p[1] as usize;
            let mut at = 2;
            for _ in 0..n {
                if at + 9 > p.len() {
                    break;
                }
                let (ev_type, ty) = (p[at], p[at + 1]);
                let dl = p[at + 8] as usize;
                if at + 9 + dl + 1 > p.len() {
                    break;
                }
                let _ = ev_type;
                let addr_type = le_addr_type(ty);
                out.push(Found { bdaddr: p[at + 2..at + 8].try_into().unwrap(), addr_type, rssi: p[at + 9 + dl] as i8, eir: p[at + 9..at + 9 + dl].to_vec() });
                at += 9 + dl + 1;
            }
        }
        _ => {}
    }
    out
}

/// Mgmt address type of an HCI LE address type (0 public, 1 random, 2/3 resolvable -> public/random identity).
pub fn le_addr_type(hci_type: u8) -> u8 {
    if hci_type == 0 || hci_type == 2 { ADDR_LE_PUBLIC } else { ADDR_LE_RANDOM }
}

/// HCI address type for a mgmt one (LE public 0, random 1).
pub fn hci_addr_type(mgmt: u8) -> u8 {
    if mgmt == ADDR_LE_RANDOM { 1 } else { 0 }
}
