// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Command builders.  Every builder returns the complete H4 packet (indicator 0x01 first).

use crate::{BdAddr, Error};
use alloc::vec::Vec;

pub const fn opcode(ogf: u16, ocf: u16) -> u16 {
    ogf << 10 | ocf
}

pub const OGF_LINK_CTL: u16 = 0x01;
pub const OGF_HOST_CTL: u16 = 0x03;
pub const OGF_INFO: u16 = 0x04;
pub const OGF_LE: u16 = 0x08;
pub const OGF_VENDOR: u16 = 0x3f;

pub const INQUIRY: u16 = opcode(1, 0x0001);
pub const DISCONNECT: u16 = opcode(1, 0x0006);
pub const SET_EVENT_MASK: u16 = opcode(3, 0x0001);
pub const RESET: u16 = opcode(3, 0x0003);
pub const READ_LOCAL_VERSION: u16 = opcode(4, 0x0001);
pub const READ_LOCAL_FEATURES: u16 = opcode(4, 0x0003);
pub const READ_BD_ADDR: u16 = opcode(4, 0x0009);
pub const LE_SET_EVENT_MASK: u16 = opcode(8, 0x0001);
pub const LE_SET_ADV_PARAMS: u16 = opcode(8, 0x0006);
pub const LE_SET_ADV_DATA: u16 = opcode(8, 0x0008);
pub const LE_SET_ADV_ENABLE: u16 = opcode(8, 0x000a);
pub const LE_SET_SCAN_PARAMS: u16 = opcode(8, 0x000b);
pub const LE_SET_SCAN_ENABLE: u16 = opcode(8, 0x000c);
pub const LE_CREATE_CONNECTION: u16 = opcode(8, 0x000d);

// Broadcom / Cypress vendor commands (Raspberry Pi 3B+/4: CYW43455).
pub const BCM_WRITE_BD_ADDR: u16 = opcode(0x3f, 0x0001);
pub const BCM_UPDATE_UART_BAUD: u16 = opcode(0x3f, 0x0018);
pub const BCM_DOWNLOAD_MINIDRIVER: u16 = opcode(0x3f, 0x002e);
pub const BCM_WRITE_RAM: u16 = opcode(0x3f, 0x004c);
pub const BCM_LAUNCH_RAM: u16 = opcode(0x3f, 0x004e);

/// Largest data block of one Write_RAM (the parameter block is 4 address bytes + data, at most 255).
pub const BCM_WRITE_RAM_MAX: usize = 251;

/// Any command from its opcode and parameter block.
pub fn command(op: u16, params: &[u8]) -> Result<Vec<u8>, Error> {
    let len = u8::try_from(params.len()).map_err(|_| Error::TooLong)?;
    let mut v = Vec::with_capacity(4 + params.len());
    v.push(1);
    v.extend_from_slice(&op.to_le_bytes());
    v.push(len);
    v.extend_from_slice(params);
    Ok(v)
}

fn fixed(op: u16, params: &[u8]) -> Vec<u8> {
    // Only called with parameter blocks that are statically small.
    command(op, params).unwrap_or_default()
}

pub fn reset() -> Vec<u8> {
    fixed(RESET, &[])
}
pub fn read_local_version() -> Vec<u8> {
    fixed(READ_LOCAL_VERSION, &[])
}
pub fn read_local_features() -> Vec<u8> {
    fixed(READ_LOCAL_FEATURES, &[])
}
pub fn read_bd_addr() -> Vec<u8> {
    fixed(READ_BD_ADDR, &[])
}
pub fn set_event_mask(mask: u64) -> Vec<u8> {
    fixed(SET_EVENT_MASK, &mask.to_le_bytes())
}
pub fn le_set_event_mask(mask: u64) -> Vec<u8> {
    fixed(LE_SET_EVENT_MASK, &mask.to_le_bytes())
}

/// Default event mask of the Bluetooth core specification plus the LE Meta event bit.
pub const DEFAULT_EVENT_MASK: u64 = 0x2000_1fff_ffff_ffff;

/// `scan_type`: 0 passive, 1 active.  Interval and window in units of 0.625 ms (valid 4..=0x4000, window <= interval).
pub fn le_set_scan_params(scan_type: u8, interval: u16, window: u16, own_addr_type: u8, filter_policy: u8) -> Result<Vec<u8>, Error> {
    if scan_type > 1 || own_addr_type > 3 || filter_policy > 3 {
        return Err(Error::Invalid("scan params"));
    }
    if !(4..=0x4000).contains(&interval) || !(4..=0x4000).contains(&window) || window > interval {
        return Err(Error::Invalid("scan interval/window"));
    }
    let mut p = [0u8; 7];
    p[0] = scan_type;
    p[1..3].copy_from_slice(&interval.to_le_bytes());
    p[3..5].copy_from_slice(&window.to_le_bytes());
    p[5] = own_addr_type;
    p[6] = filter_policy;
    command(LE_SET_SCAN_PARAMS, &p)
}

pub fn le_set_scan_enable(enable: bool, filter_duplicates: bool) -> Vec<u8> {
    fixed(LE_SET_SCAN_ENABLE, &[enable as u8, filter_duplicates as u8])
}

/// Advertising data: at most 31 bytes (the command always carries a 31 byte, zero padded, block).
pub fn le_set_adv_data(data: &[u8]) -> Result<Vec<u8>, Error> {
    if data.len() > 31 {
        return Err(Error::TooLong);
    }
    let mut p = [0u8; 32];
    p[0] = data.len() as u8;
    p[1..1 + data.len()].copy_from_slice(data);
    command(LE_SET_ADV_DATA, &p)
}

/// Intervals in units of 0.625 ms (valid 0x20..=0x4000, min <= max); `adv_type`: 0 ADV_IND, 2 ADV_SCAN_IND, 3 ADV_NONCONN_IND.
pub fn le_set_adv_params(min_interval: u16, max_interval: u16, adv_type: u8, own_addr_type: u8, channel_map: u8) -> Result<Vec<u8>, Error> {
    if !(0x20..=0x4000).contains(&min_interval) || !(0x20..=0x4000).contains(&max_interval) || min_interval > max_interval {
        return Err(Error::Invalid("adv interval"));
    }
    if adv_type > 4 || own_addr_type > 3 || channel_map == 0 || channel_map > 7 {
        return Err(Error::Invalid("adv params"));
    }
    let mut p = [0u8; 15];
    p[0..2].copy_from_slice(&min_interval.to_le_bytes());
    p[2..4].copy_from_slice(&max_interval.to_le_bytes());
    p[4] = adv_type;
    p[5] = own_addr_type;
    // p[6] peer address type, p[7..13] peer address: zero
    p[13] = channel_map;
    p[14] = 0; // filter policy: any
    command(LE_SET_ADV_PARAMS, &p)
}

pub fn le_set_adv_enable(enable: bool) -> Vec<u8> {
    fixed(LE_SET_ADV_ENABLE, &[enable as u8])
}

/// Direct connection to `peer` (public/random address type 0/1), all timing in the specification's units.
pub fn le_create_connection(
    scan_interval: u16,
    scan_window: u16,
    peer_type: u8,
    peer: BdAddr,
    conn_interval_min: u16,
    conn_interval_max: u16,
    latency: u16,
    supervision_timeout: u16,
) -> Result<Vec<u8>, Error> {
    if peer_type > 1 || conn_interval_min > conn_interval_max || !(6..=0x0c80).contains(&conn_interval_min) || conn_interval_max > 0x0c80 {
        return Err(Error::Invalid("connection params"));
    }
    if !(4..=0x4000).contains(&scan_interval) || !(4..=0x4000).contains(&scan_window) || scan_window > scan_interval {
        return Err(Error::Invalid("scan interval/window"));
    }
    if !(10..=0x0c80).contains(&supervision_timeout) || latency > 0x01f3 {
        return Err(Error::Invalid("latency/timeout"));
    }
    let mut p = [0u8; 25];
    p[0..2].copy_from_slice(&scan_interval.to_le_bytes());
    p[2..4].copy_from_slice(&scan_window.to_le_bytes());
    p[4] = 0; // filter policy: use the peer address
    p[5] = peer_type;
    p[6..12].copy_from_slice(&peer.0);
    p[12] = 0; // own address type: public
    p[13..15].copy_from_slice(&conn_interval_min.to_le_bytes());
    p[15..17].copy_from_slice(&conn_interval_max.to_le_bytes());
    p[17..19].copy_from_slice(&latency.to_le_bytes());
    p[19..21].copy_from_slice(&supervision_timeout.to_le_bytes());
    // p[21..25] min/max CE length: zero
    command(LE_CREATE_CONNECTION, &p)
}

/// `reason`: a "remote user terminated" style code (0x05, 0x13..=0x15, 0x1a, 0x29, 0x3b).
pub fn disconnect(handle: u16, reason: u8) -> Result<Vec<u8>, Error> {
    if handle > 0x0fff {
        return Err(Error::Invalid("handle"));
    }
    let mut p = [0u8; 3];
    p[..2].copy_from_slice(&handle.to_le_bytes());
    p[2] = reason;
    command(DISCONNECT, &p)
}

/// General inquiry: `lap` is the 24 bit LAP (0x9e8b33 = GIAC), `length` in units of 1.28 s (1..=0x30), `num_responses` 0 = unlimited.
pub fn inquiry(lap: u32, length: u8, num_responses: u8) -> Result<Vec<u8>, Error> {
    if !(0x9e8b00..=0x9e8b3f).contains(&lap) || !(1..=0x30).contains(&length) {
        return Err(Error::Invalid("inquiry"));
    }
    let l = lap.to_le_bytes();
    command(INQUIRY, &[l[0], l[1], l[2], length, num_responses])
}

// ---- Broadcom / Cypress ----

/// Update_UART_Baud_Rate (0xFC18) with an explicit rate (the "encoded" byte is 0).
pub fn bcm_update_uart_baud(baud: u32) -> Result<Vec<u8>, Error> {
    if baud == 0 {
        return Err(Error::Invalid("baud"));
    }
    let mut p = [0u8; 6];
    p[2..6].copy_from_slice(&baud.to_le_bytes());
    command(BCM_UPDATE_UART_BAUD, &p)
}

/// Write_BD_ADDR (0xFC01).
pub fn bcm_write_bd_addr(a: BdAddr) -> Vec<u8> {
    fixed(BCM_WRITE_BD_ADDR, &a.0)
}

/// Download_Minidriver (0xFC2E): puts the controller in patchram download mode.
pub fn bcm_download_minidriver() -> Vec<u8> {
    fixed(BCM_DOWNLOAD_MINIDRIVER, &[])
}

/// Write_RAM (0xFC4C): `data` (at most 251 bytes) to controller address `addr`.
pub fn bcm_write_ram(addr: u32, data: &[u8]) -> Result<Vec<u8>, Error> {
    if data.len() > BCM_WRITE_RAM_MAX {
        return Err(Error::TooLong);
    }
    let mut p = Vec::with_capacity(4 + data.len());
    p.extend_from_slice(&addr.to_le_bytes());
    p.extend_from_slice(data);
    command(BCM_WRITE_RAM, &p)
}

/// Launch_RAM (0xFC4E): start the downloaded firmware at `addr`.
pub fn bcm_launch_ram(addr: u32) -> Vec<u8> {
    fixed(BCM_LAUNCH_RAM, &addr.to_le_bytes())
}
