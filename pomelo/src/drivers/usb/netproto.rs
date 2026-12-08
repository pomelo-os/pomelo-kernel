// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Wire formats of USB network devices, as pure functions on byte slices: CDC functional
//! descriptors (ECM/NCM), RNDIS control and data messages, NCM transfer blocks (NTB16).
//!
//! No kernel types here, so the host-side tests (`tools/usbproto`) compile this file as is.
//! Everything read from the device is untrusted: lengths and offsets are validated against
//! the buffer before use and parsers return `None`/`Err` instead of panicking.

use alloc::vec::Vec;

// ---------------------------------------------------------------------------
// CDC functional descriptors.
// ---------------------------------------------------------------------------

#[derive(Default, Debug, PartialEq, Clone)]
pub struct CdcFuncs {
    /// String index of the Ethernet MAC address (12 hex digits), ECM and NCM.
    pub mac_index: Option<u8>,
    /// wMaxSegmentSize of the Ethernet descriptor.
    pub max_segment: u16,
    pub union_master: Option<u8>,
    pub union_slaves: Vec<u8>,
    /// An NCM functional descriptor is present.
    pub ncm: bool,
}

/// Collect the class-specific descriptors that follow alternate setting 0 of interface `iface`
/// in a raw configuration descriptor.
pub fn parse_cdc_funcs(cfg: &[u8], iface: u8) -> CdcFuncs {
    let mut out = CdcFuncs::default();
    let mut pos = 0;
    let mut inside = false;
    while pos + 2 <= cfg.len() {
        let (len, ty) = (cfg[pos] as usize, cfg[pos + 1]);
        if len < 2 || pos + len > cfg.len() {
            break;
        }
        let d = &cfg[pos..pos + len];
        match ty {
            4 if len >= 9 => inside = d[2] == iface && d[3] == 0,
            0x24 if inside && len >= 3 => match d[2] {
                // Union: master, slaves...
                6 if len >= 5 => {
                    out.union_master = Some(d[3]);
                    out.union_slaves = d[4..].iter().copied().take(8).collect();
                }
                // Ethernet networking.
                0x0f if len >= 13 => {
                    out.mac_index = Some(d[3]).filter(|&i| i != 0);
                    out.max_segment = u16::from_le_bytes([d[8], d[9]]);
                }
                0x1a => out.ncm = true,
                _ => {}
            },
            _ => {}
        }
        pos += len;
    }
    out
}

/// "0123456789AB" (12 hex digits, either case) -> MAC address.
pub fn parse_mac_hex(s: &str) -> Option<[u8; 6]> {
    let b = s.as_bytes();
    if b.len() != 12 {
        return None;
    }
    let mut mac = [0u8; 6];
    for (i, m) in mac.iter_mut().enumerate() {
        let hi = (b[2 * i] as char).to_digit(16)?;
        let lo = (b[2 * i + 1] as char).to_digit(16)?;
        *m = (hi * 16 + lo) as u8;
    }
    // A zero or multicast address cannot belong to a NIC.
    if mac == [0; 6] || mac[0] & 1 != 0 {
        return None;
    }
    Some(mac)
}

// ---------------------------------------------------------------------------
// RNDIS (MS Remote NDIS over USB).
// ---------------------------------------------------------------------------

pub const RNDIS_PACKET: u32 = 1;
pub const RNDIS_INIT: u32 = 2;
pub const RNDIS_HALT: u32 = 3;
pub const RNDIS_QUERY: u32 = 4;
pub const RNDIS_SET: u32 = 5;
pub const RNDIS_KEEPALIVE: u32 = 8;
pub const RNDIS_COMPLETE: u32 = 0x8000_0000;
pub const RNDIS_STATUS_SUCCESS: u32 = 0;

pub const OID_802_3_PERMANENT_ADDRESS: u32 = 0x0101_0101;
pub const OID_GEN_CURRENT_PACKET_FILTER: u32 = 0x0001_010e;
pub const OID_GEN_MEDIA_CONNECT_STATUS: u32 = 0x0001_0114;
pub const FILTER_DIRECTED: u32 = 1;
pub const FILTER_MULTICAST: u32 = 2;
pub const FILTER_BROADCAST: u32 = 8;
pub const FILTER_PROMISCUOUS: u32 = 0x20;

/// Size of the REMOTE_NDIS_PACKET_MSG header we send (and the minimum we accept).
pub const RNDIS_PKT_HDR: usize = 44;

fn put32(v: &mut Vec<u8>, x: u32) {
    v.extend_from_slice(&x.to_le_bytes());
}

fn get32(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(off..off + 4)?.try_into().ok()?))
}

pub fn rndis_init_msg(req: u32, max_transfer: u32) -> Vec<u8> {
    let mut v = Vec::with_capacity(24);
    for x in [RNDIS_INIT, 24, req, 1, 0, max_transfer] {
        put32(&mut v, x);
    }
    v
}

pub fn rndis_halt_msg(req: u32) -> Vec<u8> {
    let mut v = Vec::with_capacity(12);
    for x in [RNDIS_HALT, 12, req] {
        put32(&mut v, x);
    }
    v
}

pub fn rndis_query_msg(req: u32, oid: u32) -> Vec<u8> {
    let mut v = Vec::with_capacity(32);
    // Info buffer length 0 at offset 20 (counted from the request-id field).  Some devices (QEMU)
    // reject an offset that points at the very end of the message, so one padding word follows.
    for x in [RNDIS_QUERY, 32, req, oid, 0, 20, 0, 0] {
        put32(&mut v, x);
    }
    v
}

pub fn rndis_set_msg(req: u32, oid: u32, value: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(28 + value.len());
    for x in [RNDIS_SET, 28 + value.len() as u32, req, oid, value.len() as u32, 20, 0] {
        put32(&mut v, x);
    }
    v.extend_from_slice(value);
    v
}

pub fn rndis_keepalive_cmplt(req: u32) -> Vec<u8> {
    let mut v = Vec::with_capacity(16);
    for x in [RNDIS_KEEPALIVE | RNDIS_COMPLETE, 16, req, RNDIS_STATUS_SUCCESS] {
        put32(&mut v, x);
    }
    v
}

#[derive(Debug, PartialEq)]
pub struct RndisReply<'a> {
    pub msg_type: u32,
    pub req_id: u32,
    pub status: u32,
    /// Query result bytes (QUERY_CMPLT) or the data after the fixed part.
    pub info: &'a [u8],
    /// INITIALIZE_CMPLT: the device's max transfer size and packet alignment (as exponent).
    pub max_transfer: u32,
}

/// Validate a control response.  `expect` is the request type (the reply has `RNDIS_COMPLETE` set).
/// KEEPALIVE requests from the device come back with msg_type KEEPALIVE.
pub fn rndis_parse_reply(buf: &[u8]) -> Option<RndisReply<'_>> {
    let ty = get32(buf, 0)?;
    let len = get32(buf, 4)? as usize;
    if len < 12 || len > buf.len() {
        return None;
    }
    let b = &buf[..len];
    let req_id = get32(b, 8)?;
    match ty {
        t if t == RNDIS_INIT | RNDIS_COMPLETE => {
            // type, len, req, status, major, minor, flags, medium, max pkts, max transfer, align, ...
            let status = get32(b, 12)?;
            let max_transfer = get32(b, 36).unwrap_or(0);
            Some(RndisReply { msg_type: ty, req_id, status, info: &[], max_transfer })
        }
        t if t == RNDIS_QUERY | RNDIS_COMPLETE => {
            let status = get32(b, 12)?;
            let n = get32(b, 16)? as usize;
            let off = get32(b, 20)? as usize;
            // offset counts from the request-id field (byte 8)
            let start = off.checked_add(8)?;
            let end = start.checked_add(n)?;
            let info = if status == RNDIS_STATUS_SUCCESS { b.get(start..end)? } else { &[] };
            Some(RndisReply { msg_type: ty, req_id, status, info, max_transfer: 0 })
        }
        t if t == RNDIS_SET | RNDIS_COMPLETE => Some(RndisReply { msg_type: ty, req_id, status: get32(b, 12)?, info: &[], max_transfer: 0 }),
        RNDIS_KEEPALIVE => Some(RndisReply { msg_type: ty, req_id, status: 0, info: &[], max_transfer: 0 }),
        _ => None,
    }
}

/// Prefix `frame` with the REMOTE_NDIS_PACKET_MSG header.
pub fn rndis_wrap(frame: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(RNDIS_PKT_HDR + frame.len());
    // type, length, data offset (from byte 8), data length, OOB offset/len/count, per-packet info offset/len, vc, reserved
    for x in [RNDIS_PACKET, (RNDIS_PKT_HDR + frame.len()) as u32, (RNDIS_PKT_HDR - 8) as u32, frame.len() as u32, 0, 0, 0, 0, 0, 0, 0] {
        put32(&mut v, x);
    }
    v.extend_from_slice(frame);
    v
}

/// Split a bulk-IN transfer into Ethernet frames (one transfer may carry several messages).
/// Malformed messages end the walk; frames longer than `max_frame` or shorter than a header are dropped.
pub fn rndis_unwrap(mut buf: &[u8], max_frame: usize, out: &mut Vec<Vec<u8>>) {
    while buf.len() >= 8 {
        let (Some(ty), Some(len)) = (get32(buf, 0), get32(buf, 4)) else { return };
        let len = len as usize;
        if len < 8 || len > buf.len() {
            return;
        }
        if ty == RNDIS_PACKET && len >= RNDIS_PKT_HDR {
            let off = get32(buf, 8).unwrap_or(u32::MAX) as usize;
            let dlen = get32(buf, 12).unwrap_or(u32::MAX) as usize;
            if let (Some(start), true) = (off.checked_add(8), dlen >= 14 && dlen <= max_frame) {
                if let Some(end) = start.checked_add(dlen).filter(|&e| e <= len) {
                    out.push(buf[start..end].to_vec());
                }
            }
        }
        buf = &buf[len..];
    }
}

// ---------------------------------------------------------------------------
// NCM (CDC Network Control Model), 16-bit NTBs.
// ---------------------------------------------------------------------------

pub const NTH16_LEN: usize = 12;
pub const NDP16_LEN: usize = 16; // header 8 + one datagram entry + terminator

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct NtbParams {
    pub formats: u16,
    pub in_max: u32,
    pub out_max: u32,
    pub out_divisor: u16,
    pub out_remainder: u16,
    pub out_align: u16,
}

impl NtbParams {
    /// Parse the 28-byte reply of GET_NTB_PARAMETERS.
    pub fn parse(b: &[u8]) -> Option<NtbParams> {
        if b.len() < 28 {
            return None;
        }
        let le16 = |o: usize| u16::from_le_bytes([b[o], b[o + 1]]);
        let le32 = |o: usize| u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
        let p = NtbParams { formats: le16(2), in_max: le32(4), out_max: le32(16), out_divisor: le16(20), out_remainder: le16(22), out_align: le16(24) };
        // Sane limits: an NTB must hold a header, a frame and a table; alignments are powers of two.
        if p.formats & 1 == 0 || p.in_max < 2048 || p.out_max < 2048 {
            return None;
        }
        let pow2 = |x: u16| x == 0 || x.is_power_of_two();
        if !pow2(p.out_align) || !pow2(p.out_divisor) || p.out_remainder >= p.out_divisor.max(1) && p.out_divisor != 0 {
            return None;
        }
        Some(p)
    }
}

fn align_up(x: usize, a: usize) -> usize {
    if a <= 1 { x } else { x.div_ceil(a) * a }
}

/// One datagram in an NTB16.  `None` if it does not fit the device's `out_max`.
pub fn ncm_build_ntb16(frame: &[u8], seq: u16, p: &NtbParams) -> Option<Vec<u8>> {
    let div = (p.out_divisor as usize).max(1);
    let mut off = NTH16_LEN;
    // datagram offset == remainder (mod divisor)
    while off % div != p.out_remainder as usize % div {
        off += 1;
    }
    let ndp = align_up(off + frame.len(), (p.out_align as usize).max(4));
    let total = ndp + NDP16_LEN;
    if total > p.out_max as usize || total > 0xffff {
        return None;
    }
    let mut v = alloc::vec![0u8; total];
    v[0..4].copy_from_slice(b"NCMH");
    v[4..6].copy_from_slice(&(NTH16_LEN as u16).to_le_bytes());
    v[6..8].copy_from_slice(&seq.to_le_bytes());
    v[8..10].copy_from_slice(&(total as u16).to_le_bytes());
    v[10..12].copy_from_slice(&(ndp as u16).to_le_bytes());
    v[off..off + frame.len()].copy_from_slice(frame);
    v[ndp..ndp + 4].copy_from_slice(b"NCM0");
    v[ndp + 4..ndp + 6].copy_from_slice(&(NDP16_LEN as u16).to_le_bytes());
    // next NDP 0; entry: index, length; terminator zeros
    v[ndp + 8..ndp + 10].copy_from_slice(&(off as u16).to_le_bytes());
    v[ndp + 10..ndp + 12].copy_from_slice(&(frame.len() as u16).to_le_bytes());
    Some(v)
}

/// Datagram ranges (start, end) inside a received NTB16.  Everything inconsistent returns an empty list.
pub fn ncm_parse_ntb16(b: &[u8]) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let le16 = |o: usize| b.get(o..o + 2).map(|x| u16::from_le_bytes([x[0], x[1]]) as usize);
    if b.len() < NTH16_LEN || &b[0..4] != b"NCMH" || le16(4) != Some(NTH16_LEN) {
        return out;
    }
    let block = le16(8).unwrap_or(0);
    // A zero block length means "the transfer length" for NTBs that need a ZLP.
    let limit = if block == 0 { b.len() } else { block.min(b.len()) };
    let mut ndp = le16(10).unwrap_or(0);
    let mut hops = 0;
    while ndp != 0 && hops < 4 {
        hops += 1;
        if ndp < NTH16_LEN || ndp + 8 > limit || &b[ndp..ndp + 4] != b"NCM0" {
            break;
        }
        let len = le16(ndp + 4).unwrap_or(0);
        if len < 16 || ndp + len > limit {
            break;
        }
        let mut e = ndp + 8;
        while e + 4 <= ndp + len && out.len() < 64 {
            let (idx, dl) = (le16(e).unwrap_or(0), le16(e + 2).unwrap_or(0));
            if idx == 0 || dl == 0 {
                break;
            }
            if idx >= NTH16_LEN && idx + dl <= limit && dl >= 14 {
                out.push((idx, idx + dl));
            }
            e += 4;
        }
        ndp = le16(ndp + 6).unwrap_or(0);
    }
    out
}
