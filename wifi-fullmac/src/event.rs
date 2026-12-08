// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Firmware events: Ethernet frame (type 0x886c) with a Broadcom header (`subtype 0x8001, len, ver, OUI 00:10:18, usr_subtype`) and the event
//! message.  Event fields are BIG endian (unlike ioctl payloads).  Unverified against hardware.
use crate::{Error, be16, be32};

pub const ETH_P_BRCM: u16 = 0x886c;
pub const E_SET_SSID: u32 = 0;
pub const E_JOIN: u32 = 1;
pub const E_AUTH: u32 = 3;
pub const E_DEAUTH: u32 = 5;
pub const E_DEAUTH_IND: u32 = 6;
pub const E_ASSOC: u32 = 7;
pub const E_DISASSOC: u32 = 11;
pub const E_DISASSOC_IND: u32 = 12;
pub const E_LINK: u32 = 16;
pub const E_PSK_SUP: u32 = 46;
pub const E_ESCAN_RESULT: u32 = 69;
pub const EVENT_MAX: u32 = 160;

pub const STATUS_SUCCESS: u32 = 0;
pub const STATUS_FAIL: u32 = 1;
pub const STATUS_TIMEOUT: u32 = 2;
pub const STATUS_NO_NETWORKS: u32 = 3;
pub const STATUS_ABORT: u32 = 4;
pub const STATUS_PARTIAL: u32 = 8;
/// E_PSK_SUP status: keys installed (4-way handshake done).
pub const SUP_KEYED: u32 = 6;
pub const LINK_UP: u16 = 1;

const OUI: [u8; 3] = [0x00, 0x10, 0x18];
const BRCM_HDR: usize = 10;
const MSG_LEN: usize = 48;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Event<'a> {
    pub typ: u32,
    pub flags: u16,
    pub status: u32,
    pub reason: u32,
    pub auth_type: u32,
    pub addr: [u8; 6],
    pub ifidx: u8,
    pub bsscfg: u8,
    pub data: &'a [u8],
}

/// Parse an event from the Ethernet frame the chip delivers on the event (or data) channel.
pub fn parse(eth: &[u8]) -> Result<Event<'_>, Error> {
    if be16(eth, 12) != Some(ETH_P_BRCM) {
        return Err(Error::Protocol);
    }
    let b = eth.get(14..).ok_or(Error::Protocol)?;
    if be16(b, 0) != Some(0x8001) || b.get(4..10).is_none_or(|h| h[1..4] != OUI) {
        return Err(Error::Protocol);
    }
    let m = b.get(BRCM_HDR..BRCM_HDR + MSG_LEN).ok_or(Error::Protocol)?;
    let datalen = be32(m, 20).ok_or(Error::Protocol)? as usize;
    let data = b.get(BRCM_HDR + MSG_LEN..).ok_or(Error::Protocol)?;
    let data = data.get(..datalen).ok_or(Error::Protocol)?;
    let mut addr = [0u8; 6];
    addr.copy_from_slice(&m[24..30]);
    Ok(Event {
        typ: be32(m, 4).ok_or(Error::Protocol)?,
        flags: be16(m, 2).ok_or(Error::Protocol)?,
        status: be32(m, 8).ok_or(Error::Protocol)?,
        reason: be32(m, 12).ok_or(Error::Protocol)?,
        auth_type: be32(m, 16).ok_or(Error::Protocol)?,
        addr,
        ifidx: m[46],
        bsscfg: m[47],
        data,
    })
}

/// Build an event frame (used by the mock chip and the tests).
pub fn build(typ: u32, status: u32, reason: u32, flags: u16, addr: [u8; 6], data: &[u8]) -> alloc::vec::Vec<u8> {
    let mut v = alloc::vec::Vec::with_capacity(14 + BRCM_HDR + MSG_LEN + data.len());
    v.extend_from_slice(&[0xff; 6]);
    v.extend_from_slice(&addr);
    v.extend_from_slice(&ETH_P_BRCM.to_be_bytes());
    v.extend_from_slice(&0x8001u16.to_be_bytes());
    v.extend_from_slice(&((MSG_LEN + data.len()) as u16).to_be_bytes());
    v.push(0);
    v.extend_from_slice(&OUI);
    v.extend_from_slice(&1u16.to_be_bytes());
    v.extend_from_slice(&2u16.to_be_bytes()); // event message version
    v.extend_from_slice(&flags.to_be_bytes());
    v.extend_from_slice(&typ.to_be_bytes());
    v.extend_from_slice(&status.to_be_bytes());
    v.extend_from_slice(&reason.to_be_bytes());
    v.extend_from_slice(&0u32.to_be_bytes());
    v.extend_from_slice(&(data.len() as u32).to_be_bytes());
    v.extend_from_slice(&addr);
    v.extend_from_slice(b"wlan0\0\0\0\0\0\0\0\0\0\0\0");
    v.push(0);
    v.push(0);
    v.extend_from_slice(data);
    v
}

/// The event mask for the "event_msgs" iovar: one bit per event number, only the ones this driver handles.
pub fn mask() -> [u8; (EVENT_MAX as usize).div_ceil(8)] {
    let mut m = [0u8; (EVENT_MAX as usize).div_ceil(8)];
    for e in [E_SET_SSID, E_JOIN, E_AUTH, E_DEAUTH, E_DEAUTH_IND, E_ASSOC, E_DISASSOC, E_DISASSOC_IND, E_LINK, E_PSK_SUP, E_ESCAN_RESULT] {
        m[e as usize / 8] |= 1 << (e % 8);
    }
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let f = build(E_LINK, 0, 0, LINK_UP, [1, 2, 3, 4, 5, 6], b"xyz");
        let e = parse(&f).unwrap();
        assert_eq!((e.typ, e.status, e.flags, e.addr, e.data), (E_LINK, 0, LINK_UP, [1, 2, 3, 4, 5, 6], &b"xyz"[..]));
        assert_eq!(f[12..14], [0x88, 0x6c]);
    }

    #[test]
    fn rejects_bad() {
        let f = build(E_LINK, 0, 0, 0, [0; 6], b"abc");
        assert!(parse(&f[..30]).is_err());
        assert!(parse(&f[..f.len() - 1]).is_err(), "datalen beyond the frame");
        let mut g = f.clone();
        g[12] = 0x08;
        assert!(parse(&g).is_err());
        let mut g = f.clone();
        g[14 + 5] = 9; // wrong OUI
        assert!(parse(&g).is_err());
        for n in 0..f.len() {
            let _ = parse(&f[..n]);
        }
    }

    #[test]
    fn event_mask() {
        let m = mask();
        assert_eq!(m[0] & 1, 1); // SET_SSID
        assert_ne!(m[69 / 8] & 1 << 5, 0);
        assert_eq!(m[2] & 1 << 7, 0); // 23 not set
    }
}
