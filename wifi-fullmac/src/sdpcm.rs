// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! SDPCM (framing on SDIO function 2) and BCDC (control and data headers inside it).
//!
//! Frame: `[hw: len u16, ~len u16][sw: seq, chan|flags<<4, next_len, hdr_len, flow_ctl, credit(max_seq), rsvd u16]` = 12 bytes, then the
//! payload.  Control channel: a 16-byte CDC header `{cmd, len, flags(id<<16|ifidx<<12|SET=2|ERR=1), status}` and the data.
//! Data/event channel: a 4-byte BDC header `{flags(ver 2 <<4), prio, flags2(ifidx), data_offset(words)}` then the Ethernet frame.
//! All little endian.  Unverified against hardware.
use crate::{Error, le16, le32};
use alloc::vec::Vec;

pub const HDR_LEN: usize = 12;
pub const CDC_LEN: usize = 16;
pub const BDC_LEN: usize = 4;
pub const CH_CONTROL: u8 = 0;
pub const CH_EVENT: u8 = 1;
pub const CH_DATA: u8 = 2;
pub const CH_GLOM: u8 = 3;
/// Largest frame accepted from the chip.
pub const MAX_FRAME: usize = 4096 + 512;

pub const CDC_SET: u32 = 0x02;
pub const CDC_ERR: u32 = 0x01;
pub const CDC_ID_SHIFT: u32 = 16;
pub const BDC_VERSION: u8 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Sdpcm {
    /// Whole frame length including this header.
    pub len: u16,
    pub seq: u8,
    pub channel: u8,
    pub flags: u8,
    pub next_len: u8,
    /// Offset of the payload from the start of the frame.
    pub hdr_len: u8,
    pub flow: u8,
    /// Highest sequence number the chip will accept (transmit credit limit).
    pub credit: u8,
}

pub fn encode_hdr(h: &Sdpcm) -> [u8; HDR_LEN] {
    let mut b = [0u8; HDR_LEN];
    b[0..2].copy_from_slice(&h.len.to_le_bytes());
    b[2..4].copy_from_slice(&(!h.len).to_le_bytes());
    b[4] = h.seq;
    b[5] = h.channel & 0xf | h.flags << 4;
    b[6] = h.next_len;
    b[7] = h.hdr_len;
    b[8] = h.flow;
    b[9] = h.credit;
    b
}

/// Check the 4-byte hardware header: `(len, ~len)`.  Ok(0): the chip has nothing (all zero or all ones).
pub fn hw_len(b: &[u8]) -> Result<usize, Error> {
    let (l, n) = (le16(b, 0).ok_or(Error::Protocol)?, le16(b, 2).ok_or(Error::Protocol)?);
    if (l == 0 && n == 0) || (l == 0xffff && n == 0xffff) {
        return Ok(0);
    }
    if l ^ n != 0xffff {
        return Err(Error::Protocol);
    }
    let l = l as usize;
    if !(HDR_LEN..=MAX_FRAME).contains(&l) {
        return Err(Error::Protocol);
    }
    Ok(l)
}

/// Parse and validate a whole frame header.
pub fn parse_hdr(b: &[u8]) -> Result<Sdpcm, Error> {
    let len = hw_len(b)?;
    if len == 0 || b.len() < HDR_LEN || b.len() < len {
        return Err(Error::Protocol);
    }
    let hdr_len = b[7];
    if (hdr_len as usize) < HDR_LEN || hdr_len as usize > len {
        return Err(Error::Protocol);
    }
    Ok(Sdpcm { len: len as u16, seq: b[4], channel: b[5] & 0xf, flags: b[5] >> 4, next_len: b[6], hdr_len, flow: b[8], credit: b[9] })
}

/// Does the chip have credit for sequence number `seq` (max_seq - seq in 1..0x7f, modular)?
pub fn have_credit(tx_seq: u8, tx_max: u8) -> bool {
    let d = tx_max.wrapping_sub(tx_seq);
    d != 0 && d & 0x80 == 0
}

fn pad4(v: &mut Vec<u8>) {
    while v.len() % 4 != 0 {
        v.push(0);
    }
}

/// A control-channel frame carrying an ioctl: `id` is the request id, `set` write vs read, `len` the buffer length the caller expects back.
pub fn control_frame(seq: u8, id: u16, cmd: u32, set: bool, ifidx: u8, payload: &[u8], len: usize) -> Vec<u8> {
    let mut v = Vec::with_capacity(HDR_LEN + CDC_LEN + payload.len() + 4);
    v.extend_from_slice(&[0u8; HDR_LEN]);
    v.extend_from_slice(&cmd.to_le_bytes());
    v.extend_from_slice(&(len as u32).to_le_bytes());
    let flags = (id as u32) << CDC_ID_SHIFT | (ifidx as u32 & 0xf) << 12 | if set { CDC_SET } else { 0 };
    v.extend_from_slice(&flags.to_le_bytes());
    v.extend_from_slice(&0u32.to_le_bytes());
    v.extend_from_slice(payload);
    pad4(&mut v);
    let h = Sdpcm { len: v.len() as u16, seq, channel: CH_CONTROL, hdr_len: HDR_LEN as u8, ..Default::default() };
    v[..HDR_LEN].copy_from_slice(&encode_hdr(&h));
    v
}

/// A parsed CDC response.
#[derive(Debug, PartialEq, Eq)]
pub struct CdcResp<'a> {
    pub id: u16,
    pub cmd: u32,
    pub status: i32,
    pub error: bool,
    pub data: &'a [u8],
}

/// `payload` = frame bytes after the SDPCM header.
pub fn parse_cdc(payload: &[u8]) -> Result<CdcResp<'_>, Error> {
    let cmd = le32(payload, 0).ok_or(Error::Protocol)?;
    let flags = le32(payload, 8).ok_or(Error::Protocol)?;
    let status = le32(payload, 12).ok_or(Error::Protocol)? as i32;
    Ok(CdcResp { id: (flags >> CDC_ID_SHIFT) as u16, cmd, status, error: flags & CDC_ERR != 0, data: &payload[CDC_LEN..] })
}

/// A data-channel frame: SDPCM + BDC + Ethernet frame.
pub fn data_frame(seq: u8, ifidx: u8, eth: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(HDR_LEN + BDC_LEN + eth.len() + 4);
    v.extend_from_slice(&[0u8; HDR_LEN]);
    v.extend_from_slice(&[BDC_VERSION << 4, 0, ifidx, 0]);
    v.extend_from_slice(eth);
    pad4(&mut v);
    let h = Sdpcm { len: v.len() as u16, seq, channel: CH_DATA, hdr_len: HDR_LEN as u8, ..Default::default() };
    v[..HDR_LEN].copy_from_slice(&encode_hdr(&h));
    v
}

/// Strip the BDC header from a data/event payload: (ifidx, Ethernet frame or event ethernet frame).
pub fn parse_bdc(payload: &[u8]) -> Result<(u8, &[u8]), Error> {
    if payload.len() < BDC_LEN || payload[0] >> 4 != BDC_VERSION {
        return Err(Error::Protocol);
    }
    let off = BDC_LEN + payload[3] as usize * 4;
    Ok((payload[2] & 0xf, payload.get(off..).ok_or(Error::Protocol)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_roundtrip() {
        let h = Sdpcm { len: 100, seq: 7, channel: CH_EVENT, flags: 0, next_len: 0, hdr_len: 12, flow: 0, credit: 9 };
        let b = encode_hdr(&h);
        assert_eq!(b[0..2], [100, 0]);
        assert_eq!(b[2..4], [!100u8, 0xff]);
        let mut full = [0u8; 100];
        full[..12].copy_from_slice(&b);
        assert_eq!(parse_hdr(&full), Ok(h));
    }

    #[test]
    fn header_rejects_bad() {
        let mut b = [0u8; 64];
        assert_eq!(hw_len(&b), Ok(0)); // idle
        b[0] = 64;
        assert_eq!(hw_len(&b), Err(Error::Protocol)); // ~len wrong
        b[2] = !64;
        b[3] = 0xff;
        assert_eq!(hw_len(&b), Ok(64));
        b[7] = 8; // header shorter than 12
        assert_eq!(parse_hdr(&b), Err(Error::Protocol));
        b[7] = 200; // header longer than the frame
        assert_eq!(parse_hdr(&b), Err(Error::Protocol));
        let mut tiny = [0u8; 4];
        tiny[0] = 4;
        tiny[2] = !4;
        tiny[3] = 0xff;
        assert_eq!(hw_len(&tiny), Err(Error::Protocol)); // shorter than a header
        assert_eq!(parse_hdr(&b[..8]), Err(Error::Protocol)); // truncated buffer
    }

    #[test]
    fn credits() {
        assert!(have_credit(0, 4));
        assert!(!have_credit(4, 4));
        assert!(have_credit(254, 2)); // wraps
        assert!(!have_credit(5, 4)); // chip is behind: no credit
    }

    #[test]
    fn control_roundtrip() {
        let f = control_frame(3, 0x1234, 263, true, 0, b"abc", 3);
        assert_eq!(f.len() % 4, 0);
        let h = parse_hdr(&f).unwrap();
        assert_eq!((h.channel, h.seq, h.len as usize), (CH_CONTROL, 3, f.len()));
        let c = parse_cdc(&f[h.hdr_len as usize..]).unwrap();
        assert_eq!((c.id, c.cmd, c.status, c.error), (0x1234, 263, 0, false));
        assert_eq!(&c.data[..3], b"abc");
        let flags = u32::from_le_bytes(f[12 + 8..12 + 12].try_into().unwrap());
        assert_eq!(flags, 0x1234 << 16 | 2);
        assert_eq!(parse_cdc(&f[12..20]), Err(Error::Protocol));
    }

    #[test]
    fn data_roundtrip() {
        let eth = [0xaau8; 60];
        let f = data_frame(1, 0, &eth);
        let h = parse_hdr(&f).unwrap();
        assert_eq!(h.channel, CH_DATA);
        let (idx, e) = parse_bdc(&f[h.hdr_len as usize..h.len as usize]).unwrap();
        assert_eq!((idx, e), (0, &eth[..]));
        assert_eq!(parse_bdc(&[0, 0, 0, 0]), Err(Error::Protocol)); // wrong version
        assert_eq!(parse_bdc(&[0x20, 0, 0, 200]), Err(Error::Protocol)); // data_offset beyond frame
    }
}
