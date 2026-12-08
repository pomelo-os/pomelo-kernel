// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Goodix GT9xx (GT911 ...) I2C protocol: 16-bit big-endian register addresses.
//!   0x8047..  configuration (version, x max, y max (LE16 each), touch number, ... checksum at 0x80FF)
//!   0x8140..  product id (4 ASCII bytes, e.g. "911\0"), firmware version (LE16), x/y resolution (LE16 each)
//!   0x814E    status: bit7 = buffer ready, bit4 = have key, bits3..0 = touch count; MUST be written 0 after reading the frame
//!   0x814F..  8-byte point records: track id, x (LE16), y (LE16), size (LE16), reserved
use crate::{Controller, Info, Poll, RawPoint, TouchError};
use alloc::string::String;
use alloc::vec::Vec;
use i2c_core::I2cBus;

pub const REG_CONFIG: u16 = 0x8047;
pub const REG_CONFIG_CHKSUM: u16 = 0x80FF;
pub const CONFIG_LEN: usize = 186; // 0x8047..=0x8100
pub const REG_PRODUCT_ID: u16 = 0x8140;
pub const REG_STATUS: u16 = 0x814E;
pub const REG_POINTS: u16 = 0x814F;
pub const POINT_LEN: usize = 8;
/// GT9xx report at most 5 (GT911) .. 10 (GT928/GT9271) touches; the status nibble can say 15.
pub const MAX_TOUCHES: u8 = 10;

pub fn reg(r: u16) -> [u8; 2] {
    r.to_be_bytes()
}

/// Config checksum: two's complement of the byte sum of the first 184 bytes (everything before the checksum byte).
pub fn config_checksum(cfg: &[u8]) -> u8 {
    let n = cfg.len().min(CONFIG_LEN - 2);
    cfg[..n].iter().fold(0u8, |a, &b| a.wrapping_add(b)).wrapping_neg()
}

/// Verify a 186-byte config block (checksum byte at index 184).
pub fn config_ok(cfg: &[u8]) -> bool {
    cfg.len() >= CONFIG_LEN - 1 && config_checksum(cfg) == cfg[CONFIG_LEN - 2]
}

/// The product id string of 4 raw bytes: ASCII digits/letters up to the first NUL; anything else is garbage.
pub fn parse_product_id(b: &[u8]) -> Option<String> {
    if b.len() < 4 {
        return None;
    }
    let s: Vec<u8> = b[..4].iter().copied().take_while(|&c| c != 0).collect();
    if s.is_empty() || !s.iter().all(|c| c.is_ascii_alphanumeric()) {
        return None;
    }
    Some(String::from_utf8_lossy(&s).into_owned())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Status {
    pub ready: bool,
    pub have_key: bool,
    pub count: u8,
}

pub fn parse_status(b: u8) -> Status {
    Status { ready: b & 0x80 != 0, have_key: b & 0x10 != 0, count: b & 0x0f }
}

/// Decode `n` point records from `b` (fewer bytes than needed: error).  Records with an id above 15 are discarded.
pub fn parse_points(b: &[u8], n: usize) -> Result<Vec<RawPoint>, TouchError> {
    if n > MAX_TOUCHES as usize || b.len() < n * POINT_LEN {
        return Err(TouchError::Protocol("short point block"));
    }
    let mut v = Vec::with_capacity(n);
    for r in b.chunks_exact(POINT_LEN).take(n) {
        if r[0] > 15 {
            continue;
        }
        v.push(RawPoint {
            id: r[0],
            x: u16::from_le_bytes([r[1], r[2]]),
            y: u16::from_le_bytes([r[3], r[4]]),
            size: u16::from_le_bytes([r[5], r[6]]),
        });
    }
    Ok(v)
}

/// Driver state for one GT9xx at `addr`.
pub struct Goodix {
    pub addr: u16,
    pub max_touches: u8,
    pub frames: u32,
}

impl Goodix {
    pub fn new(addr: u16) -> Self {
        Goodix { addr, max_touches: 5, frames: 0 }
    }
}

impl Controller for Goodix {
    fn probe(&mut self, bus: &mut dyn I2cBus) -> Result<Info, TouchError> {
        let mut id = [0u8; 10];
        bus.write_read(self.addr, &reg(REG_PRODUCT_ID), &mut id)?;
        let product_id = parse_product_id(&id).ok_or(TouchError::Protocol("not a Goodix product id"))?;
        let fw_version = u16::from_le_bytes([id[4], id[5]]);
        let mut cfg = [0u8; CONFIG_LEN];
        bus.write_read(self.addr, &reg(REG_CONFIG), &mut cfg)?;
        let (mut x_max, mut y_max) = (u16::from_le_bytes([cfg[1], cfg[2]]), u16::from_le_bytes([cfg[3], cfg[4]]));
        if x_max == 0 || y_max == 0 {
            // config not usable: the resolution registers of the id block
            x_max = u16::from_le_bytes([id[6], id[7]]);
            y_max = u16::from_le_bytes([id[8], id[9]]);
        }
        let tn = cfg[5] & 0x0f;
        self.max_touches = if (1..=MAX_TOUCHES).contains(&tn) { tn } else { 5 };
        // clear a stale "buffer ready" flag so the first frame is a fresh one
        bus.transfer(&mut [i2c_core::Msg::write(self.addr, &[0x81, 0x4E, 0])])?;
        Ok(Info {
            controller: alloc::format!("goodix GT{product_id}"),
            product_id,
            fw_version,
            x_max,
            y_max,
            max_touches: self.max_touches,
            cfg_checksum_ok: Some(config_ok(&cfg)),
        })
    }

    fn poll(&mut self, bus: &mut dyn I2cBus) -> Result<Poll, TouchError> {
        let mut s = [0u8; 1];
        bus.write_read(self.addr, &reg(REG_STATUS), &mut s)?;
        let st = parse_status(s[0]);
        if !st.ready {
            return Ok(Poll::NoData);
        }
        let ack = |bus: &mut dyn I2cBus, a: u16| bus.transfer(&mut [i2c_core::Msg::write(a, &[0x81, 0x4E, 0])]);
        if st.count > self.max_touches {
            // garbage: acknowledge (or the controller stalls) and drop the frame
            let _ = ack(bus, self.addr);
            return Err(TouchError::BadCount(st.count));
        }
        let mut pts = Vec::new();
        if st.count > 0 {
            let mut buf = [0u8; MAX_TOUCHES as usize * POINT_LEN];
            let n = st.count as usize * POINT_LEN;
            if let Err(e) = bus.write_read(self.addr, &reg(REG_POINTS), &mut buf[..n]) {
                let _ = ack(bus, self.addr);
                return Err(e.into());
            }
            pts = parse_points(&buf[..n], st.count as usize)?;
        }
        ack(bus, self.addr)?;
        self.frames = self.frames.wrapping_add(1);
        Ok(Poll::Frame(pts))
    }
}
