// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! FocalTech FT5x06 / FT5x26 (8-bit register addresses) and the Raspberry Pi firmware's shared-memory copy of the FT5406.
//!   0x00 device mode, 0x01 gesture id, 0x02 TD_STATUS (touch count in the low nibble), then 6-byte records from 0x03:
//!     [0] event flag (bits 7..6: 0 down, 1 up, 2 contact, 3 none) | x high nibble, [1] x low, [2] touch id (high nibble; 0xf = invalid) | y high nibble,
//!     [3] y low, [4] weight, [5] area.
//!   0xA3 chip id, 0xA6 firmware version, 0xA8 vendor id.
//! Raspberry Pi (`raspberrypi-ts`, the official 7" DSI panel): the VideoCore firmware polls the FT5406 itself and mirrors it in a
//! 4 KiB shared page handed out by the mailbox tag SET_TOUCHBUF (0x0004801f); layout (see [`parse_rpi_shm`]):
//!   u8 device_mode, u8 gesture_id, u8 num_points, then 10 x { u8 xh, u8 xl, u8 yh, u8 yl, u8 weight, u8 id_area }.
//! The reader sets num_points = 99 after consuming a frame and the firmware overwrites it: 99 means "no new data".
//! (The mailbox transport itself is not wired in the arm64 kernel: there is no mailbox driver.)
use crate::{Controller, Info, Poll, RawPoint, TouchError};
use alloc::vec::Vec;
use i2c_core::I2cBus;

pub const REG_BLOCK_LEN: usize = 3 + 6 * MAX_TOUCHES as usize; // 33 bytes: through the 5th record
pub const MAX_TOUCHES: u8 = 5;
pub const RPI_MAX_TOUCHES: u8 = 10;
pub const RPI_NO_DATA: u8 = 99;
pub const RPI_SHM_LEN: usize = 3 + 6 * RPI_MAX_TOUCHES as usize;

pub const EV_DOWN: u8 = 0;
pub const EV_UP: u8 = 1;
pub const EV_CONTACT: u8 = 2;
pub const EV_NONE: u8 = 3;

/// Decode the register block (bytes from register 0): the fingers that are down or moving (UP / NONE records are not fingers).
pub fn parse_block(b: &[u8], max: u8) -> Result<Vec<RawPoint>, TouchError> {
    if b.len() < 3 {
        return Err(TouchError::Protocol("short FT5x06 block"));
    }
    let n = b[2] & 0x0f;
    if n > max {
        return Err(TouchError::BadCount(n));
    }
    let need = 3 + 6 * n as usize;
    if b.len() < need {
        return Err(TouchError::Protocol("short FT5x06 block"));
    }
    let mut v = Vec::with_capacity(n as usize);
    for r in b[3..need].chunks_exact(6) {
        let ev = r[0] >> 6;
        let id = r[2] >> 4;
        if ev == EV_UP || ev == EV_NONE || id == 0x0f {
            continue;
        }
        v.push(RawPoint { id, x: (((r[0] & 0x0f) as u16) << 8) | r[1] as u16, y: (((r[2] & 0x0f) as u16) << 8) | r[3] as u16, size: r[4] as u16 });
    }
    Ok(v)
}

/// Decode the Pi's shared-memory page (at least [`RPI_SHM_LEN`] bytes).  `None` = no new frame (num_points == 99).
/// The caller must write 99 back to byte 2 after a successful read.
pub fn parse_rpi_shm(b: &[u8]) -> Result<Option<Vec<RawPoint>>, TouchError> {
    if b.len() < RPI_SHM_LEN {
        return Err(TouchError::Protocol("short shared memory"));
    }
    let n = b[2];
    if n == RPI_NO_DATA {
        return Ok(None);
    }
    if n > RPI_MAX_TOUCHES {
        return Err(TouchError::BadCount(n));
    }
    let mut v = Vec::new();
    for r in b[3..3 + 6 * n as usize].chunks_exact(6) {
        let (ev, id) = (r[0] >> 6, r[2] >> 4);
        if ev == EV_UP || ev == EV_NONE {
            continue;
        }
        v.push(RawPoint { id, x: (((r[0] & 0x0f) as u16) << 8) | r[1] as u16, y: (((r[2] & 0x0f) as u16) << 8) | r[3] as u16, size: r[4] as u16 });
    }
    Ok(Some(v))
}

/// Direct I2C FT5x06.
pub struct Ft5x06 {
    pub addr: u16,
    /// Resolution reported when probing (the chip has no resolution register): from the `touch=` argument.
    pub x_max: u16,
    pub y_max: u16,
    pub max_touches: u8,
}

impl Ft5x06 {
    pub fn new(addr: u16, x_max: u16, y_max: u16) -> Self {
        Ft5x06 { addr, x_max, y_max, max_touches: MAX_TOUCHES }
    }
}

impl Controller for Ft5x06 {
    fn probe(&mut self, bus: &mut dyn I2cBus) -> Result<Info, TouchError> {
        let (mut chip, mut fw, mut vendor) = ([0u8; 1], [0u8; 1], [0u8; 1]);
        bus.write_read(self.addr, &[0xA3], &mut chip)?;
        bus.write_read(self.addr, &[0xA6], &mut fw)?;
        bus.write_read(self.addr, &[0xA8], &mut vendor)?;
        // an absent / floating bus reads all-ones or all-zeros
        if chip[0] == 0x00 || chip[0] == 0xff {
            return Err(TouchError::Protocol("not a FocalTech chip id"));
        }
        Ok(Info {
            controller: alloc::format!("focaltech FT5x06 (vendor {:#04x})", vendor[0]),
            product_id: alloc::format!("{:#04x}", chip[0]),
            fw_version: fw[0] as u16,
            x_max: self.x_max,
            y_max: self.y_max,
            max_touches: self.max_touches,
            cfg_checksum_ok: None,
        })
    }

    fn poll(&mut self, bus: &mut dyn I2cBus) -> Result<Poll, TouchError> {
        let mut b = [0u8; REG_BLOCK_LEN];
        bus.write_read(self.addr, &[0x00], &mut b)?;
        Ok(Poll::Frame(parse_block(&b, self.max_touches)?))
    }
}
