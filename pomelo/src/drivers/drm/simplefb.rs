// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! The generic framebuffer driver (simpledrm style): any linear 32-bit
//! framebuffer handed over by the boot environment (UEFI GOP, a VESA mode)
//! becomes `/dev/dri/cardN` with exactly one mode.  It is the fallback on
//! hardware without a native driver.
//!
//! The boot code calls [`register`] with the description of the buffer.

use super::blit::Blitter;
use super::modes::{self, Mode};
use super::*;

/// Byte order of the 32-bit pixels of the framebuffer.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PixelFormat {
    /// Blue in the lowest byte (DRM `XRGB8888`): what UEFI calls BGR reserved 8 bit.
    Xrgb8888,
    /// Red in the lowest byte (DRM `XBGR8888`).
    Xbgr8888,
}

/// A linear framebuffer in device memory, as the boot environment describes it.
#[derive(Clone, Copy, Debug)]
pub struct LinearFb {
    /// Kernel virtual address of the first pixel (the memory must be mapped).
    pub virt: u64,
    pub width: u32,
    pub height: u32,
    /// Bytes per line.
    pub stride: u32,
    pub format: PixelFormat,
}

struct SimpleFb {
    fb: LinearFb,
    blit: Blitter,
}

const XRGB: &[u32] = &[FOURCC_XRGB8888, FOURCC_ARGB8888];
const XBGR: &[u32] = &[FOURCC_XBGR8888, FOURCC_ABGR8888];

/// Make `fb` a DRM device.  The memory must stay mapped for the lifetime of the kernel.
pub fn register(fb: LinearFb) -> Result<(), Errno> {
    let size = (fb.stride as u64).checked_mul(fb.height as u64).ok_or(EINVAL)?;
    if fb.width == 0 || fb.height == 0 || fb.width > 16384 || fb.height > 16384 || (fb.stride as u64) < fb.width as u64 * 4 {
        return Err(EINVAL);
    }
    let d = SimpleFb { fb, blit: Blitter::new(fb.virt, size) };
    d.blit.set_geometry(fb.width, fb.height, fb.stride);
    super::register(Arc::new(d))
}

impl Driver for SimpleFb {
    fn info(&self) -> Info {
        Info { name: "simpledrm", desc: "DRM driver for simple-framebuffer platform devices", date: "20200625", version: (1, 0, 0) }
    }

    fn bus_id(&self) -> String {
        "platform:simple-framebuffer".into()
    }

    fn probe(&self, _out: usize) -> ConnectorInfo {
        ConnectorInfo {
            connected: true,
            modes: alloc::vec![Mode::cvt(self.fb.width as u16, self.fb.height as u16, 60, modes::TYPE_PREFERRED | modes::TYPE_DRIVER)],
            mm_width: 0,
            mm_height: 0,
            typ: 0,
            edid: None,
        }
    }

    fn limits(&self) -> (u32, u32, u32, u32) {
        (self.fb.width, self.fb.width, self.fb.height, self.fb.height)
    }

    fn mode_valid(&self, _out: usize, m: &Mode) -> bool {
        m.hdisplay as u32 == self.fb.width && m.vdisplay as u32 == self.fb.height
    }

    fn formats(&self) -> &'static [u32] {
        if self.fb.format == PixelFormat::Xrgb8888 { XRGB } else { XBGR }
    }

    fn set_scanout(&self, _out: usize, scan: Option<&Scanout>) -> Result<(), Errno> {
        match scan {
            None => self.blit.blank(),
            Some(s) => self.blit.show(s),
        }
        Ok(())
    }

    fn flush(&self, _out: usize, scan: &Scanout, damage: Rect) -> Result<(), Errno> {
        self.blit.flush(scan, damage);
        Ok(())
    }

    fn cursor(&self, _out: usize, c: Option<&Cursor>) -> Result<(), Errno> {
        self.blit.set_cursor(c);
        Ok(())
    }

    fn cursor_move(&self, _out: usize, x: i32, y: i32) {
        self.blit.move_cursor(x, y);
    }
}
