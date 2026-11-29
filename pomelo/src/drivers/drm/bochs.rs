// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! DRM driver for the Bochs/QEMU display (`-device bochs-display` / `VGA`):
//! it shares the device with the text console (`drivers::display`).  When
//! user space takes over, the console stops drawing; when the last DRM file
//! closes the console mode is programmed again.

use super::blit::Blitter;
use super::modes::{self, Mode};
use super::*;
use crate::drivers::display::{self, BochsInfo};

struct Bochs {
    hw: BochsInfo,
    blit: Blitter,
    /// Mode programmed by DRM (None: the console's).
    mode: Spinlock<Option<(u32, u32)>>,
}

pub fn register() {
    let Some(hw) = display::bochs() else { return };
    let drv = Bochs { hw, blit: Blitter::new(hw.vram, hw.vram_size), mode: Spinlock::new(None) };
    if let Err(e) = super::register(Arc::new(drv)) {
        println!("drm: bochs-display not registered (errno {})", e.0);
    }
}

impl Driver for Bochs {
    fn info(&self) -> Info {
        Info { name: "bochs-drm", desc: "bochs dispi vga interface (qemu stdvga)", date: "20130925", version: (1, 0, 0) }
    }

    fn bus_id(&self) -> String {
        let (b, d, f) = self.hw.pci;
        alloc::format!("pci:0000:{:02x}:{:02x}.{}", b, d, f)
    }

    fn probe(&self, _out: usize) -> ConnectorInfo {
        let (w, h) = (self.limits().1.min(1920) as u16, self.limits().3.min(1200) as u16);
        ConnectorInfo {
            connected: true,
            modes: modes::standard_list((display::WIDTH as u16, display::HEIGHT as u16), w, h, self.hw.vram_size),
            mm_width: 0,
            mm_height: 0,
            typ: 1, // VGA
            edid: None,
        }
    }

    fn limits(&self) -> (u32, u32, u32, u32) {
        (0, 4096, 0, 4096)
    }

    fn mode_valid(&self, _out: usize, m: &Mode) -> bool {
        m.hdisplay as u64 * m.vdisplay as u64 * 4 <= self.hw.vram_size && m.hdisplay >= 16 && m.vdisplay >= 16
    }

    fn set_scanout(&self, _out: usize, scan: Option<&Scanout>) -> Result<(), Errno> {
        match scan {
            None => self.blit.blank(),
            Some(s) => {
                let (w, h) = (s.mode.hdisplay as u32, s.mode.vdisplay as u32);
                let cur = *self.mode.lock();
                if cur != Some((w, h)) {
                    if !self.hw.set_mode(w, h) {
                        return Err(EINVAL);
                    }
                    *self.mode.lock() = Some((w, h));
                    self.blit.set_geometry(w, h, w * 4);
                }
                self.blit.show(s);
            }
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

    fn restore_console(&self) {
        if self.mode.lock().take().is_some() {
            self.hw.restore_console_mode();
            self.blit.set_geometry(0, 0, 0);
        }
    }
}
