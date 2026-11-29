// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Display timings: the kernel-side `drm_mode_modeinfo`.

use alloc::vec::Vec;

pub const TYPE_PREFERRED: u32 = 1 << 3;
pub const TYPE_DRIVER: u32 = 1 << 6;
pub const FLAG_PHSYNC: u32 = 1 << 0;
pub const FLAG_NVSYNC: u32 = 1 << 3;

/// Size of `struct drm_mode_modeinfo`.
pub const USER_SIZE: usize = 68;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Mode {
    /// Pixel clock in kHz.
    pub clock: u32,
    pub hdisplay: u16,
    pub hsync_start: u16,
    pub hsync_end: u16,
    pub htotal: u16,
    pub vdisplay: u16,
    pub vsync_start: u16,
    pub vsync_end: u16,
    pub vtotal: u16,
    pub flags: u32,
    pub typ: u32,
}

impl Mode {
    /// Reduced-blanking style timings for `w`x`h` at `hz`: what a virtual
    /// display advertises (nothing physical depends on the exact blanking).
    pub fn cvt(w: u16, h: u16, hz: u32, typ: u32) -> Mode {
        let (hfp, hsw, hbp) = (48u16, 32u16, 80u16);
        let (vfp, vsw, vbp) = (3u16, 5u16, 17u16);
        let htotal = w + hfp + hsw + hbp;
        let vtotal = h + vfp + vsw + vbp;
        let clock = (htotal as u64 * vtotal as u64 * hz as u64).div_ceil(1000) as u32;
        Mode {
            clock,
            hdisplay: w,
            hsync_start: w + hfp,
            hsync_end: w + hfp + hsw,
            htotal,
            vdisplay: h,
            vsync_start: h + vfp,
            vsync_end: h + vfp + vsw,
            vtotal,
            flags: FLAG_PHSYNC | FLAG_NVSYNC,
            typ,
        }
    }

    /// Refresh rate in Hz, rounded like the kernel does.
    pub fn vrefresh(&self) -> u32 {
        let total = self.htotal as u64 * self.vtotal as u64;
        if total == 0 {
            return 60;
        }
        ((self.clock as u64 * 1000 + total / 2) / total) as u32
    }

    /// Duration of one frame in nanoseconds (never 0).
    pub fn frame_ns(&self) -> u64 {
        let total = self.htotal as u64 * self.vtotal as u64;
        let ns = if self.clock == 0 { 0 } else { total * 1_000_000 / self.clock as u64 };
        if ns < 1_000_000 { 16_666_667 } else { ns }
    }

    pub fn same_timing(&self, o: &Mode) -> bool {
        self.clock == o.clock
            && self.hdisplay == o.hdisplay
            && self.hsync_start == o.hsync_start
            && self.hsync_end == o.hsync_end
            && self.htotal == o.htotal
            && self.vdisplay == o.vdisplay
            && self.vsync_start == o.vsync_start
            && self.vsync_end == o.vsync_end
            && self.vtotal == o.vtotal
    }

    pub fn to_user(&self) -> [u8; USER_SIZE] {
        let mut b = [0u8; USER_SIZE];
        b[0..4].copy_from_slice(&self.clock.to_le_bytes());
        let w = [
            self.hdisplay, self.hsync_start, self.hsync_end, self.htotal, 0, self.vdisplay, self.vsync_start,
            self.vsync_end, self.vtotal, 0,
        ];
        for (i, v) in w.iter().enumerate() {
            b[4 + 2 * i..6 + 2 * i].copy_from_slice(&v.to_le_bytes());
        }
        b[24..28].copy_from_slice(&self.vrefresh().to_le_bytes());
        b[28..32].copy_from_slice(&self.flags.to_le_bytes());
        b[32..36].copy_from_slice(&self.typ.to_le_bytes());
        let name = alloc::format!("{}x{}", self.hdisplay, self.vdisplay);
        let n = name.len().min(31);
        b[36..36 + n].copy_from_slice(&name.as_bytes()[..n]);
        b
    }

    /// Decode and sanity-check a user-supplied mode (user input: untrusted).
    pub fn from_user(b: &[u8]) -> Option<Mode> {
        if b.len() < USER_SIZE {
            return None;
        }
        let h = |i: usize| u16::from_le_bytes([b[4 + 2 * i], b[5 + 2 * i]]);
        let m = Mode {
            clock: u32::from_le_bytes(b[0..4].try_into().ok()?),
            hdisplay: h(0),
            hsync_start: h(1),
            hsync_end: h(2),
            htotal: h(3),
            vdisplay: h(5),
            vsync_start: h(6),
            vsync_end: h(7),
            vtotal: h(8),
            flags: u32::from_le_bytes(b[28..32].try_into().ok()?),
            typ: 0,
        };
        let ok = m.hdisplay > 0
            && m.vdisplay > 0
            && m.hdisplay <= m.hsync_start
            && m.hsync_start <= m.hsync_end
            && m.hsync_end <= m.htotal
            && m.vdisplay <= m.vsync_start
            && m.vsync_start <= m.vsync_end
            && m.vsync_end <= m.vtotal
            && m.clock > 0;
        ok.then_some(m)
    }
}

/// A short list of common modes (preferred one first), clipped to what fits.
pub fn standard_list(preferred: (u16, u16), max_w: u16, max_h: u16, max_bytes: u64) -> Vec<Mode> {
    let mut v = Vec::new();
    let fits = |w: u16, h: u16| w <= max_w && h <= max_h && w as u64 * h as u64 * 4 <= max_bytes;
    if fits(preferred.0, preferred.1) {
        v.push(Mode::cvt(preferred.0, preferred.1, 60, TYPE_PREFERRED | TYPE_DRIVER));
    }
    for (w, h) in [(1920, 1080), (1600, 900), (1440, 900), (1366, 768), (1280, 1024), (1280, 800), (1280, 720), (1024, 768), (800, 600), (640, 480)] {
        if (w, h) != preferred && fits(w, h) {
            v.push(Mode::cvt(w, h, 60, TYPE_DRIVER));
        }
    }
    v
}
