// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Shared code for display devices whose only scanout is one linear frame
//! buffer in device memory (Bochs, a firmware-provided framebuffer): the
//! buffers of user space live in RAM and are copied there on every flush, and
//! the cursor is composited in software.

use super::*;
use crate::sync::Spinlock;

struct State {
    /// Kernel virtual address of the scanout memory and its size.
    vram: u64,
    vram_size: u64,
    /// Mode currently programmed: pixels per line and lines; bytes per line.
    width: u32,
    height: u32,
    pitch: u32,
    scan: Option<Scanout>,
    cursor: Option<Cursor>,
}

pub struct Blitter {
    st: Spinlock<State>,
}

impl Blitter {
    pub fn new(vram: u64, vram_size: u64) -> Blitter {
        Blitter { st: Spinlock::new(State { vram, vram_size, width: 0, height: 0, pitch: 0, scan: None, cursor: None }) }
    }

    /// The device now scans out `width`x`height` with `pitch` bytes per line.
    pub fn set_geometry(&self, width: u32, height: u32, pitch: u32) {
        let mut s = self.st.lock();
        s.width = width;
        s.height = height;
        s.pitch = pitch;
    }

    pub fn show(&self, scan: &Scanout) {
        let mut s = self.st.lock();
        s.scan = Some(scan.clone());
        let r = Rect { x: 0, y: 0, w: s.width, h: s.height };
        s.present(r);
    }

    pub fn flush(&self, scan: &Scanout, damage: Rect) {
        let mut s = self.st.lock();
        s.scan = Some(scan.clone());
        s.present(damage);
    }

    /// Black screen, no buffer.
    pub fn blank(&self) {
        let mut s = self.st.lock();
        s.scan = None;
        s.cursor = None;
        let bytes = (s.pitch as u64 * s.height as u64).min(s.vram_size);
        // Safety: `vram` maps `vram_size` bytes of device memory and `bytes` is clamped to it.
        unsafe { core::ptr::write_bytes(s.vram as *mut u8, 0, bytes as usize) };
    }

    /// Returns the screen area that was redrawn (for devices that must be told about damage).
    pub fn set_cursor(&self, c: Option<&Cursor>) -> Rect {
        let mut s = self.st.lock();
        let old = s.cursor.as_ref().map(|c| s.cursor_rect(c));
        s.cursor = c.cloned();
        let mut dmg = old.unwrap_or_default();
        if let Some(r) = old {
            s.present(r);
        }
        if let Some(c) = s.cursor.clone() {
            let r = s.cursor_rect(&c);
            s.present(r);
            dmg = union(dmg, r);
        }
        dmg
    }

    /// Returns the screen area that was redrawn.
    pub fn move_cursor(&self, x: i32, y: i32) -> Rect {
        let mut s = self.st.lock();
        let Some(c) = s.cursor.as_mut() else { return Rect::default() };
        let old = {
            let c = c.clone();
            s.cursor_rect(&c)
        };
        if let Some(c) = s.cursor.as_mut() {
            c.x = x;
            c.y = y;
        }
        s.present(old);
        let mut dmg = old;
        if let Some(c) = s.cursor.clone() {
            let r = s.cursor_rect(&c);
            s.present(r);
            dmg = union(dmg, r);
        }
        dmg
    }
}

fn union(a: Rect, b: Rect) -> Rect {
    if a.w == 0 || a.h == 0 {
        return b;
    }
    if b.w == 0 || b.h == 0 {
        return a;
    }
    let (x0, y0) = (a.x.min(b.x), a.y.min(b.y));
    let (x1, y1) = ((a.x + a.w).max(b.x + b.w), (a.y + a.h).max(b.y + b.h));
    Rect { x: x0, y: y0, w: x1 - x0, h: y1 - y0 }
}

impl State {
    /// The part of the cursor that is on screen.
    fn cursor_rect(&self, c: &Cursor) -> Rect {
        let x0 = (c.x as i64).max(0);
        let y0 = (c.y as i64).max(0);
        let x1 = (c.x as i64 + c.w as i64).min(self.width as i64);
        let y1 = (c.y as i64 + c.h as i64).min(self.height as i64);
        if x1 <= x0 || y1 <= y0 {
            return Rect::default();
        }
        Rect { x: x0 as u32, y: y0 as u32, w: (x1 - x0) as u32, h: (y1 - y0) as u32 }
    }

    /// Copy `damage` from the current buffer to the screen, with the cursor on top.
    fn present(&mut self, damage: Rect) {
        let Some(scan) = self.scan.clone() else { return };
        // Clip to the screen (user input).
        let x1 = damage.x.saturating_add(damage.w).min(self.width);
        let y1 = damage.y.saturating_add(damage.h).min(self.height);
        if damage.x >= x1 || damage.y >= y1 {
            return;
        }
        let mut r = Rect { x: damage.x, y: damage.y, w: x1 - damage.x, h: y1 - damage.y };
        if let Some(c) = &self.cursor {
            let cr = self.cursor_rect(c);
            if cr.w > 0 && cr.x < r.x + r.w && r.x < cr.x + cr.w && cr.y < r.y + r.h && r.y < cr.y + cr.h {
                // Blending twice would darken the edges: redraw the union from the source.
                let (ux0, uy0) = (r.x.min(cr.x), r.y.min(cr.y));
                let (ux1, uy1) = ((r.x + r.w).max(cr.x + cr.w), (r.y + r.h).max(cr.y + cr.h));
                r = Rect { x: ux0, y: uy0, w: ux1 - ux0, h: uy1 - uy0 };
            }
        }
        let row_bytes = r.w as u64 * 4;
        for y in r.y..r.y + r.h {
            let src_off = scan.offset as u64 + (scan.src_y as u64 + y as u64) * scan.pitch as u64 + (scan.src_x as u64 + r.x as u64) * 4;
            let dst_off = y as u64 * self.pitch as u64 + r.x as u64 * 4;
            if src_off + row_bytes > scan.gem.size || dst_off + row_bytes > self.vram_size {
                return; // inconsistent geometry: never touch memory outside either buffer
            }
            // Safety: both ranges were checked against the sizes of the mappings
            // (`run_at` is the direct map of the buffer's frames, `vram` the
            // ioremapped device memory); they cannot overlap (RAM vs device).
            // A fragmented buffer is copied run by run.
            let mut done = 0u64;
            while done < row_bytes {
                let Some((va, run)) = scan.gem.run_at(src_off + done) else { return };
                let n = run.min(row_bytes - done);
                unsafe { core::ptr::copy_nonoverlapping(va as *const u8, (self.vram + dst_off + done) as *mut u8, n as usize) };
                done += n;
            }
        }
        if let Some(c) = self.cursor.clone() {
            self.blend_cursor(&c, r);
        }
    }

    /// Alpha-blend the (premultiplied ARGB) cursor into the screen inside `clip`.
    fn blend_cursor(&self, c: &Cursor, clip: Rect) {
        let cr = self.cursor_rect(c);
        let x0 = cr.x.max(clip.x);
        let y0 = cr.y.max(clip.y);
        let x1 = (cr.x + cr.w).min(clip.x + clip.w);
        let y1 = (cr.y + cr.h).min(clip.y + clip.h);
        if x0 >= x1 || y0 >= y1 {
            return;
        }
        for y in y0..y1 {
            let sy = (y as i64 - c.y as i64) as u64;
            for x in x0..x1 {
                let sx = (x as i64 - c.x as i64) as u64;
                let soff = c.offset as u64 + sy * c.pitch as u64 + sx * 4;
                let doff = y as u64 * self.pitch as u64 + x as u64 * 4;
                if soff + 4 > c.gem.size || doff + 4 > self.vram_size {
                    return;
                }
                let mut px = [0u8; 4];
                c.gem.read(soff, &mut px);
                // Safety: offsets checked against both mappings just above.
                unsafe {
                    let s = u32::from_le_bytes(px);
                    let a = s >> 24;
                    if a == 0 {
                        continue;
                    }
                    let dp = (self.vram + doff) as *mut u32;
                    let out = if a == 255 {
                        s
                    } else {
                        let d = dp.read_volatile();
                        let ch = |sh: u32| {
                            let sc = (s >> sh) & 0xff;
                            let dc = (d >> sh) & 0xff;
                            (sc + dc * (255 - a) / 255).min(255) << sh
                        };
                        ch(16) | ch(8) | ch(0)
                    };
                    dp.write_volatile(out);
                }
            }
        }
    }
}
