// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Boot splash drawing, shared by the UEFI loader (`uefi/src/splash.rs`) and the kernel (`src/splash.rs`).
//!
//! This file is compiled into BOTH programs (the loader includes it with `#[path]`), so it depends on
//! nothing but `core`: no allocation, no locks, no floating point, only integer maths on a linear
//! 32-bit-per-pixel frame buffer.
//!
//! What is drawn (ORIGINAL art, nothing taken from another operating system):
//!   * a dark, flat background (`BG`; the desktop session paints the same colour before its wallpaper, so
//!     the hand-over from splash to compositor shows no flash),
//!   * the Pomelo mark: a pomelo/citrus slice (golden rind, pale pith, eight orange segments), the same
//!     mark as the desktop's Start button (`app_pomelo` in make-icons-taskbar.py), with a faint halo,
//!   * a ring of twelve dots under it, one bright "head" dot running round with a fading tail,
//!   * one line of status text in Traditional Chinese (glyphs from `splash_font.rs`, Noto Sans TC, OFL),
//!   * an optional thin progress bar (the loader fills it with the bytes of kernel.elf read so far).
//! Everything scales with the screen height (800x600 .. 4K) and honours any 32-bit pixel layout the
//! firmware reports (RGB, BGR or bit masks).  Drawing is anti-aliased by 3x3 supersampling against the
//! known flat background, so nothing is ever read back from (slow, write-combined) video memory.

#![allow(dead_code)]

#[path = "splash_font.rs"]
mod font;

/// Flat background colour 0xRRGGBB (also painted first by the desktop compositor).
pub const BG: u32 = 0x14171f;
const ORANGE: u32 = 0xf78a1c;
const GOLD: u32 = 0xfabe32;
const PITH: u32 = 0xfff4d6;
const SEG_A: u32 = 0xfa9623;
const SEG_B: u32 = 0xf78019;
const TEXT: u32 = 0xe6e8ee;
const DIM_TEXT: u32 = 0x8a90a0;
const TRACK: u32 = 0x2b303c;
const DOT_OFF: u32 = 0x3a3733;

/// `FbInfo::format` values (same numbers as arch/handoff.rs).
pub const FMT_RGBX: u32 = 1;
pub const FMT_BGRX: u32 = 2;
pub const FMT_MASK: u32 = 3;

/// What the status line says.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Stage {
    Loading = 0,
    LoadKernel = 1,
    KernelInit = 2,
    Desktop = 3,
    Shutdown = 4,
    Restart = 5,
}

impl Stage {
    pub fn text(self) -> &'static str {
        match self {
            Stage::Loading => "開機載入中…",
            Stage::LoadKernel => "正在載入核心…",
            Stage::KernelInit => "正在啟動系統…",
            Stage::Desktop => "正在啟動桌面…",
            Stage::Shutdown => "正在關機…",
            Stage::Restart => "正在重新啟動…",
        }
    }

    pub fn from_u8(v: u8) -> Stage {
        match v {
            1 => Stage::LoadKernel,
            2 => Stage::KernelInit,
            3 => Stage::Desktop,
            4 => Stage::Shutdown,
            5 => Stage::Restart,
            _ => Stage::Loading,
        }
    }
}

const HINT: &str = "按任意鍵進入開機選單，開機後按 Esc 顯示記錄";

/// A linear frame buffer with 32-bit pixels.
#[derive(Clone, Copy)]
pub struct Fb {
    base: usize,
    pub w: u32,
    pub h: u32,
    stride_px: u32,
    /// (shift, bits) of red, green, blue.
    ch: [(u8, u8); 3],
}

fn mask_ch(m: u32) -> Option<(u8, u8)> {
    if m == 0 {
        return None;
    }
    let (s, n) = (m.trailing_zeros(), m.count_ones());
    // contiguous?
    if (m >> s) + 1 != 1 << n {
        return None;
    }
    Some((s as u8, n as u8))
}

impl Fb {
    /// `base` must be an address through which the frame buffer can be written.  Needs >= 320x200.
    pub fn new(base: usize, w: u32, h: u32, stride_px: u32, format: u32, rm: u32, gm: u32, bm: u32) -> Option<Fb> {
        if base == 0 || w < 320 || h < 200 || stride_px < w {
            return None;
        }
        let ch = match format {
            FMT_RGBX => [(0, 8), (8, 8), (16, 8)],
            FMT_BGRX => [(16, 8), (8, 8), (0, 8)],
            FMT_MASK => [mask_ch(rm)?, mask_ch(gm)?, mask_ch(bm)?],
            _ => return None,
        };
        Some(Fb { base, w, h, stride_px, ch })
    }

    #[inline]
    fn pack(&self, rgb: u32) -> u32 {
        let c = |v: u32, (s, n): (u8, u8)| (if n >= 8 { v << (n - 8) } else { v >> (8 - n) }) << s;
        c((rgb >> 16) & 255, self.ch[0]) | c((rgb >> 8) & 255, self.ch[1]) | c(rgb & 255, self.ch[2])
    }

    #[inline]
    fn put(&self, x: u32, y: u32, px: u32) {
        if x < self.w && y < self.h {
            // Safety: inside the frame buffer the caller vouched for in `new`.
            unsafe { ((self.base + (y as usize * self.stride_px as usize + x as usize) * 4) as *mut u32).write_volatile(px) };
        }
    }

    pub fn fill_rect(&self, x0: u32, y0: u32, x1: u32, y1: u32, rgb: u32) {
        let px = self.pack(rgb);
        for y in y0..y1.min(self.h) {
            let row = self.base + (y as usize * self.stride_px as usize) * 4;
            for x in x0..x1.min(self.w) {
                // Safety: inside the frame buffer.
                unsafe { ((row + x as usize * 4) as *mut u32).write(px) };
            }
        }
    }

    pub fn fill(&self, rgb: u32) {
        self.fill_rect(0, 0, self.w, self.h, rgb);
    }
}

fn mix(a: u32, b: u32, t: u32) -> u32 {
    // t in 0..=255: a + (b - a) * t
    let ch = |s: u32| {
        let (x, y) = ((a >> s) & 255, (b >> s) & 255);
        ((x * (255 - t) + y * t + 127) / 255) << s
    };
    ch(16) | ch(8) | ch(0)
}

fn isqrt(n: u64) -> u64 {
    if n < 2 {
        return n;
    }
    let mut x = n;
    let mut y = (x + 1) / 2;
    while y < x {
        x = y;
        y = (x + n / x) / 2;
    }
    x
}

/// All positions of the splash, derived from the screen size alone, so the loader and the kernel agree.
#[derive(Clone, Copy)]
pub struct Layout {
    cx: i32,
    /// Logo diameter, centre y.
    d: i32,
    logo_cy: i32,
    sp_cy: i32,
    sp_r: i32,
    dot_r: i32,
    text_top: i32,
    text_em: i32,
    bar_y: i32,
    bar_w: i32,
    bar_h: i32,
    hint_top: i32,
}

pub fn layout(fb: &Fb) -> Layout {
    let (w, h) = (fb.w as i32, fb.h as i32);
    let d = (h / 5).max(72);
    let logo_cy = h * 40 / 100;
    let sp_r = (d / 7).max(12);
    let sp_cy = logo_cy + d / 2 + d * 3 / 10 + sp_r;
    let text_em = (d / 8).max(15);
    let text_top = sp_cy + sp_r + d * 11 / 100;
    let bar_h = (d / 40).max(3);
    Layout {
        cx: w / 2,
        d,
        logo_cy,
        sp_cy,
        sp_r,
        dot_r: (sp_r / 5).max(2),
        text_top,
        text_em,
        bar_y: text_top + text_em * 3 / 2 + d / 12,
        bar_w: (w * 22 / 100).max(160).min(w - 32),
        bar_h,
        hint_top: h - h / 12 - (text_em * 3 / 4),
    }
}

/// Paint everything: background, logo, spinner at `phase`, the status line (and the hint line).
pub fn paint_all(fb: &Fb, stage: Stage, hint: bool) {
    fb.fill(BG);
    let l = layout(fb);
    logo(fb, &l);
    spinner(fb, 0);
    status(fb, stage, None);
    if hint {
        hint_line(fb, true);
    }
}

// ---- the mark ---------------------------------------------------------------------------------------------

fn logo(fb: &Fb, l: &Layout) {
    // Halo first (cheap, no supersampling): an orange glow that fades out over 0.8 radii outside the rind.
    let r_px = l.d / 2;
    let halo = r_px * 18 / 10;
    let (x0, y0) = (l.cx - halo, l.logo_cy - halo);
    for y in y0.max(0)..(l.logo_cy + halo).min(fb.h as i32) {
        for x in x0.max(0)..(l.cx + halo).min(fb.w as i32) {
            let (dx, dy) = ((x - l.cx) as i64, (y - l.logo_cy) as i64);
            let r2 = (dx * dx + dy * dy) as u64;
            if r2 >= (halo as u64) * (halo as u64) || r2 <= (r_px as u64 - 2).pow(2) {
                continue;
            }
            let r = isqrt(r2) as i32;
            // 0..=1 over the halo band, squared fall-off, at most ~9% orange
            let t = ((halo - r.max(r_px)) * 256 / (halo - r_px)) as u32;
            let a = (t * t >> 8) * 24 / 256;
            fb.put(x as u32, y as u32, fb.pack(mix(BG, ORANGE, a)));
        }
    }
    // The slice itself, 3x3 supersampled.  Work in sixths of a pixel: sample (i, j) of pixel x sits at 6x+1+2i.
    let c6x = (l.cx as i64) * 6;
    let c6y = (l.logo_cy as i64) * 6;
    let r6 = (l.d as i64) * 3;
    let rp = r6 * 38 / 46;
    let rs = r6 * 33 / 46;
    let (r6sq, rpsq, rssq) = (r6 * r6, rp * rp, rs * rs);
    for y in (l.logo_cy - r_px - 1).max(0)..(l.logo_cy + r_px + 2).min(fb.h as i32) {
        for x in (l.cx - r_px - 1).max(0)..(l.cx + r_px + 2).min(fb.w as i32) {
            let (mut sr, mut sg, mut sb) = (0u32, 0u32, 0u32);
            let mut inside = 0;
            for j in 0..3 {
                for i in 0..3 {
                    let dx = (x as i64) * 6 + 1 + 2 * i - c6x;
                    let dy = (y as i64) * 6 + 1 + 2 * j - c6y;
                    let r2 = dx * dx + dy * dy;
                    let col = if r2 > r6sq {
                        BG
                    } else {
                        inside += 1;
                        if r2 > rpsq {
                            GOLD
                        } else if r2 > rssq {
                            PITH
                        } else {
                            segment(dx, dy, r2)
                        }
                    };
                    sr += (col >> 16) & 255;
                    sg += (col >> 8) & 255;
                    sb += col & 255;
                }
            }
            if inside == 0 {
                continue;
            }
            let rgb = ((sr / 9) << 16) | ((sg / 9) << 8) | (sb / 9);
            fb.put(x as u32, y as u32, fb.pack(rgb));
        }
    }
}

/// Colour inside the segment disc: eight wedges with a gap (about 0.1 rad each side) between them.
fn segment(dx: i64, dy: i64, r2: i64) -> u32 {
    let (ax, ay) = (dx.abs(), dy.abs());
    let diag = |v: i64| (v.abs() * 181) >> 8; // |v| / sqrt 2
    let dmin = ay.min(ax).min(diag(dx - dy)).min(diag(dx + dy));
    if dmin * dmin * 100 < r2 {
        return PITH;
    }
    // octant, counted clockwise on the screen (y points down) from the +x axis
    let oct = match (dx >= 0, dy >= 0) {
        (true, true) => if ay < ax { 0 } else { 1 },
        (false, true) => if ax < ay { 2 } else { 3 },
        (false, false) => if ay < ax { 4 } else { 5 },
        (true, false) => if ax < ay { 6 } else { 7 },
    };
    if oct & 1 == 1 { SEG_B } else { SEG_A }
}

// ---- spinner ----------------------------------------------------------------------------------------------

/// sin(30 deg * k) * 1024; cos k = SIN[(k + 3) % 12].
const SIN: [i32; 12] = [0, 512, 887, 1024, 887, 512, 0, -512, -887, -1024, -887, -512];
/// Brightness (0..=255) of the dot `n` places behind the head.
const TAIL: [u32; 12] = [255, 215, 170, 130, 96, 70, 52, 38, 28, 20, 12, 6];

/// Draw the ring with the head at dot `phase % 12` (moving clockwise).  Redraws every dot, nothing else.
pub fn spinner(fb: &Fb, phase: u32) {
    let l = layout(fb);
    let head = (phase % 12) as usize;
    for k in 0..12usize {
        let behind = (head + 12 - k) % 12;
        let lit = TAIL[behind];
        let col = mix(DOT_OFF, ORANGE, lit);
        let dx = l.sp_r * SIN[k] / 1024;
        let dy = -l.sp_r * SIN[(k + 3) % 12] / 1024;
        let r = if behind == 0 { l.dot_r + l.dot_r / 4 } else { l.dot_r };
        dot(fb, l.cx + dx, l.sp_cy + dy, r, col, l.dot_r + l.dot_r / 4 + 1);
    }
}

fn dot(fb: &Fb, cx: i32, cy: i32, r: i32, col: u32, clear_r: i32) {
    let r6 = (r as i64) * 6 - 1;
    let r6sq = r6 * r6;
    for y in cy - clear_r..=cy + clear_r {
        for x in cx - clear_r..=cx + clear_r {
            if x < 0 || y < 0 {
                continue;
            }
            let mut n = 0u32;
            for j in 0..3 {
                for i in 0..3 {
                    let dx = (x as i64 - cx as i64) * 6 + 1 + 2 * i - 3;
                    let dy = (y as i64 - cy as i64) * 6 + 1 + 2 * j - 3;
                    if dx * dx + dy * dy <= r6sq {
                        n += 1;
                    }
                }
            }
            fb.put(x as u32, y as u32, fb.pack(mix(BG, col, n * 255 / 9)));
        }
    }
}

// ---- progress bar -----------------------------------------------------------------------------------------

/// Draw the progress bar at `permille` (0..=1000), or erase it (`None`).
pub fn progress(fb: &Fb, permille: Option<u32>) {
    let l = layout(fb);
    let x0 = l.cx - l.bar_w / 2;
    let (y0, h) = (l.bar_y, l.bar_h);
    if permille.is_none() {
        fb.fill_rect((x0 - 2).max(0) as u32, (y0 - 2).max(0) as u32, (x0 + l.bar_w + 2) as u32, (y0 + h + 2) as u32, BG);
        return;
    }
    let fill_x = x0 + (l.bar_w as i64 * permille.unwrap().min(1000) as i64 / 1000) as i32;
    let rr6 = (h as i64) * 3; // pill end radius in sixths
    for y in y0 - 1..y0 + h + 1 {
        for x in x0 - 1..x0 + l.bar_w + 1 {
            if x < 0 || y < 0 {
                continue;
            }
            let (mut a_track, mut a_fill) = (0u32, 0u32);
            for j in 0..3 {
                for i in 0..3 {
                    let px6 = (x as i64) * 6 + 1 + 2 * i;
                    let py6 = (y as i64) * 6 + 1 + 2 * j;
                    // inside the pill: rectangle between the end circles, or one of the circles
                    let (lx, rx) = ((x0 as i64) * 6 + rr6, ((x0 + l.bar_w) as i64) * 6 - rr6);
                    let cy6 = (y0 as i64) * 6 + rr6;
                    let ex = if px6 < lx { lx - px6 } else if px6 > rx { px6 - rx } else { 0 };
                    let ey = py6 - cy6;
                    if ex * ex + ey * ey <= rr6 * rr6 {
                        a_track += 1;
                        if px6 < (fill_x as i64) * 6 {
                            a_fill += 1;
                        }
                    }
                }
            }
            let base = mix(BG, TRACK, a_track * 255 / 9);
            let rgb = if a_fill > 0 { mix(base, ORANGE, a_fill * 255 / 9) } else { base };
            fb.put(x as u32, y as u32, fb.pack(rgb));
        }
    }
}

// ---- text -------------------------------------------------------------------------------------------------

fn glyph(c: char) -> Option<(u32, u32, usize)> {
    let cp = c as u32;
    font::GLYPHS.iter().find(|g| g.0 as u32 == cp).map(|g| (g.1 as u32, g.2 as u32, g.3 as usize))
}

/// Width in pixels of `s` at em size `em`.
fn text_width(s: &str, em: i32) -> i32 {
    let mut w = 0;
    for c in s.chars() {
        if let Some((_, adv, _)) = glyph(c) {
            w += adv as i32 * em / font::EM as i32;
        }
    }
    w
}

/// Draw `s` centred on column `cx` with its em box starting at row `top`.
fn text(fb: &Fb, s: &str, cx: i32, top: i32, em: i32, rgb: u32) {
    let mut pen = cx - text_width(s, em) / 2;
    let inv = ((font::EM as i64) << 16) / em as i64; // source pixels per destination pixel, 16.16
    for c in s.chars() {
        let Some((cw, adv, off)) = glyph(c) else { continue };
        let dw = (cw as i64 * em as i64 / font::EM as i64 + 1) as i32;
        let dh = (font::CELL_H as i64 * em as i64 / font::EM as i64 + 1) as i32;
        let ytop = top - (font::ASC as i64 * em as i64 / font::EM as i64) as i32 + em * 8 / 10; // baseline at 80% of the em box
        for y in 0..dh {
            for x in 0..dw {
                let mut sum = 0u32;
                for j in 0..3i64 {
                    for i in 0..3i64 {
                        let sx = ((((x as i64) * 3 + i) * 2 + 1) * inv / 6) >> 16;
                        let sy = ((((y as i64) * 3 + j) * 2 + 1) * inv / 6) >> 16;
                        if sx >= cw as i64 || sy >= font::CELL_H as i64 {
                            continue;
                        }
                        let idx = sy as usize * cw as usize + sx as usize;
                        let b = font::DATA[off + idx / 2];
                        sum += if idx & 1 == 0 { b >> 4 } else { b & 15 } as u32;
                    }
                }
                if sum == 0 {
                    continue;
                }
                let (px, py) = (pen + x, ytop + y);
                if px < 0 || py < 0 {
                    continue;
                }
                fb.put(px as u32, py as u32, fb.pack(mix(BG, rgb, (sum * 255 / (15 * 9)).min(255))));
            }
        }
        pen += adv as i32 * em / font::EM as i32;
    }
}

fn text_band(fb: &Fb, top: i32, em: i32) {
    // erase the line (descenders and glyph cells reach about 0.4 em below the em box)
    let band_top = (top - em / 3).max(0) as u32;
    fb.fill_rect(0, band_top, fb.w, (top + em * 3 / 2) as u32, BG);
}

/// Show the status line for `stage`, optionally followed by a percentage.  Erases the old line first.
pub fn status(fb: &Fb, stage: Stage, percent: Option<u32>) {
    let l = layout(fb);
    text_band(fb, l.text_top, l.text_em);
    let mut buf = [0u8; 96];
    let mut n = 0;
    let t = stage.text().as_bytes();
    buf[..t.len()].copy_from_slice(t);
    n += t.len();
    if let Some(p) = percent {
        let p = p.min(100);
        buf[n] = b' ';
        n += 1;
        if p >= 100 {
            buf[n] = b'1';
            n += 1;
        }
        if p >= 10 {
            buf[n] = b'0' + (p / 10 % 10) as u8;
            n += 1;
        }
        buf[n] = b'0' + (p % 10) as u8;
        n += 1;
        buf[n] = b'%';
        n += 1;
    }
    if let Ok(s) = core::str::from_utf8(&buf[..n]) {
        text(fb, s, l.cx, l.text_top, l.text_em, TEXT);
    }
}

/// The dim "press Esc" line near the bottom (`on` = false erases it).
pub fn hint_line(fb: &Fb, on: bool) {
    let l = layout(fb);
    let em = (l.text_em * 3 / 4).max(12);
    text_band(fb, l.hint_top, em);
    if on {
        text(fb, HINT, l.cx, l.hint_top, em, DIM_TEXT);
    }
}
