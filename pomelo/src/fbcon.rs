// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Text console on the frame buffer.
//!
//! Renders everything written to the kernel console (kernel messages and
//! whatever user programs write to the terminal) with an 8x16 bitmap font,
//! and understands the subset of VT100/ANSI escape sequences that shells and
//! line editors actually emit: cursor movement, erase, and basic colours.

use crate::drivers::display::Framebuffer;
use crate::sync::Spinlock;

/// 256 glyphs, 16 rows each, indexed by Latin-1 code point (see tools/mkfont.py).
pub(crate) fn glyph(ch: u8) -> &'static [u8] {
    &FONT[ch as usize * 16..ch as usize * 16 + 16]
}

static FONT: &[u8; 4096] = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/build/font8x16.bin"));

const GLYPH_W: u32 = 8;
const GLYPH_H: u32 = 16;
/// Height of the title strip at the top of the screen.
const HEADER_H: u32 = 40;
const MARGIN: u32 = 8;

const BACKGROUND: u32 = 0x1b1d23;
const FOREGROUND: u32 = 0xd8dae0;
const HEADER_BG: u32 = 0x2a2d36;
const ACCENT: u32 = 0xf2a03d; // pomelo orange
const DIM: u32 = 0x8b90a0;

/// The 8 ANSI colours, normal and bright.
const PALETTE: [u32; 16] = [
    0x1b1d23, 0xe06c75, 0x98c379, 0xe5c07b, 0x61afef, 0xc678dd, 0x56b6c2, 0xd8dae0, 0x5c6370, 0xff7b86, 0xb5e890,
    0xffd68a, 0x7cc4ff, 0xde8ff5, 0x6fd6e2, 0xffffff,
];

#[derive(Clone, Copy, PartialEq)]
enum Parse {
    Text,
    Escape,
    Csi,
    /// An escape sequence we do not interpret: swallow up to its final byte.
    Skip,
}

struct Console {
    fb: Framebuffer,
    cols: u32,
    rows: u32,
    col: u32,
    row: u32,
    fg: u32,
    bg: u32,
    bold: bool,
    parse: Parse,
    params: [u32; 4],
    nparams: usize,
    cursor_drawn: bool,
}

static CONSOLE: Spinlock<Option<Console>> = Spinlock::new(None);

impl Console {
    fn pixel_ptr(&self, x: u32, y: u32) -> *mut u32 {
        (self.fb.virt + y as u64 * self.fb.stride as u64 + x as u64 * 4) as *mut u32
    }

    fn fill(&self, x: u32, y: u32, w: u32, h: u32, colour: u32) {
        let (w, h) = (w.min(self.fb.width.saturating_sub(x)), h.min(self.fb.height.saturating_sub(y)));
        let colour = self.fb.pack(colour);
        for line in y..y + h {
            let row = self.pixel_ptr(x, line);
            for i in 0..w as usize {
                // Safety: (x + i, line) is inside the mapped frame buffer by the clamping above.
                unsafe { row.add(i).write_volatile(colour) };
            }
        }
    }

    fn glyph_at(&self, x: u32, y: u32, ch: u8, fg: u32, bg: u32) {
        if x + GLYPH_W > self.fb.width || y + GLYPH_H > self.fb.height {
            return;
        }
        let (fg, bg) = (self.fb.pack(fg), self.fb.pack(bg));
        let glyph = &FONT[ch as usize * 16..ch as usize * 16 + 16];
        for (dy, bits) in glyph.iter().enumerate() {
            let row = self.pixel_ptr(x, y + dy as u32);
            for dx in 0..8 {
                let colour = if bits & (0x80 >> dx) != 0 { fg } else { bg };
                // Safety: bounds checked at the top of the function.
                unsafe { row.add(dx).write_volatile(colour) };
            }
        }
    }

    fn text_at(&self, x: u32, y: u32, text: &str, fg: u32, bg: u32) {
        for (i, ch) in text.bytes().enumerate() {
            self.glyph_at(x + i as u32 * GLYPH_W, y, ch, fg, bg);
        }
    }

    fn cell_origin(&self, col: u32, row: u32) -> (u32, u32) {
        (MARGIN + col * GLYPH_W, HEADER_H + MARGIN + row * GLYPH_H)
    }

    fn draw_header(&self) {
        self.fill(0, 0, self.fb.width, HEADER_H, HEADER_BG);
        self.fill(0, HEADER_H - 2, self.fb.width, 2, ACCENT);
        // A small round "pomelo" mark.
        let (cx, cy, r) = (24i32, (HEADER_H / 2 - 1) as i32, 9i32);
        let accent = self.fb.pack(ACCENT);
        for y in -r..=r {
            for x in -r..=r {
                if x * x + y * y <= r * r {
                    // Safety: the mark lies well inside the header strip.
                    unsafe { self.pixel_ptr((cx + x) as u32, (cy + y) as u32).write_volatile(accent) };
                }
            }
        }
        self.text_at(44, 11, "Pomelo OS", 0xffffff, HEADER_BG);
        let version = concat!("kernel ", env!("CARGO_PKG_VERSION"), "  x86_64");
        let x = self.fb.width - MARGIN - version.len() as u32 * GLYPH_W;
        self.text_at(x, 11, version, DIM, HEADER_BG);
    }

    fn toggle_cursor(&mut self) {
        let (x, y) = self.cell_origin(self.col.min(self.cols - 1), self.row);
        let invert = self.fb.colour_mask();
        for line in y + GLYPH_H - 3..y + GLYPH_H {
            let row = self.pixel_ptr(x, line);
            for i in 0..GLYPH_W as usize {
                // Safety: the cell is inside the text area, which is inside the frame buffer.
                unsafe { row.add(i).write_volatile(row.add(i).read_volatile() ^ invert) };
            }
        }
        self.cursor_drawn = !self.cursor_drawn;
    }

    fn scroll(&mut self) {
        let (_, top) = self.cell_origin(0, 0);
        let bytes_per_row = GLYPH_H as usize * self.fb.stride as usize;
        let start = (self.fb.virt + top as u64 * self.fb.stride as u64) as *mut u8;
        // Safety: source and destination both lie within the text area.
        unsafe { core::ptr::copy(start.add(bytes_per_row), start, bytes_per_row * (self.rows as usize - 1)) };
        self.clear_cells(0, self.rows - 1, self.cols);
    }

    fn clear_cells(&self, col: u32, row: u32, count: u32) {
        let (x, y) = self.cell_origin(col, row);
        self.fill(x, y, count * GLYPH_W, GLYPH_H, self.bg);
    }

    fn newline(&mut self) {
        if self.row + 1 < self.rows {
            self.row += 1;
        } else {
            self.scroll();
        }
    }

    fn put(&mut self, ch: u8) {
        if self.col >= self.cols {
            self.col = 0;
            self.newline();
        }
        let (x, y) = self.cell_origin(self.col, self.row);
        let fg = if self.bold && self.fg == FOREGROUND { 0xffffff } else { self.fg };
        self.glyph_at(x, y, ch, fg, self.bg);
        self.col += 1;
    }

    fn param(&self, index: usize, default: u32) -> u32 {
        if index < self.nparams && self.params[index] != 0 { self.params[index] } else { default }
    }

    fn sgr(&mut self) {
        for i in 0..self.nparams.max(1) {
            match self.params[i] {
                0 => {
                    self.fg = FOREGROUND;
                    self.bg = BACKGROUND;
                    self.bold = false;
                }
                1 => self.bold = true,
                22 => self.bold = false,
                7 => core::mem::swap(&mut self.fg, &mut self.bg),
                n @ 30..=37 => self.fg = PALETTE[(n - 30) as usize + if self.bold { 8 } else { 0 }],
                39 => self.fg = FOREGROUND,
                n @ 40..=47 => self.bg = PALETTE[(n - 40) as usize],
                49 => self.bg = BACKGROUND,
                n @ 90..=97 => self.fg = PALETTE[(n - 90) as usize + 8],
                _ => {}
            }
        }
    }

    fn csi(&mut self, command: u8) {
        match command {
            b'A' => self.row = self.row.saturating_sub(self.param(0, 1)),
            b'B' => self.row = (self.row + self.param(0, 1)).min(self.rows - 1),
            b'C' => self.col = (self.col + self.param(0, 1)).min(self.cols - 1),
            b'D' => self.col = self.col.saturating_sub(self.param(0, 1)),
            b'G' => self.col = (self.param(0, 1) - 1).min(self.cols - 1),
            b'H' | b'f' => {
                self.row = (self.param(0, 1) - 1).min(self.rows - 1);
                self.col = (self.param(1, 1) - 1).min(self.cols - 1);
            }
            b'J' => {
                let mode = if self.nparams > 0 { self.params[0] } else { 0 };
                if mode == 2 || mode == 3 {
                    for row in 0..self.rows {
                        self.clear_cells(0, row, self.cols);
                    }
                } else if mode == 0 {
                    let col = self.col.min(self.cols);
                    self.clear_cells(col, self.row, self.cols - col);
                    for row in self.row + 1..self.rows {
                        self.clear_cells(0, row, self.cols);
                    }
                }
            }
            b'K' => {
                let mode = if self.nparams > 0 { self.params[0] } else { 0 };
                let col = self.col.min(self.cols);
                match mode {
                    0 => self.clear_cells(col, self.row, self.cols - col),
                    1 => self.clear_cells(0, self.row, col),
                    _ => self.clear_cells(0, self.row, self.cols),
                }
            }
            b'm' => self.sgr(),
            _ => {}
        }
    }

    fn write(&mut self, bytes: &[u8]) {
        if self.cursor_drawn {
            self.toggle_cursor();
        }
        for &b in bytes {
            match self.parse {
                Parse::Text => match b {
                    b'\n' => {
                        self.col = 0;
                        self.newline();
                    }
                    b'\r' => self.col = 0,
                    0x08 => self.col = self.col.saturating_sub(1),
                    b'\t' => {
                        let next = (self.col / 8 + 1) * 8;
                        while self.col < next.min(self.cols) {
                            self.put(b' ');
                        }
                    }
                    0x1b => self.parse = Parse::Escape,
                    0..=0x1f | 0x7f => {}
                    // UTF-8 beyond Latin-1 cannot be shown with this font.
                    0x80..=0xff => self.put(b'?'),
                    _ => self.put(b),
                },
                Parse::Escape => {
                    self.parse = match b {
                        b'[' => {
                            self.params = [0; 4];
                            self.nparams = 0;
                            Parse::Csi
                        }
                        b']' | b'P' | b'(' | b')' => Parse::Skip,
                        _ => Parse::Text,
                    }
                }
                Parse::Csi => match b {
                    b'0'..=b'9' => {
                        if self.nparams == 0 {
                            self.nparams = 1;
                        }
                        let slot = &mut self.params[self.nparams - 1];
                        *slot = slot.saturating_mul(10).saturating_add((b - b'0') as u32);
                    }
                    b';' => {
                        if self.nparams == 0 {
                            self.nparams = 1;
                        }
                        if self.nparams < self.params.len() {
                            self.nparams += 1;
                        }
                    }
                    b'?' | b'>' | b'=' | b' ' => {}
                    0x40..=0x7e => {
                        self.csi(b);
                        self.parse = Parse::Text;
                    }
                    _ => self.parse = Parse::Text,
                },
                // "ESC ( B" style: one more byte; OSC / DCS: until BEL or ESC.
                Parse::Skip => {
                    if b == 0x07 || b == 0x1b || b.is_ascii_alphanumeric() {
                        self.parse = Parse::Text;
                    }
                }
            }
        }
        self.toggle_cursor();
    }
}

/// Take over the frame buffer as the console.  `backlog` is console output
/// from before the display was available.
pub fn init(fb: Framebuffer, backlog: &[u8]) {
    let mut console = Console {
        fb,
        cols: (fb.width - 2 * MARGIN) / GLYPH_W,
        rows: (fb.height - HEADER_H - 2 * MARGIN) / GLYPH_H,
        col: 0,
        row: 0,
        fg: FOREGROUND,
        bg: BACKGROUND,
        bold: false,
        parse: Parse::Text,
        params: [0; 4],
        nparams: 0,
        cursor_drawn: false,
    };
    console.fill(0, 0, fb.width, fb.height, BACKGROUND);
    console.draw_header();
    console.write(backlog);
    *CONSOLE.lock() = Some(console);
}

/// Set while a program has put the display into graphics mode (KD_GRAPHICS):
/// the console keeps its state but draws nothing.
static GRAPHICS: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

pub fn active() -> bool {
    CONSOLE.lock().is_some()
}

pub fn write(bytes: &[u8]) {
    if GRAPHICS.load(core::sync::atomic::Ordering::Relaxed) {
        return;
    }
    if let Some(console) = CONSOLE.lock().as_mut() {
        console.write(bytes);
    }
}

/// `KDSETMODE`: hand the screen to a graphical program, or take it back
/// (clearing it, since the text that was there has been painted over).
pub fn set_graphics(on: bool, pid: u32) {
    OWNER.store(if on { pid } else { 0 }, core::sync::atomic::Ordering::Relaxed);
    if on {
        crate::splash::stop();
        crate::boottime::stamp_once("display-graphics-mode");
    } else if GRAPHICS.load(core::sync::atomic::Ordering::Relaxed) {
        crate::splash::resume();
    }
    let was = GRAPHICS.swap(on, core::sync::atomic::Ordering::Relaxed);
    if was && !on && let Some(c) = CONSOLE.lock().as_mut() {
        c.fill(0, 0, c.fb.width, c.fb.height, BACKGROUND);
        c.draw_header();
        c.col = 0;
        c.row = 0;
        c.cursor_drawn = false;
    }
}

/// Process that switched to graphics mode; if it dies, text mode comes back.
static OWNER: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// A process has exited: give the screen back to the console if it held it.
pub fn process_exited(pid: u32) {
    if OWNER.load(core::sync::atomic::Ordering::Relaxed) == pid && pid != 0 {
        set_graphics(false, 0);
    }
}

pub fn graphics() -> bool {
    GRAPHICS.load(core::sync::atomic::Ordering::Relaxed)
}

/// Terminal size in character cells, if the console is on a display.
pub fn size() -> Option<(u16, u16)> {
    CONSOLE.lock().as_ref().map(|c| (c.rows as u16, c.cols as u16))
}

