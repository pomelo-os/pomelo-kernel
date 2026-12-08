// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! VMware SVGA II (PCI 15ad:0405, `-device vmware-svga`): 2D only.
//!
//! The device is programmed through an index/value register pair in I/O space
//! (BAR 0).  Pixels live in the video memory of BAR 1; a command FIFO (BAR 2)
//! carries `UPDATE` rectangles that tell the host which part changed and, for
//! the pointer, `DEFINE_ALPHA_CURSOR` images.  The pointer position is a plain
//! register write.  Modes are changed by writing WIDTH/HEIGHT/BPP and
//! ENABLE.  The 3D interface (SVGA3D, GB objects) is not used.
//!
//! The register layout follows the public `svga_reg.h` of the Linux vmwgfx
//! driver (reference/linux-7.3.5/drivers/gpu/drm/vmwgfx/device_include), which
//! is dual-licensed MIT/GPL; the code here is an independent implementation.
//!
//! User buffers are ordinary RAM ([`drm::Gem`]): flushing copies the damaged
//! rectangle into video memory ([`Blitter`]) and then queues `UPDATE`.  The
//! device is untrusted: every wait has a time-out and all sizes read from
//! registers are clamped to the mapped memory.

use super::drm::blit::Blitter;
use super::drm::modes::{self, Mode};
use super::drm::{self, ConnectorInfo, Cursor, Driver, Info, Rect, Scanout};
use super::pci::{self, Bar};
use super::Deadline;
use crate::arch::cpu;
use crate::errno::*;
use crate::mm::paging;
use crate::sync::Spinlock;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::arch::asm;

const VENDOR: u16 = 0x15ad;
const DEVICE: u16 = 0x0405;

const INDEX_PORT: u16 = 0;
const VALUE_PORT: u16 = 1;

const ID_2: u32 = 0x9000_0002;
const ID_1: u32 = 0x9000_0001;
const ID_0: u32 = 0x9000_0000;

const REG_ID: u32 = 0;
const REG_ENABLE: u32 = 1;
const REG_WIDTH: u32 = 2;
const REG_HEIGHT: u32 = 3;
const REG_MAX_WIDTH: u32 = 4;
const REG_MAX_HEIGHT: u32 = 5;
const REG_BITS_PER_PIXEL: u32 = 7;
const REG_BYTES_PER_LINE: u32 = 12;
const REG_FB_OFFSET: u32 = 14;
const REG_VRAM_SIZE: u32 = 15;
const REG_CAPABILITIES: u32 = 17;
const REG_MEM_START: u32 = 18;
const REG_MEM_SIZE: u32 = 19;
const REG_CONFIG_DONE: u32 = 20;
const REG_SYNC: u32 = 21;
const REG_BUSY: u32 = 22;
const REG_GUEST_ID: u32 = 23;
const REG_CURSOR_X: u32 = 25;
const REG_CURSOR_Y: u32 = 26;
const REG_CURSOR_ON: u32 = 27;
const REG_MEM_REGS: u32 = 30;
const REG_TRACES: u32 = 45;

const CAP_CURSOR_BYPASS: u32 = 0x40;
const CAP_CURSOR_BYPASS_2: u32 = 0x80;
const CAP_ALPHA_CURSOR: u32 = 0x200;
const CAP_EXTENDED_FIFO: u32 = 0x8000;

const FIFO_MIN: usize = 0;
const FIFO_MAX: usize = 1;
const FIFO_NEXT_CMD: usize = 2;
const FIFO_STOP: usize = 3;

const CMD_UPDATE: u32 = 1;
const CMD_DEFINE_ALPHA_CURSOR: u32 = 22;

const CURSOR_HIDE: u32 = 0;
const CURSOR_SHOW: u32 = 1;

/// Guest OS id announced to the host ("other 64-bit Linux" is 0x5010b... ; any value is accepted).
const GUEST_ID_OTHER_64: u32 = 0x5010b;

const MAX_DIM: u32 = 8192;
const CURSOR_MAX: u32 = 64;
const SYNC_TIMEOUT_MS: u64 = 500;
/// Largest video memory mapped.
const MAX_VRAM: u64 = 64 << 20;

#[inline]
unsafe fn inl(port: u16) -> u32 {
    let v: u32;
    // Safety: the caller owns the port (the device's BAR 0).
    unsafe { asm!("in eax, dx", in("dx") port, out("eax") v, options(nomem, nostack, preserves_flags)) }
    v
}

struct Inner {
    io: u16,
    /// FIFO memory (kernel virtual) and its size in bytes.
    fifo: u64,
    fifo_size: u64,
    caps: u32,
    dead: bool,
    /// Current mode and layout of video memory.
    mode: Option<(u32, u32)>,
    cursor_shown: bool,
    cursor_size: (u32, u32),
}

struct Vmware {
    pci: pci::Device,
    vram_size: u64,
    max: (u32, u32),
    initial: (u32, u32),
    caps: u32,
    blit: Blitter,
    inner: Spinlock<Inner>,
}

impl Inner {
    fn read(&self, reg: u32) -> u32 {
        // Safety: index/value pair of the device's I/O BAR; one CPU, nobody else uses it.
        unsafe {
            cpu::outl(self.io + INDEX_PORT, reg);
            inl(self.io + VALUE_PORT)
        }
    }

    fn write(&self, reg: u32, val: u32) {
        // Safety: as in `read`.
        unsafe {
            cpu::outl(self.io + INDEX_PORT, reg);
            cpu::outl(self.io + VALUE_PORT, val);
        }
    }

    fn fifo_reg(&self, i: usize) -> u32 {
        // Safety: `fifo` maps at least `fifo_size` >= 4 KiB bytes and `i` is a small constant or an index checked by callers.
        unsafe { ((self.fifo as *const u32).add(i)).read_volatile() }
    }

    fn set_fifo_reg(&self, i: usize, v: u32) {
        // Safety: as in `fifo_reg`.
        unsafe { ((self.fifo as *mut u32).add(i)).write_volatile(v) }
    }

    /// Set up the command FIFO (once the device is enabled).
    fn fifo_init(&mut self) -> Result<(), Errno> {
        let regs = if self.caps & CAP_EXTENDED_FIFO != 0 { self.read(REG_MEM_REGS).clamp(4, 1024) } else { 4 };
        let min = regs * 4;
        // Needs room for the registers plus a useful ring.
        if (self.fifo_size as u32) < min + 4096 {
            return Err(ENODEV);
        }
        self.set_fifo_reg(FIFO_MIN, min);
        self.set_fifo_reg(FIFO_MAX, self.fifo_size as u32);
        self.set_fifo_reg(FIFO_NEXT_CMD, min);
        self.set_fifo_reg(FIFO_STOP, min);
        self.write(REG_CONFIG_DONE, 1);
        Ok(())
    }

    /// Append `words` to the FIFO and tell the host.  Waits (bounded) for room.
    fn fifo_push(&mut self, words: &[u32]) -> Result<(), Errno> {
        if self.dead {
            return Err(EIO);
        }
        let (min, max) = (self.fifo_reg(FIFO_MIN), self.fifo_reg(FIFO_MAX));
        // The host owns neither value; refuse a FIFO that does not describe a ring inside the mapping.
        if min < 16 || max as u64 > self.fifo_size || max <= min + 64 || min % 4 != 0 || max % 4 != 0 {
            self.dead = true;
            return Err(EIO);
        }
        let bytes = words.len() as u32 * 4;
        if bytes + 8 >= max - min {
            return Err(EINVAL);
        }
        let mut dl = Deadline::after_ms(SYNC_TIMEOUT_MS);
        loop {
            let next = self.fifo_reg(FIFO_NEXT_CMD);
            let stop = self.fifo_reg(FIFO_STOP);
            if next < min || next >= max || stop < min || stop >= max {
                self.dead = true;
                return Err(EIO);
            }
            let used = if next >= stop { next - stop } else { (max - min) - (stop - next) };
            let free = (max - min) - used;
            if free > bytes + 4 {
                break;
            }
            self.write(REG_SYNC, 1);
            if dl.expired() {
                self.dead = true;
                return Err(ETIMEDOUT);
            }
        }
        let mut next = self.fifo_reg(FIFO_NEXT_CMD);
        for &w in words {
            // Safety: `next` is inside [min, max) which lies inside the mapping (checked above).
            unsafe { ((self.fifo + next as u64) as *mut u32).write_volatile(w) };
            next += 4;
            if next >= max {
                next = min;
            }
        }
        self.set_fifo_reg(FIFO_NEXT_CMD, next);
        // Doorbell: the host drains the FIFO now rather than at its next refresh.
        self.write(REG_SYNC, 1);
        Ok(())
    }

    /// Wait until the host has consumed the FIFO.
    fn drain(&mut self) {
        let mut dl = Deadline::after_ms(SYNC_TIMEOUT_MS);
        self.write(REG_SYNC, 1);
        while self.read(REG_BUSY) != 0 {
            if dl.expired() {
                self.dead = true;
                return;
            }
        }
    }

    /// Tell the host that `r` changed (nothing if it is empty).
    fn damage(&mut self, r: Rect) -> Result<(), Errno> {
        if r.w == 0 || r.h == 0 {
            return Ok(());
        }
        self.update(r)
    }

    fn update(&mut self, r: Rect) -> Result<(), Errno> {
        self.fifo_push(&[CMD_UPDATE, r.x, r.y, r.w, r.h])
    }
}

/// A VMware SVGA II device is present (it may not start).
pub fn present() -> bool {
    pci::devices().iter().any(|d| d.vendor == VENDOR && d.device == DEVICE)
}

/// Start every device; returns how many became DRM cards.
pub fn init() -> usize {
    let mut cards = 0;
    for p in pci::devices().iter().filter(|d| d.vendor == VENDOR && d.device == DEVICE) {
        match start(*p) {
            Ok(v) => {
                match drm::register(Arc::new(v)) {
                    Ok(()) => cards += 1,
                    Err(e) => println!("vmware-svga: not registered (errno {})", e.0),
                }
            }
            Err(e) => println!("vmware-svga: cannot start the device at {:02x}:{:02x}.{} (errno {})", p.bus, p.dev, p.func, e.0),
        }
    }
    cards
}

fn start(p: pci::Device) -> Result<Vmware, Errno> {
    let Some(Bar::Io { port, .. }) = p.bar(0) else { return Err(ENODEV) };
    let Some(Bar::Memory { addr: vram_phys, size: vram_bar, .. }) = p.bar(1) else { return Err(ENODEV) };
    p.enable(true, true, false);
    let mut inn = Inner { io: port as u16, fifo: 0, fifo_size: 0, caps: 0, dead: false, mode: None, cursor_shown: false, cursor_size: (0, 0) };
    // Version negotiation: ask for the newest, accept what the device echoes.
    let mut id = 0;
    for want in [ID_2, ID_1, ID_0] {
        inn.write(REG_ID, want);
        if inn.read(REG_ID) == want {
            id = want;
            break;
        }
    }
    if id < ID_1 {
        return Err(ENODEV); // ID_0 has no FIFO or capability register
    }
    inn.caps = inn.read(REG_CAPABILITIES);
    let vram_reg = inn.read(REG_VRAM_SIZE) as u64;
    let vram_size = if vram_reg == 0 { vram_bar } else { vram_reg.min(vram_bar) }.min(MAX_VRAM);
    let (max_w, max_h) = (inn.read(REG_MAX_WIDTH).clamp(640, MAX_DIM), inn.read(REG_MAX_HEIGHT).clamp(480, MAX_DIM));
    let fifo_phys = inn.read(REG_MEM_START) as u64;
    let fifo_size = (inn.read(REG_MEM_SIZE) as u64).min(2 << 20);
    if fifo_phys == 0 || fifo_size < 8192 || vram_size < 640 * 480 * 4 {
        return Err(ENODEV);
    }
    let fb_off = inn.read(REG_FB_OFFSET) as u64;
    if fb_off >= vram_size {
        return Err(ENODEV);
    }
    // Safety: the ranges are BAR 1 and BAR 2 of the device, i.e. device memory.
    let (vram, fifo) = unsafe { (paging::ioremap_wc(vram_phys, vram_size).ok_or(ENOMEM)?, paging::ioremap(fifo_phys, fifo_size).ok_or(ENOMEM)?) };
    inn.fifo = fifo;
    inn.fifo_size = fifo_size;
    let (w0, h0) = (inn.read(REG_WIDTH), inn.read(REG_HEIGHT));
    let initial = if (16..=max_w).contains(&w0) && (16..=max_h).contains(&h0) { (w0, h0) } else { (1024, 768) };
    inn.write(REG_GUEST_ID, GUEST_ID_OTHER_64);
    // The FIFO is only valid while ENABLE is set; HIDE would also work but we show nothing anyway.
    let was_enabled = inn.read(REG_ENABLE) != 0;
    inn.write(REG_ENABLE, 1);
    inn.write(REG_TRACES, 0);
    inn.fifo_init()?;
    if !was_enabled {
        inn.write(REG_ENABLE, 0);
    }
    println!(
        "vmware-svga: {:02x}:{:02x}.{} id {:#x} caps {:#x} vram {} KiB fifo {} KiB max {}x{}",
        p.bus,
        p.dev,
        p.func,
        id,
        inn.caps,
        vram_size / 1024,
        fifo_size / 1024,
        max_w,
        max_h
    );
    let caps = inn.caps;
    let blit = Blitter::new(vram + fb_off, vram_size - fb_off);
    Ok(Vmware { pci: p, vram_size: vram_size - fb_off, max: (max_w, max_h), initial, caps, blit, inner: Spinlock::new(inn) })
}

impl Vmware {
    /// The device can show the pointer itself (a real VMware host; QEMU cannot).
    fn hw_cursor(&self) -> bool {
        self.caps & CAP_ALPHA_CURSOR != 0 && self.caps & (CAP_CURSOR_BYPASS | CAP_CURSOR_BYPASS_2) != 0
    }
}

impl Driver for Vmware {
    fn info(&self) -> Info {
        Info { name: "vmwgfx-pomelo", desc: "VMware SVGA II (2D)", date: "20260101", version: (1, 0, 0) }
    }

    fn bus_id(&self) -> String {
        alloc::format!("pci:0000:{:02x}:{:02x}.{}", self.pci.bus, self.pci.dev, self.pci.func)
    }

    fn probe(&self, _out: usize) -> ConnectorInfo {
        let (w, h) = (self.max.0.min(u16::MAX as u32) as u16, self.max.1.min(u16::MAX as u32) as u16);
        let mut list = modes::standard_list((self.initial.0 as u16, self.initial.1 as u16), w, h, self.vram_size);
        if list.is_empty() {
            list.push(Mode::cvt(1024, 768, 60, modes::TYPE_PREFERRED | modes::TYPE_DRIVER));
        }
        ConnectorInfo { connected: true, modes: list, mm_width: 0, mm_height: 0, typ: 1, edid: None }
    }

    fn limits(&self) -> (u32, u32, u32, u32) {
        (0, self.max.0, 0, self.max.1)
    }

    fn mode_valid(&self, _out: usize, m: &Mode) -> bool {
        let (w, h) = (m.hdisplay as u32, m.vdisplay as u32);
        w >= 16 && h >= 16 && w <= self.max.0 && h <= self.max.1 && w as u64 * h as u64 * 4 <= self.vram_size
    }

    fn set_scanout(&self, _out: usize, scan: Option<&Scanout>) -> Result<(), Errno> {
        let mut i = self.inner.lock();
        if i.dead {
            return Err(EIO);
        }
        match scan {
            None => {
                self.blit.blank();
                if let Some((w, h)) = i.mode {
                    let _ = i.update(Rect { x: 0, y: 0, w, h });
                }
            }
            Some(s) => {
                let (w, h) = (s.mode.hdisplay as u32, s.mode.vdisplay as u32);
                if i.mode != Some((w, h)) {
                    i.write(REG_ENABLE, 0);
                    i.write(REG_WIDTH, w);
                    i.write(REG_HEIGHT, h);
                    i.write(REG_BITS_PER_PIXEL, 32);
                    i.write(REG_ENABLE, 1);
                    if i.read(REG_WIDTH) != w || i.read(REG_HEIGHT) != h {
                        return Err(EINVAL);
                    }
                    let pitch = i.read(REG_BYTES_PER_LINE);
                    if (pitch as u64) < w as u64 * 4 || pitch as u64 * h as u64 > self.vram_size {
                        i.write(REG_ENABLE, 0);
                        return Err(EINVAL);
                    }
                    // Mode changes may drop the FIFO state: start it again.
                    i.fifo_init()?;
                    self.blit.set_geometry(w, h, pitch);
                    i.mode = Some((w, h));
                }
                self.blit.show(s);
                i.update(Rect { x: 0, y: 0, w, h })?;
            }
        }
        Ok(())
    }

    fn flush(&self, _out: usize, scan: &Scanout, damage: Rect) -> Result<(), Errno> {
        let mut i = self.inner.lock();
        let Some((w, h)) = i.mode else { return Err(EINVAL) };
        self.blit.flush(scan, damage);
        let x1 = damage.x.saturating_add(damage.w).min(w);
        let y1 = damage.y.saturating_add(damage.h).min(h);
        if damage.x < x1 && damage.y < y1 {
            i.update(Rect { x: damage.x, y: damage.y, w: x1 - damage.x, h: y1 - damage.y })?;
        }
        Ok(())
    }

    fn cursor(&self, _out: usize, c: Option<&Cursor>) -> Result<(), Errno> {
        let mut i = self.inner.lock();
        if !self.hw_cursor() {
            // QEMU's vmware-svga has no pointer support: composite it into video memory.
            let r = self.blit.set_cursor(c);
            return i.damage(r);
        }
        let Some(c) = c else {
            i.write(REG_CURSOR_ON, CURSOR_HIDE);
            i.cursor_shown = false;
            return Ok(());
        };
        if c.w == 0 || c.h == 0 || c.w > CURSOR_MAX || c.h > CURSOR_MAX {
            return Err(EINVAL);
        }
        let n = (c.w * c.h) as usize;
        let mut cmd: Vec<u32> = Vec::with_capacity(6 + n);
        cmd.extend_from_slice(&[CMD_DEFINE_ALPHA_CURSOR, 1, 0, 0, c.w, c.h]);
        let src = c.gem.virt();
        for y in 0..c.h as u64 {
            for x in 0..c.w as u64 {
                let off = c.offset as u64 + y * c.pitch as u64 + x * 4;
                if off + 4 > c.gem.size {
                    return Err(EINVAL);
                }
                // Safety: `off + 4` is inside the buffer, which `c.gem` keeps alive.
                cmd.push(unsafe { ((src + off) as *const u32).read_unaligned() });
            }
        }
        i.fifo_push(&cmd)?;
        i.cursor_size = (c.w, c.h);
        i.write(REG_CURSOR_X, c.x.max(0) as u32);
        i.write(REG_CURSOR_Y, c.y.max(0) as u32);
        i.write(REG_CURSOR_ON, CURSOR_SHOW);
        i.cursor_shown = true;
        Ok(())
    }

    fn cursor_move(&self, _out: usize, x: i32, y: i32) {
        let mut i = self.inner.lock();
        if !self.hw_cursor() {
            let r = self.blit.move_cursor(x, y);
            let _ = i.damage(r);
            return;
        }
        if !i.cursor_shown || i.dead {
            return;
        }
        i.write(REG_CURSOR_X, x.max(0) as u32);
        i.write(REG_CURSOR_Y, y.max(0) as u32);
        i.write(REG_CURSOR_ON, CURSOR_SHOW);
    }

    fn restore_console(&self) {
        let mut i = self.inner.lock();
        if i.mode.take().is_some() {
            i.drain();
            i.write(REG_CURSOR_ON, CURSOR_HIDE);
            i.write(REG_ENABLE, 0);
            self.blit.set_geometry(0, 0, 0);
        }
        i.cursor_shown = false;
    }
}
