// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! The user-space face of the display and input drivers: `/dev/fb0` (Linux fbdev ioctls + `mmap` of the scanout frames +
//! a flush ioctl) and `/dev/input/eventN` (evdev).
//!
//! fb0: FBIOGET_VSCREENINFO / FSCREENINFO describe a 32 bpp B8G8R8X8 (red at 16, green 8, blue 0) linear buffer.  A client
//! maps it (`MAP_SHARED`) and draws; nothing reaches the screen until it calls `ioctl(fd, POMELO_FB_FLUSH, rect)` (rect =
//! pointer to four u32 x,y,w,h, or 0 for everything) or FBIOPAN_DISPLAY (whole screen).  `write(2)` copies and flushes the
//! rows it touched.  This is not DRM/KMS (the x86 desktop's compositor uses /dev/dri/card0; the arm64 kernel has none).

use super::*;
use crate::drivers::{gpu, input};
use crate::sched;

pub const POMELO_FB_FLUSH: u64 = 0x4680;

pub fn size() -> u64 {
    gpu::get().map_or(0, |g| { let m = g.mode(); m.stride as u64 * m.height as u64 })
}

struct FbBacking {
    pa: u64,
    pages: u64,
}

impl Backing for FbBacking {
    fn get_page(&self, index: u64) -> Result<u64, Errno> {
        if index >= self.pages { Err(EFAULT) } else { Ok(self.pa + index * 4096) }
    }
    fn describe(&self) -> (u64, u64, String) {
        (0, 0, String::from("/dev/fb0"))
    }
}

pub fn backing() -> Option<Arc<dyn Backing>> {
    let m = gpu::get()?.mode();
    Some(Arc::new(FbBacking { pa: m.fb_pa, pages: m.fb_pages as u64 }))
}

pub fn read(buf: &mut [u8], off: u64) -> Result<usize, Errno> {
    let g = gpu::get().ok_or(ENODEV)?;
    let m = g.mode();
    let size = size();
    if off >= size {
        return Ok(0);
    }
    let n = buf.len().min((size - off) as usize);
    unsafe { core::ptr::copy_nonoverlapping((phys_to_virt(m.fb_pa) + off) as *const u8, buf.as_mut_ptr(), n) };
    Ok(n)
}

pub fn write(buf: &[u8], off: u64) -> Result<usize, Errno> {
    let g = gpu::get().ok_or(ENODEV)?;
    let m = g.mode();
    let size = size();
    if off >= size {
        return Err(ENOSPC);
    }
    let n = buf.len().min((size - off) as usize);
    unsafe { core::ptr::copy_nonoverlapping(buf.as_ptr(), (phys_to_virt(m.fb_pa) + off) as *mut u8, n) };
    let (y0, y1) = ((off / m.stride as u64) as u32, ((off + n as u64 - 1) / m.stride as u64) as u32);
    g.flush(Some((0, y0, m.width, y1 - y0 + 1)))?;
    Ok(n)
}

pub fn fb_ioctl(req: u64, arg: u64) -> Result<u64, Errno> {
    let g = gpu::get().ok_or(ENODEV)?;
    let m = g.mode();
    let mm = sched::cur().proc.mm();
    match req {
        0x4600 => {
            // FBIOGET_VSCREENINFO
            let mut b = [0u8; 160];
            let mut p = |o: usize, v: u32| b[o..o + 4].copy_from_slice(&v.to_le_bytes());
            p(0, m.width);
            p(4, m.height);
            p(8, m.width);
            p(12, m.height);
            p(24, 32);
            p(32, 16); // red: offset, length
            p(36, 8);
            p(44, 8); // green
            p(48, 8);
            p(56, 0); // blue
            p(60, 8);
            p(68, 0); // transp (the X byte): none
            p(88, m.height * 25 / 100); // height, width in mm (96 dpi, roughly)
            p(92, m.width * 25 / 100);
            mm.write(arg, &b)?;
            Ok(0)
        }
        0x4601 => {
            // FBIOPUT_VSCREENINFO: xres, yres (the first two u32) select the scanout size (virtio-gpu resource); other fields are ignored
            let mut b = [0u8; 8];
            mm.read(arg, &mut b)?;
            let (w, h) = (u32::from_le_bytes(b[0..4].try_into().unwrap()), u32::from_le_bytes(b[4..8].try_into().unwrap()));
            g.set_mode(w, h)?;
            Ok(0)
        }
        0x4602 => {
            // FBIOGET_FSCREENINFO
            let mut b = [0u8; 80];
            b[..13].copy_from_slice(b"virtio-gpu 2D");
            b[16..24].copy_from_slice(&m.fb_pa.to_le_bytes());
            b[24..28].copy_from_slice(&(m.fb_pages as u32 * 4096).to_le_bytes());
            b[28..32].copy_from_slice(&0u32.to_le_bytes()); // FB_TYPE_PACKED_PIXELS
            b[36..40].copy_from_slice(&2u32.to_le_bytes()); // FB_VISUAL_TRUECOLOR
            b[48..52].copy_from_slice(&m.stride.to_le_bytes());
            mm.write(arg, &b)?;
            Ok(0)
        }
        0x4606 => {
            g.flush(None)?;
            Ok(0)
        }
        0x4611 => Ok(0), // FBIOBLANK
        POMELO_FB_FLUSH => {
            if arg == 0 {
                g.flush(None)?;
            } else {
                let mut b = [0u8; 16];
                mm.read(arg, &mut b)?;
                let v = |o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
                g.flush(Some((v(0), v(4), v(8), v(12))))?;
            }
            Ok(0)
        }
        _ => Err(ENOTTY),
    }
}

// ---- evdev ----------------------------------------------------------------------------------------------------

fn dev(i: u8) -> Result<Arc<input::InputDev>, Errno> {
    input::get(i as usize).ok_or(ENODEV)
}

pub fn input_read(f: &File, i: u8, buf: &mut [u8]) -> Result<usize, Errno> {
    let d = dev(i)?;
    let max = buf.len() / 24;
    if max == 0 {
        return Err(EINVAL);
    }
    let nb = f.nonblock();
    let r = POLL_WQ.wait_until(None, || {
        let mut v = Vec::new();
        if d.take(max, &mut v) > 0 {
            Some(Ok(v))
        } else if nb {
            Some(Err(EAGAIN))
        } else {
            None
        }
    });
    match r {
        Ok(Ok(v)) => {
            buf[..v.len()].copy_from_slice(&v);
            Ok(v.len())
        }
        Ok(Err(e)) => Err(e),
        Err(_) => Err(crate::signal::ERESTARTSYS),
    }
}

pub fn input_poll(i: u8) -> u32 {
    match input::get(i as usize) {
        Some(d) if d.has_events() => POLLIN,
        _ => 0,
    }
}

pub fn input_ioctl(i: u8, req: u64, arg: u64) -> Result<u64, Errno> {
    let d = dev(i)?;
    let mm = sched::cur().proc.mm();
    if (req >> 8) & 0xff != b'E' as u64 {
        return Err(ENOTTY);
    }
    let (nr, len) = (req & 0xff, ((req >> 16) & 0x3fff) as usize);
    match nr {
        0x01 => {
            mm.write(arg, &0x0001_0001u32.to_le_bytes())?; // EVIOCGVERSION
            Ok(0)
        }
        0x02 => {
            // EVIOCGID: bustype VIRTUAL (6), vendor, product, version
            mm.write(arg, &[6, 0, 0, 0, 0, 0, 0, 0])?;
            Ok(0)
        }
        0x06 => {
            // EVIOCGNAME(len)
            let mut n = d.name.as_bytes().to_vec();
            n.push(0);
            n.truncate(len);
            mm.write(arg, &n)?;
            Ok(n.len() as u64)
        }
        0x07 | 0x08 => {
            // EVIOCGPHYS / EVIOCGUNIQ: none
            Err(ENOENT)
        }
        0x09 => {
            mm.write(arg, &alloc::vec![0u8; len])?; // EVIOCGPROP
            Ok(len as u64)
        }
        0x18..=0x1b => {
            mm.write(arg, &alloc::vec![0u8; len])?; // EVIOCGKEY/LED/SND/SW: nothing held
            Ok(len as u64)
        }
        0x20..=0x3f => {
            // EVIOCGBIT(ev, len): ev 0 = the supported event types
            let mut b = d.ev_bits((nr - 0x20) as u8);
            b.resize(len, 0);
            mm.write(arg, &b)?;
            Ok(len as u64)
        }
        0x40..=0x7f => {
            // EVIOCGABS(abs): struct input_absinfo {value, min, max, fuzz, flat, res}
            let a = d.abs_info((nr - 0x40) as u8).ok_or(EINVAL)?;
            let mut b = [0u8; 24];
            for (k, v) in [0, a[0], a[1], a[2], a[3], a[4]].iter().enumerate() {
                b[k * 4..k * 4 + 4].copy_from_slice(&v.to_le_bytes());
            }
            mm.write(arg, &b[..len.min(24)])?;
            Ok(0)
        }
        0x90 | 0xa0 => Ok(0), // EVIOCGRAB, EVIOCSCLOCKID
        _ => Err(ENOTTY),
    }
}
