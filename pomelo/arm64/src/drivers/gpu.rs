// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! virtio-gpu (2D only, virtio-mmio, `-device virtio-gpu-device`): one scanout, one B8G8R8X8 resource whose backing store is a
//! physically contiguous run of guest frames.  `/dev/fb0` (fs/dev.rs) maps exactly those frames into user space (so a client
//! draws straight into the scanout memory); `flush()` copies the dirty rectangle to the host (TRANSFER_TO_HOST_2D) and
//! asks it to redraw (RESOURCE_FLUSH).  Commands are synchronous (the submitting CPU polls the used ring), as in virtio.rs.
//! No cursor queue, no EDID, no hot-plug.  3D (virgl): when the device offers VIRGL (`-device virtio-gpu-gl-device`, or
//! `vhost-user-gpu` with virglrenderer on the host) the commands of the "3D" section below are available (contexts, 3D
//! resources with scatter-gather guest backing, transfers, `SUBMIT_3D` with a fence); without it the driver is the 2D one.
//! The DRM layer (`drivers/drm`) sits on top of this through the `GpuBackend` trait; this file stays the virtio transport user.

use super::virtio::{self, Transport, VQueue};
use crate::errno::*;
use crate::mm::{paging, phys};
use crate::sync::Spinlock;
use alloc::sync::Arc;

const DEV_GPU: u32 = 16;
const CMD_GET_DISPLAY_INFO: u32 = 0x0100;
const CMD_RESOURCE_CREATE_2D: u32 = 0x0101;
const CMD_RESOURCE_FLUSH: u32 = 0x0104;
const CMD_RESOURCE_UNREF: u32 = 0x0102;
const CMD_SET_SCANOUT: u32 = 0x0103;
const CMD_TRANSFER_TO_HOST_2D: u32 = 0x0105;
const CMD_RESOURCE_ATTACH_BACKING: u32 = 0x0106;
const RESP_OK_NODATA: u32 = 0x1100;
const RESP_OK_DISPLAY_INFO: u32 = 0x1101;
const FORMAT_B8G8R8X8: u32 = 2;
const RES_ID: u32 = 1;
const F_VIRGL: u32 = 1 << 0;
const F_CONTEXT_INIT: u32 = 1 << 4;
const CMD_GET_CAPSET_INFO: u32 = 0x0108;
const CMD_GET_CAPSET: u32 = 0x0109;
const CMD_CTX_CREATE: u32 = 0x0200;
const CMD_CTX_DESTROY: u32 = 0x0201;
const CMD_CTX_ATTACH_RESOURCE: u32 = 0x0202;
const CMD_CTX_DETACH_RESOURCE: u32 = 0x0203;
const CMD_RESOURCE_CREATE_3D: u32 = 0x0204;
const CMD_TRANSFER_TO_HOST_3D: u32 = 0x0205;
const CMD_TRANSFER_FROM_HOST_3D: u32 = 0x0206;
const CMD_SUBMIT_3D: u32 = 0x0207;
const CMD_RESOURCE_DETACH_BACKING: u32 = 0x0107;
const RESP_OK_CAPSET_INFO: u32 = 0x1102;
const RESP_OK_CAPSET: u32 = 0x1103;
const FLAG_FENCE: u32 = 1;
/// Largest SUBMIT_3D / ATTACH_BACKING request accepted (the DRM layer limits the command stream to 2 MiB).
const MAX_REQ: usize = 4 << 20;

struct Inner {
    t: Transport,
    q: VQueue,
    /// VIRGL was negotiated: the 3D commands may be used.
    virgl: bool,
    /// CONTEXT_INIT was negotiated (a context can name its capability set).
    ctx_init: bool,
    /// Capability sets the device lists: (id, max version, max size).
    caps: alloc::vec::Vec<(u32, u32, u32)>,
    /// Last fence id handed out (SUBMIT_3D).
    fence: u64,
    /// One page: request at 0, response at 2048.
    cmd: u64,
    cmd_pa: u64,
}

/// The current scanout mode (changes with `set_mode`).
#[derive(Clone, Copy)]
pub struct Mode {
    pub width: u32,
    pub height: u32,
    /// Byte length of one row (width * 4).
    pub stride: u32,
    pub fb_pa: u64,
    /// Pages of the backing store (>= the frame size; kept when a smaller mode is set).
    pub fb_pages: usize,
    res_id: u32,
}

pub struct Gpu {
    inner: Spinlock<Inner>,
    mode: Spinlock<Mode>,
}

static GPU: Spinlock<Option<Arc<Gpu>>> = Spinlock::new(None);
static BRIGHTNESS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(100);

/// The software backlight, 0..100 (/sys/class/backlight/pomelo-fb/brightness; the frame copier applies it).
pub fn brightness() -> u32 {
    BRIGHTNESS.load(core::sync::atomic::Ordering::Relaxed)
}

pub fn set_brightness(v: u32) {
    BRIGHTNESS.store(v.min(100), core::sync::atomic::Ordering::Relaxed);
}

pub fn get() -> Option<Arc<Gpu>> {
    GPU.lock().clone()
}

fn put32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

impl Inner {
    /// Send `req` (starting with the 24-byte control header, type already set) and return the response type; the
    /// response bytes stay in `resp`.
    fn cmd(&mut self, req: &[u8], resp_len: usize) -> Result<u32, Errno> {
        let rq = unsafe { core::slice::from_raw_parts_mut(self.cmd as *mut u8, 2048) };
        rq[..req.len()].copy_from_slice(req);
        unsafe { core::ptr::write_bytes((self.cmd + 2048) as *mut u8, 0, resp_len.min(2048)) };
        self.q.set_desc(0, self.cmd_pa, req.len() as u32, false, Some(1));
        self.q.set_desc(1, self.cmd_pa + 2048, resp_len as u32, true, None);
        self.q.submit_wait(&self.t, 0)?;
        Ok(u32::from_le_bytes(unsafe { core::slice::from_raw_parts((self.cmd + 2048) as *const u8, 4) }.try_into().unwrap()))
    }

    fn simple(&mut self, ty: u32, body: &[u8]) -> Result<(), Errno> {
        let mut r = [0u8; 24 + 48];
        put32(&mut r, 0, ty);
        r[24..24 + body.len()].copy_from_slice(body);
        match self.cmd(&r[..24 + body.len()], 24)? {
            RESP_OK_NODATA => Ok(()),
            other => {
                crate::println!("virtio-gpu: command {:#x} failed: response {:#x}", ty, other);
                Err(EIO)
            }
        }
    }
}

impl Gpu {
    pub fn mode(&self) -> Mode {
        *self.mode.lock()
    }

    /// Switch the scanout to `w` x `h` (virtio-gpu: a new 2D resource, the old one is unreferenced).  The backing frames are kept when they are big
    /// enough, so a client's `mmap` of /dev/fb0 stays valid (its row length changes); otherwise a bigger run is allocated and the client must map again.
    pub fn set_mode(&self, w: u32, h: u32) -> Result<(), Errno> {
        if !(320..=3840).contains(&w) || !(200..=2160).contains(&h) {
            return Err(EINVAL);
        }
        let mut g = self.inner.lock();
        let mut m = self.mode.lock();
        if m.width == w && m.height == h {
            return Ok(());
        }
        let stride = w * 4;
        let pages = ((stride as usize * h as usize) + 4095) / 4096;
        let (pa, np) = if pages <= m.fb_pages {
            (m.fb_pa, m.fb_pages)
        } else {
            let pa = phys::alloc_contiguous(pages).ok_or(ENOMEM)?;
            for i in 0..pages {
                phys::hold(pa + i as u64 * 4096);
            }
            (pa, pages)
        };
        let id = if m.res_id == 1 { 2 } else { 1 };
        let mut b = [0u8; 16];
        put32(&mut b, 0, id);
        put32(&mut b, 4, FORMAT_B8G8R8X8);
        put32(&mut b, 8, w);
        put32(&mut b, 12, h);
        g.simple(CMD_RESOURCE_CREATE_2D, &b)?;
        let mut a = [0u8; 8 + 16];
        put32(&mut a, 0, id);
        put32(&mut a, 4, 1);
        a[8..16].copy_from_slice(&pa.to_le_bytes());
        put32(&mut a, 16, (np * 4096) as u32);
        g.simple(CMD_RESOURCE_ATTACH_BACKING, &a)?;
        let mut sc = [0u8; 24];
        put32(&mut sc, 8, w);
        put32(&mut sc, 12, h);
        put32(&mut sc, 16, 0);
        put32(&mut sc, 20, id);
        g.simple(CMD_SET_SCANOUT, &sc)?;
        let mut u = [0u8; 8];
        put32(&mut u, 0, m.res_id);
        let _ = g.simple(CMD_RESOURCE_UNREF, &u);
        *m = Mode { width: w, height: h, stride, fb_pa: pa, fb_pages: np, res_id: id };
        drop(m);
        drop(g);
        crate::println!("virtio-gpu: scanout now {}x{}", w, h);
        self.flush(None)
    }

    /// Copy the rectangle to the host and redraw it.  `None`: the whole screen.
    pub fn flush(&self, rect: Option<(u32, u32, u32, u32)>) -> Result<(), Errno> {
        let mut g = self.inner.lock();
        let m = *self.mode.lock();
        let (x, y, w, h) = match rect {
            Some((x, y, w, h)) if x < m.width && y < m.height => (x, y, w.min(m.width - x), h.min(m.height - y)),
            Some(_) => return Err(EINVAL),
            None => (0, 0, m.width, m.height),
        };
        if w == 0 || h == 0 {
            return Ok(());
        }
        let mut b = [0u8; 32];
        put32(&mut b, 0, x);
        put32(&mut b, 4, y);
        put32(&mut b, 8, w);
        put32(&mut b, 12, h);
        b[16..24].copy_from_slice(&((y as u64 * m.stride as u64) + x as u64 * 4).to_le_bytes());
        put32(&mut b, 24, m.res_id);
        // TRANSFER_TO_HOST_2D and RESOURCE_FLUSH go out as two chains behind ONE notify and ONE wait (the device handles them in order):
        // one host round trip per frame instead of two.  Requests at 0 and 128, responses at 2048 and 2048 + 64 of the command page.
        let mut f = [0u8; 24 + 24];
        put32(&mut f, 0, CMD_RESOURCE_FLUSH);
        f[24..40].copy_from_slice(&b[..16]);
        put32(&mut f, 40, m.res_id);
        let mut tr = [0u8; 24 + 32];
        put32(&mut tr, 0, CMD_TRANSFER_TO_HOST_2D);
        tr[24..56].copy_from_slice(&b[..32]);
        let i = &mut *g;
        unsafe {
            core::ptr::copy_nonoverlapping(tr.as_ptr(), i.cmd as *mut u8, tr.len());
            core::ptr::copy_nonoverlapping(f.as_ptr(), (i.cmd + 128) as *mut u8, f.len());
            core::ptr::write_bytes((i.cmd + 2048) as *mut u8, 0, 128);
        }
        i.q.set_desc(0, i.cmd_pa, tr.len() as u32, false, Some(1));
        i.q.set_desc(1, i.cmd_pa + 2048, 24, true, None);
        i.q.set_desc(2, i.cmd_pa + 128, f.len() as u32, false, Some(3));
        i.q.set_desc(3, i.cmd_pa + 2048 + 64, 24, true, None);
        i.q.push(0);
        i.q.push(2);
        i.q.kick(&i.t);
        i.q.wait_n(2)?;
        for off in [2048u64, 2048 + 64] {
            let r = u32::from_le_bytes(unsafe { core::slice::from_raw_parts((i.cmd + off) as *const u8, 4) }.try_into().unwrap());
            if r != RESP_OK_NODATA {
                crate::println!("virtio-gpu: flush command failed: response {:#x}", r);
                return Err(EIO);
            }
        }
        Ok(())
    }
}

/// Bring up the first virtio-gpu.  Returns true when `/dev/fb0` exists.
pub fn probe() -> bool {
    for t in virtio::probe_mmio() {
        if t.device_id != DEV_GPU {
            continue;
        }
        match setup(t) {
            Ok(g) => {
                let m = g.mode();
                crate::println!("virtio-gpu: {}x{} B8G8R8X8, framebuffer {} KiB at {:#x} ({}, /dev/fb0)", m.width, m.height, m.fb_pages * 4, m.fb_pa,
                    if g.has_3d() { "2D scanout + virgl 3D" } else { "2D" });
                *GPU.lock() = Some(Arc::new(g));
                return true;
            }
            Err(e) => crate::println!("virtio-gpu: init failed: errno {}", e.0),
        }
    }
    false
}

fn setup(t: Transport) -> Result<Gpu, Errno> {
    // VIRGL (bit 0) and CONTEXT_INIT (bit 4) are taken when offered; a plain virtio-gpu offers neither and stays the 2D driver.
    let feat = virtio::init_device(&t, F_VIRGL | F_CONTEXT_INIT)?;
    let q = VQueue::new(&t, 0, 64)?;
    virtio::driver_ok(&t);
    let cmd_pa = phys::alloc_frame().ok_or(ENOMEM)?;
    let mut inner = Inner { t, q, virgl: feat & F_VIRGL != 0, ctx_init: feat & F_CONTEXT_INIT != 0, caps: alloc::vec::Vec::new(), fence: 0, cmd: paging::phys_to_virt(cmd_pa), cmd_pa };
    // Display size from scanout 0 (QEMU: xres/yres properties, default 1280x800).
    let mut req = [0u8; 24];
    put32(&mut req, 0, CMD_GET_DISPLAY_INFO);
    if inner.cmd(&req, 24 + 16 * 24)? != RESP_OK_DISPLAY_INFO {
        return Err(EIO);
    }
    let resp = unsafe { core::slice::from_raw_parts((inner.cmd + 2048 + 24) as *const u8, 24) };
    let rd = |o: usize| u32::from_le_bytes(resp[o..o + 4].try_into().unwrap());
    let (mut w, mut h) = (rd(8), rd(12));
    crate::println!("virtio-gpu: scanout 0 reports {}x{} enabled={} (version {})", w, h, rd(16), inner.t.version);
    if rd(16) == 0 || w == 0 || h == 0 {
        (w, h) = (1024, 768);
        crate::println!("virtio-gpu: scanout 0 not enabled/empty, using 1024x768");
    }
    let (w, h) = (w.min(3840), h.min(2160)); // 3840x2160 = 32 MiB of contiguous frames
    let stride = w * 4;
    let pages = ((stride as usize * h as usize) + 4095) / 4096;
    let fb_pa = phys::alloc_contiguous(pages).ok_or(ENOMEM)?;
    for i in 0..pages {
        phys::hold(fb_pa + i as u64 * 4096);
    }
    let mut b = [0u8; 16];
    put32(&mut b, 0, RES_ID);
    put32(&mut b, 4, FORMAT_B8G8R8X8);
    put32(&mut b, 8, w);
    put32(&mut b, 12, h);
    inner.simple(CMD_RESOURCE_CREATE_2D, &b)?;
    let mut a = [0u8; 8 + 16];
    put32(&mut a, 0, RES_ID);
    put32(&mut a, 4, 1);
    a[8..16].copy_from_slice(&fb_pa.to_le_bytes());
    put32(&mut a, 16, (pages * 4096) as u32);
    inner.simple(CMD_RESOURCE_ATTACH_BACKING, &a)?;
    let mut s = [0u8; 24];
    put32(&mut s, 8, w);
    put32(&mut s, 12, h);
    put32(&mut s, 16, 0); // scanout 0
    put32(&mut s, 20, RES_ID);
    inner.simple(CMD_SET_SCANOUT, &s)?;
    if inner.virgl {
        inner.read_capsets();
    }
    let g = Gpu { inner: Spinlock::new(inner), mode: Spinlock::new(Mode { width: w, height: h, stride, fb_pa, fb_pages: pages, res_id: RES_ID }) };
    g.flush(None)?;
    Ok(g)
}

// ---------------------------------------------------------------------------------------------------------------
// 3D (virgl).  Everything is synchronous like the 2D path: the submitting CPU polls the used ring (5 s limit).
// ---------------------------------------------------------------------------------------------------------------

/// Parameters of RESOURCE_CREATE_3D (virgl/gallium numbering: target PIPE_*, format VIRGL_FORMAT_*, bind VIRGL_BIND_*).
#[derive(Clone, Copy, Default, Debug)]
pub struct Create3d {
    pub target: u32,
    pub format: u32,
    pub bind: u32,
    pub width: u32,
    pub height: u32,
    pub depth: u32,
    pub array_size: u32,
    pub last_level: u32,
    pub nr_samples: u32,
    pub flags: u32,
}

/// A box of a 3D transfer.
#[derive(Clone, Copy, Default, Debug)]
pub struct XferBox {
    pub x: u32,
    pub y: u32,
    pub z: u32,
    pub w: u32,
    pub h: u32,
    pub d: u32,
}

fn hdr(ty: u32, flags: u32, fence: u64, ctx: u32) -> [u8; 24] {
    let mut h = [0u8; 24];
    put32(&mut h, 0, ty);
    put32(&mut h, 4, flags);
    h[8..16].copy_from_slice(&fence.to_le_bytes());
    put32(&mut h, 16, ctx);
    h
}

impl Inner {
    /// Send a request made of `parts` (concatenated) and return the `resp_len` response bytes.  Small commands use the command page, bigger ones
    /// a temporary physically contiguous buffer.  A request that times out leaks its buffer (the device may still own it).
    fn raw(&mut self, parts: &[&[u8]], resp_len: usize) -> Result<alloc::vec::Vec<u8>, Errno> {
        let total: usize = parts.iter().map(|p| p.len()).sum();
        if total > MAX_REQ || resp_len > MAX_REQ {
            return Err(EINVAL);
        }
        let resp_off = (total + 63) & !63;
        let need = resp_off + resp_len;
        let (va, pa, pages) = if need <= 4096 {
            (self.cmd, self.cmd_pa, 0usize)
        } else {
            let pages = need.div_ceil(4096);
            let pa = phys::alloc_contiguous(pages).ok_or(ENOMEM)?;
            (paging::phys_to_virt(pa), pa, pages)
        };
        let mut off = 0;
        for p in parts {
            unsafe { core::ptr::copy_nonoverlapping(p.as_ptr(), (va + off as u64) as *mut u8, p.len()) };
            off += p.len();
        }
        unsafe { core::ptr::write_bytes((va + resp_off as u64) as *mut u8, 0, resp_len) };
        self.q.set_desc(0, pa, total as u32, false, Some(1));
        self.q.set_desc(1, pa + resp_off as u64, resp_len as u32, true, None);
        let r = self.q.submit_wait(&self.t, 0);
        let out = r.map(|_| unsafe { core::slice::from_raw_parts((va + resp_off as u64) as *const u8, resp_len) }.to_vec());
        if pages > 0 && out.is_ok() {
            for i in 0..pages {
                phys::free_frame(pa + i as u64 * 4096);
            }
        }
        out
    }

    /// A command with a plain OK_NODATA answer.
    fn nodata(&mut self, parts: &[&[u8]]) -> Result<(), Errno> {
        let r = self.raw(parts, 24)?;
        let ty = u32::from_le_bytes(r[..4].try_into().unwrap());
        if ty == RESP_OK_NODATA {
            Ok(())
        } else {
            crate::println!("virtio-gpu: 3D command {:#x} failed: response {:#x}", u32::from_le_bytes(parts[0][..4].try_into().unwrap()), ty);
            Err(EIO)
        }
    }

    fn read_capsets(&mut self) {
        let n = (self.t.config_u64(8) >> 32) as u32;
        for i in 0..n.min(16) {
            let mut b = [0u8; 8];
            put32(&mut b, 0, i);
            let Ok(r) = self.raw(&[&hdr(CMD_GET_CAPSET_INFO, 0, 0, 0), &b], 24 + 16) else { continue };
            if u32::from_le_bytes(r[..4].try_into().unwrap()) != RESP_OK_CAPSET_INFO {
                continue;
            }
            let rd = |o: usize| u32::from_le_bytes(r[24 + o..28 + o].try_into().unwrap());
            self.caps.push((rd(0), rd(4), rd(8)));
        }
        crate::println!("virtio-gpu: virgl offered, capsets (id, max version, max size) {:?}", self.caps);
    }
}

impl Gpu {
    /// Did the device offer VIRGL (and was it accepted)?
    pub fn has_3d(&self) -> bool {
        self.inner.lock().virgl
    }

    pub fn has_context_init(&self) -> bool {
        self.inner.lock().ctx_init
    }

    /// Index of the virtio-mmio slot the device sits in (the DRM layer derives its sysfs name from it).
    pub fn slot(&self) -> u32 {
        self.inner.lock().t.index
    }

    /// The capability sets: (id, max version, max size).
    pub fn capsets(&self) -> alloc::vec::Vec<(u32, u32, u32)> {
        self.inner.lock().caps.clone()
    }

    /// The capability set `id` at `version` (at most the size the device reports).
    pub fn get_capset(&self, id: u32, version: u32) -> Result<alloc::vec::Vec<u8>, Errno> {
        let mut g = self.inner.lock();
        let size = g.caps.iter().find(|c| c.0 == id).ok_or(EINVAL)?.2 as usize;
        let mut b = [0u8; 8];
        put32(&mut b, 0, id);
        put32(&mut b, 4, version);
        let r = g.raw(&[&hdr(CMD_GET_CAPSET, 0, 0, 0), &b], 24 + size)?;
        if u32::from_le_bytes(r[..4].try_into().unwrap()) != RESP_OK_CAPSET {
            return Err(EINVAL);
        }
        Ok(r[24..].to_vec())
    }

    fn need3d(g: &Inner) -> Result<(), Errno> {
        if g.virgl { Ok(()) } else { Err(ENODEV) }
    }

    /// Create rendering context `ctx` (ids are chosen by the caller, from 1).  `capset`: with CONTEXT_INIT the capability set the context speaks (0 = default).
    pub fn ctx_create(&self, ctx: u32, capset: u32, name: &str) -> Result<(), Errno> {
        let mut g = self.inner.lock();
        Self::need3d(&g)?;
        let mut b = [0u8; 8 + 64];
        let n = name.len().min(63);
        put32(&mut b, 0, n as u32);
        put32(&mut b, 4, capset & 0xff);
        b[8..8 + n].copy_from_slice(&name.as_bytes()[..n]);
        g.nodata(&[&hdr(CMD_CTX_CREATE, 0, 0, ctx), &b])
    }

    pub fn ctx_destroy(&self, ctx: u32) -> Result<(), Errno> {
        let mut g = self.inner.lock();
        Self::need3d(&g)?;
        g.nodata(&[&hdr(CMD_CTX_DESTROY, 0, 0, ctx)])
    }

    pub fn ctx_attach(&self, ctx: u32, res: u32) -> Result<(), Errno> {
        let mut g = self.inner.lock();
        Self::need3d(&g)?;
        let mut b = [0u8; 8];
        put32(&mut b, 0, res);
        g.nodata(&[&hdr(CMD_CTX_ATTACH_RESOURCE, 0, 0, ctx), &b])
    }

    pub fn ctx_detach(&self, ctx: u32, res: u32) -> Result<(), Errno> {
        let mut g = self.inner.lock();
        Self::need3d(&g)?;
        let mut b = [0u8; 8];
        put32(&mut b, 0, res);
        g.nodata(&[&hdr(CMD_CTX_DETACH_RESOURCE, 0, 0, ctx), &b])
    }

    pub fn res_create_3d(&self, ctx: u32, id: u32, c: &Create3d) -> Result<(), Errno> {
        let mut g = self.inner.lock();
        Self::need3d(&g)?;
        let mut b = [0u8; 48];
        for (i, v) in [id, c.target, c.format, c.bind, c.width, c.height, c.depth, c.array_size, c.last_level, c.nr_samples, c.flags, 0].into_iter().enumerate() {
            put32(&mut b, i * 4, v);
        }
        g.nodata(&[&hdr(CMD_RESOURCE_CREATE_3D, 0, 0, ctx), &b])
    }

    /// Give resource `id` guest memory: `(physical address, length)` runs (scatter-gather).
    pub fn attach_backing(&self, id: u32, runs: &[(u64, u32)]) -> Result<(), Errno> {
        let mut g = self.inner.lock();
        let mut b = alloc::vec![0u8; 8 + 16 * runs.len()];
        put32(&mut b, 0, id);
        put32(&mut b, 4, runs.len() as u32);
        for (i, (pa, len)) in runs.iter().enumerate() {
            b[8 + 16 * i..16 + 16 * i].copy_from_slice(&pa.to_le_bytes());
            put32(&mut b, 16 + 16 * i, *len);
        }
        g.nodata(&[&hdr(CMD_RESOURCE_ATTACH_BACKING, 0, 0, 0), &b])
    }

    pub fn detach_backing(&self, id: u32) -> Result<(), Errno> {
        let mut g = self.inner.lock();
        let mut b = [0u8; 8];
        put32(&mut b, 0, id);
        g.nodata(&[&hdr(CMD_RESOURCE_DETACH_BACKING, 0, 0, 0), &b])
    }

    pub fn res_unref(&self, id: u32) -> Result<(), Errno> {
        let mut g = self.inner.lock();
        let mut b = [0u8; 8];
        put32(&mut b, 0, id);
        g.nodata(&[&hdr(CMD_RESOURCE_UNREF, 0, 0, 0), &b])
    }

    /// TRANSFER_TO_HOST_3D (`to_host`) or TRANSFER_FROM_HOST_3D: the box of the resource against guest memory at `offset` (bytes into the backing).
    pub fn transfer(&self, ctx: u32, res: u32, to_host: bool, bx: &XferBox, offset: u64, level: u32, stride: u32, layer_stride: u32) -> Result<(), Errno> {
        let mut g = self.inner.lock();
        Self::need3d(&g)?;
        let mut b = [0u8; 48];
        for (i, v) in [bx.x, bx.y, bx.z, bx.w, bx.h, bx.d].into_iter().enumerate() {
            put32(&mut b, i * 4, v);
        }
        b[24..32].copy_from_slice(&offset.to_le_bytes());
        put32(&mut b, 32, res);
        put32(&mut b, 36, level);
        put32(&mut b, 40, stride);
        put32(&mut b, 44, layer_stride);
        g.nodata(&[&hdr(if to_host { CMD_TRANSFER_TO_HOST_3D } else { CMD_TRANSFER_FROM_HOST_3D }, 0, 0, ctx), &b])
    }

    /// SUBMIT_3D with a fence; returns once the device has completed the work (the fenced answer comes after the host finished) and the fence id.
    pub fn submit_3d(&self, ctx: u32, stream: &[u8]) -> Result<u64, Errno> {
        let mut g = self.inner.lock();
        Self::need3d(&g)?;
        if stream.is_empty() || stream.len() % 4 != 0 {
            return Err(EINVAL);
        }
        g.fence += 1;
        let f = g.fence;
        let mut b = [0u8; 8];
        put32(&mut b, 0, stream.len() as u32);
        g.nodata(&[&hdr(CMD_SUBMIT_3D, FLAG_FENCE, f, ctx), &b, stream])?;
        Ok(f)
    }
}
