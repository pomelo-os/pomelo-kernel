// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! virtio-gpu (virtio 1.x section 5.7): the display of a QEMU guest
//! (`-device virtio-gpu-pci`, or `virtio-vga` whose legacy VGA window is
//! simply left alone), and, when the device offers `VIRGL` / `RESOURCE_BLOB`
//! (`-device virtio-gpu-gl-pci`), the 3D command interface for Mesa's virgl
//! and venus (docs/GPU3D.md): contexts, 3D resources, blobs, `SUBMIT_3D` with
//! fences.  The user-space ABI is in `drm/virtgpu.rs`.
//!
//! User-space buffers are ordinary DMA memory ([`drm::Gem`]).  The first time
//! a buffer is shown a host resource is created for it with the buffer as its
//! single backing entry; showing it is then `SET_SCANOUT`, `TRANSFER_TO_HOST_2D`
//! and `RESOURCE_FLUSH`.  The hardware cursor goes through the cursor queue.
//!
//! Display and resource commands are synchronous (polled with a time-out).
//! `SUBMIT_3D` is asynchronous: it carries a fence id, the request memory
//! stays allocated until the device returns the descriptor chain (the response
//! of a fenced command is only sent once the host work is done), and the
//! [`Fence`] signals then.  Completions are collected by whoever looks at the
//! used ring next (any command, `Gpu3d::reap`, the timer tick); an MSI-X vector
//! wakes sleepers.  A device that does not answer is reset and the driver goes
//! dead: the kernel must never hang on a broken GPU.

use super::drm::modes::{self, Mode};
use super::drm::sync::Fence;
use super::drm::virtgpu::{BlobArgs, Create3d, Gpu3d, XferBox};
use super::drm::{self, ConnectorInfo, Cursor, Driver, Gem, Info, Rect, Scanout};
use super::drm::{FOURCC_ABGR8888, FOURCC_ARGB8888, FOURCC_XBGR8888, FOURCC_XRGB8888};
use super::pci;
use super::virtio::{self, Buf, Dma, VirtioDevice};
use crate::errno::*;
use crate::mm::vm::DevCache;
use crate::sync::Spinlock;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

const F_VIRGL: u64 = 1 << 0;
const F_EDID: u64 = 1 << 1;
const F_RESOURCE_UUID: u64 = 1 << 2;
const F_RESOURCE_BLOB: u64 = 1 << 3;
const F_CONTEXT_INIT: u64 = 1 << 4;
/// `VIRTIO_GPU_SHM_ID_HOST_VISIBLE`.
const SHM_HOST_VISIBLE: u8 = 1;

const CONTROL_QUEUE: u16 = 0;
const CURSOR_QUEUE: u16 = 1;

const CMD_GET_DISPLAY_INFO: u32 = 0x0100;
const CMD_RESOURCE_CREATE_2D: u32 = 0x0101;
const CMD_RESOURCE_UNREF: u32 = 0x0102;
const CMD_SET_SCANOUT: u32 = 0x0103;
const CMD_SET_SCANOUT_BLOB: u32 = 0x010d;
const CMD_RESOURCE_FLUSH: u32 = 0x0104;
const CMD_TRANSFER_TO_HOST_2D: u32 = 0x0105;
const CMD_RESOURCE_ATTACH_BACKING: u32 = 0x0106;
const CMD_GET_CAPSET_INFO: u32 = 0x0108;
const CMD_GET_CAPSET: u32 = 0x0109;
const CMD_GET_EDID: u32 = 0x010a;
const CMD_RESOURCE_ASSIGN_UUID: u32 = 0x010b;
const CMD_RESOURCE_CREATE_BLOB: u32 = 0x010c;
const CMD_CTX_CREATE: u32 = 0x0200;
const CMD_CTX_DESTROY: u32 = 0x0201;
const CMD_CTX_ATTACH_RESOURCE: u32 = 0x0202;
const CMD_RESOURCE_CREATE_3D: u32 = 0x0204;
const CMD_TRANSFER_TO_HOST_3D: u32 = 0x0205;
const CMD_TRANSFER_FROM_HOST_3D: u32 = 0x0206;
const CMD_SUBMIT_3D: u32 = 0x0207;
const CMD_RESOURCE_MAP_BLOB: u32 = 0x0208;
const CMD_RESOURCE_UNMAP_BLOB: u32 = 0x0209;
const CMD_UPDATE_CURSOR: u32 = 0x0300;
const CMD_MOVE_CURSOR: u32 = 0x0301;
const RESP_OK_NODATA: u32 = 0x1100;
const RESP_OK_DISPLAY_INFO: u32 = 0x1101;
const RESP_OK_CAPSET_INFO: u32 = 0x1102;
const RESP_OK_CAPSET: u32 = 0x1103;
const RESP_OK_EDID: u32 = 0x1104;
const RESP_OK_RESOURCE_UUID: u32 = 0x1105;
const RESP_OK_MAP_INFO: u32 = 0x1106;

const FLAG_FENCE: u32 = 1;
const FLAG_INFO_RING_IDX: u32 = 2;
const BLOB_MEM_GUEST: u32 = 1;
const BLOB_MEM_HOST3D: u32 = 2;
const BLOB_MEM_HOST3D_GUEST: u32 = 3;
const BLOB_FLAG_MAPPABLE: u32 = 1;
const BLOB_FLAGS_ALL: u32 = 7;
const MAX_CTXS: usize = 64;
const MAX_CAPSETS: u32 = 16;
/// Largest `GET_CAPSET` answer taken (must fit the response area of the control buffer).
const MAX_CAPSET_BYTES: usize = 8192;

const FORMAT_B8G8R8A8: u32 = 1;
const FORMAT_B8G8R8X8: u32 = 2;
const FORMAT_R8G8B8A8: u32 = 67;
const FORMAT_R8G8B8X8: u32 = 134;

const HDR: usize = 24;
const MAX_SCANOUTS: usize = 16;
const CMD_TIMEOUT_MS: u64 = 2000;
/// Layout of the control buffer: request at 0, response at RESP.
const RESP: usize = 1024;
const CTRL_PAGES: usize = 4;

/// How a scanout buffer is laid out in memory (for `SET_SCANOUT_BLOB`).
#[derive(Clone, Copy)]
struct Layout {
    width: u32,
    height: u32,
    pitch: u32,
    fourcc: u32,
    offset: u32,
}

impl Layout {
    fn of(s: &Scanout) -> Option<Layout> {
        if s.pitch == 0 || s.pitch % 4 != 0 || (s.offset as u64) >= s.gem.size {
            return None;
        }
        Some(Layout { width: s.pitch / 4, height: ((s.gem.size - s.offset as u64) / s.pitch as u64).min(16384) as u32, pitch: s.pitch, fourcc: s.fourcc, offset: s.offset })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// 2D resource created for scanout / cursor (dumb buffers).
    Dumb,
    /// Created by RESOURCE_CREATE_3D.
    Virgl,
    /// Created by RESOURCE_CREATE_BLOB: `(blob_mem, blob_flags)`.
    Blob(u32, u32),
}

struct Resource {
    id: u32,
    pitch: u32,
    fourcc: u32,
    kind: Kind,
    /// Window in the host-visible shared memory region while the blob is mapped: `(offset, length)`.
    map: Option<(u64, u64)>,
    /// `RESOURCE_ASSIGN_UUID` answer, once asked.
    uuid: Option<[u8; 16]>,
    /// Cache attribute the device gave the mapped blob (`map_info` of the `RESOURCE_MAP_BLOB` answer); `None` until it is mapped.
    cache: Option<DevCache>,
}

/// The rendering context of one open DRM file.
struct Ctx3d {
    id: u32,
    num_rings: u32,
    attached: BTreeSet<u32>,
}

/// A fenced command the device still owns: its memory and the buffers it may use stay alive until it returns.
struct Pending {
    dma: Dma,
    resp_off: usize,
    fence: Arc<Fence>,
    fence_id: u64,
    /// Device timeline (context + ring) and position on it.
    timeline: u64,
    seq: u64,
    bos: Vec<Arc<Gem>>,
    /// `pic::now_ns()` at submit (fence latency statistics).
    t_submit: u64,
}

/// Where the time goes (printed when a DRM file closes; docs/GPU3D.md "Measured"): synchronous commands (the driver spins
/// until the device answers) and the submit-to-completion latency of fenced jobs.
#[derive(Default)]
struct Stats {
    sync_n: u64,
    sync_ns: u64,
    sync_max: u64,
    job_n: u64,
    job_ns: u64,
    job_max: u64,
}

/// What a scanout currently displays.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct Shown {
    res: u32,
    rect: (u32, u32, u32, u32),
}

struct Inner {
    dev: VirtioDevice,
    ctrl: Dma,
    cur: Dma,
    dead: bool,
    next_res: u32,
    resources: BTreeMap<u64, Resource>,
    shown: [Shown; MAX_SCANOUTS],
    cursor_res: [u32; MAX_SCANOUTS],
    // --- 3D ---
    has_virgl: bool,
    has_blob: bool,
    has_ctx_init: bool,
    has_uuid: bool,
    /// `(capset id, max version, max size)` as reported by the device.
    capsets: Vec<(u32, u32, u32)>,
    caps_cache: BTreeMap<(u32, u32), Vec<u8>>,
    pending: BTreeMap<u16, Pending>,
    /// Buffers released by completed jobs; dropped by the caller once the lock is gone (their drop takes it).
    zombies: Vec<Arc<Gem>>,
    next_fence: u64,
    /// Last position handed out on each device timeline (see `timeline_id`).
    timelines: BTreeMap<u64, u64>,
    next_ctx: u32,
    ctxs: BTreeMap<u64, Ctx3d>,
    /// Host-visible shared memory: `(physical base, length)` and the ranges handed out `(offset, length)`.
    shm: Option<(u64, u64)>,
    shm_used: Vec<(u64, u64)>,
    stats: Stats,
}

struct VirtioGpu {
    pci: pci::Device,
    scanouts: usize,
    has_edid: bool,
    /// Negotiated VIRGL or RESOURCE_BLOB: the 3D interface is offered.
    mode3d: bool,
    inner: Spinlock<Inner>,
}

/// Device timeline of jobs of context `ctx` on `ring` (`None`: the context's ring-less timeline).  Ring numbers are below 64.
fn timeline_id(ctx: u32, ring: Option<u32>) -> u64 {
    (ctx as u64) << 8 | ring.map_or(0, |r| r as u64 + 1)
}

fn le32(b: &mut Vec<u8>, v: u32) {
    b.extend_from_slice(&v.to_le_bytes());
}

/// The `virtio_gpu_mem_entry` list of a buffer (address u64, length u32, padding u32 per run) and the number of entries.
fn mem_entries(gem: &Gem) -> (u32, Vec<u8>) {
    let segs = gem.segments();
    let mut e = Vec::with_capacity(segs.len() * 16);
    for (pa, len) in &segs {
        e.extend_from_slice(&pa.to_le_bytes());
        le32(&mut e, *len as u32);
        le32(&mut e, 0);
    }
    (segs.len() as u32, e)
}

/// The page-table cache attribute for a `map_info` value of `RESOURCE_MAP_BLOB` (`VIRTIO_GPU_MAP_CACHE_*`).
pub fn map_cache(map_info: u32) -> Option<DevCache> {
    Some(match map_info & 0xf {
        2 => DevCache::Uncached,
        3 => DevCache::WriteCombine,
        _ => DevCache::Cached,
    })
}

fn header(typ: u32) -> Vec<u8> {
    let mut b = Vec::with_capacity(64);
    le32(&mut b, typ);
    b.resize(HDR, 0);
    b
}

/// A header carrying a context id (`virtio_gpu_ctrl_hdr`: type, flags, fence_id, ctx_id, ring_idx).
fn header_ctx(typ: u32, ctx: u32) -> Vec<u8> {
    let mut b = header(typ);
    b[16..20].copy_from_slice(&ctx.to_le_bytes());
    b
}

fn rect(b: &mut Vec<u8>, r: (u32, u32, u32, u32)) {
    for v in [r.0, r.1, r.2, r.3] {
        le32(b, v);
    }
}

fn virtio_format(fourcc: u32) -> Option<u32> {
    match fourcc {
        FOURCC_XRGB8888 => Some(FORMAT_B8G8R8X8),
        FOURCC_ARGB8888 => Some(FORMAT_B8G8R8A8),
        FOURCC_XBGR8888 => Some(FORMAT_R8G8B8X8),
        FOURCC_ABGR8888 => Some(FORMAT_R8G8B8A8),
        _ => None,
    }
}

impl Inner {
    /// Run one control command; returns the response bytes (header included).
    fn command(&mut self, req: &[u8], resp_len: usize, expect: u32) -> Result<Vec<u8>, Errno> {
        if self.dead {
            return Err(EIO);
        }
        debug_assert!(resp_len <= CTRL_PAGES * 4096 - RESP);
        // A request that does not fit the control buffer (RESOURCE_ATTACH_BACKING of a fragmented buffer: 16 bytes per run) gets a
        // buffer of its own for this one command.  It is freed after the device answered; if the device stops answering the
        // device is reset first and the memory is leaked (as for jobs).
        let mut big: Option<Dma> = None;
        let resp_off = if req.len() > RESP {
            let off = (req.len() + 7) & !7;
            let d = Dma::alloc((off + resp_len).div_ceil(4096))?;
            d.write(0, req);
            d.write(off, &alloc::vec![0u8; resp_len.min(HDR)]);
            big = Some(d);
            off
        } else {
            self.ctrl.write(0, req);
            self.ctrl.write(RESP, &alloc::vec![0u8; resp_len.min(HDR)]);
            RESP
        };
        let base = big.as_ref().map_or_else(|| self.ctrl.phys(), |d| d.phys());
        let bufs = [Buf::readable(base, req.len() as u32), Buf::writable(base + resp_off as u64, resp_len as u32)];
        let t0 = crate::arch::pic::now_ns();
        let mut deadline = super::Deadline::after_ms(CMD_TIMEOUT_MS);
        let token = loop {
            let q = self.dev.queue(CONTROL_QUEUE).ok_or(EIO)?;
            match q.submit(&bufs) {
                Ok(t) => break t,
                // Queue full of fenced jobs: let some complete.
                Err(e) if e == EAGAIN && !deadline.expired() => self.reap(),
                Err(_) => {
                    self.kill();
                    if let Some(d) = big.take() {
                        d.leak();
                    }
                    return Err(EIO);
                }
            }
        };
        if let Some(q) = self.dev.queue(CONTROL_QUEUE) {
            q.notify();
        }
        loop {
            let Some(q) = self.dev.queue(CONTROL_QUEUE) else {
                if let Some(d) = big.take() {
                    d.leak();
                }
                return Err(EIO);
            };
            match q.poll_used() {
                Ok(Some(u)) if u.token == token => break,
                Ok(Some(u)) => self.complete(u.token),
                Ok(None) => {
                    if deadline.expired() {
                        self.kill();
                        if let Some(d) = big.take() {
                            d.leak();
                        }
                        return Err(ETIMEDOUT);
                    }
                    crate::mm::tlb::poll();
                    core::hint::spin_loop();
                }
                Err(_) => {
                    self.kill();
                    if let Some(d) = big.take() {
                        d.leak();
                    }
                    return Err(EIO);
                }
            }
        }
        let dt = crate::arch::pic::now_ns().saturating_sub(t0);
        self.stats.sync_n += 1;
        self.stats.sync_ns += dt;
        self.stats.sync_max = self.stats.sync_max.max(dt);
        let mut resp = alloc::vec![0u8; resp_len];
        match &big {
            Some(d) => d.read(resp_off, &mut resp),
            None => self.ctrl.read(RESP, &mut resp),
        }
        let typ = u32::from_le_bytes(resp[..4].try_into().unwrap());
        if typ != expect {
            return Err(EINVAL);
        }
        Ok(resp)
    }

    fn nodata(&mut self, req: &[u8]) -> Result<(), Errno> {
        self.command(req, HDR, RESP_OK_NODATA).map(|_| ())
    }

    /// The device stopped answering: stop it so that it cannot touch memory any more.
    fn kill(&mut self) {
        self.dead = true;
        let quiet = self.dev.reset();
        // Jobs in flight will never complete: release their waiters.  Their memory is only
        // freed when the device is known to have stopped.
        for (_, p) in core::mem::take(&mut self.pending) {
            p.fence.signal();
            self.zombies.extend(p.bos);
            if !quiet {
                p.dma.leak();
            }
        }
    }

    /// A fenced job came back (or a stale token: ignored).
    fn complete(&mut self, token: u16) {
        let Some(p) = self.pending.remove(&token) else { return };
        let typ = p.dma.read32(p.resp_off);
        if typ != RESP_OK_NODATA {
            println!("virtio-gpu: job (fence {}) failed with {:#x}", p.fence_id, typ);
        }
        let dt = crate::arch::pic::now_ns().saturating_sub(p.t_submit);
        self.stats.job_n += 1;
        self.stats.job_ns += dt;
        self.stats.job_max = self.stats.job_max.max(dt);
        p.fence.signal();
        // Jobs of one timeline complete in order: an earlier job's fence must not stay pending behind this one (its own
        // answer, which gives its memory back, is still awaited).
        for q in self.pending.values() {
            if q.timeline == p.timeline && q.seq < p.seq {
                q.fence.signal();
            }
        }
        self.zombies.extend(p.bos);
    }

    /// Collect everything the device has finished.
    fn reap(&mut self) {
        loop {
            if self.dead {
                return;
            }
            let Some(q) = self.dev.queue(CONTROL_QUEUE) else { return };
            match q.poll_used() {
                Ok(Some(u)) => self.complete(u.token),
                Ok(None) => return,
                Err(_) => {
                    self.kill();
                    return;
                }
            }
        }
    }

    fn cursor_cmd(&mut self, req: &[u8]) -> Result<(), Errno> {
        if self.dead {
            return Err(EIO);
        }
        self.cur.write(0, req);
        let addr = self.cur.phys();
        let q = self.dev.queue(CURSOR_QUEUE).ok_or(EIO)?;
        if q.submit_sync(&[Buf::readable(addr, req.len() as u32)], CMD_TIMEOUT_MS).is_err() {
            self.kill();
            return Err(EIO);
        }
        Ok(())
    }

    /// The host resource for `gem` as seen through `pitch`/`fourcc` (created on first use).
    fn resource(&mut self, gem: &Gem, pitch: u32, fourcc: u32) -> Result<u32, Errno> {
        if let Some(r) = self.resources.get(&gem.id) {
            // A 3D resource is shown as it is (the host knows its layout).
            if r.kind != Kind::Dumb || (r.pitch == pitch && r.fourcc == fourcc) {
                return Ok(r.id);
            }
            // Same memory seen differently: start over.
            let old = r.id;
            self.destroy(gem.id, old);
        }
        let fmt = virtio_format(fourcc).ok_or(EINVAL)?;
        if pitch == 0 || pitch % 4 != 0 {
            return Err(EINVAL);
        }
        let width = pitch / 4;
        let height = (gem.size / pitch as u64).min(16384) as u32;
        if height == 0 {
            return Err(EINVAL);
        }
        let id = self.next_res;
        self.next_res = id.checked_add(1).ok_or(ENOSPC)?;
        let mut r = header(CMD_RESOURCE_CREATE_2D);
        for v in [id, fmt, width, height] {
            le32(&mut r, v);
        }
        self.nodata(&r)?;
        let mut a = header(CMD_RESOURCE_ATTACH_BACKING);
        le32(&mut a, id);
        let (n, ents) = mem_entries(gem);
        le32(&mut a, n);
        a.extend_from_slice(&ents);
        if let Err(e) = self.nodata(&a) {
            let mut u = header(CMD_RESOURCE_UNREF);
            le32(&mut u, id);
            le32(&mut u, 0);
            let _ = self.nodata(&u);
            return Err(e);
        }
        self.resources.insert(gem.id, Resource { id, pitch, fourcc, kind: Kind::Dumb, map: None, uuid: None, cache: None });
        gem.priv_id.store(id, core::sync::atomic::Ordering::Relaxed);
        Ok(id)
    }

    fn destroy(&mut self, gem_id: u64, res: u32) {
        if let Some(r) = self.resources.remove(&gem_id) {
            if let Some((off, len)) = r.map {
                let mut m = header(CMD_RESOURCE_UNMAP_BLOB);
                le32(&mut m, res);
                le32(&mut m, 0);
                let _ = self.nodata(&m);
                self.shm_used.retain(|&(o, l)| !(o == off && l == len));
            }
            for c in self.ctxs.values_mut() {
                c.attached.remove(&res);
            }
        }
        for s in self.shown.iter_mut().filter(|s| s.res == res) {
            *s = Shown::default();
        }
        let mut u = header(CMD_RESOURCE_UNREF);
        le32(&mut u, res);
        le32(&mut u, 0);
        let _ = self.nodata(&u);
    }

    fn transfer_flush(&mut self, res: u32, r: (u32, u32, u32, u32), offset: u64) -> Result<(), Errno> {
        // 3D resources live on the host: flushing is enough.
        if !self.resources.values().any(|x| x.id == res && x.kind != Kind::Dumb) {
            let mut t = header(CMD_TRANSFER_TO_HOST_2D);
            rect(&mut t, r);
            t.extend_from_slice(&offset.to_le_bytes());
            le32(&mut t, res);
            le32(&mut t, 0);
            self.nodata(&t)?;
        }
        let mut f = header(CMD_RESOURCE_FLUSH);
        rect(&mut f, r);
        le32(&mut f, res);
        le32(&mut f, 0);
        self.nodata(&f)
    }

    /// A guest-memory blob resource (created with `CREATE_BLOB`, `blob_mem` GUEST) has no 2D image: it is put on a scanout with
    /// `SET_SCANOUT_BLOB`, which carries the layout (`pitch`, `fourcc`, `offset`, image size) that `SET_SCANOUT` leaves to the resource.
    fn is_guest_blob(&self, res: u32) -> bool {
        self.has_blob && self.resources.values().any(|x| x.id == res && matches!(x.kind, Kind::Blob(m, _) if m == BLOB_MEM_GUEST || m == BLOB_MEM_HOST3D_GUEST))
    }

    fn set_scanout_cmd(&mut self, out: usize, res: u32, r: (u32, u32, u32, u32), lay: Option<Layout>) -> Result<(), Errno> {
        let blob = match lay {
            Some(l) if res != 0 && self.is_guest_blob(res) => Some(l),
            _ => None,
        };
        let mut s = header(if blob.is_some() { CMD_SET_SCANOUT_BLOB } else { CMD_SET_SCANOUT });
        rect(&mut s, r);
        le32(&mut s, out as u32);
        le32(&mut s, res);
        if let Some(l) = blob {
            let fmt = virtio_format(l.fourcc).ok_or(EINVAL)?;
            // width, height of the image in the resource, format, padding, strides[4], offsets[4]
            for v in [l.width, l.height, fmt, 0, l.pitch, 0, 0, 0, l.offset, 0, 0, 0] {
                le32(&mut s, v);
            }
        }
        self.nodata(&s)?;
        self.shown[out] = Shown { res, rect: r };
        Ok(())
    }

    /// Display info: `(enabled, width, height)` per scanout.
    fn display_info(&mut self, n: usize) -> Vec<(bool, u32, u32)> {
        let req = header(CMD_GET_DISPLAY_INFO);
        let Ok(resp) = self.command(&req, HDR + 16 * 24, RESP_OK_DISPLAY_INFO) else { return alloc::vec![(false, 0, 0); n] };
        (0..n)
            .map(|i| {
                let at = HDR + i * 24;
                let g = |o: usize| u32::from_le_bytes(resp[at + o..at + o + 4].try_into().unwrap());
                (g(16) != 0, g(8), g(12))
            })
            .collect()
    }
}


// ---------------------------------------------------------------------------
// 3D.
// ---------------------------------------------------------------------------

impl Inner {
    /// Ask the device for its capability sets.
    fn query_capsets(&mut self, n: u32) {
        for i in 0..n.min(MAX_CAPSETS) {
            let mut r = header(CMD_GET_CAPSET_INFO);
            le32(&mut r, i);
            le32(&mut r, 0);
            let Ok(resp) = self.command(&r, HDR + 16, RESP_OK_CAPSET_INFO) else { continue };
            let g = |o: usize| u32::from_le_bytes(resp[HDR + o..HDR + o + 4].try_into().unwrap());
            let (id, ver, size) = (g(0), g(4), g(8));
            if size as usize <= MAX_CAPSET_BYTES {
                self.capsets.push((id, ver, size));
            }
        }
    }

    fn ctx_create(&mut self, file: u64, capset: u32, num_rings: u32) -> Result<u32, Errno> {
        if self.ctxs.contains_key(&file) {
            return Err(EEXIST);
        }
        if self.ctxs.len() >= MAX_CTXS {
            return Err(ENOSPC);
        }
        let id = self.next_ctx;
        self.next_ctx = id.checked_add(1).ok_or(ENOSPC)?;
        let name = b"pomelo";
        let mut r = header_ctx(CMD_CTX_CREATE, id);
        le32(&mut r, name.len() as u32);
        // `context_init`: the capset id in the low byte, only meaningful with F_CONTEXT_INIT.
        le32(&mut r, if self.has_ctx_init { capset & 0xff } else { 0 });
        let mut dbg = [0u8; 64];
        dbg[..name.len()].copy_from_slice(name);
        r.extend_from_slice(&dbg);
        self.nodata(&r)?;
        self.ctxs.insert(file, Ctx3d { id, num_rings, attached: BTreeSet::new() });
        Ok(id)
    }

    /// The context of `file`, created with the default capset on first use.
    fn ensure_ctx(&mut self, file: u64) -> Result<u32, Errno> {
        if let Some(c) = self.ctxs.get(&file) {
            return Ok(c.id);
        }
        self.ctx_create(file, 0, 0)
    }

    fn ctx_destroy(&mut self, file: u64) {
        if let Some(c) = self.ctxs.remove(&file) {
            let id = c.id as u64;
            self.timelines.retain(|&t, _| t >> 8 != id);
            let _ = self.nodata(&header_ctx(CMD_CTX_DESTROY, c.id));
        }
    }

    /// Make `res` known to the context of `file` (once).
    fn attach(&mut self, file: u64, res: u32) -> Result<u32, Errno> {
        let ctx = self.ensure_ctx(file)?;
        if self.ctxs.get(&file).is_some_and(|c| c.attached.contains(&res)) {
            return Ok(ctx);
        }
        let mut r = header_ctx(CMD_CTX_ATTACH_RESOURCE, ctx);
        le32(&mut r, res);
        le32(&mut r, 0);
        self.nodata(&r)?;
        if let Some(c) = self.ctxs.get_mut(&file) {
            c.attached.insert(res);
        }
        Ok(ctx)
    }

    fn attach_backing(&mut self, res: u32, gem: &Gem) -> Result<(), Errno> {
        let mut a = header(CMD_RESOURCE_ATTACH_BACKING);
        le32(&mut a, res);
        let (n, ents) = mem_entries(gem);
        le32(&mut a, n);
        a.extend_from_slice(&ents);
        self.nodata(&a)
    }

    fn unref(&mut self, res: u32) {
        let mut u = header(CMD_RESOURCE_UNREF);
        le32(&mut u, res);
        le32(&mut u, 0);
        let _ = self.nodata(&u);
    }

    fn new_res_id(&mut self) -> Result<u32, Errno> {
        let id = self.next_res;
        self.next_res = id.checked_add(1).ok_or(ENOSPC)?;
        Ok(id)
    }

    /// Queue a fenced `SUBMIT_3D`.  The request lives in its own DMA buffer until the device returns it.
    fn submit_3d(&mut self, ctx: u32, ring: Option<u32>, cmds: &[u8], bos: Vec<Arc<Gem>>) -> Result<Arc<Fence>, Errno> {
        if self.dead {
            return Err(EIO);
        }
        if cmds.len() % 4 != 0 {
            return Err(EINVAL);
        }
        // A fenced job's request memory (up to 2 MiB of contiguous DMA each) stays allocated until the host is done: bound the
        // total so that a process cannot pin the machine's memory by queueing jobs the host works through slowly.
        const MAX_PENDING_BYTES: usize = 16 << 20;
        let held = |p: &BTreeMap<u16, Pending>| p.values().map(|x| x.dma.len()).sum::<usize>();
        if held(&self.pending) + cmds.len() > MAX_PENDING_BYTES {
            self.reap();
            if held(&self.pending) + cmds.len() > MAX_PENDING_BYTES {
                return Err(EBUSY);
            }
        }
        let body = 32 + cmds.len();
        let resp_off = body.next_multiple_of(8);
        let dma = Dma::alloc((resp_off + HDR).div_ceil(4096))?;
        let fence_id = self.next_fence;
        self.next_fence += 1;
        let mut h = header_ctx(CMD_SUBMIT_3D, ctx);
        let mut flags = FLAG_FENCE;
        if let Some(r) = ring {
            flags |= FLAG_INFO_RING_IDX;
            h[20] = r as u8;
        }
        h[4..8].copy_from_slice(&flags.to_le_bytes());
        h[8..16].copy_from_slice(&fence_id.to_le_bytes());
        le32(&mut h, cmds.len() as u32);
        le32(&mut h, 0);
        dma.write(0, &h);
        dma.write(32, cmds);
        let bufs = [Buf::readable(dma.phys(), body as u32), Buf::writable(dma.phys() + resp_off as u64, HDR as u32)];
        let mut deadline = super::Deadline::after_ms(CMD_TIMEOUT_MS);
        let token = loop {
            let q = self.dev.queue(CONTROL_QUEUE).ok_or(EIO)?;
            match q.submit(&bufs) {
                Ok(t) => break t,
                Err(e) if e == EAGAIN && !deadline.expired() => self.reap(),
                Err(e) => return Err(if e == EAGAIN { EBUSY } else { EIO }),
            }
        };
        let tl = timeline_id(ctx, ring);
        let seq = self.timelines.entry(tl).or_insert(0);
        *seq += 1;
        let seq = *seq;
        let fence = Fence::on_timeline("virtio_gpu", tl, seq);
        self.pending.insert(token, Pending { dma, resp_off, fence: fence.clone(), fence_id, timeline: tl, seq, bos, t_submit: crate::arch::pic::now_ns() });
        if let Some(q) = self.dev.queue(CONTROL_QUEUE) {
            q.notify();
        }
        Ok(fence)
    }

    /// First-fit range of `len` bytes in the host-visible region.
    fn shm_alloc(&mut self, len: u64) -> Option<u64> {
        let (_, total) = self.shm?;
        let mut used = self.shm_used.clone();
        used.sort();
        let mut at = 0u64;
        for (o, l) in used {
            if o.checked_sub(at)? >= len {
                break;
            }
            at = o + l;
        }
        if at.checked_add(len)? > total {
            return None;
        }
        self.shm_used.push((at, len));
        Some(at)
    }
}

impl VirtioGpu {
    /// Run `f` under the lock; buffers released by finished jobs are dropped after it is gone.
    fn with<R>(&self, f: impl FnOnce(&mut Inner) -> R) -> R {
        let mut g = self.inner.lock();
        let r = f(&mut g);
        let z = core::mem::take(&mut g.zombies);
        drop(g);
        drop(z);
        r
    }
}

impl Gpu3d for VirtioGpu {
    fn param(&self, p: u64) -> Option<u64> {
        let i = self.inner.lock();
        Some(match p {
            1 => i.has_virgl as u64,                                  // 3D_FEATURES
            2 => 1,                                                   // CAPSET_QUERY_FIX
            3 => i.has_blob as u64,                                   // RESOURCE_BLOB
            4 => (i.has_blob && i.shm.is_some()) as u64,              // HOST_VISIBLE
            5 => i.has_uuid as u64,                                   // CROSS_DEVICE (RESOURCE_UUID)
            6 => i.has_ctx_init as u64,                               // CONTEXT_INIT
            7 => i.capsets.iter().filter(|c| c.0 < 32).fold(0, |m, c| m | 1u64 << c.0), // SUPPORTED_CAPSET_IDs
            8 => 1,                                                   // EXPLICIT_DEBUG_NAME
            _ => return None,
        })
    }

    fn capset(&self, id: u32, version: u32, _max: usize) -> Result<Vec<u8>, Errno> {
        self.with(|i| {
            let &(_, max_ver, max_size) = i.capsets.iter().find(|c| c.0 == id && c.1 >= version).ok_or(EINVAL)?;
            if let Some(c) = i.caps_cache.get(&(id, version)) {
                return Ok(c.clone());
            }
            let mut r = header(CMD_GET_CAPSET);
            le32(&mut r, id);
            le32(&mut r, version.min(max_ver));
            let resp = i.command(&r, HDR + max_size as usize, RESP_OK_CAPSET)?;
            let data = resp[HDR..].to_vec();
            // The version is user-chosen: bound the cache (a device with a huge max version would otherwise let a process
            // grow it by 8 KiB per distinct value).
            if i.caps_cache.len() < 32 {
                i.caps_cache.insert((id, version), data.clone());
            }
            Ok(data)
        })
    }

    fn ctx_init(&self, file: u64, capset_id: u32, num_rings: u32) -> Result<(), Errno> {
        self.with(|i| {
            if !i.has_ctx_init {
                return Err(EINVAL);
            }
            if !i.capsets.iter().any(|c| c.0 == capset_id) {
                return Err(EINVAL);
            }
            i.ctx_create(file, capset_id, num_rings).map(|_| ())
        })
    }

    fn create_3d(&self, file: u64, gem: &Gem, c: &Create3d) -> Result<u32, Errno> {
        self.with(|i| {
            if !i.has_virgl || gem.host_only {
                return Err(EOPNOTSUPP);
            }
            i.ensure_ctx(file)?;
            let id = i.new_res_id()?;
            let mut r = header(CMD_RESOURCE_CREATE_3D);
            for v in [id, c.target, c.format, c.bind, c.width, c.height, c.depth, c.array_size, c.last_level, c.nr_samples, c.flags, 0] {
                le32(&mut r, v);
            }
            i.nodata(&r)?;
            if let Err(e) = i.attach_backing(id, gem) {
                i.unref(id);
                return Err(e);
            }
            i.resources.insert(gem.id, Resource { id, pitch: 0, fourcc: 0, kind: Kind::Virgl, map: None, uuid: None, cache: None });
            if let Err(e) = i.attach(file, id) {
                i.destroy(gem.id, id);
                return Err(e);
            }
            Ok(id)
        })
    }

    fn create_blob(&self, file: u64, gem: &Gem, b: &BlobArgs) -> Result<u32, Errno> {
        self.with(|i| {
            if !i.has_blob {
                return Err(EOPNOTSUPP);
            }
            if !(BLOB_MEM_GUEST..=BLOB_MEM_HOST3D_GUEST).contains(&b.blob_mem) || b.blob_flags & !BLOB_FLAGS_ALL != 0 {
                return Err(EINVAL);
            }
            if b.blob_flags & BLOB_FLAG_MAPPABLE != 0 && i.shm.is_none() {
                return Err(EINVAL);
            }
            // A device with blob but neither VIRGL nor CONTEXT_INIT has no rendering contexts: a guest-memory blob then belongs to no
            // context (ctx_id 0, as Linux does), and there is nothing to attach it to.
            let ctxless = !i.has_virgl && !i.has_ctx_init && b.blob_mem == BLOB_MEM_GUEST && b.cmd.is_empty();
            let ctx = if ctxless { 0 } else { i.ensure_ctx(file)? };
            if !b.cmd.is_empty() {
                // The host object is created by this stream (venus); nobody waits for it, the next command is ordered after it.
                let _ = i.submit_3d(ctx, None, b.cmd, Vec::new())?;
            }
            let id = i.new_res_id()?;
            let guest = b.blob_mem != BLOB_MEM_HOST3D;
            let (nents, ents) = if guest { mem_entries(gem) } else { (0, Vec::new()) };
            let mut r = header_ctx(CMD_RESOURCE_CREATE_BLOB, ctx);
            for v in [id, b.blob_mem, b.blob_flags, nents] {
                le32(&mut r, v);
            }
            r.extend_from_slice(&b.blob_id.to_le_bytes());
            r.extend_from_slice(&b.size.to_le_bytes());
            r.extend_from_slice(&ents);
            i.nodata(&r)?;
            i.resources.insert(gem.id, Resource { id, pitch: 0, fourcc: 0, kind: Kind::Blob(b.blob_mem, b.blob_flags), map: None, uuid: None, cache: None });
            // Linux attaches every object a context opens, host-created ones included; virglrenderer 1.1 did not know the
            // resource id to the virgl context otherwise ("Illegal resource" on the first draw).
            if !ctxless {
                if let Err(e) = i.attach(file, id) {
                    i.destroy(gem.id, id);
                    return Err(e);
                }
            }
            Ok(id)
        })
    }

    fn transfer(&self, file: u64, gem: &Gem, to_host: bool, bx: &XferBox, level: u32, offset: u64, stride: u32, layer_stride: u32) -> Result<(), Errno> {
        self.with(|i| {
            if gem.host_only || offset >= gem.size {
                return Err(EINVAL);
            }
            let res = i.resources.get(&gem.id).filter(|r| r.kind != Kind::Dumb).map(|r| r.id).ok_or(EINVAL)?;
            let ctx = i.attach(file, res)?;
            let mut r = header_ctx(if to_host { CMD_TRANSFER_TO_HOST_3D } else { CMD_TRANSFER_FROM_HOST_3D }, ctx);
            for v in [bx.x, bx.y, bx.z, bx.w, bx.h, bx.d] {
                le32(&mut r, v);
            }
            r.extend_from_slice(&offset.to_le_bytes());
            for v in [res, level, stride, layer_stride] {
                le32(&mut r, v);
            }
            i.nodata(&r)
        })
    }

    fn submit(&self, file: u64, cmds: &[u8], bos: &[Arc<Gem>], ring: Option<u32>) -> Result<Arc<Fence>, Errno> {
        self.with(|i| {
            if !i.has_virgl && !i.has_blob {
                return Err(EOPNOTSUPP);
            }
            let ctx = i.ensure_ctx(file)?;
            if let Some(r) = ring {
                if r >= i.ctxs.get(&file).map_or(0, |c| c.num_rings) {
                    return Err(EINVAL);
                }
            }
            for b in bos {
                let res = i.resources.get(&b.id).map(|r| r.id).ok_or(EINVAL)?;
                i.attach(file, res)?;
            }
            i.submit_3d(ctx, ring, cmds, bos.to_vec())
        })
    }

    fn timeline(&self, file: u64, ring: Option<u32>) -> Result<u64, Errno> {
        self.with(|i| {
            if !i.has_virgl && !i.has_blob {
                return Err(EOPNOTSUPP);
            }
            let ctx = i.ensure_ctx(file)?;
            Ok(timeline_id(ctx, ring))
        })
    }

    fn assign_uuid(&self, gem: &Gem) -> Result<Option<[u8; 16]>, Errno> {
        self.with(|i| {
            if !i.has_uuid {
                return Ok(None);
            }
            let Some((id, known)) = i.resources.get(&gem.id).map(|r| (r.id, r.uuid)) else { return Ok(None) };
            if known.is_some() {
                return Ok(known);
            }
            let mut r = header(CMD_RESOURCE_ASSIGN_UUID);
            le32(&mut r, id);
            le32(&mut r, 0);
            let resp = i.command(&r, HDR + 16, RESP_OK_RESOURCE_UUID)?;
            let mut u = [0u8; 16];
            u.copy_from_slice(&resp[HDR..HDR + 16]);
            if let Some(res) = i.resources.get_mut(&gem.id) {
                res.uuid = Some(u);
            }
            Ok(Some(u))
        })
    }

    fn map_blob(&self, gem: &Gem) -> Result<(u64, Option<DevCache>), Errno> {
        self.with(|i| {
            let (base, _) = i.shm.ok_or(ENODEV)?;
            let (id, flags, mapped, cache) = match i.resources.get(&gem.id) {
                Some(Resource { id, kind: Kind::Blob(_, f), map, cache, .. }) => (*id, *f, *map, *cache),
                _ => return Err(EINVAL),
            };
            if flags & BLOB_FLAG_MAPPABLE == 0 {
                return Err(EINVAL);
            }
            if let Some((off, _)) = mapped {
                return Ok((base + off, cache));
            }
            let len = gem.size;
            let off = i.shm_alloc(len).ok_or(ENOMEM)?;
            let mut r = header(CMD_RESOURCE_MAP_BLOB);
            le32(&mut r, id);
            le32(&mut r, 0);
            r.extend_from_slice(&off.to_le_bytes());
            let resp = match i.command(&r, HDR + 8, RESP_OK_MAP_INFO) {
                Ok(resp) => resp,
                Err(e) => {
                    i.shm_used.retain(|&(o, _)| o != off);
                    return Err(e);
                }
            };
            // `map_info`: the low four bits are the cache type (spec: 0 none, 1 cached, 2 uncached, 3 write-combining).  A device that
            // says nothing gets write-back, as in Linux's virtio-gpu driver; the access bits (read-only / write-only) are not used.
            let map_info = u32::from_le_bytes(resp[HDR..HDR + 4].try_into().unwrap());
            let cache = map_cache(map_info);
            println!("virtio-gpu: blob resource {} mapped at shared memory offset {:#x}, map_info {:#x} ({:?})", id, off, map_info, cache);
            if let Some(r) = i.resources.get_mut(&gem.id) {
                r.map = Some((off, len));
                r.cache = cache;
            }
            Ok((base + off, cache))
        })
    }

    fn blob_mem(&self, gem: &Gem) -> u32 {
        match self.inner.lock().resources.get(&gem.id) {
            Some(Resource { kind: Kind::Blob(m, _), .. }) => *m,
            _ => 0,
        }
    }

    fn reap(&self) {
        if let Some(mut g) = self.inner.try_lock() {
            g.reap();
            let z = core::mem::take(&mut g.zombies);
            drop(g);
            drop(z);
        }
    }
}

impl VirtioGpu {
    fn rect_of(scan: &Scanout, d: Rect) -> (u32, u32, u32, u32) {
        (scan.src_x + d.x, scan.src_y + d.y, d.w, d.h)
    }
}

impl Driver for VirtioGpu {
    fn info(&self) -> Info {
        Info { name: "virtio_gpu", desc: "virtio GPU", date: "0", version: (0, 1, 1) }
    }

    fn bus_id(&self) -> String {
        alloc::format!("pci:0000:{:02x}:{:02x}.{}", self.pci.bus, self.pci.dev, self.pci.func)
    }

    fn outputs(&self) -> usize {
        self.scanouts
    }

    fn probe(&self, out: usize) -> ConnectorInfo {
        let mut i = self.inner.lock();
        let info = i.display_info(self.scanouts);
        let (en, w, h) = info.get(out).copied().unwrap_or((false, 0, 0));
        // Without an enabled scanout the connector still offers the usual modes.
        let (pw, ph) = if en && w >= 16 && h >= 16 && w <= 4096 && h <= 4096 { (w as u16, h as u16) } else { (1024, 768) };
        let mut edid = None;
        let (mut mm_w, mut mm_h) = (0, 0);
        if self.has_edid {
            let mut req = header(CMD_GET_EDID);
            le32(&mut req, out as u32);
            le32(&mut req, 0);
            if let Ok(resp) = i.command(&req, HDR + 8 + 1024, RESP_OK_EDID) {
                let n = (u32::from_le_bytes(resp[HDR..HDR + 4].try_into().unwrap()) as usize).min(1024);
                if n >= 128 {
                    let e = resp[HDR + 8..HDR + 8 + n].to_vec();
                    // EDID bytes 21/22: image size in cm.
                    mm_w = e[21] as u32 * 10;
                    mm_h = e[22] as u32 * 10;
                    edid = Some(e);
                }
            }
        }
        let mut list = modes::standard_list((pw, ph), 4096, 4096, 48 << 20);
        if list.is_empty() {
            list.push(Mode::cvt(pw, ph, 60, modes::TYPE_PREFERRED | modes::TYPE_DRIVER));
        }
        ConnectorInfo { connected: true, modes: list, mm_width: mm_w, mm_height: mm_h, typ: 15, edid }
    }

    fn limits(&self) -> (u32, u32, u32, u32) {
        (0, 16384, 0, 16384)
    }

    fn mode_valid(&self, _out: usize, m: &Mode) -> bool {
        m.hdisplay >= 16 && m.vdisplay >= 16 && m.hdisplay <= 8192 && m.vdisplay <= 8192
    }

    fn formats(&self) -> &'static [u32] {
        &[FOURCC_XRGB8888, FOURCC_ARGB8888, FOURCC_XBGR8888, FOURCC_ABGR8888]
    }

    fn set_scanout(&self, out: usize, scan: Option<&Scanout>) -> Result<(), Errno> {
        let mut i = self.inner.lock();
        match scan {
            None => {
                i.set_scanout_cmd(out, 0, (0, 0, 0, 0), None)?;
            }
            Some(s) => {
                let res = i.resource(&s.gem, s.pitch, s.fourcc)?;
                let full = Rect { x: 0, y: 0, w: s.mode.hdisplay as u32, h: s.mode.vdisplay as u32 };
                let r = Self::rect_of(s, full);
                i.set_scanout_cmd(out, res, r, Layout::of(s))?;
                let off = s.offset as u64 + r.1 as u64 * s.pitch as u64 + r.0 as u64 * 4;
                i.transfer_flush(res, r, off)?;
            }
        }
        Ok(())
    }

    fn flush(&self, out: usize, s: &Scanout, damage: Rect) -> Result<(), Errno> {
        let mut i = self.inner.lock();
        let res = i.resource(&s.gem, s.pitch, s.fourcc)?;
        let full = Self::rect_of(s, Rect { x: 0, y: 0, w: s.mode.hdisplay as u32, h: s.mode.vdisplay as u32 });
        if i.shown[out] != (Shown { res, rect: full }) {
            i.set_scanout_cmd(out, res, full, Layout::of(s))?;
        }
        let r = Self::rect_of(s, damage);
        let off = s.offset as u64 + r.1 as u64 * s.pitch as u64 + r.0 as u64 * 4;
        i.transfer_flush(res, r, off)
    }

    fn cursor(&self, out: usize, c: Option<&Cursor>) -> Result<(), Errno> {
        let mut i = self.inner.lock();
        let mut req = header(CMD_UPDATE_CURSOR);
        match c {
            Some(c) => {
                let res = i.resource(&c.gem, c.pitch, FOURCC_ARGB8888)?;
                // The image must be on the host before the cursor is defined.
                let r = (0, 0, c.w, c.h);
                let mut t = header(CMD_TRANSFER_TO_HOST_2D);
                rect(&mut t, r);
                t.extend_from_slice(&(c.offset as u64).to_le_bytes());
                le32(&mut t, res);
                le32(&mut t, 0);
                i.nodata(&t)?;
                i.cursor_res[out] = res;
                for v in [out as u32, c.x.max(0) as u32, c.y.max(0) as u32, 0, res, c.hot_x.max(0) as u32, c.hot_y.max(0) as u32, 0] {
                    le32(&mut req, v);
                }
            }
            None => {
                i.cursor_res[out] = 0;
                for v in [out as u32, 0, 0, 0, 0, 0, 0, 0] {
                    le32(&mut req, v);
                }
            }
        }
        i.cursor_cmd(&req)
    }

    fn cursor_move(&self, out: usize, x: i32, y: i32) {
        let mut i = self.inner.lock();
        if i.cursor_res[out] == 0 {
            return;
        }
        let mut req = header(CMD_MOVE_CURSOR);
        for v in [out as u32, x.max(0) as u32, y.max(0) as u32, 0, i.cursor_res[out], 0, 0, 0] {
            le32(&mut req, v);
        }
        let _ = i.cursor_cmd(&req);
    }

    fn supports_sg(&self) -> bool {
        true // every attach command carries one entry per run of the buffer (`mem_entries`)
    }

    fn gem_free(&self, gem: &Gem) {
        let mut i = self.inner.lock();
        if let Some(r) = i.resources.get(&gem.id) {
            let id = r.id;
            for c in i.cursor_res.iter_mut().filter(|c| **c == id) {
                *c = 0;
            }
            i.destroy(gem.id, id);
        }
    }

    fn render_node(&self) -> bool {
        true
    }

    fn gpu3d(&self) -> Option<&dyn Gpu3d> {
        if self.mode3d { Some(self) } else { None }
    }

    fn reap(&self) {
        if self.mode3d {
            Gpu3d::reap(self);
        }
    }

    fn file_closed(&self, file_id: u64) {
        if self.mode3d {
            self.with(|i| {
                let st = core::mem::take(&mut i.stats);
                if st.job_n + st.sync_n >= 16 {
                    let us = |ns: u64, n: u64| ns / 1000 / n.max(1);
                    let (wn, wns, wsl, wmax) = drm::virtgpu::take_wait_stats();
                    println!("virtio-gpu: stats: {} fence waits avg {} us max {} us, {} sleeps", wn, wns / 1000 / wn.max(1), wmax / 1000, wsl);
                    println!(
                        "virtio-gpu: stats: {} sync commands avg {} us max {} us; {} jobs submit-to-fence avg {} us max {} us",
                        st.sync_n, us(st.sync_ns, st.sync_n), st.sync_max / 1000, st.job_n, us(st.job_ns, st.job_n), st.job_max / 1000
                    );
                }
                i.ctx_destroy(file_id)
            });
        }
    }
}

pub fn init() {
    let all = pci::devices();
    for p in all.iter().filter(|d| virtio::device_type(d) == Some(virtio::TYPE_GPU)) {
        match start(*p) {
            Ok(g) => {
                if let Err(e) = drm::register(Arc::new(g)) {
                    println!("virtio-gpu: not registered (errno {})", e.0);
                }
            }
            Err(e) => println!("virtio-gpu: cannot start the device at {:02x}:{:02x}.{} (errno {})", p.bus, p.dev, p.func, e.0),
        }
    }
}

fn start(p: pci::Device) -> Result<VirtioGpu, Errno> {
    let mut dev = VirtioDevice::probe(p)?;
    let features = dev.negotiate(F_EDID | F_VIRGL | F_RESOURCE_UUID | F_RESOURCE_BLOB | F_CONTEXT_INIT, 0)?;
    let mode3d = features & (F_VIRGL | F_RESOURCE_BLOB) != 0;
    dev.setup_queue(CONTROL_QUEUE, 64)?;
    dev.setup_queue(CURSOR_QUEUE, 16)?;
    // 3D fences complete on the host's schedule: let the device wake sleepers instead of waiting for the next tick.
    if mode3d {
        let msix = dev.enable_msix(&[(CONTROL_QUEUE, fence_irq, 0)]);
        println!("virtio-gpu: 3D ({}), fence completion by {}", feature_names(features), if msix { "MSI-X" } else { "polling" });
    }
    // The device's claim about the number of scanouts is clamped.
    let scanouts = (dev.config_read32(8)? as usize).clamp(1, MAX_SCANOUTS);
    let ctrl = Dma::alloc(CTRL_PAGES)?;
    let cur = Dma::alloc(1)?;
    let num_capsets = if mode3d { dev.config_read32(12).unwrap_or(0) } else { 0 };
    let shm = if features & F_RESOURCE_BLOB != 0 { dev.shm_region(SHM_HOST_VISIBLE) } else { None };
    dev.driver_ok();
    let inner = Inner {
        dev,
        ctrl,
        cur,
        dead: false,
        next_res: 1,
        resources: BTreeMap::new(),
        shown: [Shown::default(); MAX_SCANOUTS],
        cursor_res: [0; MAX_SCANOUTS],
        has_virgl: features & F_VIRGL != 0,
        has_blob: features & F_RESOURCE_BLOB != 0,
        has_ctx_init: features & F_CONTEXT_INIT != 0,
        has_uuid: features & F_RESOURCE_UUID != 0,
        capsets: Vec::new(),
        caps_cache: BTreeMap::new(),
        pending: BTreeMap::new(),
        zombies: Vec::new(),
        next_fence: 1,
        timelines: BTreeMap::new(),
        next_ctx: 1,
        ctxs: BTreeMap::new(),
        shm,
        shm_used: Vec::new(),
        stats: Stats::default(),
    };
    let gpu = VirtioGpu { pci: p, scanouts, has_edid: features & F_EDID != 0, mode3d, inner: Spinlock::new(inner) };
    if mode3d {
        let mut i = gpu.inner.lock();
        i.query_capsets(num_capsets);
        let ids: Vec<u32> = i.capsets.iter().map(|c| c.0).collect();
        println!("virtio-gpu: {} capsets {:?}, host-visible memory {}", i.capsets.len(), ids, match i.shm {
            Some((_, l)) => alloc::format!("{} MiB", l >> 20),
            None => "none".into(),
        });
    }
    Ok(gpu)
}

/// MSI-X handler of the control queue: wake whoever sleeps on a fence (they collect the completions).
fn fence_irq(_ctx: usize) {
    crate::fs::POLL_WQ.wake_all();
}

fn feature_names(f: u64) -> String {
    let mut v = Vec::new();
    for (bit, n) in [(F_VIRGL, "virgl"), (F_RESOURCE_UUID, "resource_uuid"), (F_RESOURCE_BLOB, "blob"), (F_CONTEXT_INIT, "context_init")] {
        if f & bit != 0 {
            v.push(n);
        }
    }
    v.join(" ")
}
