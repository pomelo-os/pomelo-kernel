// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! The virtio-gpu 3D user-space interface: the ioctls of Linux's `virtgpu_drm.h`
//! (`DRM_COMMAND_BASE` + n), which Mesa's virgl and venus winsys talk to.
//!
//! This is the ABI layer only: marshalling, handle lookup, explicit
//! synchronisation (in/out syncobjs, sync_file in/out fences).  Everything that
//! touches the device goes through [`Gpu3d`], implemented by
//! `drivers/virtio_gpu.rs`.  Layouts and numbers are those of the Linux header
//! (they are the user-space ABI); nothing here is private to Pomelo.
//!
//! The ioctls are served on the card node and on the render node.

use super::ioctl::{Args, Ctx};
use super::sync::{Fence, SyncFile};
use super::*;
use crate::fs::{File, O_RDWR};

// `DRM_VIRTGPU_*` command numbers (relative to DRM_COMMAND_BASE = 0x40).
const MAP: u32 = 0x40 + 0x01;
const EXECBUFFER: u32 = 0x40 + 0x02;
const GETPARAM: u32 = 0x40 + 0x03;
const RESOURCE_CREATE: u32 = 0x40 + 0x04;
const RESOURCE_INFO: u32 = 0x40 + 0x05;
const TRANSFER_FROM_HOST: u32 = 0x40 + 0x06;
const TRANSFER_TO_HOST: u32 = 0x40 + 0x07;
const WAIT: u32 = 0x40 + 0x08;
const GET_CAPS: u32 = 0x40 + 0x09;
const RESOURCE_CREATE_BLOB: u32 = 0x40 + 0x0a;
const CONTEXT_INIT: u32 = 0x40 + 0x0b;

const EXECBUF_FENCE_FD_IN: u32 = 0x01;
const EXECBUF_FENCE_FD_OUT: u32 = 0x02;
const EXECBUF_RING_IDX: u32 = 0x04;

const WAIT_NOWAIT: u32 = 1;

const CTX_PARAM_CAPSET_ID: u64 = 1;
const CTX_PARAM_NUM_RINGS: u64 = 2;
const CTX_PARAM_POLL_RINGS_MASK: u64 = 3;

/// Largest command stream of one EXECBUFFER, number of buffers it may reference, rings of a context.
pub const MAX_EXEC_BYTES: usize = 2 << 20;
const MAX_EXEC_BOS: usize = 4096;
const MAX_SYNCOBJS_PER_EXEC: u32 = 64;
pub const MAX_RINGS: u32 = 64;
/// How long a WAIT or an in-fence may block.
const WAIT_MS: u64 = 10_000;

// ---------------------------------------------------------------------------
// What a device offers.
// ---------------------------------------------------------------------------

/// `RESOURCE_CREATE` arguments (the `drm_virtgpu_resource_create` fields the host cares about).
#[derive(Clone, Copy, Default)]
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

#[derive(Clone, Copy, Default)]
pub struct XferBox {
    pub x: u32,
    pub y: u32,
    pub z: u32,
    pub w: u32,
    pub h: u32,
    pub d: u32,
}

pub struct BlobArgs<'a> {
    pub blob_mem: u32,
    pub blob_flags: u32,
    pub blob_id: u64,
    pub size: u64,
    /// A command stream to run in the context before the blob is created (venus: the vkAllocateMemory).
    pub cmd: &'a [u8],
}

/// The 3D side of a GPU driver.  `file` identifies the open DRM file: a rendering context belongs to one.
pub trait Gpu3d: Send + Sync {
    /// `DRM_VIRTGPU_*` parameter value, `None` for an unknown parameter.
    fn param(&self, p: u64) -> Option<u64>;
    /// Capability set `id` of at least `version` (the first `max` bytes at most).
    fn capset(&self, id: u32, version: u32, max: usize) -> Result<Vec<u8>, Errno>;
    /// `CONTEXT_INIT`: create the context of `file` with `capset_id` (`EEXIST` if it has one already).
    fn ctx_init(&self, file: u64, capset_id: u32, num_rings: u32) -> Result<(), Errno>;
    /// A guest-memory 3D resource (`gem` is already allocated).  Returns the host resource id.
    fn create_3d(&self, file: u64, gem: &Gem, c: &Create3d) -> Result<u32, Errno>;
    fn create_blob(&self, file: u64, gem: &Gem, b: &BlobArgs) -> Result<u32, Errno>;
    #[allow(clippy::too_many_arguments)]
    fn transfer(&self, file: u64, gem: &Gem, to_host: bool, bx: &XferBox, level: u32, offset: u64, stride: u32, layer_stride: u32) -> Result<(), Errno>;
    /// Run a command stream in the context of `file` with `bos` attached; the fence signals when the host is done.
    fn submit(&self, file: u64, cmds: &[u8], bos: &[Arc<Gem>], ring: Option<u32>) -> Result<Arc<Fence>, Errno>;
    /// The device timeline a job of `file` on `ring` runs on (nonzero; the `timeline` of the fences `submit` returns).
    fn timeline(&self, file: u64, ring: Option<u32>) -> Result<u64, Errno>;
    /// The UUID of the host resource behind `gem` (`RESOURCE_ASSIGN_UUID`, asked once per resource).  `None`: the device did not
    /// offer `RESOURCE_UUID`, or the buffer has no host resource (nothing was made up).
    fn assign_uuid(&self, gem: &Gem) -> Result<Option<[u8; 16]>, Errno>;
    /// Physical address of the host-visible window of a mappable blob (maps it on first use) and the cache attribute the device asked
    /// for (`map_info`: write-back, uncached or write-combining).
    fn map_blob(&self, gem: &Gem) -> Result<(u64, Option<crate::mm::vm::DevCache>), Errno>;
    /// `blob_mem` of the buffer (0 for a plain 3D resource).
    fn blob_mem(&self, gem: &Gem) -> u32;
    /// Collect completed work; signals fences.
    fn reap(&self);
}

// ---------------------------------------------------------------------------
// Waiting.
// ---------------------------------------------------------------------------

/// Statistics of `wait_fence` (count, total nanoseconds, sleeps taken, longest in ns), read by the driver's close-time report.
static WAIT_N: AtomicU64 = AtomicU64::new(0);
static WAIT_NS: AtomicU64 = AtomicU64::new(0);
static WAIT_SLEEPS: AtomicU64 = AtomicU64::new(0);
static WAIT_MAX: AtomicU64 = AtomicU64::new(0);

/// `(waits, total ns, sleeps, longest ns)` since the last call.
pub fn take_wait_stats() -> (u64, u64, u64, u64) {
    (WAIT_N.swap(0, Ordering::Relaxed), WAIT_NS.swap(0, Ordering::Relaxed), WAIT_SLEEPS.swap(0, Ordering::Relaxed), WAIT_MAX.swap(0, Ordering::Relaxed))
}

/// Safety net while sleeping on a fence: the device's MSI-X vector wakes the sleeper, but a completion that lands between
/// the check and the sleep must not cost a whole 10 ms timer tick.
const WAIT_RECHECK_NS: u64 = 500_000;

/// Block (sleeping) until `fence` signals.
pub fn wait_fence(gpu: &dyn Gpu3d, fence: &Fence, timeout_ms: u64) -> Result<(), Errno> {
    let t0 = pic::now_ns();
    let deadline = t0 + timeout_ms * 1_000_000;
    let mut sleeps = 0;
    let r = loop {
        if !fence.is_signaled() {
            gpu.reap();
        }
        if fence.is_signaled() {
            break Ok(());
        }
        if pic::now_ns() >= deadline {
            break Err(ETIMEDOUT);
        }
        if crate::task::signal::pending() {
            break Err(EINTR);
        }
        sleeps += 1;
        fs::POLL_WQ.sleep_until(Some(pic::deadline_in_ns(WAIT_RECHECK_NS)));
    };
    let dt = pic::now_ns().saturating_sub(t0);
    WAIT_N.fetch_add(1, Ordering::Relaxed);
    WAIT_NS.fetch_add(dt, Ordering::Relaxed);
    WAIT_SLEEPS.fetch_add(sleeps, Ordering::Relaxed);
    WAIT_MAX.fetch_max(dt, Ordering::Relaxed);
    r
}

// ---------------------------------------------------------------------------
// The ioctls.
// ---------------------------------------------------------------------------

pub(super) fn ioctl(f: &DrmFile, ctx: &dyn Ctx, nr: u32, a: &mut Args) -> Result<u64, Errno> {
    let gpu = f.dev.drv.gpu3d().ok_or(ENOTTY)?;
    match nr {
        MAP => {
            // { u64 offset; u32 handle; u32 pad }
            let gem = f.gem(a.u32(8))?;
            a.set64(0, gem.id << 32);
            Ok(0)
        }
        GETPARAM => {
            // { u64 param; u64 value (a user pointer) }: Linux stores an int.
            let v = gpu.param(a.u64(0)).ok_or(EINVAL)?;
            ctx.write(a.u64(8), &(v as u32).to_le_bytes())?;
            Ok(0)
        }
        GET_CAPS => {
            // { u32 cap_set_id; u32 cap_set_max_ver; u64 addr; u32 size; u32 pad }
            let (id, ver, addr, size) = (a.u32(0), a.u32(4), a.u64(8), a.u32(16) as usize);
            let data = gpu.capset(id, ver, size)?;
            let n = data.len().min(size);
            if n > 0 {
                ctx.write(addr, &data[..n])?;
            }
            Ok(0)
        }
        RESOURCE_CREATE => resource_create(f, gpu, a),
        RESOURCE_CREATE_BLOB => resource_create_blob(f, ctx, gpu, a),
        RESOURCE_INFO => {
            // { u32 bo_handle; u32 res_handle; u32 size; u32 blob_mem }
            let gem = f.gem(a.u32(0))?;
            a.set32(4, gem.priv_id.load(Ordering::Relaxed));
            a.set32(8, gem.size.min(u32::MAX as u64) as u32);
            a.set32(12, gpu.blob_mem(&gem));
            Ok(0)
        }
        TRANSFER_FROM_HOST | TRANSFER_TO_HOST => {
            // { u32 bo_handle; box{x,y,z,w,h,d}; u32 level; u32 offset; u32 stride; u32 layer_stride }
            let gem = f.gem(a.u32(0))?;
            let bx = XferBox { x: a.u32(4), y: a.u32(8), z: a.u32(12), w: a.u32(16), h: a.u32(20), d: a.u32(24) };
            gpu.transfer(f.id, &gem, nr == TRANSFER_TO_HOST, &bx, a.u32(28), a.u32(32) as u64, a.u32(36), a.u32(40))?;
            Ok(0)
        }
        WAIT => {
            // { u32 handle; u32 flags }
            let gem = f.gem(a.u32(0))?;
            let fence = gem.busy.lock().clone();
            if let Some(fence) = fence {
                gpu.reap();
                if !fence.is_signaled() {
                    if a.u32(4) & WAIT_NOWAIT != 0 {
                        return Err(EBUSY);
                    }
                    wait_fence(gpu, &fence, WAIT_MS)?;
                }
            }
            Ok(0)
        }
        CONTEXT_INIT => context_init(f, ctx, gpu, a),
        EXECBUFFER => execbuffer(f, ctx, gpu, a),
        _ => Err(ENOTTY),
    }
}

fn charge_and_handle(f: &DrmFile, gem: &Arc<Gem>) -> Result<u32, Errno> {
    {
        let st = f.st.lock();
        if st.bytes + gem.size > f.limits().0 {
            return Err(ENOMEM);
        }
    }
    f.add_handle(gem)
}

fn resource_create(f: &DrmFile, gpu: &dyn Gpu3d, a: &mut Args) -> Result<u64, Errno> {
    // { target, format, bind, width, height, depth, array_size, last_level, nr_samples, flags,
    //   bo_handle, res_handle, size, stride }
    let c = Create3d {
        target: a.u32(0),
        format: a.u32(4),
        bind: a.u32(8),
        width: a.u32(12),
        height: a.u32(16),
        depth: a.u32(20),
        array_size: a.u32(24),
        last_level: a.u32(28),
        nr_samples: a.u32(32),
        flags: a.u32(36),
    };
    let (size, stride) = (a.u32(48) as u64, a.u32(52));
    if size == 0 || c.width == 0 || c.height == 0 || c.depth == 0 || c.array_size == 0 {
        return Err(EINVAL);
    }
    let gem = f.dev.create_gem(c.width.min(65535), c.height.min(65535), 32, stride, size)?;
    let res = gpu.create_3d(f.id, &gem, &c)?;
    gem.priv_id.store(res, Ordering::Relaxed);
    let h = charge_and_handle(f, &gem)?;
    a.set32(40, h);
    a.set32(44, res);
    Ok(0)
}

fn resource_create_blob(f: &DrmFile, ctx: &dyn Ctx, gpu: &dyn Gpu3d, a: &mut Args) -> Result<u64, Errno> {
    // { u32 blob_mem; u32 blob_flags; u32 bo_handle; u32 res_handle; u64 size; u32 pad; u32 cmd_size; u64 cmd; u64 blob_id }
    let (mem, flags, size) = (a.u32(0), a.u32(4), a.u64(16));
    let (cmd_size, cmd_ptr, blob_id) = (a.u32(28) as usize, a.u64(32), a.u64(40));
    if cmd_size > MAX_EXEC_BYTES || size == 0 || size > MAX_GEM_BYTES {
        return Err(EINVAL);
    }
    let mut cmd = alloc::vec![0u8; cmd_size];
    if cmd_size > 0 {
        ctx.read(cmd_ptr, &mut cmd)?;
    }
    // Memory the guest cannot see (HOST3D without a guest part) has no frames here.
    let host_only = mem == 2;
    let gem = f.dev.create_gem_ex(0, 0, 8, 0, size, host_only)?;
    let b = BlobArgs { blob_mem: mem, blob_flags: flags, blob_id, size: gem.size, cmd: &cmd };
    let res = gpu.create_blob(f.id, &gem, &b)?;
    gem.priv_id.store(res, Ordering::Relaxed);
    let h = charge_and_handle(f, &gem)?;
    a.set32(8, h);
    a.set32(12, res);
    Ok(0)
}

fn context_init(f: &DrmFile, ctx: &dyn Ctx, gpu: &dyn Gpu3d, a: &mut Args) -> Result<u64, Errno> {
    // { u32 num_params; u32 pad; u64 ctx_set_params } -> array of { u64 param; u64 value }
    let n = a.u32(0) as usize;
    if n > 16 {
        return Err(EINVAL);
    }
    let mut raw = alloc::vec![0u8; n * 16];
    if n > 0 {
        ctx.read(a.u64(8), &mut raw)?;
    }
    let (mut capset, mut rings, mut seen) = (None, None, 0u32);
    for c in raw.chunks_exact(16) {
        let p = u64::from_le_bytes(c[..8].try_into().unwrap());
        let v = u64::from_le_bytes(c[8..].try_into().unwrap());
        let bit = 1u32 << p.min(31);
        if seen & bit != 0 {
            return Err(EINVAL); // each parameter once
        }
        seen |= bit;
        match p {
            CTX_PARAM_CAPSET_ID => capset = Some(u32::try_from(v).map_err(|_| EINVAL)?),
            CTX_PARAM_NUM_RINGS => {
                if v == 0 || v > MAX_RINGS as u64 {
                    return Err(EINVAL);
                }
                rings = Some(v as u32);
            }
            CTX_PARAM_POLL_RINGS_MASK => {}
            _ => return Err(EINVAL),
        }
    }
    gpu.ctx_init(f.id, capset.ok_or(EINVAL)?, rings.unwrap_or(0)).map(|_| 0)
}

fn execbuffer(f: &DrmFile, ctx: &dyn Ctx, gpu: &dyn Gpu3d, a: &mut Args) -> Result<u64, Errno> {
    // { u32 flags; u32 size; u64 command; u64 bo_handles; u32 num_bo_handles; s32 fence_fd; u32 ring_idx;
    //   u32 syncobj_stride; u32 num_in_syncobjs; u32 num_out_syncobjs; u64 in_syncobjs; u64 out_syncobjs }
    let flags = a.u32(0);
    if flags & !(EXECBUF_FENCE_FD_IN | EXECBUF_FENCE_FD_OUT | EXECBUF_RING_IDX) != 0 {
        return Err(EINVAL);
    }
    let size = a.u32(4) as usize;
    let (cmd_ptr, bo_ptr, nbo) = (a.u64(8), a.u64(16), a.u32(24) as usize);
    let (fence_fd, ring_idx, stride) = (a.i32(28), a.u32(32), a.u32(36));
    let (n_in, n_out, in_ptr, out_ptr) = (a.u32(40), a.u32(44), a.u64(48), a.u64(56));
    if size > MAX_EXEC_BYTES || nbo > MAX_EXEC_BOS || n_in > MAX_SYNCOBJS_PER_EXEC || n_out > MAX_SYNCOBJS_PER_EXEC {
        return Err(EINVAL);
    }
    if (n_in > 0 || n_out > 0) && stride < 16 {
        return Err(EINVAL);
    }
    let ring = if flags & EXECBUF_RING_IDX != 0 {
        if ring_idx >= MAX_RINGS {
            return Err(EINVAL);
        }
        Some(ring_idx)
    } else {
        None
    };
    // Everything that can fail on user memory comes before anything is submitted.
    let mut cmds = alloc::vec![0u8; size];
    if size > 0 {
        ctx.read(cmd_ptr, &mut cmds)?;
    }
    let handles = read_u32s(ctx, bo_ptr, nbo)?;
    let mut bos = Vec::with_capacity(nbo);
    for h in handles {
        bos.push(f.gem(h)?);
    }
    let mut waits: Vec<Arc<Fence>> = Vec::new();
    if flags & EXECBUF_FENCE_FD_IN != 0 {
        let file = ctx.file(fence_fd as u32)?;
        let sf = file.as_object::<SyncFile>().ok_or(EINVAL)?;
        waits.extend(sf.fences.iter().cloned());
    }
    let read_desc = |ptr: u64, i: u32| -> Result<(u32, u64), Errno> {
        let mut d = [0u8; 16];
        ctx.read(ptr.checked_add(i as u64 * stride as u64).ok_or(EFAULT)?, &mut d)?;
        Ok((u32::from_le_bytes(d[..4].try_into().unwrap()), u64::from_le_bytes(d[8..].try_into().unwrap())))
    };
    for i in 0..n_in {
        let (h, point) = read_desc(in_ptr, i)?;
        waits.push(super::sync::syncobj_fence(f, h, point)?.ok_or(EINVAL)?);
    }
    let mut outs = Vec::new();
    for i in 0..n_out {
        let (h, point) = read_desc(out_ptr, i)?;
        super::sync::syncobj_fence(f, h, point)?; // the handle must exist
        outs.push((h, point));
    }
    // One budget for all the in-fences together (each could otherwise add its own 10 s).  virtio-gpu has no field through
    // which a command could wait for a fence (Linux's driver waits in the guest too), but jobs of one timeline (context + ring)
    // run and complete in submission order on the device: an in-fence of the job's own timeline is already honoured.
    let tl = gpu.timeline(f.id, ring)?;
    let t0 = pic::now_ns();
    for w in waits.iter().filter(|w| w.timeline != tl) {
        let spent = (pic::now_ns().saturating_sub(t0)) / 1_000_000;
        wait_fence(gpu, w, WAIT_MS.saturating_sub(spent))?;
    }
    let fence = gpu.submit(f.id, &cmds, &bos, ring)?;
    for b in &bos {
        *b.busy.lock() = Some(fence.clone());
    }
    for (h, point) in outs {
        super::sync::syncobj_attach(f, h, point, fence.clone())?;
    }
    if flags & EXECBUF_FENCE_FD_OUT != 0 {
        let sf = SyncFile::new(alloc::vec![fence], "virtio_gpu");
        let fd = ctx.install(File::object(sf, O_RDWR), true)?;
        a.set32(28, fd);
    }
    Ok(0)
}

fn read_u32s(ctx: &dyn Ctx, ptr: u64, n: usize) -> Result<Vec<u32>, Errno> {
    let mut raw = alloc::vec![0u8; n * 4];
    if n > 0 {
        ctx.read(ptr, &mut raw)?;
    }
    Ok(raw.chunks_exact(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect())
}
