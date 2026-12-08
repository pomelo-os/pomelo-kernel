// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! The virtio-gpu back end of the DRM layer: the `virtgpu_drm.h` ioctls (`DRM_COMMAND_BASE` + n, which Mesa's virgl winsys speaks)
//! on top of `drivers::gpu` (the virtio command side).  Everything virtio-specific stays in this file and in the driver; `drm/mod.rs`
//! does not know it.  Registered only when the device offered VIRGL: a plain 2D virtio-gpu gets no /dev/dri (llvmpipe over /dev/fb0).

use super::*;
use crate::drivers::gpu::{self, Gpu};
use alloc::collections::BTreeSet;

const MAP: u32 = 0x40 + 0x01;
const EXECBUFFER: u32 = 0x40 + 0x02;
const GETPARAM: u32 = 0x40 + 0x03;
const RESOURCE_CREATE: u32 = 0x40 + 0x04;
const RESOURCE_INFO: u32 = 0x40 + 0x05;
const TRANSFER_FROM_HOST: u32 = 0x40 + 0x06;
const TRANSFER_TO_HOST: u32 = 0x40 + 0x07;
const WAIT: u32 = 0x40 + 0x08;
const GET_CAPS: u32 = 0x40 + 0x09;
const CONTEXT_INIT: u32 = 0x40 + 0x0b;

const EXECBUF_FENCE_FD_IN: u32 = 0x01;
const EXECBUF_FENCE_FD_OUT: u32 = 0x02;
const EXECBUF_RING_IDX: u32 = 0x04;
const CTX_PARAM_CAPSET_ID: u64 = 1;
const CTX_PARAM_NUM_RINGS: u64 = 2;
const CTX_PARAM_POLL_RINGS_MASK: u64 = 3;
const CTX_PARAM_DEBUG_NAME: u64 = 4;
const MAX_EXEC_BYTES: usize = 2 << 20;
const MAX_EXEC_BOS: usize = 4096;

/// Host resource ids of the DRM layer (1 and 2 belong to the 2D scanout).
static NEXT_RES: AtomicU32 = AtomicU32::new(16);

#[derive(Default)]
struct FileCtx {
    ctx: u32,
    attached: BTreeSet<u32>,
}

pub struct VirtGpu {
    gpu: Arc<Gpu>,
    files: Spinlock<BTreeMap<u64, FileCtx>>,
}

/// Register the DRM device when the virtio-gpu offers VIRGL.
pub fn probe() {
    let Some(gpu) = gpu::get() else { return };
    if !gpu.has_3d() {
        return;
    }
    register(Arc::new(VirtGpu { gpu, files: Spinlock::new(BTreeMap::new()) }));
}

impl Driver for VirtGpu {
    fn info(&self) -> Info {
        Info { name: "virtio_gpu", desc: "virtio GPU", date: "0", version: (0, 1, 1) }
    }
    fn sysdev(&self) -> SysDev {
        let addr = crate::drivers::virtio::MMIO_BASE + self.gpu.slot() as u64 * crate::drivers::virtio::MMIO_STRIDE;
        SysDev { name: alloc::format!("{:x}.virtio_mmio", addr), of_name: String::from("virtio_mmio"), of_fullname: alloc::format!("/virtio_mmio@{:x}", addr), of_compatible: alloc::vec![String::from("virtio,mmio")] }
    }
    fn render(&self) -> Option<&dyn Render3d> {
        Some(self)
    }
}

impl VirtGpu {
    /// The context id of `file`, created on first use (with `capset`, 0 = the device's default).
    fn ctx_of(&self, file: u64, capset: u32, explicit: bool) -> Result<u32, Errno> {
        let mut fs = self.files.lock();
        if let Some(c) = fs.get(&file) {
            if c.ctx != 0 {
                return if explicit { Err(EEXIST) } else { Ok(c.ctx) };
            }
        }
        let ctx = (file as u32).max(1);
        self.gpu.ctx_create(ctx, if self.gpu.has_context_init() { capset } else { 0 }, "pomelo")?;
        fs.entry(file).or_default().ctx = ctx;
        Ok(ctx)
    }

    /// Attach resource `res` to the context of `file` once.
    fn attach(&self, file: u64, ctx: u32, res: u32) -> Result<(), Errno> {
        let mut fs = self.files.lock();
        let c = fs.entry(file).or_default();
        if c.attached.contains(&res) {
            return Ok(());
        }
        self.gpu.ctx_attach(ctx, res)?;
        c.attached.insert(res);
        Ok(())
    }
}

impl Render3d for VirtGpu {
    fn param(&self, p: u64) -> Option<u64> {
        Some(match p {
            1 => 1,                                           // 3D_FEATURES
            2 => 1,                                           // CAPSET_QUERY_FIX
            3 | 4 | 5 | 8 => 0,                               // RESOURCE_BLOB, HOST_VISIBLE, CROSS_DEVICE, EXPLICIT_DEBUG_NAME
            6 => self.gpu.has_context_init() as u64,          // CONTEXT_INIT
            7 => self.gpu.capsets().iter().fold(0u64, |m, c| if c.0 < 32 { m | 1 << c.0 } else { m }), // SUPPORTED_CAPSET_IDs
            _ => return None,
        })
    }

    fn capset(&self, id: u32, version: u32, max: usize) -> Result<Vec<u8>, Errno> {
        let mut v = self.gpu.get_capset(id, version.max(1))?;
        v.truncate(max);
        Ok(v)
    }

    fn ctx_init(&self, file: u64, capset: u32) -> Result<(), Errno> {
        self.ctx_of(file, capset, true).map(|_| ())
    }

    fn create(&self, _file: u64, gem: &Gem, c: &Create3d) -> Result<u32, Errno> {
        let res = NEXT_RES.fetch_add(1, Ordering::Relaxed);
        let g = gpu::Create3d { target: c.target, format: c.format, bind: c.bind, width: c.width, height: c.height, depth: c.depth, array_size: c.array_size, last_level: c.last_level, nr_samples: c.nr_samples, flags: c.flags };
        self.gpu.res_create_3d(0, res, &g)?;
        if let Err(e) = self.gpu.attach_backing(res, &gem.runs()) {
            let _ = self.gpu.res_unref(res);
            return Err(e);
        }
        Ok(res)
    }

    fn transfer(&self, file: u64, gem: &Gem, to_host: bool, bx: &XferBox, level: u32, offset: u64, stride: u32, layer_stride: u32) -> Result<(), Errno> {
        let res = gem.res.load(Ordering::Relaxed);
        if res == 0 || offset >= gem.size {
            return Err(EINVAL);
        }
        let ctx = self.ctx_of(file, 0, false)?;
        self.attach(file, ctx, res)?;
        let b = gpu::XferBox { x: bx.x, y: bx.y, z: bx.z, w: bx.w, h: bx.h, d: bx.d };
        self.gpu.transfer(ctx, res, to_host, &b, offset, level, stride, layer_stride)
    }

    fn submit(&self, file: u64, cmds: &[u8], bos: &[Arc<Gem>], ring: Option<u32>) -> Result<Arc<Fence>, Errno> {
        let _ = ring; // no rings without Venus (CONTEXT_INIT num_rings): everything is one timeline
        let ctx = self.ctx_of(file, 0, false)?;
        for b in bos {
            let r = b.res.load(Ordering::Relaxed);
            if r != 0 {
                self.attach(file, ctx, r)?;
            }
        }
        if cmds.is_empty() {
            return Ok(Fence::new(ctx as u64, 0, true));
        }
        // synchronous: submit_3d returns when the host has finished (the fenced answer), so the fence is born signalled
        let id = self.gpu.submit_3d(ctx, cmds)?;
        Ok(Fence::new(ctx as u64, id, true))
    }

    fn file_closed(&self, file: u64) {
        if let Some(c) = self.files.lock().remove(&file) {
            if c.ctx != 0 {
                let _ = self.gpu.ctx_destroy(c.ctx);
            }
        }
    }

    fn release(&self, gem: &Gem) {
        let _ = self.gpu.res_unref(gem.res.load(Ordering::Relaxed));
    }

    fn cpu_sync(&self, gem: &Gem, end: bool, read: bool, write: bool) {
        let res = gem.res.load(Ordering::Relaxed);
        if res == 0 || gem.width == 0 || gem.height == 0 || gem.last_level != 0 {
            return;
        }
        let bx = gpu::XferBox { x: 0, y: 0, z: 0, w: gem.width, h: gem.height, d: 1 };
        // A transfer needs the resource in some context; use the one that created nothing special: a throwaway context 0 is not allowed, so
        // the file that last used it is not known here: ctx 0 transfers are accepted by virglrenderer for guest-backed resources.
        if !end && read {
            let _ = self.gpu.transfer(0, res, false, &bx, 0, 0, gem.stride, 0);
        } else if end && write {
            let _ = self.gpu.transfer(0, res, true, &bx, 0, 0, gem.stride, 0);
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The ioctls.
// ---------------------------------------------------------------------------------------------------------------

pub fn ioctl(f: &DrmFile, r: &dyn Render3d, nr: u32, a: &mut Args, m: &crate::mm::uvm::Mm) -> Result<u64, Errno> {
    match nr {
        MAP => {
            let gem = f.gem(a.u32(8))?;
            let off = f.map_offset(&gem);
            a.set64(0, off);
            Ok(0)
        }
        GETPARAM => {
            // { u64 param; u64 value (a user pointer) }: Linux stores an int.
            let v = r.param(a.u64(0)).ok_or(EINVAL)?;
            m.write(a.u64(8), &(v as u32).to_le_bytes())?;
            Ok(0)
        }
        GET_CAPS => {
            // { u32 cap_set_id; u32 cap_set_max_ver; u64 addr; u32 size; u32 pad }
            let (id, ver, addr, size) = (a.u32(0), a.u32(4), a.u64(8), a.u32(16) as usize);
            let data = r.capset(id, ver, size)?;
            if !data.is_empty() {
                m.write(addr, &data[..data.len().min(size)])?;
            }
            Ok(0)
        }
        RESOURCE_CREATE => {
            // { target, format, bind, width, height, depth, array_size, last_level, nr_samples, flags, bo_handle, res_handle, size, stride }
            let c = Create3d { target: a.u32(0), format: a.u32(4), bind: a.u32(8), width: a.u32(12), height: a.u32(16), depth: a.u32(20), array_size: a.u32(24), last_level: a.u32(28), nr_samples: a.u32(32), flags: a.u32(36) };
            let (size, stride) = (a.u32(48) as u64, a.u32(52));
            if size == 0 || c.width == 0 || c.height == 0 || c.depth == 0 || c.array_size == 0 {
                return Err(EINVAL);
            }
            let gem = f.dev.create_gem(size, Some(&c), stride)?;
            let res = r.create(f.id, &gem, &c)?;
            gem.res.store(res, Ordering::Relaxed);
            let h = f.add_handle(&gem)?;
            a.set32(40, h);
            a.set32(44, res);
            Ok(0)
        }
        RESOURCE_INFO => {
            // { u32 bo_handle; u32 res_handle; u32 size; u32 blob_mem }
            let gem = f.gem(a.u32(0))?;
            a.set32(4, gem.res.load(Ordering::Relaxed));
            a.set32(8, gem.size.min(u32::MAX as u64) as u32);
            a.set32(12, 0);
            Ok(0)
        }
        TRANSFER_FROM_HOST | TRANSFER_TO_HOST => {
            // { u32 bo_handle; box{x,y,z,w,h,d}; u32 level; u32 offset; u32 stride; u32 layer_stride }
            let gem = f.gem(a.u32(0))?;
            let bx = XferBox { x: a.u32(4), y: a.u32(8), z: a.u32(12), w: a.u32(16), h: a.u32(20), d: a.u32(24) };
            r.transfer(f.id, &gem, nr == TRANSFER_TO_HOST, &bx, a.u32(28), a.u32(32) as u64, a.u32(36), a.u32(40))?;
            Ok(0)
        }
        WAIT => {
            // Every command completes before its ioctl returns (the device layer is synchronous): a buffer is never busy.
            f.gem(a.u32(0))?;
            Ok(0)
        }
        CONTEXT_INIT => {
            // { u32 num_params; u32 pad; u64 ctx_set_params } -> array of { u64 param; u64 value }
            let n = a.u32(0) as usize;
            if n > 16 {
                return Err(EINVAL);
            }
            let mut raw = alloc::vec![0u8; n * 16];
            if n > 0 {
                m.read(a.u64(8), &mut raw)?;
            }
            let mut capset = None;
            for c in raw.chunks_exact(16) {
                let p = u64::from_le_bytes(c[..8].try_into().unwrap());
                let v = u64::from_le_bytes(c[8..].try_into().unwrap());
                match p {
                    CTX_PARAM_CAPSET_ID => capset = Some(u32::try_from(v).map_err(|_| EINVAL)?),
                    CTX_PARAM_NUM_RINGS | CTX_PARAM_POLL_RINGS_MASK | CTX_PARAM_DEBUG_NAME => {}
                    _ => return Err(EINVAL),
                }
            }
            r.ctx_init(f.id, capset.ok_or(EINVAL)?).map(|_| 0)
        }
        EXECBUFFER => {
            // { u32 flags; u32 size; u64 command; u64 bo_handles; u32 num_bo_handles; s32 fence_fd; u32 ring_idx; u32 syncobj_stride;
            //   u32 num_in_syncobjs; u32 num_out_syncobjs; u64 in_syncobjs; u64 out_syncobjs }
            let flags = a.u32(0);
            if flags & !(EXECBUF_FENCE_FD_IN | EXECBUF_FENCE_FD_OUT | EXECBUF_RING_IDX) != 0 {
                return Err(EINVAL);
            }
            let size = a.u32(4) as usize;
            let (cmd_ptr, bo_ptr, nbo) = (a.u64(8), a.u64(16), a.u32(24) as usize);
            if size > MAX_EXEC_BYTES || nbo > MAX_EXEC_BOS || a.u32(40) != 0 || a.u32(44) != 0 {
                return Err(EINVAL);
            }
            let mut cmds = alloc::vec![0u8; size];
            if size > 0 {
                m.read(cmd_ptr, &mut cmds)?;
            }
            let mut raw = alloc::vec![0u8; nbo * 4];
            if nbo > 0 {
                m.read(bo_ptr, &mut raw)?;
            }
            let mut bos = Vec::with_capacity(nbo);
            for c in raw.chunks_exact(4) {
                bos.push(f.gem(u32::from_le_bytes(c.try_into().unwrap()))?);
            }
            let ring = if flags & EXECBUF_RING_IDX != 0 { Some(a.u32(32)) } else { None };
            // An in-fence is another sync_file: its work must be done before this job runs (the device cannot wait for it, so the guest does).
            if flags & EXECBUF_FENCE_FD_IN != 0 {
                let file = crate::sched::cur().proc.files().get(a.i32(28) as i64)?;
                let sf = file.ops.as_any().downcast_ref::<SyncFile>().ok_or(EINVAL)?;
                for w in &sf.fences {
                    w.wait(&|| {}, 10_000)?;
                }
            }
            let fence = r.submit(f.id, &cmds, &bos, ring)?;
            if flags & EXECBUF_FENCE_FD_OUT != 0 {
                // asynchronous completion would hand the unsignalled fence out; today it is already signalled
                let fd = sync_file_fd(fence)?;
                a.set32(28, fd as u32);
            } else {
                fence.wait(&|| {}, 10_000)?;
            }
            Ok(0)
        }
        _ => Err(ENOTTY),
    }
}
