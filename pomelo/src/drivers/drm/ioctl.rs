// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! The DRM ioctl interface: argument marshalling and the handlers.
//!
//! Request layouts are those of Linux's `drm.h` / `drm_mode.h` (they are the
//! user-space ABI).  Arguments are copied in as a flat byte buffer of the size
//! encoded in the request number; fields are read by offset.  User pointers
//! inside the arguments are only touched through [`Ctx`], and every array
//! length is bounded before anything is allocated.

use super::kms::*;
use super::modes::Mode;
use super::*;
use crate::fs::{File, O_CLOEXEC, O_RDWR};

/// What the ioctl code needs from the calling process.
pub trait Ctx {
    fn read(&self, addr: u64, out: &mut [u8]) -> Result<(), Errno>;
    fn write(&self, addr: u64, data: &[u8]) -> Result<(), Errno>;
    /// Install `f` in the caller's descriptor table.
    fn install(&self, f: Arc<File>, cloexec: bool) -> Result<u32, Errno>;
    fn file(&self, fd: u32) -> Result<Arc<File>, Errno>;
}

/// The argument buffer.  Reads beyond the buffer give 0, writes are dropped:
/// a user-space struct shorter than ours (older library) just works.
pub(super) struct Args {
    pub(super) b: Vec<u8>,
}

impl Args {
    pub(super) fn u32(&self, o: usize) -> u32 {
        self.b.get(o..o + 4).map(|s| u32::from_le_bytes(s.try_into().unwrap())).unwrap_or(0)
    }
    pub(super) fn i32(&self, o: usize) -> i32 {
        self.u32(o) as i32
    }
    pub(super) fn u64(&self, o: usize) -> u64 {
        self.b.get(o..o + 8).map(|s| u64::from_le_bytes(s.try_into().unwrap())).unwrap_or(0)
    }
    pub(super) fn set32(&mut self, o: usize, v: u32) {
        if let Some(s) = self.b.get_mut(o..o + 4) {
            s.copy_from_slice(&v.to_le_bytes());
        }
    }
    pub(super) fn set64(&mut self, o: usize, v: u64) {
        if let Some(s) = self.b.get_mut(o..o + 8) {
            s.copy_from_slice(&v.to_le_bytes());
        }
    }
    pub(super) fn bytes(&mut self, o: usize, data: &[u8]) {
        if let Some(s) = self.b.get_mut(o..o + data.len()) {
            s.copy_from_slice(data);
        }
    }
}

const IOC_WRITE: u32 = 1;
const IOC_READ: u32 = 2;

// Ioctl numbers (the 'd' type, `drm.h`).
const NR_VERSION: u32 = 0x00;
const NR_GET_UNIQUE: u32 = 0x01;
const NR_GET_MAGIC: u32 = 0x02;
const NR_SET_VERSION: u32 = 0x07;
const NR_GEM_CLOSE: u32 = 0x09;
const NR_GET_CAP: u32 = 0x0c;
const NR_SET_CLIENT_CAP: u32 = 0x0d;
const NR_AUTH_MAGIC: u32 = 0x11;
const NR_SET_MASTER: u32 = 0x1e;
const NR_DROP_MASTER: u32 = 0x1f;
const NR_PRIME_HANDLE_TO_FD: u32 = 0x2d;
const NR_PRIME_FD_TO_HANDLE: u32 = 0x2e;
const NR_WAIT_VBLANK: u32 = 0x3a;
const NR_CRTC_GET_SEQUENCE: u32 = 0x3b;
const NR_GETRESOURCES: u32 = 0xa0;
const NR_GETCRTC: u32 = 0xa1;
const NR_SETCRTC: u32 = 0xa2;
const NR_CURSOR: u32 = 0xa3;
const NR_GETGAMMA: u32 = 0xa4;
const NR_SETGAMMA: u32 = 0xa5;
const NR_GETENCODER: u32 = 0xa6;
const NR_GETCONNECTOR: u32 = 0xa7;
const NR_GETPROPERTY: u32 = 0xaa;
const NR_SETPROPERTY: u32 = 0xab;
const NR_GETPROPBLOB: u32 = 0xac;
const NR_GETFB: u32 = 0xad;
const NR_ADDFB: u32 = 0xae;
const NR_RMFB: u32 = 0xaf;
const NR_PAGE_FLIP: u32 = 0xb0;
const NR_DIRTYFB: u32 = 0xb1;
const NR_CREATE_DUMB: u32 = 0xb2;
const NR_MAP_DUMB: u32 = 0xb3;
const NR_DESTROY_DUMB: u32 = 0xb4;
const NR_GETPLANERESOURCES: u32 = 0xb5;
const NR_GETPLANE: u32 = 0xb6;
const NR_SETPLANE: u32 = 0xb7;
const NR_ADDFB2: u32 = 0xb8;
const NR_OBJ_GETPROPERTIES: u32 = 0xb9;
const NR_OBJ_SETPROPERTY: u32 = 0xba;
const NR_CURSOR2: u32 = 0xbb;
const NR_ATOMIC: u32 = 0xbc;
const NR_CREATEPROPBLOB: u32 = 0xbd;
const NR_DESTROYPROPBLOB: u32 = 0xbe;
// DRM leases (`DRM_IOCTL_MODE_{CREATE_LEASE,LIST_LESSEES,GET_LEASE,REVOKE_LEASE}`): not implemented.
const NR_CREATE_LEASE: u32 = 0xc6;
const NR_LIST_LESSEES: u32 = 0xc7;
const NR_GET_LEASE: u32 = 0xc8;
const NR_REVOKE_LEASE: u32 = 0xc9;
const NR_GETFB2: u32 = 0xce;
const NR_CLOSEFB: u32 = 0xd0;
const NR_SET_CLIENT_NAME: u32 = 0xd1;

const CAP_DUMB_BUFFER: u64 = 1;
const CAP_VBLANK_HIGH_CRTC: u64 = 2;
const CAP_DUMB_PREFERRED_DEPTH: u64 = 3;
const CAP_DUMB_PREFER_SHADOW: u64 = 4;
const CAP_PRIME: u64 = 5;
const CAP_TIMESTAMP_MONOTONIC: u64 = 6;
const CAP_ASYNC_PAGE_FLIP: u64 = 7;
const CAP_CURSOR_WIDTH: u64 = 8;
const CAP_CURSOR_HEIGHT: u64 = 9;
const CAP_ADDFB2_MODIFIERS: u64 = 0x10;
const CAP_PAGE_FLIP_TARGET: u64 = 0x11;
const CAP_CRTC_IN_VBLANK_EVENT: u64 = 0x12;
const CAP_SYNCOBJ: u64 = 0x13;
const CAP_SYNCOBJ_TIMELINE: u64 = 0x14;
const CAP_ATOMIC_ASYNC_PAGE_FLIP: u64 = 0x15;

const CLIENT_CAP_STEREO_3D: u64 = 1;
const CLIENT_CAP_UNIVERSAL_PLANES: u64 = 2;
const CLIENT_CAP_ATOMIC: u64 = 3;
const CLIENT_CAP_ASPECT_RATIO: u64 = 4;
const CLIENT_CAP_WRITEBACK_CONNECTORS: u64 = 5;

const MODE_FB_MODIFIERS: u32 = 2;
const MODIFIER_INVALID: u64 = 0x00ff_ffff_ffff_ffff;
const MAX_ATOMIC_OBJS: usize = 64;
const MAX_ATOMIC_PROPS: usize = 1024;

/// Handle one ioctl.  `req` is the full request number, `arg` the user pointer.
pub fn ioctl(f: &DrmFile, ctx: &dyn Ctx, req: u32, arg: u64) -> Result<u64, Errno> {
    let dir = req >> 30;
    let size = (req >> 16 & 0x3fff) as usize;
    if (req >> 8) & 0xff != b'd' as u32 {
        return Err(ENOTTY);
    }
    let nr = req & 0xff;
    // Arguments larger than any real request are refused rather than copied.
    if size > 1024 {
        return Err(EINVAL);
    }
    // Render nodes only expose the buffer-sharing subset.
    if f.render && !(0x40..0xa0).contains(&nr) && !matches!(nr, NR_VERSION | NR_GET_CAP | NR_GEM_CLOSE | NR_PRIME_HANDLE_TO_FD | NR_PRIME_FD_TO_HANDLE | NR_SET_CLIENT_NAME) && !super::sync::is_syncobj_nr(nr) {
        return Err(EACCES);
    }
    let mut a = Args { b: alloc::vec![0u8; size.max(256)] };
    if dir & IOC_WRITE != 0 && size > 0 {
        ctx.read(arg, &mut a.b[..size])?;
    }
    let ret = dispatch(f, ctx, nr, &mut a);
    if super::TRACE.load(core::sync::atomic::Ordering::Relaxed) {
        println!("drm: ioctl {:#x} -> {:?}", nr, ret.as_ref().map_err(|e| e.0));
    }
    let ret = ret?;
    if dir & IOC_READ != 0 && size > 0 {
        ctx.write(arg, &a.b[..size])?;
    }
    Ok(ret)
}

fn need_master(f: &DrmFile) -> Result<(), Errno> {
    if f.is_master() { Ok(()) } else { Err(EACCES) }
}

fn dispatch(f: &DrmFile, ctx: &dyn Ctx, nr: u32, a: &mut Args) -> Result<u64, Errno> {
    let drv = &f.dev.drv;
    match nr {
        NR_VERSION => {
            let info = drv.info();
            a.set32(0, info.version.0 as u32);
            a.set32(4, info.version.1 as u32);
            a.set32(8, info.version.2 as u32);
            for (len_at, ptr_at, text) in [(16, 24, info.name), (32, 40, info.date), (48, 56, info.desc)] {
                let (cap, ptr) = (a.u64(len_at) as usize, a.u64(ptr_at));
                let n = cap.min(text.len());
                if n > 0 {
                    ctx.write(ptr, &text.as_bytes()[..n])?;
                }
                a.set64(len_at, text.len() as u64);
            }
            Ok(0)
        }
        NR_GET_UNIQUE => {
            let id = drv.bus_id();
            let (cap, ptr) = (a.u64(0) as usize, a.u64(8));
            let n = cap.min(id.len());
            if n > 0 {
                ctx.write(ptr, &id.as_bytes()[..n])?;
            }
            a.set64(0, id.len() as u64);
            Ok(0)
        }
        NR_GET_MAGIC => {
            a.set32(0, f.get_magic());
            Ok(0)
        }
        NR_AUTH_MAGIC => {
            need_master(f)?;
            f.auth_magic(a.u32(0)).map(|_| 0)
        }
        NR_SET_VERSION => {
            // drm_set_version { di_major, di_minor, dd_major, dd_minor }: report what we are.
            let v = drv.info().version;
            a.set32(0, 1);
            a.set32(4, 4);
            a.set32(8, v.0 as u32);
            a.set32(12, v.1 as u32);
            Ok(0)
        }
        NR_GEM_CLOSE => f.close_handle(a.u32(0)).map(|_| 0),
        NR_GET_CAP => {
            let v = match a.u64(0) {
                CAP_DUMB_BUFFER | CAP_VBLANK_HIGH_CRTC | CAP_TIMESTAMP_MONOTONIC | CAP_ADDFB2_MODIFIERS | CAP_CRTC_IN_VBLANK_EVENT | CAP_SYNCOBJ | CAP_SYNCOBJ_TIMELINE => 1,
                CAP_DUMB_PREFERRED_DEPTH => 24,
                CAP_DUMB_PREFER_SHADOW | CAP_ASYNC_PAGE_FLIP | CAP_PAGE_FLIP_TARGET | CAP_ATOMIC_ASYNC_PAGE_FLIP => 0,
                CAP_PRIME => 3,
                CAP_CURSOR_WIDTH | CAP_CURSOR_HEIGHT => drv.cursor_size() as u64,
                _ => return Err(EINVAL),
            };
            a.set64(8, v);
            Ok(0)
        }
        NR_SET_CLIENT_CAP => {
            let v = a.u64(8);
            let mut st = f.st.lock();
            match a.u64(0) {
                CLIENT_CAP_STEREO_3D => return Err(EOPNOTSUPP),
                CLIENT_CAP_UNIVERSAL_PLANES if v <= 1 => st.universal_planes = v == 1,
                CLIENT_CAP_ATOMIC if (1..=2).contains(&v) => {
                    st.atomic = true;
                    st.universal_planes = true;
                    st.aspect_ratio = true;
                }
                CLIENT_CAP_ATOMIC if v == 0 => st.atomic = false,
                CLIENT_CAP_ASPECT_RATIO if v <= 1 => st.aspect_ratio = v == 1,
                CLIENT_CAP_WRITEBACK_CONNECTORS if v <= 1 && st.atomic => st.writeback = v == 1,
                _ => return Err(EINVAL),
            }
            Ok(0)
        }
        NR_SET_CLIENT_NAME => Ok(0),
        NR_SET_MASTER => f.set_master().map(|_| 0),
        NR_DROP_MASTER => f.drop_master().map(|_| 0),
        NR_PRIME_HANDLE_TO_FD => {
            let gem = f.gem(a.u32(0))?;
            let flags = a.u32(4);
            if flags & !(O_CLOEXEC | O_RDWR) != 0 {
                return Err(EINVAL);
            }
            // An exported buffer may be handed to another virtio device: give its host resource a UUID (virtio-gpu RESOURCE_UUID).
            if let Some(g) = gem.dev.gpu3d() {
                g.assign_uuid(&gem)?;
            }
            let file = File::object(Arc::new(DmaBuf { gem }), O_RDWR);
            let fd = ctx.install(file, flags & O_CLOEXEC != 0)?;
            a.set32(8, fd);
            Ok(0)
        }
        NR_PRIME_FD_TO_HANDLE => {
            let file = ctx.file(a.i32(8) as u32)?;
            let buf = file.as_object::<DmaBuf>().ok_or(EINVAL)?;
            // A buffer of another device cannot be used here.
            if !core::ptr::addr_eq(Arc::as_ptr(&buf.gem.dev), Arc::as_ptr(&f.dev.drv)) {
                return Err(EINVAL);
            }
            let h = f.add_handle(&buf.gem)?;
            a.set32(0, h);
            Ok(0)
        }
        n if super::sync::is_syncobj_nr(n) => super::sync::syncobj_ioctl(f, ctx, n, a),
        // The driver-private range (`DRM_COMMAND_BASE` = 0x40): virtio-gpu 3D (virtgpu_drm.h).
        n if (0x40..0xa0).contains(&n) => super::virtgpu::ioctl(f, ctx, n, a),
        NR_WAIT_VBLANK => wait_vblank(f, a),
        NR_CRTC_GET_SEQUENCE => {
            let k = f.dev.kms.lock();
            let Some(Obj::Crtc(i)) = k.lookup(a.u32(0)) else { return Err(ENOENT) };
            let (ns, seq) = k.current_sequence(i, pic::now_ns());
            a.set32(4, k.outs[i].crtc.active as u32);
            a.set64(8, seq as u64);
            a.set64(16, ns);
            Ok(0)
        }
        // --- everything below is mode setting -------------------------------
        NR_GETRESOURCES => get_resources(f, ctx, a),
        NR_GETCRTC => get_crtc(f, ctx, a),
        NR_SETCRTC => set_crtc(f, ctx, a),
        NR_CURSOR | NR_CURSOR2 => cursor(f, a, nr == NR_CURSOR2),
        NR_GETGAMMA | NR_SETGAMMA => Err(EINVAL),
        NR_GETENCODER => {
            let k = f.dev.kms.lock();
            let Some(Obj::Encoder(i)) = k.lookup(a.u32(0)) else { return Err(ENOENT) };
            a.set32(4, 5); // DRM_MODE_ENCODER_VIRTUAL
            a.set32(8, k.outs[i].conn.crtc);
            a.set32(12, 1 << i);
            a.set32(16, 0);
            Ok(0)
        }
        NR_GETCONNECTOR => get_connector(f, ctx, a),
        NR_GETPROPERTY => get_property(ctx, a),
        NR_SETPROPERTY => {
            need_master(f)?;
            let (v, p, id) = (a.u64(0), a.u32(8), a.u32(12));
            set_properties(f, &[(id, p, v)], true, false, false, None)
        }
        NR_GETPROPBLOB => {
            let k = f.dev.kms.lock();
            let b = k.blobs.get(&a.u32(0)).ok_or(ENOENT)?;
            let (cap, ptr) = (a.u32(4) as usize, a.u64(8));
            if cap >= b.data.len() && !b.data.is_empty() {
                ctx.write(ptr, &b.data)?;
            }
            a.set32(4, b.data.len() as u32);
            Ok(0)
        }
        NR_ADDFB => add_fb(f, a, false),
        NR_ADDFB2 => add_fb(f, a, true),
        NR_RMFB | NR_CLOSEFB => rm_fb(f, a.u32(0), nr == NR_CLOSEFB),
        NR_GETFB | NR_GETFB2 => get_fb(f, a, nr == NR_GETFB2),
        NR_PAGE_FLIP => page_flip(f, a),
        NR_DIRTYFB => dirty_fb(f, ctx, a),
        NR_CREATE_DUMB => {
            if f.render {
                return Err(EACCES);
            }
            let (h, w, bpp) = (a.u32(0), a.u32(4), a.u32(8));
            let (handle, pitch, size) = f.create_dumb(w, h, bpp)?;
            a.set32(16, handle);
            a.set32(20, pitch);
            a.set64(24, size);
            Ok(0)
        }
        NR_MAP_DUMB => {
            let gem = f.gem(a.u32(0))?;
            a.set64(8, gem.id << 32);
            Ok(0)
        }
        NR_DESTROY_DUMB => f.close_handle(a.u32(0)).map(|_| 0),
        NR_GETPLANERESOURCES => {
            let k = f.dev.kms.lock();
            let ids: Vec<u32> = if f.st.lock().universal_planes {
                (0..k.outputs()).flat_map(|i| [plane_id(i, false), plane_id(i, true)]).collect()
            } else {
                Vec::new()
            };
            put_u32s(ctx, a.u64(0), a.u32(8), &ids)?;
            a.set32(8, ids.len() as u32);
            Ok(0)
        }
        NR_GETPLANE => get_plane(f, ctx, a),
        NR_SETPLANE => set_plane(f, a),
        NR_OBJ_GETPROPERTIES => obj_get_properties(f, ctx, a),
        NR_OBJ_SETPROPERTY => {
            need_master(f)?;
            let (v, p, id) = (a.u64(0), a.u32(8), a.u32(12));
            set_properties(f, &[(id, p, v)], true, false, false, None)
        }
        NR_ATOMIC => atomic(f, ctx, a),
        NR_CREATEPROPBLOB => {
            let len = a.u32(8) as usize;
            if len == 0 || len > 65536 {
                return Err(EINVAL);
            }
            let mut data = alloc::vec![0u8; len];
            ctx.read(a.u64(0), &mut data)?;
            // Lock order everywhere else: KMS lock, then the file state.
            let mut k = f.dev.kms.lock();
            let mut st = f.st.lock();
            if st.blobs.len() >= f.limits().1 as usize {
                return Err(ENOMEM);
            }
            let id = k.new_blob(data, f.id)?;
            st.blobs.push(id);
            a.set32(12, id);
            Ok(0)
        }
        NR_DESTROYPROPBLOB => {
            let id = a.u32(0);
            let mut k = f.dev.kms.lock();
            let mut st = f.st.lock();
            let pos = st.blobs.iter().position(|b| *b == id).ok_or(EINVAL)?;
            st.blobs.remove(pos);
            k.blobs.remove(&id);
            Ok(0)
        }
        // Leases are not supported.  EOPNOTSUPP (not ENOTTY, which means "no such ioctl") is the
        // answer Linux gives and the one libdrm users such as wlroots take as "fall back to
        // opening the device node again and authenticating with GET_MAGIC / AUTH_MAGIC".
        NR_CREATE_LEASE | NR_LIST_LESSEES | NR_GET_LEASE | NR_REVOKE_LEASE => Err(EOPNOTSUPP),
        _ => Err(ENOTTY),
    }
}

/// Write `values` to the user array `ptr` if it has room (`cap` entries).
fn put_u32s(ctx: &dyn Ctx, ptr: u64, cap: u32, values: &[u32]) -> Result<(), Errno> {
    if cap as usize >= values.len() && !values.is_empty() {
        let mut b = Vec::with_capacity(values.len() * 4);
        values.iter().for_each(|v| b.extend_from_slice(&v.to_le_bytes()));
        ctx.write(ptr, &b)?;
    }
    Ok(())
}

fn put_u64s(ctx: &dyn Ctx, ptr: u64, cap: u32, values: &[u64]) -> Result<(), Errno> {
    if cap as usize >= values.len() && !values.is_empty() {
        let mut b = Vec::with_capacity(values.len() * 8);
        values.iter().for_each(|v| b.extend_from_slice(&v.to_le_bytes()));
        ctx.write(ptr, &b)?;
    }
    Ok(())
}

fn read_u32s(ctx: &dyn Ctx, ptr: u64, n: usize) -> Result<Vec<u32>, Errno> {
    let mut raw = alloc::vec![0u8; n.checked_mul(4).ok_or(EINVAL)?];
    if n > 0 {
        ctx.read(ptr, &mut raw)?;
    }
    Ok(raw.chunks_exact(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect())
}

// ---------------------------------------------------------------------------
// Vblank.
// ---------------------------------------------------------------------------

fn wait_vblank(f: &DrmFile, a: &mut Args) -> Result<u64, Errno> {
    const RELATIVE: u32 = 1;
    const EVENT: u32 = 0x0400_0000;
    const NEXTONMISS: u32 = 0x1000_0000;
    const SECONDARY: u32 = 0x2000_0000;
    const FLIP: u32 = 0x0800_0000;
    let typ = a.u32(0);
    if typ & FLIP != 0 {
        return Err(EINVAL);
    }
    let crtc = if typ & 0x3e != 0 { ((typ & 0x3e) >> 1) as usize } else if typ & SECONDARY != 0 { 1 } else { 0 };
    let want = a.u32(4);
    let user_data = a.u64(8);
    let (due, seq, crtc_id_v) = {
        let k = f.dev.kms.lock();
        if crtc >= k.outputs() || !k.outs[crtc].crtc.active {
            return Err(EINVAL);
        }
        let period = k.outs[crtc].crtc.mode.map(|m| m.frame_ns()).unwrap_or(16_666_667);
        let cur = pic::now_ns() / period;
        let mut target = if typ & RELATIVE != 0 { cur.saturating_add(want as u64) } else { want as u64 };
        if target < cur && typ & NEXTONMISS != 0 {
            target = cur + 1;
        }
        // A target in the past (without NEXTONMISS) is answered at once with the current vblank.
        let target = target.max(cur);
        (target * period, target as u32, crtc_id(crtc))
    };
    if typ & EVENT != 0 {
        let ev = event_bytes(EVENT_VBLANK, user_data, due, seq, crtc_id_v);
        f.push_event(due, ev)?;
        a.set32(4, seq);
        return Ok(0);
    }
    // Wait for it (a blocking call; the timer tick wakes us).
    loop {
        if pic::now_ns() >= due {
            break;
        }
        if crate::task::signal::pending() {
            return Err(EINTR);
        }
        fs::POLL_WQ.sleep_until(Some(pic::ticks() + 1));
    }
    a.set32(0, typ & !(RELATIVE | EVENT | NEXTONMISS));
    a.set32(4, seq);
    a.set64(8, due / 1_000_000_000);
    a.set64(16, due % 1_000_000_000 / 1000);
    Ok(0)
}

// ---------------------------------------------------------------------------
// Resources and objects.
// ---------------------------------------------------------------------------

fn get_resources(f: &DrmFile, ctx: &dyn Ctx, a: &mut Args) -> Result<u64, Errno> {
    let k = f.dev.kms.lock();
    let n = k.outputs();
    let fbs: Vec<u32> = f.st.lock().fbs.clone();
    let crtcs: Vec<u32> = (0..n).map(crtc_id).collect();
    let conns: Vec<u32> = (0..n).map(connector_id).collect();
    let encs: Vec<u32> = (0..n).map(encoder_id).collect();
    put_u32s(ctx, a.u64(0), a.u32(32), &fbs)?;
    put_u32s(ctx, a.u64(8), a.u32(36), &crtcs)?;
    put_u32s(ctx, a.u64(16), a.u32(40), &conns)?;
    put_u32s(ctx, a.u64(24), a.u32(44), &encs)?;
    a.set32(32, fbs.len() as u32);
    a.set32(36, n as u32);
    a.set32(40, n as u32);
    a.set32(44, n as u32);
    let (min_w, max_w, min_h, max_h) = k.limits;
    a.set32(48, min_w);
    a.set32(52, max_w);
    a.set32(56, min_h);
    a.set32(60, max_h);
    Ok(0)
}

fn get_crtc(f: &DrmFile, _ctx: &dyn Ctx, a: &mut Args) -> Result<u64, Errno> {
    let k = f.dev.kms.lock();
    let Some(Obj::Crtc(i)) = k.lookup(a.u32(12)) else { return Err(ENOENT) };
    let o = &k.outs[i];
    a.set32(16, o.primary.fb);
    a.set32(20, o.primary.src[0] >> 16);
    a.set32(24, o.primary.src[1] >> 16);
    a.set32(28, 0);
    match (o.crtc.active, o.crtc.mode) {
        (true, Some(m)) => {
            a.set32(32, 1);
            a.bytes(36, &m.to_user());
        }
        _ => a.set32(32, 0),
    }
    Ok(0)
}

fn set_crtc(f: &DrmFile, ctx: &dyn Ctx, a: &mut Args) -> Result<u64, Errno> {
    need_master(f)?;
    let drv = f.dev.drv.clone();
    let mut k = f.dev.kms.lock();
    let Some(Obj::Crtc(i)) = k.lookup(a.u32(12)) else { return Err(ENOENT) };
    let (fb_id, x, y) = (a.u32(16), a.u32(20), a.u32(24));
    let count = a.u32(8) as usize;
    if count > 16 {
        return Err(EINVAL);
    }
    let mut new = k.outs.clone();
    let mut old_blob = 0;
    if fb_id == 0 {
        // Disable the CRTC.
        new[i].crtc.active = false;
        new[i].primary = PlaneSt::default();
        new[i].conn.crtc = 0;
        old_blob = new[i].crtc.mode_blob;
        new[i].crtc.mode_blob = 0;
    } else {
        let fb = k.fbs.get(&fb_id).ok_or(ENOENT)?;
        let mode = if a.u32(32) != 0 {
            Mode::from_user(&a.b[36..36 + super::modes::USER_SIZE]).ok_or(EINVAL)?
        } else {
            new[i].crtc.mode.ok_or(EINVAL)?
        };
        let connectors = read_u32s(ctx, a.u64(0), count)?;
        for c in &connectors {
            match k.lookup(*c) {
                Some(Obj::Connector(j)) if j == i => {}
                Some(Obj::Connector(_)) => return Err(EINVAL),
                _ => return Err(ENOENT),
            }
        }
        if connectors.is_empty() && new[i].conn.crtc == 0 {
            return Err(EINVAL);
        }
        let (w, h) = (mode.hdisplay as u32, mode.vdisplay as u32);
        let _ = fb;
        new[i].crtc.active = true;
        if new[i].crtc.mode.is_none_or(|c| !c.same_timing(&mode)) {
            old_blob = new[i].crtc.mode_blob;
            new[i].crtc.mode_blob = 0; // filled in below once the commit succeeded
        }
        new[i].crtc.mode = Some(mode);
        new[i].conn.crtc = crtc_id(i);
        new[i].primary = PlaneSt { crtc: crtc_id(i), fb: fb_id, src: [x << 16, y << 16, w << 16, h << 16], cx: 0, cy: 0, cw: w, ch: h };
    }
    let mut touched = alloc::vec![0u8; new.len()];
    touched[i] = T_MAIN | T_ANY;
    let c = Commit { test_only: false, allow_modeset: true, nonblocking: false, event: None };
    k.commit(f, new, &touched, &c)?;
    // The mode blob that SETCRTC made earlier is replaced (user-made blobs stay).
    if old_blob != 0 && k.blobs.get(&old_blob).is_some_and(|b| b.owner == u64::MAX) {
        k.blobs.remove(&old_blob);
    }
    if k.outs[i].crtc.active {
        if k.outs[i].crtc.mode_blob == 0 {
            if let Some(m) = k.outs[i].crtc.mode {
                let id = k.new_blob(m.to_user().to_vec(), u64::MAX).unwrap_or(0);
                k.outs[i].crtc.mode_blob = id;
            }
        }
        k.note_graphics();
    }
    drop(drv);
    Ok(0)
}

fn cursor(f: &DrmFile, a: &mut Args, v2: bool) -> Result<u64, Errno> {
    need_master(f)?;
    const BO: u32 = 1;
    const MOVE: u32 = 2;
    let flags = a.u32(0);
    if flags & !(BO | MOVE) != 0 {
        return Err(EINVAL);
    }
    let (x, y, w, h, handle) = (a.i32(8), a.i32(12), a.u32(16), a.u32(20), a.u32(24));
    let mut k = f.dev.kms.lock();
    let Some(Obj::Crtc(i)) = k.lookup(a.u32(4)) else { return Err(ENOENT) };
    let mut new = k.outs.clone();
    let mut touched = alloc::vec![0u8; new.len()];
    touched[i] = T_ANY;
    if flags & BO != 0 {
        let old = core::mem::replace(&mut k.cursor_fb[i], 0);
        if handle == 0 {
            new[i].cursor = PlaneSt::default();
        } else {
            if w == 0 || h == 0 || w > k.cursor_size || h > k.cursor_size {
                return Err(EINVAL);
            }
            let gem = f.gem(handle)?;
            let fb = Fb { gem: gem.clone(), w, h, fourcc: FOURCC_ARGB8888, pitch: gem.pitch.max(w * 4), offset: 0, owner: f.id };
            if !Kms::fb_geometry_ok(&fb) {
                k.cursor_fb[i] = old;
                return Err(EINVAL);
            }
            let id = k.add_fb(fb)?;
            k.cursor_fb[i] = id;
            k.hot[i] = if v2 { (a.i32(28), a.i32(32)) } else { (0, 0) };
            let pos = if flags & MOVE != 0 { (x, y) } else { (new[i].cursor.cx, new[i].cursor.cy) };
            new[i].cursor = PlaneSt { crtc: crtc_id(i), fb: id, src: [0, 0, w << 16, h << 16], cx: pos.0, cy: pos.1, cw: w, ch: h };
            touched[i] |= T_CURSOR;
        }
        let c = Commit { test_only: false, allow_modeset: true, nonblocking: false, event: None };
        let r = k.commit(f, new, &touched, &c);
        if old != 0 {
            k.fbs.remove(&old);
        }
        if r.is_err() && k.cursor_fb[i] != 0 {
            let id = core::mem::replace(&mut k.cursor_fb[i], 0);
            k.fbs.remove(&id);
        }
        return r.map(|_| 0);
    }
    if flags & MOVE != 0 {
        if new[i].cursor.fb != 0 {
            new[i].cursor.cx = x;
            new[i].cursor.cy = y;
        } else {
            return Ok(0);
        }
        let c = Commit { test_only: false, allow_modeset: true, nonblocking: false, event: None };
        return k.commit(f, new, &touched, &c).map(|_| 0);
    }
    Ok(0)
}

fn get_connector(f: &DrmFile, ctx: &dyn Ctx, a: &mut Args) -> Result<u64, Errno> {
    let drv = f.dev.drv.clone();
    let mut k = f.dev.kms.lock();
    let Some(Obj::Connector(i)) = k.lookup(a.u32(48)) else { return Err(ENOENT) };
    let info = k.probe(&drv, i);
    let atomic = f.st.lock().atomic;
    let props: Vec<u32> = k.props_of(Obj::Connector(i)).into_iter().filter(|p| atomic || prop(*p).is_some_and(|d| d.flags & 0x8000_0000 == 0)).collect();
    let values: Vec<u64> = props.iter().map(|p| k.value_of(Obj::Connector(i), *p).unwrap_or(0)).collect();
    let nmodes = info.modes.len();
    let cap_modes = a.u32(32) as usize;
    if cap_modes >= nmodes && nmodes > 0 {
        let mut b = Vec::with_capacity(nmodes * super::modes::USER_SIZE);
        for m in &info.modes {
            b.extend_from_slice(&m.to_user());
        }
        ctx.write(a.u64(8), &b)?;
    }
    put_u32s(ctx, a.u64(0), a.u32(40), &[encoder_id(i)])?;
    put_u32s(ctx, a.u64(16), a.u32(36), &props)?;
    put_u64s(ctx, a.u64(24), a.u32(36), &values)?;
    a.set32(32, nmodes as u32);
    a.set32(36, props.len() as u32);
    a.set32(40, 1);
    a.set32(44, if k.outs[i].conn.crtc != 0 { encoder_id(i) } else { 0 });
    a.set32(52, info.typ);
    a.set32(56, i as u32 + 1);
    a.set32(60, if info.connected { 1 } else { 2 });
    a.set32(64, info.mm_width);
    a.set32(68, info.mm_height);
    a.set32(72, 1);
    Ok(0)
}

fn get_property(ctx: &dyn Ctx, a: &mut Args) -> Result<u64, Errno> {
    let def = prop(a.u32(16)).ok_or(ENOENT)?;
    a.set32(20, def.flags);
    let mut name = [0u8; 32];
    name[..def.name.len()].copy_from_slice(def.name.as_bytes());
    a.bytes(24, &name);
    put_u64s(ctx, a.u64(0), a.u32(56), def.values)?;
    a.set32(56, def.values.len() as u32);
    if a.u32(60) as usize >= def.enums.len() && !def.enums.is_empty() {
        let mut b = Vec::new();
        for (v, n) in def.enums {
            b.extend_from_slice(&v.to_le_bytes());
            let mut nm = [0u8; 32];
            nm[..n.len()].copy_from_slice(n.as_bytes());
            b.extend_from_slice(&nm);
        }
        ctx.write(a.u64(8), &b)?;
    }
    a.set32(60, def.enums.len() as u32);
    Ok(0)
}

fn obj_get_properties(f: &DrmFile, ctx: &dyn Ctx, a: &mut Args) -> Result<u64, Errno> {
    let k = f.dev.kms.lock();
    let obj = k.lookup(a.u32(20)).ok_or(ENOENT)?;
    let want = a.u32(24);
    if want != 0 && want != obj.kind() {
        return Err(EINVAL);
    }
    let atomic = f.st.lock().atomic;
    let props: Vec<u32> = k.props_of(obj).into_iter().filter(|p| atomic || prop(*p).is_some_and(|d| d.flags & 0x8000_0000 == 0)).collect();
    let values: Vec<u64> = props.iter().map(|p| k.value_of(obj, *p).unwrap_or(0)).collect();
    put_u32s(ctx, a.u64(0), a.u32(16), &props)?;
    put_u64s(ctx, a.u64(8), a.u32(16), &values)?;
    a.set32(16, props.len() as u32);
    Ok(0)
}

fn get_plane(f: &DrmFile, ctx: &dyn Ctx, a: &mut Args) -> Result<u64, Errno> {
    let k = f.dev.kms.lock();
    let Some(Obj::Plane(i, c)) = k.lookup(a.u32(0)) else { return Err(ENOENT) };
    let pl = if c { &k.outs[i].cursor } else { &k.outs[i].primary };
    a.set32(4, pl.crtc);
    a.set32(8, pl.fb);
    a.set32(12, 1 << i);
    a.set32(16, 0);
    let formats: &[u32] = if c { &[FOURCC_ARGB8888] } else { f.dev.drv.formats() };
    put_u32s(ctx, a.u64(24), a.u32(20), formats)?;
    a.set32(20, formats.len() as u32);
    Ok(0)
}

fn set_plane(f: &DrmFile, a: &mut Args) -> Result<u64, Errno> {
    need_master(f)?;
    let mut k = f.dev.kms.lock();
    let Some(Obj::Plane(i, c)) = k.lookup(a.u32(0)) else { return Err(ENOENT) };
    let (crtc, fb) = (a.u32(4), a.u32(8));
    let mut new = k.outs.clone();
    let mut touched = alloc::vec![0u8; new.len()];
    touched[i] = T_ANY | if c { T_CURSOR } else { T_MAIN };
    let pl = if c { &mut new[i].cursor } else { &mut new[i].primary };
    if fb == 0 || crtc == 0 {
        *pl = PlaneSt::default();
    } else {
        if k.lookup(crtc) != Some(Obj::Crtc(i)) {
            return Err(ENOENT);
        }
        if !k.fbs.contains_key(&fb) {
            return Err(ENOENT);
        }
        let (cw, ch) = (a.u32(24), a.u32(28));
        if cw > i32::MAX as u32 || ch > i32::MAX as u32 {
            return Err(EINVAL);
        }
        // Note the field order of struct drm_mode_set_plane: src_h before src_w.
        *pl = PlaneSt { crtc, fb, src: [a.u32(32), a.u32(36), a.u32(44), a.u32(40)], cx: a.i32(16), cy: a.i32(20), cw, ch };
    }
    let cmt = Commit { test_only: false, allow_modeset: true, nonblocking: false, event: None };
    k.commit(f, new, &touched, &cmt)?;
    if new_active(&k, i) {
        k.note_graphics();
    }
    Ok(0)
}

fn new_active(k: &Kms, i: usize) -> bool {
    k.outs[i].crtc.active
}

// ---------------------------------------------------------------------------
// Framebuffers.
// ---------------------------------------------------------------------------

fn add_fb(f: &DrmFile, a: &mut Args, v2: bool) -> Result<u64, Errno> {
    let (width, height) = (a.u32(4), a.u32(8));
    let (fourcc, handle, pitch, offset);
    if v2 {
        fourcc = a.u32(12);
        let flags = a.u32(16);
        if flags & !MODE_FB_MODIFIERS != 0 {
            return Err(EINVAL);
        }
        if flags & MODE_FB_MODIFIERS != 0 && !matches!(a.u64(72), 0 | MODIFIER_INVALID) {
            return Err(EINVAL);
        }
        // Single-plane formats only.
        if (1..4).any(|p| a.u32(20 + 4 * p) != 0 || a.u32(36 + 4 * p) != 0 || a.u32(52 + 4 * p) != 0) {
            return Err(EINVAL);
        }
        (handle, pitch, offset) = (a.u32(20), a.u32(36), a.u32(52));
    } else {
        let (bpp, depth) = (a.u32(16), a.u32(20));
        fourcc = match (bpp, depth) {
            (32, 24) => FOURCC_XRGB8888,
            (32, 32) => FOURCC_ARGB8888,
            _ => return Err(EINVAL),
        };
        (handle, pitch, offset) = (a.u32(24), a.u32(12), 0);
    }
    if !f.dev.drv.formats().contains(&fourcc) && fourcc != FOURCC_ARGB8888 {
        return Err(EINVAL);
    }
    let (min_w, max_w, min_h, max_h) = f.dev.kms.lock().limits;
    if width == 0 || height == 0 || width > max_w.max(min_w) || height > max_h.max(min_h) {
        return Err(EINVAL);
    }
    let gem = f.gem(handle)?;
    let fb = Fb { gem, w: width, h: height, fourcc, pitch, offset, owner: f.id };
    if !Kms::fb_geometry_ok(&fb) {
        return Err(EINVAL);
    }
    let mut st = f.st.lock();
    if st.fbs.len() >= f.limits().2 {
        return Err(ENOMEM);
    }
    let id = f.dev.kms.lock().add_fb(fb)?;
    st.fbs.push(id);
    a.set32(0, id);
    Ok(0)
}

fn rm_fb(f: &DrmFile, id: u32, close: bool) -> Result<u64, Errno> {
    let mut st = f.st.lock();
    let pos = st.fbs.iter().position(|b| *b == id).ok_or(ENOENT)?;
    st.fbs.remove(pos);
    let mut k = f.dev.kms.lock();
    if close {
        // CLOSEFB: the object stays while it is shown.
        if let Some(fb) = k.fbs.get_mut(&id) {
            fb.owner = 0;
        }
        k.gc_orphans();
    } else {
        k.remove_fb(&f.dev.drv, id);
    }
    Ok(0)
}

fn get_fb(f: &DrmFile, a: &mut Args, v2: bool) -> Result<u64, Errno> {
    let master = f.is_master();
    let (gem, w, h, fourcc, pitch, offset) = {
        let k = f.dev.kms.lock();
        let fb = k.fbs.get(&a.u32(0)).ok_or(ENOENT)?;
        // A GEM handle to somebody else's framebuffer (the compositor's scanout) would let any client of the card node map and
        // read the screen: only the master or the file that made the framebuffer gets one (Linux: GETFB hides the handle).
        if fb.owner != f.id && !master {
            return Err(EACCES);
        }
        (fb.gem.clone(), fb.w, fb.h, fb.fourcc, fb.pitch, fb.offset)
    };
    let handle = f.add_handle(&gem)?;
    a.set32(4, w);
    a.set32(8, h);
    if v2 {
        a.set32(12, fourcc);
        a.set32(16, MODE_FB_MODIFIERS);
        a.set32(20, handle);
        a.set32(36, pitch);
        a.set32(52, offset);
        a.set64(72, 0);
    } else {
        a.set32(12, pitch);
        a.set32(16, 32);
        a.set32(20, if fourcc == FOURCC_ARGB8888 { 32 } else { 24 });
        a.set32(24, handle);
    }
    Ok(0)
}

fn dirty_fb(f: &DrmFile, ctx: &dyn Ctx, a: &mut Args) -> Result<u64, Errno> {
    need_master(f)?;
    let (id, n, ptr) = (a.u32(0), a.u32(12) as usize, a.u64(16));
    if n > 256 {
        return Err(EINVAL);
    }
    let mut clip: Option<(u32, u32, u32, u32)> = None;
    if n > 0 {
        let mut raw = alloc::vec![0u8; n * 8];
        ctx.read(ptr, &mut raw)?;
        for c in raw.chunks_exact(8) {
            let v = |i: usize| u16::from_le_bytes([c[i], c[i + 1]]) as u32;
            let (x1, y1, x2, y2) = (v(0), v(2), v(4), v(6));
            clip = Some(match clip {
                None => (x1, y1, x2, y2),
                Some(c) => (c.0.min(x1), c.1.min(y1), c.2.max(x2), c.3.max(y2)),
            });
        }
    }
    let drv = f.dev.drv.clone();
    let mut k = f.dev.kms.lock();
    if !k.fbs.contains_key(&id) {
        return Err(ENOENT);
    }
    for i in 0..k.outputs() {
        let o = &k.outs[i];
        if o.primary.fb != id || !o.crtc.active {
            continue;
        }
        let m = o.crtc.mode.ok_or(EINVAL)?;
        let (sx, sy) = (o.primary.src[0] >> 16, o.primary.src[1] >> 16);
        let (w, h) = (m.hdisplay as u32, m.vdisplay as u32);
        // Clip rectangle (framebuffer coordinates) to the visible window, in screen coordinates.
        let (x1, y1, x2, y2) = clip.unwrap_or((sx, sy, sx + w, sy + h));
        let (x1, y1) = (x1.max(sx) - sx, y1.max(sy) - sy);
        let (x2, y2) = (x2.min(sx.saturating_add(w)).saturating_sub(sx), y2.min(sy.saturating_add(h)).saturating_sub(sy));
        if x2 <= x1 || y2 <= y1 {
            continue;
        }
        if let Some(s) = k.hw_scan(i) {
            drv.flush(i, &s, Rect { x: x1, y: y1, w: x2 - x1, h: y2 - y1 })?;
        }
    }
    Ok(0)
}

fn page_flip(f: &DrmFile, a: &mut Args) -> Result<u64, Errno> {
    need_master(f)?;
    const EVENT: u32 = 1;
    let (fb_id, flags, reserved, user_data) = (a.u32(4), a.u32(8), a.u32(12), a.u64(16));
    if flags & !EVENT != 0 || reserved != 0 {
        return Err(EINVAL);
    }
    let mut k = f.dev.kms.lock();
    let Some(Obj::Crtc(i)) = k.lookup(a.u32(0)) else { return Err(ENOENT) };
    let (old, new_fb) = {
        let o = &k.outs[i];
        if !o.crtc.active || o.primary.fb == 0 {
            return Err(EINVAL);
        }
        (k.fbs.get(&o.primary.fb).ok_or(EINVAL)?, k.fbs.get(&fb_id).ok_or(ENOENT)?)
    };
    if old.fourcc != new_fb.fourcc {
        return Err(EINVAL);
    }
    let mut new = k.outs.clone();
    new[i].primary.fb = fb_id;
    let mut touched = alloc::vec![0u8; new.len()];
    touched[i] = T_MAIN | T_ANY;
    let c = Commit { test_only: false, allow_modeset: false, nonblocking: true, event: (flags & EVENT != 0).then_some(user_data) };
    k.commit(f, new, &touched, &c)?;
    Ok(0)
}

// ---------------------------------------------------------------------------
// Property setting and atomic commits.
// ---------------------------------------------------------------------------

/// Apply `(object id, property id, value)` triples as one commit.
fn set_properties(f: &DrmFile, list: &[(u32, u32, u64)], allow_modeset: bool, nonblocking: bool, test_only: bool, event: Option<u64>) -> Result<u64, Errno> {
    let mut k = f.dev.kms.lock();
    let mut new = k.outs.clone();
    let mut touched = alloc::vec![0u8; new.len()];
    for &(obj_id, p, v) in list {
        let obj = k.lookup(obj_id).ok_or(ENOENT)?;
        if !matches!(obj, Obj::Plane(..) | Obj::Crtc(_) | Obj::Connector(_)) {
            return Err(EINVAL);
        }
        let def = prop(p).ok_or(ENOENT)?;
        // Properties that are not on this object are an error, as in Linux.
        if !k.props_of(obj).contains(&p) {
            return Err(EINVAL);
        }
        let i = k.set_prop(&mut new, obj, p, v)?;
        touched[i] |= T_ANY
            | match obj {
                Obj::Plane(_, true) => {
                    if def.id == P_FB_ID { T_CURSOR } else { 0 }
                }
                _ => T_MAIN,
            };
    }
    let c = Commit { test_only, allow_modeset, nonblocking, event };
    k.commit(f, new, &touched, &c)?;
    if !test_only && (0..k.outputs()).any(|i| k.outs[i].crtc.active) {
        k.note_graphics();
    }
    Ok(0)
}

const ATOMIC_PAGE_FLIP_EVENT: u32 = 1;
const ATOMIC_PAGE_FLIP_ASYNC: u32 = 2;
const ATOMIC_TEST_ONLY: u32 = 0x100;
const ATOMIC_NONBLOCK: u32 = 0x200;
const ATOMIC_ALLOW_MODESET: u32 = 0x400;

fn atomic(f: &DrmFile, ctx: &dyn Ctx, a: &mut Args) -> Result<u64, Errno> {
    if !f.st.lock().atomic {
        return Err(EOPNOTSUPP);
    }
    need_master(f)?;
    let flags = a.u32(0);
    if flags & !(ATOMIC_PAGE_FLIP_EVENT | ATOMIC_PAGE_FLIP_ASYNC | ATOMIC_TEST_ONLY | ATOMIC_NONBLOCK | ATOMIC_ALLOW_MODESET) != 0 {
        return Err(EINVAL);
    }
    if flags & ATOMIC_PAGE_FLIP_ASYNC != 0 || a.u64(40) != 0 {
        return Err(EINVAL);
    }
    if flags & ATOMIC_PAGE_FLIP_EVENT != 0 && flags & ATOMIC_TEST_ONLY != 0 {
        return Err(EINVAL);
    }
    let nobjs = a.u32(4) as usize;
    if nobjs > MAX_ATOMIC_OBJS {
        return Err(EINVAL);
    }
    let objs = read_u32s(ctx, a.u64(8), nobjs)?;
    let counts = read_u32s(ctx, a.u64(16), nobjs)?;
    let total = counts.iter().try_fold(0usize, |t, c| t.checked_add(*c as usize)).ok_or(EINVAL)?;
    if total > MAX_ATOMIC_PROPS {
        return Err(EINVAL);
    }
    let props = read_u32s(ctx, a.u64(24), total)?;
    let mut raw = alloc::vec![0u8; total * 8];
    if total > 0 {
        ctx.read(a.u64(32), &mut raw)?;
    }
    let mut list = Vec::with_capacity(total);
    let mut at = 0;
    for (o, n) in objs.iter().zip(&counts) {
        for _ in 0..*n {
            let v = u64::from_le_bytes(raw[at * 8..at * 8 + 8].try_into().unwrap());
            list.push((*o, props[at], v));
            at += 1;
        }
    }
    // An atomic request is all-or-nothing: no flags means the strict defaults.
    let ev = (flags & ATOMIC_PAGE_FLIP_EVENT != 0).then_some(a.u64(48));
    set_properties(f, &list, flags & ATOMIC_ALLOW_MODESET != 0, flags & ATOMIC_NONBLOCK != 0 || ev.is_some(), flags & ATOMIC_TEST_ONLY != 0, ev)
}
