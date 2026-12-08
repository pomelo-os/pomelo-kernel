// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Explicit synchronisation: dma-fences, `sync_file` descriptors and DRM
//! syncobjs (binary and timeline).
//!
//! Compositors (wlroots, Weston, mutter) query `DRM_CAP_SYNCOBJ[_TIMELINE]`
//! and exchange fences with clients through `linux-drm-syncobj-v1`.  Every
//! GPU job in this kernel completes synchronously, so a fence created by the
//! kernel is born signalled; what stays genuinely asynchronous is user space:
//! a syncobj can be created empty, waited on with `WAIT_FOR_SUBMIT`, and
//! signalled later by another process.  Drivers with real asynchronous work
//! (virtio-gpu 3D) create unsignalled [`Fence`]s and call [`Fence::signal`].
//!
//! Layouts follow `drm.h`, `sync_file.h` and `dma-buf.h` of Linux (the
//! user-space ABI); the implementation is independent.

use super::ioctl::{Args, Ctx};
use super::*;
use crate::fs::{O_CLOEXEC, O_RDWR};

pub const ETIME: Errno = Errno(62);

const MAX_SYNCOBJS: usize = 4096;
const MAX_ARRAY: u32 = 1024;
const MAX_TIMELINE_POINTS: usize = 256;

const CREATE_SIGNALED: u32 = 1;
const FD_TO_HANDLE_IMPORT_SYNC_FILE: u32 = 1;
const FD_TO_HANDLE_TIMELINE: u32 = 2;
const HANDLE_TO_FD_EXPORT_SYNC_FILE: u32 = 1;
const HANDLE_TO_FD_TIMELINE: u32 = 2;
const WAIT_ALL: u32 = 1;
const WAIT_FOR_SUBMIT: u32 = 2;
const WAIT_AVAILABLE: u32 = 4;
const WAIT_DEADLINE: u32 = 8;
const QUERY_LAST_SUBMITTED: u32 = 1;

pub const NR_SYNCOBJ_CREATE: u32 = 0xbf;
pub const NR_SYNCOBJ_DESTROY: u32 = 0xc0;
pub const NR_SYNCOBJ_HANDLE_TO_FD: u32 = 0xc1;
pub const NR_SYNCOBJ_FD_TO_HANDLE: u32 = 0xc2;
pub const NR_SYNCOBJ_WAIT: u32 = 0xc3;
pub const NR_SYNCOBJ_RESET: u32 = 0xc4;
pub const NR_SYNCOBJ_SIGNAL: u32 = 0xc5;
pub const NR_SYNCOBJ_TIMELINE_WAIT: u32 = 0xca;
pub const NR_SYNCOBJ_QUERY: u32 = 0xcb;
pub const NR_SYNCOBJ_TRANSFER: u32 = 0xcc;
pub const NR_SYNCOBJ_TIMELINE_SIGNAL: u32 = 0xcd;

pub fn is_syncobj_nr(nr: u32) -> bool {
    matches!(nr, 0xbf..=0xc5 | 0xca..=0xcd)
}

// ---------------------------------------------------------------------------
// Fences.
// ---------------------------------------------------------------------------

/// One-shot completion event.
pub struct Fence {
    signaled: AtomicBool,
    /// CLOCK_MONOTONIC time of the signal.
    ts_ns: AtomicU64,
    driver: &'static str,
    /// The device timeline (virtio-gpu: context + ring) the fence belongs to, 0 for none.  Fences of one timeline complete in
    /// submission order, so a job that waits for an earlier fence of its own timeline needs no wait at all.
    pub timeline: u64,
    /// Position on the timeline (1, 2, ...).
    pub seqno: u64,
}

use core::sync::atomic::AtomicBool;

impl Fence {
    pub fn new(driver: &'static str) -> Arc<Fence> {
        Arc::new(Fence { signaled: AtomicBool::new(false), ts_ns: AtomicU64::new(0), driver, timeline: 0, seqno: 0 })
    }

    /// A fence at `seqno` on device timeline `timeline` (nonzero).
    pub fn on_timeline(driver: &'static str, timeline: u64, seqno: u64) -> Arc<Fence> {
        Arc::new(Fence { signaled: AtomicBool::new(false), ts_ns: AtomicU64::new(0), driver, timeline, seqno })
    }

    pub fn new_signaled(driver: &'static str) -> Arc<Fence> {
        let f = Fence::new(driver);
        f.signal();
        f
    }

    pub fn signal(&self) {
        if !self.signaled.swap(true, Ordering::AcqRel) {
            self.ts_ns.store(pic::now_ns(), Ordering::Relaxed);
            fs::POLL_WQ.wake_all();
        }
    }

    pub fn is_signaled(&self) -> bool {
        self.signaled.load(Ordering::Acquire)
    }
}

// ---------------------------------------------------------------------------
// sync_file.
// ---------------------------------------------------------------------------

/// A file descriptor wrapping a set of fences: readable when all are signalled.
pub struct SyncFile {
    pub fences: Vec<Arc<Fence>>,
    name: String,
}

impl SyncFile {
    pub fn new(fences: Vec<Arc<Fence>>, name: &str) -> Arc<SyncFile> {
        Arc::new(SyncFile { fences, name: name.chars().take(31).collect() })
    }

    fn signaled(&self) -> bool {
        self.fences.iter().all(|f| f.is_signaled())
    }
}

const SYNC_IOC_MERGE: u32 = 0xc030_3e03;
const SYNC_IOC_FILE_INFO: u32 = 0xc038_3e04;
const SYNC_IOC_SET_DEADLINE: u32 = 0x4010_3e05;

fn cstr32(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).into_owned()
}

fn put_name(buf: &mut [u8], s: &str) {
    let n = s.len().min(buf.len() - 1);
    buf[..n].copy_from_slice(&s.as_bytes()[..n]);
}

impl FileObject for SyncFile {
    fn poll(&self) -> u32 {
        // Fences of asynchronous GPU work signal when somebody collects the device's completions: do it here, so that a
        // poller woken by the device's interrupt sees the result at once instead of at the next timer tick.
        if !self.signaled() {
            super::reap_all();
        }
        if self.signaled() { POLLIN } else { 0 }
    }
    fn label(&self) -> &'static str {
        "sync_file"
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// `ioctl` on a sync_file descriptor.
pub fn sync_file_ioctl(sf: &SyncFile, ctx: &dyn Ctx, req: u32, arg: u64) -> Result<u64, Errno> {
    match req {
        SYNC_IOC_MERGE => {
            // struct sync_merge_data { char name[32]; s32 fd2; s32 fence; u32 flags; u32 pad; }
            let mut b = [0u8; 48];
            ctx.read(arg, &mut b)?;
            let fd2 = i32::from_le_bytes(b[32..36].try_into().unwrap());
            if u32::from_le_bytes(b[40..44].try_into().unwrap()) != 0 || u32::from_le_bytes(b[44..48].try_into().unwrap()) != 0 {
                return Err(EINVAL);
            }
            let other = ctx.file(fd2 as u32)?;
            let o = other.as_object::<SyncFile>().ok_or(EINVAL)?;
            let mut fences = sf.fences.clone();
            for f in &o.fences {
                if !fences.iter().any(|x| Arc::ptr_eq(x, f)) {
                    fences.push(f.clone());
                }
            }
            let merged = SyncFile::new(fences, &cstr32(&b[..32]));
            let fd = ctx.install(File::object(merged, O_RDWR), true)?;
            b[36..40].copy_from_slice(&(fd as i32).to_le_bytes());
            ctx.write(arg, &b)?;
            Ok(0)
        }
        SYNC_IOC_FILE_INFO => {
            // struct sync_file_info { char name[32]; s32 status; u32 flags; u32 num_fences; u32 pad; u64 sync_fence_info; }
            let mut b = [0u8; 56];
            ctx.read(arg, &mut b)?;
            if u32::from_le_bytes(b[36..40].try_into().unwrap()) != 0 {
                return Err(EINVAL);
            }
            let cap = u32::from_le_bytes(b[40..44].try_into().unwrap()) as usize;
            let ptr = u64::from_le_bytes(b[48..56].try_into().unwrap());
            let n = sf.fences.len();
            if ptr != 0 && cap >= n && n > 0 {
                // struct sync_fence_info { char obj_name[32]; char driver_name[32]; s32 status; u32 flags; u64 timestamp_ns; }
                let mut out = alloc::vec![0u8; n * 80];
                for (i, f) in sf.fences.iter().enumerate() {
                    let r = &mut out[i * 80..(i + 1) * 80];
                    put_name(&mut r[..32], "fence");
                    put_name(&mut r[32..64], f.driver);
                    let st: i32 = if f.is_signaled() { 1 } else { 0 };
                    r[64..68].copy_from_slice(&st.to_le_bytes());
                    r[72..80].copy_from_slice(&f.ts_ns.load(Ordering::Relaxed).to_le_bytes());
                }
                ctx.write(ptr, &out)?;
            }
            b[..32].fill(0);
            put_name(&mut b[..32], &sf.name);
            let st: i32 = if sf.signaled() { 1 } else { 0 };
            b[32..36].copy_from_slice(&st.to_le_bytes());
            b[40..44].copy_from_slice(&(n as u32).to_le_bytes());
            ctx.write(arg, &b)?;
            Ok(0)
        }
        SYNC_IOC_SET_DEADLINE => Ok(0),
        _ => Err(ENOTTY),
    }
}

/// `DMA_BUF_IOCTL_EXPORT_SYNC_FILE` / `IMPORT_SYNC_FILE` on a dma-buf: buffers
/// have no pending work, so exporting yields a signalled fence and importing
/// is accepted (the fence is ignored: nothing ever reads the buffer early).
pub fn dmabuf_ioctl(ctx: &dyn Ctx, req: u32, arg: u64) -> Option<Result<u64, Errno>> {
    match req {
        0xc008_6202 => Some((|| {
            let mut b = [0u8; 8];
            ctx.read(arg, &mut b)?;
            let flags = u32::from_le_bytes(b[..4].try_into().unwrap());
            if flags == 0 || flags & !3 != 0 {
                return Err(EINVAL);
            }
            let sf = SyncFile::new(alloc::vec![Fence::new_signaled("dma-buf")], "dmabuf");
            let fd = ctx.install(File::object(sf, O_RDWR), true)?;
            b[4..8].copy_from_slice(&(fd as i32).to_le_bytes());
            ctx.write(arg, &b)?;
            Ok(0)
        })()),
        0x4008_6203 => Some((|| {
            let mut b = [0u8; 8];
            ctx.read(arg, &mut b)?;
            let flags = u32::from_le_bytes(b[..4].try_into().unwrap());
            if flags == 0 || flags & !3 != 0 {
                return Err(EINVAL);
            }
            let fd = i32::from_le_bytes(b[4..8].try_into().unwrap());
            ctx.file(fd as u32)?.as_object::<SyncFile>().ok_or(EINVAL)?;
            Ok(0)
        })()),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Syncobj.
// ---------------------------------------------------------------------------

struct SoState {
    timeline: bool,
    /// Binary: the one fence (None: nothing submitted yet).
    fence: Option<Arc<Fence>>,
    /// Timeline: fence per point.
    points: BTreeMap<u64, Arc<Fence>>,
}

pub struct SyncObj {
    st: Spinlock<SoState>,
}

/// What a wait sees on one syncobj.
#[derive(PartialEq, Eq, Clone, Copy)]
enum Status {
    Missing,
    Pending,
    Signaled,
}

impl SyncObj {
    /// Every syncobj starts binary and becomes a timeline when a point is first set on it.
    fn new() -> Arc<SyncObj> {
        Arc::new(SyncObj { st: Spinlock::new(SoState { timeline: false, fence: None, points: BTreeMap::new() }) })
    }

    fn status(&self, point: u64) -> Status {
        let s = self.st.lock();
        let fence = if s.timeline {
            if point == 0 {
                s.points.values().next_back().cloned()
            } else {
                // The first fence at or beyond the requested point.
                s.points.range(point..).next().map(|(_, f)| f.clone())
            }
        } else {
            s.fence.clone()
        };
        match fence {
            None => Status::Missing,
            Some(f) if f.is_signaled() => Status::Signaled,
            Some(_) => Status::Pending,
        }
    }

    fn fence_at(&self, point: u64) -> Option<Arc<Fence>> {
        let s = self.st.lock();
        if s.timeline {
            if point == 0 { s.points.values().next_back().cloned() } else { s.points.range(point..).next().map(|(_, f)| f.clone()) }
        } else {
            s.fence.clone()
        }
    }

    fn attach(&self, point: u64, f: Arc<Fence>) -> Result<(), Errno> {
        let mut s = self.st.lock();
        if point != 0 && !s.timeline {
            s.timeline = true;
            s.fence = None;
        }
        if s.timeline {
            // A binary signal on a timeline goes after the last point; unordered points are kept as given.
            let p = if point == 0 { s.points.keys().next_back().copied().unwrap_or(0).saturating_add(1) } else { point };
            // Old points are folded away so a long-lived timeline stays bounded.
            while s.points.len() >= MAX_TIMELINE_POINTS {
                let first = *s.points.keys().next().unwrap();
                s.points.remove(&first);
            }
            s.points.insert(p, f);
        } else {
            s.fence = Some(f);
        }
        drop(s);
        fs::POLL_WQ.wake_all();
        Ok(())
    }

    /// Highest point whose fence and all earlier ones are signalled, and the highest submitted.
    fn query(&self) -> (u64, u64) {
        let s = self.st.lock();
        if !s.timeline {
            let sig = s.fence.as_ref().map(|f| f.is_signaled()).unwrap_or(false);
            return (sig as u64, s.fence.is_some() as u64);
        }
        let mut signaled = 0;
        for (&p, f) in s.points.iter() {
            if f.is_signaled() {
                signaled = p;
            } else {
                break;
            }
        }
        (signaled, s.points.keys().next_back().copied().unwrap_or(0))
    }
}

/// The descriptor of an exported syncobj (`HANDLE_TO_FD` without the sync_file flag).
pub struct SyncObjFile(pub Arc<SyncObj>);

impl FileObject for SyncObjFile {
    fn poll(&self) -> u32 {
        0
    }
    fn label(&self) -> &'static str {
        "drm_syncobj"
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}

pub type SyncTable = BTreeMap<u32, Arc<SyncObj>>;

/// The fence a syncobj of `f` currently holds at `point` (0 = binary / latest); `None` if it holds none yet.
pub(super) fn syncobj_fence(f: &DrmFile, handle: u32, point: u64) -> Result<Option<Arc<Fence>>, Errno> {
    Ok(lookup(f, handle)?.fence_at(point))
}

/// Make syncobj `handle` of `f` signal with `fence` (at `point` on a timeline).
pub(super) fn syncobj_attach(f: &DrmFile, handle: u32, point: u64, fence: Arc<Fence>) -> Result<(), Errno> {
    lookup(f, handle)?.attach(point, fence)
}

fn lookup(f: &DrmFile, h: u32) -> Result<Arc<SyncObj>, Errno> {
    f.st.lock().syncobjs.get(&h).cloned().ok_or(ENOENT)
}

fn add(f: &DrmFile, o: Arc<SyncObj>) -> Result<u32, Errno> {
    let mut st = f.st.lock();
    if st.syncobjs.len() >= MAX_SYNCOBJS {
        return Err(ENOSPC);
    }
    st.next_syncobj = st.next_syncobj.wrapping_add(1).max(1);
    while st.syncobjs.contains_key(&st.next_syncobj) {
        st.next_syncobj = st.next_syncobj.wrapping_add(1).max(1);
    }
    let h = st.next_syncobj;
    st.syncobjs.insert(h, o);
    Ok(h)
}

fn read_u32s(ctx: &dyn Ctx, ptr: u64, n: u32) -> Result<Vec<u32>, Errno> {
    if n == 0 || n > MAX_ARRAY {
        return Err(EINVAL);
    }
    let mut raw = alloc::vec![0u8; n as usize * 4];
    ctx.read(ptr, &mut raw)?;
    Ok(raw.chunks_exact(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect())
}

fn read_u64s(ctx: &dyn Ctx, ptr: u64, n: u32) -> Result<Vec<u64>, Errno> {
    let mut raw = alloc::vec![0u8; n as usize * 8];
    ctx.read(ptr, &mut raw)?;
    Ok(raw.chunks_exact(8).map(|c| u64::from_le_bytes(c.try_into().unwrap())).collect())
}

fn objects(f: &DrmFile, handles: &[u32]) -> Result<Vec<Arc<SyncObj>>, Errno> {
    handles.iter().map(|&h| lookup(f, h)).collect()
}

/// Block until the wait condition holds or `abs_timeout_ns` (CLOCK_MONOTONIC) passes.
/// Returns the index of the first signalled object for a wait-any.
fn wait(objs: &[Arc<SyncObj>], points: &[u64], flags: u32, abs_timeout_ns: i64) -> Result<u32, Errno> {
    let all = flags & WAIT_ALL != 0;
    let for_submit = flags & (WAIT_FOR_SUBMIT | WAIT_AVAILABLE) != 0;
    let available_only = flags & WAIT_AVAILABLE != 0;
    loop {
        super::reap_all();
        let mut done = 0;
        let mut first = None;
        for (i, o) in objs.iter().enumerate() {
            let p = points.get(i).copied().unwrap_or(0);
            let ok = match o.status(p) {
                Status::Signaled => true,
                Status::Pending => available_only,
                Status::Missing => {
                    if !for_submit {
                        return Err(EINVAL);
                    }
                    false
                }
            };
            if ok {
                done += 1;
                first.get_or_insert(i as u32);
            }
        }
        if all && done == objs.len() {
            return Ok(0);
        }
        if !all {
            if let Some(i) = first {
                return Ok(i);
            }
        }
        let now = pic::now_ns() as i64;
        if now >= abs_timeout_ns {
            return Err(ETIME);
        }
        if crate::task::signal::pending() {
            return Err(EINTR);
        }
        // The device's interrupt wakes us; the short recheck only covers a completion that lands between the check and the sleep.
        fs::POLL_WQ.sleep_until(Some(pic::deadline_in_ns(((abs_timeout_ns - now) as u64).min(500_000))));
    }
}

/// The syncobj ioctls.  `a` holds the argument struct.
pub fn syncobj_ioctl(f: &DrmFile, ctx: &dyn Ctx, nr: u32, a: &mut Args) -> Result<u64, Errno> {
    match nr {
        NR_SYNCOBJ_CREATE => {
            let flags = a.u32(4);
            if flags & !CREATE_SIGNALED != 0 {
                return Err(EINVAL);
            }
            let o = SyncObj::new();
            if flags & CREATE_SIGNALED != 0 {
                o.attach(0, Fence::new_signaled("syncobj"))?;
            }
            let h = add(f, o)?;
            a.set32(0, h);
            Ok(0)
        }
        NR_SYNCOBJ_DESTROY => f.st.lock().syncobjs.remove(&a.u32(0)).map(|_| 0).ok_or(ENOENT),
        NR_SYNCOBJ_HANDLE_TO_FD => {
            let (h, flags, point) = (a.u32(0), a.u32(4), a.u64(16));
            if flags & !(HANDLE_TO_FD_EXPORT_SYNC_FILE | HANDLE_TO_FD_TIMELINE) != 0 {
                return Err(EINVAL);
            }
            let o = lookup(f, h)?;
            let file = if flags & HANDLE_TO_FD_EXPORT_SYNC_FILE != 0 {
                let fence = o.fence_at(point).ok_or(EINVAL)?;
                File::object(SyncFile::new(alloc::vec![fence], "syncobj"), O_RDWR)
            } else {
                File::object(Arc::new(SyncObjFile(o)), O_RDWR)
            };
            let fd = ctx.install(file, true)?;
            a.set32(8, fd);
            Ok(0)
        }
        NR_SYNCOBJ_FD_TO_HANDLE => {
            let (flags, fd, point) = (a.u32(4), a.i32(8), a.u64(16));
            if flags & !(FD_TO_HANDLE_IMPORT_SYNC_FILE | FD_TO_HANDLE_TIMELINE) != 0 {
                return Err(EINVAL);
            }
            let file = ctx.file(fd as u32)?;
            let h = if flags & FD_TO_HANDLE_IMPORT_SYNC_FILE != 0 {
                // The sync_file's fence goes into the syncobj named by `handle`.
                let sf = file.as_object::<SyncFile>().ok_or(EINVAL)?;
                let o = lookup(f, a.u32(0))?;
                let fence = match sf.fences.len() {
                    1 => sf.fences[0].clone(),
                    _ => merged_fence(&sf.fences),
                };
                o.attach(if flags & FD_TO_HANDLE_TIMELINE != 0 { point } else { 0 }, fence)?;
                a.u32(0)
            } else {
                let so = file.as_object::<SyncObjFile>().ok_or(EINVAL)?;
                add(f, so.0.clone())?
            };
            a.set32(0, h);
            Ok(0)
        }
        NR_SYNCOBJ_WAIT | NR_SYNCOBJ_TIMELINE_WAIT => {
            let timeline = nr == NR_SYNCOBJ_TIMELINE_WAIT;
            let (hptr, pptr, timeout, count, flags) =
                if timeline { (a.u64(0), a.u64(8), a.u64(16) as i64, a.u32(24), a.u32(28)) } else { (a.u64(0), 0, a.u64(8) as i64, a.u32(16), a.u32(20)) };
            if flags & !(WAIT_ALL | WAIT_FOR_SUBMIT | WAIT_AVAILABLE | WAIT_DEADLINE) != 0 {
                return Err(EINVAL);
            }
            let handles = read_u32s(ctx, hptr, count)?;
            let points = if timeline { read_u64s(ctx, pptr, count)? } else { Vec::new() };
            let objs = objects(f, &handles)?;
            let first = wait(&objs, &points, flags, timeout)?;
            a.set32(if timeline { 32 } else { 24 }, first);
            Ok(0)
        }
        NR_SYNCOBJ_RESET => {
            let handles = read_u32s(ctx, a.u64(0), a.u32(8))?;
            for o in objects(f, &handles)? {
                let mut s = o.st.lock();
                s.fence = None;
                s.points.clear();
            }
            Ok(0)
        }
        NR_SYNCOBJ_SIGNAL => {
            let handles = read_u32s(ctx, a.u64(0), a.u32(8))?;
            for o in objects(f, &handles)? {
                o.attach(0, Fence::new_signaled("syncobj"))?;
            }
            Ok(0)
        }
        NR_SYNCOBJ_TIMELINE_SIGNAL => {
            let (hptr, pptr, count) = (a.u64(0), a.u64(8), a.u32(16));
            let handles = read_u32s(ctx, hptr, count)?;
            let points = read_u64s(ctx, pptr, count)?;
            let objs = objects(f, &handles)?;
            for (o, &p) in objs.iter().zip(points.iter()) {
                o.attach(p, Fence::new_signaled("syncobj"))?;
            }
            Ok(0)
        }
        NR_SYNCOBJ_QUERY => {
            let (hptr, pptr, count, flags) = (a.u64(0), a.u64(8), a.u32(16), a.u32(20));
            if flags & !QUERY_LAST_SUBMITTED != 0 {
                return Err(EINVAL);
            }
            let handles = read_u32s(ctx, hptr, count)?;
            let objs = objects(f, &handles)?;
            let mut out = Vec::with_capacity(objs.len() * 8);
            for o in &objs {
                let (sig, sub) = o.query();
                out.extend_from_slice(&(if flags & QUERY_LAST_SUBMITTED != 0 { sub } else { sig }).to_le_bytes());
            }
            ctx.write(pptr, &out)?;
            Ok(0)
        }
        NR_SYNCOBJ_TRANSFER => {
            let (src, dst, sp, dp, flags) = (a.u32(0), a.u32(4), a.u64(8), a.u64(16), a.u32(24));
            if flags != 0 {
                return Err(EINVAL);
            }
            let (s, d) = (lookup(f, src)?, lookup(f, dst)?);
            let fence = s.fence_at(sp).ok_or(EINVAL)?;
            d.attach(dp, fence)?;
            Ok(0)
        }
        _ => Err(ENOTTY),
    }
}

/// A fence that signals once every one of `fences` has.  There is no callback
/// machinery (fences have no waiters), so it is resolved lazily: if all are
/// signalled now it is born signalled, otherwise it is fed by [`Fence::signal`]
/// polling in `wait` through a helper fence list.
fn merged_fence(fences: &[Arc<Fence>]) -> Arc<Fence> {
    let m = Fence::new("merge");
    if fences.iter().all(|f| f.is_signaled()) {
        m.signal();
    } else {
        PENDING_MERGES.lock().push((m.clone(), fences.to_vec()));
    }
    m
}

static PENDING_MERGES: Spinlock<Vec<(Arc<Fence>, Vec<Arc<Fence>>)>> = Spinlock::new(Vec::new());

/// Timer tick: resolve merged fences whose parents have signalled.
pub fn on_tick() {
    let mut p = PENDING_MERGES.lock();
    if p.is_empty() {
        return;
    }
    p.retain(|(m, parents)| {
        if parents.iter().all(|f| f.is_signaled()) {
            m.signal();
            false
        } else {
            Arc::strong_count(m) > 1 // nobody holds it any more: drop
        }
    });
}
