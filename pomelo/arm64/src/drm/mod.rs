// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! A driver-independent DRM layer: `/dev/dri/cardN` and `/dev/dri/renderD(128+N)`, GEM buffers with per-file handles, mmap through
//! fake offsets, PRIME / dma-buf, the generic ioctls Mesa and libdrm use, and the sysfs entries libdrm's device enumeration reads.
//!
//! A GPU driver plugs in through the [`Driver`] trait (identity, optional 3D back end [`Render3d`], sysfs identity); nothing here
//! knows virtio, QEMU or an MMIO address.  `drm/virtgpu.rs` is the first back end (virtio-gpu with VIRGL); a Raspberry Pi VC4/V3D or any other
//! driver is added by implementing the same traits and calling [`register`] (docs/ARM64-VIRGL.md, "Adding another GPU driver").
//! Without a registered 3D back end there is no `/dev/dri` at all and GL is Mesa llvmpipe on top of /dev/fb0 / wl_shm, as before.

pub mod virtgpu;

use crate::errno::*;
use crate::fs::{File, FileOps, Stat, S_IFCHR};
use crate::mm::phys;
use crate::mm::uvm::Backing;
use crate::sync::Spinlock;
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

pub const DRM_MAJOR: u64 = 226;
/// Largest GEM object and the per-file budget (the usual GEM limits).
pub const MAX_GEM_BYTES: u64 = 48 << 20;
const MAX_FILE_BYTES: u64 = 512 << 20;

// ---------------------------------------------------------------------------------------------------------------
// What a driver provides.
// ---------------------------------------------------------------------------------------------------------------

pub struct Info {
    pub name: &'static str,
    pub desc: &'static str,
    pub date: &'static str,
    pub version: (i32, i32, i32),
}

/// How the device shows up in sysfs (libdrm's `drmGetDevices2` reads this to describe the device).  Platform detail lives with the
/// driver, not here.
pub struct SysDev {
    /// Directory name below /sys/devices/platform, e.g. `a003e00.virtio_mmio`.
    pub name: String,
    pub of_name: String,
    pub of_fullname: String,
    pub of_compatible: Vec<String>,
}

/// `RESOURCE_CREATE` arguments (`drm_virtgpu_resource_create`, which the virgl protocol takes as is).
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

#[derive(Clone, Copy, Default, Debug)]
pub struct XferBox {
    pub x: u32,
    pub y: u32,
    pub z: u32,
    pub w: u32,
    pub h: u32,
    pub d: u32,
}

/// The 3D side of a GPU driver.  `file` identifies the open DRM file: a rendering context belongs to one.
pub trait Render3d: Send + Sync {
    /// A `DRM_VIRTGPU_*` GETPARAM value (the virtgpu ioctl set is the ABI the shipped Mesa speaks), `None` for an unknown parameter.
    fn param(&self, p: u64) -> Option<u64>;
    fn capset(&self, id: u32, version: u32, max: usize) -> Result<Vec<u8>, Errno>;
    /// `CONTEXT_INIT` (`capset` 0 = default); `EEXIST` when the file has a context already.
    fn ctx_init(&self, file: u64, capset: u32) -> Result<(), Errno>;
    /// A 3D resource backed by `gem`'s pages.  Returns the host resource id.
    fn create(&self, file: u64, gem: &Gem, c: &Create3d) -> Result<u32, Errno>;
    #[allow(clippy::too_many_arguments)]
    fn transfer(&self, file: u64, gem: &Gem, to_host: bool, bx: &XferBox, level: u32, offset: u64, stride: u32, layer_stride: u32) -> Result<(), Errno>;
    /// Run a command stream in the context of `file` (on `ring` when the context has rings), `bos` attached.  Returns a fence for the work:
    /// the virtio back end is synchronous today, so it is already signalled, but a back end with asynchronous completion (an interrupt or
    /// a timer reaping the used ring) returns it unsignalled and the generic layer waits on it (`Fence::wait`).
    fn submit(&self, file: u64, cmds: &[u8], bos: &[Arc<Gem>], ring: Option<u32>) -> Result<Arc<Fence>, Errno>;
    /// Blob resources (guest, host3d, host3d+guest memory; Venus) and the host-visible window of a mappable blob.  Not offered by default.
    fn create_blob(&self, _file: u64, _gem: &Gem, _blob_mem: u32, _blob_flags: u32, _blob_id: u64, _cmd: &[u8]) -> Result<u32, Errno> {
        Err(EOPNOTSUPP)
    }
    fn map_blob(&self, _gem: &Gem) -> Result<u64, Errno> {
        Err(EOPNOTSUPP)
    }
    /// Cache attribute a user mapping of `gem` must use (`map_info`: 0 none/default write-back, 1 cached, 2 uncached, 3 write-combined).  Today every
    /// mapping is write-back RAM (guest frames); a driver whose buffers live in device memory (host-visible blobs, a real GPU's VRAM) returns its
    /// attribute here and the mmap path must honour it once `uvm::Backing` can carry page attributes (not done: no such buffer exists yet).
    fn map_info(&self, _gem: &Gem) -> u32 {
        0
    }
    /// The UUID of the host resource behind `gem` (virtio `RESOURCE_ASSIGN_UUID`) for sharing with another virtio device.  `None`: the device did not
    /// offer RESOURCE_UUID (it is not negotiated yet; nothing is made up).
    fn assign_uuid(&self, _gem: &Gem) -> Result<Option<[u8; 16]>, Errno> {
        Ok(None)
    }
    /// The file closed: drop its context.
    fn file_closed(&self, file: u64);
    /// The last reference to `gem` is gone: drop the host resource.
    fn release(&self, gem: &Gem);
    /// CPU access to a shared buffer starts (`end` false) or ends: make the guest pages current (host -> guest) / the host current (guest -> host).
    fn cpu_sync(&self, gem: &Gem, end: bool, read: bool, write: bool);
}

/// Completion of submitted work.  Cheap to share; a back end signals it when the device is done.
pub struct Fence {
    signaled: core::sync::atomic::AtomicBool,
    /// Device timeline (context + ring) and the position on it; 0 = none.
    pub timeline: u64,
    pub seqno: u64,
}

impl Fence {
    pub fn new(timeline: u64, seqno: u64, signaled: bool) -> Arc<Fence> {
        Arc::new(Fence { signaled: core::sync::atomic::AtomicBool::new(signaled), timeline, seqno })
    }
    pub fn signal(&self) {
        self.signaled.store(true, Ordering::Release);
    }
    pub fn is_signaled(&self) -> bool {
        self.signaled.load(Ordering::Acquire)
    }
    /// Wait for the fence, asking the driver to collect completions meanwhile (`poll`).  At most `timeout_ms`.
    pub fn wait(&self, poll: &dyn Fn(), timeout_ms: u64) -> Result<(), Errno> {
        let end = crate::sched::now_ns() + timeout_ms * 1_000_000;
        while !self.is_signaled() {
            poll();
            if self.is_signaled() {
                break;
            }
            if crate::sched::now_ns() >= end {
                return Err(ETIMEDOUT);
            }
            core::hint::spin_loop();
        }
        Ok(())
    }
}

pub trait Driver: Send + Sync {
    fn info(&self) -> Info;
    fn sysdev(&self) -> SysDev;
    /// The 3D back end (None: a display-only driver; no render node GL acceleration).
    fn render(&self) -> Option<&dyn Render3d>;
}

// ---------------------------------------------------------------------------------------------------------------
// GEM.
// ---------------------------------------------------------------------------------------------------------------

/// A buffer: individually allocated frames (scatter-gather), reference counted so user mappings and dma-buf files can outlive the handle.
pub struct Gem {
    pub id: u64,
    pub size: u64,
    pages: Vec<u64>,
    /// The device's resource id (0: none).
    pub res: AtomicU32,
    /// Row length and pixel size as created (a `RESOURCE_CREATE` carries them); used for whole-buffer syncs.
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub target: u32,
    pub last_level: u32,
    owner: Arc<Device>,
}

static GEM_ID: AtomicU64 = AtomicU64::new(1);

impl Gem {
    pub fn pages(&self) -> &[u64] {
        &self.pages
    }
    /// Physically contiguous runs `(pa, bytes)` of the backing store.
    pub fn runs(&self) -> Vec<(u64, u32)> {
        let mut v: Vec<(u64, u32)> = Vec::new();
        for &pa in &self.pages {
            match v.last_mut() {
                Some((p, l)) if *p + *l as u64 == pa && (*l as u64) < (1 << 30) => *l += 4096,
                _ => v.push((pa, 4096)),
            }
        }
        v
    }
    pub fn dev(&self) -> &Arc<Device> {
        &self.owner
    }
}

impl Drop for Gem {
    fn drop(&mut self) {
        if let Some(r) = self.owner.drv.render() {
            if self.res.load(Ordering::Relaxed) != 0 {
                r.release(self);
            }
        }
        for &pa in &self.pages {
            phys::put(pa);
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Devices and files.
// ---------------------------------------------------------------------------------------------------------------

pub struct Device {
    pub minor: u32,
    pub drv: Arc<dyn Driver>,
}

static DEVICES: Spinlock<Vec<Arc<Device>>> = Spinlock::new(Vec::new());
static FILE_ID: AtomicU64 = AtomicU64::new(1);

/// Register a driver: it gets `/dev/dri/card<N>` and `renderD<128+N>`.  Call before `/dev` is built (`drm::init` / drivers::probe time).
pub fn register(drv: Arc<dyn Driver>) -> u32 {
    let mut d = DEVICES.lock();
    let minor = d.len() as u32;
    let i = drv.info();
    crate::println!("drm: /dev/dri/card{minor} and renderD{} are {} ({}), 3D {}", 128 + minor, i.name, i.desc, if drv.render().is_some() { "yes" } else { "no" });
    d.push(Arc::new(Device { minor, drv }));
    minor
}

pub fn devices() -> Vec<Arc<Device>> {
    DEVICES.lock().clone()
}

/// Bring up the drivers (the virtio-gpu one registers when the device offers VIRGL).
pub fn init() {
    let cl = crate::platform::CMDLINE.lock();
    DEBUG.store(cl.split_ascii_whitespace().any(|w| w == "drm.debug" || w == "drm.trace"), Ordering::Relaxed);
    TRACE.store(cl.split_ascii_whitespace().any(|w| w == "drm.trace"), Ordering::Relaxed);
    drop(cl);
    virtgpu::probe();
}

/// `drm.debug` on the kernel command line: every failing ioctl is logged (number, errno, first words of the argument block).
static TRACE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static DEBUG: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

impl Device {
    pub fn create_gem(self: &Arc<Self>, size: u64, c: Option<&Create3d>, stride: u32) -> Result<Arc<Gem>, Errno> {
        if size == 0 || size > MAX_GEM_BYTES {
            return Err(EINVAL);
        }
        let n = size.div_ceil(4096) as usize;
        let mut pages = Vec::with_capacity(n);
        for _ in 0..n {
            match phys::alloc_ref() {
                Some(pa) => pages.push(pa),
                None => {
                    for pa in pages {
                        phys::put(pa);
                    }
                    return Err(ENOMEM);
                }
            }
        }
        let c = c.copied().unwrap_or_default();
        Ok(Arc::new(Gem {
            id: GEM_ID.fetch_add(1, Ordering::Relaxed),
            size: n as u64 * 4096,
            pages,
            res: AtomicU32::new(0),
            width: c.width,
            height: c.height,
            stride,
            target: c.target,
            last_level: c.last_level,
            owner: self.clone(),
        }))
    }
}

#[derive(Default)]
struct FileState {
    handles: BTreeMap<u32, Arc<Gem>>,
    next: u32,
    bytes: u64,
}

/// The fake mmap offsets of one file, shared with the VMAs that map it (a mapping outlives the handle table but must keep resolving).
type MapTable = Arc<Spinlock<BTreeMap<u64, Arc<Gem>>>>;

pub struct DrmFile {
    pub id: u64,
    pub dev: Arc<Device>,
    pub render_node: bool,
    st: Spinlock<FileState>,
    maps: MapTable,
}

pub fn open(minor: u32, render_node: bool) -> Result<Box<dyn FileOps>, Errno> {
    let dev = DEVICES.lock().iter().find(|d| d.minor == minor).cloned().ok_or(ENODEV)?;
    Ok(Box::new(DrmFile { id: FILE_ID.fetch_add(1, Ordering::Relaxed), dev, render_node, st: Spinlock::new(FileState::default()), maps: Arc::new(Spinlock::new(BTreeMap::new())) }))
}

impl DrmFile {
    pub fn gem(&self, handle: u32) -> Result<Arc<Gem>, Errno> {
        self.st.lock().handles.get(&handle).cloned().ok_or(ENOENT)
    }
    pub fn add_handle(&self, g: &Arc<Gem>) -> Result<u32, Errno> {
        let mut s = self.st.lock();
        if s.bytes + g.size > MAX_FILE_BYTES {
            return Err(ENOMEM);
        }
        s.next += 1;
        let h = s.next;
        s.bytes += g.size;
        s.handles.insert(h, g.clone());
        Ok(h)
    }
    fn close_handle(&self, h: u32) -> Result<(), Errno> {
        let mut s = self.st.lock();
        let g = s.handles.remove(&h).ok_or(ENOENT)?;
        s.bytes -= g.size;
        Ok(())
    }
}

impl Drop for DrmFile {
    fn drop(&mut self) {
        if let Some(r) = self.dev.drv.render() {
            r.file_closed(self.id);
        }
        self.st.lock().handles.clear();
    }
}

struct DrmBacking {
    maps: MapTable,
    minor: u32,
}

impl Backing for DrmBacking {
    fn get_page(&self, index: u64) -> Result<u64, Errno> {
        // offset = gem id << 32  =>  page index = id << 20 | page
        let (id, p) = (index >> 20, (index & 0xfffff) as usize);
        let g = self.maps.lock().get(&id).cloned().ok_or(EFAULT)?;
        g.pages.get(p).copied().ok_or(EFAULT)
    }
    fn describe(&self) -> (u64, u64, String) {
        (0, 0, alloc::format!("/dev/dri/card{}", self.minor))
    }
}

// ---------------------------------------------------------------------------------------------------------------
// ioctl plumbing.
// ---------------------------------------------------------------------------------------------------------------

/// The argument block of an ioctl: read from user memory before, written back after (when the direction says so).
pub struct Args(pub Vec<u8>);

impl Args {
    pub fn u32(&self, o: usize) -> u32 {
        self.0.get(o..o + 4).map_or(0, |b| u32::from_le_bytes(b.try_into().unwrap()))
    }
    pub fn i32(&self, o: usize) -> i32 {
        self.u32(o) as i32
    }
    pub fn u64(&self, o: usize) -> u64 {
        self.0.get(o..o + 8).map_or(0, |b| u64::from_le_bytes(b.try_into().unwrap()))
    }
    pub fn set32(&mut self, o: usize, v: u32) {
        if let Some(b) = self.0.get_mut(o..o + 4) {
            b.copy_from_slice(&v.to_le_bytes());
        }
    }
    pub fn set64(&mut self, o: usize, v: u64) {
        if let Some(b) = self.0.get_mut(o..o + 8) {
            b.copy_from_slice(&v.to_le_bytes());
        }
    }
}

fn mm() -> Arc<crate::mm::uvm::Mm> {
    crate::sched::cur().proc.mm()
}

const NR_VERSION: u32 = 0x00;
const NR_GEM_CLOSE: u32 = 0x09;
const NR_GET_CAP: u32 = 0x0c;
const NR_SET_CLIENT_CAP: u32 = 0x0d;
const NR_PRIME_HANDLE_TO_FD: u32 = 0x2d;
const NR_PRIME_FD_TO_HANDLE: u32 = 0x2e;
const NR_SET_VERSION: u32 = 0x07;

const CAP_PRIME: u64 = 5;
const CAP_TIMESTAMP_MONOTONIC: u64 = 6;
const CAP_DUMB_BUFFER: u64 = 1;
const CAP_SYNCOBJ: u64 = 0x13;
const CAP_SYNCOBJ_TIMELINE: u64 = 0x14;

impl FileOps for DrmFile {
    fn ioctl(&self, _f: &File, req: u64, arg: u64) -> Result<u64, Errno> {
        if (req >> 8) & 0xff != 0x64 {
            return Err(ENOTTY);
        }
        let nr = (req & 0xff) as u32;
        let size = ((req >> 16) & 0x3fff) as usize;
        let (dir_w, dir_r) = (req >> 30 & 1 != 0, req >> 30 & 2 != 0);
        let m = mm();
        let mut a = Args(alloc::vec![0u8; size]);
        if dir_w && size > 0 {
            m.read(arg, &mut a.0)?;
        }
        let r = self.dispatch(nr, &mut a, &m);
        if TRACE.load(Ordering::Relaxed) {
            crate::println!("drm: pid {} ioctl nr {:#x} size {} -> {:?} args {:02x?}", crate::sched::cur().proc.pid, nr, size, r.as_ref().map_err(|e| e.0), &a.0[..a.0.len().min(40)]);
        } else if DEBUG.load(Ordering::Relaxed) {
            if let Err(e) = &r {
                crate::println!("drm: ioctl {:#x} (nr {:#x}, size {}) failed errno {}: args {:02x?}", req, nr, size, e.0, &a.0[..a.0.len().min(64)]);
            }
        }
        if r.is_ok() && dir_r && size > 0 {
            m.write(arg, &a.0)?;
        }
        r
    }

    fn poll(&self, _f: &File) -> u32 {
        crate::fs::POLLOUT
    }

    fn backing(&self, _f: &File) -> Option<Arc<dyn Backing>> {
        Some(Arc::new(DrmBacking { maps: self.maps.clone(), minor: self.dev.minor }))
    }

    fn stat(&self, _f: &File) -> Stat {
        let min = if self.render_node { 128 + self.dev.minor } else { self.dev.minor } as u64;
        // The size bounds what may be mapped (offset + length): the whole fake offset space.
        Stat { dev: 5, mode: S_IFCHR | 0o666, nlink: 1, rdev: DRM_MAJOR << 8 | (min & 0xff) | (min >> 8) << 20, size: u64::MAX >> 2, blksize: 4096, ..Stat::default() }
    }

    fn label(&self) -> &'static str {
        "drm"
    }

    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

impl DrmFile {
    fn dispatch(&self, nr: u32, a: &mut Args, m: &crate::mm::uvm::Mm) -> Result<u64, Errno> {
        match nr {
            NR_VERSION => {
                // { int major, minor, patchlevel; size_t name_len; char *name; size_t date_len; char *date; size_t desc_len; char *desc }
                let i = self.dev.drv.info();
                a.set32(0, i.version.0 as u32);
                a.set32(4, i.version.1 as u32);
                a.set32(8, i.version.2 as u32);
                for (off, s) in [(16usize, i.name), (32, i.date), (48, i.desc)] {
                    let (cap, ptr) = (a.u64(off) as usize, a.u64(off + 8));
                    if cap > 0 && ptr != 0 {
                        m.write(ptr, &s.as_bytes()[..s.len().min(cap)])?;
                    }
                    a.set64(off, s.len() as u64);
                }
                Ok(0)
            }
            NR_SET_VERSION => Ok(0),
            NR_GET_CAP => {
                let v = match a.u64(0) {
                    CAP_PRIME => 3,
                    CAP_TIMESTAMP_MONOTONIC => 1,
                    CAP_DUMB_BUFFER | CAP_SYNCOBJ | CAP_SYNCOBJ_TIMELINE => 0,
                    _ => return Err(EINVAL),
                };
                a.set64(8, v);
                Ok(0)
            }
            NR_SET_CLIENT_CAP => Ok(0),
            NR_GEM_CLOSE => self.close_handle(a.u32(0)).map(|_| 0),
            NR_PRIME_HANDLE_TO_FD => {
                let g = self.gem(a.u32(0))?;
                let fd = install_dmabuf(g, a.u32(4) & crate::fs::O_CLOEXEC != 0)?;
                a.set32(8, fd as u32);
                Ok(0)
            }
            NR_PRIME_FD_TO_HANDLE => {
                let f = crate::sched::cur().proc.files().get(a.i32(8) as i64)?;
                let d = f.ops.as_any().downcast_ref::<DmaBuf>().ok_or(EINVAL)?;
                if !Arc::ptr_eq(&d.gem.owner, &self.dev) {
                    return Err(EINVAL);
                }
                // The same buffer imported twice into one file gives the same handle.
                let existing = self.st.lock().handles.iter().find(|(_, g)| Arc::ptr_eq(g, &d.gem)).map(|(h, _)| *h);
                let h = match existing {
                    Some(h) => h,
                    None => self.add_handle(&d.gem)?,
                };
                a.set32(0, h);
                Ok(0)
            }
            0x40..=0x9f => {
                let r = self.dev.drv.render().ok_or(ENOTTY)?;
                virtgpu::ioctl(self, r, nr, a, m)
            }
            _ => Err(ENOTTY),
        }
    }

    /// Make `gem` mappable at its fake offset and return the offset (`MAP` / `MAP_DUMB`).
    pub fn map_offset(&self, gem: &Arc<Gem>) -> u64 {
        self.maps.lock().insert(gem.id, gem.clone());
        gem.id << 32
    }
}

// ---------------------------------------------------------------------------------------------------------------
// PRIME / dma-buf.
// ---------------------------------------------------------------------------------------------------------------

/// The file behind an exported buffer: mmap-able, and `DMA_BUF_IOCTL_SYNC` brackets CPU access (for a virgl buffer that is where
/// the host's pixels are fetched into the guest pages).
pub struct DmaBuf {
    pub gem: Arc<Gem>,
}

struct GemBacking(Arc<Gem>);

impl Backing for GemBacking {
    fn get_page(&self, index: u64) -> Result<u64, Errno> {
        self.0.pages.get(index as usize).copied().ok_or(EFAULT)
    }
    fn describe(&self) -> (u64, u64, String) {
        (0, self.0.id, String::from("/dmabuf"))
    }
}

const DMA_BUF_IOCTL_SYNC: u64 = 0x4008_6200;

impl FileOps for DmaBuf {
    fn ioctl(&self, _f: &File, req: u64, arg: u64) -> Result<u64, Errno> {
        if req != DMA_BUF_IOCTL_SYNC {
            return Err(ENOTTY);
        }
        let mut b = [0u8; 8];
        mm().read(arg, &mut b)?;
        let fl = u64::from_le_bytes(b);
        if fl & !7 != 0 || fl & 3 == 0 {
            return Err(EINVAL);
        }
        if let Some(r) = self.gem.owner.drv.render() {
            r.cpu_sync(&self.gem, fl & 4 != 0, fl & 1 != 0, fl & 2 != 0);
        }
        Ok(0)
    }
    fn backing(&self, _f: &File) -> Option<Arc<dyn Backing>> {
        Some(Arc::new(GemBacking(self.gem.clone())))
    }
    fn stat(&self, _f: &File) -> Stat {
        Stat { dev: 5, mode: S_IFCHR | 0o600, nlink: 1, size: self.gem.size, blksize: 4096, ..Stat::default() }
    }
    fn label(&self) -> &'static str {
        "dmabuf"
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

fn install_file(ops: Box<dyn FileOps>, path: &str, cloexec: bool) -> Result<usize, Errno> {
    let f = File::new(ops, crate::fs::O_RDWR, path);
    let lim = crate::sched::cur().proc.rlimits.lock()[7].0.min(1 << 16) as usize;
    crate::sched::cur().proc.files().alloc(f, 0, cloexec, lim)
}

fn install_dmabuf(gem: Arc<Gem>, cloexec: bool) -> Result<usize, Errno> {
    install_file(Box::new(DmaBuf { gem }), "/dmabuf", cloexec)
}

/// A `sync_file`: the fd Mesa gets for an EXECBUFFER out-fence.  `poll` reports POLLIN once every fence has signalled (immediately with a
/// synchronous back end); `SYNC_IOC_MERGE` combines two.
pub struct SyncFile {
    pub fences: Vec<Arc<Fence>>,
}

const SYNC_IOC_MERGE: u64 = 0xc030_3e03;

impl FileOps for SyncFile {
    fn poll(&self, _f: &File) -> u32 {
        if self.fences.iter().all(|f| f.is_signaled()) { crate::fs::POLLIN } else { 0 }
    }
    fn ioctl(&self, _f: &File, req: u64, arg: u64) -> Result<u64, Errno> {
        if req != SYNC_IOC_MERGE {
            return Err(ENOTTY);
        }
        // struct sync_merge_data { char name[32]; s32 fd2; s32 fence; u32 flags; u32 pad }
        let m = mm();
        let mut b = [0u8; 48];
        m.read(arg, &mut b)?;
        let fd2 = i32::from_le_bytes(b[32..36].try_into().unwrap());
        let other = crate::sched::cur().proc.files().get(fd2 as i64)?;
        let o = other.ops.as_any().downcast_ref::<SyncFile>().ok_or(EINVAL)?;
        let mut fences = self.fences.clone();
        fences.extend(o.fences.iter().cloned());
        let fd = install_file(Box::new(SyncFile { fences }), "sync_file", true)?;
        b[36..40].copy_from_slice(&(fd as i32).to_le_bytes());
        m.write(arg, &b)?;
        Ok(0)
    }
    fn stat(&self, _f: &File) -> Stat {
        Stat { dev: 5, mode: S_IFCHR | 0o600, nlink: 1, blksize: 4096, ..Stat::default() }
    }
    fn label(&self) -> &'static str {
        "sync_file"
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

/// An fd for `fence` (`EXECBUFFER` with `FENCE_FD_OUT`).
pub fn sync_file_fd(fence: Arc<Fence>) -> Result<usize, Errno> {
    install_file(Box::new(SyncFile { fences: alloc::vec![fence] }), "sync_file", true)
}

// ---------------------------------------------------------------------------------------------------------------
// sysfs: what libdrm's drmGetDevices2 walks (/sys/dev/char/226:N -> .../drm/cardN, device/subsystem, device/uevent).
// ---------------------------------------------------------------------------------------------------------------

pub fn mount_sysfs(root: &Arc<crate::fs::Inode>) {
    use crate::fs::Inode;
    fn dir(p: &Arc<Inode>, n: &str) -> Arc<Inode> {
        if let Ok(Some(d)) = p.child(n) {
            return d;
        }
        let d = Inode::new_dir(0o755);
        let _ = p.add_child(n, d.clone());
        d
    }
    let devs = devices();
    if devs.is_empty() {
        return;
    }
    let sys = dir(root, "sys");
    let bus = dir(&dir(&sys, "bus"), "platform");
    let _ = bus;
    for d in devs {
        let sd = d.drv.sysdev();
        let platform = dir(&dir(&dir(&sys, "devices"), "platform"), &sd.name);
        let mut uevent = alloc::format!("DRIVER={}\nOF_NAME={}\nOF_FULLNAME={}\n", d.drv.info().name, sd.of_name, sd.of_fullname);
        for (i, c) in sd.of_compatible.iter().enumerate() {
            uevent.push_str(&alloc::format!("OF_COMPATIBLE_{i}={c}\n"));
        }
        uevent.push_str(&alloc::format!("OF_COMPATIBLE_N={}\n", sd.of_compatible.len()));
        let ub = uevent.into_bytes();
        let _ = platform.add_child("uevent", Inode::new_gen(0o444, move || ub.clone()));
        let _ = platform.add_child("subsystem", Inode::new_symlink("../../../bus/platform"));
        let drm = dir(&platform, "drm");
        for (nm, minor) in [(alloc::format!("card{}", d.minor), d.minor), (alloc::format!("renderD{}", 128 + d.minor), 128 + d.minor)] {
            let n = dir(&drm, &nm);
            let dv = alloc::format!("{DRM_MAJOR}:{minor}\n").into_bytes();
            let _ = n.add_child("dev", Inode::new_gen(0o444, move || dv.clone()));
            let ue = alloc::format!("MAJOR={DRM_MAJOR}\nMINOR={minor}\nDEVNAME=dri/{nm}\nDEVTYPE=drm_minor\n").into_bytes();
            let _ = n.add_child("uevent", Inode::new_gen(0o444, move || ue.clone()));
            let _ = n.add_child("device", Inode::new_symlink("../.."));
            let _ = n.add_child("subsystem", Inode::new_symlink("../../../../../class/drm"));
            let target = alloc::format!("../../devices/platform/{}/drm/{}", sd.name, nm);
            let _ = dir(&dir(&sys, "dev"), "char").add_child(&alloc::format!("{DRM_MAJOR}:{minor}"), Inode::new_symlink(&target));
            let _ = dir(&dir(&sys, "class"), "drm").add_child(&nm, Inode::new_symlink(&target));
        }
    }
}
