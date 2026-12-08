// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! DRM/KMS: the graphics interface of a Linux desktop (`/dev/dri/card0`).
//!
//! A GPU driver implements [`Driver`] (connectors and modes, putting a buffer
//! on a scanout, a cursor) and calls [`register`]; this layer provides the
//! device nodes, GEM buffers (dumb buffers, PRIME/dma-buf sharing), the KMS
//! object model (CRTC/encoder/connector/plane/framebuffer/property/blob), the
//! legacy and the atomic mode-setting ioctls, page-flip events and master
//! semantics.
//!
//! There is no vblank interrupt (kernel mode runs with interrupts off): the
//! "vblank" is the refresh period of the current mode counted from boot, and
//! flip events become readable at the next such boundary (the timer tick
//! wakes sleepers, see [`on_tick`]).
//!
//! Everything arriving from user space is untrusted: handles, ids, sizes and
//! rectangles are validated with overflow-safe arithmetic, and the number and
//! size of buffers one open file may hold is bounded.

pub mod blit;
pub mod bochs;
pub mod ioctl;
pub mod kms;
pub mod modes;
pub mod simplefb;
pub mod sync;
pub mod virtgpu;

use crate::arch::pic;
use crate::drivers::virtio::Dma;
use crate::errno::*;
use crate::fs::{self, File, FileObject, POLLIN, POLLOUT};
use crate::mm::paging::{PAGE_SIZE, phys_to_virt};
use crate::mm::vm::Backing;
use crate::sync::Spinlock;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::any::Any;
use core::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
pub use modes::Mode;

pub const EBUSY: Errno = Errno(16);
pub const ENOTSUP: Errno = EOPNOTSUPP;

pub const FOURCC_XRGB8888: u32 = 0x3432_5258;
pub const FOURCC_ARGB8888: u32 = 0x3432_5241;
pub const FOURCC_XBGR8888: u32 = 0x3432_4258;
pub const FOURCC_ABGR8888: u32 = 0x3432_4241;

/// Largest single buffer, and what all buffers together may use.
pub const MAX_GEM_BYTES: u64 = 48 << 20;
const MAX_TOTAL_GEM_BYTES: u64 = 160 << 20;
/// Per open file.
const MAX_FILE_GEM_BYTES: u64 = 96 << 20;
const MAX_HANDLES: usize = 1024;
const MAX_FBS_PER_FILE: usize = 256;
const MAX_BLOBS_PER_FILE: usize = 64;
const MAX_EVENTS: usize = 256;

static TOTAL_GEM_BYTES: AtomicU64 = AtomicU64::new(0);

// ---------------------------------------------------------------------------
// The driver interface.
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rect {
    pub x: u32,
    pub y: u32,
    pub w: u32,
    pub h: u32,
}

pub struct Info {
    pub name: &'static str,
    pub desc: &'static str,
    pub date: &'static str,
    pub version: (i32, i32, i32),
}

/// What a connector looks like right now (queried on every GETCONNECTOR).
pub struct ConnectorInfo {
    pub connected: bool,
    /// Preferred mode first.
    pub modes: Vec<Mode>,
    pub mm_width: u32,
    pub mm_height: u32,
    /// `DRM_MODE_CONNECTOR_*`.
    pub typ: u32,
    pub edid: Option<Vec<u8>>,
}

/// A buffer being shown: pixel (x, y) of the screen is at byte
/// `offset + (src_y + y) * pitch + (src_x + x) * 4` of the buffer.
#[derive(Clone)]
pub struct Scanout {
    pub gem: Arc<Gem>,
    pub fourcc: u32,
    pub pitch: u32,
    pub offset: u32,
    pub src_x: u32,
    pub src_y: u32,
    pub mode: Mode,
}

/// The cursor image (ARGB8888, `w`x`h`) and where it is.
#[derive(Clone)]
pub struct Cursor {
    pub gem: Arc<Gem>,
    pub pitch: u32,
    pub offset: u32,
    pub w: u32,
    pub h: u32,
    pub x: i32,
    pub y: i32,
    pub hot_x: i32,
    pub hot_y: i32,
}

/// A graphics device.  All methods may be called with the KMS lock held and
/// must therefore not call back into this layer.  Waits must have time-outs.
pub trait Driver: Send + Sync + 'static {
    fn info(&self) -> Info;
    /// Bus address for `DRM_IOCTL_GET_UNIQUE`, e.g. `pci:0000:00:02.0`.
    fn bus_id(&self) -> String;
    fn outputs(&self) -> usize {
        1
    }
    fn probe(&self, out: usize) -> ConnectorInfo;
    /// `(min_width, max_width, min_height, max_height)` of a framebuffer / mode.
    fn limits(&self) -> (u32, u32, u32, u32) {
        (0, 8192, 0, 8192)
    }
    fn mode_valid(&self, _out: usize, _mode: &Mode) -> bool {
        true
    }
    /// Pixel formats the primary plane accepts.
    fn formats(&self) -> &'static [u32] {
        &[FOURCC_XRGB8888, FOURCC_ARGB8888]
    }
    /// Show `scan` (the mode, buffer or both changed), or turn the output off.
    fn set_scanout(&self, out: usize, scan: Option<&Scanout>) -> Result<(), Errno>;
    /// The content of `damage` (screen coordinates) changed: make it visible.
    fn flush(&self, out: usize, scan: &Scanout, damage: Rect) -> Result<(), Errno>;
    /// Install, replace or remove (`None`) the cursor.
    fn cursor(&self, _out: usize, _cursor: Option<&Cursor>) -> Result<(), Errno> {
        Err(ENOTSUP)
    }
    fn cursor_move(&self, _out: usize, _x: i32, _y: i32) {}
    fn cursor_size(&self) -> u32 {
        64
    }
    /// A buffer is going away (per-device resources hang off `Gem::priv_id`).
    fn gem_free(&self, _gem: &Gem) {}
    /// True when the driver can use a buffer whose memory is several separate runs (`Gem::segments`): it must hand the device every
    /// run, never `Gem::phys`/`Gem::virt` alone.  Others always get one contiguous run (or ENOMEM when memory is too fragmented).
    fn supports_sg(&self) -> bool {
        false
    }
    /// The last user of the device is gone: show the text console again.
    fn restore_console(&self) {}
    fn render_node(&self) -> bool {
        false
    }
    /// The 3D command-submission interface (virtio-gpu with virgl/venus), if the device has one.
    fn gpu3d(&self) -> Option<&dyn virtgpu::Gpu3d> {
        None
    }
    /// Collect completed asynchronous work (fences).  Called from the timer tick: must not block.
    fn reap(&self) {}
    /// Open file `file_id` was closed: release what the driver kept for it (rendering contexts).
    fn file_closed(&self, _file_id: u64) {}
}

// ---------------------------------------------------------------------------
// GEM buffers.
// ---------------------------------------------------------------------------

/// A buffer object: DMA memory that is physically contiguous (`more` empty: it can be mapped into user space as plain device
/// memory and handed to a GPU as one scatter-gather entry), or, when the device driver `supports_sg` and memory is fragmented,
/// several runs (`dma` followed by `more`).
pub struct Gem {
    /// Unique among all buffers of all devices; also the mmap offset key.
    pub id: u64,
    /// The buffer's memory, or its first run when `more` is not empty.
    pub dma: Dma,
    /// Further runs of a fragmented buffer, in order after `dma`; empty for a contiguous buffer.
    pub more: Vec<Dma>,
    pub size: u64,
    pub width: u32,
    pub height: u32,
    pub pitch: u32,
    pub bpp: u32,
    /// Free for the driver (virtio-gpu: host resource id).
    pub priv_id: AtomicU32,
    pub dev: Arc<dyn Driver>,
    /// The last GPU job that uses the buffer (3D); `WAIT` and reads of the contents wait for it.
    pub busy: Spinlock<Option<Arc<sync::Fence>>>,
    /// True for a buffer without guest memory (a host-only blob): `dma` is empty, mapping goes through the driver.
    pub host_only: bool,
}

static NEXT_GEM_ID: AtomicU64 = AtomicU64::new(1);

impl Gem {
    /// Kernel virtual address of the first byte.  Valid for the whole buffer only when `is_contiguous()`; use `run_at` otherwise.
    pub fn virt(&self) -> u64 {
        phys_to_virt(self.dma.phys())
    }
    /// Physical address of the first byte; the whole buffer only when `is_contiguous()`.
    pub fn phys(&self) -> u64 {
        self.dma.phys()
    }
    pub fn is_contiguous(&self) -> bool {
        self.more.is_empty()
    }
    /// The buffer's physical runs in order: (physical address, length in bytes), page aligned.  Empty for a host-only buffer.
    pub fn segments(&self) -> Vec<(u64, u64)> {
        let mut v = Vec::new();
        if self.dma.len() == 0 {
            return v;
        }
        v.push((self.dma.phys(), self.dma.len() as u64));
        for d in &self.more {
            v.push((d.phys(), d.len() as u64));
        }
        v
    }
    /// Kernel virtual address of byte `off` and how many bytes follow it inside the same physical run (`None` past the end).
    pub fn run_at(&self, mut off: u64) -> Option<(u64, u64)> {
        for d in core::iter::once(&self.dma).chain(self.more.iter()) {
            let len = d.len() as u64;
            if off < len {
                return Some((phys_to_virt(d.phys() + off), len - off));
            }
            off -= len;
        }
        None
    }
    /// Copy `out.len()` bytes starting at `off` out of the buffer (across runs).
    pub fn read(&self, off: u64, out: &mut [u8]) {
        let mut done = 0usize;
        while done < out.len() {
            let Some((va, run)) = self.run_at(off + done as u64) else { break };
            let n = (run as usize).min(out.len() - done);
            // Safety: `run_at` returned a kernel direct-map address with `run` valid bytes behind it.
            unsafe { core::ptr::copy_nonoverlapping(va as *const u8, out[done..].as_mut_ptr(), n) };
            done += n;
        }
    }
    /// Copy `data` into the buffer starting at `off` (across runs).
    pub fn write(&self, off: u64, data: &[u8]) {
        let mut done = 0usize;
        while done < data.len() {
            let Some((va, run)) = self.run_at(off + done as u64) else { break };
            let n = (run as usize).min(data.len() - done);
            // Safety: as in `read`.
            unsafe { core::ptr::copy_nonoverlapping(data[done..].as_ptr(), va as *mut u8, n) };
            done += n;
        }
    }
}

/// `drm.sg=N` on the kernel command line (or the self-test): buffers of drivers that take scatter-gather memory are built from runs
/// of N pages, with a spacer page between the runs so that they are really not adjacent (tests the fragmented-buffer paths:
/// multi-entry ATTACH_BACKING, user mappings that walk the run list).  0 = only when memory is too fragmented.
pub static SG_RUN_PAGES: AtomicUsize = AtomicUsize::new(0);

/// Try one contiguous run; when memory is too fragmented and the driver takes scatter-gather buffers, assemble the buffer from runs
/// of 2 MiB, halving down to one page where the allocator cannot give more.  (Dropping the runs on failure frees them.)
fn alloc_gem_memory(pages: usize, sg_ok: bool) -> Result<(Dma, Vec<Dma>), Errno> {
    let force = SG_RUN_PAGES.load(Ordering::Relaxed);
    if sg_ok && force > 0 && pages > force {
        return alloc_runs(pages, force, true);
    }
    match Dma::alloc(pages) {
        Ok(d) => return Ok((d, Vec::new())),
        Err(e) if !sg_ok || pages <= 1 => return Err(e),
        Err(_) => {}
    }
    alloc_runs(pages, 512, false)
}

/// `pages` pages in runs of at most `run` pages (a run the allocator cannot give is halved, down to one page).  `spacers`: keep a
/// one-page allocation between consecutive runs until all are placed, so the runs cannot be physically adjacent.
fn alloc_runs(pages: usize, run: usize, spacers: bool) -> Result<(Dma, Vec<Dma>), Errno> {
    let mut runs: Vec<Dma> = Vec::new();
    let mut gaps: Vec<Dma> = Vec::new();
    let mut left = pages;
    let mut want = left.min(run).max(1);
    while left > 0 {
        let n = want.min(left);
        match Dma::alloc(n) {
            Ok(d) => {
                left -= n;
                runs.push(d);
                if spacers && left > 0 {
                    if let Ok(g) = Dma::alloc(1) {
                        gaps.push(g);
                    }
                }
            }
            Err(e) if n == 1 => return Err(e),
            Err(_) => want = (n / 2).max(1),
        }
    }
    drop(gaps);
    let first = runs.remove(0);
    Ok((first, runs))
}

impl Drop for Gem {
    fn drop(&mut self) {
        // The driver goes first: a device resource must be gone before its memory is.
        self.dev.gem_free(self);
        // A host-only buffer never reserved guest memory (create_gem_ex): giving it back would underflow the counter.
        if !self.host_only {
            TOTAL_GEM_BYTES.fetch_sub(self.size, Ordering::Relaxed);
        }
    }
}

// ---------------------------------------------------------------------------
// Devices.
// ---------------------------------------------------------------------------

struct MasterState {
    /// Id of the file that is master, if any.
    owner: Option<u64>,
    /// Magic numbers handed out by GET_MAGIC: (magic, file id), and the authenticated files.
    magics: Vec<(u32, u64)>,
    authed: Vec<u64>,
}

pub struct Device {
    pub minor: u32,
    pub drv: Arc<dyn Driver>,
    pub kms: Spinlock<kms::Kms>,
    master: Spinlock<MasterState>,
    open_files: AtomicU32,
}

static DEVICES: Spinlock<Vec<Arc<Device>>> = Spinlock::new(Vec::new());
static NEXT_FILE_ID: AtomicU64 = AtomicU64::new(1);
/// Events queued in all files; while there are any, every timer tick wakes the pollers.
static PENDING: AtomicU32 = AtomicU32::new(0);

/// Make a GPU available as `/dev/dri/cardN`.
pub fn register(drv: Arc<dyn Driver>) -> Result<(), Errno> {
    let mut devs = DEVICES.lock();
    let minor = devs.len() as u32;
    if minor >= 8 {
        return Err(ENOSPC);
    }
    let kms = kms::Kms::new(&drv)?;
    let render = drv.render_node();
    let name = drv.info().name;
    let bus = drv.bus_id();
    devs.push(Arc::new(Device {
        minor,
        drv,
        kms: Spinlock::new(kms),
        master: Spinlock::new(MasterState { owner: None, magics: Vec::new(), authed: Vec::new() }),
        open_files: AtomicU32::new(0),
    }));
    drop(devs);
    if let Err(e) = fs::ramfs::add_drm_nodes(minor, render) {
        println!("drm: cannot create the device nodes (errno {})", e.0);
    }
    println!("drm: /dev/dri/card{} is {} ({}){}", minor, name, bus, if render { " + render node" } else { "" });
    Ok(())
}

pub static TRACE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static GENERIC_ONLY: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Kernel command line: `drm.generic=1` uses the generic framebuffer driver
/// even where a native one exists (to test it).
pub fn early_args(cmdline: &str) {
    TRACE.store(cmdline.split_ascii_whitespace().any(|w| w == "drm.trace=1"), Ordering::Relaxed);
    for w in cmdline.split_ascii_whitespace() {
        if let Some(v) = w.strip_prefix("strace=") {
            crate::syscall::STRACE.store(v.parse().unwrap_or(0), Ordering::Relaxed);
        }
    }
    if cmdline.split_ascii_whitespace().any(|w| w == "drm.generic=1") {
        GENERIC_ONLY.store(true, Ordering::Relaxed);
    }
    if let Some(n) = cmdline.split_ascii_whitespace().find_map(|w| w.strip_prefix("drm.sg=")).and_then(|v| v.parse::<usize>().ok()) {
        SG_RUN_PAGES.store(n, Ordering::Relaxed);
        if n > 0 {
            println!("drm: buffers of scatter-gather drivers are built from runs of {} page(s) (drm.sg={})", n, n);
        }
    }
    // `pomelo.nogpu=1` (safe graphics): never touch a native GPU driver (VMware SVGA, virtio-gpu, Bochs), use the firmware
    // (UEFI GOP) frame buffer through the generic driver only.  `pomelo.noaccel=1` is read by user space (desk-session).
    if cmdline.split_ascii_whitespace().any(|w| w == "pomelo.nogpu=1" || w == "nomodeset") {
        NOGPU.store(true, Ordering::Relaxed);
        GENERIC_ONLY.store(true, Ordering::Relaxed);
        println!("drm: safe graphics (pomelo.nogpu=1): native GPU drivers disabled, generic firmware frame buffer only");
    }
}

static NOGPU: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// `pomelo.nogpu=1` (or `nomodeset`) was given: no native GPU driver may start.
pub fn nogpu() -> bool {
    NOGPU.load(Ordering::Relaxed)
}

/// `drm.generic=1` was given on the kernel command line.
pub fn generic_forced() -> bool {
    GENERIC_ONLY.load(Ordering::Relaxed)
}

/// The display the text console runs on becomes a DRM device: natively (Bochs)
/// or, when asked or for a framebuffer without a native driver, generically.
pub fn register_display(fb: crate::drivers::display::Framebuffer) {
    if GENERIC_ONLY.load(Ordering::Relaxed) || crate::drivers::display::bochs().is_none() {
        use crate::drivers::display::PixelFormat as Pf;
        // Only the two layouts DRM names are exposed; odd GOP bit masks stay console-only.
        let format = if fb.format == Pf::XRGB8888 {
            simplefb::PixelFormat::Xrgb8888
        } else if fb.format == Pf::XBGR8888 {
            simplefb::PixelFormat::Xbgr8888
        } else {
            println!("drm: generic framebuffer not registered: unusual pixel layout (not XRGB8888/XBGR8888), console only");
            return;
        };
        let lin = simplefb::LinearFb { virt: fb.virt, width: fb.width, height: fb.height, stride: fb.stride, format };
        if let Err(e) = simplefb::register(lin) {
            println!("drm: generic framebuffer not registered (errno {})", e.0);
        }
    } else {
        bochs::register();
    }
}

/// Release every device (shutdown).  Open files hold their own references.
pub fn shutdown() {
    let devs = core::mem::take(&mut *DEVICES.lock());
    for d in devs {
        if Arc::strong_count(&d) != 1 {
            println!("drm: card{} still in use at shutdown", d.minor);
        }
        d.kms.lock().clear();
        d.drv.restore_console();
    }
}

/// (minor, driver, has render node) of every card, for `drivers::devreg`.
pub fn cards() -> Vec<(u32, Arc<dyn Driver>, bool)> {
    DEVICES.lock().iter().map(|d| (d.minor, d.drv.clone(), d.drv.render_node())).collect()
}

pub fn device(minor: u32) -> Option<Arc<Device>> {
    DEVICES.lock().iter().find(|d| d.minor == minor).cloned()
}

impl Device {
    pub fn create_gem(&self, width: u32, height: u32, bpp: u32, pitch: u32, size: u64) -> Result<Arc<Gem>, Errno> {
        self.create_gem_ex(width, height, bpp, pitch, size, false)
    }

    /// `host_only`: no guest memory is allocated (the contents live in the host; see `Gem::host_only`).
    pub fn create_gem_ex(&self, width: u32, height: u32, bpp: u32, pitch: u32, size: u64, host_only: bool) -> Result<Arc<Gem>, Errno> {
        if size == 0 || size > MAX_GEM_BYTES {
            return Err(EINVAL);
        }
        let size = size.div_ceil(PAGE_SIZE) * PAGE_SIZE;
        if host_only {
            return Ok(Arc::new(Gem {
                id: NEXT_GEM_ID.fetch_add(1, Ordering::Relaxed),
                dma: Dma::empty(),
                more: Vec::new(),
                size,
                width,
                height,
                pitch,
                bpp,
                priv_id: AtomicU32::new(0),
                dev: self.drv.clone(),
                busy: Spinlock::new(None),
                host_only: true,
            }));
        }
        // Reserve first so that concurrent creators cannot overshoot the cap.
        if TOTAL_GEM_BYTES.fetch_add(size, Ordering::Relaxed) + size > MAX_TOTAL_GEM_BYTES {
            TOTAL_GEM_BYTES.fetch_sub(size, Ordering::Relaxed);
            return Err(ENOMEM);
        }
        let (dma, more) = match alloc_gem_memory((size / PAGE_SIZE) as usize, self.drv.supports_sg()) {
            Ok(d) => d,
            Err(e) => {
                TOTAL_GEM_BYTES.fetch_sub(size, Ordering::Relaxed);
                return Err(e);
            }
        };
        Ok(Arc::new(Gem {
            id: NEXT_GEM_ID.fetch_add(1, Ordering::Relaxed),
            dma,
            more,
            size,
            width,
            height,
            pitch,
            bpp,
            priv_id: AtomicU32::new(0),
            dev: self.drv.clone(),
            busy: Spinlock::new(None),
            host_only: false,
        }))
    }
}

// ---------------------------------------------------------------------------
// Open files.
// ---------------------------------------------------------------------------

/// A queued event, readable once `due_ns` has passed.
pub struct Event {
    pub due_ns: u64,
    pub data: [u8; 32],
}

pub struct FileState {
    pub handles: BTreeMap<u32, Arc<Gem>>,
    next_handle: u32,
    pub bytes: u64,
    pub fbs: Vec<u32>,
    pub blobs: Vec<u32>,
    pub events: VecDeque<Event>,
    pub universal_planes: bool,
    pub atomic: bool,
    pub aspect_ratio: bool,
    pub writeback: bool,
    pub syncobjs: sync::SyncTable,
    next_syncobj: u32,
}

pub struct DrmFile {
    pub dev: Arc<Device>,
    pub id: u64,
    pub render: bool,
    pub st: Spinlock<FileState>,
}

/// Open `/dev/dri/*`.  `node` is the minor as stored in the inode: card N is
/// N, render node N is 128 + N.
pub fn open(node: u8, flags: u32, path: String) -> Result<Arc<File>, Errno> {
    let render = node >= 128;
    let dev = device((node & 127) as u32).ok_or(ENODEV)?;
    if render && !dev.drv.render_node() {
        return Err(ENODEV);
    }
    let id = NEXT_FILE_ID.fetch_add(1, Ordering::Relaxed);
    let file = DrmFile {
        dev: dev.clone(),
        id,
        render,
        st: Spinlock::new(FileState {
            handles: BTreeMap::new(),
            next_handle: 1,
            bytes: 0,
            fbs: Vec::new(),
            blobs: Vec::new(),
            events: VecDeque::new(),
            universal_planes: false,
            atomic: false,
            aspect_ratio: false,
            writeback: false,
            syncobjs: BTreeMap::new(),
            next_syncobj: 0,
        }),
    };
    dev.open_files.fetch_add(1, Ordering::Relaxed);
    if !render {
        // The first opener of an unowned device becomes master, as in Linux.
        let mut m = dev.master.lock();
        if m.owner.is_none() {
            m.owner = Some(id);
        }
    }
    Ok(File::object_at(Arc::new(file), flags, path))
}

impl DrmFile {
    pub fn is_master(&self) -> bool {
        self.dev.master.lock().owner == Some(self.id)
    }

    pub fn is_authenticated(&self) -> bool {
        self.is_master() || self.dev.master.lock().authed.contains(&self.id)
    }

    pub fn set_master(&self) -> Result<(), Errno> {
        let mut m = self.dev.master.lock();
        match m.owner {
            Some(o) if o == self.id => Ok(()),
            Some(_) => Err(EINVAL),
            None => {
                m.owner = Some(self.id);
                Ok(())
            }
        }
    }

    pub fn drop_master(&self) -> Result<(), Errno> {
        let mut m = self.dev.master.lock();
        if m.owner != Some(self.id) {
            return Err(EINVAL);
        }
        m.owner = None;
        Ok(())
    }

    pub fn get_magic(&self) -> u32 {
        let mut m = self.dev.master.lock();
        if let Some((magic, _)) = m.magics.iter().find(|(_, f)| *f == self.id) {
            return *magic;
        }
        let mut magic;
        loop {
            magic = (crate::rng::next_u64() as u32) & 0x7fff_ffff;
            if magic != 0 && !m.magics.iter().any(|(x, _)| *x == magic) {
                break;
            }
        }
        if m.magics.len() < 1024 {
            m.magics.push((magic, self.id));
        }
        magic
    }

    pub fn auth_magic(&self, magic: u32) -> Result<(), Errno> {
        let mut m = self.dev.master.lock();
        let pos = m.magics.iter().position(|(x, _)| *x == magic).ok_or(EINVAL)?;
        let (_, file) = m.magics.remove(pos);
        if !m.authed.contains(&file) {
            m.authed.push(file);
        }
        Ok(())
    }

    /// Give `gem` a handle in this file (the existing one if it has one).
    pub fn add_handle(&self, gem: &Arc<Gem>) -> Result<u32, Errno> {
        let mut st = self.st.lock();
        if let Some((h, _)) = st.handles.iter().find(|(_, g)| Arc::ptr_eq(g, gem)) {
            return Ok(*h);
        }
        if st.handles.len() >= MAX_HANDLES {
            return Err(ENOSPC);
        }
        let h = st.next_handle;
        st.next_handle = st.next_handle.checked_add(1).ok_or(ENOSPC)?;
        st.bytes += gem.size;
        st.handles.insert(h, gem.clone());
        Ok(h)
    }

    pub fn gem(&self, handle: u32) -> Result<Arc<Gem>, Errno> {
        self.st.lock().handles.get(&handle).cloned().ok_or(ENOENT)
    }

    /// Create a buffer and a handle for it, charging this file.
    pub fn create_dumb(&self, width: u32, height: u32, bpp: u32) -> Result<(u32, u32, u64), Errno> {
        if width == 0 || height == 0 || bpp == 0 || bpp > 32 || width > 16384 || height > 16384 {
            return Err(EINVAL);
        }
        let bytes_pp = bpp.div_ceil(8) as u64;
        let pitch = (width as u64 * bytes_pp).div_ceil(64) * 64;
        let size = pitch.checked_mul(height as u64).ok_or(EINVAL)?;
        if size > MAX_GEM_BYTES {
            return Err(EINVAL);
        }
        {
            let st = self.st.lock();
            if st.bytes + size > MAX_FILE_GEM_BYTES || st.handles.len() >= MAX_HANDLES {
                return Err(ENOMEM);
            }
        }
        let gem = self.dev.create_gem(width, height, bpp, pitch as u32, size)?;
        let gsize = gem.size;
        let h = self.add_handle(&gem)?;
        Ok((h, pitch as u32, gsize))
    }

    pub fn close_handle(&self, handle: u32) -> Result<(), Errno> {
        let gem = {
            let mut st = self.st.lock();
            let g = st.handles.remove(&handle).ok_or(EINVAL)?;
            st.bytes = st.bytes.saturating_sub(g.size);
            g
        };
        drop(gem); // freed (if last) outside the lock
        Ok(())
    }

    /// Queue an event for delivery at `due_ns`.
    pub fn push_event(&self, due_ns: u64, data: [u8; 32]) -> Result<(), Errno> {
        {
            let mut st = self.st.lock();
            if st.events.len() >= MAX_EVENTS {
                return Err(ENOMEM);
            }
            // Keep the queue sorted by due time (stable for equal times).
            let pos = st.events.iter().position(|e| e.due_ns > due_ns).unwrap_or(st.events.len());
            st.events.insert(pos, Event { due_ns, data });
        }
        PENDING.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn ready_events(&self, now: u64) -> usize {
        self.st.lock().events.iter().take_while(|e| e.due_ns <= now).count()
    }

    pub fn limits(&self) -> (u64, u64, usize) {
        (MAX_FILE_GEM_BYTES, MAX_BLOBS_PER_FILE as u64, MAX_FBS_PER_FILE)
    }
}

impl FileObject for DrmFile {
    fn read(&self, out: &mut [u8], nonblock: bool) -> Result<usize, Errno> {
        loop {
            let now = pic::now_ns();
            {
                let mut st = self.st.lock();
                let mut n = 0;
                while let Some(e) = st.events.front() {
                    if e.due_ns > now || n + 32 > out.len() {
                        break;
                    }
                    out[n..n + 32].copy_from_slice(&e.data);
                    n += 32;
                    st.events.pop_front();
                    PENDING.fetch_sub(1, Ordering::Relaxed);
                }
                if n > 0 {
                    return Ok(n);
                }
                if out.len() < 32 && !st.events.is_empty() {
                    return Err(EINVAL);
                }
            }
            if nonblock {
                return Err(EAGAIN);
            }
            if crate::task::signal::pending() {
                return Err(EINTR);
            }
            fs::POLL_WQ.sleep_until(Some(pic::ticks() + 1));
        }
    }

    fn write(&self, _buf: &[u8], _nonblock: bool) -> Result<usize, Errno> {
        Err(EINVAL)
    }

    fn poll(&self) -> u32 {
        let now = pic::now_ns();
        if self.ready_events(now) > 0 {
            return POLLIN | POLLOUT;
        }
        POLLOUT
    }

    fn label(&self) -> &'static str {
        "/dev/dri/card"
    }

    fn rdev(&self) -> u64 {
        (226 << 8) | (self.dev.minor as u64 + if self.render { 128 } else { 0 })
    }

    fn mode(&self) -> u32 {
        0o20666
    }

    fn on_close(&self) {
        let dev = &self.dev;
        let (fbs, blobs, handles) = {
            let mut st = self.st.lock();
            PENDING.fetch_sub(st.events.len() as u32, Ordering::Relaxed);
            st.events.clear();
            (core::mem::take(&mut st.fbs), core::mem::take(&mut st.blobs), core::mem::take(&mut st.handles))
        };
        {
            let mut m = dev.master.lock();
            if m.owner == Some(self.id) {
                m.owner = None;
            }
            m.magics.retain(|(_, f)| *f != self.id);
            m.authed.retain(|f| *f != self.id);
        }
        let last = dev.open_files.fetch_sub(1, Ordering::Relaxed) == 1;
        dev.drv.file_closed(self.id);
        {
            let mut k = dev.kms.lock();
            for fb in fbs {
                k.remove_fb(&dev.drv, fb);
            }
            for b in blobs {
                k.blobs.remove(&b);
            }
            k.gc_orphans();
            if last {
                k.lastclose(&dev.drv);
            }
        }
        drop(handles); // buffers still shown or mapped elsewhere stay alive via their other references
        fs::notify();
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// Timer tick: while events are queued, let pollers look again (an event
/// becomes readable by the passing of time alone).
pub fn on_tick() {
    reap_all();
    if PENDING.load(Ordering::Relaxed) > 0 {
        fs::notify();
    }
}

/// Collect completed asynchronous GPU work (fences signal) and resolve merged fences.  try_lock: never waits, so it is
/// safe in the timer tick and for pollers (`sync_file` poll, syncobj waits): the device's MSI-X vector only wakes them,
/// whoever wakes up does the collecting.
pub fn reap_all() {
    if let Some(devs) = DEVICES.try_lock() {
        for d in devs.iter() {
            d.drv.reap();
        }
    }
    sync::on_tick();
}

// ---------------------------------------------------------------------------
// dma-buf: a buffer shared between processes as a file descriptor.
// ---------------------------------------------------------------------------

pub struct DmaBuf {
    pub gem: Arc<Gem>,
}

impl FileObject for DmaBuf {
    fn poll(&self) -> u32 {
        POLLIN | POLLOUT
    }
    fn label(&self) -> &'static str {
        "/dmabuf"
    }
    fn mode(&self) -> u32 {
        0o100600
    }
    fn seek(&self, offset: i64, whence: u64) -> Result<u64, Errno> {
        match (whence, offset) {
            (0, 0) => Ok(0),
            (2, 0) => Ok(self.gem.size),
            _ => Err(EINVAL),
        }
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// `mmap` of a DRM or dma-buf file: `Some(backing)` if `f` is one.
pub fn mmap(f: &File, offset: u64, len: u64, exec: bool) -> Option<Result<Backing, Errno>> {
    let (gem, off): (Arc<Gem>, u64) = if let Some(d) = f.as_object::<DmaBuf>() {
        (d.gem.clone(), offset)
    } else if let Some(d) = f.as_object::<DrmFile>() {
        // The fake offsets handed out by MAP_DUMB: buffer id in the upper half.
        let id = offset >> 32;
        let gem = match d.st.lock().handles.values().find(|g| g.id == id) {
            Some(g) => g.clone(),
            None => return Some(Err(EINVAL)),
        };
        (gem, offset & 0xffff_ffff)
    } else {
        return None;
    };
    if exec || off % PAGE_SIZE != 0 {
        return Some(Err(EINVAL));
    }
    match off.checked_add(len) {
        Some(end) if end <= gem.size => {}
        _ => return Some(Err(EINVAL)),
    }
    if !gem.host_only && gem.dma.len() != 0 && !gem.is_contiguous() {
        // A fragmented buffer: the mapping walks the list of runs (`Backing::Device::segs`); `base` is the offset in the buffer.
        let keep: Arc<dyn Any + Send + Sync> = gem.clone();
        return Some(Ok(Backing::Device { base: off, len, name: "/dev/dri/card0".into(), keep: Some(keep), hold: None, segs: Some(Arc::new(gem.segments())), cache: None }));
    }
    let (base, cache) = if gem.host_only || gem.dma.len() == 0 {
        // Host-visible blob: a window of the device's shared memory region, with the cache attribute the device asked for.
        match gem.dev.gpu3d().map(|g| g.map_blob(&gem)) {
            Some(Ok(p)) => p,
            Some(Err(e)) => return Some(Err(e)),
            None => return Some(Err(ENODEV)),
        }
    } else {
        (gem.phys(), None)
    };
    let keep: Arc<dyn Any + Send + Sync> = gem.clone();
    Some(Ok(Backing::Device { base: base + off, len, name: "/dev/dri/card0".into(), keep: Some(keep), hold: None, segs: None, cache }))
}
