// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! The in-memory root file system.
//!
//! A tree of reference-counted inodes.  Directories own their children;
//! there are no parent pointers (path walking keeps the chain of visited
//! directories instead), so the tree has no reference cycles and an unlinked
//! file disappears as soon as the last open descriptor is closed.
//!
//! File contents live in a per-file page cache (see [`FileData`]); files from
//! the initramfs are copied out of the kernel image page by page on first use.

use super::backend::{Attr, DiskLink, NodeType};
use super::inotify::{self, Watch};
use super::socket::Socket;
use crate::errno::*;
use crate::mm::paging::phys_to_virt;
use crate::mm::phys;
use crate::sync::Spinlock;
use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

pub const S_IFMT: u32 = 0o170000;
pub const S_IFDIR: u32 = 0o040000;
pub const S_IFCHR: u32 = 0o020000;
pub const S_IFREG: u32 = 0o100000;
pub const S_IFLNK: u32 = 0o120000;
pub const S_IFSOCK: u32 = 0o140000;
pub const S_IFBLK: u32 = 0o060000;
/// `st_dev` of the root (initramfs) file system; mounts get their own numbers.
pub const ROOT_DEV: u32 = 1;

const NAME_MAX: usize = 255;
const MAX_SYMLINKS: u32 = 40;
/// Largest regular file (16 TiB, what PomeloFS can store; pages are only allocated when touched, so this does not reserve memory.  Was 4 GiB, which stopped every disk file system there; before that 256 MiB).
pub const MAX_FILE_SIZE: usize = 1 << 44;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Dev {
    Console,
    Null,
    Zero,
    Random,
    /// The display's frame buffer.
    Fb,
    /// A disk: index into `drivers::block::devices()`.
    Block(u16),
    /// Sound: 0 = /dev/dsp, 1 = /dev/mixer (see `drivers::audio`).
    Audio(u8),
    /// `/dev/drvhost`: hands PCI functions to user-space driver hosts.
    Devhost,
    /// `/dev/netproxy`: generic-netlink families and network interfaces for driver hosts.
    Netproxy,
    /// `/dev/kvm`: virtual machines (src/virt).
    Kvm,
    /// A USB node (evdev, serial, usbfs); the code is decoded by `drivers::usb`.
    Usb(u32),
    /// `/dev/dri/cardN` (N) and `renderD(128+N)` (128+N), see `drivers::drm`.
    Drm(u8),
    /// `/dev/input/eventN`, see `drivers::input`.
    Input(u8),
    /// `/dev/rtc0`: the CMOS clock (see `drivers::rtc`).
    Rtc,
    /// `/dev/uinput`, see `drivers::uinput`.
    Uinput,
    /// `/dev/i2c-N`: raw I2C bus access (see `drivers::i2c::dev`).
    I2c(u8),
    /// `/dev/tpm0` (0) and `/dev/tpmrm0` (1), see `drivers::tpm::dev`.
    Tpm(u8),
    /// `/dev/gpiochipN`: GPIO character device (see `drivers::gpio::cdev`).
    Gpio(u8),
    /// `/dev/spidevB.C`: user-space SPI access; the number is the spidev minor.
    Spidev(u16),
    /// `/dev/ptmx`: opening allocates a pty master (see `fs::pty`).
    Ptmx,
    /// `/dev/pts/N`: the slave of pty N.
    Pts(u16),
    /// `/dev/tty`: the controlling terminal of the caller.
    Tty,
    /// `/dev/fuse`: the server side of a FUSE file system (see `fs::fuse`).
    Fuse,
}

/// Where the not-yet-cached pages of a file come from.
pub trait PageSource: Send + Sync {
    /// Fill `buf` (one page, pre-zeroed) with page `index` of the file.
    /// Bytes past the end of the file must be left zero.
    fn read_page(&self, index: u64, buf: &mut [u8]) -> Result<(), Errno>;

    /// Fill several consecutive pages (readahead): `pages[i]` is page
    /// `index + i`, pre-zeroed.  Bytes past the end of the file stay zero.
    /// Sources that can merge neighbouring disk blocks into one request
    /// should override this; the default asks for one page at a time.
    fn read_pages(&self, index: u64, pages: &mut [&mut [u8]]) -> Result<(), Errno> {
        for (i, page) in pages.iter_mut().enumerate() {
            self.read_page(index + i as u64, page)?;
        }
        Ok(())
    }

    /// Like `read_pages`, for sources that can read straight into the destination: `buf` is `n` whole pages in one
    /// piece of memory, **not pre-zeroed** (the page cache skips the clearing and the bounce copy).  The source must
    /// write every byte (holes and everything past the end of the file as zeros).  `None` = not supported for this file
    /// (the page cache then uses `read_pages`).
    fn read_pages_direct(&self, _index: u64, _buf: &mut [u8]) -> Option<Result<(), Errno>> {
        None
    }

    /// May the background prefetcher (`fs::prefetch`) call `read_pages_direct` without the big kernel lock?  Only for
    /// sources whose code is safe to run on several CPUs at once.
    fn prefetchable(&self) -> bool {
        false
    }
}

/// Number of times a page source was read (disk accesses on behalf of the page cache): lets the fault handler tell
/// a major fault from a minor one without taking the file's lock.
static SOURCE_FILLS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

pub fn source_fills() -> u64 {
    SOURCE_FILLS.load(core::sync::atomic::Ordering::Relaxed)
}

/// Pages read at least per page-cache miss of a file mapping (boot argument `mmra=`).
pub static MMAP_MIN_WINDOW: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(16);

/// `fillcopy` on the kernel command line: read page-cache fills through the bounce buffer as before (A/B measurements).
pub static FILL_COPY: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Pages held by all files' page caches (tmpfs/ramfs contents included): /proc/meminfo `Cached`.
static CACHE_PAGES: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

pub fn cache_pages() -> u64 {
    CACHE_PAGES.load(core::sync::atomic::Ordering::Relaxed)
}

/// Largest readahead window, in pages.
const MAX_READAHEAD: u64 = 256;

enum Base {
    /// Nothing: uncached pages are zero.
    None,
    /// A slice of the kernel image (initramfs files).
    Static(&'static [u8]),
    /// Read on demand from somewhere else (e.g. a disk image).
    Source(Arc<dyn PageSource>),
}

/// Contents of a regular file: the page cache.
///
/// Pages are ordinary reference-counted frames, so `mmap` can map them straight
/// into user address spaces (shared mappings alias them, private mappings
/// copy on write).  Pages not yet in the cache come from `base`; only the
/// first `base_len` bytes of the base are valid (truncation shrinks it).
/// Writes only ever modify the cache: a base is never written back.
pub struct FileData {
    size: u64,
    pages: BTreeMap<u64, u64>,
    base: Base,
    base_len: u64,
    /// Pages changed since the last writeback (disk-backed files only matter).
    dirty: BTreeSet<u64>,
    /// Mapped shared and writable right now: stores through the mapping
    /// are invisible to the kernel, so every cached page counts as dirty.
    mapped_writable: bool,
    /// Number of live writable shared mappings (`WritableMap` guards).
    wmaps: u32,
    /// The size changed since the last writeback.
    size_dirty: bool,
    /// Readahead state: the page where the next cache miss is expected if
    /// the file is being read sequentially (`u64::MAX` = nothing read yet),
    /// and the size of the last window.
    ra_expected: u64,
    ra_window: u64,
    /// File mappings: up to `MM_STREAMS` access streams (a program's threads each walk their own part of a big file):
    /// where the next miss of the stream is expected and its current window.  A miss that continues a stream doubles
    /// the window (up to `MAX_READAHEAD`), any other miss starts a new stream with the base window.
    mm_streams: [(u64, u64); MM_STREAMS],
    mm_next: usize,
    /// Already on the global list of files waiting for writeback.
    pub(super) queued: bool,
}

const PAGE: u64 = 4096;
const MM_STREAMS: usize = 8;
/// Files at least this big (bytes) get `LARGE_MAPPED_WINDOW` pages per miss when mapped.
const LARGE_MAPPED_FILE: u64 = 32 << 20;
const LARGE_MAPPED_WINDOW: u64 = 128;

impl FileData {
    pub const fn new() -> FileData {
        FileData {
            size: 0,
            pages: BTreeMap::new(),
            base: Base::None,
            base_len: 0,
            dirty: BTreeSet::new(),
            mapped_writable: false,
            wmaps: 0,
            size_dirty: false,
            ra_expected: u64::MAX,
            ra_window: 0,
            mm_streams: [(u64::MAX, 0); MM_STREAMS],
            mm_next: 0,
            queued: false,
        }
    }

    pub fn from_static(data: &'static [u8]) -> FileData {
        let len = data.len() as u64;
        let mut file = FileData::new();
        (file.size, file.base, file.base_len) = (len, Base::Static(data), len);
        file
    }

    /// A file of `size` bytes whose pages are fetched from `source` on first use.
    pub fn from_source(size: u64, source: Arc<dyn PageSource>) -> FileData {
        let mut file = FileData::new();
        (file.size, file.base, file.base_len) = (size, Base::Source(source), size);
        file
    }

    pub fn size(&self) -> u64 {
        self.size
    }

    /// Fill `buf` (one zeroed page) with the base contents of page `index`.
    fn load_base(&self, index: u64, buf: &mut [u8]) -> Result<(), Errno> {
        let start = index.saturating_mul(PAGE);
        if start >= self.base_len {
            return Ok(());
        }
        let valid = (self.base_len - start).min(PAGE) as usize;
        match &self.base {
            Base::None => {}
            Base::Static(data) => buf[..valid].copy_from_slice(&data[start as usize..start as usize + valid]),
            Base::Source(source) => {
                SOURCE_FILLS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                source.read_page(index, buf)?;
                buf[valid..].fill(0); // hide anything past a truncation point
            }
        }
        Ok(())
    }

    /// How many pages to fetch for a miss at `index`: more while the file is
    /// read sequentially, a single page for random access (so that random
    /// reads do not drag in data nobody asked for).
    fn readahead_window(&self, index: u64) -> u64 {
        let sequential = if self.ra_expected == u64::MAX { index == 0 } else { index == self.ra_expected };
        if sequential { (self.ra_window.max(2) * 2).min(MAX_READAHEAD) } else { 1 }
    }

    /// Window for a miss of a file mapping at `index` (see `mm_streams`).
    fn mm_window(&self, index: u64, base: u64) -> u64 {
        // A big file touched through a mapping is a model or a database being loaded: read it in big pieces from the start.
        let base = if self.base_len >= LARGE_MAPPED_FILE { base.max(LARGE_MAPPED_WINDOW) } else { base };
        for &(expected, window) in &self.mm_streams {
            if expected != u64::MAX && index >= expected && index - expected <= 32 {
                return (window * 2).clamp(base, MAX_READAHEAD);
            }
        }
        base
    }

    /// Remember that a stream continues at `next` with window `window`.
    fn mm_note(&mut self, index: u64, next: u64, window: u64) {
        for st in self.mm_streams.iter_mut() {
            if st.0 != u64::MAX && index >= st.0 && index - st.0 <= 32 {
                *st = (next, window);
                return;
            }
        }
        self.mm_streams[self.mm_next] = (next, window);
        self.mm_next = (self.mm_next + 1) % MM_STREAMS;
    }

    /// Read `count` pages starting at `index` from `source` in one go.  Fewer
    /// are fetched if the file ends, a page is already cached, or memory is
    /// short.  Returns how many pages were added (at least one on success).
    fn fill_range(&mut self, source: &Arc<dyn PageSource>, index: u64, count: u64) -> Result<u64, Errno> {
        let mut frames: Vec<u64> = Vec::new();
        frames.try_reserve(count as usize).map_err(|_| ENOMEM)?;
        let ta = crate::arch::cpu::rdtsc();
        // How many of the pages are missing (up to the first cached one or the end of the file)?
        let mut n = 0u64;
        while n < count && (index + n) * PAGE < self.base_len && !self.pages.contains_key(&(index + n)) {
            n += 1;
        }
        // One piece of memory, not cleared, filled by the disk directly (no bounce buffer, no clearing pass).
        let mut direct = None;
        if n >= 2 && !FILL_COPY.load(core::sync::atomic::Ordering::Relaxed) {
            if let Some(first) = phys::alloc_user_frames_uninit(n as usize) {
                // Safety: the frames were just allocated for this call and are not shared yet.
                let buf = unsafe { core::slice::from_raw_parts_mut(phys_to_virt(first) as *mut u8, (n * PAGE) as usize) };
                let t0 = crate::arch::cpu::rdtsc();
                match source.read_pages_direct(index, buf) {
                    Some(r) => {
                        crate::diag::mm(2, crate::arch::cpu::rdtsc().wrapping_sub(t0));
                        direct = Some(r);
                        frames.extend((0..n).map(|i| first + i * PAGE));
                    }
                    None => {
                        for i in 0..n {
                            phys::frame_put(first + i * PAGE);
                        }
                    }
                }
            }
        }
        if direct.is_none() {
            for i in 0..count {
                let at = index + i;
                if at * PAGE >= self.base_len || self.pages.contains_key(&at) {
                    break;
                }
                match phys::alloc_user_frame() {
                    Some(frame) => frames.push(frame),
                    None => break, // the first page failing is reported below
                }
            }
        }
        crate::diag::mm(7, crate::arch::cpu::rdtsc().wrapping_sub(ta));
        if frames.is_empty() {
            return Err(ENOSPC);
        }
        let result = match direct {
            Some(r) => r,
            None => {
                let mut slices: Vec<&mut [u8]> = frames
                    .iter()
                    // Safety: the frames were just allocated for this call and are not shared yet.
                    .map(|&f| unsafe { core::slice::from_raw_parts_mut(phys_to_virt(f) as *mut u8, PAGE as usize) })
                    .collect();
                let t0 = crate::arch::cpu::rdtsc();
                let r = source.read_pages(index, &mut slices);
                crate::diag::mm(2, crate::arch::cpu::rdtsc().wrapping_sub(t0));
                r
            }
        };
        crate::diag::mm(0, 1);
        crate::diag::mm(1, frames.len() as u64);
        if frames.len() == 1 {
            crate::diag::mm(6, 1);
        }
        SOURCE_FILLS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        if let Err(e) = result {
            for frame in frames {
                phys::frame_put(frame);
            }
            return Err(e);
        }
        // The page containing the end of the valid contents must not expose bytes beyond it.
        let last = index + frames.len() as u64 - 1;
        if (last + 1) * PAGE > self.base_len {
            let valid = (self.base_len - last * PAGE) as usize;
            unsafe {
                core::ptr::write_bytes((phys_to_virt(frames[frames.len() - 1]) as usize + valid) as *mut u8, 0, PAGE as usize - valid)
            };
        }
        let got = frames.len() as u64;
        for (i, frame) in frames.into_iter().enumerate() {
            self.pages.insert(index + i as u64, frame);
        }
        CACHE_PAGES.fetch_add(got, core::sync::atomic::Ordering::Relaxed);
        Ok(got)
    }

    /// Background prefetch (`fs::prefetch`): the source of a disk-backed file that supports it.
    pub(super) fn prefetch_source(&self) -> Option<Arc<dyn PageSource>> {
        match &self.base {
            Base::Source(s) if s.prefetchable() => Some(s.clone()),
            _ => None,
        }
    }

    /// The first run of pages not cached yet in `[from, to)`, at most `max` long: (first page, count).
    pub(super) fn missing_run(&self, from: u64, to: u64, max: u64) -> Option<(u64, u64)> {
        let end = to.min(self.base_len.div_ceil(PAGE));
        let mut at = from;
        while at < end && self.pages.contains_key(&at) {
            at += 1;
        }
        if at >= end {
            return None;
        }
        let mut n = 0;
        while at + n < end && n < max && !self.pages.contains_key(&(at + n)) {
            n += 1;
        }
        Some((at, n))
    }

    /// Put `n` consecutive frames (`first`, `first + PAGE`, ...; reference count 1, filled from the source) into the cache as
    /// pages `index..`.  Pages somebody cached meanwhile win; the others' frames are freed.  Returns the pages added.
    pub(super) fn insert_prefetched(&mut self, index: u64, first: u64, n: u64) -> u64 {
        let mut added = 0;
        for i in 0..n {
            let frame = first + i * PAGE;
            let at = index + i;
            // Truncated meanwhile, or a page that somebody else cached: drop ours.
            if at * PAGE >= self.base_len || self.pages.contains_key(&at) {
                phys::frame_put(frame);
                continue;
            }
            if (at + 1) * PAGE > self.base_len {
                let valid = (self.base_len - at * PAGE) as usize;
                // Safety: the frame is ours until it is inserted below.
                unsafe { core::ptr::write_bytes((phys_to_virt(frame) as usize + valid) as *mut u8, 0, PAGE as usize - valid) };
            }
            self.pages.insert(at, frame);
            added += 1;
        }
        CACHE_PAGES.fetch_add(added, core::sync::atomic::Ordering::Relaxed);
        added
    }

    /// The frame caching page `index`, populated on first use.
    pub fn page(&mut self, index: u64) -> Result<u64, Errno> {
        self.page_around(index, 1)
    }

    /// The frame for page `index` only if it is in the cache already (no disk access).
    pub fn cached_page(&self, index: u64) -> Option<u64> {
        self.pages.get(&index).copied()
    }

    /// Like [`page`](Self::page), but a miss reads at least `min_window` pages (starting at `index`) in one request, also when the
    /// access pattern does not look sequential: a program's code and data are touched through `mmap` page faults in no
    /// particular order, and a request per 4 KiB page is slow (docs/BROWSER-SPEED.md).
    pub fn page_around(&mut self, index: u64, min_window: u64) -> Result<u64, Errno> {
        if let Some(&frame) = self.pages.get(&index) {
            return Ok(frame);
        }
        if index >= (MAX_FILE_SIZE as u64) / PAGE {
            return Err(EFBIG);
        }
        if let Base::Source(source) = &self.base
            && index * PAGE < self.base_len
        {
            let source = source.clone();
            let window = if min_window > 1 { self.mm_window(index, min_window) } else { self.readahead_window(index) };
            if let Ok(got) = self.fill_range(&source, index, window) {
                self.ra_expected = index + got;
                self.ra_window = if window == 1 { 0 } else { window };
                if min_window > 1 {
                    self.mm_note(index, index + got, window);
                }
                return self.pages.get(&index).copied().ok_or(EIO);
            }
            // Fall through: the single-page path reports the real error.
        }
        let frame = phys::alloc_user_frame().ok_or(ENOSPC)?;
        let buf = unsafe { core::slice::from_raw_parts_mut(phys_to_virt(frame) as *mut u8, PAGE as usize) };
        if let Err(e) = self.load_base(index, buf) {
            phys::frame_put(frame);
            return Err(e);
        }
        self.pages.insert(index, frame);
        CACHE_PAGES.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        Ok(frame)
    }

    /// The frame for page `index` that is about to be written.  If the write covers the whole page the old contents
    /// are not needed: a page that is not cached is created zeroed instead of being read from the disk first.
    fn page_for_write(&mut self, index: u64, whole: bool) -> Result<u64, Errno> {
        if whole && !self.pages.contains_key(&index) && index < (MAX_FILE_SIZE as u64) / PAGE {
            if let Some(frame) = phys::alloc_user_frame() {
                self.pages.insert(index, frame);
                CACHE_PAGES.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                return Ok(frame);
            }
        }
        self.page(index)
    }

    /// Read at `pos`.  Returns the number of bytes read (short at end of file).
    pub fn read_at(&mut self, out: &mut [u8], pos: u64) -> Result<usize, Errno> {
        let len = (out.len() as u64).min(self.size.saturating_sub(pos)) as usize;
        let mut done = 0;
        while done < len {
            let at = pos + done as u64;
            let (index, off) = (at / PAGE, (at % PAGE) as usize);
            let n = (PAGE as usize - off).min(len - done);
            let dst = &mut out[done..done + n];
            // Contents that are expensive to fetch are cached on first read;
            // in-memory bases are copied straight out.
            let cached = match (self.pages.get(&index), &self.base) {
                (Some(&frame), _) => Some(frame),
                (None, Base::Source(_)) if index * PAGE < self.base_len => match self.page(index) {
                    Ok(frame) => Some(frame),
                    Err(e) if done == 0 => return Err(e),
                    Err(_) => return Ok(done),
                },
                _ => None,
            };
            match cached {
                Some(frame) => unsafe {
                    core::ptr::copy_nonoverlapping((phys_to_virt(frame) as usize + off) as *const u8, dst.as_mut_ptr(), n)
                },
                None => {
                    let mut page = [0u8; PAGE as usize];
                    self.load_base(index, &mut page)?;
                    dst.copy_from_slice(&page[off..off + n]);
                }
            }
            done += n;
        }
        Ok(len)
    }

    /// Hand the bytes `[pos, pos + len)` (clipped to the file size) to `put(chunk, done)` straight from the cached pages,
    /// without an intermediate buffer.  `None` (nothing handed over) when the range is empty or a page is not cached yet:
    /// the caller then takes the general path.
    pub fn read_cached(&self, pos: u64, len: usize, mut put: impl FnMut(&[u8], usize) -> bool) -> Option<usize> {
        let len = (len as u64).min(self.size.saturating_sub(pos)) as usize;
        if len == 0 {
            return None;
        }
        let (first, last) = (pos / PAGE, (pos + len as u64 - 1) / PAGE);
        if (first..=last).any(|i| !self.pages.contains_key(&i)) {
            return None;
        }
        let mut done = 0;
        while done < len {
            let at = pos + done as u64;
            let (index, off) = (at / PAGE, (at % PAGE) as usize);
            let n = (PAGE as usize - off).min(len - done);
            let frame = *self.pages.get(&index)?;
            let chunk = unsafe { core::slice::from_raw_parts((phys_to_virt(frame) as usize + off) as *const u8, n) };
            if !put(chunk, done) {
                return (done > 0).then_some(done);
            }
            done += n;
        }
        Some(done)
    }

    /// Bytes of dirty pages not yet written back.
    pub fn dirty_bytes(&self) -> u64 {
        self.dirty.len() as u64 * PAGE
    }

    pub fn write_at(&mut self, buf: &[u8], pos: u64) -> Result<usize, Errno> {
        pos.checked_add(buf.len() as u64).filter(|&e| e <= MAX_FILE_SIZE as u64).ok_or(EFBIG)?;
        let mut done = 0;
        while done < buf.len() {
            let at = pos + done as u64;
            let (index, off) = (at / PAGE, (at % PAGE) as usize);
            let n = (PAGE as usize - off).min(buf.len() - done);
            let frame = match self.page_for_write(index, off == 0 && n == PAGE as usize) {
                Ok(f) => f,
                Err(e) if done == 0 => return Err(e),
                Err(_) => break,
            };
            unsafe {
                core::ptr::copy_nonoverlapping(buf[done..].as_ptr(), (phys_to_virt(frame) as usize + off) as *mut u8, n);
            }
            self.dirty.insert(index);
            done += n;
            if at + n as u64 > self.size {
                self.size = at + n as u64;
                self.size_dirty = true;
            }
        }
        Ok(done)
    }

    /// Like [`write_at`](Self::write_at), but the bytes come from `get(chunk, done)`, which fills the destination chunk
    /// (inside a page of the cache) with the bytes `done..` of the write; no intermediate buffer.  `None` when nothing
    /// was written (range too big, no memory); a short count if `get` fails or memory runs out half way.
    pub fn write_with(&mut self, pos: u64, len: usize, mut get: impl FnMut(&mut [u8], usize) -> bool) -> Option<usize> {
        pos.checked_add(len as u64).filter(|&e| e <= MAX_FILE_SIZE as u64)?;
        let mut done = 0;
        while done < len {
            let at = pos + done as u64;
            let (index, off) = (at / PAGE, (at % PAGE) as usize);
            let n = (PAGE as usize - off).min(len - done);
            let was_cached = self.pages.contains_key(&index);
            let Ok(frame) = self.page_for_write(index, off == 0 && n == PAGE as usize) else { break };
            let chunk = unsafe { core::slice::from_raw_parts_mut((phys_to_virt(frame) as usize + off) as *mut u8, n) };
            if !get(chunk, done) {
                if !was_cached && off == 0 && n == PAGE as usize {
                    // The page was created without reading the disk: it holds nothing real, so drop it again.
                    self.pages.remove(&index);
                    CACHE_PAGES.fetch_sub(1, core::sync::atomic::Ordering::Relaxed);
                    phys::frame_put(frame);
                }
                break;
            }
            self.dirty.insert(index);
            done += n;
            if at + n as u64 > self.size {
                self.size = at + n as u64;
                self.size_dirty = true;
            }
        }
        (done > 0).then_some(done)
    }

    pub fn is_mapped_writable(&self) -> bool {
        self.mapped_writable
    }

    /// Remember that the file is mapped shared and writable (see `mapped_writable`).
    pub fn mark_mapped_writable(&mut self) {
        self.mapped_writable = true;
        self.wmaps += 1;
    }

    /// A writable shared mapping went away.  After the last one, the pages that may have been
    /// stored to are all marked dirty once (written by the next write-back) and the file goes
    /// back to exact dirty tracking: otherwise every later write-back would rewrite the whole file.
    fn unmark_mapped_writable(&mut self) -> bool {
        self.wmaps = self.wmaps.saturating_sub(1);
        if self.wmaps == 0 && self.mapped_writable {
            self.mapped_writable = false;
            let keys: Vec<u64> = self.pages.keys().copied().collect();
            self.dirty.extend(keys);
            return !self.dirty.is_empty();
        }
        false
    }

    /// Drop up to `want` clean cached pages that nothing else references (not mapped, not dirty): they can be read
    /// again from the base.  Only files with a disk source qualify.  Lowest page numbers go first (a file read or
    /// written front to back leaves its oldest pages there).  Returns how many were dropped.
    fn evict_clean(&mut self, want: usize) -> usize {
        if self.mapped_writable || self.size_dirty || !matches!(self.base, Base::Source(_)) {
            return 0;
        }
        let victims: Vec<u64> = self
            .pages
            .iter()
            .filter(|&(&i, &f)| i * PAGE < self.base_len && !self.dirty.contains(&i) && phys::frame_refs(f) == 1)
            .map(|(&i, _)| i)
            .take(want)
            .collect();
        for &i in &victims {
            if let Some(frame) = self.pages.remove(&i) {
                CACHE_PAGES.fetch_sub(1, core::sync::atomic::Ordering::Relaxed);
                phys::frame_put(frame);
            }
        }
        // Readahead state refers to pages that are gone now.
        self.ra_expected = u64::MAX;
        victims.len()
    }

    /// Everything the cache holds is on disk now (write-back succeeded): the disk can serve every page, so clean
    /// pages may be dropped later.  A file created in this session had no base at all until now.
    fn now_on_disk(&mut self, source: Option<Arc<dyn PageSource>>) {
        if self.mapped_writable || !self.dirty.is_empty() {
            return;
        }
        match (&self.base, source) {
            (Base::None, Some(s)) => self.base = Base::Source(s),
            (Base::Source(_), _) => {}
            _ => return,
        }
        self.base_len = self.size;
    }

    pub fn is_dirty(&self) -> bool {
        !self.dirty.is_empty() || self.size_dirty || (self.mapped_writable && !self.pages.is_empty())
    }

    /// Hand the dirty pages (index, contents) and the size to `store`, and
    /// forget them as dirty if it succeeds.
    pub fn writeback(&mut self, store: impl FnOnce(u64, &[(u64, &[u8])]) -> Result<(), Errno>) -> Result<(), Errno> {
        let indices: Vec<u64> = if self.mapped_writable {
            self.pages.keys().copied().filter(|i| i * PAGE < self.size).collect()
        } else {
            self.dirty.iter().copied().filter(|i| i * PAGE < self.size).collect()
        };
        let pages: Vec<(u64, &[u8])> = indices
            .iter()
            .filter_map(|i| self.pages.get(i).map(|&frame| (*i, frame)))
            // Safety: cached frames stay allocated while we hold the file's lock.
            .map(|(i, frame)| (i, unsafe { core::slice::from_raw_parts(phys_to_virt(frame) as *const u8, PAGE as usize) }))
            .collect();
        store(self.size, &pages)?;
        self.dirty.clear();
        self.size_dirty = false;
        Ok(())
    }

    pub fn truncate(&mut self, len: u64) -> Result<(), Errno> {
        if len > MAX_FILE_SIZE as u64 {
            return Err(EFBIG);
        }
        if len < self.size {
            let keep = len.div_ceil(PAGE);
            while let Some((&index, &frame)) = self.pages.range(keep..).next() {
                self.pages.remove(&index);
                CACHE_PAGES.fetch_sub(1, core::sync::atomic::Ordering::Relaxed);
                phys::frame_put(frame); // mappings keep their own reference
            }
            self.dirty.retain(|&i| i < keep);
            // Bytes past the new end must read as zero if the file grows again.
            self.base_len = self.base_len.min(len);
            if len % PAGE != 0
                && let Some(&frame) = self.pages.get(&(len / PAGE))
            {
                let off = (len % PAGE) as usize;
                unsafe { core::ptr::write_bytes((phys_to_virt(frame) as usize + off) as *mut u8, 0, PAGE as usize - off) };
                self.dirty.insert(len / PAGE);
            }
        }
        self.size = len;
        self.size_dirty = true;
        Ok(())
    }
}

impl Drop for FileData {
    fn drop(&mut self) {
        CACHE_PAGES.fetch_sub(self.pages.len() as u64, core::sync::atomic::Ordering::Relaxed);
        for &frame in self.pages.values() {
            phys::frame_put(frame);
        }
    }
}

pub type DirEntries = BTreeMap<String, Arc<Inode>>;

pub enum Kind {
    Dir(Spinlock<DirEntries>),
    File(Spinlock<FileData>),
    Symlink(String),
    Dev(Dev),
    /// The file system name of a bound Unix socket (which may be gone already).
    Socket(Weak<Socket>),
}

pub struct Inode {
    pub ino: u64,
    /// Permission bits only (the type comes from `kind`).
    pub perm: AtomicU32,
    pub kind: Kind,
    /// Owner and group.
    pub uid: AtomicU32,
    pub gid: AtomicU32,
    /// Last modification, seconds since the epoch.
    pub mtime: AtomicU64,
    /// Last access and last status change (seconds), and the nanosecond parts of all three
    /// times.  Reading never updates atime (noatime): what the disk says is what stat shows.
    pub atime: AtomicU64,
    pub ctime: AtomicU64,
    pub atime_ns: AtomicU32,
    pub mtime_ns: AtomicU32,
    pub ctime_ns: AtomicU32,
    /// inotify watches on this inode.
    pub watches: Spinlock<Vec<Watch>>,
    /// Number of names (directory entries) this inode has; directories count
    /// `.`, the entry in their parent, and one per subdirectory's `..`.
    pub nlink: AtomicU32,
    /// The file system this inode belongs to (`st_dev`).
    pub dev: u32,
    /// Where it lives on disk, for inodes of a disk file system.
    pub disk: Option<DiskLink>,
    /// For a directory that is a mount point: the root of what is mounted on it.
    pub mounted: Spinlock<Option<Arc<Inode>>>,
    /// memfd seals (`F_SEAL_*`); 0 for everything else.
    pub seals: AtomicU32,
    /// `FS_IMMUTABLE_FL` (0x10) / `FS_APPEND_FL` (0x20) of a disk file (see `FsBackend::attr_flags`); 0 for memory-only files.
    pub iflags: AtomicU32,
    /// Key in `CACHEABLE` (0: not registered).
    cache_id: AtomicU64,
}

impl Drop for Inode {
    fn drop(&mut self) {
        // The last in-memory reference is gone: an unlinked file can now be freed on disk.
        if let Some(link) = &self.disk {
            link.fs.release(link.ino);
        }
        let id = self.cache_id.load(Ordering::Relaxed);
        if id != 0 {
            let mut c = CACHEABLE.lock();
            c.remove(&id);
            if c.is_empty() {
                *c = BTreeMap::new(); // give the allocation back too (leak check)
            }
        }
    }
}

pub const MAY_EXEC: u32 = 1;
pub const MAY_WRITE: u32 = 2;
pub const MAY_READ: u32 = 4;
const S_ISVTX: u32 = 0o1000;

/// Current wall-clock time in seconds.
pub fn now() -> u64 {
    crate::arch::pic::boot_epoch() + crate::arch::pic::ticks() / crate::arch::pic::HZ
}

/// Classic Unix permission check of `inode` for the identity (`uid`, group
/// membership via `in_group`).  Root may do anything except execute a file
/// that nobody may execute.
fn allowed(inode: &Inode, uid: u32, in_group: impl Fn(u32) -> bool, want: u32) -> bool {
    let perm = inode.perm.load(Ordering::Relaxed);
    if uid == 0 {
        return want & MAY_EXEC == 0 || inode.is_dir() || perm & 0o111 != 0;
    }
    let bits = if uid == inode.uid.load(Ordering::Relaxed) {
        perm >> 6
    } else if in_group(inode.gid.load(Ordering::Relaxed)) {
        perm >> 3
    } else {
        perm
    };
    bits & want == want
}

/// May the calling process access `inode` in the ways given by `want`
/// (`MAY_*` bits)?  Kernel context (no current process) is always allowed.
pub fn permission(inode: &Inode, want: u32) -> Result<(), Errno> {
    match crate::task::fs_cred() {
        Some(cred) if !allowed(inode, cred.euid, |g| cred.in_group(g), want) => Err(EACCES),
        _ => Ok(()),
    }
}

/// `access(2)`: like [`permission`] but with the *real* user and group ids.
pub fn permission_real(inode: &Inode, want: u32) -> Result<(), Errno> {
    match crate::task::fs_cred() {
        Some(cred) if !allowed(inode, cred.ruid, |g| g == cred.rgid || cred.groups.contains(&g), want) => Err(EACCES),
        _ => Ok(()),
    }
}

/// May the calling process change attributes of `inode` (chmod, utimes)?
pub fn is_owner(inode: &Inode) -> bool {
    crate::task::fs_cred().is_none_or(|c| c.euid == 0 || c.euid == inode.uid.load(Ordering::Relaxed))
}

/// File systems mounted read-only, by `st_dev`.
static READ_ONLY: Spinlock<BTreeSet<u32>> = Spinlock::new(BTreeSet::new());

pub fn set_read_only(dev: u32, read_only: bool) {
    let mut set = READ_ONLY.lock();
    if read_only {
        set.insert(dev);
    } else {
        set.remove(&dev);
        if set.is_empty() {
            *set = BTreeSet::new(); // an emptied BTreeSet keeps one node allocated
        }
    }
}

/// Fail with `EROFS` if `inode` is on a read-only file system.
pub fn check_writable_fs(inode: &Inode) -> Result<(), Errno> {
    if READ_ONLY.lock().contains(&inode.dev) || inode.disk.as_ref().is_some_and(|d| d.fs.read_only()) {
        Err(EROFS)
    } else {
        Ok(())
    }
}

/// Adding or removing a name in `dir` needs write and search permission on it.
pub(super) fn may_modify_dir(dir: &Inode) -> Result<(), Errno> {
    check_writable_fs(dir)?;
    permission(dir, MAY_WRITE | MAY_EXEC)
}

/// Change attributes, on disk first for disk-backed inodes.
pub fn set_attr(inode: &Inode, attr: Attr) -> Result<(), Errno> {
    check_writable_fs(inode)?;
    if let Some(link) = &inode.disk {
        link.fs.set_attr(link.ino, attr)?;
    }
    if let Some(perm) = attr.perm {
        inode.perm.store(perm & 0o7777, Ordering::Relaxed);
    }
    if let Some(uid) = attr.uid {
        inode.uid.store(uid, Ordering::Relaxed);
    }
    if let Some(gid) = attr.gid {
        inode.gid.store(gid, Ordering::Relaxed);
    }
    if let Some(mtime) = attr.mtime {
        inode.mtime.store(mtime, Ordering::Relaxed);
        inode.mtime_ns.store(0, Ordering::Relaxed);
    }
    if attr.perm.is_some() || attr.uid.is_some() || attr.gid.is_some() || attr.mtime.is_some() {
        inode.touch_ctime();
    }
    Ok(())
}

/// A regular file served by FUSE has a new size on the server: forget the cached pages and take it (nothing is done for a file with
/// pages that are dirty because of a writable `mmap`).
pub fn remote_resize(inode: &Inode, size: u64) {
    remote_reset(inode, |d| d.size() != size, size);
}

/// A write of the server file reached `end`: the size grows with it, cached pages (`mmap`) are dropped.
pub fn remote_grow(inode: &Inode, end: u64) {
    if let Kind::File(d) = &inode.kind {
        let size = d.lock().size().max(end);
        remote_reset(inode, |d| d.size() != size || !d.pages.is_empty(), size);
    }
    inode.touch();
}

fn remote_reset(inode: &Inode, need: impl Fn(&FileData) -> bool, size: u64) {
    let Kind::File(d) = &inode.kind else { return };
    let mut d = d.lock();
    // `size_dirty` (a local truncate) does not count: FUSE sizes are the server's, set with SETATTR before this point.
    if d.mapped_writable || !d.dirty.is_empty() || !need(&d) {
        return;
    }
    let src = match &d.base {
        Base::Source(s) => s.clone(),
        _ => return,
    };
    *d = FileData::from_source(size, src);
}

/// Set a regular file's size.
pub fn truncate(inode: &Arc<Inode>, len: u64) -> Result<(), Errno> {
    let Kind::File(data) = &inode.kind else { return Err(EINVAL) };
    check_writable_fs(inode)?;
    if let Some(link) = &inode.disk {
        link.fs.truncate(link.ino, len)?;
    }
    data.lock().truncate(len)?;
    inode.touch();
    note_dirty(inode);
    Ok(())
}

/// `FICLONE`: make `dst` share the on-disk data of `src` (same file system,
/// backend support required).  Cached pages of `dst` are dropped.
pub fn clone_file(src: &Arc<Inode>, dst: &Arc<Inode>) -> Result<(), Errno> {
    let (Some(a), Some(b)) = (&src.disk, &dst.disk) else { return Err(EOPNOTSUPP) };
    let (Kind::File(_), Kind::File(dst_data)) = (&src.kind, &dst.kind) else { return Err(EINVAL) };
    if !core::ptr::eq(Arc::as_ptr(&a.fs) as *const (), Arc::as_ptr(&b.fs) as *const ()) {
        return Err(EXDEV);
    }
    if Arc::ptr_eq(src, dst) {
        return Ok(());
    }
    check_writable_fs(dst)?;
    if dst_data.lock().is_mapped_writable() {
        return Err(EBUSY);
    }
    writeback(src)?;
    writeback(dst)?;
    let size = b.fs.reflink(a.ino, b.ino)?;
    let source = b.fs.page_source(b.ino).ok_or(EOPNOTSUPP)?;
    *dst_data.lock() = FileData::from_source(size, source);
    dst.touch();
    Ok(())
}

/// `copy_file_range` without copying: share a block-aligned range of `src`
/// with `dst` (same file system, backend support required).  Returns the
/// number of bytes shared; 0 or an error means "copy instead".
pub fn clone_range(src: &Arc<Inode>, dst: &Arc<Inode>, src_off: u64, dst_off: u64, len: u64) -> Result<u64, Errno> {
    let (Some(a), Some(b)) = (&src.disk, &dst.disk) else { return Err(EOPNOTSUPP) };
    let (Kind::File(_), Kind::File(dst_data)) = (&src.kind, &dst.kind) else { return Err(EINVAL) };
    if !core::ptr::eq(Arc::as_ptr(&a.fs) as *const (), Arc::as_ptr(&b.fs) as *const ()) || Arc::ptr_eq(src, dst) {
        return Err(EXDEV);
    }
    check_writable_fs(dst)?;
    if dst_data.lock().is_mapped_writable() {
        return Err(EBUSY);
    }
    writeback(src)?;
    writeback(dst)?;
    let (n, size) = b.fs.reflink_range(a.ino, src_off, b.ino, dst_off, len)?;
    if n > 0 {
        let source = b.fs.page_source(b.ino).ok_or(EOPNOTSUPP)?;
        // Nothing of `dst` is dirty now; its cached pages are stale.
        *dst_data.lock() = FileData::from_source(size, source);
        dst.touch();
    }
    Ok(n)
}

/// Every disk-backed regular file (weakly): the page cache is trimmed through this list when memory runs low.
static CACHEABLE: Spinlock<BTreeMap<u64, Weak<Inode>>> = Spinlock::new(BTreeMap::new());
static CACHEABLE_POS: AtomicU64 = AtomicU64::new(0);
static CACHEABLE_NEXT: AtomicU64 = AtomicU64::new(1);

/// Free memory (frames) below which clean page-cache pages are dropped, and the level to refill to.
fn reclaim_marks() -> (usize, usize, usize) {
    let (free, total) = phys::free_frames_approx();
    let low = (total / 32).max(2048); // 3 % or 8 MiB
    (free, low, low * 2)
}

/// Is memory low enough that [`reclaim_if_low`] would do something?  (The lock-free file paths of `syscall/fast.rs` leave
/// the call to the normal path then, which reclaims first.)
pub fn reclaim_needed() -> bool {
    let (free, low, _) = reclaim_marks();
    free < low
}

/// Called with no file lock held (system call entry): if free memory is low, drop clean cached pages of disk-backed
/// files, after writing back dirty ones.  Files bigger than memory can be read and written this way.
pub fn reclaim_if_low() {
    let (free, low, high) = reclaim_marks();
    if free >= low {
        return;
    }
    let mut want = high - free;
    want -= want.min(evict_pass(want));
    if want > 0 {
        // Dirty pages cannot go: write them out, then try again.
        let _ = writeback_all(None);
        evict_pass(want);
    }
}

fn evict_pass(want: usize) -> usize {
    // Strong references to the files to try, taken under the list's lock and used after it is released
    // (dropping the last reference of a file takes the lock again).
    let files: Vec<Arc<Inode>> = {
        let list = CACHEABLE.lock();
        if list.is_empty() {
            return 0;
        }
        let pos = CACHEABLE_POS.load(Ordering::Relaxed);
        list.range(pos..).chain(list.range(..pos)).filter_map(|(_, w)| w.upgrade()).collect()
    };
    let mut got = 0;
    for inode in files.iter() {
        if let Kind::File(data) = &inode.kind
            && let Some(mut d) = data.try_lock()
        {
            got += d.evict_clean(want - got);
        }
        if got >= want {
            CACHEABLE_POS.store(inode.cache_id.load(Ordering::Relaxed) + 1, Ordering::Relaxed);
            break;
        }
    }
    got
}

pub const FL_IMMUTABLE: u32 = 0x10;
pub const FL_APPEND: u32 = 0x20;

/// Linux rules for immutable / append-only files, for an operation that opens or writes `inode`: immutable files
/// take no writes at all; append-only files only appends (O_APPEND, never O_TRUNC).
pub fn check_attr_flags(inode: &Inode, writing: bool, append_mode: bool, truncating: bool) -> Result<(), Errno> {
    let fl = inode.iflags.load(Ordering::Relaxed);
    if fl == 0 {
        return Ok(());
    }
    if fl & FL_IMMUTABLE != 0 && (writing || truncating) {
        return Err(EPERM);
    }
    if fl & FL_APPEND != 0 && ((writing && !append_mode) || truncating) {
        return Err(EPERM);
    }
    Ok(())
}

/// Held by every VMA (and its clones from splits and fork) that maps `inode` shared and writable.
pub struct WritableMap {
    inode: Arc<Inode>,
}

impl WritableMap {
    pub fn new(inode: &Arc<Inode>) -> Option<Arc<WritableMap>> {
        let Kind::File(data) = &inode.kind else { return None };
        data.lock().mark_mapped_writable();
        Some(Arc::new(WritableMap { inode: inode.clone() }))
    }
}

impl Drop for WritableMap {
    fn drop(&mut self) {
        let Kind::File(data) = &self.inode.kind else { return };
        let dirty = data.lock().unmark_mapped_writable();
        if dirty {
            note_dirty(&self.inode);
        }
    }
}

/// Bytes written since the last full writeback, to bound dirty memory.
static DIRTY_BYTES: AtomicU64 = AtomicU64::new(0);
const DIRTY_LIMIT: u64 = 16 << 20;
/// Tick of the last periodic writeback.
static LAST_WRITEBACK: AtomicU64 = AtomicU64::new(0);
/// How often idle or busy systems push dirty data to disk (10 ms ticks).
const WRITEBACK_INTERVAL: u64 = 500;

/// Make sure a write that ends at `end` can be stored: delayed allocation
/// would otherwise report `ENOSPC` only at writeback, long after `write(2)`
/// returned.  Only growth is reserved, so overwriting on a full disk works.
pub fn reserve(inode: &Arc<Inode>, end: u64) -> Result<(), Errno> {
    let (Some(link), Kind::File(data)) = (&inode.disk, &inode.kind) else { return Ok(()) };
    let growth = end.saturating_sub(data.lock().size());
    if growth == 0 {
        return Ok(());
    }
    let fits = |dirty: u64| {
        let st = link.fs.stats();
        st.blocks_available.saturating_mul(st.block_size) >= dirty.saturating_add(growth)
    };
    if fits(DIRTY_BYTES.load(Ordering::Relaxed)) {
        return Ok(());
    }
    // The estimate counts overwrites too: write everything out for exact numbers.
    let _ = writeback_all(None);
    if fits(DIRTY_BYTES.load(Ordering::Relaxed)) { Ok(()) } else { Err(ENOSPC) }
}

/// A write of `n` bytes into `inode` just happened.
pub fn wrote(inode: &Arc<Inode>, n: usize) {
    if inode.disk.is_none() {
        return;
    }
    note_dirty(inode);
    if DIRTY_BYTES.fetch_add(n as u64, Ordering::Relaxed) + n as u64 > DIRTY_LIMIT {
        // Too much unwritten data: write it out now (this is what keeps the
        // page cache from filling all memory with dirty pages).
        let _ = writeback_all(None);
    }
}

/// Has the write-back interval elapsed (would `maybe_writeback` look at the dirty list)?  Read-only.
pub fn writeback_due() -> bool {
    crate::arch::pic::ticks().saturating_sub(LAST_WRITEBACK.load(Ordering::Relaxed)) >= WRITEBACK_INTERVAL
}

/// Write dirty data out if the interval has elapsed.  Called when the
/// system is idle and from the timer path of running programs.
pub fn maybe_writeback() {
    let now = crate::arch::pic::ticks();
    if now.saturating_sub(LAST_WRITEBACK.load(Ordering::Relaxed)) < WRITEBACK_INTERVAL {
        return;
    }
    LAST_WRITEBACK.store(now, Ordering::Relaxed);
    if !DIRTY.lock().is_empty() {
        let _ = writeback_all(None);
    }
}

/// Disk-backed files with changes not yet written back.
static DIRTY: Spinlock<Vec<Weak<Inode>>> = Spinlock::new(Vec::new());

/// Record that `inode`'s contents changed (no-op for memory-only files).
pub fn note_dirty(inode: &Arc<Inode>) {
    if inode.disk.is_none() {
        return;
    }
    let Kind::File(data) = &inode.kind else { return };
    let mut data = data.lock();
    if !data.queued {
        data.queued = true;
        DIRTY.lock().push(Arc::downgrade(inode));
    }
}

/// Write `inode`'s dirty pages (and modification time) to its file system.
pub fn writeback(inode: &Inode) -> Result<(), Errno> {
    let (Some(link), Kind::File(data)) = (&inode.disk, &inode.kind) else { return Ok(()) };
    let mut data = data.lock();
    data.queued = false;
    if !data.is_dirty() {
        return Ok(());
    }
    if link.fs.as_fuse().is_some() && crate::task::try_current_thread().is_none() {
        return Err(EAGAIN); // a FUSE server can only be waited for by a thread; the next sync from one writes it back
    }
    data.writeback(|size, pages| link.fs.write_pages(link.ino, size, pages))?;
    if !data.mapped_writable {
        let source = if matches!(data.base, Base::None) { link.fs.page_source(link.ino) } else { None };
        data.now_on_disk(source);
    }
    drop(data);
    link.fs.set_attr(link.ino, Attr { mtime: Some(inode.mtime.load(Ordering::Relaxed)), ..Attr::default() })
}

/// Write back every dirty file (of file system `dev`, or of all of them).
/// Returns the first error; the remaining files are still written.
pub fn writeback_all(dev: Option<u32>) -> Result<(), Errno> {
    if dev.is_none() {
        DIRTY_BYTES.store(0, Ordering::Relaxed);
    }
    let queued = core::mem::take(&mut *DIRTY.lock());
    let mut result = Ok(());
    for weak in queued {
        let Some(inode) = weak.upgrade() else { continue };
        if dev.is_some_and(|d| d != inode.dev) {
            DIRTY.lock().push(weak);
            continue;
        }
        if let Err(e) = writeback(&inode) {
            if result.is_ok() {
                result = Err(e);
            }
            // Keep it queued: the next sync tries again.  Its data still
            // counts as dirty (the space check in `reserve` needs that).
            if let Kind::File(data) = &inode.kind {
                DIRTY_BYTES.fetch_add(data.lock().dirty_bytes(), Ordering::Relaxed);
            }
            note_dirty(&inode);
        }
    }
    result
}

/// In a sticky directory (like /tmp) only the owner of an entry, the owner of
/// the directory, or root may remove or rename the entry.
pub(super) fn sticky_ok(dir: &Inode, victim: &Inode) -> Result<(), Errno> {
    if dir.perm.load(Ordering::Relaxed) & S_ISVTX == 0 {
        return Ok(());
    }
    match crate::task::fs_cred() {
        Some(c)
            if c.euid != 0
                && c.euid != victim.uid.load(Ordering::Relaxed)
                && c.euid != dir.uid.load(Ordering::Relaxed) =>
        {
            Err(EPERM)
        }
        _ => Ok(()),
    }
}

static NEXT_INO: AtomicU64 = AtomicU64::new(2);

impl Inode {
    /// A new in-memory inode on the root file system, owned by the caller.
    pub fn new(kind: Kind, perm: u32) -> Result<Arc<Inode>, Errno> {
        Inode::new_on(kind, perm, ROOT_DEV)
    }

    /// A new in-memory inode on file system `dev`, owned by the caller.
    pub fn new_on(kind: Kind, perm: u32, dev: u32) -> Result<Arc<Inode>, Errno> {
        let initial_links = if matches!(kind, Kind::Dir(_)) { 2 } else { 1 };
        Ok(Arc::new(Inode {
            ino: NEXT_INO.fetch_add(1, Ordering::Relaxed),
            perm: AtomicU32::new(perm & 0o7777),
            kind,
            // New files belong to whoever creates them (root during boot).
            uid: AtomicU32::new(crate::task::fs_cred().map_or(0, |c| c.euid)),
            gid: AtomicU32::new(crate::task::fs_cred().map_or(0, |c| c.egid)),
            mtime: AtomicU64::new(now()),
            atime: AtomicU64::new(now()),
            ctime: AtomicU64::new(now()),
            atime_ns: AtomicU32::new(0),
            mtime_ns: AtomicU32::new(0),
            ctime_ns: AtomicU32::new(0),
            watches: Spinlock::new(Vec::new()),
            nlink: AtomicU32::new(initial_links),
            dev,
            disk: None,
            mounted: Spinlock::new(None),
            seals: AtomicU32::new(0),
            iflags: AtomicU32::new(0),
            cache_id: AtomicU64::new(0),
        }))
    }

    /// The in-memory inode for an inode of a disk file system (used by the
    /// file system while it builds its tree at mount time, and on create).
    pub fn new_backed(
        kind: Kind,
        perm: u32,
        uid: u32,
        gid: u32,
        mtime: u64,
        dev: u32,
        link: DiskLink,
    ) -> Result<Arc<Inode>, Errno> {
        let initial_links = if matches!(kind, Kind::Dir(_)) { 2 } else { 1 };
        let inode = Arc::new(Inode {
            // The disk's own inode number is what stat reports.
            ino: link.ino,
            perm: AtomicU32::new(perm & 0o7777),
            kind,
            uid: AtomicU32::new(uid),
            gid: AtomicU32::new(gid),
            mtime: AtomicU64::new(mtime),
            // File systems that know better call `set_times` afterwards.
            atime: AtomicU64::new(mtime),
            ctime: AtomicU64::new(mtime),
            atime_ns: AtomicU32::new(0),
            mtime_ns: AtomicU32::new(0),
            ctime_ns: AtomicU32::new(0),
            watches: Spinlock::new(Vec::new()),
            nlink: AtomicU32::new(initial_links),
            dev,
            disk: Some(link),
            mounted: Spinlock::new(None),
            seals: AtomicU32::new(0),
            iflags: AtomicU32::new(0),
            cache_id: AtomicU64::new(0),
        });
        if matches!(inode.kind, Kind::File(_)) {
            let id = CACHEABLE_NEXT.fetch_add(1, Ordering::Relaxed);
            inode.cache_id.store(id, Ordering::Relaxed);
            CACHEABLE.lock().insert(id, Arc::downgrade(&inode));
        }
        Ok(inode)
    }

    pub fn is_dir(&self) -> bool {
        matches!(self.kind, Kind::Dir(_))
    }

    /// Set the stored times, each as (seconds, nanoseconds): what a file system read from disk.
    pub fn set_times(&self, atime: (u64, u32), ctime: (u64, u32), mtime: (u64, u32)) {
        self.atime.store(atime.0, Ordering::Relaxed);
        self.atime_ns.store(atime.1.min(999_999_999), Ordering::Relaxed);
        self.ctime.store(ctime.0, Ordering::Relaxed);
        self.ctime_ns.store(ctime.1.min(999_999_999), Ordering::Relaxed);
        self.mtime.store(mtime.0, Ordering::Relaxed);
        self.mtime_ns.store(mtime.1.min(999_999_999), Ordering::Relaxed);
    }

    /// The contents changed now: modification and status change time.
    pub fn touch(&self) {
        let t = now();
        self.mtime.store(t, Ordering::Relaxed);
        self.ctime.store(t, Ordering::Relaxed);
        self.mtime_ns.store(0, Ordering::Relaxed);
        self.ctime_ns.store(0, Ordering::Relaxed);
    }

    /// The inode changed (permissions, owner, link count) but not its contents.
    pub fn touch_ctime(&self) {
        self.ctime.store(now(), Ordering::Relaxed);
        self.ctime_ns.store(0, Ordering::Relaxed);
    }

    /// Full `st_mode` value.
    pub fn mode(&self) -> u32 {
        let kind = match self.kind {
            Kind::Dir(_) => S_IFDIR,
            Kind::File(_) => S_IFREG,
            Kind::Symlink(_) => S_IFLNK,
            Kind::Dev(Dev::Block(_)) => S_IFBLK,
            Kind::Dev(_) => S_IFCHR,
            Kind::Socket(_) => S_IFSOCK,
        };
        kind | self.perm.load(Ordering::Relaxed)
    }

    pub fn size(&self) -> u64 {
        match &self.kind {
            Kind::File(d) => d.lock().size(),
            Kind::Symlink(t) => t.len() as u64,
            Kind::Dev(Dev::Block(index)) => crate::drivers::block::devices()
                .get(*index as usize)
                .map_or(0, |d| d.capacity_sectors() * crate::drivers::block::SECTOR_SIZE as u64),
            _ => 0,
        }
    }

    /// Page-cache frame for page `index` of a regular file.
    pub fn file_page(&self, index: u64) -> Result<u64, Errno> {
        match &self.kind {
            Kind::File(d) => d.lock().page(index),
            _ => Err(EINVAL),
        }
    }

    /// Like [`file_page`](Self::file_page) for a page fault on a mapping: a miss reads a 64 KiB window.
    pub fn file_page_mmap(&self, index: u64) -> Result<u64, Errno> {
        match &self.kind {
            Kind::File(d) => d.lock().page_around(index, MMAP_MIN_WINDOW.load(core::sync::atomic::Ordering::Relaxed)),
            _ => Err(EINVAL),
        }
    }

    /// The page-cache frame for page `index` if it is cached already.
    pub fn file_page_cached(&self, index: u64) -> Option<u64> {
        match &self.kind {
            Kind::File(d) => d.lock().cached_page(index),
            _ => None,
        }
    }

    fn entries(&self) -> Result<&Spinlock<DirEntries>, Errno> {
        match &self.kind {
            Kind::Dir(e) => Ok(e),
            _ => Err(ENOTDIR),
        }
    }
}

static ROOT: Spinlock<Option<Arc<Inode>>> = Spinlock::new(None);

pub fn root() -> Arc<Inode> {
    ROOT.lock().as_ref().expect("root file system not mounted").clone()
}

/// Make `new` the root of the path tree (pivot_root); returns the old root.
pub fn swap_root(new: Arc<Inode>) -> Arc<Inode> {
    ROOT.lock().replace(new).expect("root file system not mounted")
}

/// Result of resolving a path: the inode and its canonical absolute path.
pub struct Resolved {
    pub inode: Arc<Inode>,
    pub path: String,
}

fn check_name(name: &str) -> Result<(), Errno> {
    if name.len() > NAME_MAX {
        return Err(ENAMETOOLONG);
    }
    Ok(())
}

/// Walk `path` (relative to the canonical directory path `base` unless
/// absolute) and return the chain of (name, inode) from the root.
/// A chroot()ed caller starts at its own root and cannot climb above it with `..` or an absolute symlink.
fn walk(base: &str, path: &str, follow_last: bool) -> Result<Vec<(String, Arc<Inode>)>, Errno> {
    match crate::task::current_root() {
        None => walk_in(base, path, follow_last, None),
        Some(jail) => walk_in(base, path, follow_last, Some(&jail)),
    }
}

fn walk_in(base: &str, path: &str, follow_last: bool, jail: Option<&str>) -> Result<Vec<(String, Arc<Inode>)>, Errno> {
    walk_in_x(base, path, follow_last, jail, false)
}

/// `lookup` for the lock-free `stat` path (syscall/fast.rs): the same walk, but a name served by FUSE (which can wait for a server)
/// makes it fail with `EAGAIN`, and the caller then runs the normal path.  A chroot()ed caller is not handled here either.  `None` = use
/// the normal path (any error, so the normal path reports the errno).
pub fn lookup_nowait(base: &str, path: &str, follow: bool) -> Option<Arc<Inode>> {
    if crate::task::current_root().is_some() {
        return None;
    }
    let stack = walk_in_x(base, path, follow, None, true).ok()?;
    Some(stack.last().map(|(_, i)| i.clone()).unwrap_or_else(root))
}

/// `may_read` for the lock-free open: may the caller read `inode`?
pub fn may_read_quick(inode: &Inode, proc: &crate::task::Process) -> bool {
    may_quick(inode, proc, MAY_READ)
}

/// `permission` with the caller's effective ids, read from `proc` in place.
pub fn may_quick(inode: &Inode, proc: &crate::task::Process, want: u32) -> bool {
    let c = proc.cred.lock();
    allowed(inode, c.euid, |g| c.in_group(g), want)
}

/// `access(2)` permission check for the lock-free path: the real ids, or the effective ones with `AT_EACCESS`.  False means "not
/// allowed" and the caller declines, so the normal path produces the errno.
pub fn access_quick(inode: &Inode, proc: &crate::task::Process, want: u32, eaccess: bool) -> bool {
    let c = proc.cred.lock();
    if eaccess {
        allowed(inode, c.euid, |g| c.in_group(g), want)
    } else {
        allowed(inode, c.ruid, |g| g == c.rgid || c.groups.contains(&g), want)
    }
}

/// Allocation-free variant of [`lookup_nowait`] for the commonest case (docs/lock-scaling/X86-BKL.md, section 12): every name is
/// borrowed from `base`/`path`, no `Vec`/`String` is built, and the caller's credentials are checked in place (no `Cred` clone).
/// Declines (`None`) for anything but plain directories and files: a symbolic link, `..`, a FUSE name, a failed permission check or
/// a missing name all return `None`, and the caller then runs the general walk, which produces the result or the errno.
pub fn lookup_quick(base: &str, path: &str, follow: bool, proc: &crate::task::Process, mut path_out: Option<&mut String>) -> Option<Arc<Inode>> {
    let _ = follow; // a symbolic link at any position is declined, so `follow` cannot matter
    let mut cur = root();
    let mut last_was_dir_name = false;
    let parts = (if path.starts_with('/') { "" } else { base }).split('/').chain(path.split('/'));
    for name in parts {
        match name {
            "" | "." => continue,
            ".." => return None,
            _ => {}
        }
        if name.len() > NAME_MAX || !cur.is_dir() {
            return None;
        }
        {
            let c = proc.cred.lock();
            if !allowed(&cur, c.euid, |g| c.in_group(g), MAY_EXEC) {
                return None;
            }
        }
        let child = cur.entries().ok()?.lock().get(name).cloned()?;
        if child.disk.as_ref().is_some_and(|l| l.fs.as_fuse().is_some()) || cur.disk.as_ref().is_some_and(|l| l.fs.as_fuse().is_some()) {
            return None;
        }
        let mounted = child.mounted.lock().clone();
        let child = mounted.unwrap_or(child);
        if matches!(child.kind, Kind::Symlink(_)) {
            return None;
        }
        cur = child;
        last_was_dir_name = true;
        if let Some(out) = path_out.as_deref_mut() {
            out.push('/');
            out.push_str(name);
        }
    }
    let _ = last_was_dir_name;
    if let Some(out) = path_out.as_deref_mut() && out.is_empty() {
        out.push('/');
    }
    if path.ends_with('/') && !cur.is_dir() {
        return None;
    }
    Some(cur)
}

fn walk_in_x(base: &str, path: &str, follow_last: bool, jail: Option<&str>, nofuse: bool) -> Result<Vec<(String, Arc<Inode>)>, Errno> {
    if path.is_empty() {
        return Err(ENOENT);
    }
    let root = root();
    let mut stack: Vec<(String, Arc<Inode>)> = Vec::new();
    let mut todo: VecDeque<String> = VecDeque::new();
    // The jail root as a chain of directories (no search permission is needed on the way: the caller's root is given, not looked up).
    let (jail_stack, floor) = match jail {
        Some(j) => {
            let s = walk_in("/", j, true, None)?;
            let n = s.len();
            (s, n)
        }
        None => (Vec::new(), 0),
    };
    stack.extend(jail_stack.iter().cloned());
    if !path.starts_with('/') {
        match jail {
            None => todo.extend(base.split('/').map(String::from)),
            Some(j) => {
                // A working directory inside the jail continues from there; one outside it (an fd opened before chroot, a stale cwd)
                // starts at the jail root: it must not be a way out.
                let inside = base == j || base.strip_prefix(j).is_some_and(|r| j == "/" || r.starts_with('/'));
                if inside {
                    todo.extend(base[j.len()..].split('/').map(String::from));
                }
            }
        }
    }
    todo.extend(path.split('/').map(String::from));
    let must_be_dir = path.ends_with('/');
    let mut links = 0;

    while let Some(name) = todo.pop_front() {
        match name.as_str() {
            "" | "." => continue,
            ".." => {
                if stack.len() > floor {
                    stack.pop();
                }
                continue;
            }
            _ => {}
        }
        check_name(&name)?;
        let dir = stack.last().map(|(_, i)| i.clone()).unwrap_or_else(|| root.clone());
        if dir.is_dir() {
            permission(&dir, MAY_EXEC)?; // search permission on every directory along the way
        }
        let cached = dir.entries()?.lock().get(&name).cloned();
        if nofuse && (dir.disk.as_ref().is_some_and(|l| l.fs.as_fuse().is_some()) || cached.as_ref().is_some_and(|c| c.disk.as_ref().is_some_and(|l| l.fs.as_fuse().is_some()))) {
            return Err(EAGAIN);
        }
        // A file system served by FUSE looks names up (and revalidates cached ones) at the server, without any lock held.
        let mut child = match dir.disk.as_ref().and_then(|l| l.fs.as_fuse()) {
            Some(f) => f.lookup(&dir, &name, cached)?,
            None => cached.ok_or(ENOENT)?,
        };
        // A mount point leads to the root of what is mounted on it.
        let mounted = child.mounted.lock().clone();
        if let Some(root) = mounted {
            child = root;
        }
        if let Kind::Symlink(target) = &child.kind {
            let is_last = todo.iter().all(|s| s.is_empty() || s == ".");
            if !is_last || follow_last || must_be_dir {
                links += 1;
                if links > MAX_SYMLINKS {
                    return Err(ELOOP);
                }
                if target.starts_with('/') {
                    stack.truncate(floor); // an absolute link is relative to the caller's root
                }
                for part in target.split('/').rev() {
                    todo.push_front(String::from(part));
                }
                continue;
            }
        }
        stack.push((name, child));
    }
    if must_be_dir && !stack.last().map(|(_, i)| i.is_dir()).unwrap_or(true) {
        return Err(ENOTDIR);
    }
    Ok(stack)
}

fn join(stack: &[(String, Arc<Inode>)]) -> String {
    if stack.is_empty() {
        return String::from("/");
    }
    let mut s = String::new();
    for (name, _) in stack {
        s.push('/');
        s.push_str(name);
    }
    s
}

pub fn lookup(base: &str, path: &str, follow: bool) -> Result<Resolved, Errno> {
    let stack = walk(base, path, follow)?;
    let inode = stack.last().map(|(_, i)| i.clone()).unwrap_or_else(root);
    Ok(Resolved { path: join(&stack), inode })
}

/// Like `lookup`, for kernel-internal paths that are canonical GLOBAL paths (they already include the caller's root): a chroot()ed
/// caller's root is not applied.
pub fn lookup_global(base: &str, path: &str, follow: bool) -> Result<Resolved, Errno> {
    let stack = walk_in(base, path, follow, None)?;
    let inode = stack.last().map(|(_, i)| i.clone()).unwrap_or_else(root);
    Ok(Resolved { path: join(&stack), inode })
}

/// Resolve everything but the last component: `(directory, its path, final name)`.
pub fn lookup_parent(base: &str, path: &str) -> Result<(Resolved, String), Errno> {
    let trimmed = path.trim_end_matches('/');
    if path.is_empty() {
        return Err(ENOENT);
    }
    if trimmed.is_empty() {
        return Err(EEXIST); // the root itself
    }
    let (dir_part, name) = match trimmed.rfind('/') {
        Some(0) => ("/", &trimmed[1..]),
        Some(i) => (&trimmed[..i], &trimmed[i + 1..]),
        None => (".", trimmed),
    };
    if name == "." || name == ".." {
        return Err(EINVAL);
    }
    check_name(name)?;
    let dir = lookup(base, dir_part, true)?;
    if !dir.inode.is_dir() {
        return Err(ENOTDIR);
    }
    Ok((dir, String::from(name)))
}

/// Add a new inode under `dir`.  Fails with `EEXIST` if the name is taken.
pub fn create(dir: &Inode, name: &str, kind: Kind, perm: u32) -> Result<Arc<Inode>, Errno> {
    dir.entries()?;
    if let Some(f) = dir.disk.as_ref().and_then(|l| l.fs.as_fuse()) {
        return f.create_op(dir, name, kind, perm);
    }
    may_modify_dir(dir)?;
    let mut entries = dir.entries()?.lock();
    if entries.contains_key(name) {
        return Err(EEXIST);
    }
    let disk_type = match &kind {
        Kind::Dir(_) => Some(NodeType::Dir),
        Kind::File(_) => Some(NodeType::File),
        Kind::Symlink(_) => Some(NodeType::Symlink),
        // Socket names inside a disk file system live in memory only: they
        // are meaningless after a reboot anyway.
        Kind::Socket(_) => None,
        Kind::Dev(_) if dir.disk.is_some() => return Err(EPERM),
        Kind::Dev(_) => None,
    };
    let inode = match (&dir.disk, disk_type) {
        (Some(link), Some(node_type)) => {
            let (uid, gid) = crate::task::fs_cred().map_or((0, 0), |c| (c.euid, c.egid));
            let mtime = now();
            let attr = Attr { perm: Some(perm & 0o7777), uid: Some(uid), gid: Some(gid), mtime: Some(mtime) };
            let target = match &kind {
                Kind::Symlink(t) => Some(t.as_str()),
                _ => None,
            };
            let ino = link.fs.create(link.ino, name, node_type, attr, target)?;
            Inode::new_backed(kind, perm, uid, gid, mtime, dir.dev, DiskLink { fs: link.fs.clone(), ino })?
        }
        _ => Inode::new_on(kind, perm, dir.dev)?,
    };
    entries.insert(String::from(name), inode.clone());
    drop(entries);
    if inode.is_dir() {
        dir.nlink.fetch_add(1, Ordering::Relaxed); // the new directory's ".."
    }
    let dir_flag = if inode.is_dir() { inotify::IN_ISDIR } else { 0 };
    inotify::emit(dir, inotify::IN_CREATE | dir_flag, Some(name), 0);
    Ok(inode)
}

/// Remove `name` from `dir` without permission checks: for nodes the kernel itself
/// publishes (pty slaves disappear when their master closes).
pub fn detach(dir: &Inode, name: &str) {
    if let Ok(entries) = dir.entries() {
        entries.lock().remove(name);
    }
}

/// The entry called `name` in directory `dir`, if there is one.
pub fn child(dir: &Inode, name: &str) -> Option<Arc<Inode>> {
    let found = dir.entries().ok()?.lock().get(name).cloned()?;
    // Like a path walk, continue in the file system mounted on a mount point.
    let mounted = found.mounted.lock().clone();
    Some(mounted.unwrap_or(found))
}

/// Add an existing inode to `dir` under `name` (a hard link: both names then
/// share the inode).  Fails with `EEXIST` if the name is taken, `EXDEV` across
/// file systems.
pub fn link(dir: &Inode, name: &str, inode: Arc<Inode>) -> Result<(), Errno> {
    check_name(name)?;
    dir.entries()?;
    may_modify_dir(dir)?;
    if inode.is_dir() {
        return Err(EPERM);
    }
    if inode.dev != dir.dev {
        return Err(EXDEV);
    }
    if let Some(f) = dir.disk.as_ref().and_then(|l| l.fs.as_fuse()) {
        return f.link_op(dir, name, inode);
    }
    // As with Linux's protected_hardlinks: only the owner (or someone who could
    // read and write the file anyway) may add names to it.
    if !is_owner(&inode) {
        permission(&inode, MAY_READ | MAY_WRITE).map_err(|_| EPERM)?;
    }
    let mut entries = dir.entries()?.lock();
    if entries.contains_key(name) {
        return Err(EEXIST);
    }
    if let (Some(dir_link), Some(link)) = (&dir.disk, &inode.disk) {
        dir_link.fs.link(dir_link.ino, name, link.ino)?;
    }
    inode.nlink.fetch_add(1, Ordering::Relaxed);
    inode.touch_ctime(); // adding a name changes the inode, not its contents
    entries.insert(String::from(name), inode);
    drop(entries);
    inotify::emit(dir, inotify::IN_CREATE, Some(name), 0);
    Ok(())
}

/// Insert `inode` as `name` in `dir` without permission checks or disk
/// writes: for file systems building their tree at mount time.
pub fn attach(dir: &Inode, name: &str, inode: Arc<Inode>) -> Result<(), Errno> {
    check_name(name)?;
    let mut entries = dir.entries()?.lock();
    if entries.contains_key(name) {
        return Err(EEXIST);
    }
    entries.insert(String::from(name), inode);
    Ok(())
}

pub fn new_dir() -> Kind {
    Kind::Dir(Spinlock::new(BTreeMap::new()))
}

pub fn new_file() -> Kind {
    Kind::File(Spinlock::new(FileData::new()))
}

/// Remove `name` from `dir`.  `want_dir` selects rmdir vs. unlink semantics.
pub fn remove(dir: &Inode, name: &str, want_dir: bool) -> Result<(), Errno> {
    dir.entries()?;
    if let Some(f) = dir.disk.as_ref().and_then(|l| l.fs.as_fuse()) {
        return f.remove_op(dir, name, want_dir);
    }
    may_modify_dir(dir)?;
    let mut entries = dir.entries()?.lock();
    let target = entries.get(name).ok_or(ENOENT)?;
    sticky_ok(dir, target)?;
    match (&target.kind, want_dir) {
        (Kind::Dir(children), true) => {
            if target.mounted.lock().is_some() {
                return Err(EBUSY);
            }
            if !children.lock().is_empty() {
                return Err(ENOTEMPTY);
            }
        }
        (Kind::Dir(_), false) => return Err(EISDIR),
        (_, true) => return Err(ENOTDIR),
        (_, false) => {}
    }
    if let (Some(dir_link), Some(link)) = (&dir.disk, &target.disk) {
        dir_link.fs.unlink(dir_link.ino, name, link.ino, want_dir)?;
    }
    let removed = entries.remove(name);
    drop(entries);
    if let Some(inode) = removed {
        if inode.is_dir() {
            dir.nlink.fetch_sub(1, Ordering::Relaxed);
            inode.nlink.store(0, Ordering::Relaxed);
        } else {
            inode.nlink.fetch_sub(1, Ordering::Relaxed);
        }
        let dir_flag = if inode.is_dir() { inotify::IN_ISDIR } else { 0 };
        inotify::emit(dir, inotify::IN_DELETE | dir_flag, Some(name), 0);
        if inode.nlink.load(Ordering::Relaxed) == 0 {
            inotify::inode_deleted(&inode); // only when the last name is gone
        }
    }
    Ok(())
}

/// `rename(2)`.  The caller has already rejected moving a directory into itself.
pub fn rename(old_dir: &Arc<Inode>, old_name: &str, new_dir: &Arc<Inode>, new_name: &str) -> Result<(), Errno> {
    let same_dir = Arc::ptr_eq(old_dir, new_dir);
    old_dir.entries()?;
    new_dir.entries()?;
    may_modify_dir(old_dir)?;
    may_modify_dir(new_dir)?;
    if old_dir.dev != new_dir.dev {
        return Err(EXDEV);
    }
    if let Some(f) = old_dir.disk.as_ref().and_then(|l| l.fs.as_fuse()) {
        return f.rename_op(old_dir, old_name, new_dir, new_name);
    }
    let mut old_entries = old_dir.entries()?.lock();
    let source = old_entries.get(old_name).cloned().ok_or(ENOENT)?;
    sticky_ok(old_dir, &source)?;
    if source.mounted.lock().is_some() {
        return Err(EBUSY);
    }
    // With a single directory there is only one lock to take.
    let mut new_guard = if same_dir { None } else { Some(new_dir.entries()?.lock()) };
    let existing = match &new_guard {
        Some(g) => g.get(new_name).cloned(),
        None => old_entries.get(new_name).cloned(),
    };
    if let Some(target) = existing {
        if Arc::ptr_eq(&target, &source) {
            return Ok(());
        }
        sticky_ok(new_dir, &target)?;
        match (&source.kind, &target.kind) {
            (Kind::Dir(_), Kind::Dir(children)) => {
                if target.mounted.lock().is_some() {
                    return Err(EBUSY);
                }
                if !children.lock().is_empty() {
                    return Err(ENOTEMPTY);
                }
            }
            (Kind::Dir(_), _) => return Err(ENOTDIR),
            (_, Kind::Dir(_)) => return Err(EISDIR),
            _ => {}
        }
    }
    if let (Some(old_link), Some(new_link), Some(link)) = (&old_dir.disk, &new_dir.disk, &source.disk) {
        let replaced = match &new_guard {
            Some(g) => g.get(new_name),
            None => old_entries.get(new_name),
        }
        .and_then(|t| t.disk.as_ref().map(|d| d.ino));
        old_link.fs.rename(old_link.ino, old_name, new_link.ino, new_name, link.ino, replaced)?;
    }
    old_entries.remove(old_name);
    let source_is_dir = source.is_dir();
    let dir_flag = if source_is_dir { inotify::IN_ISDIR } else { 0 };
    let replaced = match &mut new_guard {
        Some(g) => g.insert(String::from(new_name), source),
        None => old_entries.insert(String::from(new_name), source),
    };
    drop(new_guard);
    drop(old_entries);
    if source_is_dir && !same_dir {
        old_dir.nlink.fetch_sub(1, Ordering::Relaxed);
        new_dir.nlink.fetch_add(1, Ordering::Relaxed);
    }
    if let Some(gone) = replaced {
        if gone.is_dir() {
            new_dir.nlink.fetch_sub(1, Ordering::Relaxed);
            gone.nlink.store(0, Ordering::Relaxed);
        } else {
            gone.nlink.fetch_sub(1, Ordering::Relaxed);
        }
        if gone.nlink.load(Ordering::Relaxed) == 0 {
            inotify::inode_deleted(&gone);
        }
    }
    let cookie = inotify::cookie();
    inotify::emit(old_dir, inotify::IN_MOVED_FROM | dir_flag, Some(old_name), cookie);
    inotify::emit(new_dir, inotify::IN_MOVED_TO | dir_flag, Some(new_name), cookie);
    Ok(())
}

fn mkdir_p(path: &str) -> Result<Arc<Inode>, Errno> {
    let mut dir = root();
    for part in path.split('/').filter(|p| !p.is_empty() && *p != ".") {
        let existing = dir.entries()?.lock().get(part).cloned();
        dir = match existing {
            // continue in the file system mounted on a mount point (/dev is a moved mount after the initrd switched root)
            Some(i) => {
                let mounted = i.mounted.lock().clone();
                mounted.unwrap_or(i)
            }
            None => create(&dir, part, new_dir(), 0o755)?,
        };
    }
    Ok(dir)
}

fn hex(field: &[u8]) -> Option<usize> {
    usize::from_str_radix(core::str::from_utf8(field).ok()?, 16).ok()
}

/// Populate the tree from a "newc" cpio archive.  Returns the number of entries.
fn unpack_cpio(archive: &'static [u8]) -> Result<usize, Errno> {
    const HEADER: usize = 110;
    let mut off = 0usize;
    let mut count = 0;
    loop {
        let header = archive.get(off..off + HEADER).ok_or(EINVAL)?;
        if &header[..6] != b"070701" {
            return Err(EINVAL);
        }
        let field = |i: usize| hex(&header[6 + i * 8..14 + i * 8]).ok_or(EINVAL);
        let mode = field(1)? as u32;
        let (uid, gid) = (field(2)? as u32, field(3)? as u32);
        let file_size = field(6)?;
        let name_size = field(11)?;
        let name_start = off + HEADER;
        let name_end = name_start.checked_add(name_size).ok_or(EINVAL)?;
        let name_bytes = archive.get(name_start..name_end.checked_sub(1).ok_or(EINVAL)?).ok_or(EINVAL)?;
        let name = core::str::from_utf8(name_bytes).map_err(|_| EINVAL)?;
        let data_start = (name_end + 3) & !3;
        let data_end = data_start.checked_add(file_size).ok_or(EINVAL)?;
        let data = archive.get(data_start..data_end).ok_or(EINVAL)?;
        off = (data_end + 3) & !3;
        if name == "TRAILER!!!" {
            return Ok(count);
        }
        let name = name.trim_start_matches("./").trim_matches('/');
        if name.is_empty() || name == "." {
            continue;
        }
        let (parent, leaf) = match name.rfind('/') {
            Some(i) => (mkdir_p(&name[..i])?, &name[i + 1..]),
            None => (root(), name),
        };
        let created = match mode & S_IFMT {
            S_IFDIR => match child(&parent, leaf) {
                // Already made as someone's parent directory: just take the attributes.
                Some(existing) => {
                    existing.perm.store(mode & 0o7777, Ordering::Relaxed);
                    Some(existing)
                }
                None => Some(create(&parent, leaf, new_dir(), mode)?),
            },
            S_IFREG => Some(create(&parent, leaf, Kind::File(Spinlock::new(FileData::from_static(data))), mode)?),
            S_IFLNK => {
                let target = core::str::from_utf8(data).map_err(|_| EINVAL)?;
                Some(create(&parent, leaf, Kind::Symlink(String::from(target)), 0o777)?)
            }
            _ => None, // device nodes etc. are created by the kernel itself
        };
        if let Some(inode) = created {
            inode.uid.store(uid, Ordering::Relaxed);
            inode.gid.store(gid, Ordering::Relaxed);
        }
        count += 1;
    }
}

/// Create the root file system from the initramfs and add the device nodes.
pub fn mount_root(initramfs: &'static [u8]) -> Result<usize, Errno> {
    *ROOT.lock() = Some(Inode::new(new_dir(), 0o755)?);
    let count = unpack_cpio(initramfs)?;
    let dev = mkdir_p("dev")?;
    for (name, d, perm) in [
        ("console", Dev::Console, 0o600),
        ("tty", Dev::Tty, 0o666),
        ("ptmx", Dev::Ptmx, 0o666),
        ("null", Dev::Null, 0o666),
        ("zero", Dev::Zero, 0o666),
        ("urandom", Dev::Random, 0o666),
        ("random", Dev::Random, 0o666),
        ("fb0", Dev::Fb, 0o660),
        ("dsp", Dev::Audio(0), 0o666),
        ("mixer", Dev::Audio(1), 0o666),
        ("drvhost", Dev::Devhost, 0o600),
        ("netproxy", Dev::Netproxy, 0o600),
        ("rtc0", Dev::Rtc, 0o660),
        ("rtc", Dev::Rtc, 0o660),
        ("uinput", Dev::Uinput, 0o660),
        // world-openable like on Linux: what a user may do with it is decided by mount(2), which only root may call (docs/FUSE.md)
        ("fuse", Dev::Fuse, 0o666),
    ] {
        if dev.entries()?.lock().get(name).is_none() {
            create(&dev, name, Kind::Dev(d), perm)?;
        }
    }
    // /dev/kvm only where guests can actually be run (SVM or VMX enabled on every CPU); root only.
    if crate::virt::usable() && dev.entries()?.lock().get("kvm").is_none() {
        create(&dev, "kvm", Kind::Dev(Dev::Kvm), 0o600)?;
    }
    // ALSA nodes: /dev/snd/{controlC0, pcmC0D0p, pcmC0D0c}
    let snd = mkdir_p("dev/snd")?;
    for (name, node) in [("controlC0", 2), ("pcmC0D0p", 3), ("pcmC0D0c", 4), ("timer", 5)] {
        if snd.entries()?.lock().get(name).is_none() {
            create(&snd, name, Kind::Dev(Dev::Audio(node)), 0o666)?;
        }
    }
    // devpts: the slave nodes are published here while their master is open (fs::pty).
    let pts = mkdir_p("dev/pts")?;
    if pts.entries()?.lock().get("ptmx").is_none() {
        create(&pts, "ptmx", Kind::Dev(Dev::Ptmx), 0o666)?;
    }
    // World-writable with the sticky bit, as usual for shared scratch directories.
    for dir in ["tmp", "dev/shm"] {
        mkdir_p(dir)?.perm.store(0o1777, Ordering::Relaxed);
    }
    mkdir_p("proc")?;
    mkdir_p("sys")?; // mount point of the /sys overlay; chase()-style walks open "sys" under "/"
    mkdir_p("run")?;
    Ok(count)
}

/// Create `/dev/<name>` for every disk (after the drivers found them).
pub fn add_block_devices(names: &[alloc::string::String]) -> Result<(), Errno> {
    let dev = mkdir_p("dev")?;
    for (index, name) in names.iter().enumerate() {
        if child(&dev, name).is_none() {
            let node = create(&dev, name, Kind::Dev(Dev::Block(index as u16)), 0o660)?;
            node.gid.store(6, Ordering::Relaxed); // group "disk"
        }
    }
    Ok(())
}

/// Create USB device nodes (`input/event0`, `ttyUSB0`, `bus/usb/001/002`) below /dev.
pub fn add_usb_nodes(nodes: &[(alloc::string::String, u32)]) -> Result<(), Errno> {
    for (path, code) in nodes {
        let (dir, name) = path.rsplit_once('/').unwrap_or(("", path));
        let parent = if dir.is_empty() { mkdir_p("dev")? } else { mkdir_p(&alloc::format!("dev/{dir}"))? };
        if child(&parent, name).is_none() {
            create(&parent, name, Kind::Dev(Dev::Usb(*code)), 0o660)?;
        }
    }
    Ok(())
}

/// Extra names below /dev for block devices (`mapper/vg-lv`, `vg/lv`).
pub fn add_block_aliases(aliases: &[(alloc::string::String, usize)]) -> Result<(), Errno> {
    for (path, index) in aliases {
        let (dir, name) = path.rsplit_once('/').ok_or(EINVAL)?;
        let parent = mkdir_p(&alloc::format!("dev/{dir}"))?;
        if child(&parent, name).is_none() {
            let node = create(&parent, name, Kind::Dev(Dev::Block(*index as u16)), 0o660)?;
            node.gid.store(6, Ordering::Relaxed);
        }
    }
    Ok(())
}

/// Create `/dev/dri/card<minor>` (and the render node) for a GPU driver.
pub fn add_drm_nodes(minor: u32, render: bool) -> Result<(), Errno> {
    let dir = mkdir_p("dev/dri")?;
    let card = alloc::format!("card{minor}");
    if child(&dir, &card).is_none() {
        let n = create(&dir, &card, Kind::Dev(Dev::Drm(minor as u8)), 0o660)?;
        n.gid.store(44, Ordering::Relaxed); // group "video"
    }
    if render {
        let name = alloc::format!("renderD{}", 128 + minor);
        if child(&dir, &name).is_none() {
            create(&dir, &name, Kind::Dev(Dev::Drm((128 + minor) as u8)), 0o666)?;
        }
    }
    Ok(())
}

/// Create `/dev/tpm0` and `/dev/tpmrm0` (mode 0660, root).
pub fn add_tpm_nodes() -> Result<(), Errno> {
    let dev = mkdir_p("dev")?;
    for (name, n) in [("tpm0", 0u8), ("tpmrm0", 1)] {
        if child(&dev, name).is_none() {
            create(&dev, name, Kind::Dev(Dev::Tpm(n)), 0o660)?;
        }
    }
    Ok(())
}

/// Create `/dev/i2c-<n>` (root only).
pub fn add_i2c_node(n: u32) -> Result<(), Errno> {
    let dev = mkdir_p("dev")?;
    let name = alloc::format!("i2c-{n}");
    if child(&dev, &name).is_none() {
        create(&dev, &name, Kind::Dev(Dev::I2c(n as u8)), 0o600)?;
    }
    Ok(())
}

/// Create `/dev/gpiochip<n>` (root only).
pub fn add_gpio_node(n: u32) -> Result<(), Errno> {
    let dev = mkdir_p("dev")?;
    let name = alloc::format!("gpiochip{n}");
    if child(&dev, &name).is_none() {
        create(&dev, &name, Kind::Dev(Dev::Gpio(n as u8)), 0o600)?;
    }
    Ok(())
}

/// Create `/dev/spidev<bus>.<cs>` (root only).
pub fn add_spidev_node(bus: u32, cs: u32, minor: u32) -> Result<(), Errno> {
    let dev = mkdir_p("dev")?;
    let name = alloc::format!("spidev{bus}.{cs}");
    if child(&dev, &name).is_none() {
        create(&dev, &name, Kind::Dev(Dev::Spidev(minor as u16)), 0o600)?;
    }
    Ok(())
}

/// Create `/dev/input/event<n>`.
pub fn add_input_node(n: u32) -> Result<(), Errno> {
    let dir = mkdir_p("dev/input")?;
    let name = alloc::format!("event{n}");
    if child(&dir, &name).is_none() {
        create(&dir, &name, Kind::Dev(Dev::Input(n as u8)), 0o660)?.gid.store(104, Ordering::Relaxed); // group "input"
    }
    Ok(())
}

/// Drop the whole tree (shutdown leak check).
pub fn unmount_root() {
    *ROOT.lock() = None;
}
