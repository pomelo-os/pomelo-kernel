// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! The virtio 1.x ("modern") PCI transport and split virtqueues.
//!
//! Shared by all virtio device drivers.  A driver
//!
//! 1. finds its PCI function and calls [`VirtioDevice::probe`], which locates
//!    the register blocks through the vendor capabilities and maps them;
//! 2. calls [`VirtioDevice::negotiate`] with the feature bits it implements;
//! 3. creates its queues with [`VirtioDevice::setup_queue`];
//! 4. calls [`VirtioDevice::driver_ok`] and starts exchanging buffers through
//!    [`VirtioDevice::queue`].
//!
//! Buffers handed to the device are *physical* addresses of DMA memory (see
//! [`Dma`]); kernel heap memory is not physically contiguous and must be
//! bounced.  The legacy (0.9.5) I/O-port interface is deliberately not
//! supported.
//!
//! No interrupts: the kernel polls.  Interrupt generation is suppressed as
//! far as the specification allows (INTx masked in the PCI command register,
//! no MSI-X vectors assigned, `VIRTQ_AVAIL_F_NO_INTERRUPT` set in every queue).
//!
//! The device is not trusted: capability offsets, queue sizes, notify offsets
//! and used-ring entries are all validated, and the driver keeps its own copy
//! of the descriptor bookkeeping instead of reading it back from memory the
//! device can write.

// Parts of this API exist for the virtio-gpu and virtio-input drivers that
// are not written yet.
#![allow(dead_code)]

use super::{Deadline, EIO};
use super::pci::{self, Bar};
use crate::errno::*;
use crate::mm::paging::{self, PAGE_SIZE, phys_to_virt};
use crate::mm::phys;
use alloc::vec::Vec;
use core::sync::atomic::{Ordering, fence};

pub const VENDOR_ID: u16 = 0x1af4;

/// Virtio device types (the "device ID" of the virtio specification).
pub const TYPE_NET: u16 = 1;
pub const TYPE_BLOCK: u16 = 2;
pub const TYPE_GPU: u16 = 16;
pub const TYPE_INPUT: u16 = 18;

/// Feature bit 32: the device speaks virtio 1.0+.  Always required.
pub const F_VERSION_1: u64 = 1 << 32;
const F_ACCESS_PLATFORM: u64 = 1 << 33;

const STATUS_ACKNOWLEDGE: u8 = 1;
const STATUS_DRIVER: u8 = 2;
const STATUS_DRIVER_OK: u8 = 4;
const STATUS_FEATURES_OK: u8 = 8;
const STATUS_NEEDS_RESET: u8 = 0x40;
const STATUS_FAILED: u8 = 0x80;

// `cfg_type` values of the vendor capability.
const CAP_COMMON_CFG: u8 = 1;
const CAP_NOTIFY_CFG: u8 = 2;
const CAP_ISR_CFG: u8 = 3;
const CAP_DEVICE_CFG: u8 = 4;
const CAP_SHARED_MEMORY_CFG: u8 = 8;

// Offsets in the common configuration structure.
const COMMON_DEVICE_FEATURE_SELECT: u64 = 0;
const COMMON_DEVICE_FEATURE: u64 = 4;
const COMMON_DRIVER_FEATURE_SELECT: u64 = 8;
const COMMON_DRIVER_FEATURE: u64 = 12;
const COMMON_MSIX_CONFIG: u64 = 16;
const COMMON_NUM_QUEUES: u64 = 18;
const COMMON_DEVICE_STATUS: u64 = 20;
const COMMON_CONFIG_GENERATION: u64 = 21;
const COMMON_QUEUE_SELECT: u64 = 22;
const COMMON_QUEUE_SIZE: u64 = 24;
const COMMON_QUEUE_MSIX_VECTOR: u64 = 26;
const COMMON_QUEUE_ENABLE: u64 = 28;
const COMMON_QUEUE_NOTIFY_OFF: u64 = 30;
const COMMON_QUEUE_DESC: u64 = 32;
const COMMON_QUEUE_DRIVER: u64 = 40;
const COMMON_QUEUE_DEVICE: u64 = 48;
const COMMON_LEN: u64 = 56;

const MSIX_NO_VECTOR: u16 = 0xffff;

/// Upper bound on the size of one register block we are willing to map.
const MAX_REGION: u64 = 1 << 20;
/// Largest queue this driver sets up (the device may support more).
pub const MAX_QUEUE_SIZE: u16 = 1024;
/// How long a device reset may take.
const RESET_TIMEOUT_MS: u64 = 1000;

const DESC_F_NEXT: u16 = 1;
const DESC_F_WRITE: u16 = 2;
const AVAIL_F_NO_INTERRUPT: u16 = 1;

/// The virtio device type of a PCI function, or `None` if it is not virtio.
pub fn device_type(dev: &pci::Device) -> Option<u16> {
    if dev.vendor != VENDOR_ID {
        return None;
    }
    match dev.device {
        // Modern devices encode the type in the device ID ...
        0x1041..=0x107f => Some(dev.device - 0x1040),
        // ... transitional ones in the subsystem ID.
        0x1000..=0x103f => Some(dev.read16(pci::CFG_SUBSYSTEM_ID)),
        _ => None,
    }
}

pub fn type_name(kind: u16) -> &'static str {
    match kind {
        1 => "net",
        2 => "block",
        3 => "console",
        4 => "entropy",
        5 => "balloon",
        8 => "scsi",
        9 => "9p",
        16 => "gpu",
        18 => "input",
        19 => "vsock",
        26 => "fs",
        _ => "device",
    }
}

/// The first virtio PCI function of the given type.
pub fn find(kind: u16) -> Option<pci::Device> {
    pci::find(|d| device_type(d) == Some(kind))
}

// ---------------------------------------------------------------------------
// Device registers.
// ---------------------------------------------------------------------------

/// A mapped block of device registers.
///
/// All accesses are volatile and bounds-checked against the mapped length.
/// Offsets passed to the accessors are driver constants or values validated
/// by the caller (see [`Mmio::covers`]); an out-of-range offset is therefore a
/// driver bug and trips the assertion.
#[derive(Clone, Copy)]
pub struct Mmio {
    base: u64,
    len: u64,
}

impl Mmio {
    /// Map `len` bytes of a memory BAR of a PCI device (for drivers other than virtio).
    ///
    /// # Safety
    /// `[addr, addr + len)` must lie inside a memory BAR of a device this driver owns.
    pub unsafe fn map_bar(addr: u64, len: u64) -> Result<Mmio, Errno> {
        let len = len.min(MAX_REGION);
        // Safety: forwarded from the caller.
        let base = unsafe { paging::ioremap(addr, len) }.ok_or(ENOMEM)?;
        Ok(Mmio { base, len })
    }

    pub fn len(&self) -> u64 {
        self.len
    }

    /// True if `[offset, offset + size)` lies inside the block.
    pub fn covers(&self, offset: u64, size: u64) -> bool {
        offset.checked_add(size).is_some_and(|end| end <= self.len)
    }

    fn at(&self, offset: u64, size: u64) -> u64 {
        assert!(self.covers(offset, size), "virtio: register access at {offset:#x} outside the mapped block");
        self.base + offset
    }

    pub fn read8(&self, offset: u64) -> u8 {
        // Safety (here and below): `at` proved the access lies inside a
        // mapping created by `ioremap`, which stays valid forever.
        unsafe { (self.at(offset, 1) as *const u8).read_volatile() }
    }

    pub fn read16(&self, offset: u64) -> u16 {
        unsafe { (self.at(offset, 2) as *const u16).read_volatile() }
    }

    pub fn read32(&self, offset: u64) -> u32 {
        unsafe { (self.at(offset, 4) as *const u32).read_volatile() }
    }

    pub fn write8(&self, offset: u64, value: u8) {
        unsafe { (self.at(offset, 1) as *mut u8).write_volatile(value) }
    }

    pub fn write16(&self, offset: u64, value: u16) {
        unsafe { (self.at(offset, 2) as *mut u16).write_volatile(value) }
    }

    pub fn write32(&self, offset: u64, value: u32) {
        unsafe { (self.at(offset, 4) as *mut u32).write_volatile(value) }
    }

    /// 64-bit fields are defined as two 32-bit registers, low half first.
    pub fn write64(&self, offset: u64, value: u64) {
        self.write32(offset, value as u32);
        self.write32(offset + 4, (value >> 32) as u32);
    }
}

/// Where one configuration structure lives, as described by a capability.
struct Region {
    addr: u64,
    len: u64,
}

/// Decode the vendor capability at `offset`: `(cfg_type, region)`.
/// `None` if the capability is malformed or points outside its BAR.
fn parse_cap(dev: &pci::Device, offset: u8, min_cap_len: u8) -> Option<(u8, Region)> {
    // The structure must fit in the 256-byte configuration space.
    if offset as u16 + min_cap_len as u16 > 256 {
        return None;
    }
    let cap_len = dev.read8(offset + 2);
    if cap_len < min_cap_len {
        return None;
    }
    let cfg_type = dev.read8(offset + 3);
    let bar = dev.read8(offset + 4);
    let region_offset = dev.read32(offset + 8) as u64;
    let len = dev.read32(offset + 12) as u64;
    if bar > 5 {
        return None;
    }
    // Only memory BARs: the modern interface on I/O ports is optional and not
    // supported here.
    let Some(Bar::Memory { addr, size, .. }) = dev.bar(bar) else { return None };
    let end = region_offset.checked_add(len)?;
    if end > size {
        return None;
    }
    Some((cfg_type, Region { addr: addr.checked_add(region_offset)?, len }))
}

fn map(region: &Region) -> Result<Mmio, Errno> {
    let len = region.len.min(MAX_REGION);
    // Safety: the range lies inside a memory BAR of a PCI device (checked by
    // `parse_cap`), i.e. it is device memory, not RAM.
    let base = unsafe { paging::ioremap(region.addr, len) }.ok_or(ENOMEM)?;
    Ok(Mmio { base, len })
}

// ---------------------------------------------------------------------------
// DMA memory.
// ---------------------------------------------------------------------------

/// Physically contiguous, zeroed memory that can be shared with a device.
///
/// Contents are accessed by copying in and out: the device may write to the
/// memory at any time, so no Rust reference to it is ever handed out.
///
/// Dropping frees the frames.  That must only happen once the device can no
/// longer touch them - after the request using them completed, or after a
/// device reset; otherwise use [`Dma::leak`].
pub struct Dma {
    pa: u64,
    pages: usize,
}

impl Dma {
    /// An empty placeholder (owns nothing).
    pub const fn empty() -> Dma {
        Dma { pa: 0, pages: 0 }
    }

    pub fn alloc(pages: usize) -> Result<Dma, Errno> {
        if pages == 0 {
            return Err(EINVAL);
        }
        // Below 4 GiB when possible (many devices and drivers need it), else as high as the IOMMU can map.
        let pa = phys::alloc_dma(pages, super::iommu::addr_limit()).ok_or(ENOMEM)?;
        // With an IOMMU, devices can reach DMA buffers and nothing else.
        super::iommu::map(pa, pages);
        Ok(Dma { pa, pages })
    }

    /// A 32 KiB buffer for a legacy ISA DMA controller (below 16 MiB, 64 KiB aligned): memory reserved at boot,
    /// or else a piece of the kernel image.  The flag says it is the latter: such a buffer must never be dropped
    /// (it is not an allocator frame); wrap it in `ManuallyDrop` and give it back with `phys::give_back_image_dma`.
    pub fn take_isa() -> Result<(Dma, bool), Errno> {
        let (pa, image) = phys::take_low_dma().ok_or(ENOMEM)?;
        super::iommu::map(pa, phys::LOW_DMA_FRAMES);
        Ok((Dma { pa, pages: phys::LOW_DMA_FRAMES }, image))
    }

    /// Physical address, as given to the device.
    pub fn phys(&self) -> u64 {
        self.pa
    }

    pub fn len(&self) -> usize {
        self.pages * PAGE_SIZE as usize
    }

    fn ptr(&self, offset: usize, len: usize) -> *mut u8 {
        assert!(offset.checked_add(len).is_some_and(|end| end <= self.len()), "virtio: DMA access out of bounds");
        (phys_to_virt(self.pa) as usize + offset) as *mut u8
    }

    /// Copy `out.len()` bytes starting at `offset` out of the buffer.
    pub fn read(&self, offset: usize, out: &mut [u8]) {
        // Safety: `ptr` checked the range against the frames this buffer
        // owns, which are mapped in the direct map; `out` is a distinct
        // kernel object.
        unsafe { core::ptr::copy_nonoverlapping(self.ptr(offset, out.len()), out.as_mut_ptr(), out.len()) }
    }

    /// Copy `data` into the buffer at `offset`.
    pub fn write(&self, offset: usize, data: &[u8]) {
        // Safety: as for `read`.
        unsafe { core::ptr::copy_nonoverlapping(data.as_ptr(), self.ptr(offset, data.len()), data.len()) }
    }

    // The scalar accessors below are volatile because the device may change
    // the memory concurrently (ring indices, status bytes).  Safety for all
    // of them: `ptr` checked the range against the frames this buffer owns;
    // frames are page-aligned and the offsets used for multi-byte fields are
    // multiples of the field size.
    pub fn read8(&self, offset: usize) -> u8 {
        unsafe { self.ptr(offset, 1).read_volatile() }
    }

    pub fn read16(&self, offset: usize) -> u16 {
        unsafe { (self.ptr(offset, 2) as *const u16).read_volatile() }
    }

    pub fn read32(&self, offset: usize) -> u32 {
        unsafe { (self.ptr(offset, 4) as *const u32).read_volatile() }
    }

    pub fn write8(&self, offset: usize, value: u8) {
        unsafe { self.ptr(offset, 1).write_volatile(value) }
    }

    pub fn write16(&self, offset: usize, value: u16) {
        unsafe { (self.ptr(offset, 2) as *mut u16).write_volatile(value) }
    }

    pub fn write32(&self, offset: usize, value: u32) {
        unsafe { (self.ptr(offset, 4) as *mut u32).write_volatile(value) }
    }

    pub fn write64(&self, offset: usize, value: u64) {
        unsafe { (self.ptr(offset, 8) as *mut u64).write_volatile(value) }
    }

    /// Give the frames up for good: for memory a device that failed to reset
    /// might still write to.
    pub fn leak(mut self) {
        self.pages = 0;
    }
}

impl Drop for Dma {
    fn drop(&mut self) {
        if self.pages == 0 {
            return;
        }
        super::iommu::unmap(self.pa, self.pages);
        for i in 0..self.pages {
            phys::free_frame(self.pa + i as u64 * PAGE_SIZE);
        }
    }
}

// ---------------------------------------------------------------------------
// Split virtqueues.
// ---------------------------------------------------------------------------

/// One buffer of a request: a physical address range and its direction.
#[derive(Clone, Copy)]
pub struct Buf {
    pub addr: u64,
    pub len: u32,
    /// True if the device writes to the buffer, false if it only reads it.
    pub device_writable: bool,
}

impl Buf {
    /// A buffer the device reads (driver -> device).
    pub fn readable(addr: u64, len: u32) -> Buf {
        Buf { addr, len, device_writable: false }
    }

    /// A buffer the device fills in (device -> driver).
    pub fn writable(addr: u64, len: u32) -> Buf {
        Buf { addr, len, device_writable: true }
    }
}

/// A completed request, as reported in the used ring.
#[derive(Clone, Copy, Debug)]
pub struct Used {
    /// The value [`Virtqueue::submit`] returned for this request.
    pub token: u16,
    /// Bytes the device wrote into the device-writable buffers.  Reported by
    /// the device: treat as untrusted and clamp to the buffer size.
    pub len: u32,
}

/// A split virtqueue (virtio 1.x section 2.7).
///
/// Three areas of DMA memory are shared with the device: the descriptor
/// table (16 bytes per entry), the available ring (driver -> device) and the
/// used ring (device -> driver).  The free list and the shape of every
/// request in flight are kept in driver-private memory (`next`, `chain_len`),
/// so nothing the device writes can make the driver follow a bad index.
pub struct Virtqueue {
    index: u16,
    size: u16,
    desc: Dma,
    avail: Dma,
    used: Dma,
    /// Shadow of the descriptors' `next` links (free list and chains).
    next: Vec<u16>,
    /// For the head of a request in flight: its number of descriptors.  0 otherwise.
    chain_len: Vec<u16>,
    free_head: u16,
    num_free: u16,
    /// Next value of `avail.idx` (free-running).
    avail_idx: u16,
    /// Next used-ring entry to consume (free-running).
    last_used: u16,
    /// Requests added since the last notification.
    pending: bool,
    /// Set when the device broke the protocol; the queue refuses further work.
    broken: bool,
    notify: Mmio,
    notify_offset: u64,
}

impl Virtqueue {
    fn new(index: u16, size: u16, notify: Mmio, notify_offset: u64) -> Result<Virtqueue, Errno> {
        let n = size as usize;
        let pages = |bytes: usize| bytes.div_ceil(PAGE_SIZE as usize);
        let desc = Dma::alloc(pages(16 * n))?;
        let avail = Dma::alloc(pages(6 + 2 * n))?;
        let used = Dma::alloc(pages(6 + 8 * n))?;
        // Ask the device not to interrupt us: completions are polled.
        avail.write16(0, AVAIL_F_NO_INTERRUPT);
        // Free list: 0 -> 1 -> ... -> n-1.
        let next = (1..=size).collect();
        let mut chain_len = Vec::new();
        chain_len.resize(n, 0);
        Ok(Virtqueue {
            index,
            size,
            desc,
            avail,
            used,
            next,
            chain_len,
            free_head: 0,
            num_free: size,
            avail_idx: 0,
            last_used: 0,
            pending: false,
            broken: false,
            notify,
            notify_offset,
        })
    }

    /// Empty the queue as if it were new (the device forgot its position in the rings during a sleep).
    fn reset_rings(&mut self) {
        let flags = self.avail.read16(0);
        for off in (0..self.avail.len()).step_by(8) {
            self.avail.write64(off, 0);
        }
        for off in (0..self.used.len()).step_by(8) {
            self.used.write64(off, 0);
        }
        self.avail.write16(0, flags);
        self.next = (1..=self.size).collect();
        for c in self.chain_len.iter_mut() {
            *c = 0;
        }
        self.free_head = 0;
        self.num_free = self.size;
        self.avail_idx = 0;
        self.last_used = 0;
        self.pending = false;
        self.broken = false;
    }

    /// Number of descriptors in the queue.
    pub fn size(&self) -> u16 {
        self.size
    }

    /// Descriptors currently free (one is needed per [`Buf`]).
    pub fn free_descriptors(&self) -> u16 {
        self.num_free
    }

    /// True if requests are in flight (submitted, not yet returned by `poll_used`).
    pub fn busy(&self) -> bool {
        self.num_free != self.size
    }

    /// Queue a request made of `bufs` and return its token.
    ///
    /// The device-readable buffers must come first, as the specification
    /// demands.  The buffers must stay valid and untouched until the request
    /// is returned by [`Virtqueue::poll_used`].  Nothing is sent until
    /// [`Virtqueue::notify`]; several requests may be queued before one
    /// notification.  `EAGAIN` means the queue is full: poll for completions
    /// and retry.
    pub fn submit(&mut self, bufs: &[Buf]) -> Result<u16, Errno> {
        if self.broken {
            return Err(EIO);
        }
        if bufs.is_empty() || bufs.len() > self.size as usize {
            return Err(EINVAL);
        }
        // Readable buffers first, then writable ones.
        if bufs.windows(2).any(|w| w[0].device_writable && !w[1].device_writable) {
            return Err(EINVAL);
        }
        if bufs.len() > self.num_free as usize {
            return Err(EAGAIN);
        }
        let head = self.free_head;
        let mut d = head;
        for (i, buf) in bufs.iter().enumerate() {
            let last = i + 1 == bufs.len();
            // `d` comes from the private free list, so it is below `size`.
            let following = self.next[d as usize];
            let entry = d as usize * 16;
            let mut flags = if buf.device_writable { DESC_F_WRITE } else { 0 };
            if !last {
                flags |= DESC_F_NEXT;
            }
            self.desc.write64(entry, buf.addr);
            self.desc.write32(entry + 8, buf.len);
            self.desc.write16(entry + 12, flags);
            self.desc.write16(entry + 14, if last { 0 } else { following });
            d = following;
        }
        self.free_head = d;
        self.num_free -= bufs.len() as u16;
        self.chain_len[head as usize] = bufs.len() as u16;

        let slot = (self.avail_idx % self.size) as usize;
        self.avail.write16(4 + 2 * slot, head);
        self.avail_idx = self.avail_idx.wrapping_add(1);
        // The device may run on another host thread: the ring entry must be
        // visible before the index that publishes it.
        fence(Ordering::SeqCst);
        self.avail.write16(2, self.avail_idx);
        fence(Ordering::SeqCst);
        self.pending = true;
        Ok(head)
    }

    /// Tell the device that requests were queued.  A no-op if nothing was
    /// submitted since the last notification.
    pub fn notify(&mut self) {
        if self.pending && !self.broken {
            self.pending = false;
            self.notify.write16(self.notify_offset, self.index);
        }
    }

    /// Take the next completed request off the used ring, without blocking.
    ///
    /// `Ok(None)`: nothing has completed.  `Err(EIO)`: the device reported
    /// something that was never submitted; the queue is then unusable until
    /// the device is reset.
    pub fn poll_used(&mut self) -> Result<Option<Used>, Errno> {
        if self.broken {
            return Err(EIO);
        }
        fence(Ordering::SeqCst);
        let used_idx = self.used.read16(2);
        if used_idx == self.last_used {
            return Ok(None);
        }
        let slot = (self.last_used % self.size) as usize;
        let id = self.used.read32(4 + 8 * slot);
        let len = self.used.read32(8 + 8 * slot);
        // The id must be the head of a request that is really in flight.
        let count = match self.chain_len.get(id as usize) {
            Some(&count) if count != 0 => count,
            _ => {
                self.broken = true;
                return Err(EIO);
            }
        };
        self.last_used = self.last_used.wrapping_add(1);
        let head = id as u16;
        self.chain_len[head as usize] = 0;
        // Return the chain to the free list, following our own links.
        let mut tail = head;
        for _ in 1..count {
            tail = self.next[tail as usize];
        }
        self.next[tail as usize] = self.free_head;
        self.free_head = head;
        self.num_free += count;
        Ok(Some(Used { token: head, len }))
    }

    /// Poll until a request completes or `timeout_ms` passes (`ETIMEDOUT`).
    /// Notifies the device first if needed.
    pub fn wait_used(&mut self, timeout_ms: u64) -> Result<Used, Errno> {
        self.notify();
        let mut deadline = Deadline::after_ms(timeout_ms);
        loop {
            if let Some(used) = self.poll_used()? {
                return Ok(used);
            }
            if deadline.expired() {
                return Err(ETIMEDOUT);
            }
            // Another CPU's TLB shoot-down must not wait for us (the idle-time prefetcher reads without the big lock).
            crate::mm::tlb::poll();
            core::hint::spin_loop();
        }
    }

    /// Submit one request and wait for it: the synchronous path for drivers
    /// that have a single request in flight at a time.  Returns the number of
    /// bytes the device says it wrote.
    ///
    /// After `ETIMEDOUT` the request is still owned by the device; the caller
    /// must reset the device before reusing or freeing the buffers.
    pub fn submit_sync(&mut self, bufs: &[Buf], timeout_ms: u64) -> Result<u32, Errno> {
        let token = self.submit(bufs)?;
        let used = self.wait_used(timeout_ms)?;
        if used.token != token {
            // Some other request completed: this queue is not being used synchronously.
            self.broken = true;
            return Err(EIO);
        }
        Ok(used.len)
    }

    /// Leak the shared memory instead of freeing it (device not quiesced).
    fn leak(self) {
        self.desc.leak();
        self.avail.leak();
        self.used.leak();
    }
}

// ---------------------------------------------------------------------------
// The device.
// ---------------------------------------------------------------------------

/// A virtio device behind the modern PCI transport.
///
/// Owns its virtqueues.  Dropping the device resets it first and only then
/// frees the queue memory.
pub struct VirtioDevice {
    pci: pci::Device,
    common: Mmio,
    notify: Mmio,
    notify_multiplier: u32,
    isr: Option<Mmio>,
    device_cfg: Option<Mmio>,
    features: u64,
    queues: Vec<Option<Virtqueue>>,
    /// False while the device might be using queue memory and a reset failed.
    quiesced: bool,
    /// MSI-X vectors in use (completion wake-ups); `None` = polled.
    msi: Option<pci::msi::MsiVectors>,
    /// Queue assigned to MSI-X vector i (to program the device again after a system sleep).
    msix_queues: Vec<u16>,
    /// Shared memory regions (`VIRTIO_PCI_CAP_SHARED_MEMORY_CFG`): `(id, physical address, length)`.
    shm: Vec<(u8, u64, u64)>,
}

impl VirtioDevice {
    /// Locate and map the configuration structures of `pci` and reset the
    /// device.  Fails with `ENODEV` if the function has no usable modern
    /// interface (e.g. a legacy-only device).
    pub fn probe(pci: pci::Device) -> Result<VirtioDevice, Errno> {
        if device_type(&pci).is_none() {
            return Err(ENODEV);
        }
        let mut common = None;
        let mut notify = None;
        let mut isr = None;
        let mut device_cfg = None;
        let mut notify_multiplier = 0;
        let mut shm: Vec<(u8, u64, u64)> = Vec::new();
        for (id, offset) in pci.capabilities() {
            if id != pci::CAP_VENDOR {
                continue;
            }
            // Per the specification the first usable capability of each type wins.
            let Some((cfg_type, region)) = parse_cap(&pci, offset, 16) else { continue };
            match cfg_type {
                CAP_COMMON_CFG if common.is_none() && region.len >= COMMON_LEN => common = Some(region),
                CAP_NOTIFY_CFG if notify.is_none() && region.len >= 2 => {
                    // The notify capability carries one more field.
                    if parse_cap(&pci, offset, 20).is_some() {
                        notify_multiplier = pci.read32(offset + 16);
                        notify = Some(region);
                    }
                }
                CAP_SHARED_MEMORY_CFG if shm.len() < 8 => {
                    // 24-byte capability: the id follows the BAR number, 32 more bits of offset and length at the end.
                    if let Some((_, r24)) = parse_cap(&pci, offset, 24) {
                        let id = pci.read8(offset + 5);
                        let (off_hi, len_hi) = (pci.read32(offset + 16), pci.read32(offset + 20));
                        // Only regions whose upper halves are zero fit the checked 32-bit parse.
                        if off_hi == 0 && len_hi == 0 && r24.len > 0 && !shm.iter().any(|s| s.0 == id) {
                            shm.push((id, r24.addr, r24.len));
                        }
                    }
                }
                CAP_ISR_CFG if isr.is_none() && region.len >= 1 => isr = Some(region),
                CAP_DEVICE_CFG if device_cfg.is_none() && region.len >= 1 => device_cfg = Some(region),
                _ => {}
            }
        }
        let (Some(common), Some(notify)) = (common, notify) else { return Err(ENODEV) };

        // Registers must decode before they are touched; bus mastering lets
        // the device access the queues.
        pci.enable(true, false, true);
        let mut dev = VirtioDevice {
            pci,
            common: map(&common)?,
            notify: map(&notify)?,
            notify_multiplier,
            isr: isr.as_ref().map(map).transpose()?,
            device_cfg: device_cfg.as_ref().map(map).transpose()?,
            features: 0,
            queues: Vec::new(),
            quiesced: true,
            msi: None,
            msix_queues: Vec::new(),
            shm,
        };
        if !dev.reset() {
            return Err(EIO);
        }
        Ok(dev)
    }

    pub fn pci(&self) -> &pci::Device {
        &self.pci
    }

    /// The shared memory region `id` of the device: `(physical address, length)`.  Device memory, not RAM.
    pub fn shm_region(&self, id: u8) -> Option<(u64, u64)> {
        self.shm.iter().find(|s| s.0 == id).map(|s| (s.1, s.2))
    }

    fn status(&self) -> u8 {
        self.common.read8(COMMON_DEVICE_STATUS)
    }

    fn add_status(&self, bits: u8) {
        self.common.write8(COMMON_DEVICE_STATUS, self.status() | bits);
    }

    /// System resume: the device was reset by the sleep.  Run the handshake again with the same features, give
    /// every queue its (emptied) rings back and make the device live.  Only valid when no request was in flight
    /// at suspend.  `false` if the device does not come back.
    pub fn pm_restart(&mut self) -> bool {
        self.common.write8(COMMON_DEVICE_STATUS, 0);
        let mut deadline = Deadline::after_ms(RESET_TIMEOUT_MS);
        while self.status() != 0 && !deadline.expired() {
            core::hint::spin_loop();
        }
        if self.status() != 0 {
            println!("virtio: device {:04x}:{:04x} status {:#x} after reset write (PCI command {:#x})", self.pci.vendor, self.pci.device, self.status(), self.pci.read16(pci::CFG_COMMAND));
            return false;
        }
        self.add_status(STATUS_ACKNOWLEDGE);
        self.add_status(STATUS_DRIVER);
        let f = self.features;
        self.common.write32(COMMON_DRIVER_FEATURE_SELECT, 0);
        self.common.write32(COMMON_DRIVER_FEATURE, f as u32);
        self.common.write32(COMMON_DRIVER_FEATURE_SELECT, 1);
        self.common.write32(COMMON_DRIVER_FEATURE, (f >> 32) as u32);
        self.add_status(STATUS_FEATURES_OK);
        if self.status() & STATUS_FEATURES_OK == 0 {
            println!("virtio: device {:04x}:{:04x} rejected the features {:#x} after the sleep (status {:#x}; PCI command {:#x}, BAR4 {:#x}, MMIO feature select reads {:#x})", self.pci.vendor, self.pci.device, f, self.status(), self.pci.read16(pci::CFG_COMMAND), self.pci.read32(0x20), self.common.read32(COMMON_DRIVER_FEATURE_SELECT));
            return false;
        }
        self.common.write16(COMMON_MSIX_CONFIG, MSIX_NO_VECTOR);
        for i in 0..self.queues.len() {
            let Some(q) = self.queues[i].as_mut() else { continue };
            q.reset_rings();
            let (index, size) = (q.index, q.size);
            let (d, a, u) = (q.desc.phys(), q.avail.phys(), q.used.phys());
            self.common.write16(COMMON_QUEUE_SELECT, index);
            self.common.write16(COMMON_QUEUE_SIZE, size);
            self.common.write16(COMMON_QUEUE_MSIX_VECTOR, MSIX_NO_VECTOR);
            self.common.write64(COMMON_QUEUE_DESC, d);
            self.common.write64(COMMON_QUEUE_DRIVER, a);
            self.common.write64(COMMON_QUEUE_DEVICE, u);
            self.common.write16(COMMON_QUEUE_ENABLE, 1);
        }
        for (i, &q) in self.msix_queues.clone().iter().enumerate() {
            self.common.write16(COMMON_QUEUE_SELECT, q);
            self.common.write16(COMMON_QUEUE_MSIX_VECTOR, i as u16);
        }
        true
    }

    /// Reset the device: it stops using all queues and forgets all state.
    /// On success the queues are destroyed and their memory freed.  Returns
    /// false if the device did not complete the reset in time; the queue
    /// memory is then leaked on purpose, because the device may still write
    /// to it.
    pub fn reset(&mut self) -> bool {
        self.common.write8(COMMON_DEVICE_STATUS, 0);
        // The device signals completion by reading back 0.
        let mut deadline = Deadline::after_ms(RESET_TIMEOUT_MS);
        let mut done = self.status() == 0;
        while !done && !deadline.expired() {
            core::hint::spin_loop();
            done = self.status() == 0;
        }
        self.features = 0;
        // The device no longer raises interrupts once it is reset (or is stuck anyway): give the vectors back.
        self.msi = None;
        if done {
            self.quiesced = true;
            self.queues.clear();
        } else {
            println!("virtio: device {:04x}:{:04x} did not reset", self.pci.vendor, self.pci.device);
            self.quiesced = false;
            for queue in self.queues.drain(..).flatten() {
                queue.leak();
            }
        }
        done
    }

    /// Mark the device as failed (driver gave up on it).
    pub fn fail(&self) {
        self.add_status(STATUS_FAILED);
    }

    /// True if the device has reported an unrecoverable error.
    pub fn needs_reset(&self) -> bool {
        self.status() & STATUS_NEEDS_RESET != 0
    }

    fn device_features(&self) -> u64 {
        self.common.write32(COMMON_DEVICE_FEATURE_SELECT, 0);
        let low = self.common.read32(COMMON_DEVICE_FEATURE) as u64;
        self.common.write32(COMMON_DEVICE_FEATURE_SELECT, 1);
        let high = self.common.read32(COMMON_DEVICE_FEATURE) as u64;
        high << 32 | low
    }

    /// Run the first half of the initialisation handshake: acknowledge the
    /// device and negotiate features.
    ///
    /// `supported` are the feature bits the driver implements (besides
    /// `F_VERSION_1`, which is always requested); the result is the subset the
    /// device offers too, now in force.  `required` bits must be offered or
    /// the call fails with `ENODEV`.  Anything the driver does not list is
    /// never enabled.
    pub fn negotiate(&mut self, supported: u64, required: u64) -> Result<u64, Errno> {
        self.add_status(STATUS_ACKNOWLEDGE);
        self.add_status(STATUS_DRIVER);
        let offered = self.device_features();
        let required = required | F_VERSION_1;
        if offered & required != required {
            self.fail();
            return Err(ENODEV);
        }
        // ACCESS_PLATFORM ("use the platform's DMA rules", i.e. go through an
        // IOMMU if there is one) is always acceptable: we only ever hand out
        // addresses of DMA buffers, which are mapped 1:1 for the device.
        let accepted = offered & (supported | required | F_ACCESS_PLATFORM);
        self.common.write32(COMMON_DRIVER_FEATURE_SELECT, 0);
        self.common.write32(COMMON_DRIVER_FEATURE, accepted as u32);
        self.common.write32(COMMON_DRIVER_FEATURE_SELECT, 1);
        self.common.write32(COMMON_DRIVER_FEATURE, (accepted >> 32) as u32);
        self.add_status(STATUS_FEATURES_OK);
        // The device clears FEATURES_OK if it cannot work with this subset.
        if self.status() & STATUS_FEATURES_OK == 0 {
            self.fail();
            return Err(ENODEV);
        }
        // No MSI-X vector for configuration changes either.
        self.common.write16(COMMON_MSIX_CONFIG, MSIX_NO_VECTOR);
        self.features = accepted;
        Ok(accepted)
    }

    /// The negotiated feature bits.
    pub fn features(&self) -> u64 {
        self.features
    }

    /// Number of queues the device implements.
    pub fn num_queues(&self) -> u16 {
        self.common.read16(COMMON_NUM_QUEUES)
    }

    /// Create and enable queue `index` with up to `max_size` descriptors
    /// (the device's own maximum and [`MAX_QUEUE_SIZE`] also limit it).
    /// Must be called between `negotiate` and `driver_ok`.  Returns the
    /// queue size chosen.
    pub fn setup_queue(&mut self, index: u16, max_size: u16) -> Result<u16, Errno> {
        if index >= self.num_queues() {
            return Err(ENODEV);
        }
        if self.queues.get(index as usize).is_some_and(|q| q.is_some()) {
            return Err(EEXIST);
        }
        self.common.write16(COMMON_QUEUE_SELECT, index);
        let device_max = self.common.read16(COMMON_QUEUE_SIZE);
        // 0 means the queue does not exist.  Sizes are powers of two.
        let limit = device_max.min(max_size).min(MAX_QUEUE_SIZE);
        if limit == 0 {
            return Err(ENODEV);
        }
        let size = 1u16 << (15 - limit.leading_zeros());
        // Each queue has its own notification address inside the notify block.
        let notify_off = self.common.read16(COMMON_QUEUE_NOTIFY_OFF) as u64;
        let notify_offset = notify_off * self.notify_multiplier as u64;
        if !self.notify.covers(notify_offset, 2) {
            return Err(EIO);
        }
        let queue = Virtqueue::new(index, size, self.notify, notify_offset)?;
        self.common.write16(COMMON_QUEUE_SIZE, size);
        self.common.write16(COMMON_QUEUE_MSIX_VECTOR, MSIX_NO_VECTOR);
        self.common.write64(COMMON_QUEUE_DESC, queue.desc.phys());
        self.common.write64(COMMON_QUEUE_DRIVER, queue.avail.phys());
        self.common.write64(COMMON_QUEUE_DEVICE, queue.used.phys());
        self.common.write16(COMMON_QUEUE_ENABLE, 1);
        // From here on the device may use the queue memory.
        self.quiesced = false;
        if self.queues.len() <= index as usize {
            self.queues.resize_with(index as usize + 1, || None);
        }
        self.queues[index as usize] = Some(queue);
        Ok(size)
    }

    /// Route the used-ring interrupts of the given queues to MSI-X vectors (`handler(ctx)` runs in
    /// interrupt context).  Call after `setup_queue` and before `driver_ok`.  `false` leaves
    /// everything polled (no MSI-X, `pci.nomsi`, or the device refused the vector assignment).
    pub fn enable_msix(&mut self, queues: &[(u16, fn(usize), usize)]) -> bool {
        let Ok(mut v) = pci::msi::enable_msix(&self.pci, queues.len() as u16) else { return false };
        for (i, &(q, handler, ctx)) in queues.iter().enumerate() {
            if self.queue(q).is_none() || v.register(i, handler, ctx).is_err() {
                return false;
            }
            self.common.write16(COMMON_QUEUE_SELECT, q);
            self.common.write16(COMMON_QUEUE_MSIX_VECTOR, i as u16);
            // The device answers NO_VECTOR if it could not allocate the vector.
            if self.common.read16(COMMON_QUEUE_MSIX_VECTOR) != i as u16 {
                self.common.write16(COMMON_QUEUE_MSIX_VECTOR, MSIX_NO_VECTOR);
                return false;
            }
        }
        for &(q, _, _) in queues {
            if let Some(queue) = self.queue(q) {
                queue.avail.write16(0, 0); // allow interrupts
            }
        }
        v.start();
        self.msix_queues = queues.iter().map(|q| q.0).collect();
        self.msi = Some(v);
        true
    }

    /// Interrupts received on MSI-X vector `i`.
    pub fn msi_received(&self, i: usize) -> u64 {
        self.msi.as_ref().map_or(0, |v| v.received(i))
    }

    /// Finish initialisation: the device goes live.
    pub fn driver_ok(&mut self) {
        self.add_status(STATUS_DRIVER_OK);
    }

    /// Queue `index`, if it was set up.
    pub fn queue(&mut self, index: u16) -> Option<&mut Virtqueue> {
        self.queues.get_mut(index as usize)?.as_mut()
    }

    /// Read and acknowledge the interrupt status (bit 0: used ring updated,
    /// bit 1: configuration changed).  Useful to detect configuration changes
    /// while polling.
    pub fn isr_status(&self) -> u8 {
        self.isr.map(|isr| isr.read8(0)).unwrap_or(0)
    }

    /// Size of the device-specific configuration structure (0 if none).
    pub fn config_len(&self) -> u64 {
        self.device_cfg.map(|c| c.len()).unwrap_or(0)
    }

    fn config(&self, offset: u64, size: u64) -> Result<Mmio, Errno> {
        self.device_cfg.filter(|c| c.covers(offset, size)).ok_or(EINVAL)
    }

    /// Read from the device-specific configuration structure.  `EINVAL` if
    /// the device has no such structure or `offset` lies outside it.
    pub fn config_read8(&self, offset: u64) -> Result<u8, Errno> {
        Ok(self.config(offset, 1)?.read8(offset))
    }

    pub fn config_read16(&self, offset: u64) -> Result<u16, Errno> {
        Ok(self.config(offset, 2)?.read16(offset))
    }

    pub fn config_read32(&self, offset: u64) -> Result<u32, Errno> {
        Ok(self.config(offset, 4)?.read32(offset))
    }

    /// A 64-bit field is read in two halves; the generation counter tells
    /// whether the device changed the configuration in between.
    pub fn config_read64(&self, offset: u64) -> Result<u64, Errno> {
        let cfg = self.config(offset, 8)?;
        let mut value = 0;
        for _ in 0..16 {
            let before = self.common.read8(COMMON_CONFIG_GENERATION);
            value = (cfg.read32(offset + 4) as u64) << 32 | cfg.read32(offset) as u64;
            if self.common.read8(COMMON_CONFIG_GENERATION) == before {
                break;
            }
        }
        Ok(value)
    }

    /// Write to the device-specific configuration structure.
    pub fn config_write8(&self, offset: u64, value: u8) -> Result<(), Errno> {
        self.config(offset, 1)?.write8(offset, value);
        Ok(())
    }

    pub fn config_write32(&self, offset: u64, value: u32) -> Result<(), Errno> {
        self.config(offset, 4)?.write32(offset, value);
        Ok(())
    }
}

impl Drop for VirtioDevice {
    fn drop(&mut self) {
        // Stop the device before its queue memory goes back to the allocator
        // (`reset` frees the queues, or leaks them if the device is stuck).
        if !self.quiesced || !self.queues.is_empty() {
            self.reset();
        }
    }
}
