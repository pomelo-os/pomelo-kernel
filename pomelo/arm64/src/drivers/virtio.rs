// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! virtio over MMIO (legacy v1 and modern v2 transports) and the block device.  Requests are synchronous:
//! the CPU that submits one polls the used ring, so no interrupt is needed yet (SPIs are not routed).
//! DMA is by physical address; QEMU is cache coherent.  On real hardware this needs cache maintenance.
//! The transport scan is `probe_mmio`, which the network driver of the next stage reuses.

use super::BlockDev;
use crate::errno::*;
use crate::mm::{paging, phys};
use crate::sync::Spinlock;
use alloc::string::String;
use alloc::sync::Arc;
use core::sync::atomic::{Ordering, fence};

pub const MMIO_BASE: u64 = 0x0a00_0000;
pub const MMIO_STRIDE: u64 = 0x200;
pub const MMIO_COUNT: u64 = 32;

const MAGIC: u32 = 0x7472_6976;
const REG_MAGIC: u64 = 0x000;
const REG_VERSION: u64 = 0x004;
const REG_DEVICE_ID: u64 = 0x008;
const REG_DEV_FEATURES: u64 = 0x010;
const REG_DEV_FEATURES_SEL: u64 = 0x014;
const REG_DRV_FEATURES: u64 = 0x020;
const REG_DRV_FEATURES_SEL: u64 = 0x024;
const REG_GUEST_PAGE_SIZE: u64 = 0x028;
const REG_QUEUE_SEL: u64 = 0x030;
const REG_QUEUE_NUM_MAX: u64 = 0x034;
const REG_QUEUE_NUM: u64 = 0x038;
const REG_QUEUE_ALIGN: u64 = 0x03c;
const REG_QUEUE_PFN: u64 = 0x040;
const REG_QUEUE_READY: u64 = 0x044;
const REG_QUEUE_NOTIFY: u64 = 0x050;
const REG_STATUS: u64 = 0x070;
const REG_QUEUE_DESC_LOW: u64 = 0x080;
const REG_QUEUE_DRIVER_LOW: u64 = 0x090;
const REG_QUEUE_DEVICE_LOW: u64 = 0x0a0;
const REG_CONFIG: u64 = 0x100;

const ST_ACK: u32 = 1;
const ST_DRIVER: u32 = 2;
const ST_DRIVER_OK: u32 = 4;
const ST_FEATURES_OK: u32 = 8;
pub const DEV_BLOCK: u32 = 2;
pub const DEV_NET: u32 = 1;

pub struct Transport {
    pub base: u64,
    pub version: u32,
    pub device_id: u32,
    /// Index n of the transport: SPI 16 + n on QEMU virt (interrupt ID 48 + n).
    pub index: u32,
}

impl Transport {
    pub fn rd(&self, reg: u64) -> u32 {
        unsafe { core::ptr::read_volatile((self.base + reg) as *const u32) }
    }
    pub fn wr(&self, reg: u64, v: u32) {
        unsafe { core::ptr::write_volatile((self.base + reg) as *mut u32, v) }
    }
    pub fn config_u64(&self, off: u64) -> u64 {
        self.rd(REG_CONFIG + off) as u64 | (self.rd(REG_CONFIG + off + 4) as u64) << 32
    }
}

/// All virtio transports with a device behind them.
pub fn probe_mmio() -> alloc::vec::Vec<Transport> {
    let mut v = alloc::vec::Vec::new();
    // Every driver scans; the scan is logged once (one line per device: slot, device id, transport version).
    static SCANNED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
    let first = !SCANNED.swap(true, Ordering::Relaxed);
    let Ok(va) = paging::ioremap(MMIO_BASE, MMIO_STRIDE * MMIO_COUNT) else { return v };
    for i in 0..MMIO_COUNT {
        let t = Transport { base: va + i * MMIO_STRIDE, version: 0, device_id: 0, index: i as u32 };
        if t.rd(REG_MAGIC) != MAGIC {
            continue;
        }
        let (version, device_id) = (t.rd(REG_VERSION), t.rd(REG_DEVICE_ID));
        if device_id != 0 && (version == 1 || version == 2) {
            if first {
                crate::println!("virtio-mmio: slot {} (irq {}) device id {} ({}) version {}", i, 48 + i, device_id, dev_name(device_id), version);
            }
            v.push(Transport { version, device_id, ..t });
        } else if device_id != 0 && first {
            crate::println!("virtio-mmio: slot {} device id {} has unsupported version {} (ignored)", i, device_id, version);
        }
    }
    v
}

fn dev_name(id: u32) -> &'static str {
    match id {
        1 => "net",
        2 => "blk",
        3 => "console",
        4 => "rng",
        5 => "balloon",
        9 => "9p",
        16 => "gpu",
        18 => "input",
        19 => "vsock",
        25 => "snd",
        _ => "other",
    }
}

const QSIZE: usize = 128;

#[repr(C)]
#[derive(Clone, Copy)]
struct Desc {
    addr: u64,
    len: u32,
    flags: u16,
    next: u16,
}

struct Queue {
    mem: u64, // virtual address of the 2-page queue memory
    pa: u64,
    avail_idx: u16,
    last_used: u16,
}

const DESC_NEXT: u16 = 1;
const DESC_WRITE: u16 = 2;

struct BlkInner {
    q: Queue,
    /// One page: request header at 0, status byte at 64.
    req: u64,
    req_pa: u64,
}

pub struct VirtioBlk {
    t: Transport,
    inner: Spinlock<BlkInner>,
    sectors: u64,
}

impl VirtioBlk {
    fn new(t: Transport) -> Result<Arc<VirtioBlk>, Errno> {
        // Reset, acknowledge, driver.
        t.wr(REG_STATUS, 0);
        t.wr(REG_STATUS, ST_ACK);
        t.wr(REG_STATUS, ST_ACK | ST_DRIVER);
        // Features: none of the optional ones (modern transports need VIRTIO_F_VERSION_1).
        if t.version == 2 {
            t.wr(REG_DEV_FEATURES_SEL, 1);
            let hi = t.rd(REG_DEV_FEATURES);
            if hi & 1 == 0 {
                return Err(ENODEV);
            }
            t.wr(REG_DRV_FEATURES_SEL, 0);
            t.wr(REG_DRV_FEATURES, 0);
            t.wr(REG_DRV_FEATURES_SEL, 1);
            t.wr(REG_DRV_FEATURES, 1);
            t.wr(REG_STATUS, ST_ACK | ST_DRIVER | ST_FEATURES_OK);
            if t.rd(REG_STATUS) & ST_FEATURES_OK == 0 {
                return Err(ENODEV);
            }
        } else {
            t.wr(REG_DRV_FEATURES_SEL, 0);
            t.wr(REG_DRV_FEATURES, 0);
            t.wr(REG_GUEST_PAGE_SIZE, 4096);
        }
        t.wr(REG_QUEUE_SEL, 0);
        if (t.rd(REG_QUEUE_NUM_MAX) as usize) < QSIZE {
            return Err(ENODEV);
        }
        t.wr(REG_QUEUE_NUM, QSIZE as u32);
        let pa = phys::alloc_contiguous(2).ok_or(ENOMEM)?;
        let mem = paging::phys_to_virt(pa);
        if t.version == 1 {
            t.wr(REG_QUEUE_ALIGN, 4096);
            t.wr(REG_QUEUE_PFN, (pa / 4096) as u32);
        } else {
            let (desc, avail, used) = (pa, pa + 2048, pa + 4096);
            t.wr(REG_QUEUE_DESC_LOW, desc as u32);
            t.wr(REG_QUEUE_DESC_LOW + 4, (desc >> 32) as u32);
            t.wr(REG_QUEUE_DRIVER_LOW, avail as u32);
            t.wr(REG_QUEUE_DRIVER_LOW + 4, (avail >> 32) as u32);
            t.wr(REG_QUEUE_DEVICE_LOW, used as u32);
            t.wr(REG_QUEUE_DEVICE_LOW + 4, (used >> 32) as u32);
            t.wr(REG_QUEUE_READY, 1);
        }
        let status = t.rd(REG_STATUS);
        t.wr(REG_STATUS, status | ST_DRIVER_OK);
        let req_pa = phys::alloc_frame().ok_or(ENOMEM)?;
        let sectors = t.config_u64(0);
        Ok(Arc::new(VirtioBlk {
            t,
            inner: Spinlock::new(BlkInner { q: Queue { mem, pa, avail_idx: 0, last_used: 0 }, req: paging::phys_to_virt(req_pa), req_pa }),
            sectors,
        }))
    }

    fn io(&self, write: bool, sector: u64, segs: &[(u64, usize)]) -> Result<(), Errno> {
        if segs.is_empty() {
            return Ok(());
        }
        if segs.len() > QSIZE - 2 || segs.iter().any(|s| s.1 % 512 != 0 || s.1 == 0) {
            return Err(EINVAL);
        }
        let bytes: usize = segs.iter().map(|s| s.1).sum();
        if sector + (bytes / 512) as u64 > self.sectors {
            return Err(EIO);
        }
        let t_io = crate::timer::now();
        let mut g = self.inner.lock();
        let b = &mut *g;
        // Header: type (0 = read, 1 = write), reserved, sector.
        unsafe {
            core::ptr::write_volatile(b.req as *mut u32, write as u32);
            core::ptr::write_volatile((b.req + 4) as *mut u32, 0);
            core::ptr::write_volatile((b.req + 8) as *mut u64, sector);
            core::ptr::write_volatile((b.req + 64) as *mut u8, 0xff);
        }
        let descs = b.q.mem as *mut Desc;
        let n = segs.len();
        unsafe {
            *descs = Desc { addr: b.req_pa, len: 16, flags: DESC_NEXT, next: 1 };
            for (i, &(pa, len)) in segs.iter().enumerate() {
                *descs.add(1 + i) = Desc { addr: pa, len: len as u32, flags: DESC_NEXT | if write { 0 } else { DESC_WRITE }, next: (2 + i) as u16 };
            }
            *descs.add(1 + n) = Desc { addr: b.req_pa + 64, len: 1, flags: DESC_WRITE, next: 0 };
        }
        // Avail ring: flags u16, idx u16, ring[QSIZE].
        let avail = b.q.mem + 2048;
        unsafe {
            core::ptr::write_volatile((avail + 4 + (b.q.avail_idx as u64 % QSIZE as u64) * 2) as *mut u16, 0);
        }
        fence(Ordering::SeqCst);
        b.q.avail_idx = b.q.avail_idx.wrapping_add(1);
        unsafe { core::ptr::write_volatile((avail + 2) as *mut u16, b.q.avail_idx) };
        fence(Ordering::SeqCst);
        unsafe { core::arch::asm!("dsb sy", options(nostack)) };
        self.t.wr(REG_QUEUE_NOTIFY, 0);
        let used = b.q.mem + 4096;
        let deadline = crate::timer::now() + crate::timer::frequency() * 30;
        loop {
            let idx = unsafe { core::ptr::read_volatile((used + 2) as *const u16) };
            if idx != b.q.last_used {
                break;
            }
            if crate::timer::now() > deadline {
                return Err(EIO);
            }
            core::hint::spin_loop();
        }
        fence(Ordering::SeqCst);
        b.q.last_used = b.q.last_used.wrapping_add(1);
        let status = unsafe { core::ptr::read_volatile((b.req + 64) as *const u8) };
        let _ = b.q.pa;
        // accounting for diagnosis (printed every 256 requests): requests, writes, time spent spinning for the host
        {
            use core::sync::atomic::AtomicU64;
            static N: AtomicU64 = AtomicU64::new(0);
            static W: AtomicU64 = AtomicU64::new(0);
            static T: AtomicU64 = AtomicU64::new(0);
            static MAX: AtomicU64 = AtomicU64::new(0);
            let dt = crate::timer::now() - t_io;
            T.fetch_add(dt, Ordering::Relaxed);
            if dt > MAX.load(Ordering::Relaxed) { MAX.store(dt, Ordering::Relaxed); }
            if write { W.fetch_add(1, Ordering::Relaxed); }
            let n = N.fetch_add(1, Ordering::Relaxed) + 1;
            if dt > crate::timer::frequency() / 20 {   // a single request that kept the CPU spinning for more than 50 ms
                let f = crate::timer::frequency() / 1000_000;
                crate::println!("virtio-blk: slow request: {} requests so far ({} writes), spin {} us total, longest {} us", n, W.load(Ordering::Relaxed), T.load(Ordering::Relaxed) / f.max(1), MAX.load(Ordering::Relaxed) / f.max(1));
            }
        }
        if status == 0 { Ok(()) } else { Err(EIO) }
    }
}

impl BlockDev for VirtioBlk {
    fn capacity_sectors(&self) -> u64 {
        self.sectors
    }
    fn read(&self, sector: u64, segs: &[(u64, usize)]) -> Result<(), Errno> {
        // Chunks of at most 64 segments per request.
        let mut sec = sector;
        for c in segs.chunks(64) {
            self.io(false, sec, c)?;
            sec += c.iter().map(|s| s.1 as u64 / 512).sum::<u64>();
        }
        Ok(())
    }
    fn write(&self, sector: u64, segs: &[(u64, usize)]) -> Result<(), Errno> {
        let mut sec = sector;
        for c in segs.chunks(64) {
            self.io(true, sec, c)?;
            sec += c.iter().map(|s| s.1 as u64 / 512).sum::<u64>();
        }
        Ok(())
    }
}

/// Bring up every virtio block device; they become `/dev/vda`, `/dev/vdb`, ...  Returns how many.
pub fn probe_block() -> usize {
    let mut n = 0;
    for t in probe_mmio() {
        if t.device_id != DEV_BLOCK {
            continue;
        }
        let ver = t.version;
        match VirtioBlk::new(t) {
            Ok(d) => {
                let name = alloc::format!("vd{}", (b'a' + n as u8) as char);
                crate::println!("virtio-blk: {} v{} {} MiB", name, ver, d.sectors / 2048);
                super::register_disk(String::from(name), d);
                n += 1;
            }
            Err(e) => crate::println!("virtio-blk: init failed: errno {}", e.0),
        }
    }
    n
}

// ---------------------------------------------------------------------------------------------------------------
// Generic pieces for the display and input devices (the block driver above keeps its own copy of this).
// ---------------------------------------------------------------------------------------------------------------

/// Reset the device, negotiate `want` (feature bits 0..31 only; VIRTIO_F_VERSION_1 is added on modern transports) and
/// return the accepted low feature bits.  Call `driver_ok` after the queues are set up.
pub fn init_device(t: &Transport, want: u32) -> Result<u32, Errno> {
    t.wr(REG_STATUS, 0);
    t.wr(REG_STATUS, ST_ACK);
    t.wr(REG_STATUS, ST_ACK | ST_DRIVER);
    t.wr(REG_DEV_FEATURES_SEL, 0);
    let lo = t.rd(REG_DEV_FEATURES) & want;
    t.wr(REG_DRV_FEATURES_SEL, 0);
    t.wr(REG_DRV_FEATURES, lo);
    if t.version == 2 {
        t.wr(REG_DEV_FEATURES_SEL, 1);
        if t.rd(REG_DEV_FEATURES) & 1 == 0 {
            return Err(ENODEV);
        }
        t.wr(REG_DRV_FEATURES_SEL, 1);
        t.wr(REG_DRV_FEATURES, 1);
        t.wr(REG_STATUS, ST_ACK | ST_DRIVER | ST_FEATURES_OK);
        if t.rd(REG_STATUS) & ST_FEATURES_OK == 0 {
            return Err(ENODEV);
        }
    } else {
        t.wr(REG_GUEST_PAGE_SIZE, 4096);
    }
    Ok(lo)
}

pub fn driver_ok(t: &Transport) {
    let s = t.rd(REG_STATUS);
    t.wr(REG_STATUS, s | ST_DRIVER_OK);
}

/// Byte access to the device-specific configuration space (legacy and modern alike).
pub fn cfg_rd8(t: &Transport, off: u64) -> u8 {
    unsafe { core::ptr::read_volatile((t.base + REG_CONFIG + off) as *const u8) }
}
pub fn cfg_wr8(t: &Transport, off: u64, v: u8) {
    unsafe { core::ptr::write_volatile((t.base + REG_CONFIG + off) as *mut u8, v) }
}

/// A split virtqueue of up to 128 descriptors in two contiguous pages (same layout for legacy and modern).
pub struct VQueue {
    pub idx: u32,
    mem: u64,
    pub size: u16,
    avail_idx: u16,
    last_used: u16,
}

impl VQueue {
    pub fn new(t: &Transport, idx: u32, size: usize) -> Result<VQueue, Errno> {
        if size > QSIZE || !size.is_power_of_two() {
            return Err(EINVAL);
        }
        t.wr(REG_QUEUE_SEL, idx);
        if (t.rd(REG_QUEUE_NUM_MAX) as usize) < size {
            return Err(ENODEV);
        }
        t.wr(REG_QUEUE_NUM, size as u32);
        let pa = phys::alloc_contiguous(2).ok_or(ENOMEM)?;
        let mem = paging::phys_to_virt(pa);
        if t.version == 1 {
            t.wr(REG_QUEUE_ALIGN, 4096);
            t.wr(REG_QUEUE_PFN, (pa / 4096) as u32);
        } else {
            let (desc, avail, used) = (pa, pa + 16 * size as u64, pa + 4096);
            t.wr(REG_QUEUE_DESC_LOW, desc as u32);
            t.wr(REG_QUEUE_DESC_LOW + 4, (desc >> 32) as u32);
            t.wr(REG_QUEUE_DRIVER_LOW, avail as u32);
            t.wr(REG_QUEUE_DRIVER_LOW + 4, (avail >> 32) as u32);
            t.wr(REG_QUEUE_DEVICE_LOW, used as u32);
            t.wr(REG_QUEUE_DEVICE_LOW + 4, (used >> 32) as u32);
            t.wr(REG_QUEUE_READY, 1);
        }
        Ok(VQueue { idx, mem, size: size as u16, avail_idx: 0, last_used: 0 })
    }

    /// Fill descriptor `i`.  `write`: the device writes into the buffer.  `next`: chain to that descriptor.
    pub fn set_desc(&mut self, i: u16, pa: u64, len: u32, write: bool, next: Option<u16>) {
        let flags = (if write { DESC_WRITE } else { 0 }) | if next.is_some() { DESC_NEXT } else { 0 };
        unsafe { *(self.mem as *mut Desc).add(i as usize) = Desc { addr: pa, len, flags, next: next.unwrap_or(0) } };
    }

    /// Make the chain starting at descriptor `head` available and tell the device.
    pub fn submit(&mut self, t: &Transport, head: u16) {
        let avail = self.mem + 16 * self.size as u64;
        unsafe { core::ptr::write_volatile((avail + 4 + (self.avail_idx as u64 % self.size as u64) * 2) as *mut u16, head) };
        fence(Ordering::SeqCst);
        self.avail_idx = self.avail_idx.wrapping_add(1);
        unsafe { core::ptr::write_volatile((avail + 2) as *mut u16, self.avail_idx) };
        fence(Ordering::SeqCst);
        unsafe { core::arch::asm!("dsb sy", options(nostack)) };
        t.wr(REG_QUEUE_NOTIFY, self.idx);
    }

    /// Queue chain `head` without notifying the device (several chains, then one `kick`).
    pub fn push(&mut self, head: u16) {
        let avail = self.mem + 16 * self.size as u64;
        unsafe { core::ptr::write_volatile((avail + 4 + (self.avail_idx as u64 % self.size as u64) * 2) as *mut u16, head) };
        fence(Ordering::SeqCst);
        self.avail_idx = self.avail_idx.wrapping_add(1);
        unsafe { core::ptr::write_volatile((avail + 2) as *mut u16, self.avail_idx) };
    }

    pub fn kick(&mut self, t: &Transport) {
        fence(Ordering::SeqCst);
        unsafe { core::arch::asm!("dsb sy", options(nostack)) };
        t.wr(REG_QUEUE_NOTIFY, self.idx);
    }

    /// Spin until `n` more chains completed (about 5 s limit).
    pub fn wait_n(&mut self, n: usize) -> Result<(), Errno> {
        let deadline = crate::timer::now() + crate::timer::frequency() * 5;
        let mut left = n;
        while left > 0 {
            if self.pop_used().is_some() {
                left -= 1;
                continue;
            }
            if crate::timer::now() > deadline {
                return Err(EIO);
            }
            core::hint::spin_loop();
        }
        Ok(())
    }

    /// The next completed chain: (head descriptor, bytes written by the device).
    pub fn pop_used(&mut self) -> Option<(u16, u32)> {
        let used = self.mem + 4096;
        let idx = unsafe { core::ptr::read_volatile((used + 2) as *const u16) };
        if idx == self.last_used {
            return None;
        }
        fence(Ordering::SeqCst);
        let e = used + 4 + (self.last_used as u64 % self.size as u64) * 8;
        let (id, len) = unsafe { (core::ptr::read_volatile(e as *const u32), core::ptr::read_volatile((e + 4) as *const u32)) };
        self.last_used = self.last_used.wrapping_add(1);
        Some((id as u16, len))
    }

    /// Submit descriptor chain `head` and spin until the device completes one (about 5 s limit).
    pub fn submit_wait(&mut self, t: &Transport, head: u16) -> Result<u32, Errno> {
        self.submit(t, head);
        let deadline = crate::timer::now() + crate::timer::frequency() * 5;
        loop {
            if let Some((_, len)) = self.pop_used() {
                return Ok(len);
            }
            if crate::timer::now() > deadline {
                return Err(EIO);
            }
            core::hint::spin_loop();
        }
    }
}
