// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! virtio-blk: a block device (virtio 1.x section 5.2).
//!
//! Synchronous and polled: one request is in flight at a time, the caller
//! spins until the device completes it.  Requests are bounced through a DMA
//! buffer owned by the driver, because the callers' buffers (kernel heap,
//! page-cache frames) are not guaranteed to be physically contiguous.
//!
//! Every virtio-blk function on the bus is started; the disks are named
//! `virtio-blk0`, `virtio-blk1`, ... in PCI order.  Writes exist for the
//! software RAID layer (the file systems are still read-only).

use super::EIO;
use super::virtio::{self, Buf, Dma, VirtioDevice};
use crate::errno::*;
use crate::mm::paging::PAGE_SIZE;
use crate::sync::Spinlock;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

pub use super::block::SECTOR_SIZE;

/// Feature bit: the device is read-only.
const F_RO: u64 = 1 << 5;
/// Feature bit: the device has a volatile write cache and a flush request.  Without it QEMU (and real
/// devices) must treat the disk as write-through and make every single write durable before completing it
/// (an `fdatasync` per request on the host: ~1 MB/s, and seconds when the host journal is busy).
const F_FLUSH: u64 = 1 << 9;

const REQ_IN: u32 = 0; // read
const REQ_OUT: u32 = 1; // write
const REQ_FLUSH: u32 = 4; // make completed writes durable
const STATUS_OK: u8 = 0;
const STATUS_IOERR: u8 = 1;
const STATUS_UNSUPP: u8 = 2;
/// Written to the status byte before a request; the device must overwrite it.
const STATUS_UNSET: u8 = 0xff;

/// Sectors per request (1 MiB): bounds the bounce buffer.  Large requests
/// matter: every request has a fixed cost (queue notification, completion).
const MAX_SECTORS: u64 = 2048;
/// Bounce buffer layout: the request header and the status byte share the
/// first page, the data follows from the second page on.
const HEADER_OFFSET: usize = 0;
const HEADER_LEN: u32 = 16;
const STATUS_OFFSET: usize = 64;
const DATA_OFFSET: usize = PAGE_SIZE as usize;
const BOUNCE_PAGES: usize = 1 + (MAX_SECTORS as usize * SECTOR_SIZE) / PAGE_SIZE as usize;

/// Queue 0 is the only request queue of a single-queue device.
const REQUEST_QUEUE: u16 = 0;
/// Requests of one large transfer that are in flight at the same time.  The
/// device (QEMU, a real disk) works on them in parallel with us submitting
/// the next ones, instead of idling while we wait for each in turn.
const WINDOW: usize = 8;
/// Bytes per slot in `Inner::slots`: header at 0, status byte at STATUS_IN_SLOT.
const SLOT: usize = 64;
const STATUS_IN_SLOT: usize = 32;
/// A healthy device answers in well under a millisecond; this only has to
/// be longer than the worst hiccup of a loaded host.
const REQUEST_TIMEOUT_MS: u64 = 10_000;
/// Failed requests reported on the console before going quiet.
const MAX_LOGGED_ERRORS: u64 = 16;

/// A write the device is working on.  It owns the buffer (and so the memory
/// the device reads) until the request completes.
struct Flight {
    token: u16,
    slot: usize,
    bytes: usize,
    _bufs: Vec<Vec<u8>>,
}

struct Inner {
    dev: VirtioDevice,
    flying: Vec<Flight>,
    /// First error of a write that completed unnoticed; reported by the next call.
    deferred: Option<Errno>,
    bounce: Dma,
    /// Request headers and status bytes for requests that run concurrently:
    /// slot `i` is at byte `i * SLOT`.
    slots: Dma,
    /// Set after a time-out or protocol error until the device is restarted (and for good if that fails).
    dead: bool,
    pci: super::pci::Device,
    /// `F_FLUSH` was negotiated: completed writes may sit in the device's cache until a flush request.
    has_flush: bool,
    /// Writes completed since the last flush request.
    dirty: bool,
    /// Restarts since the last request that completed; a device that never answers is given up on.
    restarts: u8,
    requests: u64,
    /// Failed requests so far (also limits the log output).
    errors: u64,
}

impl Inner {
    /// Take the device out of service.  The reset makes sure it no longer
    /// writes to the bounce buffer; if even that fails the buffer is leaked.
    fn kill(&mut self) -> bool {
        self.dead = true;
        let ok = self.dev.reset();
        if ok {
            // Quiesced: the buffers of the requests in flight are ours again.
            self.flying.clear();
        } else {
            // The device may still be reading these.
            for f in core::mem::take(&mut self.flying) {
                core::mem::forget(f);
            }
            core::mem::replace(&mut self.bounce, Dma::empty()).leak();
            core::mem::replace(&mut self.slots, Dma::empty()).leak();
        }
        ok
    }

    /// After a time-out or protocol error: reset the device and bring it up again, so that a healthy disk that
    /// was merely slow is not lost.  The request that failed still reports `EIO` (its data may not be on the
    /// disk).  Gives up (the disk stays dead) if the reset fails or the device keeps not answering.
    fn recover(&mut self) {
        if !self.kill() || self.restarts >= 4 {
            return;
        }
        self.restarts += 1;
        let up = (|| -> Result<VirtioDevice, Errno> {
            let mut dev = VirtioDevice::probe(self.pci)?;
            dev.negotiate(F_RO | F_FLUSH, 0)?;
            dev.setup_queue(REQUEST_QUEUE, 64)?;
            dev.driver_ok();
            Ok(dev)
        })();
        match up {
            Ok(dev) => {
                self.dev = dev;
                self.dead = false;
                self.deferred = None;
                println!("virtio-blk: device restarted");
            }
            Err(e) => println!("virtio-blk: cannot restart the device (errno {})", e.0),
        }
    }

    /// Wait for one write started by `submit_async` to complete.
    fn reap_one(&mut self) -> Result<(), Errno> {
        let Some(queue) = self.dev.queue(REQUEST_QUEUE) else { return Err(EIO) };
        match queue.wait_used(REQUEST_TIMEOUT_MS) {
            Ok(used) => {
                let Some(i) = self.flying.iter().position(|f| f.token == used.token) else {
                    println!("virtio-blk: unknown completion, resetting the disk");
                    self.recover();
                    return Err(EIO);
                };
                self.restarts = 0;
                let f = self.flying.swap_remove(i);
                let status = self.slots.read8(f.slot * SLOT + STATUS_IN_SLOT);
                if status != STATUS_OK || (used.len as usize) < 1 {
                    self.errors += 1;
                    if self.errors <= MAX_LOGGED_ERRORS {
                        println!("virtio-blk: write of {} bytes failed (status {})", f.bytes, status);
                    }
                    self.deferred.get_or_insert(EIO);
                }
                Ok(())
            }
            Err(e) => {
                println!("virtio-blk: {}, resetting the disk", if e == ETIMEDOUT { "time-out" } else { "protocol error" });
                self.recover();
                Err(EIO)
            }
        }
    }

    /// Wait for every write in flight; then report the first error any of them had.
    fn drain(&mut self) -> Result<(), Errno> {
        while !self.flying.is_empty() {
            self.reap_one()?;
        }
        match self.deferred.take() {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    /// Start a write of `bufs` (back to back) at `sector` and return; every buffer must be in the direct map and
    /// the total at most `MAX_SECTORS` long.  One request: the buffers are separate descriptors (no copy).
    fn submit_async(&mut self, sector: u64, bufs: Vec<Vec<u8>>) -> Result<(), Errno> {
        if self.dead {
            return Err(EIO);
        }
        while self.flying.len() >= WINDOW {
            self.reap_one()?;
        }
        let slot = (0..WINDOW).find(|i| !self.flying.iter().any(|f| f.slot == *i)).ok_or(EIO)?;
        self.dirty = true;
        self.slots.write32(slot * SLOT, REQ_OUT);
        self.slots.write32(slot * SLOT + 4, 0);
        self.slots.write64(slot * SLOT + 8, sector);
        self.slots.write8(slot * SLOT + STATUS_IN_SLOT, STATUS_UNSET);
        let hdr = self.slots.phys() + (slot * SLOT) as u64;
        let mut chain: Vec<Buf> = Vec::with_capacity(bufs.len() + 2);
        chain.push(Buf::readable(hdr, HEADER_LEN));
        let mut bytes = 0;
        for b in &bufs {
            let data = crate::mm::paging::direct_phys(b.as_ptr() as u64, b.len()).ok_or(EINVAL)?;
            chain.push(Buf::readable(data, b.len() as u32));
            bytes += b.len();
        }
        chain.push(Buf::writable(hdr + STATUS_IN_SLOT as u64, 1));
        // A chain of many descriptors may not fit next to the ones in flight: wait for completions.
        let token = loop {
            let Some(queue) = self.dev.queue(REQUEST_QUEUE) else { return Err(EIO) };
            match queue.submit(&chain) {
                Ok(t) => break t,
                Err(e) if e == EAGAIN && !self.flying.is_empty() => self.reap_one()?,
                Err(e) => return Err(e),
            }
        };
        let Some(queue) = self.dev.queue(REQUEST_QUEUE) else { return Err(EIO) };
        queue.notify();
        self.requests += 1;
        self.flying.push(Flight { token, slot, bytes, _bufs: bufs });
        Ok(())
    }

    /// Run a transfer of `len` bytes (whole sectors) as concurrent requests that
    /// use the caller's memory at physical address `phys` directly.
    fn pipeline(&mut self, kind: u32, first_sector: u64, phys: u64, len: usize) -> Result<(), Errno> {
        if self.dead {
            return Err(EIO);
        }
        self.drain()?;
        let chunk = MAX_SECTORS as usize * SECTOR_SIZE;
        if len <= chunk {
            return self.transfer_at(kind, first_sector, (len / SECTOR_SIZE) as u64, phys);
        }
        let reqs: Vec<(u64, u64, usize)> = (0..len.div_ceil(chunk))
            .map(|n| {
                let at = n * chunk;
                (first_sector + (at / SECTOR_SIZE) as u64, phys + at as u64, chunk.min(len - at))
            })
            .collect();
        self.pipeline_reqs(kind, &reqs)
    }

    /// Run requests `(first sector, physical address, bytes)` (each at most `MAX_SECTORS`, whole sectors, any
    /// places on the disk) as concurrent requests, `WINDOW` at a time.
    fn pipeline_reqs(&mut self, kind: u32, reqs: &[(u64, u64, usize)]) -> Result<(), Errno> {
        if self.dead {
            return Err(EIO);
        }
        self.drain()?;
        let total = reqs.len();
        self.dirty |= kind == REQ_OUT;
        // (token, slot, bytes) of the requests in flight.
        let mut flying: [(u16, usize, usize); WINDOW] = [(0, 0, 0); WINDOW];
        let mut count = 0usize;
        let mut next = 0usize;
        let mut failed: Option<Errno> = None;
        let base = self.slots.phys();
        while next < total || count > 0 {
            // Keep the window full.
            while next < total && count < WINDOW && failed.is_none() {
                let (sector, data, bytes) = reqs[next];
                let slot = (0..WINDOW).find(|i| !flying[..count].iter().any(|f| f.1 == *i)).unwrap_or(0);
                self.slots.write32(slot * SLOT, kind);
                self.slots.write32(slot * SLOT + 4, 0);
                self.slots.write64(slot * SLOT + 8, sector);
                self.slots.write8(slot * SLOT + STATUS_IN_SLOT, STATUS_UNSET);
                let hdr = base + (slot * SLOT) as u64;
                let bufs = [
                    Buf::readable(hdr, HEADER_LEN),
                    if kind == REQ_OUT { Buf::readable(data, bytes as u32) } else { Buf::writable(data, bytes as u32) },
                    Buf::writable(hdr + STATUS_IN_SLOT as u64, 1),
                ];
                let Some(queue) = self.dev.queue(REQUEST_QUEUE) else {
                    failed = Some(EIO);
                    break;
                };
                match queue.submit(&bufs) {
                    Ok(token) => {
                        flying[count] = (token, slot, bytes);
                        count += 1;
                        next += 1;
                        self.requests += 1;
                    }
                    Err(e) => {
                        failed = Some(e);
                        break;
                    }
                }
            }
            if count == 0 {
                break;
            }
            // One completion (the device may finish them in any order).
            let Some(queue) = self.dev.queue(REQUEST_QUEUE) else { return Err(EIO) };
            match queue.wait_used(REQUEST_TIMEOUT_MS) {
                Ok(used) => {
                    let Some(i) = flying[..count].iter().position(|f| f.0 == used.token) else {
                        println!("virtio-blk: unknown completion, resetting the disk");
                        self.recover();
                        return Err(EIO);
                    };
                    self.restarts = 0;
                    let (_, slot, bytes) = flying[i];
                    flying[i] = flying[count - 1];
                    count -= 1;
                    let status = self.slots.read8(slot * SLOT + STATUS_IN_SLOT);
                    let expect = if kind == REQ_OUT { 1 } else { bytes + 1 };
                    if status != STATUS_OK || (used.len as usize) < expect {
                        self.errors += 1;
                        if self.errors <= MAX_LOGGED_ERRORS {
                            println!("virtio-blk: {} of {} bytes failed (status {})", if kind == REQ_OUT { "write" } else { "read" }, bytes, status);
                        }
                        failed.get_or_insert(EIO);
                    }
                }
                Err(e) => {
                    // The device owns the caller's memory until it is reset.
                    println!("virtio-blk: {}, resetting the disk", if e == ETIMEDOUT { "time-out" } else { "protocol error" });
                    self.recover();
                    return Err(EIO);
                }
            }
        }
        match failed {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    /// Every write started so far has completed and is durable: wait for them, then ask the device to write its
    /// cache out if there is one and something was written since the last time.
    fn flush_cache(&mut self) -> Result<(), Errno> {
        self.drain()?;
        if self.has_flush && self.dirty {
            self.transfer_at(REQ_FLUSH, 0, 0, 0)?;
            self.dirty = false;
        }
        Ok(())
    }

    /// Read `count` sectors (at most `MAX_SECTORS`, range already validated)
    /// into the data area of the bounce buffer.
    fn read_into_bounce(&mut self, sector: u64, count: u64) -> Result<(), Errno> {
        self.transfer(REQ_IN, sector, count)
    }

    /// One request: `REQ_IN` fills the data area of the bounce buffer from
    /// the disk, `REQ_OUT` writes the data area to the disk.
    fn transfer(&mut self, kind: u32, sector: u64, count: u64) -> Result<(), Errno> {
        let data = self.bounce.phys() + DATA_OFFSET as u64;
        self.transfer_at(kind, sector, count, data)
    }

    /// One request whose data lives at physical address `data` (`count`
    /// sectors, contiguous): either the bounce buffer's data area or, without
    /// an IOMMU, the caller's own buffer (no copy).
    fn transfer_at(&mut self, kind: u32, sector: u64, count: u64, data: u64) -> Result<(), Errno> {
        if self.dead {
            return Err(EIO);
        }
        self.drain()?; // this path expects to be the only request in flight
        debug_assert!(kind == REQ_FLUSH || (count >= 1 && count <= MAX_SECTORS));
        self.dirty |= kind == REQ_OUT;
        let bytes = count as usize * SECTOR_SIZE;
        // struct virtio_blk_req { le32 type; le32 reserved; le64 sector; }
        self.bounce.write32(HEADER_OFFSET, kind);
        self.bounce.write32(HEADER_OFFSET + 4, 0);
        self.bounce.write64(HEADER_OFFSET + 8, sector);
        self.bounce.write8(STATUS_OFFSET, STATUS_UNSET);
        let base = self.bounce.phys();
        let status_buf = Buf::writable(base + STATUS_OFFSET as u64, 1);
        let header = Buf::readable(base + HEADER_OFFSET as u64, HEADER_LEN);
        let data_buf = if kind == REQ_OUT { Buf::readable(data, bytes as u32) } else { Buf::writable(data, bytes as u32) };
        // A flush request carries no data.
        let (chain, n) = if kind == REQ_FLUSH { ([header, status_buf, status_buf], 2) } else { ([header, data_buf, status_buf], 3) };
        let Some(queue) = self.dev.queue(REQUEST_QUEUE) else { return Err(EIO) };
        self.requests += 1;
        match queue.submit_sync(&chain[..n], REQUEST_TIMEOUT_MS) {
            Ok(written) => {
                self.restarts = 0;
                let status = self.bounce.read8(STATUS_OFFSET);
                // The device writes the data and the status byte of a read,
                // only the status byte of a write.
                let expect = if kind == REQ_OUT { 1 } else { bytes + 1 };
                if status == STATUS_OK && written as usize >= expect {
                    return Ok(());
                }
                // A failed request does not take the device down: the next
                // one (elsewhere on the disk) may well succeed.  A program
                // retrying a bad sector must not flood the console, though.
                self.errors += 1;
                if self.errors > MAX_LOGGED_ERRORS {
                    return Err(EIO);
                }
                println!(
                    "virtio-blk: {} of {} sectors at {} failed ({}, {} bytes returned)",
                    match kind {
                        REQ_OUT => "write",
                        REQ_FLUSH => "flush",
                        _ => "read",
                    },
                    count,
                    sector,
                    match status {
                        STATUS_OK => "short transfer",
                        STATUS_IOERR => "I/O error",
                        STATUS_UNSUPP => "unsupported request",
                        _ => "no status",
                    },
                    written
                );
                Err(EIO)
            }
            Err(e) => {
                println!(
                    "virtio-blk: {} at sector {}, resetting the disk",
                    if e == ETIMEDOUT { "time-out" } else { "protocol error" },
                    sector
                );
                self.recover();
                Err(EIO)
            }
        }
    }
}

impl Drop for Inner {
    fn drop(&mut self) {
        // Quiesce the device before the bounce buffer is freed.
        if !self.dead {
            let _ = self.flush_cache();
            self.kill();
        }
    }
}

/// A virtio block device.
pub struct Disk {
    /// `virtio-blk<N>`, N counting the block devices in PCI order.
    name: String,
    inner: Spinlock<Inner>,
    capacity: u64,
    read_only: bool,
    /// PCI address, to find the disk again on hot-removal.
    bdf: (u8, u8, u8),
}

impl Disk {
    /// Size of the disk in 512-byte sectors.
    pub fn capacity_sectors(&self) -> u64 {
        self.capacity
    }

    /// True if the device refuses writes (`VIRTIO_BLK_F_RO`).
    pub fn read_only(&self) -> bool {
        self.read_only
    }

    /// Number of requests sent to the device so far (for statistics).
    pub fn requests(&self) -> u64 {
        self.inner.lock().requests
    }

    /// Physical address of a caller's buffer the device may use directly:
    /// whole sectors in the direct map, and no IOMMU (with one, the device can
    /// only reach the dedicated DMA buffers, so data is bounced).
    fn direct(offset: u64, ptr: *const u8, len: usize) -> Option<u64> {
        if offset % SECTOR_SIZE as u64 != 0 || len % SECTOR_SIZE != 0 || len == 0 || super::iommu::active() {
            return None;
        }
        crate::mm::paging::direct_phys(ptr as u64, len)
    }

    /// Whole requests straight from / into the caller's memory.  A big transfer
    /// is cut into requests of up to `MAX_SECTORS`; up to `WINDOW` of them are
    /// in flight at once.
    fn transfer_direct(&self, kind: u32, offset: u64, phys: u64, len: usize) -> Result<(), Errno> {
        let mut inner = self.inner.lock();
        inner.pipeline(kind, offset / SECTOR_SIZE as u64, phys, len)
    }

    /// Read `buf.len()` bytes starting at byte `offset`.  Any offset and
    /// length inside the disk is fine; `EINVAL` if the range is not.
    pub fn read(&self, offset: u64, buf: &mut [u8]) -> Result<(), Errno> {
        let end = offset.checked_add(buf.len() as u64).ok_or(EINVAL)?;
        // `capacity` came from the device; it was checked at start-up not to
        // overflow when converted to bytes.
        if end > self.capacity * SECTOR_SIZE as u64 {
            return Err(EINVAL);
        }
        if let Some(phys) = Self::direct(offset, buf.as_ptr(), buf.len()) {
            return self.transfer_direct(REQ_IN, offset, phys, buf.len());
        }
        let mut inner = self.inner.lock();
        let mut done = 0usize;
        while done < buf.len() {
            let at = offset + done as u64;
            let sector = at / SECTOR_SIZE as u64;
            let skip = (at % SECTOR_SIZE as u64) as usize;
            let want = buf.len() - done;
            let count = ((skip + want).div_ceil(SECTOR_SIZE) as u64).min(MAX_SECTORS);
            inner.read_into_bounce(sector, count)?;
            let n = (count as usize * SECTOR_SIZE - skip).min(want);
            inner.bounce.read(DATA_OFFSET + skip, &mut buf[done..done + n]);
            done += n;
        }
        Ok(())
    }

    /// Several reads at once: the requests are in flight together (up to `WINDOW`) instead of one after the other.
    /// Each `(offset, buffer)` is validated like `read`; buffers that cannot be used by the device directly make
    /// the whole call fall back to separate reads.
    pub fn read_many(&self, reqs: &mut [(u64, &mut [u8])]) -> Result<(), Errno> {
        let chunk = MAX_SECTORS as usize * SECTOR_SIZE;
        let mut list: Vec<(u64, u64, usize)> = Vec::with_capacity(reqs.len());
        let mut ok = reqs.len() > 1;
        for (offset, buf) in reqs.iter() {
            let end = offset.checked_add(buf.len() as u64).ok_or(EINVAL)?;
            if end > self.capacity * SECTOR_SIZE as u64 {
                return Err(EINVAL);
            }
            match Self::direct(*offset, buf.as_ptr(), buf.len()) {
                Some(phys) => {
                    let mut at = 0;
                    while at < buf.len() {
                        let n = chunk.min(buf.len() - at);
                        list.push(((offset + at as u64) / SECTOR_SIZE as u64, phys + at as u64, n));
                        at += n;
                    }
                }
                None => ok = false,
            }
        }
        if !ok {
            for (offset, buf) in reqs.iter_mut() {
                self.read(*offset, buf)?;
            }
            return Ok(());
        }
        self.inner.lock().pipeline_reqs(REQ_IN, &list)
    }

    /// Write `buf` at byte `offset`.  Any offset and length inside the disk
    /// is fine: sectors covered only partly are read first and written back
    /// with the new bytes merged in.  `EROFS` on a read-only device.
    pub fn write(&self, offset: u64, buf: &[u8]) -> Result<(), Errno> {
        if self.read_only {
            return Err(EROFS);
        }
        let end = offset.checked_add(buf.len() as u64).ok_or(EINVAL)?;
        if end > self.capacity * SECTOR_SIZE as u64 {
            return Err(EINVAL);
        }
        if let Some(phys) = Self::direct(offset, buf.as_ptr(), buf.len()) {
            return self.transfer_direct(REQ_OUT, offset, phys, buf.len());
        }
        let mut inner = self.inner.lock();
        let mut done = 0usize;
        while done < buf.len() {
            let at = offset + done as u64;
            let sector = at / SECTOR_SIZE as u64;
            let skip = (at % SECTOR_SIZE as u64) as usize;
            let want = buf.len() - done;
            let count = ((skip + want).div_ceil(SECTOR_SIZE) as u64).min(MAX_SECTORS);
            let n = (count as usize * SECTOR_SIZE - skip).min(want);
            // Partial first / last sector: fetch the old contents.  (Reading
            // the whole range keeps this simple; unaligned writes are rare.)
            if skip != 0 || (skip + n) % SECTOR_SIZE != 0 {
                inner.read_into_bounce(sector, count)?;
            }
            inner.bounce.write(DATA_OFFSET + skip, &buf[done..done + n]);
            inner.transfer(REQ_OUT, sector, count)?;
            done += n;
        }
        Ok(())
    }

    /// Start a write without waiting for it (see `BlockDevice::write_async`).
    pub fn write_async(&self, offset: u64, buf: Vec<u8>) -> Result<(), Errno> {
        self.write_async_gather(offset, alloc::vec![buf])
    }

    /// Start one write request made of several buffers (back to back) without waiting for it and without copying.
    pub fn write_async_gather(&self, offset: u64, bufs: Vec<Vec<u8>>) -> Result<(), Errno> {
        let total: usize = bufs.iter().map(|b| b.len()).sum();
        let aligned = offset % SECTOR_SIZE as u64 == 0 && total % SECTOR_SIZE == 0 && total != 0 && bufs.iter().all(|b| !b.is_empty());
        let end = offset.checked_add(total as u64).ok_or(EINVAL)?;
        let direct = aligned && bufs.len() <= 24 && total <= MAX_SECTORS as usize * SECTOR_SIZE && bufs.iter().all(|b| Self::direct(offset, b.as_ptr(), b.len()).is_some());
        if !direct || self.read_only || end > self.capacity * SECTOR_SIZE as u64 {
            let mut at = offset;
            for b in &bufs {
                self.write(at, b)?;
                at += b.len() as u64;
            }
            return Ok(());
        }
        self.inner.lock().submit_async(offset / SECTOR_SIZE as u64, bufs)
    }

    /// Gathered write: the buffers (sector multiples, at a sector-aligned
    /// offset) are copied straight into the bounce buffer, so many small
    /// buffers cost one request and no intermediate copy.
    pub fn write_vectored(&self, offset: u64, bufs: &[&[u8]]) -> Result<(), Errno> {
        let total: usize = bufs.iter().map(|b| b.len()).sum();
        let aligned = offset % SECTOR_SIZE as u64 == 0 && bufs.iter().all(|b| b.len() % SECTOR_SIZE == 0);
        if !aligned || total > MAX_SECTORS as usize * SECTOR_SIZE {
            // Not the simple case: one after the other.
            let mut at = offset;
            for b in bufs {
                self.write(at, b)?;
                at += b.len() as u64;
            }
            return Ok(());
        }
        if self.read_only {
            return Err(EROFS);
        }
        let end = offset.checked_add(total as u64).ok_or(EINVAL)?;
        if end > self.capacity * SECTOR_SIZE as u64 {
            return Err(EINVAL);
        }
        if total == 0 {
            return Ok(());
        }
        let mut inner = self.inner.lock();
        let mut at = 0usize;
        for b in bufs {
            inner.bounce.write(DATA_OFFSET + at, b);
            at += b.len();
        }
        inner.transfer(REQ_OUT, offset / SECTOR_SIZE as u64, (total / SECTOR_SIZE) as u64)
    }

    /// Read whole sectors: `buf.len()` must be a multiple of 512.
    #[allow(dead_code)]
    pub fn read_sectors(&self, sector: u64, buf: &mut [u8]) -> Result<(), Errno> {
        if buf.len() % SECTOR_SIZE != 0 {
            return Err(EINVAL);
        }
        self.read(sector.checked_mul(SECTOR_SIZE as u64).ok_or(EINVAL)?, buf)
    }
}

/// All started disks, in PCI order.
///
/// Reference-counted rather than `&'static` so that `shutdown` can prove the
/// driver's memory is released: every user (e.g. a mounted file system) must
/// drop its handle first.
static NEXT_INDEX: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
static DISKS: Spinlock<Vec<Arc<Disk>>> = Spinlock::new(Vec::new());

/// The first virtio-blk device, if one was found at boot.
#[allow(dead_code)]
pub fn disk() -> Option<Arc<Disk>> {
    DISKS.lock().first().cloned()
}

fn start(pci: super::pci::Device, index: usize) -> Result<Disk, Errno> {
    let mut dev = VirtioDevice::probe(pci)?;
    // Nothing optional is implemented: no multi-queue, no discard, no
    // topology, no event index - so none of it is negotiated.
    let features = dev.negotiate(F_RO | F_FLUSH, 0)?;
    dev.setup_queue(REQUEST_QUEUE, 64)?;
    let capacity = dev.config_read64(0)?;
    // Everything downstream computes byte offsets in u64.
    if capacity > u64::MAX / SECTOR_SIZE as u64 {
        return Err(EINVAL);
    }
    let bounce = Dma::alloc(BOUNCE_PAGES)?;
    let slots = Dma::alloc(1)?;
    dev.driver_ok();
    Ok(Disk {
        name: alloc::format!("virtio-blk{}", index),
        inner: Spinlock::new(Inner { dev, flying: Vec::new(), deferred: None, bounce, slots, dead: false, pci, has_flush: features & F_FLUSH != 0, dirty: false, restarts: 0, requests: 0, errors: 0 }),
        capacity,
        read_only: features & F_RO != 0,
        bdf: (pci.bus, pci.dev, pci.func),
    })
}

/// Find and start every virtio-blk device.  A device that fails to start
/// is skipped but keeps its number, so names stay tied to PCI positions.
pub fn init() {
    let all = super::pci::devices();
    let blocks = all.iter().filter(|d| virtio::device_type(d) == Some(virtio::TYPE_BLOCK));
    for pci in blocks {
        // Counted across calls: devices found later by hot-plug continue the numbering.
        let index = NEXT_INDEX.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        match start(*pci, index) {
            Ok(disk) => {
                println!(
                    "{}: {} sectors ({} MiB){}",
                    disk.name,
                    disk.capacity,
                    disk.capacity / 2048,
                    if disk.read_only { ", read-only" } else { "" }
                );
                let disk = Arc::new(disk);
                super::block::register(disk.clone());
                DISKS.lock().push(disk);
            }
            Err(e) => println!("virtio-blk{}: cannot start the device (errno {})", index, e.0),
        }
    }
}

/// Hot-removal of the PCI function at `bdf`: the disk leaves the block layer; I/O through
/// handles still held fails once the device does not answer.
pub fn remove(bdf: (u8, u8, u8)) -> bool {
    let mut disks = DISKS.lock();
    let Some(i) = disks.iter().position(|d| d.bdf == bdf) else { return false };
    let disk = disks.remove(i);
    drop(disks);
    let as_dyn: Arc<dyn super::block::BlockDevice> = disk.clone();
    super::block::unregister(&as_dyn);
    println!("{}: removed", disk.name);
    true
}

/// Stop the devices and free their memory.
pub fn shutdown() {
    let disks = core::mem::take(&mut *DISKS.lock());
    for disk in disks {
        if Arc::strong_count(&disk) != 1 {
            println!("{}: disk still in use at shutdown", disk.name);
        }
    }
}

impl super::block::BlockDevice for Disk {
    fn name(&self) -> &str {
        &self.name
    }

    fn capacity_sectors(&self) -> u64 {
        Disk::capacity_sectors(self)
    }

    fn read_only(&self) -> bool {
        Disk::read_only(self)
    }

    fn read(&self, offset: u64, buf: &mut [u8]) -> Result<(), Errno> {
        Disk::read(self, offset, buf)
    }

    fn write(&self, offset: u64, buf: &[u8]) -> Result<(), Errno> {
        Disk::write(self, offset, buf)
    }

    fn write_vectored(&self, offset: u64, bufs: &[&[u8]]) -> Result<(), Errno> {
        Disk::write_vectored(self, offset, bufs)
    }

    fn write_async_gather(&self, offset: u64, bufs: Vec<Vec<u8>>) -> Result<(), Errno> {
        Disk::write_async_gather(self, offset, bufs)
    }

    fn read_many(&self, reqs: &mut [(u64, &mut [u8])]) -> Result<(), Errno> {
        Disk::read_many(self, reqs)
    }

    fn write_async(&self, offset: u64, buf: Vec<u8>) -> Result<(), Errno> {
        Disk::write_async(self, offset, buf)
    }

    /// Every write started so far has completed and reached stable storage (a flush request if the device caches).
    fn flush(&self) -> Result<(), Errno> {
        self.inner.lock().flush_cache()
    }

    fn requests(&self) -> u64 {
        Disk::requests(self)
    }
}


/// System sleep: finish every write and flush; the device is reset by the sleep itself (S3) and restarted by
/// `pm_resume_all`.
pub fn pm_suspend_all() -> Result<(), Errno> {
    let disks: Vec<Arc<Disk>> = DISKS.lock().clone();
    for d in disks {
        d.inner.lock().flush_cache()?;
    }
    Ok(())
}

/// System resume after S3: bring each disk back (handshake, rings, DRIVER_OK).
pub fn pm_resume_all() {
    let disks: Vec<Arc<Disk>> = DISKS.lock().clone();
    for d in disks {
        let mut inner = d.inner.lock();
        if inner.dead {
            continue;
        }
        if inner.dev.pm_restart() {
            inner.dev.driver_ok();
        } else {
            println!("{}: did not come back after the sleep, disabling the disk", d.name);
            inner.kill();
        }
    }
}
