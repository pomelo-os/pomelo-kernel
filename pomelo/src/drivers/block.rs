// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Block devices: the common face of every disk driver.
//!
//! A driver (virtio-blk, NVMe, AHCI, ...) registers each disk it finds as a
//! [`BlockDevice`]; file systems and, later, software RAID are written against
//! the trait and never see the hardware underneath.

use crate::errno::{EROFS, Errno};
use crate::sync::Spinlock;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

/// Size of the sectors that capacities and LBAs are expressed in.
pub const SECTOR_SIZE: usize = 512;

pub trait BlockDevice: Send + Sync {
    /// Short name for log messages, e.g. `virtio-blk`, `nvme0n1`, `sata0`.
    fn name(&self) -> &str;

    /// Capacity in 512-byte sectors.
    fn capacity_sectors(&self) -> u64;

    fn read_only(&self) -> bool;

    /// Read `buf.len()` bytes starting at byte `offset`.  Any offset and
    /// length inside the device is allowed; the driver handles alignment.
    /// Fails (rather than returning short) if the range is not fully readable.
    fn read(&self, offset: u64, buf: &mut [u8]) -> Result<(), Errno>;

    /// Read several `(byte offset, buffer)` pairs; drivers that can keep several requests in flight do so.  The
    /// default reads them one after the other.
    fn read_many(&self, reqs: &mut [(u64, &mut [u8])]) -> Result<(), Errno> {
        for (offset, buf) in reqs.iter_mut() {
            self.read(*offset, buf)?;
        }
        Ok(())
    }

    /// Write `buf` at byte `offset`.  Optional: read-only drivers keep the default.
    fn write(&self, _offset: u64, _buf: &[u8]) -> Result<(), Errno> {
        Err(EROFS)
    }

    /// Start writing `buf` (sector-aligned offset and length) and return without
    /// waiting, if the driver can: it owns the buffer until the write completes.
    /// Completion (and any error) is reported by the next `read`, `write`,
    /// `write_vectored` or `flush` at the latest.  The default just writes.
    fn write_async(&self, offset: u64, buf: Vec<u8>) -> Result<(), Errno> {
        self.write(offset, &buf)
    }

    /// Like `write_async` for several buffers that are written back to back starting at `offset` as one request,
    /// without copying them together (drivers that cannot do that join them).  The default joins and calls `write_async`.
    fn write_async_gather(&self, offset: u64, bufs: Vec<Vec<u8>>) -> Result<(), Errno> {
        let mut it = bufs.into_iter();
        let Some(mut all) = it.next() else { return Ok(()) };
        for b in it {
            all.extend_from_slice(&b);
        }
        self.write_async(offset, all)
    }

    /// Write several buffers one after the other starting at byte `offset`
    /// (sector-aligned offset and lengths).  Drivers that can put them into one
    /// request without an extra copy override this; the default writes them in turn.
    fn write_vectored(&self, offset: u64, bufs: &[&[u8]]) -> Result<(), Errno> {
        let mut at = offset;
        for b in bufs {
            self.write(at, b)?;
            at += b.len() as u64;
        }
        Ok(())
    }

    /// Make everything written so far durable (flush the device's write
    /// cache).  Drivers that cannot do better than "writes are done when
    /// they return" keep the default.
    fn flush(&self) -> Result<(), Errno> {
        Ok(())
    }

    /// Tell the device that the bytes `[offset, offset + len)` are no longer needed (TRIM / discard).
    /// Only whole device blocks inside the range are affected, and what they read back as afterwards is
    /// device specific.  The default does not support it.
    fn discard(&self, _offset: u64, _len: u64) -> Result<(), Errno> {
        Err(crate::errno::EOPNOTSUPP)
    }

    /// Make `[offset, offset + len)` read back as zeros.  The default writes the zeros; drivers with a
    /// cheaper command override it.
    fn write_zeroes(&self, offset: u64, len: u64) -> Result<(), Errno> {
        let zeros = alloc::vec![0u8; 64 * 1024];
        let mut at = offset;
        let end = offset.checked_add(len).ok_or(crate::errno::EINVAL)?;
        while at < end {
            let n = (end - at).min(zeros.len() as u64) as usize;
            self.write(at, &zeros[..n])?;
            at += n as u64;
        }
        Ok(())
    }

    /// Number of requests issued to the hardware so far (statistics).
    fn requests(&self) -> u64 {
        0
    }

    /// The real device behind a [`ReadOnlyGuard`] (so that `unregister` finds it); `None` for everything else.
    fn guarded(&self) -> Option<&Arc<dyn BlockDevice>> {
        None
    }
}

/// `blk.ro=1` on the kernel command line: every disk is registered behind a guard that refuses all writes
/// (EROFS), whatever the driver or the file system above it does.  Used for first runs on real hardware
/// (hardware diagnostics image), where an untested disk driver must not be able to touch the owner's data.
static READ_ONLY_ALL: AtomicBool = AtomicBool::new(false);

pub fn set_read_only_all(on: bool) {
    READ_ONLY_ALL.store(on, Ordering::SeqCst);
}

pub fn read_only_all() -> bool {
    READ_ONLY_ALL.load(Ordering::SeqCst)
}

/// Passes reads through and refuses everything that would change the disk.  The device reports itself
/// read-only, so file systems mount read-only and the partition/RAID/LVM layers above inherit the guard.
struct ReadOnlyGuard {
    inner: Arc<dyn BlockDevice>,
}

impl BlockDevice for ReadOnlyGuard {
    fn name(&self) -> &str {
        self.inner.name()
    }
    fn capacity_sectors(&self) -> u64 {
        self.inner.capacity_sectors()
    }
    fn read_only(&self) -> bool {
        true
    }
    fn read(&self, offset: u64, buf: &mut [u8]) -> Result<(), Errno> {
        self.inner.read(offset, buf)
    }
    fn write(&self, _offset: u64, _buf: &[u8]) -> Result<(), Errno> {
        Err(EROFS)
    }
    fn write_async(&self, _offset: u64, _buf: Vec<u8>) -> Result<(), Errno> {
        Err(EROFS)
    }
    fn write_async_gather(&self, _offset: u64, _bufs: Vec<Vec<u8>>) -> Result<(), Errno> {
        Err(EROFS)
    }
    fn write_vectored(&self, _offset: u64, _bufs: &[&[u8]]) -> Result<(), Errno> {
        Err(EROFS)
    }
    fn discard(&self, _offset: u64, _len: u64) -> Result<(), Errno> {
        Err(EROFS) // TRIM destroys data: refused like a write
    }
    fn write_zeroes(&self, _offset: u64, _len: u64) -> Result<(), Errno> {
        Err(EROFS)
    }
    fn flush(&self) -> Result<(), Errno> {
        Ok(()) // nothing was written through the guard, so there is nothing to make durable
    }
    fn requests(&self) -> u64 {
        self.inner.requests()
    }
    fn guarded(&self) -> Option<&Arc<dyn BlockDevice>> {
        Some(&self.inner)
    }
}

static DEVICES: Spinlock<Vec<Arc<dyn BlockDevice>>> = Spinlock::new(Vec::new());

/// Announce a disk.  Called by drivers during `drivers::init`.
pub fn register(device: Arc<dyn BlockDevice>) {
    let device: Arc<dyn BlockDevice> = if read_only_all() { Arc::new(ReadOnlyGuard { inner: device }) } else { device };
    DEVICES.lock().push(device);
}

/// A disk went away (PCIe hot-removal): forget it.  Users holding an `Arc` keep a dead object whose I/O fails.
pub fn unregister(device: &Arc<dyn BlockDevice>) {
    DEVICES.lock().retain(|d| !(Arc::ptr_eq(d, device) || d.guarded().is_some_and(|g| Arc::ptr_eq(g, device))));
}

/// All known disks, in the order they were found.
pub fn devices() -> Vec<Arc<dyn BlockDevice>> {
    DEVICES.lock().clone()
}

/// Forget every disk (shutdown; the drivers release the hardware afterwards).
pub fn clear() {
    *DEVICES.lock() = Vec::new();
}

/// Linux-style node names (`vda`, `sda`, `nvme0n1`, `mmcblk0`, `md0`) for the registered disks, in order.
pub fn node_names() -> Vec<alloc::string::String> {
    use alloc::format;
    let (mut virtio, mut sata) = (0u8, 0u8);
    let letter = |n: u8| (b'a' + n.min(25)) as char;
    devices()
        .iter()
        .enumerate()
        .map(|(index, device)| {
            let name = device.name();
            if let Some(partition) = crate::drivers::part::node_name(index) {
                partition
            } else if name.starts_with("virtio-blk") {
                virtio += 1;
                format!("vd{}", letter(virtio - 1))
            } else if name.starts_with("sata") || name.starts_with("scsi") || name.starts_with("usb-") {
                sata += 1;
                format!("sd{}", letter(sata - 1))
            } else if name.starts_with("nvme") || name.starts_with("mmcblk") || name.starts_with("md") || name.starts_with("dm-") {
                alloc::string::String::from(name)
            } else {
                format!("blk{}", index)
            }
        })
        .collect()
}
