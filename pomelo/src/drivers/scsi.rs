// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! SCSI disks on top of a host adapter driver: the part that is the same for virtio-scsi, VMware PVSCSI and the
//! LSI 53C8xx family.
//!
//! A host adapter driver implements [`Host`] (run one command: CDB, direction, bytes in/out of its bounce buffer) and
//! hands it to [`attach`].  This module then scans the targets (INQUIRY), reads the capacity and the write-protect flag,
//! and registers every direct-access LUN as a [`BlockDevice`] named `scsi<N>` (node `sdX`, like SATA and USB disks).
//!
//! Synchronous and polled like virtio-blk: one command at a time per adapter, requests are bounced through the adapter's
//! DMA buffer (at most [`MAX_SECTORS`] sectors per command).  Only 512-byte logical blocks are supported.
//!
//! Not implemented: tagged queueing (one command in flight), hot-plug, LUNs other than 0, CD-ROMs and other peripheral
//! types (reported and skipped), UNMAP, 4Kn disks, multipath.

use super::block::{self, BlockDevice, SECTOR_SIZE};
use super::virtio::Dma;
use crate::errno::*;
use crate::sync::Spinlock;
use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};

/// Sectors per command (256 KiB): bounds the adapters' bounce buffers.
pub const MAX_SECTORS: u64 = 512;
pub const MAX_BYTES: usize = MAX_SECTORS as usize * SECTOR_SIZE;

pub const STATUS_GOOD: u8 = 0;
pub const STATUS_CHECK_CONDITION: u8 = 2;
pub const STATUS_BUSY: u8 = 8;
pub const STATUS_QUEUE_FULL: u8 = 0x28;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Dir {
    None,
    /// Device to memory (read).
    In,
    /// Memory to device (write).
    Out,
}

/// What a command ended with.
#[derive(Clone, Copy)]
pub struct Reply {
    pub status: u8,
    pub sense: [u8; 32],
    pub sense_len: usize,
    /// Bytes of data actually moved (adapters that cannot tell report the requested length).
    pub moved: usize,
}

impl Reply {
    pub fn good(moved: usize) -> Reply {
        Reply { status: STATUS_GOOD, sense: [0; 32], sense_len: 0, moved }
    }
    fn sense_key(&self) -> u8 {
        if self.sense_len >= 3 { self.sense[2] & 0xf } else { 0 }
    }
    fn asc(&self) -> (u8, u8) {
        if self.sense_len >= 14 { (self.sense[12], self.sense[13]) } else { (0, 0) }
    }
}

/// A SCSI host adapter.  Errors mean the transport failed (time-out, protocol error); a command that the target
/// answered with CHECK CONDITION is a normal `Ok(Reply)`.
pub trait Host: Send {
    /// Highest target number + 1 worth probing.
    fn max_targets(&self) -> u32;
    /// Run one command.  For `Dir::Out` the data to send is in `data()[..len]`; for `Dir::In` the answer is put there.
    fn exec(&mut self, target: u32, lun: u32, cdb: &[u8], dir: Dir, len: usize) -> Result<Reply, Errno>;
    /// The adapter's bounce buffer, at least [`MAX_BYTES`] long.
    fn data(&self) -> &Dma;
}

struct Shared {
    host: Box<dyn Host>,
    dead: bool,
}

pub struct ScsiDisk {
    name: String,
    shared: Arc<Spinlock<Shared>>,
    target: u32,
    lun: u32,
    capacity: u64,
    read_only: bool,
    requests: AtomicUsize,
}

static NEXT_INDEX: AtomicUsize = AtomicUsize::new(0);
static DISKS: Spinlock<Vec<Arc<ScsiDisk>>> = Spinlock::new(Vec::new());

/// Run a command; on CHECK CONDITION without sense data ask for it.  Retries UNIT ATTENTION and BUSY a few times.
fn run(shared: &mut Shared, target: u32, lun: u32, cdb: &[u8], dir: Dir, len: usize) -> Result<Reply, Errno> {
    if shared.dead {
        return Err(EIO);
    }
    let mut last = Reply::good(0);
    for _ in 0..6 {
        let mut r = match shared.host.exec(target, lun, cdb, dir, len) {
            Ok(r) => r,
            Err(e) => {
                shared.dead = true;
                return Err(e);
            }
        };
        if r.status == STATUS_CHECK_CONDITION && r.sense_len == 0 {
            let sense_cdb = [0x03u8, 0, 0, 0, 32, 0];
            match shared.host.exec(target, lun, &sense_cdb, Dir::In, 32) {
                Ok(s) if s.status == STATUS_GOOD => {
                    let n = s.moved.min(32);
                    shared.host.data().read(0, &mut r.sense[..n]);
                    r.sense_len = n;
                }
                Ok(_) => {}
                Err(e) => {
                    shared.dead = true;
                    return Err(e);
                }
            }
        }
        last = r;
        let retry = match r.status {
            STATUS_CHECK_CONDITION => r.sense_key() == 6 || (r.sense_key() == 2 && r.asc().0 == 0x04 && r.asc().1 == 0x01),
            STATUS_BUSY | STATUS_QUEUE_FULL => true,
            _ => false,
        };
        if !retry {
            break;
        }
    }
    Ok(last)
}

fn be32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

/// Scan `host` and register the disks found.  Returns how many.  The host stays alive as long as a disk uses it; when
/// nothing was found it is dropped (reset) right away.
pub fn attach(host: Box<dyn Host>, label: &str) -> usize {
    let shared = Arc::new(Spinlock::new(Shared { host, dead: false }));
    let mut found = 0;
    let targets = shared.lock().host.max_targets();
    for target in 0..targets {
        let lun = 0;
        let mut g = shared.lock();
        if g.dead {
            break;
        }
        let inq = [0x12u8, 0, 0, 0, 36, 0];
        let r = match run(&mut g, target, lun, &inq, Dir::In, 36) {
            Ok(r) => r,
            Err(_) => continue,
        };
        if r.status != STATUS_GOOD || r.moved < 8 {
            continue; // nobody there (or the adapter reports absent targets this way)
        }
        let mut id = [0u8; 36];
        g.host.data().read(0, &mut id[..r.moved.min(36)]);
        let (qualifier, kind) = (id[0] >> 5, id[0] & 0x1f);
        if qualifier != 0 {
            continue;
        }
        let text = |b: &[u8]| String::from(String::from_utf8_lossy(b).trim());
        let model = if r.moved >= 36 { alloc::format!("{} {}", text(&id[8..16]), text(&id[16..32])) } else { String::new() };
        if kind != 0 && kind != 0x0e {
            println!("{}: target {} is a SCSI device of type {:#04x} ({}), not a disk: skipped", label, target, kind, model);
            continue;
        }
        // Wait for the unit (UNIT ATTENTION after reset is retried inside `run`).
        let tur = [0u8; 6];
        if let Ok(r) = run(&mut g, target, lun, &tur, Dir::None, 0) {
            if r.status != STATUS_GOOD {
                println!("{}: target {} ({}) not ready (status {:#x}, sense key {:#x})", label, target, model, r.status, r.sense_key());
                continue;
            }
        }
        let cap10 = [0x25u8, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let Ok(r) = run(&mut g, target, lun, &cap10, Dir::In, 8) else { continue };
        if r.status != STATUS_GOOD || r.moved < 8 {
            println!("{}: target {}: READ CAPACITY failed (status {:#x})", label, target, r.status);
            continue;
        }
        let mut c = [0u8; 8];
        g.host.data().read(0, &mut c);
        let (mut last, mut bs) = (be32(&c[0..4]) as u64, be32(&c[4..8]) as u64);
        if last == 0xffff_ffff {
            let mut cdb = [0u8; 16];
            cdb[0] = 0x9e;
            cdb[1] = 0x10;
            cdb[10..14].copy_from_slice(&32u32.to_be_bytes());
            let Ok(r) = run(&mut g, target, lun, &cdb, Dir::In, 32) else { continue };
            if r.status != STATUS_GOOD || r.moved < 12 {
                println!("{}: target {}: READ CAPACITY(16) failed", label, target);
                continue;
            }
            let mut c16 = [0u8; 12];
            g.host.data().read(0, &mut c16);
            last = u64::from_be_bytes([c16[0], c16[1], c16[2], c16[3], c16[4], c16[5], c16[6], c16[7]]);
            bs = be32(&c16[8..12]) as u64;
        }
        if bs != SECTOR_SIZE as u64 {
            println!("{}: target {} ({}): logical block size {} is not supported (512 only)", label, target, model, bs);
            continue;
        }
        let Some(capacity) = last.checked_add(1).filter(|c| *c <= u64::MAX / SECTOR_SIZE as u64) else { continue };
        // MODE SENSE(6), all pages: bit 7 of the device-specific parameter (byte 2 of the header) is write-protect.
        let ms = [0x1au8, 0, 0x3f, 0, 64, 0];
        let read_only = match run(&mut g, target, lun, &ms, Dir::In, 64) {
            Ok(r) if r.status == STATUS_GOOD && r.moved >= 4 => {
                let mut h = [0u8; 4];
                g.host.data().read(0, &mut h);
                h[2] & 0x80 != 0
            }
            _ => false,
        };
        drop(g);
        let index = NEXT_INDEX.fetch_add(1, Ordering::Relaxed);
        let disk = Arc::new(ScsiDisk { name: alloc::format!("scsi{}", index), shared: shared.clone(), target, lun, capacity, read_only, requests: AtomicUsize::new(0) });
        println!(
            "{}: {} {}:{}: {} sectors ({} MiB){} [{}]",
            disk.name,
            label,
            target,
            lun,
            capacity,
            capacity / 2048,
            if read_only { ", read-only" } else { "" },
            model
        );
        block::register(disk.clone());
        DISKS.lock().push(disk);
        found += 1;
    }
    found
}

/// Forget the disks (the adapters are reset and their memory freed once the last handle is gone).
pub fn shutdown() {
    let disks = core::mem::take(&mut *DISKS.lock());
    for d in disks {
        if Arc::strong_count(&d) != 1 {
            println!("{}: disk still in use at shutdown", d.name);
        }
    }
}

impl ScsiDisk {
    fn rw(&self, write: bool, sector: u64, count: u64, data: Option<&[u8]>, out: Option<&mut [u8]>) -> Result<(), Errno> {
        let bytes = count as usize * SECTOR_SIZE;
        let mut g = self.shared.lock();
        let mut cdb = [0u8; 16];
        let n = if sector < (1 << 32) && count < 65536 {
            cdb[0] = if write { 0x2a } else { 0x28 };
            cdb[2..6].copy_from_slice(&(sector as u32).to_be_bytes());
            cdb[7..9].copy_from_slice(&(count as u16).to_be_bytes());
            10
        } else {
            cdb[0] = if write { 0x8a } else { 0x88 };
            cdb[2..10].copy_from_slice(&sector.to_be_bytes());
            cdb[10..14].copy_from_slice(&(count as u32).to_be_bytes());
            16
        };
        if let Some(d) = data {
            g.host.data().write(0, d);
        }
        self.requests.fetch_add(1, Ordering::Relaxed);
        let r = run(&mut g, self.target, self.lun, &cdb[..n], if write { Dir::Out } else { Dir::In }, bytes)?;
        if r.status != STATUS_GOOD || r.moved < bytes {
            static LOGGED: AtomicUsize = AtomicUsize::new(0);
            if LOGGED.fetch_add(1, Ordering::Relaxed) < 16 {
                println!(
                    "{}: {} of {} sectors at {} failed (status {:#x}, sense {:#x}/{:#04x}/{:#04x})",
                    self.name,
                    if write { "write" } else { "read" },
                    count,
                    sector,
                    r.status,
                    r.sense_key(),
                    r.asc().0,
                    r.asc().1
                );
            }
            return Err(if r.status == STATUS_CHECK_CONDITION && r.sense_key() == 7 { EROFS } else { EIO });
        }
        if let Some(o) = out {
            g.host.data().read(0, o);
        }
        Ok(())
    }
}

impl BlockDevice for ScsiDisk {
    fn name(&self) -> &str {
        &self.name
    }

    fn capacity_sectors(&self) -> u64 {
        self.capacity
    }

    fn read_only(&self) -> bool {
        self.read_only
    }

    fn read(&self, offset: u64, buf: &mut [u8]) -> Result<(), Errno> {
        let end = offset.checked_add(buf.len() as u64).ok_or(EINVAL)?;
        if end > self.capacity * SECTOR_SIZE as u64 {
            return Err(EINVAL);
        }
        let mut done = 0usize;
        let mut tmp: Vec<u8> = Vec::new();
        while done < buf.len() {
            let at = offset + done as u64;
            let sector = at / SECTOR_SIZE as u64;
            let skip = (at % SECTOR_SIZE as u64) as usize;
            let want = buf.len() - done;
            let count = ((skip + want).div_ceil(SECTOR_SIZE) as u64).min(MAX_SECTORS);
            let n = (count as usize * SECTOR_SIZE - skip).min(want);
            if skip == 0 && n == count as usize * SECTOR_SIZE {
                self.rw(false, sector, count, None, Some(&mut buf[done..done + n]))?;
            } else {
                tmp.resize(count as usize * SECTOR_SIZE, 0);
                self.rw(false, sector, count, None, Some(&mut tmp))?;
                buf[done..done + n].copy_from_slice(&tmp[skip..skip + n]);
            }
            done += n;
        }
        Ok(())
    }

    fn write(&self, offset: u64, buf: &[u8]) -> Result<(), Errno> {
        if self.read_only {
            return Err(EROFS);
        }
        let end = offset.checked_add(buf.len() as u64).ok_or(EINVAL)?;
        if end > self.capacity * SECTOR_SIZE as u64 {
            return Err(EINVAL);
        }
        let mut done = 0usize;
        let mut tmp: Vec<u8> = Vec::new();
        while done < buf.len() {
            let at = offset + done as u64;
            let sector = at / SECTOR_SIZE as u64;
            let skip = (at % SECTOR_SIZE as u64) as usize;
            let want = buf.len() - done;
            let count = ((skip + want).div_ceil(SECTOR_SIZE) as u64).min(MAX_SECTORS);
            let n = (count as usize * SECTOR_SIZE - skip).min(want);
            if skip == 0 && n == count as usize * SECTOR_SIZE {
                self.rw(true, sector, count, Some(&buf[done..done + n]), None)?;
            } else {
                // Partial first / last sector: merge into the old contents.
                tmp.resize(count as usize * SECTOR_SIZE, 0);
                self.rw(false, sector, count, None, Some(&mut tmp))?;
                tmp[skip..skip + n].copy_from_slice(&buf[done..done + n]);
                self.rw(true, sector, count, Some(&tmp), None)?;
            }
            done += n;
        }
        Ok(())
    }

    /// SYNCHRONIZE CACHE(10): the disk's write cache reaches the medium.  A target without one is fine too.
    fn flush(&self) -> Result<(), Errno> {
        if self.read_only {
            return Ok(());
        }
        let mut g = self.shared.lock();
        let cdb = [0x35u8, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let r = run(&mut g, self.target, self.lun, &cdb, Dir::None, 0)?;
        match r.status {
            STATUS_GOOD => Ok(()),
            STATUS_CHECK_CONDITION if r.sense_key() == 5 => Ok(()), // ILLEGAL REQUEST: no cache to flush
            _ => Err(EIO),
        }
    }

    fn requests(&self) -> u64 {
        self.requests.load(Ordering::Relaxed) as u64
    }
}
