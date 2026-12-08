// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! USB mass storage, Bulk-Only Transport with the SCSI transparent command set.
//!
//! Each logical unit 0 becomes a block device `usb-storage<N>` (node `/dev/sd?`).
//! Everything is synchronous: one CBW / data / CSW exchange per SCSI command
//! through the controller's bounce buffer.  The device is untrusted: all
//! counts it reports are validated, every transfer has a time-out, and a
//! protocol violation triggers BOT reset recovery.

use super::xhci::{Xhci, BOUNCE_BYTES};
use super::{with_ctrl, Class, DevInfo, IfaceInfo, SlotId};
use crate::drivers::block::{self, BlockDevice};
use crate::errno::*;
use crate::sync::Spinlock;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::any::Any;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

const CBW_SIG: u32 = 0x4342_5355;
const CSW_SIG: u32 = 0x5342_5355;
const BULK_TIMEOUT_MS: u64 = 5000;

static NEW: AtomicBool = AtomicBool::new(false);
static COUNT: Spinlock<u32> = Spinlock::new(0);
static DISKS: Spinlock<Vec<Arc<UsbDisk>>> = Spinlock::new(Vec::new());

/// Is a new disk waiting for its partition scan (not consumed)?
pub fn peek_new() -> bool {
    NEW.load(Ordering::Relaxed)
}

pub fn take_new() -> bool {
    NEW.swap(false, Ordering::Relaxed)
}

pub fn reset() {
    *DISKS.lock() = Vec::new();
    *COUNT.lock() = 0;
}

pub struct UsbDisk {
    name: String,
    ctrl: u8,
    slot: SlotId,
    generation: u32,
    iface: u8,
    bulk_in: u8,
    bulk_out: u8,
    block_size: u32,
    blocks: u64,
    read_only: AtomicBool,
    gone: AtomicBool,
    tag: AtomicU32,
    requests: AtomicU64,
}

impl Class for UsbDisk {
    fn removed(&self) {
        self.gone.store(true, Ordering::Relaxed);
    }

    fn driver_name(&self) -> &'static str {
        "usb-storage"
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// Outcome of one SCSI command.
enum Scsi {
    Good(usize),
    /// CHECK CONDITION: (sense key, asc, ascq).
    Check(u8, u8, u8),
}

impl UsbDisk {
    fn cdb_exchange(&self, hc: &mut Xhci, cdb: &[u8], data: &mut [u8], inbound: bool) -> Result<(u8, usize), Errno> {
        let tag = self.tag.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
        let mut cbw = [0u8; 31];
        cbw[0..4].copy_from_slice(&CBW_SIG.to_le_bytes());
        cbw[4..8].copy_from_slice(&tag.to_le_bytes());
        cbw[8..12].copy_from_slice(&(data.len() as u32).to_le_bytes());
        cbw[12] = if inbound && !data.is_empty() { 0x80 } else { 0 };
        cbw[14] = cdb.len() as u8;
        cbw[15..15 + cdb.len()].copy_from_slice(cdb);
        hc.bulk(self.slot, self.bulk_out, &mut cbw, BULK_TIMEOUT_MS)?;
        let mut actual = 0;
        if !data.is_empty() {
            let ep = if inbound { self.bulk_in } else { self.bulk_out };
            match hc.bulk(self.slot, ep, data, BULK_TIMEOUT_MS) {
                Ok(n) => actual = n,
                Err(e) if e == EPIPE => hc.clear_halt(self.slot, ep)?,
                Err(e) => return Err(e),
            }
        }
        let mut csw = [0u8; 13];
        let mut got = hc.bulk(self.slot, self.bulk_in, &mut csw, BULK_TIMEOUT_MS);
        if got == Err(EPIPE) {
            hc.clear_halt(self.slot, self.bulk_in)?;
            got = hc.bulk(self.slot, self.bulk_in, &mut csw, BULK_TIMEOUT_MS);
        }
        if got? != 13 {
            return Err(EIO);
        }
        if u32::from_le_bytes([csw[0], csw[1], csw[2], csw[3]]) != CSW_SIG || u32::from_le_bytes([csw[4], csw[5], csw[6], csw[7]]) != tag || csw[12] > 2 {
            return Err(EIO);
        }
        if csw[12] == 2 {
            return Err(EIO); // phase error: needs reset recovery
        }
        let residue = u32::from_le_bytes([csw[8], csw[9], csw[10], csw[11]]) as usize;
        Ok((csw[12], actual.min(data.len().saturating_sub(residue))))
    }

    /// BOT reset recovery.
    fn recover(&self, hc: &mut Xhci) {
        let _ = hc.control(self.slot, 0x21, 0xff, 0, self.iface as u16, &mut []);
        let _ = hc.clear_halt(self.slot, self.bulk_in);
        let _ = hc.clear_halt(self.slot, self.bulk_out);
    }

    fn scsi(&self, hc: &mut Xhci, cdb: &[u8], data: &mut [u8], inbound: bool) -> Result<Scsi, Errno> {
        if self.gone.load(Ordering::Relaxed) {
            return Err(ENODEV);
        }
        self.requests.fetch_add(1, Ordering::Relaxed);
        let (status, n) = match self.cdb_exchange(hc, cdb, data, inbound) {
            Ok(r) => r,
            Err(e) => {
                if e != ENODEV {
                    self.recover(hc);
                }
                return Err(e);
            }
        };
        if status == 0 {
            return Ok(Scsi::Good(n));
        }
        // Failed: ask why.
        let mut sense = [0u8; 18];
        let (st, _) = self.cdb_exchange(hc, &[0x03, 0, 0, 0, 18, 0], &mut sense, true)?;
        if st != 0 {
            return Err(EIO);
        }
        Ok(Scsi::Check(sense[2] & 0xf, sense[12], sense[13]))
    }

    /// Run a command, retrying after UNIT ATTENTION / NOT READY conditions.
    fn scsi_retry(&self, hc: &mut Xhci, cdb: &[u8], data: &mut [u8], inbound: bool) -> Result<usize, Errno> {
        for attempt in 0..5 {
            match self.scsi(hc, cdb, data, inbound)? {
                Scsi::Good(n) => return Ok(n),
                Scsi::Check(key, ..) if (key == 6 || key == 2) && attempt < 4 => {
                    super::xhci::delay_ms(50);
                    continue;
                }
                Scsi::Check(..) => return Err(EIO),
            }
        }
        Err(EIO)
    }

    fn rw(&self, hc: &mut Xhci, lba: u64, blocks: u32, data: &mut [u8], write: bool) -> Result<(), Errno> {
        let mut cdb = [0u8; 16];
        let len = if lba <= 0xffff_ffff && blocks <= 0xffff {
            cdb[0] = if write { 0x2a } else { 0x28 };
            cdb[2..6].copy_from_slice(&(lba as u32).to_be_bytes());
            cdb[7..9].copy_from_slice(&(blocks as u16).to_be_bytes());
            10
        } else {
            cdb[0] = if write { 0x8a } else { 0x88 };
            cdb[2..10].copy_from_slice(&lba.to_be_bytes());
            cdb[10..14].copy_from_slice(&blocks.to_be_bytes());
            16
        };
        let n = self.scsi_retry(hc, &cdb[..len], data, !write)?;
        if n < data.len() {
            return Err(EIO);
        }
        Ok(())
    }

    fn io(&self, offset: u64, buf: &mut [u8], write: bool) -> Result<(), Errno> {
        let bs = self.block_size as u64;
        let end = offset.checked_add(buf.len() as u64).ok_or(EINVAL)?;
        if end > self.blocks * bs {
            return Err(EINVAL);
        }
        let max_blocks = (BOUNCE_BYTES as u64 / bs).max(1);
        let mut pos = offset;
        let mut done = 0usize;
        while pos < end {
            let lba = pos / bs;
            let skip = (pos % bs) as usize;
            let want = ((end - pos) as usize + skip).div_ceil(bs as usize) as u64;
            let n = want.min(max_blocks);
            let bytes = n as usize * bs as usize;
            let take = (bytes - skip).min((end - pos) as usize);
            let mut tmp = alloc::vec![0u8; bytes];
            if write {
                if skip != 0 || take != bytes {
                    // Partial block at either end: read-modify-write.
                    with_ctrl(self.ctrl, |hc| self.rw(hc, lba, n as u32, &mut tmp, false)).ok_or(ENODEV)??;
                }
                tmp[skip..skip + take].copy_from_slice(&buf[done..done + take]);
            }
            with_ctrl(self.ctrl, |hc| self.rw(hc, lba, n as u32, &mut tmp, write)).ok_or(ENODEV)??;
            if !write {
                buf[done..done + take].copy_from_slice(&tmp[skip..skip + take]);
            }
            done += take;
            pos += take as u64;
        }
        Ok(())
    }
}

impl BlockDevice for UsbDisk {
    fn name(&self) -> &str {
        &self.name
    }

    fn capacity_sectors(&self) -> u64 {
        self.blocks * self.block_size as u64 / 512
    }

    fn read_only(&self) -> bool {
        self.read_only.load(Ordering::Relaxed)
    }

    fn read(&self, offset: u64, buf: &mut [u8]) -> Result<(), Errno> {
        self.io(offset, buf, false)
    }

    fn write(&self, offset: u64, buf: &[u8]) -> Result<(), Errno> {
        if self.read_only() {
            return Err(EROFS);
        }
        let mut copy = buf.to_vec();
        self.io(offset, &mut copy, true)
    }

    fn flush(&self) -> Result<(), Errno> {
        // SYNCHRONIZE CACHE(10); devices without a cache answer ILLEGAL REQUEST, which is fine.
        let r = with_ctrl(self.ctrl, |hc| self.scsi(hc, &[0x35, 0, 0, 0, 0, 0, 0, 0, 0, 0], &mut [], false)).ok_or(ENODEV)?;
        match r? {
            Scsi::Good(_) | Scsi::Check(5, ..) => Ok(()),
            Scsi::Check(..) => Err(EIO),
        }
    }

    fn requests(&self) -> u64 {
        self.requests.load(Ordering::Relaxed)
    }
}

pub fn bind(hc: &mut Xhci, id: SlotId, generation: u32, _info: &DevInfo, iface: &IfaceInfo) -> Option<Arc<dyn Class>> {
    let bulk_in = iface.eps.iter().find(|e| e.attrs & 3 == 2 && e.addr & 0x80 != 0)?.addr;
    let bulk_out = iface.eps.iter().find(|e| e.attrs & 3 == 2 && e.addr & 0x80 == 0)?.addr;
    let mut disk = UsbDisk {
        name: String::new(),
        ctrl: hc.index,
        slot: id,
        generation,
        iface: iface.number,
        bulk_in,
        bulk_out,
        block_size: 512,
        blocks: 0,
        read_only: AtomicBool::new(false),
        gone: AtomicBool::new(false),
        tag: AtomicU32::new(0),
        requests: AtomicU64::new(0),
    };
    let mut lun = [0u8; 1];
    let _ = hc.control(id, 0xa1, 0xfe, 0, iface.number as u16, &mut lun); // GET_MAX_LUN (a stall means "1 LUN")
    // INQUIRY: only direct-access block devices.
    let mut inq = [0u8; 36];
    disk.scsi_retry(hc, &[0x12, 0, 0, 0, 36, 0], &mut inq, true).ok()?;
    if inq[0] & 0x1f != 0 && inq[0] & 0x1f != 0x0e {
        println!("usb: storage device is not a disk (peripheral type {:#x})", inq[0] & 0x1f);
        return None;
    }
    disk.scsi_retry(hc, &[0; 6], &mut [], false).ok()?; // TEST UNIT READY
    let mut cap = [0u8; 8];
    disk.scsi_retry(hc, &[0x25, 0, 0, 0, 0, 0, 0, 0, 0, 0], &mut cap, true).ok()?;
    let last = u32::from_be_bytes([cap[0], cap[1], cap[2], cap[3]]) as u64;
    let mut bs = u32::from_be_bytes([cap[4], cap[5], cap[6], cap[7]]);
    let mut blocks = last + 1;
    if last == 0xffff_ffff {
        let mut cap16 = [0u8; 32];
        let mut cdb = [0u8; 16];
        cdb[0] = 0x9e;
        cdb[1] = 0x10;
        cdb[10..14].copy_from_slice(&32u32.to_be_bytes());
        disk.scsi_retry(hc, &cdb, &mut cap16, true).ok()?;
        blocks = u64::from_be_bytes(cap16[0..8].try_into().ok()?).checked_add(1)?;
        bs = u32::from_be_bytes(cap16[8..12].try_into().ok()?);
    }
    if !matches!(bs, 512 | 1024 | 2048 | 4096) || blocks == 0 || blocks.checked_mul(bs as u64).is_none_or(|b| b > 1 << 52) {
        println!("usb: storage device reports an unusable geometry ({} blocks of {} bytes)", blocks, bs);
        return None;
    }
    disk.block_size = bs;
    disk.blocks = blocks;
    // MODE SENSE(6): bit 7 of the device-specific parameter is write protect.
    let mut ms = [0u8; 4];
    if let Ok(n) = disk.scsi_retry(hc, &[0x1a, 0, 0x3f, 0, 4, 0], &mut ms, true) {
        if n >= 3 && ms[2] & 0x80 != 0 {
            disk.read_only.store(true, Ordering::Relaxed);
        }
    }
    let n = {
        let mut c = COUNT.lock();
        *c += 1;
        *c - 1
    };
    disk.name = alloc::format!("usb-storage{}", n);
    println!(
        "usb: {} \"{}\": {} MiB, {}-byte blocks{}",
        disk.name,
        core::str::from_utf8(&inq[8..32]).unwrap_or("?").trim(),
        blocks * bs as u64 / (1 << 20),
        bs,
        if disk.read_only() { ", write protected" } else { "" }
    );
    let disk = Arc::new(disk);
    DISKS.lock().push(disk.clone());
    block::register(disk.clone());
    NEW.store(true, Ordering::Relaxed);
    Some(disk)
}

#[allow(dead_code)]
fn _gen(d: &UsbDisk) -> u32 {
    d.generation
}
