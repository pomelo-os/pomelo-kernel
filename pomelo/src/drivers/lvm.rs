// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! LVM2 logical volumes as block devices.
//!
//! After the disk drivers have registered their devices, every device that
//! carries an LVM2 physical-volume label is read; volume groups are assembled
//! from the newest metadata found, and each logical volume whose physical
//! volumes are all present and whose segments are `striped` (this includes
//! linear) becomes a block device `dm-N`, also reachable as
//! `/dev/mapper/<vg>-<lv>` and `/dev/<vg>/<lv>`.  Reads and writes are split
//! at segment and stripe boundaries and passed to the physical volumes.
//! Mirror, RAID, thin, cache and snapshot volumes are reported and left alone.
//! The metadata is never modified by the kernel.

use super::block::{self, BlockDevice, SECTOR_SIZE};
use crate::errno::*;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use lvm2::label::{parse_label, read_metadata};
use lvm2::map::Vg;

const S: u64 = SECTOR_SIZE as u64;

struct LvDevice {
    name: String,
    vg: Arc<Vg>,
    lv: usize,
    /// One entry per `vg.pvs`: the device holding that PV.
    devices: Vec<Option<Arc<dyn BlockDevice>>>,
    sectors: u64,
}

impl LvDevice {
    fn pieces(&self, sector: u64, count: u64) -> Result<Vec<lvm2::map::Piece>, Errno> {
        if sector.checked_add(count).is_none_or(|end| end > self.sectors) {
            return Err(EIO);
        }
        self.vg.lvs[self.lv].map(&self.vg, sector, count).ok_or(EIO)
    }

    fn device(&self, pv: usize) -> Result<&Arc<dyn BlockDevice>, Errno> {
        self.devices.get(pv).and_then(|d| d.as_ref()).ok_or(EIO)
    }

    /// Read whole sectors.
    fn read_sectors(&self, sector: u64, buf: &mut [u8]) -> Result<(), Errno> {
        let mut at = 0usize;
        for p in self.pieces(sector, buf.len() as u64 / S)? {
            let len = (p.sectors * S) as usize;
            self.device(p.pv)?.read(p.sector * S, &mut buf[at..at + len])?;
            at += len;
        }
        Ok(())
    }

    fn write_sectors(&self, sector: u64, buf: &[u8]) -> Result<(), Errno> {
        let mut at = 0usize;
        for p in self.pieces(sector, buf.len() as u64 / S)? {
            let len = (p.sectors * S) as usize;
            self.device(p.pv)?.write(p.sector * S, &buf[at..at + len])?;
            at += len;
        }
        Ok(())
    }
}

impl BlockDevice for LvDevice {
    fn name(&self) -> &str {
        &self.name
    }

    fn capacity_sectors(&self) -> u64 {
        self.sectors
    }

    fn read_only(&self) -> bool {
        !self.vg.lvs[self.lv].writable || self.devices.iter().flatten().any(|d| d.read_only())
    }

    fn read(&self, offset: u64, buf: &mut [u8]) -> Result<(), Errno> {
        if buf.is_empty() {
            return Ok(());
        }
        let (first, last) = (offset / S, (offset + buf.len() as u64 - 1) / S);
        if offset % S == 0 && buf.len() as u64 % S == 0 {
            return self.read_sectors(first, buf);
        }
        let mut tmp = alloc::vec![0u8; ((last - first + 1) * S) as usize];
        self.read_sectors(first, &mut tmp)?;
        let start = (offset - first * S) as usize;
        buf.copy_from_slice(&tmp[start..start + buf.len()]);
        Ok(())
    }

    fn write(&self, offset: u64, buf: &[u8]) -> Result<(), Errno> {
        if self.read_only() {
            return Err(EROFS);
        }
        if buf.is_empty() {
            return Ok(());
        }
        let (first, last) = (offset / S, (offset + buf.len() as u64 - 1) / S);
        if offset % S == 0 && buf.len() as u64 % S == 0 {
            return self.write_sectors(first, buf);
        }
        // Partial sectors at either end: read-modify-write.
        let mut tmp = alloc::vec![0u8; ((last - first + 1) * S) as usize];
        self.read_sectors(first, &mut tmp)?;
        let start = (offset - first * S) as usize;
        tmp[start..start + buf.len()].copy_from_slice(buf);
        self.write_sectors(first, &tmp)
    }

    fn flush(&self) -> Result<(), Errno> {
        let mut result = Ok(());
        for d in self.devices.iter().flatten() {
            if let Err(e) = d.flush() {
                result = Err(e);
            }
        }
        result
    }
}

/// (alias path below /dev, device index) for every logical volume.
static ALIASES: crate::sync::Spinlock<Vec<(String, usize)>> = crate::sync::Spinlock::new(Vec::new());

pub fn aliases() -> Vec<(String, usize)> {
    ALIASES.lock().clone()
}

pub fn shutdown() {
    *ALIASES.lock() = Vec::new();
}

fn probe(device: &Arc<dyn BlockDevice>) -> Option<(String, Vg)> {
    let mut head = alloc::vec![0u8; 4 * SECTOR_SIZE];
    device.read(0, &mut head).ok()?;
    let info = parse_label(&head).ok()?;
    let area = *info.meta_areas.first()?;
    let mut rd = |off: u64, buf: &mut [u8]| device.read(off, buf).is_ok();
    let (text, _) = match read_metadata(&mut rd, area) {
        Ok(t) => t,
        Err(e) => {
            println!("lvm: {}: unreadable metadata ({:?})", device.name(), e);
            return None;
        }
    };
    match Vg::parse(&text) {
        Ok(vg) => Some((info.uuid, vg)),
        Err(e) => {
            println!("lvm: {}: bad volume group description ({:?})", device.name(), e);
            None
        }
    }
}

/// Find volume groups on the registered disks and register their logical volumes.
pub fn assemble() {
    let disks = block::devices();
    let mut found: Vec<(Arc<dyn BlockDevice>, String, Vg)> = Vec::new();
    for (index, d) in disks.iter().enumerate() {
        // RAID members show the array's data (1.0 metadata): only the array is a PV.
        if crate::fs::mount::is_claimed(index) || crate::drivers::part::is_partitioned(index) {
            continue;
        }
        if let Some((uuid, vg)) = probe(d) {
            found.push((d.clone(), uuid, vg));
        }
    }
    if found.is_empty() {
        return;
    }
    let mut groups: Vec<String> = Vec::new();
    for (_, _, vg) in &found {
        if !groups.contains(&vg.name) {
            groups.push(vg.name.clone());
        }
    }
    let mut next = 0usize;
    for name in groups {
        // The copy with the highest sequence number is the current one.
        let Some(best) = found.iter().filter(|(_, _, v)| v.name == name).map(|(_, _, v)| v).max_by_key(|v| v.seqno) else { continue };
        let vg = Arc::new(best.clone());
        let devices: Vec<Option<Arc<dyn BlockDevice>>> = vg
            .pvs
            .iter()
            .map(|pv| found.iter().find(|(_, uuid, _)| *uuid == pv.uuid).map(|(d, _, _)| d.clone()))
            .collect();
        let present = devices.iter().flatten().count();
        println!("lvm: volume group {} (seq {}): {} of {} physical volume(s), {} logical volume(s)", vg.name, vg.seqno, present, vg.pvs.len(), vg.lvs.len());
        for (index, lv) in vg.lvs.iter().enumerate() {
            if !lv.supported() {
                println!("lvm: {}/{}: segment type not supported, not activated", vg.name, lv.name);
                continue;
            }
            let uses_missing = lv.segments.iter().any(|s| match &s.kind {
                lvm2::map::SegKind::Striped { stripes, .. } => stripes.iter().any(|(pv, _)| devices[*pv].is_none()),
                _ => true,
            });
            if uses_missing {
                println!("lvm: {}/{}: physical volume missing, not activated", vg.name, lv.name);
                continue;
            }
            let sectors = lv.sectors(&vg);
            let dm = alloc::format!("dm-{next}");
            next += 1;
            let dev = Arc::new(LvDevice { name: dm.clone(), vg: vg.clone(), lv: index, devices: devices.clone(), sectors });
            block::register(dev);
            let idx = block::devices().len() - 1;
            let dashed = |s: &str| s.replace('-', "--");
            ALIASES.lock().push((alloc::format!("mapper/{}-{}", dashed(&vg.name), dashed(&lv.name)), idx));
            ALIASES.lock().push((alloc::format!("{}/{}", vg.name, lv.name), idx));
            println!("lvm: {}/{} -> {} ({} MiB){}", vg.name, lv.name, dm, sectors / 2048, if lv.writable { "" } else { ", read-only" });
        }
    }
}
