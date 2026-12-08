// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Partitions: every partition of a disk is a block device of its own.
//!
//! The table is parsed by the `partparse` crate (MBR with extended chains, GPT
//! with CRC-checked headers); this module turns the result into
//! [`BlockDevice`]s that map a window of the parent disk, names them as Linux
//! does (`vda1`, `sda1`, `nvme0n1p1`, `mmcblk0p1`, `md0p1`) and keeps the
//! table information for `/proc/partitions` and `/dev/disk/by-partuuid`.
//!
//! The partition devices are registered *behind* all whole disks, so existing
//! device indices never change.  The parent disk of a partitioned disk is
//! left out of RAID/LVM probing (a v1.0 MD superblock at the end of the last
//! partition would otherwise also show up at the end of the disk).

use crate::drivers::block::{self, BlockDevice, SECTOR_SIZE};
use crate::errno::{EINVAL, Errno};
use crate::sync::Spinlock;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use partparse::{Kind, Scheme, names};

/// A window onto a parent disk.  All offsets were validated against the
/// parent's capacity when the table was parsed; they are checked again on use.
struct PartDevice {
    name: String,
    parent: Arc<dyn BlockDevice>,
    /// (byte offset of the partition inside the parent, its length).  Changed in place by a rescan (BLKRRPART / BLKPG);
    /// a deleted partition keeps its device index with length 0, so every other index stays valid.
    geom: Spinlock<(u64, u64)>,
}

impl PartDevice {
    fn window(&self, offset: u64, len: u64) -> Result<u64, Errno> {
        let (base, plen) = *self.geom.lock();
        match offset.checked_add(len) {
            Some(end) if end <= plen => Ok(base + offset),
            _ => Err(EINVAL),
        }
    }
}

impl BlockDevice for PartDevice {
    fn name(&self) -> &str {
        &self.name
    }
    fn capacity_sectors(&self) -> u64 {
        self.geom.lock().1 / SECTOR_SIZE as u64
    }
    fn read_only(&self) -> bool {
        self.parent.read_only()
    }
    fn read(&self, offset: u64, buf: &mut [u8]) -> Result<(), Errno> {
        self.parent.read(self.window(offset, buf.len() as u64)?, buf)
    }
    fn write(&self, offset: u64, buf: &[u8]) -> Result<(), Errno> {
        self.parent.write(self.window(offset, buf.len() as u64)?, buf)
    }
    fn write_async(&self, offset: u64, buf: Vec<u8>) -> Result<(), Errno> {
        let at = self.window(offset, buf.len() as u64)?;
        self.parent.write_async(at, buf)
    }
    fn write_vectored(&self, offset: u64, bufs: &[&[u8]]) -> Result<(), Errno> {
        let total: u64 = bufs.iter().map(|b| b.len() as u64).sum();
        let at = self.window(offset, total)?;
        self.parent.write_vectored(at, bufs)
    }
    fn flush(&self) -> Result<(), Errno> {
        self.parent.flush()
    }
    fn requests(&self) -> u64 {
        0
    }
}

pub struct Info {
    /// Index into `block::devices()`.
    pub index: usize,
    pub parent: usize,
    pub number: u32,
    pub name: String,
    pub start: u64,
    pub sectors: u64,
    pub scheme: &'static str,
    pub type_name: String,
    pub partuuid: String,
    pub partlabel: String,
    dev: Arc<PartDevice>,
}

struct State {
    parts: Vec<Info>,
    /// Disk indices whose table has been read (with or without result).
    scanned: Vec<usize>,
    /// Disks that carry a recognised table.
    partitioned: Vec<usize>,
}

static STATE: Spinlock<State> = Spinlock::new(State { parts: Vec::new(), scanned: Vec::new(), partitioned: Vec::new() });

/// Linux naming: a base name ending in a digit gets a `p` before the number.
pub fn partition_name(base: &str, number: u32) -> String {
    if base.as_bytes().last().is_some_and(|c| c.is_ascii_digit()) { format!("{base}p{number}") } else { format!("{base}{number}") }
}

/// Look for partition tables on every disk not yet examined.  `md`: also
/// examine RAID arrays (done after the arrays exist); device-mapper volumes
/// are never partitioned automatically, as in Linux.
pub fn scan_new(md: bool) {
    let disks = block::devices();
    let names = block::node_names();
    for (index, disk) in disks.iter().enumerate() {
        let n = disk.name();
        if n.starts_with("dm-") || (n.starts_with("md") && !md) {
            continue;
        }
        {
            let mut s = STATE.lock();
            if s.scanned.contains(&index) || s.parts.iter().any(|p| p.index == index) {
                continue;
            }
            s.scanned.push(index);
        }
        let total = disk.capacity_sectors();
        let mut rd = |off: u64, buf: &mut [u8]| disk.read(off, buf).is_ok();
        let parsed = partparse::scan(&mut rd, total);
        if parsed.scheme == Scheme::None {
            continue;
        }
        let base_name = &names[index];
        check_truncated(base_name, &mut rd, total, &parsed);
        let scheme = if parsed.scheme == Scheme::Gpt { "gpt" } else { "mbr" };
        for note in &parsed.notes {
            println!("part: {}: {}", base_name, note);
        }
        let mut found = 0;
        for p in &parsed.parts {
            let name = partition_name(base_name, p.number);
            let (type_name, partuuid, partlabel) = match &p.kind {
                Kind::Gpt { type_guid, guid, name, .. } => (String::from(names::gpt_type_name(type_guid)), names::guid_string(guid), name.clone()),
                Kind::Mbr { ptype, .. } => (String::from(names::mbr_type_name(*ptype)), names::mbr_partuuid(parsed.mbr_signature, p.number), String::new()),
            };
            // Extended containers are listed (Linux does) but nothing can be on them.
            let dev = Arc::new(PartDevice { name: name.clone(), parent: disk.clone(), geom: Spinlock::new((p.start * SECTOR_SIZE as u64, p.sectors * SECTOR_SIZE as u64)) });
            let dev2 = dev.clone();
            block::register(dev);
            let idx = block::devices().len() - 1;
            STATE.lock().parts.push(Info {
                dev: dev2,
                index: idx,
                parent: index,
                number: p.number,
                name,
                start: p.start,
                sectors: p.sectors,
                scheme,
                type_name,
                partuuid,
                partlabel,
            });
            found += 1;
        }
        let mut s = STATE.lock();
        if !s.partitioned.contains(&index) {
            s.partitioned.push(index);
        }
        drop(s);
        println!("part: {}: {} table, {} partition(s){}", base_name, scheme, found, if parsed.used_backup_gpt { " (from the backup GPT)" } else { "" });
    }
}

/// Set when a protective MBR announces more sectors than the device has: a cut-off copy of an installation medium.
pub static TRUNCATED_MEDIUM: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// A protective MBR (type 0xEE) of a GPT medium covers the whole medium.  When the device is shorter than that, the GPT was
/// not used (its backup header is gone) and only a bogus "partition" is left: say what really is wrong.
fn check_truncated(name: &str, rd: &mut dyn FnMut(u64, &mut [u8]) -> bool, total: u64, parsed: &partparse::Parsed) {
    if parsed.scheme != Scheme::Mbr {
        return;
    }
    let mut sec = [0u8; 512];
    if !rd(0, &mut sec) {
        return;
    }
    let (ptype, start, size) = (sec[450], u32::from_le_bytes([sec[454], sec[455], sec[456], sec[457]]) as u64, u32::from_le_bytes([sec[458], sec[459], sec[460], sec[461]]) as u64);
    if ptype == 0xee && size != 0xffff_ffff && start + size > total {
        TRUNCATED_MEDIUM.store(true, core::sync::atomic::Ordering::Relaxed);
        println!(
            "part: {}: installation medium is truncated: its GPT says {} MiB but the device has {} MiB - re-copy the image and verify its sha256",
            name,
            (start + size) / 2048,
            total / 2048
        );
    }
}

/// Does this disk carry a partition table (so it is not itself a RAID member or PV)?
pub fn is_partitioned(index: usize) -> bool {
    STATE.lock().partitioned.contains(&index)
}

/// Node name of a partition device, if `index` is one.
pub fn node_name(index: usize) -> Option<String> {
    STATE.lock().parts.iter().find(|p| p.index == index).map(|p| p.name.clone())
}

fn parent_of(index: usize) -> Option<usize> {
    STATE.lock().parts.iter().find(|p| p.index == index).map(|p| p.parent)
}

/// Device index of the partition that starts at `start` (512-byte sectors), is `sectors` long and, when `uuid` is
/// given, has that PARTUUID (the ESP the loader booted from: `bootlog`).
pub fn find_by_range(start: u64, sectors: u64, uuid: Option<&str>) -> Option<usize> {
    STATE
        .lock()
        .parts
        .iter()
        .find(|p| p.start == start && p.sectors == sectors && uuid.is_none_or(|u| p.partuuid.eq_ignore_ascii_case(u)))
        .map(|p| p.index)
}

/// (PARTUUID, PARTLABEL) of partition device `index`.
pub fn ids_of(index: usize) -> Option<(String, String)> {
    STATE.lock().parts.iter().find(|p| p.index == index).map(|p| (p.partuuid.clone(), p.partlabel.clone()))
}

/// `/proc/fsprobe`: what the probing layer sees on every block device, blkid style.
pub fn proc_probe() -> String {
    use core::fmt::Write;
    let devs = block::devices();
    let names = block::node_names();
    let mut text = String::new();
    for (i, d) in devs.iter().enumerate() {
        let _ = write!(text, "/dev/{}:", names[i]);
        if let Some(p) = crate::fs::probe::probe(&**d) {
            if !p.label.is_empty() {
                let _ = write!(text, " LABEL=\"{}\"", p.label);
            }
            if !p.uuid.is_empty() {
                let _ = write!(text, " UUID=\"{}\"", p.uuid);
            }
            let key = if p.kind == "gpt" || p.kind == "dos" { "PTTYPE" } else { "TYPE" };
            let _ = write!(text, " {}=\"{}\"", key, p.kind);
        }
        if let Some((uuid, label)) = ids_of(i) {
            let _ = write!(text, " PARTUUID=\"{}\"", uuid);
            if !label.is_empty() {
                let _ = write!(text, " PARTLABEL=\"{}\"", crate::fs::probe::sanitize_label(&label));
            }
        }
        text.push('\n');
    }
    text
}

/// Does the whole disk `index` carry partitions (or is it one)?
pub fn has_partitions(index: usize) -> bool {
    STATE.lock().parts.iter().any(|p| p.parent == index || p.index == index)
}

/// Two device indices that cover overlapping storage: equal, or parent and partition.
/// Siblings are disjoint by construction (overlaps were rejected at parse time).
pub fn related(a: usize, b: usize) -> bool {
    a == b || parent_of(a) == Some(b) || parent_of(b) == Some(a)
}

/// `st_rdev` of block device `index`: major 8, minor = 16 per disk plus the partition number.
pub fn rdev(index: usize) -> u64 {
    let s = STATE.lock();
    match s.parts.iter().find(|p| p.index == index) {
        Some(p) if p.number < 16 => (8 << 8) | (p.parent as u64 * 16 + p.number as u64),
        Some(_) => (259 << 8) | index as u64, // minors beyond 15 spill into the extended-partition major
        None => (8 << 8) | (index as u64 * 16),
    }
}

/// `/dev/disk/by-partuuid/<uuid>` and `/dev/disk/by-partlabel/<label>` aliases.
pub fn aliases() -> Vec<(String, usize)> {
    let mut out = Vec::new();
    for p in STATE.lock().parts.iter().filter(|p| p.sectors > 0 && !p.partuuid.is_empty()) {
        out.push((format!("disk/by-partuuid/{}", p.partuuid), p.index));
        if !p.partlabel.is_empty() {
            let mut safe: String = p.partlabel.chars().map(|c| if c == '/' || c.is_control() { '_' } else { c }).collect();
            if safe == "." || safe == ".." {
                safe = String::from("_");
            }
            out.push((format!("disk/by-partlabel/{}", safe), p.index));
        }
    }
    out
}

/// `/proc/partitions`: major minor #blocks(KiB) name, whole disks and partitions.
pub fn proc_partitions() -> String {
    use core::fmt::Write;
    let devs = block::devices();
    let names = block::node_names();
    let mut text = String::from("major minor  #blocks  name\n\n");
    for (i, d) in devs.iter().enumerate() {
        let r = rdev(i);
        let _ = writeln!(text, "{:>4} {:>5} {:>9} {}", r >> 8, r & 0xff, d.capacity_sectors() / 2, names[i]);
    }
    text
}

/// `/proc/partinfo`: one line per partition with the table data blkid would show.
/// name scheme start sectors type partuuid partlabel
pub fn proc_partinfo() -> String {
    use core::fmt::Write;
    let mut text = String::new();
    for p in STATE.lock().parts.iter() {
        let label: String = p.partlabel.chars().map(|c| if c.is_whitespace() { '_' } else { c }).collect();
        let ty: String = p.type_name.chars().map(|c| if c == ' ' { '_' } else { c }).collect();
        let _ = writeln!(text, "{} {} {} {} {} {} {}", p.name, p.scheme, p.start, p.sectors, ty, p.partuuid, if label.is_empty() { "-" } else { &label });
    }
    text
}

pub fn shutdown() {
    let mut s = STATE.lock();
    s.parts = Vec::new();
    s.scanned = Vec::new();
    s.partitioned = Vec::new();
}

/// Number of the partition device `index` (None for whole disks).
pub fn is_partition(index: usize) -> bool {
    STATE.lock().parts.iter().any(|p| p.index == index)
}

/// Re-read the partition table of whole disk `parent` (BLKRRPART).  The device indices are positional and never change:
/// a partition that still exists (same number) gets its geometry, PARTUUID and label replaced IN PLACE; a new one is
/// registered behind the existing devices; one that vanished stays registered with length 0 (all I/O fails with EINVAL).
/// Refused with EBUSY while any partition of the disk is mounted or claimed (boot medium, RAID member).
pub fn rescan(parent: usize) -> Result<(), Errno> {
    use crate::errno::EBUSY;
    let disks = block::devices();
    let disk = disks.get(parent).cloned().ok_or(crate::errno::ENXIO)?;
    if is_partition(parent) {
        return Err(crate::errno::EINVAL);
    }
    let kids: Vec<usize> = STATE.lock().parts.iter().filter(|p| p.parent == parent).map(|p| p.index).collect();
    if crate::fs::mount::is_claimed(parent) || crate::fs::mount::disk_in_use(parent) || kids.iter().any(|&k| crate::fs::mount::is_claimed(k) || crate::fs::mount::disk_in_use(k)) {
        return Err(EBUSY);
    }
    let names = block::node_names();
    let base_name = names[parent].clone();
    let total = disk.capacity_sectors();
    let mut rd = |off: u64, buf: &mut [u8]| disk.read(off, buf).is_ok();
    let parsed = partparse::scan(&mut rd, total);
    let scheme = if parsed.scheme == Scheme::Gpt { "gpt" } else { "mbr" };
    let mut seen: Vec<u32> = Vec::new();
    if parsed.scheme != Scheme::None {
        for p in &parsed.parts {
            let (type_name, partuuid, partlabel) = match &p.kind {
                Kind::Gpt { type_guid, guid, name, .. } => (String::from(names::gpt_type_name(type_guid)), names::guid_string(guid), name.clone()),
                Kind::Mbr { ptype, .. } => (String::from(names::mbr_type_name(*ptype)), names::mbr_partuuid(parsed.mbr_signature, p.number), String::new()),
            };
            let geom = (p.start * SECTOR_SIZE as u64, p.sectors * SECTOR_SIZE as u64);
            seen.push(p.number);
            let existing = STATE.lock().parts.iter().position(|i| i.parent == parent && i.number == p.number);
            if let Some(pos) = existing {
                let mut s = STATE.lock();
                let i = &mut s.parts[pos];
                *i.dev.geom.lock() = geom;
                i.start = p.start;
                i.sectors = p.sectors;
                i.scheme = scheme;
                i.type_name = type_name;
                i.partuuid = partuuid;
                i.partlabel = partlabel;
            } else {
                let name = partition_name(&base_name, p.number);
                let dev = Arc::new(PartDevice { name: name.clone(), parent: disk.clone(), geom: Spinlock::new(geom) });
                let dev2 = dev.clone();
                block::register(dev);
                let idx = block::devices().len() - 1;
                STATE.lock().parts.push(Info { dev: dev2, index: idx, parent, number: p.number, name, start: p.start, sectors: p.sectors, scheme, type_name, partuuid, partlabel });
            }
        }
    }
    // partitions that are gone: length 0, ids cleared
    for i in STATE.lock().parts.iter_mut().filter(|i| i.parent == parent && !seen.contains(&i.number)) {
        *i.dev.geom.lock() = (0, 0);
        i.start = 0;
        i.sectors = 0;
        i.partuuid = String::new();
        i.partlabel = String::new();
    }
    let mut s = STATE.lock();
    if parsed.scheme != Scheme::None && !s.partitioned.contains(&parent) {
        s.partitioned.push(parent);
    }
    if !s.scanned.contains(&parent) {
        s.scanned.push(parent);
    }
    drop(s);
    println!("part: {}: rescan: {} table, {} partition(s)", base_name, scheme, seen.len());
    publish_nodes();
    Ok(())
}

/// Create the /dev nodes (and by-partuuid aliases) of partitions that appeared.
fn publish_nodes() {
    if let Err(e) = crate::fs::ramfs::add_block_devices(&block::node_names()) {
        println!("part: cannot create /dev nodes: errno {}", e.0);
    }
    if let Err(e) = crate::fs::ramfs::add_block_aliases(&aliases()) {
        println!("part: cannot create /dev/disk aliases: errno {}", e.0);
    }
}

/// BLKPG: op 1 = add, 2 = delete, 3 = resize of partition `number` of whole disk `parent`; start/length in bytes.
pub fn blkpg(parent: usize, op: i32, number: u32, start: u64, length: u64) -> Result<(), Errno> {
    use crate::errno::{EBUSY, ENXIO};
    if is_partition(parent) || number == 0 {
        return Err(EINVAL);
    }
    let disks = block::devices();
    let disk = disks.get(parent).cloned().ok_or(ENXIO)?;
    let ss = SECTOR_SIZE as u64;
    let existing = STATE.lock().parts.iter().position(|i| i.parent == parent && i.number == number);
    match op {
        1 | 3 => {
            if start % ss != 0 || length % ss != 0 || length == 0 || start.checked_add(length).is_none_or(|e| e > disk.capacity_sectors() * ss) {
                return Err(EINVAL);
            }
            // may not overlap a sibling
            for i in STATE.lock().parts.iter().filter(|i| i.parent == parent && i.number != number && i.sectors > 0) {
                let (a, b) = (i.start * ss, (i.start + i.sectors) * ss);
                if start < b && start + length > a {
                    return Err(EINVAL);
                }
            }
            match (op, existing) {
                (1, Some(pos)) => {
                    if STATE.lock().parts[pos].sectors > 0 {
                        return Err(crate::errno::EEXIST);
                    }
                    let mut s = STATE.lock();
                    let i = &mut s.parts[pos];
                    *i.dev.geom.lock() = (start, length);
                    i.start = start / ss;
                    i.sectors = length / ss;
                }
                (1, None) => {
                    let name = partition_name(&block::node_names()[parent], number);
                    let dev = Arc::new(PartDevice { name: name.clone(), parent: disk.clone(), geom: Spinlock::new((start, length)) });
                    let dev2 = dev.clone();
                    block::register(dev);
                    let idx = block::devices().len() - 1;
                    STATE.lock().parts.push(Info { dev: dev2, index: idx, parent, number, name, start: start / ss, sectors: length / ss, scheme: "blkpg", type_name: String::new(), partuuid: String::new(), partlabel: String::new() });
                }
                (3, Some(pos)) => {
                    let idx = STATE.lock().parts[pos].index;
                    if crate::fs::mount::is_claimed(idx) || crate::fs::mount::disk_in_use(idx) {
                        return Err(EBUSY);
                    }
                    let mut s = STATE.lock();
                    let i = &mut s.parts[pos];
                    *i.dev.geom.lock() = (start, length);
                    i.start = start / ss;
                    i.sectors = length / ss;
                }
                _ => return Err(ENXIO),
            }
        }
        2 => {
            let pos = existing.ok_or(ENXIO)?;
            let idx = STATE.lock().parts[pos].index;
            if crate::fs::mount::is_claimed(idx) || crate::fs::mount::disk_in_use(idx) {
                return Err(EBUSY);
            }
            let mut s = STATE.lock();
            let i = &mut s.parts[pos];
            *i.dev.geom.lock() = (0, 0);
            i.start = 0;
            i.sectors = 0;
            i.partuuid = String::new();
            i.partlabel = String::new();
        }
        _ => return Err(EINVAL),
    }
    publish_nodes();
    Ok(())
}
