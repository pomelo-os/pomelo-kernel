// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Finding MD members and turning them into arrays.
//!
//! The policy follows Linux where there is one: the member with the highest
//! event count describes the array; a member more than one event behind is
//! stale and left out; a member exactly one behind is taken (a crash can
//! interrupt a superblock update half-way through the set) but its slot is
//! then looked up in the newest superblock rather than its own.
//!
//! Every device that carries the MD magic number is claimed, used or not: a
//! stale or damaged member still must not be mounted as if it were a plain
//! disk (with 1.0 metadata its file system starts at sector 0 and would be
//! found).

use super::geometry::{Geometry, Parity, Raid0, Raid10, Zone};
use super::superblock::{self, Location, Superblock};
use super::{Array, MAX_DISKS, Member, State};
use crate::drivers::block::{BlockDevice, SECTOR_SIZE};
use crate::sync::Spinlock;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::Write;
use core::sync::atomic::AtomicU64;

const SECTOR: u64 = SECTOR_SIZE as u64;
/// Largest chunk accepted, in sectors (1 GiB; mdadm's default is 512 KiB).
const MAX_CHUNK_SECTORS: u32 = 1 << 21;
/// Arrays larger than this many sectors are refused, which keeps every byte
/// offset computed later comfortably inside a `u64`.
const MAX_ARRAY_SECTORS: u64 = 1 << 50;

struct Candidate {
    dev: Arc<dyn BlockDevice>,
    sb: Superblock,
}

/// Read and validate the MD superblock on `dev`, if it has one.
fn probe(index: usize, dev: &Arc<dyn BlockDevice>) -> Option<Superblock> {
    let capacity = dev.capacity_sectors();
    capacity.checked_mul(SECTOR)?;
    let mut block = vec![0u8; superblock::SB_BYTES];
    for location in Location::ALL {
        let Some(sector) = location.sector(capacity) else { continue };
        if dev.read(sector * SECTOR, &mut block).is_err() || !Superblock::has_magic(&block) {
            continue;
        }
        crate::fs::mount::claim_disk(index);
        match Superblock::parse(&block, location, capacity) {
            Ok(sb) => return Some(sb),
            Err(why) => println!(
                "raid: {}: MD superblock (1.{}) ignored: {}",
                dev.name(),
                location.minor(),
                why.describe()
            ),
        }
    }
    if has_legacy_superblock(dev) {
        // The data of a 0.90 member starts at sector 0, so its file system would be found
        // and mounted behind the array's back: claim it although it cannot be assembled.
        crate::fs::mount::claim_disk(index);
        println!("raid: {}: MD 0.90 metadata is not supported, member left alone", dev.name());
    }
    None
}

/// Is there a version-0.90 MD superblock?  It sits in the last 64 KiB-aligned 64 KiB block of
/// the device; only the magic number and `major_version == 0` are checked.
fn has_legacy_superblock(dev: &Arc<dyn BlockDevice>) -> bool {
    let bytes = dev.capacity_sectors().saturating_mul(SECTOR);
    let Some(at) = (bytes & !0xffff).checked_sub(0x10000) else { return false };
    let mut head = [0u8; 8];
    dev.read(at, &mut head).is_ok()
        && u32::from_le_bytes([head[0], head[1], head[2], head[3]]) == superblock::MAGIC
        && u32::from_le_bytes([head[4], head[5], head[6], head[7]]) == 0
}

fn level_name(level: i32) -> &'static str {
    match level {
        -1 => "linear",
        0 => "raid0",
        1 => "raid1",
        5 => "raid5",
        6 => "raid6",
        10 => "raid10",
        _ => "unknown",
    }
}

fn kib(bytes: u64) -> u64 {
    bytes / 1024
}

/// Can an array of this shape serve every block with the slots in `gone`
/// unusable?
pub fn enough(geometry: &Geometry, disks: u32, gone: u64) -> bool {
    let lost = gone.count_ones();
    match geometry {
        Geometry::Linear { .. } | Geometry::Raid0(_) => lost == 0,
        Geometry::Raid1 => lost < disks,
        Geometry::Parity(p) => lost <= if p.raid6 { 2 } else { 1 },
        // Every chunk has its copies on `copies` consecutive slots (wrapping); the first
        // copy of successive chunks advances by `copies` (as in Linux's raid10 `enough()`),
        // so with an even number of disks only every `copies`-th start position occurs.
        Geometry::Raid10(g) => {
            let mut first = 0;
            loop {
                if (0..g.copies).all(|c| gone & (1 << ((first + c) % disks)) != 0) {
                    break false;
                }
                first = (first + g.copies) % disks;
                if first == 0 {
                    break true;
                }
            }
        }
    }
}

/// The RAID 0 zones for members of the given sizes (bytes, already multiples
/// of the chunk size, none zero), as Linux lays them out: the first zone
/// stripes over all members up to the size of the smallest, the next over
/// those that are longer, and so on.  Returns the zones and the total size.
fn raid0_zones(sizes: &[u64]) -> Option<(Vec<Zone>, u64)> {
    let mut zones = Vec::new();
    let mut end = 0u64;
    let mut dev_start = 0u64;
    // At most one zone per distinct size.
    for _ in 0..sizes.len() {
        let slots: Vec<u8> = (0..sizes.len()).filter(|&s| sizes[s] > dev_start).map(|s| s as u8).collect();
        let Some(smallest) = slots.iter().map(|&s| sizes[s as usize]).min() else { break };
        let length = (smallest - dev_start).checked_mul(slots.len() as u64)?;
        end = end.checked_add(length)?;
        zones.push(Zone { end, dev_start, slots });
        dev_start = smallest;
    }
    Some((zones, end))
}

/// Why an array cannot be started.
type Refusal = String;

/// Build the array described by `group` (all candidates share one UUID).
fn build(group: Vec<Candidate>, name: String) -> Result<Array, Refusal> {
    let newest = group.iter().map(|c| c.sb.events).max().unwrap_or(0);
    let Some(reference) = group.iter().map(|c| &c.sb).find(|sb| sb.events == newest) else {
        return Err(String::from("no members"));
    };
    let (level, layout, raid_disks) = (reference.level, reference.layout, reference.raid_disks);
    let (size, chunk_sectors, features) = (reference.size, reference.chunk_sectors, reference.feature_map);
    let chunk = chunk_sectors as u64 * SECTOR;
    let unclean = level >= 1 && reference.resync_offset != superblock::RESYNC_DONE;

    // ---- the shape of the array -------------------------------------------
    if features & superblock::FEATURES_REFUSED != 0 {
        return Err(format!("reshape in progress or clustered array (features {:#x})", features));
    }
    if !matches!(level, -1 | 0 | 1 | 5 | 6 | 10) {
        return Err(format!("RAID level {} is not supported", level));
    }
    let min_disks = match level {
        5 | 10 => 2,
        6 => 4,
        _ => 1,
    };
    if raid_disks < min_disks || raid_disks > MAX_DISKS {
        return Err(format!("{} with {} disks is not supported", level_name(level), raid_disks));
    }
    if chunk_sectors > MAX_CHUNK_SECTORS {
        return Err(format!("chunk size of {} sectors is not supported", chunk_sectors));
    }
    // What Linux insists on: any chunk for RAID 0, a power of two of at
    // least a page for the levels that compute with it.
    let chunk_ok = match level {
        -1 | 1 => true,
        0 => chunk_sectors != 0,
        _ => chunk_sectors >= 8 && chunk_sectors.is_power_of_two(),
    };
    if !chunk_ok {
        return Err(format!("invalid chunk size of {} sectors for {}", chunk_sectors, level_name(level)));
    }
    let uses_size = matches!(level, 1 | 5 | 6 | 10);
    if uses_size && (size == 0 || size > MAX_ARRAY_SECTORS) {
        return Err(format!("invalid member size of {} sectors", size));
    }
    let mut description = String::new();
    match level {
        5 | 6 => {
            let layout_name = match layout {
                0 => "left-asymmetric",
                1 => "right-asymmetric",
                2 => "left-symmetric",
                3 => "right-symmetric",
                _ => return Err(format!("{} layout {} is not supported", level_name(level), layout)),
            };
            let _ = write!(description, "{}, {} KiB chunks", layout_name, kib(chunk));
        }
        10 => {
            let (near, far, offset) = (layout & 0xff, (layout >> 8) & 0xff, layout & 0x10000 != 0);
            if far != 1 || offset {
                return Err(format!("raid10 far/offset layout ({:#x}) is not supported, only near", layout));
            }
            if near == 0 || near > raid_disks {
                return Err(format!("invalid raid10 layout {:#x}", layout));
            }
            let _ = write!(description, "near={}, {} KiB chunks", near, kib(chunk));
        }
        0 => {
            let _ = write!(description, "{} KiB chunks", kib(chunk));
        }
        _ => {}
    }

    // ---- which member fills which slot ------------------------------------
    let disks = raid_disks as usize;
    let mut slots: Vec<Option<Candidate>> = (0..disks).map(|_| None).collect();
    let mut verdicts: Vec<u16> = Vec::new();
    for candidate in &group {
        let sb = &candidate.sb;
        let dev = candidate.dev.name();
        let same_shape = sb.level == level
            && sb.layout == layout
            && sb.raid_disks == raid_disks
            && sb.size == size
            && sb.chunk_sectors == chunk_sectors;
        // The newest superblock decides for a member that is behind.
        let role = if sb.events == newest { sb.role() } else { reference.role_of(sb.dev_number) };
        let mut slot = superblock::ROLE_MAX;
        if !same_shape {
            println!("raid: {}: describes a different array shape than the newest member, not used", dev);
        } else if sb.events.saturating_add(1) < newest {
            println!("raid: {}: stale member (events {}, array is at {}), not used", dev, sb.events, newest);
        } else if sb.feature_map & superblock::FEATURES_MEMBER_INCOMPLETE != 0 {
            println!("raid: {}: member was being rebuilt, not used", dev);
        } else if role == superblock::ROLE_FAULTY {
            println!("raid: {}: marked faulty, not used", dev);
        } else if role >= superblock::ROLE_MAX {
            println!("raid: {}: spare, not used", dev);
        } else if role as u32 >= raid_disks {
            println!("raid: {}: role {} is outside the array ({} disks), not used", dev, role, raid_disks);
        } else if uses_size && sb.data_size < size {
            println!("raid: {}: data area smaller than the array needs, not used", dev);
        } else if !uses_size && level != 1 && chunk != 0 && sb.data_size < chunk_sectors as u64 {
            println!("raid: {}: data area smaller than one chunk, not used", dev);
        } else {
            slot = role;
        }
        verdicts.push(slot);
    }
    for (index, candidate) in group.into_iter().enumerate() {
        let slot = verdicts[index] as usize;
        if slot >= disks {
            continue;
        }
        if let Some(first) = &slots[slot] {
            return Err(format!("{} and {} both claim slot {}", first.dev.name(), candidate.dev.name(), slot));
        }
        slots[slot] = Some(candidate);
    }
    let gone = (0..disks).filter(|&s| slots[s].is_none()).fold(0u64, |mask, s| mask | 1 << s);
    let present = disks - gone.count_ones() as usize;

    let redundant = level >= 1;

    // ---- geometry and size ------------------------------------------------
    if !redundant && gone != 0 {
        return Err(format!("only {} of {} members usable", present, disks));
    }
    // Per-slot usable bytes for the levels where members differ in size:
    // the data area, rounded down to whole chunks.
    let own: Vec<u64> = (0..disks)
        .map(|slot| {
            let sectors = slots[slot].as_ref().map_or(0, |c| c.sb.data_size);
            let sectors = if chunk_sectors != 0 { sectors - sectors % chunk_sectors as u64 } else { sectors };
            sectors * SECTOR // fits: the data area lies inside the device
        })
        .collect();
    let (geometry, capacity, used) = match level {
        -1 => {
            let mut ends = Vec::new();
            let mut end = 0u64;
            for &size in &own {
                end = end.checked_add(size).ok_or("array too large")?;
                ends.push(end);
            }
            (Geometry::Linear { ends }, end, 0)
        }
        0 => {
            let (zones, total) = raid0_zones(&own).ok_or("array too large")?;
            // Which member holds a chunk beyond the first zone depends on
            // the layout, and Linux only trusts the field with the feature bit.
            let alternate = match (zones.len(), features & superblock::FEATURE_RAID0_LAYOUT != 0, layout) {
                (0 | 1, _, _) => false,
                (_, true, 1) => false,
                (_, true, 2) => true,
                _ => return Err(String::from("multi-zone raid0 without a known layout (original or alternate)")),
            };
            if zones.len() > 1 {
                let _ = write!(description, ", {} zones, {} layout", zones.len(), if alternate { "alternate" } else { "original" });
            }
            (Geometry::Raid0(Raid0 { chunk, zones, alternate }), total, 0)
        }
        1 => (Geometry::Raid1, size * SECTOR, size * SECTOR),
        5 | 6 => {
            let g = Parity { chunk, disks: raid_disks, layout, raid6: level == 6 };
            let used = (size - size % chunk_sectors as u64) * SECTOR;
            let capacity = used.checked_mul(g.data_disks()).ok_or("array too large")?;
            (Geometry::Parity(g), capacity, used)
        }
        _ => {
            let copies = layout & 0xff;
            let chunks = (size / chunk_sectors as u64).checked_mul(raid_disks as u64).ok_or("array too large")? / copies as u64;
            let capacity = chunks.checked_mul(chunk).ok_or("array too large")?;
            (Geometry::Raid10(Raid10 { chunk, disks: raid_disks, copies }), capacity, size * SECTOR)
        }
    };
    if !enough(&geometry, raid_disks, gone) {
        return Err(format!("only {} of {} members usable", present, disks));
    }
    if capacity == 0 || capacity / SECTOR > MAX_ARRAY_SECTORS {
        return Err(format!("invalid array size ({} sectors)", capacity / SECTOR));
    }

    // ---- may it be written? -----------------------------------------------
    let degraded = gone != 0;
    if unclean && degraded && matches!(level, 5 | 6) {
        return Err(String::from("unclean and degraded: parity cannot be trusted"));
    }
    let read_only_member = slots.iter().flatten().any(|c| c.dev.read_only());
    let read_only = if features & superblock::FEATURES_READ_ONLY != 0 {
        Some("bitmap, journal or bad-block list present")
    } else if unclean {
        Some("not clean, needs a resync")
    } else if degraded && matches!(level, 5 | 6) {
        Some("degraded")
    } else if read_only_member {
        Some("read-only member")
    } else {
        None
    };

    // ---- done -------------------------------------------------------------
    let mut log = format!("raid: {} {}", name, level_name(level));
    if !description.is_empty() {
        let _ = write!(log, " ({})", description.trim_start_matches(", "));
    }
    let _ = write!(log, " {}/{} members [", present, disks);
    for (slot, candidate) in slots.iter().enumerate() {
        let _ = write!(log, "{}{}", if slot > 0 { " " } else { "" }, candidate.as_ref().map_or("_", |c| c.dev.name()));
    }
    let _ = write!(log, "], {} MiB", capacity >> 20);
    if let Some(why) = read_only {
        let _ = write!(log, ", read-only ({})", why);
    } else if degraded {
        let _ = write!(log, ", degraded");
    }
    println!("{}", log);

    let mut members = Vec::new();
    let mut superblocks = Vec::new();
    for (slot, candidate) in slots.into_iter().enumerate() {
        let Some(Candidate { dev, sb }) = candidate else {
            members.push(None);
            superblocks.push(None);
            continue;
        };
        let data_len = match &geometry {
            Geometry::Linear { ends } => ends[slot] - if slot > 0 { ends[slot - 1] } else { 0 },
            Geometry::Raid0(_) => own[slot],
            _ => used,
        };
        members.push(Some(Member { dev, data_start: sb.data_offset * SECTOR, data_len, sb_at: sb.super_offset * SECTOR }));
        superblocks.push(Some(sb));
    }
    Ok(Array {
        name,
        members,
        geometry,
        capacity,
        requests: AtomicU64::new(0),
        state: Spinlock::new(State {
            gone,
            dirty: false,
            read_only: read_only.is_some(),
            broken: false,
            events: newest,
            superblocks,
        }),
    })
}

/// Find all arrays on `devices` and start those that can be started.
pub fn scan(devices: &[Arc<dyn BlockDevice>]) -> Vec<Arc<Array>> {
    // Group the members by array UUID, keeping the order of discovery so
    // that array numbers are stable for a given set of disks.
    let mut groups: Vec<Vec<Candidate>> = Vec::new();
    for (index, dev) in devices.iter().enumerate() {
        if crate::fs::mount::is_claimed(index) || crate::drivers::part::is_partitioned(index) {
            continue;
        }
        let Some(sb) = probe(index, dev) else { continue };
        let candidate = Candidate { dev: dev.clone(), sb };
        match groups.iter_mut().find(|g| g[0].sb.uuid == candidate.sb.uuid) {
            Some(group) => group.push(candidate),
            None => groups.push(vec![candidate]),
        }
    }
    let mut arrays = Vec::new();
    for group in groups {
        let uuid = group[0].sb.uuid;
        let name = format!("md{}", arrays.len());
        match build(group, name) {
            Ok(array) => arrays.push(Arc::new(array)),
            Err(why) => println!(
                "raid: array {:02x}{:02x}{:02x}{:02x}... not started: {}",
                uuid[0], uuid[1], uuid[2], uuid[3], why
            ),
        }
    }
    arrays
}
