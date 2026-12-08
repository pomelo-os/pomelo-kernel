// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! FAT12 / FAT16 / FAT32 with VFAT long file names, read and write.
//!
//! The directory tree is read when the volume is mounted and kept in memory
//! like every other file system here; changes are written through to the
//! disk (directory entries and the FAT immediately or at `sync`, file data
//! from the page cache at writeback).
//!
//! Design notes
//! * FAT has no inodes.  Every file and directory gets a stable number (its
//!   "inode") from a counter; `Node` records where its directory entry lives.
//! * The first FAT copy is held in memory; changed 512-byte pieces of it are
//!   remembered and written to *all* FAT copies at `sync`.
//! * Names are case-insensitive on disk but this kernel's directory lookups
//!   are exact: creating a name that differs from an existing one only in case
//!   is refused (`EEXIST`), and opening needs the stored spelling.
//! * No crash safety beyond what FAT itself offers: the "dirty" flag is set
//!   while mounted and cleared on clean unmount, so other systems know to
//!   run a check after a crash.
//! * No symbolic links or hard links (FAT cannot store them); permissions are
//!   fixed (`0755` directories, `0644` files, `0444` for read-only files);
//!   owner is root.  `chmod` only toggles the read-only attribute.
//! * The disk is untrusted input: every size, cluster number and chain is
//!   validated; chains are length-limited so loops cannot hang the kernel.

use super::backend::{Attr, DiskIno, DiskLink, FsBackend, FsStats, NodeType};
use super::ramfs::{self, FileData, Inode, Kind, PageSource};
use crate::drivers::block::BlockDevice;
use crate::errno::*;
use crate::sync::Spinlock;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

const PAGE: usize = 4096;
const SECTOR: u64 = 512;
const ENTRY: usize = 32;
const ROOT_ID: u64 = 1;
/// The FAT table is held in memory: refuse absurdly large ones.
const MAX_FAT_BYTES: u64 = 64 << 20;
const MAX_ENTRIES: usize = 400_000;
const MAX_DIR_ENTRIES: usize = 65_536;
const MAX_DEPTH: u32 = 32;
const MAX_NAME_UNITS: usize = 255;

const ATTR_READONLY: u8 = 0x01;
const ATTR_HIDDEN: u8 = 0x02;
const ATTR_SYSTEM: u8 = 0x04;
const ATTR_VOLUME: u8 = 0x08;
const ATTR_DIR: u8 = 0x10;
const ATTR_LFN: u8 = 0x0f;
const NT_LOWER_BASE: u8 = 0x08;
const NT_LOWER_EXT: u8 = 0x10;

const MSDOS_MAGIC: u64 = 0x4d44;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Variant {
    Fat12,
    Fat16,
    Fat32,
}

#[derive(Clone, Copy)]
struct Geometry {
    variant: Variant,
    bytes_per_sector: u64,
    cluster_bytes: u64,
    /// Byte offset of the first FAT and size of one FAT.
    fat_offset: u64,
    fat_bytes: u64,
    nfats: u64,
    /// Fixed root directory (FAT12/16): byte offset and number of entries.
    root_offset: u64,
    root_entries: u64,
    /// Byte offset of cluster 2.
    data_offset: u64,
    /// Number of data clusters (valid cluster numbers are 2..clusters+2).
    clusters: u32,
    root_cluster: u32,
    fsinfo_offset: Option<u64>,
}

impl Geometry {
    fn cluster_offset(&self, cluster: u32) -> u64 {
        self.data_offset + (cluster as u64 - 2) * self.cluster_bytes
    }

    fn valid_cluster(&self, cluster: u32) -> bool {
        cluster >= 2 && (cluster as u64) < self.clusters as u64 + 2
    }

    fn eoc_min(&self) -> u32 {
        match self.variant {
            Variant::Fat12 => 0xff8,
            Variant::Fat16 => 0xfff8,
            Variant::Fat32 => 0x0fff_fff8,
        }
    }

    fn eoc(&self) -> u32 {
        match self.variant {
            Variant::Fat12 => 0xfff,
            Variant::Fat16 => 0xffff,
            Variant::Fat32 => 0x0fff_ffff,
        }
    }

    fn bad(&self) -> u32 {
        match self.variant {
            Variant::Fat12 => 0xff7,
            Variant::Fat16 => 0xfff7,
            Variant::Fat32 => 0x0fff_fff7,
        }
    }
}

fn le16(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}

fn le32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

// ---------------------------------------------------------------------------
// Time
// ---------------------------------------------------------------------------

/// Days since 1970-01-01 for a civil date (proleptic Gregorian).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// (date, time) fields for `epoch` seconds; clamped to the FAT range.
pub(crate) fn to_fat_time(epoch: u64) -> (u16, u16) {
    let days = (epoch / 86_400) as i64;
    let secs = epoch % 86_400;
    let (y, m, d) = civil_from_days(days);
    if !(1980..=2107).contains(&y) {
        return (0x0021, 0); // 1980-01-01
    }
    let date = (((y - 1980) as u16) << 9) | ((m as u16) << 5) | d as u16;
    let time = (((secs / 3600) as u16) << 11) | ((((secs % 3600) / 60) as u16) << 5) | ((secs % 60) / 2) as u16;
    (date, time)
}

/// 1980-01-01, the FAT epoch: the root directory has no timestamp of its own.
pub(crate) const FAT_EPOCH: u64 = 315_532_800;

pub(crate) fn from_fat_time(date: u16, time: u16) -> u64 {
    let (y, m, d) = (1980 + (date >> 9) as i64, ((date >> 5) & 15) as i64, (date & 31) as i64);
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return 0;
    }
    let (h, mi, s) = ((time >> 11) as u64, ((time >> 5) & 63) as u64, ((time & 31) * 2) as u64);
    let days = days_from_civil(y, m, d);
    if days < 0 {
        return 0;
    }
    days as u64 * 86_400 + h.min(23) * 3600 + mi.min(59) * 60 + s.min(59)
}

// ---------------------------------------------------------------------------
// Names
// ---------------------------------------------------------------------------

fn sfn_checksum(short: &[u8; 11]) -> u8 {
    let mut sum = 0u8;
    for &b in short {
        sum = (sum >> 1).wrapping_add((sum & 1) << 7).wrapping_add(b);
    }
    sum
}

const LFN_OFFSETS: [usize; 13] = [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];

fn is_sfn_char(c: char) -> bool {
    c.is_ascii_uppercase() || c.is_ascii_lowercase() || c.is_ascii_digit() || "$%'-_@~`!(){}^#&".contains(c)
}

/// Reject names FAT cannot store.
fn check_name(name: &str) -> Result<(), Errno> {
    if name.is_empty() || name == "." || name == ".." || name.ends_with('.') || name.ends_with(' ') {
        return Err(EINVAL);
    }
    if name.chars().any(|c| (c as u32) < 0x20 || "\"*/:<>?\\|".contains(c)) {
        return Err(EINVAL);
    }
    if name.encode_utf16().count() > MAX_NAME_UNITS {
        return Err(ENAMETOOLONG);
    }
    Ok(())
}

/// If `name` fits an 8.3 entry as it is (possibly with the NT lower-case flags),
/// return the 11 stored bytes and the flags.
fn exact_short_name(name: &str) -> Option<([u8; 11], u8)> {
    let (base, ext) = match name.rfind('.') {
        Some(i) => (&name[..i], &name[i + 1..]),
        None => (name, ""),
    };
    if base.is_empty() || base.len() > 8 || ext.len() > 3 {
        return None;
    }
    if !base.chars().chain(ext.chars()).all(is_sfn_char) {
        return None;
    }
    let case_of = |s: &str| {
        let (lower, upper) = (s.chars().any(|c| c.is_ascii_lowercase()), s.chars().any(|c| c.is_ascii_uppercase()));
        if lower && upper { None } else { Some(lower) }
    };
    let (base_lower, ext_lower) = (case_of(base)?, case_of(ext)?);
    let mut short = [b' '; 11];
    for (i, c) in base.chars().enumerate() {
        short[i] = c.to_ascii_uppercase() as u8;
    }
    for (i, c) in ext.chars().enumerate() {
        short[8 + i] = c.to_ascii_uppercase() as u8;
    }
    let mut flags = 0;
    if base_lower {
        flags |= NT_LOWER_BASE;
    }
    if ext_lower {
        flags |= NT_LOWER_EXT;
    }
    Some((short, flags))
}

/// A generated short name `BASE~N.EXT` for a long name.
fn numeric_short_name(name: &str, n: u32) -> [u8; 11] {
    let (base, ext) = match name.rfind('.') {
        Some(i) if i > 0 => (&name[..i], &name[i + 1..]),
        _ => (name, ""),
    };
    let clean = |s: &str, limit: usize| -> Vec<u8> {
        s.chars()
            .filter(|c| *c != ' ' && *c != '.')
            .map(|c| if is_sfn_char(c) { c.to_ascii_uppercase() as u8 } else { b'_' })
            .take(limit)
            .collect()
    };
    let tail = alloc::format!("~{}", n);
    let base = clean(base, 8usize.saturating_sub(tail.len()));
    let mut short = [b' '; 11];
    short[..base.len()].copy_from_slice(&base);
    short[base.len()..base.len() + tail.len()].copy_from_slice(tail.as_bytes());
    let ext = clean(ext, 3);
    short[8..8 + ext.len()].copy_from_slice(&ext);
    short
}

/// Bytes 0x80..=0xff of a short name in OEM code page 437 (Linux's default).
const CP437: [char; 128] = [
    '\u{c7}', '\u{fc}', '\u{e9}', '\u{e2}', '\u{e4}', '\u{e0}', '\u{e5}', '\u{e7}', '\u{ea}', '\u{eb}', '\u{e8}', '\u{ef}', '\u{ee}', '\u{ec}', '\u{c4}', '\u{c5}',
    '\u{c9}', '\u{e6}', '\u{c6}', '\u{f4}', '\u{f6}', '\u{f2}', '\u{fb}', '\u{f9}', '\u{ff}', '\u{d6}', '\u{dc}', '\u{a2}', '\u{a3}', '\u{a5}', '\u{20a7}', '\u{192}',
    '\u{e1}', '\u{ed}', '\u{f3}', '\u{fa}', '\u{f1}', '\u{d1}', '\u{aa}', '\u{ba}', '\u{bf}', '\u{2310}', '\u{ac}', '\u{bd}', '\u{bc}', '\u{a1}', '\u{ab}', '\u{bb}',
    '\u{2591}', '\u{2592}', '\u{2593}', '\u{2502}', '\u{2524}', '\u{2561}', '\u{2562}', '\u{2556}', '\u{2555}', '\u{2563}', '\u{2551}', '\u{2557}', '\u{255d}', '\u{255c}', '\u{255b}', '\u{2510}',
    '\u{2514}', '\u{2534}', '\u{252c}', '\u{251c}', '\u{2500}', '\u{253c}', '\u{255e}', '\u{255f}', '\u{255a}', '\u{2554}', '\u{2569}', '\u{2566}', '\u{2560}', '\u{2550}', '\u{256c}', '\u{2567}',
    '\u{2568}', '\u{2564}', '\u{2565}', '\u{2559}', '\u{2558}', '\u{2552}', '\u{2553}', '\u{256b}', '\u{256a}', '\u{2518}', '\u{250c}', '\u{2588}', '\u{2584}', '\u{258c}', '\u{2590}', '\u{2580}',
    '\u{3b1}', '\u{df}', '\u{393}', '\u{3c0}', '\u{3a3}', '\u{3c3}', '\u{b5}', '\u{3c4}', '\u{3a6}', '\u{398}', '\u{3a9}', '\u{3b4}', '\u{221e}', '\u{3c6}', '\u{3b5}', '\u{2229}',
    '\u{2261}', '\u{b1}', '\u{2265}', '\u{2264}', '\u{2320}', '\u{2321}', '\u{f7}', '\u{2248}', '\u{b0}', '\u{2219}', '\u{b7}', '\u{221a}', '\u{207f}', '\u{b2}', '\u{25a0}', '\u{a0}',
];

fn oem_char(b: u8) -> char {
    if b < 0x80 { b as char } else { CP437[(b - 0x80) as usize] }
}

fn short_to_string(short: &[u8; 11], flags: u8) -> String {
    let mut base: String = short[..8].iter().map(|&b| oem_char(b)).collect();
    let mut ext: String = short[8..].iter().map(|&b| oem_char(b)).collect();
    base = base.trim_end().into();
    ext = ext.trim_end().into();
    if flags & NT_LOWER_BASE != 0 {
        base = base.to_lowercase();
    }
    if flags & NT_LOWER_EXT != 0 {
        ext = ext.to_lowercase();
    }
    if ext.is_empty() { base } else { alloc::format!("{}.{}", base, ext) }
}

// ---------------------------------------------------------------------------
// In-memory state
// ---------------------------------------------------------------------------

struct Node {
    parent: u64,
    name: String,
    short: [u8; 11],
    nt_flags: u8,
    attr: u8,
    first: u32,
    /// On-disk size (directories: 0).
    size: u32,
    is_dir: bool,
    /// Index (in the parent's directory stream) of the first entry belonging
    /// to this name, and how many entries it uses (long-name entries + the 8.3 entry).
    entry_index: u32,
    entry_count: u32,
    /// Cluster chain, loaded on first use.
    chain: Option<Vec<u32>>,
    mtime: u64,
}

struct State {
    fat: Vec<u8>,
    fat_dirty: Vec<u64>,
    free_clusters: u32,
    next_free: u32,
    nodes: BTreeMap<u64, Node>,
    next_id: u64,
    orphans: BTreeSet<u64>,
}

pub struct Fat {
    disk: Arc<dyn BlockDevice>,
    g: Geometry,
    read_only: bool,
    state: Spinlock<State>,
}

impl State {
    fn mark_dirty(&mut self, byte: usize) {
        let sector = byte / SECTOR as usize;
        let (word, bit) = (sector / 64, sector % 64);
        if let Some(w) = self.fat_dirty.get_mut(word) {
            *w |= 1 << bit;
        }
    }

    fn get(&self, g: &Geometry, n: u32) -> u32 {
        let n = n as usize;
        match g.variant {
            Variant::Fat12 => {
                let o = n + n / 2;
                let v = le16(&self.fat, o) as u32;
                if n & 1 == 1 { v >> 4 } else { v & 0xfff }
            }
            Variant::Fat16 => le16(&self.fat, n * 2) as u32,
            Variant::Fat32 => le32(&self.fat, n * 4) & 0x0fff_ffff,
        }
    }

    fn set(&mut self, g: &Geometry, n: u32, value: u32) {
        let n = n as usize;
        match g.variant {
            Variant::Fat12 => {
                let o = n + n / 2;
                let old = le16(&self.fat, o);
                let new = if n & 1 == 1 { (old & 0x000f) | ((value as u16 & 0xfff) << 4) } else { (old & 0xf000) | (value as u16 & 0xfff) };
                self.fat[o..o + 2].copy_from_slice(&new.to_le_bytes());
                self.mark_dirty(o);
                self.mark_dirty(o + 1);
            }
            Variant::Fat16 => {
                self.fat[n * 2..n * 2 + 2].copy_from_slice(&(value as u16).to_le_bytes());
                self.mark_dirty(n * 2);
            }
            Variant::Fat32 => {
                // The top four bits are reserved and preserved.
                let old = le32(&self.fat, n * 4);
                let new = (old & 0xf000_0000) | (value & 0x0fff_ffff);
                self.fat[n * 4..n * 4 + 4].copy_from_slice(&new.to_le_bytes());
                self.mark_dirty(n * 4);
            }
        }
    }
}

impl Fat {
    fn read(&self, offset: u64, len: usize) -> Result<Vec<u8>, Errno> {
        let mut buf = Vec::new();
        buf.try_reserve_exact(len).map_err(|_| ENOMEM)?;
        buf.resize(len, 0);
        self.disk.read(offset, &mut buf)?;
        Ok(buf)
    }

    fn write(&self, offset: u64, data: &[u8]) -> Result<(), Errno> {
        self.disk.write(offset, data)
    }

    fn writable(&self) -> Result<(), Errno> {
        if self.read_only { Err(EROFS) } else { Ok(()) }
    }

    /// The cluster chain starting at `first`, validated, at most `limit` long.
    fn walk_chain(&self, st: &State, first: u32, limit: usize) -> Result<Vec<u32>, Errno> {
        let mut chain = Vec::new();
        let mut c = first;
        while c != 0 {
            if !self.g.valid_cluster(c) || chain.len() >= limit {
                return Err(EIO);
            }
            chain.push(c);
            let next = st.get(&self.g, c);
            if next >= self.g.eoc_min() {
                break;
            }
            if next == 0 || next == self.g.bad() {
                return Err(EIO); // chain runs into free or bad space
            }
            c = next;
        }
        Ok(chain)
    }

    fn max_chain(&self) -> usize {
        self.g.clusters as usize
    }

    /// Load (and remember) the chain of `id`.
    fn chain_of<'a>(&self, st: &'a mut State, id: u64) -> Result<&'a [u32], Errno> {
        let first = {
            let node = st.nodes.get(&id).ok_or(ENOENT)?;
            if node.chain.is_some() {
                return Ok(st.nodes.get(&id).and_then(|n| n.chain.as_deref()).unwrap_or(&[]));
            }
            node.first
        };
        let chain = self.walk_chain(st, first, self.max_chain())?;
        let node = st.nodes.get_mut(&id).ok_or(ENOENT)?;
        node.chain = Some(chain);
        Ok(node.chain.as_deref().unwrap_or(&[]))
    }

    fn alloc_cluster(&self, st: &mut State) -> Result<u32, Errno> {
        if st.free_clusters == 0 {
            return Err(ENOSPC);
        }
        let total = self.g.clusters;
        let mut c = st.next_free.max(2);
        for _ in 0..total {
            if c >= total + 2 {
                c = 2;
            }
            if st.get(&self.g, c) == 0 {
                st.set(&self.g, c, self.g.eoc());
                st.free_clusters -= 1;
                st.next_free = c + 1;
                return Ok(c);
            }
            c += 1;
        }
        Err(ENOSPC)
    }

    fn free_chain(&self, st: &mut State, chain: &[u32]) {
        for &c in chain {
            st.set(&self.g, c, 0);
            st.free_clusters += 1;
            if c < st.next_free {
                st.next_free = c;
            }
        }
    }

    // --- directories as byte streams --------------------------------------

    /// Disk segments (offset, length) making up directory `id`.
    fn dir_segments(&self, st: &mut State, id: u64) -> Result<Vec<(u64, usize)>, Errno> {
        if id == ROOT_ID && self.g.variant != Variant::Fat32 {
            return Ok(alloc::vec![(self.g.root_offset, self.g.root_entries as usize * ENTRY)]);
        }
        let chain = self.chain_of(st, id)?.to_vec();
        let mut segs: Vec<(u64, usize)> = Vec::new();
        for c in chain {
            let off = self.g.cluster_offset(c);
            match segs.last_mut() {
                Some((o, l)) if *o + *l as u64 == off => *l += self.g.cluster_bytes as usize,
                _ => segs.push((off, self.g.cluster_bytes as usize)),
            }
        }
        Ok(segs)
    }

    fn seg_read(&self, segs: &[(u64, usize)], mut at: usize, len: usize) -> Result<Vec<u8>, Errno> {
        let mut out = Vec::new();
        out.try_reserve_exact(len).map_err(|_| ENOMEM)?;
        let mut remaining = len;
        for &(off, seg_len) in segs {
            if at >= seg_len {
                at -= seg_len;
                continue;
            }
            let n = (seg_len - at).min(remaining);
            out.extend_from_slice(&self.read(off + at as u64, n)?);
            remaining -= n;
            at = 0;
            if remaining == 0 {
                break;
            }
        }
        if remaining != 0 {
            return Err(EIO);
        }
        Ok(out)
    }

    fn seg_write(&self, segs: &[(u64, usize)], mut at: usize, data: &[u8]) -> Result<(), Errno> {
        let mut done = 0;
        for &(off, seg_len) in segs {
            if at >= seg_len {
                at -= seg_len;
                continue;
            }
            let n = (seg_len - at).min(data.len() - done);
            self.write(off + at as u64, &data[done..done + n])?;
            done += n;
            at = 0;
            if done == data.len() {
                break;
            }
        }
        if done != data.len() {
            return Err(EIO);
        }
        Ok(())
    }

    fn dir_bytes(&self, st: &mut State, id: u64) -> Result<Vec<u8>, Errno> {
        let segs = self.dir_segments(st, id)?;
        let total: usize = segs.iter().map(|s| s.1).sum();
        if total > MAX_DIR_ENTRIES * ENTRY {
            return Err(EIO);
        }
        self.seg_read(&segs, 0, total)
    }

    /// Find `count` consecutive free entries in directory `id`, growing the
    /// directory if necessary.  Returns the index of the first.
    fn find_free_entries(&self, st: &mut State, id: u64, count: usize) -> Result<u32, Errno> {
        let bytes = self.dir_bytes(st, id)?;
        let entries = bytes.len() / ENTRY;
        let mut run = 0usize;
        for i in 0..entries {
            let first = bytes[i * ENTRY];
            if first == 0x00 || first == 0xe5 {
                run += 1;
                if run == count {
                    return Ok((i + 1 - count) as u32);
                }
            } else {
                run = 0;
            }
        }
        // Not enough room: a fixed root directory cannot grow, others get a new cluster.
        if id == ROOT_ID && self.g.variant != Variant::Fat32 {
            return Err(ENOSPC);
        }
        let per_cluster = self.g.cluster_bytes as usize / ENTRY;
        if entries + per_cluster > MAX_DIR_ENTRIES {
            return Err(ENOSPC);
        }
        // The free run at the very end counts towards the new request.
        let trailing = run.min(count);
        let new = self.alloc_cluster(st)?;
        self.write(self.g.cluster_offset(new), &alloc::vec![0u8; self.g.cluster_bytes as usize])?;
        let last = *self.chain_of(st, id)?.last().ok_or(EIO)?;
        st.set(&self.g, last, new);
        if let Some(chain) = st.nodes.get_mut(&id).and_then(|n| n.chain.as_mut()) {
            chain.push(new);
        }
        Ok((entries - trailing) as u32)
    }
}

// ---------------------------------------------------------------------------
// Directory entries
// ---------------------------------------------------------------------------

struct Parsed {
    name: String,
    short: [u8; 11],
    nt_flags: u8,
    attr: u8,
    first: u32,
    size: u32,
    mtime: u64,
    entry_index: u32,
    entry_count: u32,
}

fn parse_directory(bytes: &[u8], fat32: bool) -> Vec<Parsed> {
    let mut out = Vec::new();
    // Long-name pieces in disk order (highest sequence first).
    let mut parts: Vec<[u16; 13]> = Vec::new();
    let (mut lfn_start, mut next_seq, mut lfn_sum) = (0usize, 0u8, 0u8);
    for i in 0..bytes.len() / ENTRY {
        let e = &bytes[i * ENTRY..(i + 1) * ENTRY];
        match e[0] {
            0x00 => break,
            0xe5 => {
                parts.clear();
                next_seq = 0;
                continue;
            }
            _ => {}
        }
        let attr = e[11];
        if attr & 0x3f == ATTR_LFN {
            let (ord, seq) = (e[0], e[0] & 0x3f);
            if ord & 0x40 != 0 {
                parts.clear();
                lfn_start = i;
                lfn_sum = e[13];
                next_seq = seq; // this entry is checked below like the rest
            } else if next_seq == 0 || seq != next_seq || e[13] != lfn_sum {
                parts.clear();
                next_seq = 0;
                continue;
            }
            if seq == 0 || parts.len() >= 20 {
                parts.clear();
                next_seq = 0;
                continue;
            }
            let mut chunk = [0u16; 13];
            for (k, &o) in LFN_OFFSETS.iter().enumerate() {
                chunk[k] = le16(e, o);
            }
            parts.push(chunk);
            next_seq = seq - 1;
            continue;
        }
        if attr & ATTR_VOLUME != 0 {
            parts.clear();
            next_seq = 0;
            continue; // the volume label
        }
        let mut short: [u8; 11] = e[..11].try_into().unwrap();
        if short[0] == b'.' {
            parts.clear();
            next_seq = 0;
            continue; // "." and ".."
        }
        if short[0] == 0x05 {
            short[0] = 0xe5;
        }
        let nt_flags = e[12];
        let (mut name, mut entry_index) = (short_to_string(&short, nt_flags), i);
        if !parts.is_empty() && next_seq == 0 && sfn_checksum(&short) == lfn_sum {
            let units: Vec<u16> = parts
                .iter()
                .rev()
                .flat_map(|p| p.iter().copied())
                .take_while(|&u| u != 0)
                .collect();
            if let Ok(long) = String::from_utf16(&units) {
                if check_name(&long).is_ok() {
                    name = long;
                    entry_index = lfn_start;
                }
            }
        }
        parts.clear();
        next_seq = 0;
        let high = if fat32 { le16(e, 20) as u32 } else { 0 };
        out.push(Parsed {
            name,
            short,
            nt_flags,
            attr,
            first: high << 16 | le16(e, 26) as u32,
            size: le32(e, 28),
            mtime: from_fat_time(le16(e, 24), le16(e, 22)),
            entry_index: entry_index as u32,
            entry_count: (i - entry_index + 1) as u32,
        });
    }
    out
}

/// The 32-byte 8.3 entry.
fn make_sfn(short: &[u8; 11], nt_flags: u8, attr: u8, first: u32, size: u32, mtime: u64) -> [u8; 32] {
    let mut e = [0u8; 32];
    e[..11].copy_from_slice(short);
    if e[0] == 0xe5 {
        e[0] = 0x05;
    }
    e[11] = attr;
    e[12] = nt_flags;
    let (date, time) = to_fat_time(mtime);
    for (o, v) in [(14, time), (16, date), (18, date), (22, time), (24, date)] {
        e[o..o + 2].copy_from_slice(&v.to_le_bytes());
    }
    e[20..22].copy_from_slice(&((first >> 16) as u16).to_le_bytes());
    e[26..28].copy_from_slice(&(first as u16).to_le_bytes());
    e[28..32].copy_from_slice(&size.to_le_bytes());
    e
}

/// Directory entries for `name`: the long-name entries (highest sequence
/// first) followed by the 8.3 entry.
fn encode_entries(name: &str, sfn: [u8; 32], with_lfn: bool) -> Vec<u8> {
    let mut out = Vec::new();
    if with_lfn {
        let units: Vec<u16> = name.encode_utf16().collect();
        let n = units.len().div_ceil(13);
        let short: [u8; 11] = sfn[..11].try_into().unwrap();
        let sum = sfn_checksum(&short);
        for seq in (1..=n).rev() {
            let mut e = [0u8; 32];
            e[0] = seq as u8 | if seq == n { 0x40 } else { 0 };
            e[11] = ATTR_LFN;
            e[13] = sum;
            for (k, &o) in LFN_OFFSETS.iter().enumerate() {
                let idx = (seq - 1) * 13 + k;
                let unit = match idx.cmp(&units.len()) {
                    core::cmp::Ordering::Less => units[idx],
                    core::cmp::Ordering::Equal => 0x0000,
                    core::cmp::Ordering::Greater => 0xffff,
                };
                e[o..o + 2].copy_from_slice(&unit.to_le_bytes());
            }
            out.extend_from_slice(&e);
        }
    }
    out.extend_from_slice(&sfn);
    out
}

fn same_name(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b) || a.to_lowercase() == b.to_lowercase()
}

// ---------------------------------------------------------------------------
// Mounting
// ---------------------------------------------------------------------------

const BOOT_SIGNATURE: [u8; 2] = [0x55, 0xaa];

fn parse_boot_sector(boot: &[u8], capacity: u64) -> Result<Geometry, Errno> {
    if boot.len() < 512 || boot[510..512] != BOOT_SIGNATURE {
        return Err(EINVAL);
    }
    let bps = le16(boot, 11) as u64;
    let spc = boot[13] as u64;
    let reserved = le16(boot, 14) as u64;
    let nfats = boot[16] as u64;
    let root_entries = le16(boot, 17) as u64;
    let total = if le16(boot, 19) != 0 { le16(boot, 19) as u64 } else { le32(boot, 32) as u64 };
    let fat16_sectors = le16(boot, 22) as u64;
    let fat_sectors = if fat16_sectors != 0 { fat16_sectors } else { le32(boot, 36) as u64 };
    if !matches!(bps, 512 | 1024 | 2048 | 4096)
        || spc == 0
        || !spc.is_power_of_two()
        || spc * bps > 65_536
        || reserved == 0
        || !(1..=2).contains(&nfats)
        || fat_sectors == 0
        || total == 0
    {
        return Err(EINVAL);
    }
    if total.checked_mul(bps).ok_or(EINVAL)? > capacity {
        return Err(EINVAL); // the volume claims to be larger than its device
    }
    let root_sectors = (root_entries * 32).div_ceil(bps);
    let overhead = reserved + nfats * fat_sectors + root_sectors;
    let data_sectors = total.checked_sub(overhead).ok_or(EINVAL)?;
    let clusters = data_sectors / spc;
    if clusters == 0 || clusters > 0x0fff_fff0 {
        return Err(EINVAL);
    }
    let fat32_layout = fat16_sectors == 0 && root_entries == 0;
    let variant = if fat32_layout {
        Variant::Fat32
    } else if clusters < 4085 {
        Variant::Fat12
    } else {
        Variant::Fat16
    };
    let fat_bytes = fat_sectors * bps;
    let need = match variant {
        Variant::Fat12 => (clusters + 2) * 3 / 2 + 1,
        Variant::Fat16 => (clusters + 2) * 2,
        Variant::Fat32 => (clusters + 2) * 4,
    };
    if fat_bytes > MAX_FAT_BYTES || fat_bytes < need {
        return Err(EINVAL);
    }
    let (root_cluster, fsinfo_offset) = if variant == Variant::Fat32 {
        let root = le32(boot, 44);
        let fsinfo = le16(boot, 48) as u64;
        ((root), (fsinfo != 0 && fsinfo < reserved).then_some(fsinfo * bps))
    } else {
        (0, None)
    };
    let g = Geometry {
        variant,
        bytes_per_sector: bps,
        cluster_bytes: spc * bps,
        fat_offset: reserved * bps,
        fat_bytes,
        nfats,
        root_offset: (reserved + nfats * fat_sectors) * bps,
        root_entries,
        data_offset: (overhead) * bps,
        clusters: clusters as u32,
        root_cluster,
        fsinfo_offset,
    };
    if variant == Variant::Fat32 && !g.valid_cluster(root_cluster) {
        return Err(EINVAL);
    }
    Ok(g)
}

struct Walk<'a> {
    fat: &'a Fat,
    created: usize,
    skipped: usize,
    visited_dirs: BTreeSet<u32>,
    /// (parent id, node id), parents always before their children.
    order: Vec<(u64, u64)>,
}

impl Walk<'_> {
    fn directory(&mut self, st: &mut State, dir: u64, depth: u32) {
        if depth > MAX_DEPTH {
            self.skipped += 1;
            return;
        }
        let Ok(bytes) = self.fat.dir_bytes(st, dir) else {
            println!("fat: unreadable directory (id {}), skipped", dir);
            self.skipped += 1;
            return;
        };
        let mut seen: Vec<String> = Vec::new();
        for p in parse_directory(&bytes, self.fat.g.variant == Variant::Fat32) {
            if self.created >= MAX_ENTRIES {
                println!("fat: too many entries, the rest is ignored");
                return;
            }
            let is_dir = p.attr & ATTR_DIR != 0;
            let bad = (p.first != 0 && !self.fat.g.valid_cluster(p.first)) || (is_dir && p.first == 0) || (!is_dir && p.size > 0 && p.first == 0);
            if bad || seen.iter().any(|n| same_name(n, &p.name)) {
                println!("fat: damaged or duplicate entry \"{}\" skipped", p.name);
                self.skipped += 1;
                continue;
            }
            seen.push(p.name.clone());
            let id = st.next_id;
            st.next_id += 1;
            st.nodes.insert(
                id,
                Node {
                    parent: dir,
                    name: p.name,
                    short: p.short,
                    nt_flags: p.nt_flags,
                    attr: p.attr,
                    first: p.first,
                    size: if is_dir { 0 } else { p.size },
                    is_dir,
                    entry_index: p.entry_index,
                    entry_count: p.entry_count,
                    chain: None,
                    mtime: p.mtime,
                },
            );
            self.created += 1;
            self.order.push((dir, id));
            // Each directory is entered once; that also defeats loops.
            if is_dir && self.visited_dirs.insert(p.first) {
                self.directory(st, id, depth + 1);
            } else if is_dir {
                self.skipped += 1;
            }
        }
    }
}

fn perm_for(attr: u8, is_dir: bool) -> u32 {
    match (is_dir, attr & ATTR_READONLY != 0) {
        (true, false) => 0o755,
        (true, true) => 0o555,
        (false, false) => 0o644,
        (false, true) => 0o444,
    }
}

/// Mount the FAT volume on `disk`.  Returns the root directory and the backend.
pub fn mount(disk: Arc<dyn BlockDevice>, read_only: bool, dev: u32) -> Result<(Arc<Inode>, Arc<dyn FsBackend>), Errno> {
    let capacity = disk.capacity_sectors() * SECTOR;
    let mut boot = alloc::vec![0u8; 512];
    disk.read(0, &mut boot)?;
    let g = parse_boot_sector(&boot, capacity)?;
    let mut fat = alloc::vec![];
    fat.try_reserve_exact(g.fat_bytes as usize).map_err(|_| ENOMEM)?;
    fat.resize(g.fat_bytes as usize, 0);
    disk.read(g.fat_offset, &mut fat)?;
    let mut st = State {
        fat,
        fat_dirty: alloc::vec![0u64; (g.fat_bytes as usize / SECTOR as usize).div_ceil(64) + 1],
        free_clusters: 0,
        next_free: 2,
        nodes: BTreeMap::new(),
        next_id: ROOT_ID + 1,
        orphans: BTreeSet::new(),
    };
    st.free_clusters = (2..g.clusters + 2).filter(|&c| st.get(&g, c) == 0).count() as u32;
    st.nodes.insert(
        ROOT_ID,
        Node {
            parent: 0,
            name: String::new(),
            short: [b' '; 11],
            nt_flags: 0,
            attr: ATTR_DIR,
            first: g.root_cluster,
            size: 0,
            is_dir: true,
            entry_index: 0,
            entry_count: 0,
            chain: None,
            mtime: 0,
        },
    );
    let this = Arc::new(Fat { disk, g, read_only, state: Spinlock::new(st) });
    // Phase 1: read every directory (state locked), remembering the tree shape.
    let (order, skipped) = {
        let mut st = this.state.lock();
        let mut walk = Walk { fat: &this, created: 0, skipped: 0, visited_dirs: BTreeSet::new(), order: Vec::new() };
        if g.variant == Variant::Fat32 {
            walk.visited_dirs.insert(g.root_cluster);
        }
        walk.directory(&mut st, ROOT_ID, 0);
        (walk.order, walk.skipped)
    };
    // The volume stays "dirty" while mounted writable so a crash is noticed.
    if !read_only {
        this.set_clean_flag(false)?;
    }
    // Phase 2: build the in-memory tree (state unlocked: this calls into ramfs).
    let backend: Arc<dyn FsBackend> = this.clone();
    let root = Inode::new_backed(ramfs::new_dir(), 0o755, 0, 0, FAT_EPOCH, dev, DiskLink { fs: backend.clone(), ino: ROOT_ID })?;
    let mut dirs: BTreeMap<u64, Arc<Inode>> = BTreeMap::new();
    dirs.insert(ROOT_ID, root.clone());
    for (parent, id) in &order {
        let (name, attr, size, is_dir, first, mtime) = {
            let st = this.state.lock();
            let n = &st.nodes[id];
            (n.name.clone(), n.attr, n.size, n.is_dir, n.first, n.mtime)
        };
        let Some(parent_inode) = dirs.get(parent).cloned() else { continue };
        let kind = if is_dir {
            ramfs::new_dir()
        } else if size > 0 && first != 0 {
            Kind::File(Spinlock::new(FileData::from_source(size as u64, Arc::new(FatFile { fs: this.clone(), id: *id }))))
        } else {
            ramfs::new_file()
        };
        let inode = Inode::new_backed(kind, perm_for(attr, is_dir), 0, 0, mtime, dev, DiskLink { fs: backend.clone(), ino: *id })?;
        ramfs::attach(&parent_inode, &name, inode.clone())?;
        if is_dir {
            dirs.insert(*id, inode);
        }
    }
    let st = this.state.lock();
    println!(
        "fat: {:?}, {} KiB clusters, {} clusters ({} free), {} entries{}{}",
        g.variant,
        g.cluster_bytes / 1024,
        g.clusters,
        st.free_clusters,
        order.len(),
        if skipped > 0 { alloc::format!(", {} skipped", skipped) } else { String::new() },
        if read_only { ", read-only" } else { "" }
    );
    drop(st);
    Ok((root, backend))
}

impl Fat {
    /// Write the changed pieces of the FAT to every FAT copy.
    fn flush_fat(&self, st: &mut State) -> Result<(), Errno> {
        for (word, bits) in st.fat_dirty.clone().into_iter().enumerate() {
            if bits == 0 {
                continue;
            }
            for bit in 0..64 {
                if bits & (1 << bit) == 0 {
                    continue;
                }
                let sector = word * 64 + bit;
                let start = sector * SECTOR as usize;
                if start >= st.fat.len() {
                    continue;
                }
                let end = (start + SECTOR as usize).min(st.fat.len());
                for copy in 0..self.g.nfats {
                    self.write(self.g.fat_offset + copy * self.g.fat_bytes + start as u64, &st.fat[start..end])?;
                }
            }
        }
        for w in st.fat_dirty.iter_mut() {
            *w = 0;
        }
        Ok(())
    }

    /// FAT[1] holds the "volume was shut down cleanly" flag (FAT16 and FAT32).
    fn set_clean_flag(&self, clean: bool) -> Result<(), Errno> {
        let mut st = self.state.lock();
        let mask = match self.g.variant {
            Variant::Fat12 => return Ok(()),
            Variant::Fat16 => 0x8000u32,
            Variant::Fat32 => 0x0800_0000,
        };
        let value = match self.g.variant {
            Variant::Fat32 => le32(&st.fat, 4),
            _ => le16(&st.fat, 2) as u32,
        };
        let new = if clean { value | mask } else { value & !mask };
        if new != value {
            match self.g.variant {
                Variant::Fat32 => st.fat[4..8].copy_from_slice(&new.to_le_bytes()),
                _ => st.fat[2..4].copy_from_slice(&(new as u16).to_le_bytes()),
            }
            st.mark_dirty(4);
            self.flush_fat(&mut st)?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// File contents
// ---------------------------------------------------------------------------

struct FatFile {
    fs: Arc<Fat>,
    id: u64,
}

impl Fat {
    /// Disk extents (offset, length) covering `[offset, offset+len)` of a file
    /// whose cluster chain is `chain`; adjacent clusters are merged.
    fn extents(&self, chain: &[u32], offset: u64, len: u64) -> Result<Vec<(u64, usize)>, Errno> {
        let cb = self.g.cluster_bytes;
        let mut out: Vec<(u64, usize)> = Vec::new();
        let (mut pos, end) = (offset, offset.checked_add(len).ok_or(EIO)?);
        while pos < end {
            let k = (pos / cb) as usize;
            let c = *chain.get(k).ok_or(EIO)?;
            let within = pos % cb;
            let n = (cb - within).min(end - pos);
            let disk = self.g.cluster_offset(c) + within;
            match out.last_mut() {
                Some((o, l)) if *o + *l as u64 == disk => *l += n as usize,
                _ => out.push((disk, n as usize)),
            }
            pos += n;
        }
        Ok(out)
    }

    fn read_file(&self, chain: &[u32], offset: u64, out: &mut [u8]) -> Result<(), Errno> {
        let mut done = 0;
        for (disk, len) in self.extents(chain, offset, out.len() as u64)? {
            self.disk.read(disk, &mut out[done..done + len])?;
            done += len;
        }
        Ok(())
    }

    fn write_file(&self, chain: &[u32], offset: u64, data: &[u8]) -> Result<(), Errno> {
        let mut done = 0;
        for (disk, len) in self.extents(chain, offset, data.len() as u64)? {
            self.write(disk, &data[done..done + len])?;
            done += len;
        }
        Ok(())
    }

    fn zero_file(&self, chain: &[u32], from: u64, to: u64) -> Result<(), Errno> {
        if to <= from {
            return Ok(());
        }
        let zeros = alloc::vec![0u8; 64 << 10];
        for (disk, len) in self.extents(chain, from, to - from)? {
            let mut at = 0;
            while at < len {
                let n = (len - at).min(zeros.len());
                self.write(disk + at as u64, &zeros[..n])?;
                at += n;
            }
        }
        Ok(())
    }
}

impl PageSource for FatFile {
    fn read_page(&self, index: u64, buf: &mut [u8]) -> Result<(), Errno> {
        self.read_pages(index, &mut [buf])
    }

    fn read_pages(&self, index: u64, pages: &mut [&mut [u8]]) -> Result<(), Errno> {
        let fs = &self.fs;
        let mut st = fs.state.lock();
        let size = st.nodes.get(&self.id).ok_or(ENOENT)?.size as u64;
        let start = index * PAGE as u64;
        if start >= size {
            return Ok(());
        }
        let want = (size - start).min((pages.len() * PAGE) as u64) as usize;
        let chain = fs.chain_of(&mut st, self.id)?.to_vec();
        if (chain.len() as u64) * fs.g.cluster_bytes < size {
            return Err(EIO); // the chain is shorter than the file claims
        }
        let mut tmp = Vec::new();
        tmp.try_reserve_exact(want).map_err(|_| ENOMEM)?;
        tmp.resize(want, 0);
        fs.read_file(&chain, start, &mut tmp)?;
        for (i, chunk) in tmp.chunks(PAGE).enumerate() {
            pages[i][..chunk.len()].copy_from_slice(chunk);
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Changing the volume
// ---------------------------------------------------------------------------

impl Fat {
    /// Choose the stored short name for `name` in directory `dir`.
    /// Returns (short, NT case flags, needs long-name entries).
    fn short_name_for(&self, st: &State, dir: u64, name: &str, skip: Option<u64>) -> Result<([u8; 11], u8, bool), Errno> {
        let taken = |short: &[u8; 11]| st.nodes.iter().any(|(&id, n)| n.parent == dir && Some(id) != skip && n.short == *short);
        if let Some((short, flags)) = exact_short_name(name) {
            if taken(&short) {
                return Err(EEXIST);
            }
            return Ok((short, flags, false));
        }
        for n in 1..1_000_000u32 {
            let short = numeric_short_name(name, n);
            if !taken(&short) {
                return Ok((short, 0, true));
            }
        }
        Err(ENOSPC)
    }

    /// Location of the 8.3 entry of `id`: (directory segments, byte offset).
    fn sfn_location(&self, st: &mut State, id: u64) -> Result<(Vec<(u64, usize)>, usize), Errno> {
        let node = st.nodes.get(&id).ok_or(ENOENT)?;
        let (parent, index) = (node.parent, node.entry_index + node.entry_count - 1);
        let segs = self.dir_segments(st, parent)?;
        Ok((segs, index as usize * ENTRY))
    }

    /// Rewrite fields of the 8.3 entry of `id`.
    fn update_sfn(&self, st: &mut State, id: u64, edit: impl FnOnce(&mut [u8; 32])) -> Result<(), Errno> {
        if id == ROOT_ID {
            return Ok(());
        }
        let (segs, at) = self.sfn_location(st, id)?;
        let mut e: [u8; 32] = self.seg_read(&segs, at, ENTRY)?.try_into().map_err(|_| EIO)?;
        edit(&mut e);
        self.seg_write(&segs, at, &e)
    }

    fn mark_deleted(&self, st: &mut State, id: u64) -> Result<(), Errno> {
        let node = st.nodes.get(&id).ok_or(ENOENT)?;
        let (parent, first, count) = (node.parent, node.entry_index as usize, node.entry_count as usize);
        let segs = self.dir_segments(st, parent)?;
        let mut bytes = self.seg_read(&segs, first * ENTRY, count * ENTRY)?;
        for i in 0..count {
            bytes[i * ENTRY] = 0xe5;
        }
        self.seg_write(&segs, first * ENTRY, &bytes)
    }

    fn set_size_and_first(&self, st: &mut State, id: u64, size: u32, first: u32) -> Result<(), Errno> {
        let fat32 = self.g.variant == Variant::Fat32;
        self.update_sfn(st, id, |e| {
            e[28..32].copy_from_slice(&size.to_le_bytes());
            e[26..28].copy_from_slice(&(first as u16).to_le_bytes());
            if fat32 {
                e[20..22].copy_from_slice(&((first >> 16) as u16).to_le_bytes());
            }
        })?;
        if let Some(n) = st.nodes.get_mut(&id) {
            n.size = size;
            n.first = first;
        }
        Ok(())
    }

    /// Give a file `size` bytes: free or allocate clusters, zero what must read as zero.
    fn resize_locked(&self, st: &mut State, id: u64, size: u64) -> Result<(), Errno> {
        if size > u32::MAX as u64 {
            return Err(EFBIG);
        }
        let node = st.nodes.get(&id).ok_or(ENOENT)?;
        if node.is_dir {
            return Err(EISDIR);
        }
        let (old_size, old_first) = (node.size as u64, node.first);
        let cb = self.g.cluster_bytes;
        let mut chain = self.chain_of(st, id)?.to_vec();
        let need = size.div_ceil(cb) as usize;
        let mut first = old_first;
        if size < old_size {
            if need < chain.len() {
                let freed = chain.split_off(need);
                self.free_chain(st, &freed);
                if let Some(&last) = chain.last() {
                    st.set(&self.g, last, self.g.eoc());
                } else {
                    first = 0;
                }
            }
            // Bytes past the new end must read as zero if the file grows again.
            if size % cb != 0 {
                self.zero_file(&chain, size, (chain.len() as u64) * cb)?;
            }
        } else if size > old_size {
            // The unused tail of the current last cluster, then new clusters.
            let covered = (chain.len() as u64) * cb;
            self.zero_file(&chain, old_size, size.min(covered))?;
            let mut added: Vec<u32> = Vec::new();
            while chain.len() < need {
                let c = match self.alloc_cluster(st) {
                    Ok(c) => c,
                    Err(e) => {
                        // Give back what this call took.
                        self.free_chain(st, &added);
                        let keep = chain.len() - added.len();
                        chain.truncate(keep);
                        if let Some(&last) = chain.last() {
                            st.set(&self.g, last, self.g.eoc());
                        }
                        return Err(e);
                    }
                };
                match chain.last() {
                    Some(&last) => st.set(&self.g, last, c),
                    None => first = c,
                }
                self.write(self.g.cluster_offset(c), &alloc::vec![0u8; cb as usize])?;
                chain.push(c);
                added.push(c);
            }
        }
        if let Some(n) = st.nodes.get_mut(&id) {
            n.chain = Some(chain);
        }
        self.set_size_and_first(st, id, size as u32, first)
    }
}

impl FsBackend for Fat {
    fn fs_type(&self) -> &'static str {
        "vfat"
    }

    fn read_only(&self) -> bool {
        self.read_only
    }

    fn create(&self, dir: DiskIno, name: &str, kind: NodeType, attr: Attr, _target: Option<&str>) -> Result<DiskIno, Errno> {
        self.writable()?;
        if kind == NodeType::Symlink {
            return Err(EPERM); // FAT cannot store symbolic links
        }
        check_name(name)?;
        let mut st = self.state.lock();
        if !st.nodes.get(&dir).is_some_and(|n| n.is_dir) {
            return Err(ENOTDIR);
        }
        if st.nodes.values().any(|n| n.parent == dir && same_name(&n.name, name)) {
            return Err(EEXIST);
        }
        let (short, nt_flags, with_lfn) = self.short_name_for(&st, dir, name, None)?;
        let slots = if with_lfn { name.encode_utf16().count().div_ceil(13) + 1 } else { 1 };
        let index = self.find_free_entries(&mut st, dir, slots)?;
        let mtime = attr.mtime.unwrap_or_else(ramfs::now);
        let is_dir = kind == NodeType::Dir;
        let mut attr_byte = if is_dir { ATTR_DIR } else { 0x20 };
        if attr.perm.is_some_and(|p| p & 0o222 == 0) && !is_dir {
            attr_byte |= ATTR_READONLY;
        }
        let mut first = 0;
        if is_dir {
            first = self.alloc_cluster(&mut st)?;
            let parent_first = if dir == ROOT_ID { 0 } else { st.nodes[&dir].first };
            let mut cluster = alloc::vec![0u8; self.g.cluster_bytes as usize];
            cluster[..32].copy_from_slice(&make_sfn(b".          ", 0, ATTR_DIR, first, 0, mtime));
            cluster[32..64].copy_from_slice(&make_sfn(b"..         ", 0, ATTR_DIR, parent_first, 0, mtime));
            if let Err(e) = self.write(self.g.cluster_offset(first), &cluster) {
                self.free_chain(&mut st, &[first]);
                return Err(e);
            }
        }
        let bytes = encode_entries(name, make_sfn(&short, nt_flags, attr_byte, first, 0, mtime), with_lfn);
        let segs = self.dir_segments(&mut st, dir)?;
        if let Err(e) = self.seg_write(&segs, index as usize * ENTRY, &bytes) {
            if first != 0 {
                self.free_chain(&mut st, &[first]);
            }
            return Err(e);
        }
        let id = st.next_id;
        st.next_id += 1;
        st.nodes.insert(
            id,
            Node {
                parent: dir,
                name: name.into(),
                short,
                nt_flags,
                attr: attr_byte,
                first,
                size: 0,
                is_dir,
                entry_index: index,
                entry_count: slots as u32,
                chain: None,
                mtime,
            },
        );
        Ok(id)
    }

    fn link(&self, _dir: DiskIno, _name: &str, _ino: DiskIno) -> Result<(), Errno> {
        Err(EPERM) // no hard links on FAT
    }

    fn unlink(&self, dir: DiskIno, _name: &str, ino: DiskIno, is_dir: bool) -> Result<(), Errno> {
        self.writable()?;
        let mut st = self.state.lock();
        let node = st.nodes.get(&ino).ok_or(ENOENT)?;
        if node.parent != dir || node.is_dir != is_dir {
            return Err(EIO);
        }
        self.mark_deleted(&mut st, ino)?;
        if is_dir {
            // Empty (the caller checked) and never reopened: free it now.
            let chain = self.chain_of(&mut st, ino)?.to_vec();
            self.free_chain(&mut st, &chain);
            st.nodes.remove(&ino);
        } else {
            // The data stays until the last open file is closed (`release`);
            // meanwhile the name no longer belongs to any directory.
            st.orphans.insert(ino);
            if let Some(n) = st.nodes.get_mut(&ino) {
                n.parent = 0;
            }
        }
        Ok(())
    }

    fn rename(
        &self,
        old_dir: DiskIno,
        _old_name: &str,
        new_dir: DiskIno,
        new_name: &str,
        ino: DiskIno,
        replaced: Option<DiskIno>,
    ) -> Result<(), Errno> {
        self.writable()?;
        check_name(new_name)?;
        let mut st = self.state.lock();
        let node = st.nodes.get(&ino).ok_or(ENOENT)?;
        if node.parent != old_dir {
            return Err(EIO);
        }
        let (is_dir, attr_byte, first, size) = (node.is_dir, node.attr, node.first, node.size);
        if !st.nodes.get(&new_dir).is_some_and(|n| n.is_dir) {
            return Err(ENOTDIR);
        }
        // Another entry that differs only in case would be the same name on FAT.
        if st.nodes.iter().any(|(&id, n)| {
            n.parent == new_dir && id != ino && Some(id) != replaced && same_name(&n.name, new_name)
        }) {
            return Err(EEXIST);
        }
        // The replaced name's entries go first; its data is freed at release.
        if let Some(r) = replaced {
            self.mark_deleted(&mut st, r)?;
            if st.nodes.get(&r).is_some_and(|n| n.is_dir) {
                let chain = self.chain_of(&mut st, r)?.to_vec();
                self.free_chain(&mut st, &chain);
                st.nodes.remove(&r);
            } else {
                st.orphans.insert(r);
                if let Some(n) = st.nodes.get_mut(&r) {
                    n.parent = 0;
                }
            }
        }
        let mtime = st.nodes[&ino].mtime;
        let (short, nt_flags, with_lfn) = self.short_name_for(&st, new_dir, new_name, Some(ino))?;
        let slots = if with_lfn { new_name.encode_utf16().count().div_ceil(13) + 1 } else { 1 };
        let index = self.find_free_entries(&mut st, new_dir, slots)?;
        let bytes = encode_entries(new_name, make_sfn(&short, nt_flags, attr_byte, first, size, mtime), with_lfn);
        let segs = self.dir_segments(&mut st, new_dir)?;
        self.seg_write(&segs, index as usize * ENTRY, &bytes)?;
        self.mark_deleted(&mut st, ino)?;
        if is_dir && new_dir != old_dir {
            // ".." must point at the new parent (0 stands for the root).
            let parent_first = if new_dir == ROOT_ID { 0 } else { st.nodes[&new_dir].first };
            let own = self.dir_segments(&mut st, ino)?;
            let mut entry: [u8; 32] = self.seg_read(&own, ENTRY, ENTRY)?.try_into().map_err(|_| EIO)?;
            entry[20..22].copy_from_slice(&((parent_first >> 16) as u16).to_le_bytes());
            entry[26..28].copy_from_slice(&(parent_first as u16).to_le_bytes());
            self.seg_write(&own, ENTRY, &entry)?;
        }
        let n = st.nodes.get_mut(&ino).ok_or(ENOENT)?;
        n.parent = new_dir;
        n.name = new_name.into();
        n.short = short;
        n.nt_flags = nt_flags;
        n.entry_index = index;
        n.entry_count = slots as u32;
        Ok(())
    }

    fn set_attr(&self, ino: DiskIno, attr: Attr) -> Result<(), Errno> {
        self.writable()?;
        let mut st = self.state.lock();
        if ino == ROOT_ID {
            return Ok(());
        }
        let readonly = attr.perm.map(|p| p & 0o222 == 0);
        self.update_sfn(&mut st, ino, |e| {
            if let Some(t) = attr.mtime {
                let (date, time) = to_fat_time(t);
                e[22..24].copy_from_slice(&time.to_le_bytes());
                e[24..26].copy_from_slice(&date.to_le_bytes());
                e[18..20].copy_from_slice(&date.to_le_bytes());
            }
            match readonly {
                Some(true) => e[11] |= ATTR_READONLY,
                Some(false) => e[11] &= !ATTR_READONLY,
                None => {}
            }
        })?;
        if let Some(n) = st.nodes.get_mut(&ino) {
            if let Some(t) = attr.mtime {
                n.mtime = t;
            }
            match readonly {
                Some(true) => n.attr |= ATTR_READONLY,
                Some(false) => n.attr &= !ATTR_READONLY,
                None => {}
            }
        }
        Ok(()) // owner and group cannot be stored on FAT; they are ignored
    }

    fn write_pages(&self, ino: DiskIno, size: u64, pages: &[(u64, &[u8])]) -> Result<(), Errno> {
        self.writable()?;
        if size > u32::MAX as u64 {
            return Err(EFBIG);
        }
        let mut st = self.state.lock();
        let on_disk = st.nodes.get(&ino).ok_or(ENOENT)?.size as u64;
        if size != on_disk {
            // Grow (or shrink) first: new clusters are zeroed, so unwritten
            // ranges read as zeros and the dirty pages then overwrite them.
            self.resize_locked(&mut st, ino, size)?;
        }
        let chain = self.chain_of(&mut st, ino)?.to_vec();
        // Merge consecutive pages into larger writes.
        let mut i = 0;
        while i < pages.len() {
            let start = pages[i].0;
            let mut buf: Vec<u8> = Vec::new();
            let mut next = start;
            while i < pages.len() && pages[i].0 == next && buf.len() < (256 << 10) {
                buf.extend_from_slice(pages[i].1);
                next += 1;
                i += 1;
            }
            let at = start * PAGE as u64;
            if at >= size {
                continue;
            }
            let n = ((size - at) as usize).min(buf.len());
            self.write_file(&chain, at, &buf[..n])?;
        }
        Ok(())
    }

    fn truncate(&self, ino: DiskIno, size: u64) -> Result<(), Errno> {
        self.writable()?;
        let mut st = self.state.lock();
        self.resize_locked(&mut st, ino, size)
    }

    fn release(&self, ino: DiskIno) {
        let mut st = self.state.lock();
        if st.orphans.remove(&ino) {
            if let Some(node) = st.nodes.remove(&ino) {
                // No disk I/O here: the FAT is written at the next sync.
                let chain = match node.chain {
                    Some(c) => c,
                    None => self.walk_chain(&st, node.first, self.max_chain()).unwrap_or_default(),
                };
                self.free_chain(&mut st, &chain);
            }
        }
    }

    fn sync(&self) -> Result<(), Errno> {
        if self.read_only {
            return Ok(());
        }
        let mut st = self.state.lock();
        self.flush_fat(&mut st)?;
        if let Some(off) = self.g.fsinfo_offset {
            let mut sector = self.read(off, 512)?;
            if le32(&sector, 0) == 0x4161_5252 && le32(&sector, 484) == 0x6141_7272 {
                sector[488..492].copy_from_slice(&st.free_clusters.to_le_bytes());
                sector[492..496].copy_from_slice(&st.next_free.to_le_bytes());
                self.write(off, &sector)?;
            }
        }
        drop(st);
        self.disk.flush()
    }

    fn stats(&self) -> FsStats {
        let st = self.state.lock();
        FsStats {
            magic: MSDOS_MAGIC,
            block_size: self.g.cluster_bytes,
            blocks: self.g.clusters as u64,
            blocks_free: st.free_clusters as u64,
            blocks_available: st.free_clusters as u64,
            files: 0,
            files_free: 0,
            name_max: 255,
        }
    }

    fn unmount(&self) {
        if !self.read_only {
            let _ = self.set_clean_flag(true);
            let _ = self.disk.flush();
        }
    }
}
