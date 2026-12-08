// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! exFAT, read and write (SD cards above 32 GB, USB sticks, Windows/macOS media).
//!
//! Like the FAT driver, the directory tree lives in memory and changes are
//! written through; file data goes through the page cache.
//!
//! Design notes
//! * Boot region: checksum over sectors 0..10 is verified (the backup region
//!   at sectors 12..23 is used, read-only, if the main one is damaged).
//! * The allocation bitmap decides which clusters are free; the FAT only holds
//!   chains.  Files whose `NoFatChain` flag is set are contiguous and have no
//!   FAT entries: they are read through arithmetic and converted to a FAT
//!   chain before they are resized.  New files always get a FAT chain.
//! * A file is a *directory entry set*: 0x85 file, 0xC0 stream extension,
//!   0xC1.. names, protected by a 16-bit checksum.  Sets with a wrong
//!   checksum or an inconsistent length are skipped, never trusted.
//! * Names compare case-insensitively through the volume's up-case table (its
//!   checksum is verified; a bad table makes the mount read-only with an ASCII
//!   fallback).  As on FAT, this kernel's lookups are exact: creating a name
//!   that differs only by case from an existing one is refused.
//! * `valid_data_length` is honoured: bytes between it and the size read as zero.
//! * Not supported: TexFAT (two FATs: mounted read-only), access control
//!   entries, hard or symbolic links (exFAT has neither).
//! * Everything on the disk is untrusted: sizes, cluster numbers and chains are
//!   validated, chains are bounded by the cluster count, directories by
//!   `MAX_DIR_BYTES`, the number of entries by `MAX_ENTRIES`.

use super::backend::{Attr, DiskIno, DiskLink, FsBackend, FsStats, NodeType};
use super::fat::{from_fat_time, to_fat_time};
use super::ramfs::{self, FileData, Inode, Kind, PageSource};
use crate::drivers::block::BlockDevice;
use crate::errno::*;
use crate::sync::Spinlock;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

const PAGE: usize = 4096;
const ENTRY: usize = 32;
const ROOT_ID: u64 = 1;
const MAX_FAT_BYTES: u64 = 64 << 20;
const MAX_ENTRIES: usize = 400_000;
const MAX_DIR_BYTES: usize = 16 << 20;
const MAX_DEPTH: u32 = 64;
const EXFAT_MAGIC: u64 = 0x2011_BAB0;
const EOC: u32 = 0xffff_ffff;

const ATTR_READONLY: u16 = 0x01;
const ATTR_DIR: u16 = 0x10;
const ATTR_ARCHIVE: u16 = 0x20;

const T_BITMAP: u8 = 0x81;
const T_UPCASE: u8 = 0x82;
const T_LABEL: u8 = 0x83;
const T_FILE: u8 = 0x85;
const T_STREAM: u8 = 0xc0;
const T_NAME: u8 = 0xc1;

fn le16(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
fn le32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}
fn le64(b: &[u8], o: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[o..o + 8]);
    u64::from_le_bytes(a)
}

// ---------------------------------------------------------------------------
// Checksums and names
// ---------------------------------------------------------------------------

fn set_checksum(set: &[u8]) -> u16 {
    let mut sum = 0u16;
    for (i, &b) in set.iter().enumerate() {
        if i == 2 || i == 3 {
            continue;
        }
        sum = sum.rotate_right(1).wrapping_add(b as u16);
    }
    sum
}

/// Boot region checksum over `sectors` sectors; VolumeFlags and PercentInUse are not covered.
fn boot_checksum(region: &[u8]) -> u32 {
    let mut sum = 0u32;
    for (i, &b) in region.iter().enumerate() {
        if i == 106 || i == 107 || i == 112 {
            continue;
        }
        sum = sum.rotate_right(1).wrapping_add(b as u32);
    }
    sum
}

fn table_checksum(table: &[u8]) -> u32 {
    let mut sum = 0u32;
    for &b in table {
        sum = sum.rotate_right(1).wrapping_add(b as u32);
    }
    sum
}

/// Up-case table, expanded: index = UTF-16 unit, value = its upper-case form.
struct Upcase {
    map: Vec<u16>,
}

impl Upcase {
    fn ascii() -> Upcase {
        Upcase { map: Vec::new() }
    }

    /// Decode the on-disk (possibly run-length compressed) table.
    fn decode(raw: &[u8]) -> Option<Upcase> {
        let units = raw.len() / 2;
        let mut map: Vec<u16> = Vec::new();
        map.try_reserve_exact(65536).ok()?;
        let mut i = 0;
        while i < units && map.len() < 65536 {
            let v = le16(raw, i * 2);
            if v == 0xffff && i + 1 < units {
                // identity run: the next unit says how many entries are skipped
                let skip = le16(raw, (i + 1) * 2) as usize;
                for _ in 0..skip {
                    if map.len() >= 65536 {
                        break;
                    }
                    let n = map.len() as u16;
                    map.push(n);
                }
                i += 2;
            } else {
                map.push(v);
                i += 1;
            }
        }
        Some(Upcase { map })
    }

    fn up(&self, c: u16) -> u16 {
        match self.map.get(c as usize) {
            Some(&u) => u,
            None if self.map.is_empty() && (b'a' as u16..=b'z' as u16).contains(&c) => c - 32,
            None => c,
        }
    }

    fn eq(&self, a: &[u16], b: &[u16]) -> bool {
        a.len() == b.len() && a.iter().zip(b).all(|(&x, &y)| self.up(x) == self.up(y))
    }

    fn hash(&self, name: &[u16]) -> u16 {
        let mut h = 0u16;
        for &c in name {
            let u = self.up(c);
            for b in u.to_le_bytes() {
                h = h.rotate_right(1).wrapping_add(b as u16);
            }
        }
        h
    }
}

/// Decode a stored name; `None` for names we refuse to expose (unpaired surrogates, controls).
fn decode_name(units: &[u16]) -> Option<String> {
    let mut s = String::new();
    for r in char::decode_utf16(units.iter().copied()) {
        let c = r.ok()?;
        if (c as u32) < 0x20 || c == '/' {
            return None;
        }
        s.push(c);
    }
    Some(s)
}

fn check_name(name: &str) -> Result<Vec<u16>, Errno> {
    if name.is_empty() || name == "." || name == ".." || name.ends_with('.') || name.ends_with(' ') {
        return Err(EINVAL);
    }
    if name.chars().any(|c| (c as u32) < 0x20 || "\"*/:<>?\\|".contains(c)) {
        return Err(EINVAL);
    }
    let units: Vec<u16> = name.encode_utf16().collect();
    if units.len() > 255 {
        return Err(ENAMETOOLONG);
    }
    Ok(units)
}

fn timestamp(epoch: u64) -> (u32, u8) {
    let (d, t) = to_fat_time(epoch);
    ((d as u32) << 16 | t as u32, ((epoch & 1) * 100) as u8)
}

fn epoch_of(ts: u32, ms10: u8) -> u64 {
    from_fat_time((ts >> 16) as u16, ts as u16) + (ms10 as u64) / 100
}

// ---------------------------------------------------------------------------
// Geometry and boot sector
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct Geometry {
    bps: u64,
    cluster_bytes: u64,
    fat_offset: u64,
    heap_offset: u64,
    clusters: u32,
    root_cluster: u32,
    /// Byte offset of the boot region copy that was valid (0 or 12 sectors).
    region: u64,
    serial: u32,
    flags: u16,
    nfats: u32,
    active_fat: u32,
    fat_bytes: u64,
    /// Bytes of one FAT copy on disk.
    fat_len: u64,
}

impl Geometry {
    fn cluster_offset(&self, c: u32) -> u64 {
        self.heap_offset + (c as u64 - 2) * self.cluster_bytes
    }
    fn valid_cluster(&self, c: u32) -> bool {
        c >= 2 && (c as u64) < self.clusters as u64 + 2
    }
}

fn parse_boot(region: &[u8], capacity: u64) -> Result<Geometry, Errno> {
    if &region[3..11] != b"EXFAT   " || region[11..64].iter().any(|&b| b != 0) || le16(region, 510) != 0xaa55 {
        return Err(EINVAL);
    }
    let bps_shift = region[108] as u32;
    let spc_shift = region[109] as u32;
    if !(9..=12).contains(&bps_shift) || bps_shift + spc_shift > 25 {
        return Err(EINVAL);
    }
    if region[105] != 1 {
        return Err(EINVAL); // major revision 1 only
    }
    let bps = 1u64 << bps_shift;
    let cluster_bytes = bps << spc_shift;
    let volume_bytes = le64(region, 72).checked_mul(bps).ok_or(EINVAL)?;
    let fat_offset = le32(region, 80) as u64;
    let fat_len = le32(region, 84) as u64;
    let heap = le32(region, 88) as u64;
    let clusters = le32(region, 92);
    let root = le32(region, 96);
    let nfats = region[110] as u32;
    let flags = le16(region, 106);
    if nfats == 0 || nfats > 2 || clusters == 0 || clusters > 0xffff_fff5 || volume_bytes == 0 || volume_bytes > capacity {
        return Err(EINVAL);
    }
    let fat_bytes = (clusters as u64 + 2) * 4;
    if fat_offset < 24 || fat_len * bps < fat_bytes || fat_bytes > MAX_FAT_BYTES {
        return Err(EINVAL);
    }
    if (fat_offset + fat_len * nfats as u64) > heap {
        return Err(EINVAL);
    }
    let heap_end = heap.checked_mul(bps).and_then(|h| h.checked_add(clusters as u64 * cluster_bytes)).ok_or(EINVAL)?;
    if heap_end > volume_bytes {
        return Err(EINVAL);
    }
    let g = Geometry {
        bps,
        cluster_bytes,
        fat_offset: fat_offset * bps,
        heap_offset: heap * bps,
        clusters,
        root_cluster: root,
        region: 0,
        serial: le32(region, 100),
        flags,
        nfats,
        active_fat: (flags & 1) as u32,
        fat_bytes,
        fat_len: fat_len * bps,
    };
    if !g.valid_cluster(root) {
        return Err(EINVAL);
    }
    Ok(g)
}

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

struct Node {
    parent: u64,
    name: String,
    units: Vec<u16>,
    attr: u16,
    first: u32,
    size: u64,
    valid: u64,
    nofat: bool,
    is_dir: bool,
    /// Index of the primary entry in the parent's stream and the entries in the set.
    entry_index: u32,
    entry_count: u32,
    chain: Option<Vec<u32>>,
    mtime: u64,
}

struct State {
    fat: Vec<u8>,
    fat_dirty: Vec<u64>,
    bitmap: Vec<u8>,
    bm_dirty: Vec<u64>,
    free: u32,
    next_free: u32,
    nodes: BTreeMap<u64, Node>,
    next_id: u64,
    orphans: BTreeSet<u64>,
    upcase: Upcase,
}

pub struct Exfat {
    disk: Arc<dyn BlockDevice>,
    g: Geometry,
    read_only: bool,
    /// Byte offset of the allocation bitmap on disk and its length.
    bitmap_at: u64,
    bitmap_len: usize,
    /// Mounted while the volume was already marked dirty: leave the flag set.
    was_dirty: bool,
    state: Spinlock<State>,
}

fn mark(bits: &mut [u64], byte: usize) {
    let sector = byte / 512;
    if let Some(w) = bits.get_mut(sector / 64) {
        *w |= 1 << (sector % 64);
    }
}

impl State {
    fn fat_get(&self, c: u32) -> u32 {
        le32(&self.fat, c as usize * 4)
    }
    fn fat_set(&mut self, c: u32, v: u32) {
        let o = c as usize * 4;
        self.fat[o..o + 4].copy_from_slice(&v.to_le_bytes());
        mark(&mut self.fat_dirty, o);
    }
    fn used(&self, c: u32) -> bool {
        let i = (c - 2) as usize;
        self.bitmap[i / 8] >> (i % 8) & 1 != 0
    }
    fn set_used(&mut self, c: u32, used: bool) {
        let i = (c - 2) as usize;
        if used {
            self.bitmap[i / 8] |= 1 << (i % 8);
        } else {
            self.bitmap[i / 8] &= !(1 << (i % 8));
        }
        mark(&mut self.bm_dirty, i / 8);
    }
}

impl Exfat {
    fn read(&self, offset: u64, len: usize) -> Result<Vec<u8>, Errno> {
        let mut buf = Vec::new();
        buf.try_reserve_exact(len).map_err(|_| ENOMEM)?;
        buf.resize(len, 0);
        self.disk.read(offset, &mut buf)?;
        Ok(buf)
    }

    fn writable(&self) -> Result<(), Errno> {
        if self.read_only { Err(EROFS) } else { Ok(()) }
    }

    fn alloc_cluster(&self, st: &mut State) -> Result<u32, Errno> {
        if st.free == 0 {
            return Err(ENOSPC);
        }
        let total = self.g.clusters;
        let mut c = st.next_free.max(2);
        for _ in 0..total {
            if c >= total + 2 {
                c = 2;
            }
            if !st.used(c) {
                st.set_used(c, true);
                st.fat_set(c, EOC);
                st.free -= 1;
                st.next_free = c + 1;
                return Ok(c);
            }
            c += 1;
        }
        Err(ENOSPC)
    }

    fn free_clusters(&self, st: &mut State, chain: &[u32]) {
        for &c in chain {
            if !self.g.valid_cluster(c) || !st.used(c) {
                continue;
            }
            st.set_used(c, false);
            st.fat_set(c, 0);
            st.free += 1;
            if c < st.next_free {
                st.next_free = c;
            }
        }
    }

    /// The clusters of a chain that starts at `first`: through the FAT, or
    /// `ceil(size / cluster)` consecutive ones for `NoFatChain` files.
    fn walk(&self, st: &State, first: u32, size: u64, nofat: bool, is_root: bool) -> Result<Vec<u32>, Errno> {
        let mut chain = Vec::new();
        if first == 0 {
            return Ok(chain);
        }
        if nofat && !is_root {
            let n = size.div_ceil(self.g.cluster_bytes);
            if n > self.g.clusters as u64 || !self.g.valid_cluster(first) || first as u64 + n > self.g.clusters as u64 + 2 {
                return Err(EIO);
            }
            chain.try_reserve_exact(n as usize).map_err(|_| ENOMEM)?;
            chain.extend((0..n as u32).map(|i| first + i));
            return Ok(chain);
        }
        let mut c = first;
        loop {
            if !self.g.valid_cluster(c) || chain.len() >= self.g.clusters as usize {
                return Err(EIO);
            }
            chain.push(c);
            let next = st.fat_get(c);
            if next == EOC || next >= 0xffff_fff8 {
                break;
            }
            if next == 0 || next == 1 || next == 0xffff_fff7 {
                return Err(EIO);
            }
            c = next;
        }
        Ok(chain)
    }

    fn chain_of(&self, st: &mut State, id: u64) -> Result<Vec<u32>, Errno> {
        let node = st.nodes.get(&id).ok_or(ENOENT)?;
        if let Some(c) = &node.chain {
            return Ok(c.clone());
        }
        let (first, size, nofat) = (node.first, node.size, node.nofat);
        let chain = self.walk(st, first, size, nofat, id == ROOT_ID)?;
        if let Some(n) = st.nodes.get_mut(&id) {
            n.chain = Some(chain.clone());
        }
        Ok(chain)
    }

    // --- directories as byte streams -------------------------------------

    fn segments(&self, chain: &[u32]) -> Vec<(u64, usize)> {
        let mut segs: Vec<(u64, usize)> = Vec::new();
        for &c in chain {
            let off = self.g.cluster_offset(c);
            match segs.last_mut() {
                Some((o, l)) if *o + *l as u64 == off => *l += self.g.cluster_bytes as usize,
                _ => segs.push((off, self.g.cluster_bytes as usize)),
            }
        }
        segs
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
            self.disk.write(off + at as u64, &data[done..done + n])?;
            done += n;
            at = 0;
            if done == data.len() {
                break;
            }
        }
        if done != data.len() { Err(EIO) } else { Ok(()) }
    }

    fn dir_segments(&self, st: &mut State, id: u64) -> Result<Vec<(u64, usize)>, Errno> {
        let chain = self.chain_of(st, id)?;
        if chain.len() as u64 * self.g.cluster_bytes > MAX_DIR_BYTES as u64 {
            return Err(EIO);
        }
        Ok(self.segments(&chain))
    }

    fn dir_bytes(&self, st: &mut State, id: u64) -> Result<Vec<u8>, Errno> {
        let segs = self.dir_segments(st, id)?;
        let total: usize = segs.iter().map(|s| s.1).sum();
        self.seg_read(&segs, 0, total)
    }

    /// Turn a `NoFatChain` file into one with a FAT chain (before it is resized).
    fn ensure_fat_chain(&self, st: &mut State, id: u64) -> Result<(), Errno> {
        let node = st.nodes.get(&id).ok_or(ENOENT)?;
        if !node.nofat || id == ROOT_ID {
            return Ok(());
        }
        let chain = self.chain_of(st, id)?;
        for w in chain.windows(2) {
            st.fat_set(w[0], w[1]);
        }
        if let Some(&last) = chain.last() {
            st.fat_set(last, EOC);
        }
        self.update_set(st, id, |set| set[33] &= !2)?;
        if let Some(n) = st.nodes.get_mut(&id) {
            n.nofat = false;
        }
        Ok(())
    }

    /// Read, edit and rewrite the entry set of `id` (checksum recomputed).
    fn update_set(&self, st: &mut State, id: u64, edit: impl FnOnce(&mut [u8])) -> Result<(), Errno> {
        if id == ROOT_ID {
            return Ok(());
        }
        let n = st.nodes.get(&id).ok_or(ENOENT)?;
        let (parent, index, count) = (n.parent, n.entry_index as usize, n.entry_count as usize);
        let segs = self.dir_segments(st, parent)?;
        let mut set = self.seg_read(&segs, index * ENTRY, count * ENTRY)?;
        edit(&mut set);
        let sum = set_checksum(&set);
        set[2..4].copy_from_slice(&sum.to_le_bytes());
        self.seg_write(&segs, index * ENTRY, &set)
    }

    /// Find `count` consecutive unused entries in directory `id`, growing it if needed.
    fn find_free_entries(&self, st: &mut State, id: u64, count: usize) -> Result<u32, Errno> {
        let bytes = self.dir_bytes(st, id)?;
        let entries = bytes.len() / ENTRY;
        let mut run = 0usize;
        let mut end = entries;
        for i in 0..entries {
            let t = bytes[i * ENTRY];
            if t == 0 {
                end = i;
                break;
            }
            if t & 0x80 == 0 {
                run += 1;
            } else {
                run = 0;
            }
            if run == count {
                return Ok((i + 1 - count) as u32);
            }
        }
        // Everything from the end marker on is free: the free run extends there.
        let start = if end < entries { end - run } else { entries - run };
        let have = entries - start;
        if have >= count {
            return Ok(start as u32);
        }
        // Grow by whole clusters.
        let per = self.g.cluster_bytes as usize / ENTRY;
        let add = (count - have).div_ceil(per);
        if (entries + add * per) * ENTRY > MAX_DIR_BYTES {
            return Err(ENOSPC);
        }
        self.grow_dir(st, id, add)?;
        Ok(start as u32)
    }

    fn grow_dir(&self, st: &mut State, id: u64, clusters: usize) -> Result<(), Errno> {
        self.ensure_fat_chain(st, id)?;
        let mut chain = self.chain_of(st, id)?;
        let mut added = Vec::new();
        let zero = alloc::vec![0u8; self.g.cluster_bytes as usize];
        for _ in 0..clusters {
            let c = match self.alloc_cluster(st) {
                Ok(c) => c,
                Err(e) => {
                    self.free_clusters(st, &added);
                    if let Some(&last) = chain.last() {
                        st.fat_set(last, EOC);
                    }
                    return Err(e);
                }
            };
            if let Err(e) = self.disk.write(self.g.cluster_offset(c), &zero) {
                added.push(c);
                self.free_clusters(st, &added);
                return Err(e);
            }
            if let Some(&last) = chain.last() {
                st.fat_set(last, c);
            }
            chain.push(c);
            added.push(c);
        }
        let first = chain.first().copied().unwrap_or(0);
        let size = chain.len() as u64 * self.g.cluster_bytes;
        if let Some(n) = st.nodes.get_mut(&id) {
            n.chain = Some(chain);
            n.first = first;
            n.size = size;
            n.valid = size;
        }
        self.update_set(st, id, |set| {
            set[32 + 8..32 + 16].copy_from_slice(&size.to_le_bytes());
            set[32 + 24..32 + 32].copy_from_slice(&size.to_le_bytes());
            set[32 + 20..32 + 24].copy_from_slice(&first.to_le_bytes());
        })
    }
}

// ---------------------------------------------------------------------------
// Directory parsing
// ---------------------------------------------------------------------------

struct Parsed {
    name: String,
    units: Vec<u16>,
    attr: u16,
    first: u32,
    size: u64,
    valid: u64,
    nofat: bool,
    mtime: u64,
    entry_index: u32,
    entry_count: u32,
}

#[derive(Default)]
struct RootItems {
    label: Option<String>,
    bitmap: Option<(u32, u64)>,
    upcase: Option<(u32, u64, u32)>,
}

fn parse_directory(bytes: &[u8], root: Option<&mut RootItems>) -> (Vec<Parsed>, usize) {
    let mut out = Vec::new();
    let mut bad = 0;
    let mut items = root;
    let n = bytes.len() / ENTRY;
    let mut i = 0;
    while i < n {
        let e = &bytes[i * ENTRY..(i + 1) * ENTRY];
        match e[0] {
            0x00 => break,
            T_FILE => {
                let secondary = e[1] as usize;
                if !(2..=18).contains(&secondary) || i + 1 + secondary > n {
                    bad += 1;
                    i += 1;
                    continue;
                }
                let set = &bytes[i * ENTRY..(i + 1 + secondary) * ENTRY];
                let stream = &set[32..64];
                let name_len = stream[3] as usize;
                let ok = stream[0] == T_STREAM
                    && name_len >= 1
                    && name_len.div_ceil(15) == secondary - 1
                    && set_checksum(set) == le16(set, 2)
                    && (1..secondary).all(|k| set[(k + 1) * ENTRY] == T_NAME);
                if !ok {
                    bad += 1;
                    i += 1;
                    continue;
                }
                let mut units = Vec::with_capacity(name_len);
                for k in 0..name_len {
                    let o = (2 + k / 15) * ENTRY + 2 + (k % 15) * 2;
                    units.push(le16(set, o));
                }
                let attr = le16(set, 4);
                let size = le64(stream, 24);
                let valid = le64(stream, 8);
                let node = Parsed {
                    name: String::new(),
                    units,
                    attr,
                    first: le32(stream, 20),
                    size,
                    valid: valid.min(size),
                    nofat: stream[1] & 2 != 0,
                    mtime: epoch_of(le32(set, 12), set[21]),
                    entry_index: i as u32,
                    entry_count: 1 + secondary as u32,
                };
                out.push(node);
                i += 1 + secondary;
            }
            T_BITMAP if items.is_some() => {
                if let Some(it) = items.as_deref_mut() {
                    it.bitmap = Some((le32(e, 20), le64(e, 24)));
                }
                i += 1;
            }
            T_UPCASE if items.is_some() => {
                if let Some(it) = items.as_deref_mut() {
                    it.upcase = Some((le32(e, 20), le64(e, 24), le32(e, 4)));
                }
                i += 1;
            }
            T_LABEL if items.is_some() => {
                let len = (e[1] as usize).min(11);
                let units: Vec<u16> = (0..len).map(|k| le16(e, 2 + 2 * k)).collect();
                if let Some(it) = items.as_deref_mut() {
                    it.label = decode_name(&units);
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
    (out, bad)
}

fn perm_for(attr: u16, is_dir: bool) -> u32 {
    match (is_dir, attr & ATTR_READONLY != 0) {
        (true, false) => 0o755,
        (true, true) => 0o555,
        (false, false) => 0o644,
        (false, true) => 0o444,
    }
}

fn build_set(units: &[u16], up: &Upcase, attr: u16, first: u32, size: u64, nofat: bool, now: u64) -> Vec<u8> {
    let names = units.len().div_ceil(15);
    let mut set = alloc::vec![0u8; (2 + names) * ENTRY];
    set[0] = T_FILE;
    set[1] = (1 + names) as u8;
    set[4..6].copy_from_slice(&attr.to_le_bytes());
    let (ts, ms) = timestamp(now);
    for o in [8, 12, 16] {
        set[o..o + 4].copy_from_slice(&ts.to_le_bytes());
    }
    set[20] = ms;
    set[21] = ms;
    set[22] = 0x80; // UTC offsets are valid and zero
    set[23] = 0x80;
    set[24] = 0x80;
    let s = &mut set[32..64];
    s[0] = T_STREAM;
    s[1] = 1 | if nofat { 2 } else { 0 };
    s[3] = units.len() as u8;
    s[4..6].copy_from_slice(&up.hash(units).to_le_bytes());
    s[8..16].copy_from_slice(&size.to_le_bytes());
    s[20..24].copy_from_slice(&first.to_le_bytes());
    s[24..32].copy_from_slice(&size.to_le_bytes());
    for k in 0..names {
        let e = &mut set[(2 + k) * ENTRY..(3 + k) * ENTRY];
        e[0] = T_NAME;
        for j in 0..15 {
            let u = units.get(k * 15 + j).copied().unwrap_or(0);
            e[2 + 2 * j..4 + 2 * j].copy_from_slice(&u.to_le_bytes());
        }
    }
    let sum = set_checksum(&set);
    set[2..4].copy_from_slice(&sum.to_le_bytes());
    set
}

// ---------------------------------------------------------------------------
// Mount
// ---------------------------------------------------------------------------

struct Walk<'a> {
    fs: &'a Exfat,
    created: usize,
    skipped: usize,
    visited: BTreeSet<u32>,
    order: Vec<(u64, u64)>,
}

impl Walk<'_> {
    fn directory(&mut self, st: &mut State, dir: u64, depth: u32) {
        if depth > MAX_DEPTH {
            self.skipped += 1;
            return;
        }
        let Ok(bytes) = self.fs.dir_bytes(st, dir) else {
            println!("exfat: unreadable directory (id {}), skipped", dir);
            self.skipped += 1;
            return;
        };
        let (entries, bad) = parse_directory(&bytes, None);
        self.skipped += bad;
        let mut seen: Vec<Vec<u16>> = Vec::new();
        for mut p in entries {
            if self.created >= MAX_ENTRIES {
                println!("exfat: too many entries, the rest is ignored");
                return;
            }
            let is_dir = p.attr & ATTR_DIR != 0;
            let Some(name) = decode_name(&p.units) else {
                println!("exfat: entry with an unusable name skipped");
                self.skipped += 1;
                continue;
            };
            let bad = (p.first != 0 && !self.fs.g.valid_cluster(p.first))
                || (is_dir && (p.first == 0 || p.size == 0 || p.size > MAX_DIR_BYTES as u64))
                || (!is_dir && p.size > 0 && p.first == 0)
                || (p.first == 0 && p.size != 0)
                || seen.iter().any(|u| st.upcase.eq(u, &p.units));
            if bad {
                println!("exfat: damaged or duplicate entry \"{}\" skipped", name);
                self.skipped += 1;
                continue;
            }
            p.name = name;
            seen.push(p.units.clone());
            let id = st.next_id;
            st.next_id += 1;
            let first = p.first;
            st.nodes.insert(
                id,
                Node {
                    parent: dir,
                    name: p.name,
                    units: p.units,
                    attr: p.attr,
                    first,
                    size: p.size,
                    valid: p.valid,
                    nofat: p.nofat,
                    is_dir,
                    entry_index: p.entry_index,
                    entry_count: p.entry_count,
                    chain: None,
                    mtime: p.mtime,
                },
            );
            self.created += 1;
            self.order.push((dir, id));
            if is_dir && self.visited.insert(first) {
                self.directory(st, id, depth + 1);
            } else if is_dir {
                self.skipped += 1;
            }
        }
    }
}

fn empty_state() -> State {
    State { fat: Vec::new(), fat_dirty: Vec::new(), bitmap: Vec::new(), bm_dirty: Vec::new(), free: 0, next_free: 2, nodes: BTreeMap::new(), next_id: 0, orphans: BTreeSet::new(), upcase: Upcase::ascii() }
}

struct ExfatFile {
    fs: Arc<Exfat>,
    id: u64,
}

/// Mount the exFAT volume on `disk`.
pub fn mount(disk: Arc<dyn BlockDevice>, read_only: bool, dev: u32) -> Result<(Arc<Inode>, Arc<dyn FsBackend>), Errno> {
    let capacity = disk.capacity_sectors() * 512;
    let mut first = alloc::vec![0u8; 512];
    disk.read(0, &mut first)?;
    if &first[3..11] != b"EXFAT   " {
        return Err(EINVAL);
    }
    let shift = first[108] as u32;
    if !(9..=12).contains(&shift) {
        return Err(EINVAL);
    }
    let bps = 1u64 << shift;
    if capacity < 24 * bps {
        return Err(EINVAL);
    }
    // The main boot region first; the backup (12 sectors on) if its checksum fails.
    let mut read_only = read_only;
    let mut chosen = None;
    for region in [0u64, 12] {
        let mut buf = alloc::vec![0u8; 12 * bps as usize];
        disk.read(region * bps, &mut buf)?;
        let want = boot_checksum(&buf[..11 * bps as usize]);
        let stored_ok = buf[11 * bps as usize..].chunks_exact(4).all(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]) == want);
        if !stored_ok {
            continue;
        }
        if let Ok(mut g) = parse_boot(&buf, capacity) {
            g.region = region * bps;
            if region != 0 {
                println!("exfat: main boot region damaged, using the backup (read-only)");
                read_only = true;
            }
            chosen = Some(g);
            break;
        }
    }
    let g = chosen.ok_or(EINVAL)?;
    if g.nfats == 2 {
        println!("exfat: two FATs (TexFAT): mounting read-only");
        read_only = true;
    }
    let was_dirty = g.flags & 2 != 0;
    if g.flags & 4 != 0 {
        println!("exfat: media-failure flag set: mounting read-only");
        read_only = true;
    }
    let mut fat = Vec::new();
    fat.try_reserve_exact(g.fat_bytes as usize).map_err(|_| ENOMEM)?;
    fat.resize(g.fat_bytes as usize, 0);
    let fat_start = g.fat_offset + g.active_fat as u64 * g.fat_len;
    disk.read(fat_start, &mut fat)?;

    let mut st = State {
        fat,
        fat_dirty: alloc::vec![0u64; (g.fat_bytes as usize / 512).div_ceil(64) + 1],
        bitmap: Vec::new(),
        bm_dirty: Vec::new(),
        free: 0,
        next_free: 2,
        nodes: BTreeMap::new(),
        next_id: ROOT_ID + 1,
        orphans: BTreeSet::new(),
        upcase: Upcase::ascii(),
    };
    st.nodes.insert(
        ROOT_ID,
        Node {
            parent: 0,
            name: String::new(),
            units: Vec::new(),
            attr: ATTR_DIR,
            first: g.root_cluster,
            size: 0,
            valid: 0,
            nofat: false,
            is_dir: true,
            entry_index: 0,
            entry_count: 0,
            chain: None,
            mtime: 0,
        },
    );
    // The root directory is read before the volume object is shared: it holds the
    // bitmap and up-case table locations that the rest of the mount needs.
    let mut fs = Exfat { disk: disk.clone(), g, read_only, bitmap_at: 0, bitmap_len: 0, was_dirty, state: Spinlock::new(empty_state()) };
    let root_bytes = fs.dir_bytes(&mut st, ROOT_ID)?;
    let mut items = RootItems::default();
    let _ = parse_directory(&root_bytes, Some(&mut items));
    // Allocation bitmap: contiguous by definition.
    let (bm_first, bm_size) = items.bitmap.ok_or(EINVAL)?;
    let need = (g.clusters as u64).div_ceil(8);
    if !g.valid_cluster(bm_first) || bm_size < need || bm_size > (64 << 20) || bm_first as u64 + bm_size.div_ceil(g.cluster_bytes) > g.clusters as u64 + 2 {
        return Err(EINVAL);
    }
    let bitmap_at = g.cluster_offset(bm_first);
    st.bitmap.try_reserve_exact(need as usize).map_err(|_| ENOMEM)?;
    st.bitmap.resize(need as usize, 0);
    disk.read(bitmap_at, &mut st.bitmap)?;
    st.bm_dirty = alloc::vec![0u64; (need as usize / 512).div_ceil(64) + 1];
    st.free = (2..g.clusters + 2).filter(|&c| !st.used(c)).count() as u32;
    // Up-case table.
    match items.upcase {
        Some((first, size, sum)) if g.valid_cluster(first) && size >= 2 && size <= 131_072 + 64 && first as u64 + size.div_ceil(g.cluster_bytes) <= g.clusters as u64 + 2 => {
            let mut raw = alloc::vec![0u8; size as usize];
            disk.read(g.cluster_offset(first), &mut raw)?;
            match (table_checksum(&raw) == sum, Upcase::decode(&raw)) {
                (true, Some(t)) => st.upcase = t,
                _ => {
                    println!("exfat: up-case table checksum mismatch: mounting read-only");
                    read_only = true;
                }
            }
        }
        _ => {
            println!("exfat: no usable up-case table: mounting read-only");
            read_only = true;
        }
    }
    let label = items.label.clone().unwrap_or_default();
    fs.read_only = read_only;
    fs.bitmap_at = bitmap_at;
    fs.bitmap_len = need as usize;
    fs.state = Spinlock::new(st);
    let this = Arc::new(fs);
    let (order, skipped) = {
        let mut st = this.state.lock();
        let mut walk = Walk { fs: &this, created: 0, skipped: 0, visited: BTreeSet::new(), order: Vec::new() };
        walk.visited.insert(g.root_cluster);
        walk.directory(&mut st, ROOT_ID, 0);
        (walk.order, walk.skipped)
    };
    if !read_only {
        this.set_dirty_flag(true)?;
    }
    let backend: Arc<dyn FsBackend> = this.clone();
    let root = Inode::new_backed(ramfs::new_dir(), 0o755, 0, 0, super::fat::FAT_EPOCH, dev, DiskLink { fs: backend.clone(), ino: ROOT_ID })?;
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
            Kind::File(Spinlock::new(FileData::from_source(size, Arc::new(ExfatFile { fs: this.clone(), id: *id }))))
        } else {
            ramfs::new_file()
        };
        let inode = Inode::new_backed(kind, perm_for(attr, is_dir), 0, 0, mtime, dev, DiskLink { fs: backend.clone(), ino: *id })?;
        ramfs::attach(&parent_inode, &name, inode.clone())?;
        if is_dir {
            dirs.insert(*id, inode);
        }
    }
    let free = this.state.lock().free;
    println!(
        "exfat: label \"{}\", serial {:08x}, {} KiB clusters, {} clusters ({} free), {} entries{}{}{}",
        label,
        g.serial,
        g.cluster_bytes / 1024,
        g.clusters,
        free,
        order.len(),
        if skipped > 0 { alloc::format!(", {} skipped", skipped) } else { String::new() },
        if was_dirty { ", was not cleanly unmounted" } else { "" },
        if read_only { ", read-only" } else { "" }
    );
    Ok((root, backend))
}

impl Exfat {
    /// VolumeDirty (bit 1 of VolumeFlags) in both boot region copies; not covered by the checksum.
    fn set_dirty_flag(&self, dirty: bool) -> Result<(), Errno> {
        if self.was_dirty && !dirty {
            return Ok(()); // the volume was already unclean: keep that visible
        }
        for region in [0u64, 12] {
            let at = region * self.g.bps;
            let mut s = self.read(at, 512)?;
            let mut flags = le16(&s, 106);
            if dirty { flags |= 2 } else { flags &= !2 }
            s[106..108].copy_from_slice(&flags.to_le_bytes());
            if !dirty {
                let used = self.g.clusters - self.state.lock().free;
                s[112] = ((used as u64 * 100).div_ceil(self.g.clusters as u64)).min(100) as u8;
            }
            self.disk.write(at, &s)?;
        }
        Ok(())
    }

    fn flush(&self, st: &mut State) -> Result<(), Errno> {
        let flush_bits = |bits: &mut Vec<u64>, data: &[u8], base: u64| -> Result<(), Errno> {
            for (word, b) in bits.clone().into_iter().enumerate() {
                if b == 0 {
                    continue;
                }
                for bit in 0..64 {
                    if b >> bit & 1 == 0 {
                        continue;
                    }
                    let sector = word * 64 + bit;
                    let from = sector * 512;
                    if from >= data.len() {
                        continue;
                    }
                    let to = (from + 512).min(data.len());
                    self.disk.write(base + from as u64, &data[from..to])?;
                }
                bits[word] = 0;
            }
            Ok(())
        };
        flush_bits(&mut st.fat_dirty, &st.fat, self.g.fat_offset)?;
        let _ = self.bitmap_len;
        flush_bits(&mut st.bm_dirty, &st.bitmap, self.bitmap_at)?;
        Ok(())
    }

    fn extents(&self, chain: &[u32], offset: u64, len: u64) -> Result<Vec<(u64, usize)>, Errno> {
        let cb = self.g.cluster_bytes;
        let mut out: Vec<(u64, usize)> = Vec::new();
        let (mut pos, end) = (offset, offset.checked_add(len).ok_or(EIO)?);
        while pos < end {
            let c = *chain.get((pos / cb) as usize).ok_or(EIO)?;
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
            self.disk.write(disk, &data[done..done + len])?;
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
                self.disk.write(disk + at as u64, &zeros[..n])?;
                at += n;
            }
        }
        Ok(())
    }
}

impl PageSource for ExfatFile {
    fn read_page(&self, index: u64, buf: &mut [u8]) -> Result<(), Errno> {
        self.read_pages(index, &mut [buf])
    }

    fn read_pages(&self, index: u64, pages: &mut [&mut [u8]]) -> Result<(), Errno> {
        let fs = &self.fs;
        let mut st = fs.state.lock();
        let (size, valid) = {
            let n = st.nodes.get(&self.id).ok_or(ENOENT)?;
            (n.size, n.valid)
        };
        let start = index * PAGE as u64;
        // Bytes at and after valid_data_length read as zero (the pages arrive zeroed).
        if start >= valid {
            return Ok(());
        }
        let want = (valid.min(size) - start).min((pages.len() * PAGE) as u64) as usize;
        let chain = fs.chain_of(&mut st, self.id)?;
        if (chain.len() as u64) * fs.g.cluster_bytes < size {
            return Err(EIO);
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

impl Exfat {
    fn mark_deleted(&self, st: &mut State, id: u64) -> Result<(), Errno> {
        let n = st.nodes.get(&id).ok_or(ENOENT)?;
        let (parent, index, count) = (n.parent, n.entry_index as usize, n.entry_count as usize);
        let segs = self.dir_segments(st, parent)?;
        let mut set = self.seg_read(&segs, index * ENTRY, count * ENTRY)?;
        for k in 0..count {
            set[k * ENTRY] &= 0x7f;
        }
        self.seg_write(&segs, index * ENTRY, &set)
    }

    /// Make the file's data cover `size` bytes (allocating or freeing clusters).
    fn resize_locked(&self, st: &mut State, id: u64, size: u64) -> Result<(), Errno> {
        let node = st.nodes.get(&id).ok_or(ENOENT)?;
        if node.is_dir {
            return Err(EISDIR);
        }
        let (old_size, valid) = (node.size, node.valid);
        if size == old_size && valid == old_size {
            return Ok(());
        }
        let cb = self.g.cluster_bytes;
        if size.div_ceil(cb) > self.g.clusters as u64 {
            return Err(EFBIG);
        }
        self.ensure_fat_chain(st, id)?;
        let mut chain = self.chain_of(st, id)?;
        let need = size.div_ceil(cb) as usize;
        let mut first = st.nodes[&id].first;
        if size < old_size {
            if need < chain.len() {
                let freed = chain.split_off(need);
                self.free_clusters(st, &freed);
                match chain.last() {
                    Some(&last) => st.fat_set(last, EOC),
                    None => first = 0,
                }
            }
            if size % cb != 0 {
                self.zero_file(&chain, size, chain.len() as u64 * cb)?;
            }
        } else {
            // Bytes between valid_data_length and the end must become real zeros before the
            // size grows; then the new clusters.
            let covered = chain.len() as u64 * cb;
            self.zero_file(&chain, valid.min(old_size), size.min(covered))?;
            let mut added: Vec<u32> = Vec::new();
            let (base, orig_first) = (chain.len(), first);
            let zero = alloc::vec![0u8; cb as usize];
            while chain.len() < need {
                let step = self.alloc_cluster(st).and_then(|c| {
                    added.push(c);
                    self.disk.write(self.g.cluster_offset(c), &zero).map(|_| c)
                });
                match step {
                    Ok(c) => {
                        match chain.last() {
                            Some(&last) => st.fat_set(last, c),
                            None => first = c,
                        }
                        chain.push(c);
                    }
                    Err(e) => {
                        // Give back everything this call took; the file stays as it was.
                        self.free_clusters(st, &added);
                        chain.truncate(base);
                        if let Some(&last) = chain.last() {
                            st.fat_set(last, EOC);
                        }
                        return Err(e);
                    }
                }
            }
        }
        if let Some(n) = st.nodes.get_mut(&id) {
            n.chain = Some(chain);
            n.first = first;
            n.size = size;
            n.valid = size;
        }
        self.update_set(st, id, |set| {
            set[32 + 8..32 + 16].copy_from_slice(&size.to_le_bytes());
            set[32 + 24..32 + 32].copy_from_slice(&size.to_le_bytes());
            set[32 + 20..32 + 24].copy_from_slice(&first.to_le_bytes());
        })
    }

    fn same_name(&self, st: &State, a: &[u16], b: &[u16]) -> bool {
        st.upcase.eq(a, b)
    }
}

impl FsBackend for Exfat {
    fn fs_type(&self) -> &'static str {
        "exfat"
    }

    fn read_only(&self) -> bool {
        self.read_only
    }

    fn create(&self, dir: DiskIno, name: &str, kind: NodeType, attr: Attr, _target: Option<&str>) -> Result<DiskIno, Errno> {
        self.writable()?;
        if kind == NodeType::Symlink {
            return Err(EPERM);
        }
        let units = check_name(name)?;
        let mut st = self.state.lock();
        if !st.nodes.get(&dir).is_some_and(|n| n.is_dir) {
            return Err(ENOTDIR);
        }
        if st.nodes.values().any(|n| n.parent == dir && self.same_name(&st, &n.units, &units)) {
            return Err(EEXIST);
        }
        let mtime = attr.mtime.unwrap_or_else(ramfs::now);
        let is_dir = kind == NodeType::Dir;
        let mut attr_bits = if is_dir { ATTR_DIR } else { ATTR_ARCHIVE };
        if attr.perm.is_some_and(|p| p & 0o222 == 0) && !is_dir {
            attr_bits |= ATTR_READONLY;
        }
        let slots = 2 + units.len().div_ceil(15);
        let index = self.find_free_entries(&mut st, dir, slots)?;
        let (mut first, mut size) = (0u32, 0u64);
        if is_dir {
            first = self.alloc_cluster(&mut st)?;
            size = self.g.cluster_bytes;
            if let Err(e) = self.disk.write(self.g.cluster_offset(first), &alloc::vec![0u8; size as usize]) {
                self.free_clusters(&mut st, &[first]);
                return Err(e);
            }
        }
        let set = build_set(&units, &st.upcase, attr_bits, first, size, false, mtime);
        let segs = self.dir_segments(&mut st, dir)?;
        if let Err(e) = self.seg_write(&segs, index as usize * ENTRY, &set) {
            if first != 0 {
                self.free_clusters(&mut st, &[first]);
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
                units,
                attr: attr_bits,
                first,
                size,
                valid: size,
                nofat: false,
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
        Err(EPERM)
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
            let chain = self.chain_of(&mut st, ino).unwrap_or_default();
            self.free_clusters(&mut st, &chain);
            st.nodes.remove(&ino);
        } else {
            st.orphans.insert(ino);
            if let Some(n) = st.nodes.get_mut(&ino) {
                n.parent = 0;
            }
        }
        Ok(())
    }

    fn rename(&self, old_dir: DiskIno, _old_name: &str, new_dir: DiskIno, new_name: &str, ino: DiskIno, replaced: Option<DiskIno>) -> Result<(), Errno> {
        self.writable()?;
        let units = check_name(new_name)?;
        let mut st = self.state.lock();
        let node = st.nodes.get(&ino).ok_or(ENOENT)?;
        if node.parent != old_dir {
            return Err(EIO);
        }
        let (attr, first, size, valid, nofat, mtime) = (node.attr, node.first, node.size, node.valid, node.nofat, node.mtime);
        if !st.nodes.get(&new_dir).is_some_and(|n| n.is_dir) {
            return Err(ENOTDIR);
        }
        if st.nodes.iter().any(|(&id, n)| n.parent == new_dir && id != ino && Some(id) != replaced && self.same_name(&st, &n.units, &units)) {
            return Err(EEXIST);
        }
        if let Some(r) = replaced {
            self.mark_deleted(&mut st, r)?;
            if st.nodes.get(&r).is_some_and(|n| n.is_dir) {
                let chain = self.chain_of(&mut st, r).unwrap_or_default();
                self.free_clusters(&mut st, &chain);
                st.nodes.remove(&r);
            } else {
                st.orphans.insert(r);
                if let Some(n) = st.nodes.get_mut(&r) {
                    n.parent = 0;
                }
            }
        }
        // Build the new set from the old one so that unknown fields (timestamps, flags) survive.
        let old_segs = self.dir_segments(&mut st, old_dir)?;
        let (oi, oc) = (st.nodes[&ino].entry_index as usize, st.nodes[&ino].entry_count as usize);
        let old = self.seg_read(&old_segs, oi * ENTRY, oc * ENTRY)?;
        let mut set = build_set(&units, &st.upcase, attr, first, size, nofat, mtime);
        set[8..28].copy_from_slice(&old[8..28]); // timestamps and offsets
        set[32 + 8..32 + 16].copy_from_slice(&valid.to_le_bytes());
        let sum = set_checksum(&set);
        set[2..4].copy_from_slice(&sum.to_le_bytes());
        let slots = set.len() / ENTRY;
        let index = self.find_free_entries(&mut st, new_dir, slots)?;
        // The directory may have been reread from a moved chain: fetch segments again.
        let segs = self.dir_segments(&mut st, new_dir)?;
        self.seg_write(&segs, index as usize * ENTRY, &set)?;
        self.mark_deleted(&mut st, ino)?;
        let n = st.nodes.get_mut(&ino).ok_or(ENOENT)?;
        n.parent = new_dir;
        n.name = new_name.into();
        n.units = units;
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
        let mtime = attr.mtime;
        self.update_set(&mut st, ino, |set| {
            if let Some(t) = mtime {
                let (ts, ms) = timestamp(t);
                set[12..16].copy_from_slice(&ts.to_le_bytes());
                set[21] = ms;
                set[23] = 0x80;
            }
            let mut bits = le16(set, 4);
            match readonly {
                Some(true) => bits |= ATTR_READONLY,
                Some(false) => bits &= !ATTR_READONLY,
                None => {}
            }
            set[4..6].copy_from_slice(&bits.to_le_bytes());
        })?;
        if let Some(n) = st.nodes.get_mut(&ino) {
            if let Some(t) = mtime {
                n.mtime = t;
            }
            match readonly {
                Some(true) => n.attr |= ATTR_READONLY,
                Some(false) => n.attr &= !ATTR_READONLY,
                None => {}
            }
        }
        Ok(())
    }

    fn write_pages(&self, ino: DiskIno, size: u64, pages: &[(u64, &[u8])]) -> Result<(), Errno> {
        self.writable()?;
        let mut st = self.state.lock();
        let (on_disk, valid) = {
            let n = st.nodes.get(&ino).ok_or(ENOENT)?;
            (n.size, n.valid)
        };
        if size != on_disk || valid != on_disk {
            self.resize_locked(&mut st, ino, size)?;
        }
        let chain = self.chain_of(&mut st, ino)?;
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
                let chain = match node.chain {
                    Some(c) => c,
                    None => self.walk(&st, node.first, node.size, node.nofat, false).unwrap_or_default(),
                };
                self.free_clusters(&mut st, &chain);
            }
        }
    }

    fn sync(&self) -> Result<(), Errno> {
        if self.read_only {
            return Ok(());
        }
        let mut st = self.state.lock();
        self.flush(&mut st)?;
        drop(st);
        self.disk.flush()
    }

    fn stats(&self) -> FsStats {
        let st = self.state.lock();
        FsStats {
            magic: EXFAT_MAGIC,
            block_size: self.g.cluster_bytes,
            blocks: self.g.clusters as u64,
            blocks_free: st.free as u64,
            blocks_available: st.free as u64,
            files: 0,
            files_free: 0,
            name_max: 255,
        }
    }

    fn unmount(&self) {
        if !self.read_only {
            let _ = self.set_dirty_flag(false);
            let _ = self.disk.flush();
        }
    }
}
