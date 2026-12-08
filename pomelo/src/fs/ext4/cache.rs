// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Device I/O, the bounded metadata cache, group descriptors, bitmaps and
//! allocation.

use super::crc::{crc16, crc32c};
use super::util::*;
use super::*;
use crate::errno::*;

impl Fs {
    // ---------------------------------------------------------------- geometry

    pub fn group_start(&self, g: u32) -> u64 {
        self.first_data as u64 + g as u64 * self.bpg as u64
    }

    pub fn group_nblocks(&self, g: u32) -> u32 {
        let start = self.group_start(g);
        (self.blocks_count.saturating_sub(start)).min(self.bpg as u64) as u32
    }

    pub fn group_of_block(&self, b: u64) -> u32 {
        (b.saturating_sub(self.first_data as u64) / self.bpg as u64).min(self.groups as u64 - 1) as u32
    }

    pub fn has_super(&self, g: u32) -> bool {
        if g == 0 {
            return true;
        }
        if self.compat & COMPAT_SPARSE_SUPER2 != 0 {
            return g == self.backup_bgs[0] || g == self.backup_bgs[1];
        }
        if self.ro_compat & RO_SPARSE_SUPER == 0 {
            return true;
        }
        if g == 1 {
            return true;
        }
        for base in [3u32, 5, 7] {
            let mut p = base as u64;
            while p < g as u64 {
                p *= base as u64;
            }
            if p == g as u64 {
                return true;
            }
        }
        false
    }

    pub fn uninit_bg(&self) -> bool {
        self.gdt_csum || self.csum
    }

    pub fn is64(&self) -> bool {
        self.desc_size >= 64
    }

    /// Does the range `[start, start+len)` touch file-system metadata?
    pub fn zone_overlaps(&self, start: u64, len: u64) -> bool {
        let end = start.saturating_add(len);
        let i = self.zone.partition_point(|&(_, e)| e <= start);
        self.zone.get(i).is_some_and(|&(s, _)| s < end)
    }

    pub fn note_error(&mut self, what: core::fmt::Arguments) {
        self.errors = true;
        self.warnings += 1;
        if self.warnings <= MAX_WARNINGS {
            println!("ext4: {}", what);
        } else if self.warnings == MAX_WARNINGS + 1 {
            println!("ext4: further messages suppressed");
        }
    }

    // ---------------------------------------------------------------- device

    pub fn dev_read(&self, blk: u64, buf: &mut [u8]) -> Result<(), Errno> {
        let n = (buf.len() / self.bs) as u64;
        if blk.checked_add(n).is_none_or(|e| e > self.blocks_count) {
            return Err(EIO);
        }
        self.disk.read(blk << self.bs_shift, buf)
    }

    pub fn dev_write(&mut self, blk: u64, buf: &[u8]) -> Result<(), Errno> {
        if self.ro {
            return Err(EROFS);
        }
        let n = (buf.len() / self.bs) as u64;
        if blk.checked_add(n).is_none_or(|e| e > self.blocks_count) {
            return Err(EIO);
        }
        self.kbytes += buf.len() as u64 / 1024;
        self.disk.write(blk << self.bs_shift, buf)
    }

    /// Write `blocks` (sorted, all present in the cache) coalescing neighbours.
    fn write_cached(&mut self, blocks: &[u64]) -> Result<(), Errno> {
        let mut i = 0;
        let mut buf: Vec<u8> = Vec::new();
        while i < blocks.len() {
            let mut j = i + 1;
            while j < blocks.len() && blocks[j] == blocks[j - 1] + 1 && (j - i) * self.bs < (256 << 10) {
                j += 1;
            }
            buf.clear();
            buf.try_reserve((j - i) * self.bs).map_err(|_| ENOMEM)?;
            for b in &blocks[i..j] {
                buf.extend_from_slice(&self.cache.get(b).ok_or(EIO)?.data);
            }
            self.dev_write(blocks[i], &buf)?;
            for b in &blocks[i..j] {
                if let Some(e) = self.cache.get_mut(b) {
                    e.dirty = false;
                }
            }
            i = j;
        }
        Ok(())
    }

    fn evict(&mut self, extra: usize) -> Result<(), Errno> {
        let max = self.cache_max / self.bs;
        if self.cache.len() + extra <= max {
            return Ok(());
        }
        let mut order: Vec<(u64, u64)> = self.cache.iter().map(|(&b, e)| (e.stamp, b)).collect();
        order.sort_unstable();
        let n = (self.cache.len() + extra).saturating_sub(max * 3 / 4).min(order.len());
        let mut victims: Vec<u64> = order[..n].iter().map(|&(_, b)| b).collect();
        victims.sort_unstable();
        let dirty: Vec<u64> = victims.iter().copied().filter(|b| self.cache.get(b).is_some_and(|e| e.dirty)).collect();
        self.write_cached(&dirty)?;
        for b in victims {
            self.cache.remove(&b);
        }
        Ok(())
    }

    /// Load the aligned window around `blk` into the cache.
    fn load(&mut self, blk: u64, ra: bool) -> Result<(), Errno> {
        if blk >= self.blocks_count {
            return Err(EIO);
        }
        let window = if ra { ((32 << 10) / self.bs).max(1) as u64 } else { 1 };
        let start = blk - blk % window;
        let end = (start + window).min(self.blocks_count);
        self.evict((end - start) as usize)?;
        let mut buf = zeroed(((end - start) as usize) * self.bs)?;
        self.dev_read(start, &mut buf)?;
        for (i, chunk) in buf.chunks(self.bs).enumerate() {
            let b = start + i as u64;
            if self.cache.contains_key(&b) {
                continue;
            }
            let stamp = if b == blk { self.clock } else { self.clock.saturating_sub(1) };
            self.cache.insert(b, CEnt { data: copy_vec(chunk)?, dirty: false, stamp });
        }
        Ok(())
    }

    /// Run `f` on a metadata block.
    pub fn rd<R>(&mut self, blk: u64, ra: bool, f: impl FnOnce(&[u8]) -> R) -> Result<R, Errno> {
        self.clock += 1;
        if !self.cache.contains_key(&blk) {
            self.load(blk, ra)?;
        }
        let clock = self.clock;
        let e = self.cache.get_mut(&blk).ok_or(EIO)?;
        e.stamp = clock;
        Ok(f(&e.data))
    }

    /// Modify a metadata block (it is written back later).
    pub fn wr<R>(&mut self, blk: u64, f: impl FnOnce(&mut [u8]) -> R) -> Result<R, Errno> {
        if self.ro {
            return Err(EROFS);
        }
        self.clock += 1;
        if !self.cache.contains_key(&blk) {
            self.load(blk, false)?;
        }
        let clock = self.clock;
        let e = self.cache.get_mut(&blk).ok_or(EIO)?;
        e.stamp = clock;
        e.dirty = true;
        Ok(f(&mut e.data))
    }

    /// Replace a whole metadata block without reading it first.
    pub fn put(&mut self, blk: u64, data: &[u8]) -> Result<(), Errno> {
        if self.ro {
            return Err(EROFS);
        }
        if blk >= self.blocks_count || data.len() != self.bs {
            return Err(EIO);
        }
        self.clock += 1;
        if !self.cache.contains_key(&blk) {
            self.evict(1)?;
        }
        let clock = self.clock;
        self.cache.insert(blk, CEnt { data: copy_vec(data)?, dirty: true, stamp: clock });
        Ok(())
    }

    /// Forget cached copies of freed blocks (their stale contents must never
    /// be written over whatever the blocks are used for next).
    pub fn discard(&mut self, start: u64, len: u64) {
        if self.cache.is_empty() {
            return;
        }
        if len > self.cache.len() as u64 {
            let keys: Vec<u64> = self.cache.range(start..start.saturating_add(len)).map(|(&b, _)| b).collect();
            for b in keys {
                self.cache.remove(&b);
            }
        } else {
            for b in start..start + len {
                self.cache.remove(&b);
            }
        }
    }

    pub fn flush_cache(&mut self) -> Result<(), Errno> {
        let dirty: Vec<u64> = self.cache.iter().filter(|(_, e)| e.dirty).map(|(&b, _)| b).collect();
        self.write_cached(&dirty)
    }

    /// Read file-system blocks straight from the disk, bypassing the cache.
    /// Data blocks are never cached; if one is (a block that changed use),
    /// the cached copy is the newer one for metadata only, and metadata is
    /// never read through here.
    pub fn read_raw(&self, blk: u64, buf: &mut [u8]) -> Result<(), Errno> {
        self.dev_read(blk, buf)
    }

    // ---------------------------------------------------------------- group descriptors

    fn gdo(&self, g: u32) -> usize {
        g as usize * self.desc_size
    }
    pub fn gd16(&self, g: u32, o: usize) -> u16 {
        le16(&self.gdt, self.gdo(g) + o)
    }
    pub fn gd32(&self, g: u32, o: usize) -> u32 {
        le32(&self.gdt, self.gdo(g) + o)
    }
    pub fn gd_touch(&mut self, g: u32) {
        if let Some(d) = self.gd_dirty.get_mut(g as usize) {
            *d = true;
        }
        self.gdt_dirty = true;
    }
    pub fn set_gd16(&mut self, g: u32, o: usize, v: u16) {
        let at = self.gdo(g) + o;
        put16(&mut self.gdt, at, v);
        self.gd_touch(g);
    }
    pub fn set_gd32(&mut self, g: u32, o: usize, v: u32) {
        let at = self.gdo(g) + o;
        put32(&mut self.gdt, at, v);
        self.gd_touch(g);
    }
    fn gd_split(&self, g: u32, lo: usize, hi: usize) -> u64 {
        let l = self.gd32(g, lo) as u64;
        if self.is64() { l | (self.gd32(g, hi) as u64) << 32 } else { l }
    }
    pub fn gd_block_bitmap(&self, g: u32) -> u64 {
        self.gd_split(g, 0x0, 0x20)
    }
    pub fn gd_inode_bitmap(&self, g: u32) -> u64 {
        self.gd_split(g, 0x4, 0x24)
    }
    pub fn gd_inode_table(&self, g: u32) -> u64 {
        self.gd_split(g, 0x8, 0x28)
    }
    fn gd_count(&self, g: u32, lo: usize, hi: usize) -> u32 {
        let l = self.gd16(g, lo) as u32;
        if self.is64() { l | (self.gd16(g, hi) as u32) << 16 } else { l }
    }
    fn set_gd_count(&mut self, g: u32, lo: usize, hi: usize, v: u32) {
        self.set_gd16(g, lo, v as u16);
        if self.is64() {
            self.set_gd16(g, hi, (v >> 16) as u16);
        }
    }
    pub fn gd_free_blocks(&self, g: u32) -> u32 {
        self.gd_count(g, 0xC, 0x2C)
    }
    pub fn gd_free_inodes(&self, g: u32) -> u32 {
        self.gd_count(g, 0xE, 0x2E)
    }
    pub fn gd_used_dirs(&self, g: u32) -> u32 {
        self.gd_count(g, 0x10, 0x30)
    }
    pub fn gd_itable_unused(&self, g: u32) -> u32 {
        self.gd_count(g, 0x1C, 0x32)
    }
    pub fn set_gd_free_blocks(&mut self, g: u32, v: u32) {
        self.set_gd_count(g, 0xC, 0x2C, v)
    }
    pub fn set_gd_free_inodes(&mut self, g: u32, v: u32) {
        self.set_gd_count(g, 0xE, 0x2E, v)
    }
    pub fn set_gd_used_dirs(&mut self, g: u32, v: u32) {
        self.set_gd_count(g, 0x10, 0x30, v)
    }
    pub fn set_gd_itable_unused(&mut self, g: u32, v: u32) {
        self.set_gd_count(g, 0x1C, 0x32, v)
    }
    pub fn gd_flags(&self, g: u32) -> u16 {
        self.gd16(g, 0x12)
    }
    pub fn set_gd_flags(&mut self, g: u32, v: u16) {
        self.set_gd16(g, 0x12, v)
    }

    /// The checksum the descriptor of group `g` should carry.
    pub fn gd_checksum(&self, g: u32) -> u16 {
        let o = self.gdo(g);
        let Some(desc) = self.gdt.get(o..o + self.desc_size) else { return 0 };
        if self.csum {
            let mut c = crc32c(self.seed, &g.to_le_bytes());
            c = crc32c(c, &desc[..0x1E]);
            c = crc32c(c, &[0, 0]);
            if self.desc_size > 0x20 {
                c = crc32c(c, &desc[0x20..]);
            }
            c as u16
        } else if self.gdt_csum {
            let mut c = crc16(0xFFFF, &self.uuid);
            c = crc16(c, &g.to_le_bytes());
            c = crc16(c, &desc[..0x1E]);
            if self.is64() && self.desc_size > 0x20 {
                c = crc16(c, &desc[0x20..]);
            }
            c
        } else {
            0
        }
    }

    pub fn gd_seal(&mut self, g: u32) {
        if self.csum || self.gdt_csum {
            let c = self.gd_checksum(g);
            let at = self.gdo(g) + 0x1E;
            put16(&mut self.gdt, at, c);
        }
    }

    // ---------------------------------------------------------------- bitmaps

    /// The on-disk bitmap of an uninitialised group, computed.
    fn synth_bitmap(&self, inode: bool, g: u32) -> Result<Vec<u8>, Errno> {
        let mut data = zeroed(self.bs)?;
        let valid = if inode { self.ipg } else { self.group_nblocks(g) } as usize;
        for i in valid..self.bs * 8 {
            set_bit(&mut data, i);
        }
        if !inode {
            let start = self.group_start(g);
            let end = start + self.group_nblocks(g) as u64;
            let mut i = self.zone.partition_point(|&(_, e)| e <= start);
            while let Some(&(s, e)) = self.zone.get(i) {
                if s >= end {
                    break;
                }
                for b in s.max(start)..e.min(end) {
                    set_bit(&mut data, (b - start) as usize);
                }
                i += 1;
            }
        }
        Ok(data)
    }

    fn bm_expected_csum(&self, inode: bool, g: u32) -> u32 {
        let lo = self.gd16(g, if inode { 0x1A } else { 0x18 }) as u32;
        let hi = if self.is64() { self.gd16(g, if inode { 0x3A } else { 0x38 }) as u32 } else { 0 };
        lo | hi << 16
    }

    fn bm_bytes(&self, inode: bool) -> usize {
        (if inode { self.ipg } else { self.bpg } as usize / 8).min(self.bs)
    }

    fn bm_flush_one(&mut self, key: (bool, u32)) -> Result<(), Errno> {
        let (inode, g) = key;
        let Some(bm) = self.bms.get_mut(&key) else { return Ok(()) };
        if !bm.dirty {
            return Ok(());
        }
        let data = core::mem::take(&mut bm.data);
        let loc = if inode { self.gd_inode_bitmap(g) } else { self.gd_block_bitmap(g) };
        let r = self.dev_write(loc, &data);
        let csum = crc32c(self.seed, &data[..self.bm_bytes(inode).min(data.len())]);
        if let Some(bm) = self.bms.get_mut(&key) {
            bm.data = data;
            if r.is_ok() {
                bm.dirty = false;
            }
        }
        r?;
        if self.csum {
            self.set_gd16(g, if inode { 0x1A } else { 0x18 }, csum as u16);
            if self.is64() {
                self.set_gd16(g, if inode { 0x3A } else { 0x38 }, (csum >> 16) as u16);
            }
        }
        Ok(())
    }

    pub fn flush_bitmaps(&mut self) -> Result<(), Errno> {
        let keys: Vec<(bool, u32)> = self.bms.iter().filter(|(_, b)| b.dirty).map(|(&k, _)| k).collect();
        for k in keys {
            self.bm_flush_one(k)?;
        }
        Ok(())
    }

    fn bm_load(&mut self, inode: bool, g: u32) -> Result<(), Errno> {
        let key = (inode, g);
        self.clock += 1;
        let clock = self.clock;
        if let Some(b) = self.bms.get_mut(&key) {
            b.stamp = clock;
            return Ok(());
        }
        if g >= self.groups || self.bad_groups.contains(&g) {
            return Err(EIO);
        }
        while self.bms.len() >= BITMAP_CACHE {
            let Some((&oldest, _)) = self.bms.iter().min_by_key(|(_, b)| b.stamp) else { break };
            self.bm_flush_one(oldest)?;
            self.bms.remove(&oldest);
        }
        let flags = self.gd_flags(g);
        let uninit_flag = if inode { GD_INODE_UNINIT } else { GD_BLOCK_UNINIT };
        let (data, dirty) = if self.uninit_bg() && flags & uninit_flag != 0 {
            (self.synth_bitmap(inode, g)?, true)
        } else {
            let loc = if inode { self.gd_inode_bitmap(g) } else { self.gd_block_bitmap(g) };
            let mut data = zeroed(self.bs)?;
            self.dev_read(loc, &mut data)?;
            let mut got = crc32c(self.seed, &data[..self.bm_bytes(inode)]);
            if !self.is64() {
                got &= 0xFFFF; // 32-byte descriptors only hold the low half
            }
            if self.csum && got != self.bm_expected_csum(inode, g) {
                self.bad_groups.insert(g);
                self.note_error(format_args!("group {}: {} bitmap checksum mismatch, group not used", g, if inode { "inode" } else { "block" }));
                return Err(EIO);
            }
            if !inode {
                // The bits of the group's own metadata must be set.
                let start = self.group_start(g);
                let end = start + self.group_nblocks(g) as u64;
                let mut i = self.zone.partition_point(|&(_, e)| e <= start);
                while let Some(&(s, e)) = self.zone.get(i) {
                    if s >= end {
                        break;
                    }
                    if (s.max(start)..e.min(end)).any(|b| !test_bit(&data, (b - start) as usize)) {
                        self.bad_groups.insert(g);
                        self.note_error(format_args!("group {}: block bitmap does not cover the group's metadata, group not used", g));
                        return Err(EIO);
                    }
                    i += 1;
                }
            }
            (data, false)
        };
        self.bms.insert(key, Bm { data, dirty, stamp: clock });
        Ok(())
    }

    /// A bitmap to modify.  Loading an uninitialised group initialises it.
    fn bm_mut(&mut self, inode: bool, g: u32) -> Result<&mut Vec<u8>, Errno> {
        if self.ro {
            return Err(EROFS);
        }
        self.bm_load(inode, g)?;
        let flag = if inode { GD_INODE_UNINIT } else { GD_BLOCK_UNINIT };
        let flags = self.gd_flags(g);
        if flags & flag != 0 {
            self.set_gd_flags(g, flags & !flag);
        }
        let bm = self.bms.get_mut(&(inode, g)).ok_or(EIO)?;
        bm.dirty = true;
        Ok(&mut bm.data)
    }

    // ---------------------------------------------------------------- blocks

    pub fn can_use_reserved(&self) -> bool {
        crate::task::fs_cred().is_none_or(|c| c.euid == 0)
    }

    pub fn blocks_available(&self, reserved_ok: bool) -> u64 {
        if reserved_ok { self.free_blocks } else { self.free_blocks.saturating_sub(self.r_blocks) }
    }

    /// Allocate between 1 and `want` contiguous blocks near `goal`.
    pub fn alloc_blocks(&mut self, goal: u64, want: u32) -> Result<(u64, u32), Errno> {
        if self.ro {
            return Err(EROFS);
        }
        let avail = self.blocks_available(self.can_use_reserved());
        if avail == 0 || want == 0 {
            return Err(ENOSPC);
        }
        let goal = if goal < self.first_data as u64 || goal >= self.blocks_count { self.first_data as u64 } else { goal };
        let g0 = self.group_of_block(goal);
        let off0 = (goal - self.group_start(g0)) as usize;
        let want = (want as u64).min(avail) as u32;
        for k in 0..self.groups {
            let g = (g0 + k) % self.groups;
            if self.gd_free_blocks(g) == 0 || self.bad_groups.contains(&g) {
                continue;
            }
            if self.bm_load(false, g).is_err() {
                continue;
            }
            let nbits = self.group_nblocks(g) as usize;
            let start = self.group_start(g);
            let found = {
                let bm = &self.bms.get(&(false, g)).ok_or(EIO)?.data;
                let mut f = find_zero(bm, if k == 0 { off0.min(nbits) } else { 0 }, nbits);
                if f.is_none() && k == 0 && off0 > 0 {
                    f = find_zero(bm, 0, nbits);
                }
                f.map(|first| {
                    let mut end = first + 1;
                    let limit = nbits.min(first + want as usize);
                    while end < limit && !test_bit(bm, end) {
                        end += 1;
                    }
                    (first, end - first)
                })
            };
            let Some((first, n)) = found else { continue };
            let b = start + first as u64;
            if self.zone_overlaps(b, n as u64) {
                self.bad_groups.insert(g);
                self.note_error(format_args!("group {}: bitmap offers metadata blocks, group not used", g));
                continue;
            }
            let bm = self.bm_mut(false, g)?;
            for i in first..first + n {
                set_bit(bm, i);
            }
            let free = self.gd_free_blocks(g);
            self.set_gd_free_blocks(g, free.saturating_sub(n as u32));
            self.free_blocks = self.free_blocks.saturating_sub(n as u64);
            self.sb_dirty = true;
            return Ok((b, n as u32));
        }
        Err(ENOSPC)
    }

    /// Free `[start, start+len)`.  Ranges that are outside the volume, hit
    /// metadata or are already free are reported and skipped.
    pub fn free_blocks_range(&mut self, start: u64, len: u64) -> Result<(), Errno> {
        if self.ro {
            return Err(EROFS);
        }
        if len == 0 {
            return Ok(());
        }
        let end = start.checked_add(len).ok_or(EIO)?;
        if start < self.first_data as u64 || end > self.blocks_count || self.zone_overlaps(start, len) {
            self.note_error(format_args!("refusing to free blocks {}..{} (outside the volume or metadata)", start, end));
            return Err(EIO);
        }
        self.discard(start, len);
        let mut b = start;
        while b < end {
            let g = self.group_of_block(b);
            let gstart = self.group_start(g);
            let gend = gstart + self.group_nblocks(g) as u64;
            let stop = end.min(gend);
            let bm = match self.bm_mut(false, g) {
                Ok(bm) => bm,
                Err(e) => return Err(e),
            };
            let mut freed = 0u32;
            for x in b..stop {
                let i = (x - gstart) as usize;
                if test_bit(bm, i) {
                    clear_bit(bm, i);
                    freed += 1;
                }
            }
            if freed as u64 != stop - b {
                self.note_error(format_args!("group {}: freeing blocks that were already free", g));
            }
            let f = self.gd_free_blocks(g);
            self.set_gd_free_blocks(g, f.saturating_add(freed));
            self.free_blocks += freed as u64;
            self.sb_dirty = true;
            b = stop;
        }
        Ok(())
    }

    // ---------------------------------------------------------------- inodes

    /// Allocate an inode number.  `parent_group` is where the parent lives.
    pub fn alloc_inode(&mut self, parent_group: u32, is_dir: bool) -> Result<u32, Errno> {
        if self.ro {
            return Err(EROFS);
        }
        if self.free_inodes == 0 {
            return Err(ENOSPC);
        }
        let mut start = parent_group.min(self.groups - 1);
        if is_dir {
            // Spread directories: the first group with at least average free
            // inodes and blocks, looking from a rotating start for top-level
            // directories and from the parent otherwise.
            let avg_i = (self.free_inodes / self.groups as u64) as u32;
            let avg_b = self.free_blocks / self.groups as u64;
            let from = if parent_group == 0 && self.rotor_top() { self.dir_rotor % self.groups } else { start };
            for k in 0..self.groups {
                let g = (from + k) % self.groups;
                if self.gd_free_inodes(g) > 0 && self.gd_free_inodes(g) >= avg_i && self.gd_free_blocks(g) as u64 >= avg_b / 2 && !self.bad_groups.contains(&g) {
                    start = g;
                    break;
                }
            }
            if from != start || parent_group == 0 {
                self.dir_rotor = start.wrapping_add(1);
            }
        }
        for k in 0..self.groups {
            let g = (start + k) % self.groups;
            if self.gd_free_inodes(g) == 0 || self.bad_groups.contains(&g) {
                continue;
            }
            if self.bm_load(true, g).is_err() {
                continue;
            }
            let ipg = self.ipg as usize;
            let mut from = 0usize;
            let mut found = None;
            while let Some(idx) = {
                let bm = &self.bms.get(&(true, g)).ok_or(EIO)?.data;
                find_zero(bm, from, ipg)
            } {
                // A bitmap that says "free" for an inode that is in use would
                // make us overwrite it: look before taking it.
                let watermark = if self.uninit_bg() { ipg - self.gd_itable_unused(g).min(self.ipg) as usize } else { ipg };
                let in_use = idx < watermark && {
                    let ino = g * self.ipg + idx as u32 + 1;
                    match self.inode_loc(ino).and_then(|(blk, off)| self.rd(blk, true, |d| le16(d, off + 0x1A) != 0 && le16(d, off) != 0)) {
                        Ok(v) => v,
                        Err(_) => true,
                    }
                };
                if !in_use {
                    found = Some(idx);
                    break;
                }
                self.note_error(format_args!("group {}: inode bitmap lies about inode {}", g, g * self.ipg + idx as u32 + 1));
                let bm = self.bm_mut(true, g)?;
                set_bit(bm, idx);
                from = idx + 1;
            }
            let Some(idx) = found else { continue };
            let bm = self.bm_mut(true, g)?;
            set_bit(bm, idx);
            let free = self.gd_free_inodes(g);
            self.set_gd_free_inodes(g, free.saturating_sub(1));
            if is_dir {
                let d = self.gd_used_dirs(g);
                self.set_gd_used_dirs(g, d + 1);
            }
            if self.uninit_bg() {
                let used_to = (ipg - self.gd_itable_unused(g).min(self.ipg) as usize) as usize;
                if idx >= used_to {
                    // Inodes below the new high-water mark must be zero.
                    if self.gd_flags(g) & GD_ITABLE_ZEROED == 0 && idx > used_to {
                        let table = self.gd_inode_table(g);
                        let from = used_to * self.inode_size;
                        let to = idx * self.inode_size;
                        for blk in from / self.bs..=(to.saturating_sub(1)) / self.bs {
                            let lo = (blk * self.bs).max(from) - blk * self.bs;
                            let hi = ((blk + 1) * self.bs).min(to) - blk * self.bs;
                            if hi > lo {
                                self.wr(table + blk as u64, |d| d[lo..hi].fill(0))?;
                            }
                        }
                    }
                    self.set_gd_itable_unused(g, (ipg - idx - 1) as u32);
                }
            }
            self.free_inodes -= 1;
            self.sb_dirty = true;
            return Ok(g * self.ipg + idx as u32 + 1);
        }
        Err(ENOSPC)
    }

    fn rotor_top(&self) -> bool {
        true
    }

    pub fn free_inode_bit(&mut self, ino: u32, is_dir: bool) -> Result<(), Errno> {
        if ino == 0 || ino > self.inodes_count {
            return Err(EIO);
        }
        let g = (ino - 1) / self.ipg;
        let idx = ((ino - 1) % self.ipg) as usize;
        let bm = self.bm_mut(true, g)?;
        if !test_bit(bm, idx) {
            self.note_error(format_args!("inode {} freed twice", ino));
            return Ok(());
        }
        clear_bit(bm, idx);
        let f = self.gd_free_inodes(g);
        self.set_gd_free_inodes(g, f + 1);
        if is_dir {
            let d = self.gd_used_dirs(g);
            self.set_gd_used_dirs(g, d.saturating_sub(1));
        }
        self.free_inodes += 1;
        self.sb_dirty = true;
        Ok(())
    }

    /// Where inode `ino` lives: (table block, byte offset in it).
    pub fn inode_loc(&self, ino: u32) -> Result<(u64, usize), Errno> {
        if ino == 0 || ino > self.inodes_count {
            return Err(EIO);
        }
        let g = (ino - 1) / self.ipg;
        if self.bad_groups.contains(&g) {
            return Err(EIO);
        }
        let idx = ((ino - 1) % self.ipg) as u64;
        let byte = idx * self.inode_size as u64;
        let blk = self.gd_inode_table(g) + byte / self.bs as u64;
        Ok((blk, (byte % self.bs as u64) as usize))
    }

    // ---------------------------------------------------------------- sync

    /// Write the superblock with fresh counters and checksum.
    pub fn write_super(&mut self, now: u64) -> Result<(), Errno> {
        let fb = self.free_blocks;
        put32(&mut self.sb, 0x0C, fb as u32);
        if self.incompat & INCOMPAT_64BIT != 0 {
            put32(&mut self.sb, 0x158, (fb >> 32) as u32);
        }
        put32(&mut self.sb, 0x10, self.free_inodes as u32);
        put32(&mut self.sb, 0x30, now as u32);
        let kb = le32(&self.sb, 0x178) as u64 | (le32(&self.sb, 0x17C) as u64) << 32;
        let kb = kb + core::mem::take(&mut self.kbytes);
        put32(&mut self.sb, 0x178, kb as u32);
        put32(&mut self.sb, 0x17C, (kb >> 32) as u32);
        if self.csum {
            let c = crc32c(!0, &self.sb[..0x3FC]);
            put32(&mut self.sb, 0x3FC, c);
        }
        let data = self.sb.clone();
        self.kbytes += 1;
        self.disk.write(1024, &data)?;
        self.sb_dirty = false;
        Ok(())
    }

    /// Write everything that is cached, then the superblock, then flush.
    pub fn sync_all(&mut self, now: u64) -> Result<(), Errno> {
        if self.ro {
            return Ok(());
        }
        self.flush_bitmaps()?;
        if self.gdt_dirty {
            let dirty: Vec<u32> = (0..self.groups).filter(|&g| self.gd_dirty[g as usize]).collect();
            for &g in &dirty {
                self.gd_seal(g);
            }
            let per = (self.bs / self.desc_size) as u32;
            let mut blocks: Vec<u32> = dirty.iter().map(|g| g / per).collect();
            blocks.dedup();
            for gb in blocks {
                let from = gb as usize * self.bs;
                let to = (from + self.bs).min(self.gdt.len());
                let mut buf = zeroed(self.bs)?;
                buf[..to - from].copy_from_slice(&self.gdt[from..to]);
                let blk = self.first_data as u64 + 1 + gb as u64;
                self.dev_write(blk, &buf)?;
            }
            for d in self.gd_dirty.iter_mut() {
                *d = false;
            }
            self.gdt_dirty = false;
        }
        self.flush_cache()?;
        self.write_super(now)?;
        self.disk.flush()
    }
}
