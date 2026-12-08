// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Raw inodes and file block mappings (extent trees and indirect blocks).
//!
//! Reading maps single blocks through the tree.  Writing never edits a tree
//! in place: the whole mapping is loaded as a sorted list of extents,
//! changed in memory, and stored again (reusing the tree's existing blocks,
//! allocating or freeing only the difference).  That makes splitting,
//! merging, growing and shrinking one code path for both formats.

use super::crc::crc32c;
use super::util::*;
use super::*;
use crate::errno::*;
use alloc::collections::BTreeMap;

const EXT_MAGIC: u16 = 0xF30A;
pub const EXT_MAX_INIT: u32 = 32768;
pub const EXT_MAX_UNINIT: u32 = 32767;
const MAX_NODES: usize = 1 << 16;
const MAX_PTRS: usize = 1 << 21;

/// A run of file blocks `[l, l+len)` stored at `[p, p+len)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ext {
    pub l: u32,
    pub len: u32,
    pub p: u64,
    pub uninit: bool,
}

/// A raw on-disk inode.
#[derive(Clone)]
pub struct Di {
    pub ino: u32,
    pub b: Vec<u8>,
}

/// Block-map index blocks are identified by their position in the tree.
const KEY_IND: u64 = 1;
const KEY_DIND: u64 = 2;
const KEY_TIND: u64 = 3;
const KEY_DIND_CHILD: u64 = 1 << 32;
const KEY_TIND_L2: u64 = 2 << 32;
const KEY_TIND_L3: u64 = 3 << 32;

pub fn enc_time(sec: u64) -> (u32, u32) {
    let lo = sec as u32;
    let epoch = ((sec as i64 - lo as i32 as i64) >> 32) & 3;
    (lo, epoch as u32)
}

pub fn dec_time(lo: u32, extra: u32) -> u64 {
    let t = lo as i32 as i64 + (((extra & 3) as i64) << 32);
    t.max(0) as u64
}

impl Di {
    pub fn mode(&self) -> u16 {
        le16(&self.b, 0)
    }
    pub fn set_mode(&mut self, m: u16) {
        put16(&mut self.b, 0, m)
    }
    pub fn is_dir(&self) -> bool {
        self.mode() & S_IFMT == S_IFDIR
    }
    pub fn is_reg(&self) -> bool {
        self.mode() & S_IFMT == S_IFREG
    }
    pub fn is_symlink(&self) -> bool {
        self.mode() & S_IFMT == S_IFLNK
    }
    pub fn uid(&self) -> u32 {
        le16(&self.b, 2) as u32 | (le16(&self.b, 0x78) as u32) << 16
    }
    pub fn gid(&self) -> u32 {
        le16(&self.b, 0x18) as u32 | (le16(&self.b, 0x7A) as u32) << 16
    }
    pub fn set_uid(&mut self, v: u32) {
        put16(&mut self.b, 2, v as u16);
        put16(&mut self.b, 0x78, (v >> 16) as u16);
    }
    pub fn set_gid(&mut self, v: u32) {
        put16(&mut self.b, 0x18, v as u16);
        put16(&mut self.b, 0x7A, (v >> 16) as u16);
    }
    pub fn links(&self) -> u16 {
        le16(&self.b, 0x1A)
    }
    pub fn set_links(&mut self, v: u16) {
        put16(&mut self.b, 0x1A, v)
    }
    pub fn flags(&self) -> u32 {
        le32(&self.b, 0x20)
    }
    pub fn set_flags(&mut self, v: u32) {
        put32(&mut self.b, 0x20, v)
    }
    pub fn gen_(&self) -> u32 {
        le32(&self.b, 0x64)
    }
    pub fn file_acl(&self) -> u64 {
        le32(&self.b, 0x68) as u64 | (le16(&self.b, 0x76) as u64) << 32
    }
    pub fn dtime(&self) -> u32 {
        le32(&self.b, 0x14)
    }
    pub fn set_dtime(&mut self, v: u32) {
        put32(&mut self.b, 0x14, v)
    }
    pub fn iblock(&self) -> &[u8] {
        &self.b[0x28..0x64]
    }
    pub fn extra_isize(&self) -> usize {
        if self.b.len() > 128 { le16(&self.b, 0x80) as usize } else { 0 }
    }
    /// Does the inode have the (extra) field ending `rel_end` bytes after 0x80?
    fn has_extra(&self, rel_end: usize) -> bool {
        self.b.len() >= 128 + rel_end && self.extra_isize() >= rel_end
    }
    pub fn mtime(&self) -> u64 {
        dec_time(le32(&self.b, 0x10), if self.has_extra(12) { le32(&self.b, 0x88) } else { 0 })
    }
    /// (seconds, nanoseconds) of one time field; the nanoseconds exist in 256-byte inodes only.
    pub fn time_ns(&self, which: Time) -> (u64, u32) {
        let (off, extra_off, extra_end) = match which {
            Time::Atime => (0x8, 0x8C, 16),
            Time::Ctime => (0xC, 0x84, 8),
            Time::Mtime => (0x10, 0x88, 12),
            Time::Crtime => (0x90, 0x94, 24),
        };
        let extra = if self.has_extra(extra_end) { le32(&self.b, extra_off) } else { 0 };
        (dec_time(le32(&self.b, off), extra), extra >> 2)
    }
    pub fn set_time(&mut self, which: Time, sec: u64) {
        let (lo, ep) = enc_time(sec);
        let (off, extra_off, extra_end) = match which {
            Time::Atime => (0x8, 0x8C, 16),
            Time::Ctime => (0xC, 0x84, 8),
            Time::Mtime => (0x10, 0x88, 12),
            Time::Crtime => (0x90, 0x94, 24),
        };
        if which == Time::Crtime && !self.has_extra(24) {
            return;
        }
        put32(&mut self.b, off, lo);
        if self.has_extra(extra_end) {
            put32(&mut self.b, extra_off, ep);
        }
    }
    pub fn set_all_times(&mut self, sec: u64) {
        for t in [Time::Atime, Time::Ctime, Time::Mtime, Time::Crtime] {
            self.set_time(t, sec);
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Time {
    Atime,
    Ctime,
    Mtime,
    Crtime,
}

impl Fs {
    pub fn di_size(&self, di: &Di) -> u64 {
        let lo = le32(&di.b, 4) as u64;
        if di.is_reg() || self.incompat & INCOMPAT_LARGEDIR != 0 { lo | (le32(&di.b, 0x6C) as u64) << 32 } else { lo }
    }

    pub fn set_di_size(&self, di: &mut Di, size: u64) -> Result<(), Errno> {
        put32(&mut di.b, 4, size as u32);
        if di.is_reg() || self.incompat & INCOMPAT_LARGEDIR != 0 {
            put32(&mut di.b, 0x6C, (size >> 32) as u32);
        } else if size >> 32 != 0 {
            return Err(EFBIG);
        }
        Ok(())
    }

    fn inode_seed(&self, ino: u32, gen_: u32) -> u32 {
        crc32c(crc32c(self.seed, &ino.to_le_bytes()), &gen_.to_le_bytes())
    }

    pub fn di_seed(&self, di: &Di) -> u32 {
        self.inode_seed(di.ino, di.gen_())
    }

    fn inode_csum(&self, di: &Di) -> u32 {
        let b = &di.b;
        let mut c = self.di_seed(di);
        c = crc32c(c, &b[..0x7C]);
        c = crc32c(c, &[0, 0]);
        c = crc32c(c, &b[0x7E..0x80]);
        if b.len() > 128 {
            c = crc32c(c, &b[0x80..0x82]);
            if di.extra_isize() >= 4 {
                c = crc32c(c, &[0, 0]);
                c = crc32c(c, &b[0x84..]);
            } else {
                c = crc32c(c, &b[0x82..]);
            }
        }
        c
    }

    pub fn read_inode(&mut self, ino: u32) -> Result<Di, Errno> {
        let (blk, off) = self.inode_loc(ino)?;
        let isz = self.inode_size;
        let b = self.rd(blk, true, |d| d.get(off..off + isz).map(|s| s.to_vec())).and_then(|v| v.ok_or(EIO))?;
        let di = Di { ino, b };
        if self.csum && !di.b.iter().all(|&x| x == 0) {
            let c = self.inode_csum(&di);
            let stored = le16(&di.b, 0x7C) as u32 | if di.extra_isize() >= 4 && di.b.len() > 128 { (le16(&di.b, 0x82) as u32) << 16 } else { 0 };
            let c = if di.extra_isize() >= 4 && di.b.len() > 128 { c } else { c & 0xFFFF };
            if c != stored {
                self.note_error(format_args!("inode {}: checksum mismatch", ino));
                return Err(EIO);
            }
        }
        Ok(di)
    }

    pub fn write_inode(&mut self, di: &mut Di) -> Result<(), Errno> {
        if self.csum {
            let c = self.inode_csum(di);
            put16(&mut di.b, 0x7C, c as u16);
            if di.extra_isize() >= 4 && di.b.len() > 128 {
                put16(&mut di.b, 0x82, (c >> 16) as u16);
            }
        }
        let (blk, off) = self.inode_loc(di.ino)?;
        let isz = self.inode_size;
        let b = &di.b;
        self.wr(blk, |d| {
            if let Some(dst) = d.get_mut(off..off + isz) {
                dst.copy_from_slice(b);
            }
        })
    }

    /// Set i_blocks (in 512-byte units) from the number of file-system blocks
    /// owned by the inode, including an extended-attribute block.
    pub fn set_i_blocks(&self, di: &mut Di, fs_blocks: u64) -> Result<(), Errno> {
        let mut sectors = fs_blocks * (self.bs as u64 / 512);
        if di.file_acl() != 0 {
            sectors += self.bs as u64 / 512;
        }
        if sectors >> 48 != 0 {
            return Err(EFBIG);
        }
        put32(&mut di.b, 0x1C, sectors as u32);
        put16(&mut di.b, 0x74, (sectors >> 32) as u16);
        let f = di.flags();
        if f & FL_HUGE_FILE != 0 {
            di.set_flags(f & !FL_HUGE_FILE);
        }
        Ok(())
    }

    fn range_ok(&self, p: u64, len: u64) -> bool {
        p >= self.first_data as u64 && p.checked_add(len).is_some_and(|e| e <= self.blocks_count) && !self.zone_overlaps(p, len)
    }

    // ---------------------------------------------------------------- reading

    fn ext_node_header(&self, buf: &[u8], is_root: bool, expect_depth: Option<u16>) -> Result<(usize, usize, u16), Errno> {
        if le16(buf, 0) != EXT_MAGIC {
            return Err(EIO);
        }
        let entries = le16(buf, 2) as usize;
        let max = le16(buf, 4) as usize;
        let depth = le16(buf, 6);
        let cap = (buf.len().saturating_sub(12)) / 12;
        if entries > max || max > cap || depth > 5 || (!is_root && max == 0) {
            return Err(EIO);
        }
        if expect_depth.is_some_and(|d| d != depth) {
            return Err(EIO);
        }
        Ok((entries, max, depth))
    }

    /// Read an extent-tree block and check it (header, checksum).
    fn read_ext_block(&mut self, di: &Di, blk: u64, expect_depth: u16) -> Result<(Vec<u8>, usize, usize), Errno> {
        if !self.range_ok(blk, 1) {
            self.note_error(format_args!("inode {}: extent block {} outside the volume", di.ino, blk));
            return Err(EIO);
        }
        let buf = self.rd(blk, false, |d| d.to_vec())?;
        let (entries, max, _) = self.ext_node_header(&buf, false, Some(expect_depth)).inspect_err(|_| {
            self.note_error(format_args!("inode {}: bad extent block {}", di.ino, blk));
        })?;
        if self.csum {
            let end = 12 + max * 12;
            if end + 4 > buf.len() || crc32c(self.di_seed(di), &buf[..end]) != le32(&buf, end) {
                self.note_error(format_args!("inode {}: extent block {} checksum mismatch", di.ino, blk));
                return Err(EIO);
            }
        }
        Ok((buf, entries, max))
    }

    fn parse_extent(&self, buf: &[u8], i: usize) -> Result<Ext, Errno> {
        let o = 12 + i * 12;
        let l = le32(buf, o);
        let raw = le16(buf, o + 4) as u32;
        let p = le32(buf, o + 8) as u64 | (le16(buf, o + 6) as u64) << 32;
        let (len, uninit) = if raw > EXT_MAX_INIT { (raw - EXT_MAX_INIT, true) } else { (raw, false) };
        if len == 0 || (l as u64 + len as u64) > (1 << 32) || !self.range_ok(p, len as u64) {
            return Err(EIO);
        }
        Ok(Ext { l, len, p, uninit })
    }

    /// The extent covering `lblk`, if any.
    pub fn map_lookup(&mut self, di: &Di, lblk: u32) -> Result<Option<Ext>, Errno> {
        if di.flags() & FL_EXTENTS == 0 {
            return self.bmap_lookup(di, lblk);
        }
        let mut node = copy_vec(di.iblock())?;
        let mut is_root = true;
        let mut expect = None;
        for _ in 0..8 {
            let (entries, _, depth) = self.ext_node_header(&node, is_root, expect).map_err(|e| {
                self.note_error(format_args!("inode {}: bad extent header", di.ino));
                e
            })?;
            if depth == 0 {
                for i in 0..entries {
                    let l = le32(&node, 12 + i * 12);
                    let raw = le16(&node, 16 + i * 12) as u32;
                    let len = if raw > EXT_MAX_INIT { raw - EXT_MAX_INIT } else { raw };
                    if lblk >= l && (lblk as u64) < l as u64 + len as u64 {
                        return match self.parse_extent(&node, i) {
                            Ok(e) => Ok(Some(e)),
                            Err(e) => {
                                self.note_error(format_args!("inode {}: invalid extent", di.ino));
                                Err(e)
                            }
                        };
                    }
                }
                return Ok(None);
            }
            let mut pick = None;
            for i in 0..entries {
                if le32(&node, 12 + i * 12) <= lblk {
                    pick = Some(i);
                } else {
                    break;
                }
            }
            let Some(i) = pick else { return Ok(None) };
            let child = le32(&node, 12 + i * 12 + 4) as u64 | (le16(&node, 12 + i * 12 + 8) as u64) << 32;
            let (buf, _, _) = self.read_ext_block(di, child, depth - 1)?;
            node = buf;
            is_root = false;
            expect = Some(depth - 1);
        }
        Err(EIO)
    }

    fn ptr_at(&mut self, di: &Di, blk: u32, idx: usize) -> Result<u32, Errno> {
        if blk == 0 {
            return Ok(0);
        }
        if !self.range_ok(blk as u64, 1) {
            self.note_error(format_args!("inode {}: indirect block {} invalid", di.ino, blk));
            return Err(EIO);
        }
        let p = self.rd(blk as u64, false, |d| le32(d, idx * 4))?;
        Ok(p)
    }

    fn bmap_lookup(&mut self, di: &Di, lblk: u32) -> Result<Option<Ext>, Errno> {
        let ppb = (self.bs / 4) as u64;
        let n = lblk as u64;
        let ib = |i: usize| le32(di.iblock(), i * 4);
        let p = if n < 12 {
            ib(n as usize)
        } else if n - 12 < ppb {
            self.ptr_at(di, ib(12), (n - 12) as usize)?
        } else if n - 12 - ppb < ppb * ppb {
            let m = n - 12 - ppb;
            let l1 = self.ptr_at(di, ib(13), (m / ppb) as usize)?;
            self.ptr_at(di, l1, (m % ppb) as usize)?
        } else {
            let m = n - 12 - ppb - ppb * ppb;
            if m >= ppb * ppb * ppb {
                return Ok(None);
            }
            let l1 = self.ptr_at(di, ib(14), (m / (ppb * ppb)) as usize)?;
            let l2 = self.ptr_at(di, l1, (m / ppb % ppb) as usize)?;
            self.ptr_at(di, l2, (m % ppb) as usize)?
        };
        if p == 0 {
            return Ok(None);
        }
        if !self.range_ok(p as u64, 1) {
            self.note_error(format_args!("inode {}: block {} invalid", di.ino, p));
            return Err(EIO);
        }
        Ok(Some(Ext { l: lblk, len: 1, p: p as u64, uninit: false }))
    }

    /// Every mapped extent (sorted, merged) and the tree's own blocks as
    /// `(key, block)` pairs.
    pub fn load_map(&mut self, di: &Di) -> Result<(Vec<Ext>, Vec<(u64, u64)>), Errno> {
        let mut out = Vec::new();
        let mut meta = Vec::new();
        if di.flags() & FL_EXTENTS != 0 {
            let root = copy_vec(di.iblock())?;
            let mut budget = MAX_NODES;
            self.load_ext_node(di, &root, true, None, &mut out, &mut meta, &mut budget)?;
        } else {
            self.load_bmap(di, &mut out, &mut meta)?;
        }
        Ok((out, meta))
    }

    #[allow(clippy::too_many_arguments)]
    fn load_ext_node(
        &mut self,
        di: &Di,
        node: &[u8],
        is_root: bool,
        expect: Option<u16>,
        out: &mut Vec<Ext>,
        meta: &mut Vec<(u64, u64)>,
        budget: &mut usize,
    ) -> Result<(), Errno> {
        let (entries, _, depth) = self.ext_node_header(node, is_root, expect).inspect_err(|_| {
            self.note_error(format_args!("inode {}: bad extent header", di.ino));
        })?;
        if *budget == 0 {
            return Err(EIO);
        }
        *budget -= 1;
        for i in 0..entries {
            if depth == 0 {
                let e = self.parse_extent(node, i).inspect_err(|_| {
                    self.note_error(format_args!("inode {}: invalid extent", di.ino));
                })?;
                if let Some(last) = out.last() {
                    if (e.l as u64) < last.l as u64 + last.len as u64 {
                        self.note_error(format_args!("inode {}: extents out of order or overlapping", di.ino));
                        return Err(EIO);
                    }
                }
                if out.len() >= MAX_EXTENTS {
                    return Err(EFBIG);
                }
                out.try_reserve(1).map_err(|_| ENOMEM)?;
                out.push(e);
            } else {
                let o = 12 + i * 12;
                let child = le32(node, o + 4) as u64 | (le16(node, o + 8) as u64) << 32;
                let (buf, _, _) = self.read_ext_block(di, child, depth - 1)?;
                if meta.iter().any(|m| m.1 == child) {
                    self.note_error(format_args!("inode {}: extent block {} referenced twice", di.ino, child));
                    return Err(EIO);
                }
                meta.try_reserve(1).map_err(|_| ENOMEM)?;
                meta.push((0, child));
                self.load_ext_node(di, &buf, false, Some(depth - 1), out, meta, budget)?;
            }
        }
        Ok(())
    }

    fn load_bmap(&mut self, di: &Di, out: &mut Vec<Ext>, meta: &mut Vec<(u64, u64)>) -> Result<(), Errno> {
        let ppb = self.bs / 4;
        let ib: Vec<u32> = (0..15).map(|i| le32(di.iblock(), i * 4)).collect();
        let mut seen = 0usize;
        let mut lblk: u64 = 0;
        for &p in &ib[..12] {
            if p != 0 {
                self.push_data(di, out, lblk, p)?;
            }
            lblk += 1;
        }
        // (pointer, levels below it, first file block, key)
        let mut todo: Vec<(u32, u32, u64, u64)> = Vec::new();
        todo.push((ib[12], 1, 12, KEY_IND));
        todo.push((ib[13], 2, 12 + ppb as u64, KEY_DIND));
        todo.push((ib[14], 3, 12 + ppb as u64 + (ppb * ppb) as u64, KEY_TIND));
        // Depth-first, in file order.
        todo.reverse();
        while let Some((p, level, first, key)) = todo.pop() {
            if p == 0 {
                continue;
            }
            if !self.range_ok(p as u64, 1) || meta.iter().any(|m| m.1 == p as u64) || meta.len() > MAX_NODES {
                self.note_error(format_args!("inode {}: bad indirect block {}", di.ino, p));
                return Err(EIO);
            }
            meta.try_reserve(1).map_err(|_| ENOMEM)?;
            meta.push((key, p as u64));
            let ptrs = self.rd(p as u64, false, |d| (0..ppb).map(|i| le32(d, i * 4)).collect::<Vec<u32>>())?;
            if level == 1 {
                for (i, &q) in ptrs.iter().enumerate() {
                    if q != 0 {
                        seen += 1;
                        if seen > MAX_PTRS {
                            return Err(EFBIG);
                        }
                        self.push_data(di, out, first + i as u64, q)?;
                    }
                }
            } else {
                let span = (ppb as u64).pow(level - 1);
                for (i, &q) in ptrs.iter().enumerate().rev() {
                    if q != 0 {
                        let child_key = if key == KEY_DIND {
                            KEY_DIND_CHILD + i as u64
                        } else if key == KEY_TIND {
                            KEY_TIND_L2 + i as u64
                        } else {
                            KEY_TIND_L3 + (key & 0xFFFF_FFFF) * ppb as u64 + i as u64
                        };
                        todo.push((q, level - 1, first + i as u64 * span, child_key));
                    }
                }
            }
        }
        Ok(())
    }

    fn push_data(&self, di: &Di, out: &mut Vec<Ext>, l: u64, p: u32) -> Result<(), Errno> {
        if l >= 1 << 32 || !self.range_ok(p as u64, 1) {
            return Err(EIO);
        }
        let _ = di;
        if let Some(last) = out.last_mut() {
            if last.l as u64 + last.len as u64 == l && last.p + last.len as u64 == p as u64 && last.len < EXT_MAX_INIT {
                last.len += 1;
                return Ok(());
            }
        }
        out.try_reserve(1).map_err(|_| ENOMEM)?;
        out.push(Ext { l: l as u32, len: 1, p: p as u64, uninit: false });
        Ok(())
    }

    // ---------------------------------------------------------------- writing

    /// Sort, merge and split extents into representable runs.
    pub fn normalize(exts: &mut Vec<Ext>) {
        exts.retain(|e| e.len > 0);
        exts.sort_by_key(|e| e.l);
        let mut out: Vec<Ext> = Vec::with_capacity(exts.len());
        for e in exts.iter() {
            let max = |u: bool| if u { EXT_MAX_UNINIT } else { EXT_MAX_INIT };
            let mut e = *e;
            if let Some(last) = out.last_mut() {
                if last.uninit == e.uninit && last.l as u64 + last.len as u64 == e.l as u64 && last.p + last.len as u64 == e.p {
                    let room = max(e.uninit) - last.len.min(max(e.uninit));
                    let take = room.min(e.len);
                    last.len += take;
                    e.l = e.l.wrapping_add(take);
                    e.p += take as u64;
                    e.len -= take;
                }
            }
            while e.len > 0 {
                let take = e.len.min(max(e.uninit));
                out.push(Ext { l: e.l, len: take, p: e.p, uninit: e.uninit });
                e.l = e.l.wrapping_add(take);
                e.p += take as u64;
                e.len -= take;
            }
        }
        *exts = out;
    }

    /// Store `exts` (already normalised) as the mapping of `di`.  Tree blocks
    /// in `old` are reused; others are allocated near `goal` or freed.  On
    /// error nothing was changed.
    pub fn store_map(&mut self, di: &mut Di, exts: &[Ext], old: &[(u64, u64)], goal: u64) -> Result<(), Errno> {
        let data: u64 = exts.iter().map(|e| e.len as u64).sum();
        let meta = if di.flags() & FL_EXTENTS != 0 { self.store_extents(di, exts, old, goal)? } else { self.store_bmap(di, exts, old, goal)? };
        self.set_i_blocks(di, data + meta as u64)
    }

    /// Reuse `old` blocks for the needed `keys`; allocate the rest.  Returns
    /// (assignment, newly allocated, surplus old blocks).
    fn plan_meta(
        &mut self,
        keys: &[u64],
        old: &[(u64, u64)],
        by_key: bool,
        goal: u64,
    ) -> Result<(Vec<u64>, Vec<u64>, Vec<u64>), Errno> {
        let mut assigned = Vec::with_capacity(keys.len());
        let mut used = alloc::vec![false; old.len()];
        for (i, &k) in keys.iter().enumerate() {
            let pos = if by_key { old.iter().position(|o| o.0 == k) } else { (i < old.len()).then_some(i) };
            match pos {
                Some(j) => {
                    used[j] = true;
                    assigned.push(old[j].1);
                }
                None => assigned.push(0),
            }
        }
        let mut fresh = Vec::new();
        let mut g = goal;
        for a in assigned.iter_mut() {
            if *a == 0 {
                match self.alloc_blocks(g, 1) {
                    Ok((b, _)) => {
                        *a = b;
                        g = b + 1;
                        fresh.push(b);
                    }
                    Err(e) => {
                        for b in fresh {
                            let _ = self.free_blocks_range(b, 1);
                        }
                        return Err(e);
                    }
                }
            }
        }
        let surplus = old.iter().zip(&used).filter(|(_, u)| !**u).map(|(o, _)| o.1).collect();
        Ok((assigned, fresh, surplus))
    }

    fn store_extents(&mut self, di: &mut Di, exts: &[Ext], old: &[(u64, u64)], goal: u64) -> Result<usize, Errno> {
        let cap = (self.bs - 12) / 12;
        let mut counts: Vec<usize> = Vec::new();
        let mut n = exts.len();
        while n > 4 {
            let nodes = n.div_ceil(cap);
            counts.push(nodes);
            n = nodes;
        }
        let total: usize = counts.iter().sum();
        let keys = alloc::vec![0u64; total];
        let (blocks, _fresh, surplus) = self.plan_meta(&keys, old, false, goal)?;

        let seed = self.di_seed(di);
        let csum = self.csum;
        let bs = self.bs;
        let write_node = |fs: &mut Fs, blk: u64, depth: u16, entries: &[[u8; 12]]| -> Result<(), Errno> {
            let mut buf = zeroed(bs)?;
            put16(&mut buf, 0, EXT_MAGIC);
            put16(&mut buf, 2, entries.len() as u16);
            put16(&mut buf, 4, cap as u16);
            put16(&mut buf, 6, depth);
            for (i, e) in entries.iter().enumerate() {
                buf[12 + i * 12..24 + i * 12].copy_from_slice(e);
            }
            if csum {
                let end = 12 + cap * 12;
                let c = crc32c(seed, &buf[..end]);
                put32(&mut buf, end, c);
            }
            fs.put(blk, &buf)
        };
        let leaf_entry = |e: &Ext| -> [u8; 12] {
            let mut r = [0u8; 12];
            put32(&mut r, 0, e.l);
            put16(&mut r, 4, if e.uninit { e.len as u16 + EXT_MAX_INIT as u16 } else { e.len as u16 });
            put16(&mut r, 6, (e.p >> 32) as u16);
            put32(&mut r, 8, e.p as u32);
            r
        };
        let index_entry = |l: u32, blk: u64| -> [u8; 12] {
            let mut r = [0u8; 12];
            put32(&mut r, 0, l);
            put32(&mut r, 4, blk as u32);
            put16(&mut r, 8, (blk >> 32) as u16);
            r
        };
        let mut idx = 0;
        let mut up: Vec<(u32, u64)> = Vec::new();
        let root_entries: Vec<[u8; 12]>;
        let mut result = Ok(());
        if counts.is_empty() {
            root_entries = exts.iter().map(leaf_entry).collect();
        } else {
            for (level, &nodes) in counts.iter().enumerate() {
                let items: Vec<(u32, [u8; 12])> = if level == 0 {
                    exts.iter().map(|e| (e.l, leaf_entry(e))).collect()
                } else {
                    up.iter().map(|&(l, b)| (l, index_entry(l, b))).collect()
                };
                let mut next = Vec::new();
                for chunk in items.chunks(cap).take(nodes) {
                    let blk = blocks[idx];
                    idx += 1;
                    let ents: Vec<[u8; 12]> = chunk.iter().map(|c| c.1).collect();
                    if let Err(e) = write_node(self, blk, level as u16, &ents) {
                        result = Err(e);
                    }
                    next.push((chunk[0].0, blk));
                }
                up = next;
            }
            root_entries = up.iter().map(|&(l, b)| index_entry(l, b)).collect();
        }
        result?;
        let mut root = [0u8; 60];
        put16(&mut root, 0, EXT_MAGIC);
        put16(&mut root, 2, root_entries.len() as u16);
        put16(&mut root, 4, 4);
        put16(&mut root, 6, counts.len() as u16);
        for (i, e) in root_entries.iter().enumerate() {
            root[12 + i * 12..24 + i * 12].copy_from_slice(e);
        }
        di.b[0x28..0x64].copy_from_slice(&root);
        let f = di.flags();
        di.set_flags(f | FL_EXTENTS);
        for b in surplus {
            self.free_blocks_range(b, 1)?;
        }
        Ok(total)
    }

    fn store_bmap(&mut self, di: &mut Di, exts: &[Ext], old: &[(u64, u64)], goal: u64) -> Result<usize, Errno> {
        let ppb = (self.bs / 4) as u64;
        let mut direct = [0u32; 15];
        let mut nodes: BTreeMap<u64, Vec<u32>> = BTreeMap::new();
        fn node<'a>(nodes: &'a mut BTreeMap<u64, Vec<u32>>, key: u64, ppb: usize) -> Result<&'a mut Vec<u32>, Errno> {
            if !nodes.contains_key(&key) {
                let mut v = Vec::new();
                v.try_reserve_exact(ppb).map_err(|_| ENOMEM)?;
                v.resize(ppb, 0);
                nodes.insert(key, v);
            }
            nodes.get_mut(&key).ok_or(EIO)
        }
        let p3 = ppb * ppb * ppb;
        for e in exts {
            if e.p + e.len as u64 > u32::MAX as u64 {
                return Err(EFBIG);
            }
            for i in 0..e.len as u64 {
                let n = e.l as u64 + i;
                let p = (e.p + i) as u32;
                if n < 12 {
                    direct[n as usize] = p;
                } else if n - 12 < ppb {
                    node(&mut nodes, KEY_IND, ppb as usize)?[(n - 12) as usize] = p;
                } else if n - 12 - ppb < ppb * ppb {
                    let m = n - 12 - ppb;
                    node(&mut nodes, KEY_DIND_CHILD + m / ppb, ppb as usize)?[(m % ppb) as usize] = p;
                } else {
                    let m = n - 12 - ppb - ppb * ppb;
                    if m >= p3 {
                        return Err(EFBIG);
                    }
                    let (a, b, c) = (m / (ppb * ppb), m / ppb % ppb, m % ppb);
                    node(&mut nodes, KEY_TIND_L3 + a * ppb + b, ppb as usize)?[c as usize] = p;
                }
            }
        }
        // Add the interior nodes the leaves hang from.
        let leaves: Vec<u64> = nodes.keys().copied().collect();
        for k in leaves {
            let hi = k & 0xFFFF_FFFF_0000_0000;
            if hi == KEY_DIND_CHILD {
                node(&mut nodes, KEY_DIND, ppb as usize)?;
            } else if hi == KEY_TIND_L3 {
                let ab = k & 0xFFFF_FFFF;
                node(&mut nodes, KEY_TIND_L2 + ab / ppb, ppb as usize)?;
                node(&mut nodes, KEY_TIND, ppb as usize)?;
            }
        }
        let keys: Vec<u64> = nodes.keys().copied().collect();
        let (blocks, _fresh, surplus) = self.plan_meta(&keys, old, true, goal)?;
        let blk_of: BTreeMap<u64, u32> = keys.iter().copied().zip(blocks.iter().map(|&b| b as u32)).collect();
        let mut ib = direct;
        ib[12] = blk_of.get(&KEY_IND).copied().unwrap_or(0);
        ib[13] = blk_of.get(&KEY_DIND).copied().unwrap_or(0);
        ib[14] = blk_of.get(&KEY_TIND).copied().unwrap_or(0);
        for &k in &keys {
            let b = blk_of[&k];
            let hi = k & 0xFFFF_FFFF_0000_0000;
            if hi == KEY_DIND_CHILD {
                if let Some(parent) = nodes.get_mut(&KEY_DIND) {
                    parent[(k & 0xFFFF_FFFF) as usize] = b;
                }
            } else if hi == KEY_TIND_L2 {
                if let Some(parent) = nodes.get_mut(&KEY_TIND) {
                    parent[(k & 0xFFFF_FFFF) as usize] = b;
                }
            } else if hi == KEY_TIND_L3 {
                let ab = k & 0xFFFF_FFFF;
                if let Some(parent) = nodes.get_mut(&(KEY_TIND_L2 + ab / ppb)) {
                    parent[(ab % ppb) as usize] = b;
                }
            }
        }
        for (k, v) in &nodes {
            let mut buf = zeroed(self.bs)?;
            for (i, &p) in v.iter().enumerate() {
                put32(&mut buf, i * 4, p);
            }
            self.put(blk_of[k] as u64, &buf)?;
        }
        for (i, &p) in ib.iter().enumerate() {
            put32(&mut di.b, 0x28 + i * 4, p);
        }
        let f = di.flags();
        di.set_flags(f & !FL_EXTENTS);
        for b in surplus {
            self.free_blocks_range(b, 1)?;
        }
        Ok(keys.len())
    }

    /// Free every data block in `freed` ranges.
    pub fn free_extents(&mut self, freed: &[Ext]) -> Result<(), Errno> {
        for e in freed {
            self.free_blocks_range(e.p, e.len as u64)?;
        }
        Ok(())
    }
}

/// Cut everything at or beyond logical block `from` out of `exts`; returns
/// the physical runs that were cut.
pub fn cut_from(exts: &mut Vec<Ext>, from: u64) -> Vec<Ext> {
    let mut freed = Vec::new();
    let mut keep = Vec::with_capacity(exts.len());
    for e in exts.iter() {
        let end = e.l as u64 + e.len as u64;
        if end <= from {
            keep.push(*e);
        } else if (e.l as u64) >= from {
            freed.push(*e);
        } else {
            let k = (from - e.l as u64) as u32;
            keep.push(Ext { len: k, ..*e });
            freed.push(Ext { l: e.l + k, len: e.len - k, p: e.p + k as u64, uninit: e.uninit });
        }
    }
    *exts = keep;
    freed
}
