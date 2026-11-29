// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Directory blocks.
//!
//! Directories are read and written as linear lists of entries.  A directory
//! with an htree index (`EXT4_INDEX_FL`) is read as a linear directory (the
//! index nodes look like empty entries); the first time an entry is *added*
//! the index is dropped: the flag is cleared and the root and interior
//! blocks are rewritten as ordinary blocks, which every ext4 implementation
//! (and `e2fsck`) accepts.

use super::crc::crc32c;
use super::inode::*;
use super::util::*;
use super::*;
use crate::errno::*;

pub const FT_REG: u8 = 1;
pub const FT_DIR: u8 = 2;
pub const FT_SYMLINK: u8 = 7;
const TAIL_MARK: u8 = 0xDE;

pub fn rec_need(name_len: usize) -> usize {
    (8 + name_len + 3) & !3
}

/// Entries of one block: calls `f(offset, ino, name, file_type)`.
/// `Err(offset)` if the chain is damaged there (entries before it were seen).
pub fn for_each_entry(buf: &[u8], mut f: impl FnMut(usize, u32, &[u8], u8)) -> Result<(), usize> {
    let bs = buf.len();
    let mut off = 0usize;
    while off + 8 <= bs {
        let ino = le32(buf, off);
        let rec = le16(buf, off + 4) as usize;
        let nl = buf[off + 6] as usize;
        // A 65536-byte block size would store rec_len specially; not supported.
        if rec < 8 || rec % 4 != 0 || off + rec > bs || 8 + nl > rec {
            return Err(off);
        }
        f(off, ino, &buf[off + 8..off + 8 + nl], buf[off + 7]);
        off += rec;
    }
    if off != bs { Err(off) } else { Ok(()) }
}

/// Is there a checksum tail at the end of the block?
pub fn has_tail(buf: &[u8]) -> bool {
    let bs = buf.len();
    bs >= 12 && le32(buf, bs - 12) == 0 && le16(buf, bs - 8) == 12 && buf[bs - 6] == 0 && buf[bs - 5] == TAIL_MARK
}

impl Fs {
    /// Usable bytes of a leaf block (the tail excluded).
    fn dir_limit(&self, buf: &[u8]) -> usize {
        if self.csum && has_tail(buf) { self.bs - 12 } else { self.bs }
    }

    pub fn dir_csum(&self, di: &Di, buf: &[u8]) -> u32 {
        crc32c(self.di_seed(di), &buf[..self.bs - 12])
    }

    /// Verify a leaf block's checksum (blocks without a tail pass: they are
    /// index nodes or the directory is not checksummed).
    pub fn dir_block_ok(&self, di: &Di, buf: &[u8]) -> bool {
        !self.csum || !has_tail(buf) || le32(buf, self.bs - 4) == self.dir_csum(di, buf)
    }

    /// Fix the checksum tail of a block before it is written.
    pub fn dir_seal(&self, di: &Di, buf: &mut [u8]) {
        if self.csum && has_tail(buf) {
            let c = self.dir_csum(di, buf);
            let bs = self.bs;
            put32(buf, bs - 4, c);
        }
    }

    fn init_empty_block(&self, buf: &mut [u8]) {
        buf.fill(0);
        let limit = if self.csum { self.bs - 12 } else { self.bs };
        put16(buf, 4, limit as u16);
        if self.csum {
            let bs = self.bs;
            put16(buf, bs - 8, 12);
            buf[bs - 5] = TAIL_MARK;
        }
    }

    pub fn dir_nblocks(&self, di: &Di) -> u64 {
        self.di_size(di) / self.bs as u64
    }

    /// Block `n` of a directory: (physical block, contents); `None` for a hole.
    pub fn dir_block(&mut self, di: &Di, n: u64) -> Result<Option<(u64, Vec<u8>)>, Errno> {
        let Ok(l) = u32::try_from(n) else { return Ok(None) };
        let Some(e) = self.map_lookup(di, l)? else { return Ok(None) };
        let p = e.p + (l - e.l) as u64;
        let buf = self.rd(p, true, |d| d.to_vec())?;
        if !self.dir_block_ok(di, &buf) {
            self.note_error(format_args!("directory inode {}: block {} checksum mismatch", di.ino, n));
            return Err(EIO);
        }
        Ok(Some((p, buf)))
    }

    fn dir_write(&mut self, di: &Di, p: u64, buf: &mut [u8]) -> Result<(), Errno> {
        self.dir_seal(di, buf);
        self.put(p, buf)
    }

    /// Turn an htree directory into a plain linear one.
    pub fn dir_dehtree(&mut self, di: &mut Di) -> Result<(), Errno> {
        if di.flags() & FL_INDEX == 0 {
            return Ok(());
        }
        let nb = self.dir_nblocks(di);
        if nb > (MAX_DIR_BYTES / self.bs as u64) {
            return Err(EIO);
        }
        let bs = self.bs;
        for n in 0..nb {
            let Some(e) = self.map_lookup(di, n as u32)? else { continue };
            let p = e.p + (n as u32 - e.l) as u64;
            let mut buf = self.rd(p, true, |d| d.to_vec())?;
            if self.csum && !has_tail(&buf) {
                // An index block: make it an ordinary block.
                if n == 0 {
                    // "." and ".." stay, ".." now ends before the tail.
                    let dot = le16(&buf, 4) as usize;
                    if dot != 12 || le16(&buf, 12 + 4) as usize + 12 > bs || buf[12 + 6] != 2 {
                        return Err(EIO);
                    }
                    let keep = 12 + 12;
                    buf[keep..].fill(0);
                    put16(&mut buf, 12 + 4, (bs - 12 - 12) as u16);
                } else {
                    if le32(&buf, 0) != 0 || le16(&buf, 4) as usize != bs {
                        return Err(EIO);
                    }
                    buf.fill(0);
                }
                if n != 0 {
                    put16(&mut buf, 4, (bs - 12) as u16);
                }
                put16(&mut buf, bs - 8, 12);
                buf[bs - 5] = TAIL_MARK;
            } else if !self.csum && n == 0 {
                // Already a valid linear block.
            }
            self.dir_write(di, p, &mut buf)?;
        }
        let f = di.flags();
        di.set_flags(f & !FL_INDEX);
        Ok(())
    }

    /// Add `name -> ino` to directory `dir`.  `dir` is updated (size, map)
    /// and must be written by the caller.
    pub fn dir_add(&mut self, dir: &mut Di, name: &[u8], ino: u32, ftype: u8) -> Result<(), Errno> {
        if name.is_empty() || name.len() > 255 {
            return Err(ENAMETOOLONG);
        }
        self.dir_dehtree(dir)?;
        let need = rec_need(name.len());
        let nb = self.dir_nblocks(dir);
        let mut slot: Option<(u64, Vec<u8>, usize, bool)> = None; // (pblk, buf, offset, split)
        let mut slot_blk = 0u64;
        // Fast path: the block that took the previous entry usually has room.  The
        // caller (the in-memory tree) has already checked that `name` is not in the
        // directory, so this path does not look for a duplicate; the full scan below
        // still does.
        if self.dir_hint.0 == dir.ino && self.dir_hint.1 < nb {
            let n = self.dir_hint.1;
            if let Some((p, buf)) = self.dir_block(dir, n)? {
                let limit = self.dir_limit(&buf);
                let mut found: Option<(usize, bool)> = None;
                if for_each_entry(&buf[..limit], |off, eino, ename, _| {
                    if found.is_none() {
                        let rec = le16(&buf, off + 4) as usize;
                        if eino == 0 {
                            if rec >= need {
                                found = Some((off, false));
                            }
                        } else if rec >= rec_need(ename.len()) + need {
                            found = Some((off, true));
                        }
                    }
                })
                .is_ok()
                {
                    if let Some((off, split)) = found {
                        slot = Some((p, buf, off, split));
                        slot_blk = n;
                    }
                }
            }
        }
        for n in 0..if slot.is_some() { 0 } else { nb.min(MAX_DIR_BYTES / self.bs as u64) } {
            let Some((p, buf)) = self.dir_block(dir, n)? else { continue };
            let limit = self.dir_limit(&buf);
            let mut found: Option<(usize, bool)> = None;
            let mut dup = false;
            for_each_entry(&buf[..limit], |off, eino, ename, _| {
                if eino != 0 && ename == name {
                    dup = true;
                }
                let rec = le16(&buf, off + 4) as usize;
                if found.is_none() {
                    if eino == 0 {
                        if rec >= need {
                            found = Some((off, false));
                        }
                    } else if rec >= rec_need(ename.len()) + need {
                        found = Some((off, true));
                    }
                }
            })
            .map_err(|_| {
                self.note_error(format_args!("directory inode {}: corrupt block {}", dir.ino, n));
                EIO
            })?;
            if dup {
                return Err(EEXIST);
            }
            if slot.is_none() {
                if let Some((off, split)) = found {
                    slot = Some((p, buf, off, split));
                    slot_blk = n;
                }
            }
        }
        let (p, mut buf, off, split) = match slot {
            Some(s) => s,
            None => {
                let (p, buf) = self.dir_append_block(dir)?;
                slot_blk = nb;
                (p, buf, 0, false)
            }
        };
        self.dir_hint = (dir.ino, slot_blk);
        self.dir_loc_put(dir.ino, name, slot_blk);
        let off = if split {
            let rec = le16(&buf, off + 4) as usize;
            let used = rec_need(buf[off + 6] as usize);
            put16(&mut buf, off + 4, used as u16);
            let new = off + used;
            put16(&mut buf, new + 4, (rec - used) as u16);
            new
        } else {
            off
        };
        put32(&mut buf, off, ino);
        buf[off + 6] = name.len() as u8;
        buf[off + 7] = ftype;
        buf[off + 8..off + 8 + name.len()].copy_from_slice(name);
        self.dir_write(dir, p, &mut buf)
    }

    /// Append an empty block to the directory.
    fn dir_append_block(&mut self, dir: &mut Di) -> Result<(u64, Vec<u8>), Errno> {
        let n = self.dir_nblocks(dir);
        let l = u32::try_from(n).map_err(|_| EFBIG)?;
        if n >= MAX_DIR_BYTES / self.bs as u64 {
            return Err(EFBIG);
        }
        let (mut exts, meta) = self.load_map(dir)?;
        let goal = exts.last().map(|e| e.p + e.len as u64).unwrap_or_else(|| self.group_start((dir.ino - 1) / self.ipg));
        let (p, _) = self.alloc_blocks(goal, 1)?;
        exts.push(Ext { l, len: 1, p, uninit: false });
        Fs::normalize(&mut exts);
        if let Err(e) = self.store_map(dir, &exts, &meta, p) {
            let _ = self.free_blocks_range(p, 1);
            return Err(e);
        }
        let size = (n + 1) * self.bs as u64;
        self.set_di_size(dir, size)?;
        let mut buf = zeroed(self.bs)?;
        self.init_empty_block(&mut buf);
        Ok((p, buf))
    }

    /// Give the new directory inode `dir` its first block with "." and "..".
    pub fn dir_init(&mut self, dir: &mut Di, parent: u32, goal: u64) -> Result<(), Errno> {
        let (p, _) = self.alloc_blocks(goal, 1)?;
        let exts = [Ext { l: 0, len: 1, p, uninit: false }];
        if let Err(e) = self.store_map(dir, &exts, &[], p) {
            let _ = self.free_blocks_range(p, 1);
            return Err(e);
        }
        self.set_di_size(dir, self.bs as u64)?;
        let mut buf = zeroed(self.bs)?;
        self.init_empty_block(&mut buf);
        let limit = if self.csum { self.bs - 12 } else { self.bs };
        put32(&mut buf, 0, dir.ino);
        put16(&mut buf, 4, 12);
        buf[6] = 1;
        buf[7] = FT_DIR;
        buf[8] = b'.';
        put32(&mut buf, 12, parent);
        put16(&mut buf, 16, (limit - 12) as u16);
        buf[18] = 2;
        buf[19] = FT_DIR;
        buf[20] = b'.';
        buf[21] = b'.';
        self.dir_write(dir, p, &mut buf)
    }

    /// Remove the entry `name`; returns the inode it pointed to.
    pub fn dir_remove(&mut self, dir: &Di, name: &[u8]) -> Result<u32, Errno> {
        self.dir_remove_exp(dir, name, None)
    }

    /// Like `dir_remove`, but with `expect` set only an entry leading to that inode matches.
    pub fn dir_remove_exp(&mut self, dir: &Di, name: &[u8], expect: Option<u32>) -> Result<u32, Errno> {
        let nb = self.dir_nblocks(dir);
        let (csum, bs) = (self.csum, self.bs);
        let lim = nb.min(MAX_DIR_BYTES / self.bs as u64);
        let hint = self.dir_loc_get(dir.ino, name, lim);
        for step in 0..=lim {
            let n = if step == 0 {
                match hint {
                    Some(h) => h,
                    None => continue,
                }
            } else if Some(step - 1) == hint {
                continue;
            } else {
                step - 1
            };
            // Cheap pass: look at the cached block in place (no copy, no checksum)
            // and only take the full, verified path for the block that has the name.
            let Ok(l) = u32::try_from(n) else { continue };
            let Some(e) = self.map_lookup(dir, l)? else { continue };
            let pb = e.p + (l - e.l) as u64;
            let maybe = self.rd(pb, true, |d| {
                let limit = if csum && has_tail(d) { bs - 12 } else { bs };
                let mut off = 0usize;
                while off + 8 <= limit {
                    let ino = le32(d, off);
                    let rec = le16(d, off + 4) as usize;
                    let nl = d[off + 6] as usize;
                    if rec < 8 || rec % 4 != 0 || off + rec > limit || 8 + nl > rec {
                        return true; // let the careful path report it
                    }
                    if ino != 0 && d[off + 8..off + 8 + nl] == *name {
                        return true;
                    }
                    off += rec;
                }
                false
            })?;
            if !maybe {
                continue;
            }
            let Some((p, mut buf)) = self.dir_block(dir, n)? else { continue };
            let limit = self.dir_limit(&buf);
            let mut prev: Option<usize> = None;
            let mut hit: Option<(usize, Option<usize>, u32)> = None;
            let mut off = 0usize;
            while off + 8 <= limit {
                let ino = le32(&buf, off);
                let rec = le16(&buf, off + 4) as usize;
                let nl = buf[off + 6] as usize;
                if rec < 8 || rec % 4 != 0 || off + rec > limit || 8 + nl > rec {
                    self.note_error(format_args!("directory inode {}: corrupt block {}", dir.ino, n));
                    return Err(EIO);
                }
                if ino != 0 && buf[off + 8..off + 8 + nl] == *name && expect.is_none_or(|e| e == ino) {
                    hit = Some((off, prev, ino));
                    break;
                }
                prev = Some(off);
                off += rec;
            }
            if let Some((off, prev, ino)) = hit {
                let rec = le16(&buf, off + 4);
                match prev {
                    Some(po) => {
                        let prec = le16(&buf, po + 4);
                        put16(&mut buf, po + 4, prec + rec);
                    }
                    None => put32(&mut buf, off, 0),
                }
                self.dir_write(dir, p, &mut buf)?;
                self.dir_loc.remove(&(dir.ino, name.to_vec()));
                return Ok(ino);
            }
        }
        Err(ENOENT)
    }

    /// The block where `name` of directory `dino` was last seen, if it is still inside the directory.
    fn dir_loc_get(&self, dino: u32, name: &[u8], lim: u64) -> Option<u64> {
        self.dir_loc.get(&(dino, name.to_vec())).map(|&b| b as u64).filter(|&b| b < lim)
    }

    fn dir_loc_put(&mut self, dino: u32, name: &[u8], blk: u64) {
        if self.dir_loc.len() >= 100_000 {
            self.dir_loc.clear();
        }
        if let Ok(b) = u32::try_from(blk) {
            self.dir_loc.insert((dino, name.to_vec()), b);
        }
    }

    /// Does `dir` hold an entry `name` that leads to inode `ino`?  Looks at the cached
    /// blocks in place (no copy, no checksum); a block that looks damaged is handed
    /// to the careful `dir_lookup` so it reports the problem as before.
    pub fn dir_has_entry(&mut self, dir: &Di, name: &[u8], ino: u32) -> Result<bool, Errno> {
        let nb = self.dir_nblocks(dir);
        let (csum, bs) = (self.csum, self.bs);
        let lim = nb.min(MAX_DIR_BYTES / self.bs as u64);
        let hint = self.dir_loc_get(dir.ino, name, lim);
        for step in 0..=lim {
            let n = if step == 0 {
                match hint {
                    Some(h) => h,
                    None => continue,
                }
            } else if Some(step - 1) == hint {
                continue;
            } else {
                step - 1
            };
            let Ok(l) = u32::try_from(n) else { continue };
            let Some(e) = self.map_lookup(dir, l)? else { continue };
            let pb = e.p + (l - e.l) as u64;
            // 0 = not here, 1 = found with this inode, 2 = found with another inode, 3 = damaged
            let r = self.rd(pb, true, |d| {
                let limit = if csum && has_tail(d) { bs - 12 } else { bs };
                let mut off = 0usize;
                while off + 8 <= limit {
                    let eino = le32(d, off);
                    let rec = le16(d, off + 4) as usize;
                    let nl = d[off + 6] as usize;
                    if rec < 8 || rec % 4 != 0 || off + rec > limit || 8 + nl > rec {
                        return 3u8;
                    }
                    if eino != 0 && d[off + 8..off + 8 + nl] == *name {
                        return if eino == ino { 1 } else { 2 };
                    }
                    off += rec;
                }
                0
            })?;
            match r {
                0 => continue,
                1 => {
                    self.dir_loc_put(dir.ino, name, n);
                    return Ok(true);
                }
                2 => return Ok(false),
                _ => return Ok(matches!(self.dir_lookup(dir, name)?, Some((f, _)) if f == ino)),
            }
        }
        Ok(false)
    }

    pub fn dir_lookup(&mut self, dir: &Di, name: &[u8]) -> Result<Option<(u32, u8)>, Errno> {
        let nb = self.dir_nblocks(dir);
        for n in 0..nb.min(MAX_DIR_BYTES / self.bs as u64) {
            let Some((_, buf)) = self.dir_block(dir, n)? else { continue };
            let limit = self.dir_limit(&buf);
            let mut found = None;
            for_each_entry(&buf[..limit], |_, ino, ename, ft| {
                if ino != 0 && ename == name && found.is_none() {
                    found = Some((ino, ft));
                }
            })
            .map_err(|_| EIO)?;
            if found.is_some() {
                return Ok(found);
            }
        }
        Ok(None)
    }

    /// Point the existing entry `name` at `new_ino`; returns the old inode.
    pub fn dir_replace(&mut self, dir: &Di, name: &[u8], new_ino: u32, ftype: u8) -> Result<u32, Errno> {
        let nb = self.dir_nblocks(dir);
        for n in 0..nb.min(MAX_DIR_BYTES / self.bs as u64) {
            let Some((p, mut buf)) = self.dir_block(dir, n)? else { continue };
            let limit = self.dir_limit(&buf);
            let mut hit = None;
            for_each_entry(&buf[..limit], |off, ino, ename, _| {
                if ino != 0 && ename == name && hit.is_none() {
                    hit = Some((off, ino));
                }
            })
            .map_err(|_| EIO)?;
            if let Some((off, old)) = hit {
                put32(&mut buf, off, new_ino);
                buf[off + 7] = ftype;
                self.dir_write(dir, p, &mut buf)?;
                return Ok(old);
            }
        }
        Err(ENOENT)
    }

    /// Does the directory hold nothing but "." and ".."?
    pub fn dir_is_empty(&mut self, dir: &Di) -> Result<bool, Errno> {
        let nb = self.dir_nblocks(dir);
        for n in 0..nb.min(MAX_DIR_BYTES / self.bs as u64) {
            let Some((_, buf)) = self.dir_block(dir, n)? else { continue };
            let mut empty = true;
            for_each_entry(&buf[..self.dir_limit(&buf)], |_, ino, name, _| {
                if ino != 0 && name != b"." && name != b".." {
                    empty = false;
                }
            })
            .map_err(|_| EIO)?;
            if !empty {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Rewrite the ".." entry of `dir`.
    pub fn dir_set_parent(&mut self, dir: &Di, parent: u32) -> Result<(), Errno> {
        let (p, mut buf) = self.dir_block(dir, 0)?.ok_or(EIO)?;
        let first = le16(&buf, 4) as usize;
        if first < 12 || first + 12 > self.bs || buf[first + 6] != 2 || &buf[first + 8..first + 10] != b".." {
            self.note_error(format_args!("directory inode {}: no '..' entry", dir.ino));
            return Err(EIO);
        }
        put32(&mut buf, first, parent);
        self.dir_write(dir, p, &mut buf)
    }
}
