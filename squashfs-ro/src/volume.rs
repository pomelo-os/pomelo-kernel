// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! SquashFS 4.0 reader: superblock, metadata blocks, inode and directory tables, fragments, ids, file data.

use crate::error::{Error, Result};
use alloc::vec::Vec;

/// The device, addressed in bytes from the start of the SquashFS image.
pub trait ReadAt {
    fn read_at(&self, off: u64, buf: &mut [u8]) -> core::result::Result<(), ()>;
}

const MAGIC: u32 = 0x7371_7368; // "hsqs"
const SB_LEN: u64 = 96;
const META_MAX: usize = 8192;
const NO_FRAG: u32 = 0xFFFF_FFFF;
const NONE: u64 = u64::MAX;
/// metadata blocks kept decoded (8 KiB each)
const META_CACHE: usize = 32;
/// decoded data / fragment blocks kept: at most this many entries and bytes
const DATA_CACHE: usize = 16;
const DATA_BUDGET: usize = 4 << 20;
const MAX_DIR_ENTRIES: u64 = 1 << 24;
const MAX_SYMLINK: u32 = 4096;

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

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    File,
    Dir,
    Symlink,
    BlockDev,
    CharDev,
    Fifo,
    Socket,
}

/// A position inside a table of metadata blocks: absolute offset of a block header plus a byte offset in its
/// decoded contents.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Pos {
    blk: u64,
    off: usize,
}

#[derive(Clone, Debug)]
pub struct Inode {
    /// inode table reference (block << 16 | offset): the handle to pass to [`Squashfs::inode`]
    pub iref: u64,
    pub kind: Kind,
    /// permission bits (0o7777)
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub mtime: u32,
    pub ino: u32,
    pub nlink: u32,
    /// file size, symlink target length, directory listing length
    pub size: u64,
    /// raw device number (Linux `st_rdev` encoding) for block / char devices
    pub rdev: u32,
    /// file: data start; directory: directory table block (relative)
    start: u64,
    frag: u32,
    frag_off: u32,
    /// file: block size list; directory: index; symlink: target
    list: Pos,
    dir_off: usize,
    idx_count: u32,
}

pub struct Dirent<'a> {
    pub name: &'a [u8],
    pub iref: u64,
    pub ino: u32,
    pub kind: Kind,
}

struct MetaEnt {
    key: u64,
    next: u64,
    stamp: u64,
    data: Vec<u8>,
}

struct DataEnt {
    key: u64,
    stamp: u64,
    data: Vec<u8>,
}

struct Cursor {
    iref: u64,
    idx: u64,
    abs: u64,
    pos: Pos,
}

pub struct Squashfs<R: ReadAt> {
    r: R,
    end: u64,
    block_size: u32,
    inode_count: u32,
    mtime: u32,
    comp: u16,
    flags: u16,
    frag_count: u32,
    root: u64,
    itable: u64,
    dtable: u64,
    ftable: u64,
    xtable: u64,
    ids: Vec<u32>,
    meta: Vec<MetaEnt>,
    data: Vec<DataEnt>,
    stamp: u64,
    cursor: Option<Cursor>,
    /// cache hits / misses of the decoded-block caches (statistics)
    pub hits: u64,
    pub misses: u64,
}

/// Is `id` a compressor this build decodes?
pub fn compressor_supported(id: u16) -> bool {
    matches!(id, 1 | 4 | 5 | 6)
}

pub fn compressor_name(id: u16) -> &'static str {
    match id {
        1 => "gzip",
        2 => "lzma",
        3 => "lzo",
        4 => "xz",
        5 => "lz4",
        6 => "zstd",
        _ => "unknown",
    }
}

fn alloc_vec(n: usize) -> Result<Vec<u8>> {
    let mut v = Vec::new();
    v.try_reserve_exact(n).map_err(|_| Error::NoMem)?;
    Ok(v)
}

impl<R: ReadAt> Squashfs<R> {
    /// Open an image of `dev_len` bytes.  Validates the superblock and loads the id table.
    pub fn open(r: R, dev_len: u64) -> Result<Squashfs<R>> {
        let mut sb = [0u8; SB_LEN as usize];
        if dev_len < SB_LEN {
            return Err(Error::NotSquashfs);
        }
        r.read_at(0, &mut sb).map_err(|_| Error::Io)?;
        if le32(&sb, 0) != MAGIC {
            return Err(Error::NotSquashfs);
        }
        let block_size = le32(&sb, 12);
        let comp = le16(&sb, 20);
        let block_log = le16(&sb, 22);
        let (major, minor) = (le16(&sb, 28), le16(&sb, 30));
        if major != 4 || minor != 0 {
            return Err(Error::Unsupported);
        }
        if !(4096..=1 << 20).contains(&block_size) || !block_size.is_power_of_two() || block_log > 20 || 1u32 << block_log != block_size {
            return Err(Error::Corrupt);
        }
        if !(1..=6).contains(&comp) {
            return Err(Error::Corrupt);
        }
        if !compressor_supported(comp) {
            return Err(Error::Compression(comp));
        }
        let end = le64(&sb, 40);
        if end < SB_LEN || end > dev_len {
            return Err(Error::Corrupt); // truncated image
        }
        let mut s = Squashfs {
            r,
            end,
            block_size,
            inode_count: le32(&sb, 4),
            mtime: le32(&sb, 8),
            comp,
            flags: le16(&sb, 24),
            frag_count: le32(&sb, 16),
            root: le64(&sb, 32),
            itable: le64(&sb, 64),
            dtable: le64(&sb, 72),
            ftable: le64(&sb, 80),
            xtable: le64(&sb, 56),
            ids: Vec::new(),
            meta: Vec::new(),
            data: Vec::new(),
            stamp: 0,
            cursor: None,
            hits: 0,
            misses: 0,
        };
        let (idt, idc) = (le64(&sb, 48), le16(&sb, 26) as usize);
        if s.itable >= end || s.dtable >= end || (s.root >> 16) >= end {
            return Err(Error::Corrupt);
        }
        if s.frag_count > 0 && (s.ftable >= end || s.flags & 0x10 != 0) {
            return Err(Error::Corrupt);
        }
        // id table: a list of pointers to metadata blocks holding 2048 ids each
        if idc > 0 {
            let np = idc.div_ceil(2048);
            if idt >= end || idt + 8 * np as u64 > end {
                return Err(Error::Corrupt);
            }
            let mut ptrs = alloc_vec(8 * np)?;
            ptrs.resize(8 * np, 0);
            s.read_dev(idt, &mut ptrs)?;
            s.ids.try_reserve_exact(idc).map_err(|_| Error::NoMem)?;
            for k in 0..np {
                let n = (idc - k * 2048).min(2048);
                let mut raw = alloc_vec(4 * n)?;
                raw.resize(4 * n, 0);
                let mut pos = Pos { blk: le64(&ptrs, 8 * k), off: 0 };
                s.mread(&mut pos, &mut raw)?;
                for i in 0..n {
                    s.ids.push(le32(&raw, 4 * i));
                }
            }
        }
        // the root inode must parse
        s.inode(s.root)?;
        Ok(s)
    }

    pub fn root(&self) -> u64 {
        self.root
    }
    pub fn block_size(&self) -> u32 {
        self.block_size
    }
    pub fn inode_count(&self) -> u32 {
        self.inode_count
    }
    pub fn mtime(&self) -> u32 {
        self.mtime
    }
    pub fn bytes_used(&self) -> u64 {
        self.end
    }
    pub fn compressor(&self) -> u16 {
        self.comp
    }
    pub fn fragment_count(&self) -> u32 {
        self.frag_count
    }
    /// The image carries an extended attribute table.  It is validated by nothing and read by nothing: no attribute
    /// is ever exposed.
    pub fn has_xattr_table(&self) -> bool {
        self.xtable != NONE && self.flags & 0x200 == 0
    }

    fn read_dev(&self, off: u64, buf: &mut [u8]) -> Result<()> {
        let e = off.checked_add(buf.len() as u64).ok_or(Error::Corrupt)?;
        if e > self.end {
            return Err(Error::Corrupt);
        }
        self.r.read_at(off, buf).map_err(|_| Error::Io)
    }

    fn decompress(&self, src: &[u8], limit: usize) -> Result<Vec<u8>> {
        let mut out = alloc_vec(limit)?;
        match self.comp {
            1 => crate::inflate::zlib_decompress(src, limit, &mut out)?,
            4 => crate::xz::decompress(src, limit, &mut out)?,
            5 => crate::lz4::decompress(src, limit, &mut out)?,
            6 => crate::zstd::decompress(src, limit, &mut out)?,
            c => return Err(Error::Compression(c)),
        }
        Ok(out)
    }

    // ---- metadata blocks ----

    /// Index in `self.meta` of the decoded metadata block whose header is at `abs`.
    fn meta_block(&mut self, abs: u64) -> Result<usize> {
        self.stamp += 1;
        if let Some(i) = self.meta.iter().position(|e| e.key == abs) {
            self.meta[i].stamp = self.stamp;
            self.hits += 1;
            return Ok(i);
        }
        self.misses += 1;
        if abs < SB_LEN || abs.checked_add(2).is_none_or(|e| e > self.end) {
            return Err(Error::Corrupt);
        }
        let mut h = [0u8; 2];
        self.read_dev(abs, &mut h)?;
        let hv = u16::from_le_bytes(h);
        let size = (hv & 0x7fff) as usize;
        if size == 0 || size > META_MAX {
            return Err(Error::Corrupt);
        }
        let mut raw = alloc_vec(size)?;
        raw.resize(size, 0);
        self.read_dev(abs + 2, &mut raw)?;
        let data = if hv & 0x8000 != 0 { raw } else { self.decompress(&raw, META_MAX)? };
        if data.is_empty() {
            return Err(Error::Corrupt);
        }
        let ent = MetaEnt { key: abs, next: abs + 2 + size as u64, stamp: self.stamp, data };
        if self.meta.len() < META_CACHE {
            self.meta.push(ent);
            Ok(self.meta.len() - 1)
        } else {
            let i = (0..self.meta.len()).min_by_key(|&i| self.meta[i].stamp).unwrap_or(0);
            self.meta[i] = ent;
            Ok(i)
        }
    }

    /// Read `out.len()` bytes at `pos`, following the chain of metadata blocks; advances `pos`.
    fn mread(&mut self, pos: &mut Pos, out: &mut [u8]) -> Result<()> {
        let mut done = 0;
        while done < out.len() {
            let i = self.meta_block(pos.blk)?;
            let e = &self.meta[i];
            if pos.off >= e.data.len() {
                if pos.off > e.data.len() {
                    return Err(Error::Corrupt);
                }
                pos.blk = e.next;
                pos.off = 0;
                continue;
            }
            let n = (e.data.len() - pos.off).min(out.len() - done);
            out[done..done + n].copy_from_slice(&e.data[pos.off..pos.off + n]);
            pos.off += n;
            done += n;
        }
        Ok(())
    }

    // ---- inodes ----

    fn id(&self, idx: u16) -> Result<u32> {
        self.ids.get(idx as usize).copied().ok_or(Error::Corrupt)
    }

    /// Parse the inode at table reference `iref`.
    pub fn inode(&mut self, iref: u64) -> Result<Inode> {
        let off = (iref & 0xffff) as usize;
        if off >= META_MAX {
            return Err(Error::Corrupt);
        }
        let mut pos = Pos { blk: self.itable.checked_add(iref >> 16).ok_or(Error::Corrupt)?, off };
        let mut h = [0u8; 16];
        self.mread(&mut pos, &mut h)?;
        let ty = le16(&h, 0);
        let mut i = Inode {
            iref,
            kind: Kind::File,
            mode: (le16(&h, 2) & 0o7777) as u32,
            uid: self.id(le16(&h, 4))?,
            gid: self.id(le16(&h, 6))?,
            mtime: le32(&h, 8),
            ino: le32(&h, 12),
            nlink: 1,
            size: 0,
            rdev: 0,
            start: 0,
            frag: NO_FRAG,
            frag_off: 0,
            list: Pos::default(),
            dir_off: 0,
            idx_count: 0,
        };
        let mut b = [0u8; 40];
        match ty {
            1 => {
                self.mread(&mut pos, &mut b[..16])?;
                i.kind = Kind::Dir;
                i.start = le32(&b, 0) as u64;
                i.nlink = le32(&b, 4);
                let fs = le16(&b, 8) as u64;
                i.size = fs.checked_sub(3).ok_or(Error::Corrupt)?;
                i.dir_off = le16(&b, 10) as usize;
            }
            8 => {
                self.mread(&mut pos, &mut b[..24])?;
                i.kind = Kind::Dir;
                i.nlink = le32(&b, 0);
                i.size = (le32(&b, 4) as u64).checked_sub(3).ok_or(Error::Corrupt)?;
                i.start = le32(&b, 8) as u64;
                i.idx_count = le16(&b, 16) as u32;
                i.dir_off = le16(&b, 18) as usize;
                i.list = pos;
            }
            2 => {
                self.mread(&mut pos, &mut b[..16])?;
                i.start = le32(&b, 0) as u64;
                i.frag = le32(&b, 4);
                i.frag_off = le32(&b, 8);
                i.size = le32(&b, 12) as u64;
                i.list = pos;
            }
            9 => {
                self.mread(&mut pos, &mut b[..40])?;
                i.start = le64(&b, 0);
                i.size = le64(&b, 8);
                i.nlink = le32(&b, 24);
                i.frag = le32(&b, 28);
                i.frag_off = le32(&b, 32);
                i.list = pos;
            }
            3 | 10 => {
                self.mread(&mut pos, &mut b[..8])?;
                i.kind = Kind::Symlink;
                i.nlink = le32(&b, 0);
                let n = le32(&b, 4);
                if n == 0 || n > MAX_SYMLINK {
                    return Err(Error::Corrupt);
                }
                i.size = n as u64;
                i.list = pos;
            }
            4 | 5 | 11 | 12 => {
                self.mread(&mut pos, &mut b[..8])?;
                i.kind = if ty == 4 || ty == 11 { Kind::BlockDev } else { Kind::CharDev };
                i.nlink = le32(&b, 0);
                i.rdev = le32(&b, 4);
            }
            6 | 7 | 13 | 14 => {
                self.mread(&mut pos, &mut b[..4])?;
                i.kind = if ty == 6 || ty == 13 { Kind::Fifo } else { Kind::Socket };
                i.nlink = le32(&b, 0);
            }
            _ => return Err(Error::Corrupt),
        }
        if i.kind == Kind::File {
            if i.size > i64::MAX as u64 {
                return Err(Error::TooBig);
            }
            if i.frag != NO_FRAG && (i.frag >= self.frag_count || i.frag_off as u64 >= self.block_size as u64) {
                return Err(Error::Corrupt);
            }
            if ty == 2 {
                i.nlink = 1;
            }
        }
        if i.nlink == 0 {
            i.nlink = 1;
        }
        Ok(i)
    }

    fn nblocks(&self, i: &Inode) -> u64 {
        let bs = self.block_size as u64;
        if i.frag == NO_FRAG { i.size.div_ceil(bs) } else { i.size / bs }
    }

    // ---- directories ----

    fn scan(&mut self, mut pos: Pos, mut remaining: u64, f: &mut dyn FnMut(&Dirent) -> bool) -> Result<()> {
        let mut seen = 0u64;
        let mut name = [0u8; 256];
        while remaining > 0 {
            if remaining < 12 {
                return Err(Error::Corrupt);
            }
            let mut h = [0u8; 12];
            self.mread(&mut pos, &mut h)?;
            remaining -= 12;
            let count = le32(&h, 0) as u64 + 1;
            if count > 256 {
                return Err(Error::Corrupt);
            }
            let (start, base) = (le32(&h, 4) as u64, le32(&h, 8));
            for _ in 0..count {
                if remaining < 8 {
                    return Err(Error::Corrupt);
                }
                let mut e = [0u8; 8];
                self.mread(&mut pos, &mut e)?;
                let nl = le16(&e, 6) as usize + 1;
                if nl > 255 || remaining < (8 + nl) as u64 {
                    return Err(Error::Corrupt);
                }
                remaining -= (8 + nl) as u64;
                self.mread(&mut pos, &mut name[..nl])?;
                let off = le16(&e, 0) as u64;
                if off >= META_MAX as u64 {
                    return Err(Error::Corrupt);
                }
                let ino = (base as i64 + le16(&e, 2) as i16 as i64) as u32;
                let ty = le16(&e, 4);
                if ty == 0 || ty > 14 {
                    return Err(Error::Corrupt);
                }
                let kind = match (ty - 1) % 7 {
                    0 => Kind::Dir,
                    1 => Kind::File,
                    2 => Kind::Symlink,
                    3 => Kind::BlockDev,
                    4 => Kind::CharDev,
                    5 => Kind::Fifo,
                    _ => Kind::Socket,
                };
                seen += 1;
                if seen > MAX_DIR_ENTRIES {
                    return Err(Error::TooBig);
                }
                if !f(&Dirent { name: &name[..nl], iref: start << 16 | off, ino, kind }) {
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    /// Call `f` for every entry of directory `dir` (not `.` / `..`, which are not stored) until it returns false.
    pub fn read_dir(&mut self, dir: &Inode, f: &mut dyn FnMut(&Dirent) -> bool) -> Result<()> {
        if dir.kind != Kind::Dir {
            return Err(Error::NotDir);
        }
        let pos = Pos { blk: self.dtable.checked_add(dir.start).ok_or(Error::Corrupt)?, off: dir.dir_off };
        if dir.dir_off >= META_MAX {
            return Err(Error::Corrupt);
        }
        self.scan(pos, dir.size, f)
    }

    /// Find `name` in `dir`.  Uses the directory index of extended directories; relies on entries being sorted,
    /// which the format requires.  Returns (inode reference, inode number, kind).
    pub fn lookup(&mut self, dir: &Inode, name: &[u8]) -> Result<(u64, u32, Kind)> {
        if dir.kind != Kind::Dir {
            return Err(Error::NotDir);
        }
        if name.is_empty() || name.len() > 255 || dir.dir_off >= META_MAX {
            return Err(Error::NotFound);
        }
        let (mut skip, mut start) = (0u64, dir.start);
        let mut ipos = dir.list;
        let mut nm = [0u8; 256];
        for _ in 0..dir.idx_count {
            let mut e = [0u8; 12];
            self.mread(&mut ipos, &mut e)?;
            let nl = le32(&e, 8) as usize + 1;
            if nl > 255 {
                return Err(Error::Corrupt);
            }
            self.mread(&mut ipos, &mut nm[..nl])?;
            if &nm[..nl] > name {
                break;
            }
            skip = le32(&e, 0) as u64;
            start = le32(&e, 4) as u64;
        }
        if skip > dir.size {
            return Err(Error::Corrupt);
        }
        let logical = dir.dir_off as u64 + skip;
        let pos = Pos { blk: self.dtable.checked_add(start).ok_or(Error::Corrupt)?, off: (logical % META_MAX as u64) as usize };
        let mut found = None;
        self.scan(pos, dir.size - skip, &mut |d| {
            if d.name == name {
                found = Some((d.iref, d.ino, d.kind));
                false
            } else {
                d.name < name
            }
        })?;
        found.ok_or(Error::NotFound)
    }

    pub fn read_link(&mut self, i: &Inode) -> Result<Vec<u8>> {
        if i.kind != Kind::Symlink {
            return Err(Error::Corrupt);
        }
        let mut v = alloc_vec(i.size as usize)?;
        v.resize(i.size as usize, 0);
        let mut pos = i.list;
        self.mread(&mut pos, &mut v)?;
        Ok(v)
    }

    // ---- file data ----

    fn fragment(&mut self, idx: u32) -> Result<(u64, u32)> {
        if idx >= self.frag_count {
            return Err(Error::Corrupt);
        }
        let at = self.ftable + 8 * (idx / 512) as u64;
        let mut p = [0u8; 8];
        self.read_dev(at, &mut p)?;
        let mut pos = Pos { blk: le64(&p, 0), off: (idx % 512) as usize * 16 };
        let mut e = [0u8; 16];
        self.mread(&mut pos, &mut e)?;
        Ok((le64(&e, 0), le32(&e, 8)))
    }

    /// (offset, size word) of data block `bi` of `i`.
    fn block_at(&mut self, i: &Inode, bi: u64) -> Result<(u64, u32)> {
        let mut c = match self.cursor.take() {
            Some(c) if c.iref == i.iref && c.idx <= bi => c,
            _ => Cursor { iref: i.iref, idx: 0, abs: i.start, pos: i.list },
        };
        while c.idx < bi {
            let mut w = [0u8; 4];
            self.mread(&mut c.pos, &mut w)?;
            c.abs = c.abs.checked_add((le32(&w, 0) & 0xFF_FFFF) as u64).ok_or(Error::Corrupt)?;
            c.idx += 1;
        }
        let mut w = [0u8; 4];
        let mut p = c.pos;
        let r = self.mread(&mut p, &mut w);
        let out = (c.abs, le32(&w, 0));
        self.cursor = Some(c);
        r?;
        Ok(out)
    }

    /// The decoded block stored at `abs` with size word `word`; `expect` is its exact decoded length (0 = any up to
    /// the block size).  Returns an index into `self.data`.
    fn data_block(&mut self, abs: u64, word: u32, expect: usize) -> Result<usize> {
        self.stamp += 1;
        if let Some(i) = self.data.iter().position(|e| e.key == abs) {
            let e = &mut self.data[i];
            e.stamp = self.stamp;
            if expect != 0 && e.data.len() != expect {
                return Err(Error::Corrupt);
            }
            self.hits += 1;
            return Ok(i);
        }
        self.misses += 1;
        let csize = (word & 0xFF_FFFF) as usize;
        let bs = self.block_size as usize;
        if csize == 0 || csize > bs {
            return Err(Error::Corrupt);
        }
        let mut raw = alloc_vec(csize)?;
        raw.resize(csize, 0);
        self.read_dev(abs, &mut raw)?;
        let data = if word & (1 << 24) != 0 { raw } else { self.decompress(&raw, bs)? };
        if data.is_empty() || (expect != 0 && data.len() != expect) {
            return Err(Error::Corrupt);
        }
        // evict least recently used until the new block fits
        let mut total: usize = self.data.iter().map(|e| e.data.len()).sum::<usize>() + data.len();
        while !self.data.is_empty() && (self.data.len() >= DATA_CACHE || total > DATA_BUDGET) {
            let v = (0..self.data.len()).min_by_key(|&i| self.data[i].stamp).unwrap_or(0);
            total -= self.data[v].data.len();
            self.data.swap_remove(v);
        }
        self.data.push(DataEnt { key: abs, stamp: self.stamp, data });
        Ok(self.data.len() - 1)
    }

    /// Read file contents at `off` into `buf`; returns the number of bytes (short only at the end of the file).
    pub fn read_file(&mut self, i: &Inode, off: u64, buf: &mut [u8]) -> Result<usize> {
        match i.kind {
            Kind::File => {}
            Kind::Dir => return Err(Error::IsDir),
            _ => return Err(Error::Corrupt),
        }
        if off >= i.size {
            return Ok(0);
        }
        let want = (buf.len() as u64).min(i.size - off) as usize;
        let bs = self.block_size as u64;
        let nblocks = self.nblocks(i);
        let mut done = 0usize;
        while done < want {
            let p = off + done as u64;
            let (bi, inb) = (p / bs, (p % bs) as usize);
            let n = (want - done).min(bs as usize - inb);
            let dst = &mut buf[done..done + n];
            if bi < nblocks {
                let (abs, word) = self.block_at(i, bi)?;
                let expect = (i.size - bi * bs).min(bs) as usize;
                let csize = (word & 0xFF_FFFF) as usize;
                if csize == 0 {
                    dst.fill(0); // sparse block
                } else if word & (1 << 24) != 0 {
                    if csize != expect {
                        return Err(Error::Corrupt);
                    }
                    self.read_dev(abs.checked_add(inb as u64).ok_or(Error::Corrupt)?, dst)?;
                } else {
                    let k = self.data_block(abs, word, expect)?;
                    dst.copy_from_slice(&self.data[k].data[inb..inb + n]);
                }
            } else {
                if i.frag == NO_FRAG {
                    return Err(Error::Corrupt);
                }
                let (fstart, fword) = self.fragment(i.frag)?;
                let at = i.frag_off as usize + inb;
                let csize = (fword & 0xFF_FFFF) as usize;
                if csize == 0 {
                    return Err(Error::Corrupt);
                }
                if fword & (1 << 24) != 0 {
                    if at + n > csize {
                        return Err(Error::Corrupt);
                    }
                    self.read_dev(fstart.checked_add(at as u64).ok_or(Error::Corrupt)?, dst)?;
                } else {
                    let k = self.data_block(fstart, fword, 0)?;
                    let d = &self.data[k].data;
                    if at + n > d.len() {
                        return Err(Error::Corrupt);
                    }
                    dst.copy_from_slice(&d[at..at + n]);
                }
            }
            done += n;
        }
        Ok(done)
    }
}
