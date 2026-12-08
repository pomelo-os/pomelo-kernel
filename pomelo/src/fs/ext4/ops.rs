// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! The operations the generic file code calls: [`FsBackend`] for [`Ext4`],
//! and the inode-level helpers they are built from.

use super::dir::*;
use super::inode::*;
use super::util::*;
use super::*;
use crate::errno::*;
use crate::fs::backend::{Attr, DiskIno, FsBackend, FsStats, NodeType};
use crate::fs::ramfs;

const EMLINK: Errno = Errno(31);
const PAGE: usize = 4096;

fn now() -> u64 {
    ramfs::now()
}

fn ftype_of(mode: u16) -> u8 {
    match mode & S_IFMT {
        S_IFDIR => FT_DIR,
        S_IFLNK => FT_SYMLINK,
        S_IFREG => FT_REG,
        0o020000 => 3,
        0o060000 => 4,
        0o010000 => 5,
        0o140000 => 6,
        _ => 0,
    }
}

fn valid_name(name: &str) -> Result<&[u8], Errno> {
    let b = name.as_bytes();
    if b.is_empty() || b.len() > 255 || b.contains(&b'/') || b.contains(&0) || name == "." || name == ".." {
        return Err(EINVAL);
    }
    Ok(b)
}

impl Fs {
    pub fn next_gen(&mut self) -> u32 {
        let mut x = self.rng;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.rng = x;
        (x >> 16) as u32
    }

    fn touch(&self, di: &mut Di, t: u64) {
        di.set_time(Time::Mtime, t);
        di.set_time(Time::Ctime, t);
    }

    fn dir_links_inc(&self, di: &mut Di) -> Result<(), Errno> {
        let l = di.links();
        if l == 1 {
            return Ok(()); // already "too many to count"
        }
        if l >= 65000 {
            if self.ro_compat & RO_DIR_NLINK == 0 {
                return Err(EMLINK);
            }
            di.set_links(1);
        } else {
            di.set_links(l + 1);
        }
        Ok(())
    }

    fn dir_links_dec(&self, di: &mut Di) {
        let l = di.links();
        if l > 2 {
            di.set_links(l - 1);
        }
    }

    fn check_rw(&self) -> Result<(), Errno> {
        if self.ro { Err(EROFS) } else { Ok(()) }
    }

    /// Does this inode own a block mapping (as opposed to inline data, a fast
    /// symlink or a device number in `i_block`)?
    fn has_mapping(&self, di: &Di) -> bool {
        if di.flags() & FL_INLINE_DATA != 0 {
            return false;
        }
        match di.mode() & S_IFMT {
            S_IFREG | S_IFDIR => true,
            S_IFLNK => !self.is_fast_symlink(di),
            _ => false,
        }
    }

    fn is_fast_symlink(&self, di: &Di) -> bool {
        let acl = if di.file_acl() != 0 { self.bs as u64 / 512 } else { 0 };
        let sectors = le32(&di.b, 0x1C) as u64 | (le16(&di.b, 0x74) as u64) << 32;
        di.is_symlink() && sectors == acl && self.di_size(di) < 60
    }

    // ---------------------------------------------------------------- reading

    /// Fill `buf` (one zeroed page) with page `index` of file `ino`.
    pub fn read_page(&mut self, ino: u32, index: u64, buf: &mut [u8]) -> Result<(), Errno> {
        let di = self.read_inode(ino)?;
        let size = self.di_size(&di);
        let start = index.checked_mul(PAGE as u64).ok_or(EFBIG)?;
        if start >= size || buf.len() != PAGE {
            return Ok(());
        }
        let valid = (size - start).min(PAGE as u64) as usize;
        let bs = self.bs;
        let first = start / bs as u64;
        let nblk = valid.div_ceil(bs) as u64;
        let mut k = 0u64;
        while k < nblk {
            let l = u32::try_from(first + k).map_err(|_| EFBIG)?;
            match self.map_lookup(&di, l)? {
                None => k += 1,
                Some(e) => {
                    let run = ((e.l as u64 + e.len as u64 - l as u64).min(nblk - k)) as usize;
                    if !e.uninit {
                        let p = e.p + (l - e.l) as u64;
                        let at = k as usize * bs;
                        self.read_raw(p, &mut buf[at..at + run * bs])?;
                    }
                    k += run as u64;
                }
            }
        }
        buf[valid..].fill(0);
        Ok(())
    }

    /// Fill consecutive pages `index..` of file `ino` (readahead): the inode is read once and blocks that are
    /// adjacent on disk (extents, or neighbouring block-map entries) are fetched with one request each.
    /// `pages[i]` is page `index + i`, pre-zeroed; holes and bytes past the end of the file stay zero.
    pub fn read_pages(&mut self, ino: u32, index: u64, pages: &mut [&mut [u8]]) -> Result<(), Errno> {
        if pages.is_empty() || pages.iter().any(|p| p.len() != PAGE) {
            return Ok(());
        }
        let di = self.read_inode(ino)?;
        let size = self.di_size(&di);
        let start = index.checked_mul(PAGE as u64).ok_or(EFBIG)?;
        if start >= size {
            return Ok(());
        }
        let bs = self.bs;
        let want = (size - start).min((pages.len() * PAGE) as u64);
        let first = start / bs as u64;
        let nblk = want.div_ceil(bs as u64);
        // Longest run read with one call: the block driver cuts it into 1 MiB requests anyway.
        let max_run = ((1usize << 20) / bs).max(1);
        let mut tmp: Vec<u8> = Vec::new();
        let mut k = 0u64;
        while k < nblk {
            let l = u32::try_from(first + k).map_err(|_| EFBIG)?;
            let Some(e) = self.map_lookup(&di, l)? else {
                k += 1;
                continue;
            };
            let mut run = (e.l as u64 + e.len as u64 - l as u64).min(nblk - k) as usize;
            if e.uninit {
                k += run as u64;
                continue;
            }
            let p0 = e.p + (l - e.l) as u64;
            // Block-mapped files answer one block at a time: extend the run while the next block is adjacent.
            while run < max_run && (k + run as u64) < nblk {
                let next = u32::try_from(first + k + run as u64).map_err(|_| EFBIG)?;
                match self.map_lookup(&di, next)? {
                    Some(n) if !n.uninit && n.p + (next - n.l) as u64 == p0 + run as u64 => {
                        run += ((n.l as u64 + n.len as u64 - next as u64).min(nblk - k - run as u64)) as usize;
                    }
                    _ => break,
                }
            }
            let run = run.min(max_run);
            tmp.clear();
            tmp.try_reserve_exact(run * bs).map_err(|_| ENOMEM)?;
            tmp.resize(run * bs, 0);
            self.read_raw(p0, &mut tmp)?;
            // Scatter into the pages, never past the end of the file.
            for (j, data) in tmp.chunks(bs).enumerate() {
                let offset = (k as usize + j) * bs; // within the requested range
                let in_file = (want.saturating_sub(offset as u64)).min(bs as u64) as usize;
                let page = &mut pages[offset / PAGE];
                let within = offset % PAGE;
                page[within..within + in_file].copy_from_slice(&data[..in_file]);
            }
            k += run as u64;
        }
        Ok(())
    }

    /// Like `read_pages`, for the page cache's direct fills: `buf` is whole pages in one piece of memory, **not** pre-zeroed;
    /// every byte is written (holes, unwritten extents and everything past the end of the file as zeros).  The runs of adjacent
    /// disk blocks are read straight into `buf`, up to 4 MiB per call so that the block driver keeps several requests in flight.
    pub fn read_pages_direct(&mut self, ino: u32, index: u64, buf: &mut [u8]) -> Result<(), Errno> {
        let di = self.read_inode(ino)?;
        if di.flags() & FL_INLINE_DATA != 0 || buf.is_empty() || buf.len() % PAGE != 0 {
            return Err(EINVAL);
        }
        let size = self.di_size(&di);
        let start = index.checked_mul(PAGE as u64).ok_or(EFBIG)?;
        if start >= size {
            buf.fill(0);
            return Ok(());
        }
        let bs = self.bs;
        let want = (size - start).min(buf.len() as u64);
        let first = start / bs as u64;
        let nblk = want.div_ceil(bs as u64);
        let max_run = ((4usize << 20) / bs).max(1);
        let mut k = 0u64;
        while k < nblk {
            let l = u32::try_from(first + k).map_err(|_| EFBIG)?;
            let Some(e) = self.map_lookup(&di, l)? else {
                let at = k as usize * bs;
                buf[at..at + bs].fill(0);
                k += 1;
                continue;
            };
            let mut run = (e.l as u64 + e.len as u64 - l as u64).min(nblk - k) as usize;
            if e.uninit {
                let at = k as usize * bs;
                buf[at..at + run * bs].fill(0);
                k += run as u64;
                continue;
            }
            let p0 = e.p + (l - e.l) as u64;
            while run < max_run && (k + run as u64) < nblk {
                let next = u32::try_from(first + k + run as u64).map_err(|_| EFBIG)?;
                match self.map_lookup(&di, next)? {
                    Some(n) if !n.uninit && n.p + (next - n.l) as u64 == p0 + run as u64 => {
                        run += ((n.l as u64 + n.len as u64 - next as u64).min(nblk - k - run as u64)) as usize;
                    }
                    _ => break,
                }
            }
            let run = run.min(max_run);
            let at = k as usize * bs;
            self.read_raw(p0, &mut buf[at..at + run * bs])?;
            k += run as u64;
        }
        buf[want as usize..].fill(0);
        Ok(())
    }

    pub fn read_symlink(&mut self, di: &Di) -> Result<String, Errno> {
        let size = self.di_size(di);
        if size == 0 || size > MAX_SYMLINK_LEN {
            return Err(EINVAL);
        }
        let len = size as usize;
        let bytes = if di.flags() & FL_INLINE_DATA != 0 || self.is_fast_symlink(di) {
            di.iblock().get(..len).ok_or(EINVAL)?.to_vec()
        } else {
            let mut out = zeroed(len.div_ceil(self.bs) * self.bs)?;
            let bs = self.bs;
            for (i, chunk) in out.chunks_mut(bs).enumerate() {
                if let Some(e) = self.map_lookup(di, i as u32)? {
                    let p = e.p + (i as u32 - e.l) as u64;
                    self.read_raw(p, chunk)?;
                }
            }
            out.truncate(len);
            out
        };
        if bytes.contains(&0) {
            return Err(EINVAL);
        }
        String::from_utf8(bytes).map_err(|_| EINVAL)
    }

    // ---------------------------------------------------------------- freeing

    /// Release the extended-attribute block of `di`.
    fn free_xattr_block(&mut self, di: &mut Di) -> Result<(), Errno> {
        let blk = di.file_acl();
        if blk == 0 {
            return Ok(());
        }
        if blk < self.first_data as u64 || blk >= self.blocks_count || self.zone_overlaps(blk, 1) {
            self.note_error(format_args!("inode {}: bad xattr block {}", di.ino, blk));
            return Ok(());
        }
        let mut buf = self.rd(blk, false, |d| d.to_vec())?;
        if le32(&buf, 0) != 0xEA02_0000 {
            self.note_error(format_args!("inode {}: xattr block {} has no magic", di.ino, blk));
        } else {
            let refs = le32(&buf, 4);
            if refs > 1 {
                put32(&mut buf, 4, refs - 1);
                if self.csum {
                    put32(&mut buf, 16, 0);
                    let mut c = super::crc::crc32c(self.seed, &blk.to_le_bytes());
                    c = super::crc::crc32c(c, &buf);
                    put32(&mut buf, 16, c);
                }
                self.put(blk, &buf)?;
                put32(&mut di.b, 0x68, 0);
                put16(&mut di.b, 0x76, 0);
                return Ok(());
            }
        }
        self.free_blocks_range(blk, 1)?;
        put32(&mut di.b, 0x68, 0);
        put16(&mut di.b, 0x76, 0);
        Ok(())
    }

    /// Free an inode and everything it owns.  `di` is rewritten as deleted.
    pub fn free_inode_full(&mut self, di: &mut Di) -> Result<(), Errno> {
        self.check_rw()?;
        let is_dir = di.is_dir();
        if self.has_mapping(di) {
            let (exts, meta) = self.load_map(di)?;
            self.free_extents(&exts)?;
            for (_, b) in meta {
                self.free_blocks_range(b, 1)?;
            }
        }
        self.free_xattr_block(di)?;
        let t = now();
        let ino = di.ino;
        let gen_ = di.gen_();
        di.b.fill(0);
        put32(&mut di.b, 0x64, gen_);
        di.set_dtime(t as u32);
        if di.b.len() > 128 {
            put16(&mut di.b, 0x80, self.extra_isize as u16);
        }
        self.write_inode(di)?;
        self.free_inode_bit(ino, is_dir)
    }

    /// Set the size of a regular file or directory inode, freeing blocks
    /// beyond it.  `di` is written.
    pub fn truncate_to(&mut self, di: &mut Di, size: u64, force: bool) -> Result<(), Errno> {
        self.check_rw()?;
        let old = self.di_size(di);
        let t = now();
        if (size < old || force) && self.has_mapping(di) {
            let bs = self.bs as u64;
            let keep = size.div_ceil(bs);
            if size % bs != 0 && size < old {
                // Stale bytes after the new end must not reappear if the
                // file grows again.
                let l = (size / bs) as u32;
                if let Some(e) = self.map_lookup(di, l)? {
                    if !e.uninit {
                        let p = e.p + (l - e.l) as u64;
                        let mut b = zeroed(self.bs)?;
                        self.read_raw(p, &mut b)?;
                        b[(size % bs) as usize..].fill(0);
                        self.dev_write(p, &b)?;
                    }
                }
            }
            let (mut exts, meta) = self.load_map(di)?;
            let freed = cut_from(&mut exts, keep);
            if !freed.is_empty() {
                let goal = exts.last().map_or(0, |e| e.p);
                self.store_map(di, &exts, &meta, goal)?;
                self.set_di_size(di, size)?;
                self.touch(di, t);
                self.write_inode(di)?;
                return self.free_extents(&freed);
            }
        }
        self.set_di_size(di, size)?;
        self.touch(di, t);
        self.write_inode(di)
    }

    // ---------------------------------------------------------------- creating

    fn new_inode(&mut self, ino: u32, mode: u16, attr: &Attr, t: u64) -> Result<Di, Errno> {
        let mut di = Di { ino, b: zeroed(self.inode_size)? };
        di.set_mode(mode);
        di.set_uid(attr.uid.unwrap_or(0));
        di.set_gid(attr.gid.unwrap_or(0));
        let g = self.next_gen();
        put32(&mut di.b, 0x64, g);
        if self.inode_size > 128 {
            put16(&mut di.b, 0x80, self.extra_isize as u16);
        }
        di.set_all_times(attr.mtime.unwrap_or(t));
        di.set_links(1);
        if self.incompat & INCOMPAT_EXTENTS != 0 && (mode & S_IFMT != S_IFLNK) {
            di.set_flags(FL_EXTENTS);
        }
        Ok(di)
    }

    fn do_create(&mut self, dir: u32, name: &str, kind: NodeType, attr: Attr, target: Option<&str>) -> Result<u32, Errno> {
        self.check_rw()?;
        let nm = valid_name(name)?;
        let t = now();
        let mut pd = self.read_inode(dir)?;
        if !pd.is_dir() {
            return Err(ENOTDIR);
        }
        let is_dir = kind == NodeType::Dir;
        if is_dir && pd.links() >= 65000 && pd.links() != 1 && self.ro_compat & RO_DIR_NLINK == 0 {
            return Err(EMLINK);
        }
        let perm = (attr.perm.unwrap_or(if is_dir { 0o755 } else { 0o644 }) & 0o7777) as u16;
        let (ty, ft) = match kind {
            NodeType::File => (S_IFREG, FT_REG),
            NodeType::Dir => (S_IFDIR, FT_DIR),
            NodeType::Symlink => (S_IFLNK, FT_SYMLINK),
        };
        let pg = (dir - 1) / self.ipg;
        let ino = self.alloc_inode(if dir == ROOT_INO { 0 } else { pg }, is_dir)?;
        let mut di = match self.new_inode(ino, ty | perm, &attr, t) {
            Ok(d) => d,
            Err(e) => {
                let _ = self.free_inode_bit(ino, is_dir);
                return Err(e);
            }
        };
        let goal = self.group_start((ino - 1) / self.ipg);
        let built = (|| -> Result<(), Errno> {
            match kind {
                NodeType::Dir => {
                    di.set_links(2);
                    self.dir_init(&mut di, dir, goal)?;
                }
                NodeType::File => {
                    if di.flags() & FL_EXTENTS != 0 {
                        self.store_map(&mut di, &[], &[], goal)?;
                    }
                }
                NodeType::Symlink => {
                    let tg = target.ok_or(EINVAL)?.as_bytes();
                    if tg.is_empty() || tg.len() as u64 > MAX_SYMLINK_LEN {
                        return Err(EINVAL);
                    }
                    self.set_di_size(&mut di, tg.len() as u64)?;
                    if tg.len() < 60 {
                        di.b[0x28..0x28 + tg.len()].copy_from_slice(tg);
                    } else {
                        let nb = tg.len().div_ceil(self.bs);
                        if self.incompat & INCOMPAT_EXTENTS != 0 {
                            di.set_flags(FL_EXTENTS);
                        }
                        let mut exts = Vec::new();
                        let mut need = nb as u32;
                        let mut l = 0u32;
                        let mut g = goal;
                        while need > 0 {
                            match self.alloc_blocks(g, need) {
                                Ok((p, n)) => {
                                    exts.push(Ext { l, len: n, p, uninit: false });
                                    l += n;
                                    need -= n;
                                    g = p + n as u64;
                                }
                                Err(e) => {
                                    for x in &exts {
                                        let _ = self.free_blocks_range(x.p, x.len as u64);
                                    }
                                    return Err(e);
                                }
                            }
                        }
                        Fs::normalize(&mut exts);
                        if let Err(e) = self.store_map(&mut di, &exts, &[], goal) {
                            for x in &exts {
                                let _ = self.free_blocks_range(x.p, x.len as u64);
                            }
                            return Err(e);
                        }
                        let bs = self.bs;
                        for x in &exts {
                            let mut data = zeroed(x.len as usize * bs)?;
                            let from = x.l as usize * bs;
                            let end = (from + data.len()).min(tg.len());
                            data[..end - from].copy_from_slice(&tg[from..end]);
                            self.dev_write(x.p, &data)?;
                        }
                    }
                }
            }
            Ok(())
        })();
        if let Err(e) = built {
            self.abort_inode(&mut di);
            return Err(e);
        }
        if let Err(e) = self.write_inode(&mut di) {
            self.abort_inode(&mut di);
            return Err(e);
        }
        let added = self.dir_add(&mut pd, nm, ino, ft).and_then(|_| {
            if is_dir {
                self.dir_links_inc(&mut pd)?;
            }
            Ok(())
        });
        if let Err(e) = added {
            // `dir_add` may have grown the directory; that is harmless.
            let _ = self.write_inode(&mut pd);
            self.abort_inode(&mut di);
            return Err(e);
        }
        self.touch(&mut pd, attr.mtime.unwrap_or(t));
        self.write_inode(&mut pd)?;
        Ok(ino)
    }

    /// Undo `do_create` for an inode that is not linked anywhere.
    fn abort_inode(&mut self, di: &mut Di) {
        di.set_links(0);
        if self.free_inode_full(di).is_err() {
            self.note_error(format_args!("cannot roll back inode {}", di.ino));
        }
    }

    // ---------------------------------------------------------------- other changes

    fn do_link(&mut self, dir: u32, name: &str, ino: u32) -> Result<(), Errno> {
        self.check_rw()?;
        let nm = valid_name(name)?;
        let mut child = self.read_inode(ino)?;
        if child.is_dir() {
            return Err(EPERM);
        }
        if child.links() >= 65000 {
            return Err(EMLINK);
        }
        let mut pd = self.read_inode(dir)?;
        if !pd.is_dir() {
            return Err(ENOTDIR);
        }
        let t = now();
        self.dir_add(&mut pd, nm, ino, ftype_of(child.mode()))?;
        child.set_links(child.links() + 1);
        child.set_time(Time::Ctime, t);
        self.touch(&mut pd, t);
        self.write_inode(&mut child)?;
        self.write_inode(&mut pd)?;
        self.orphans.remove(&ino);
        Ok(())
    }

    fn do_unlink(&mut self, dir: u32, name: &str, ino: u32, is_dir: bool) -> Result<(), Errno> {
        self.check_rw()?;
        let nm = valid_name(name)?;
        let mut pd = self.read_inode(dir)?;
        let mut child = self.read_inode(ino)?;
        if is_dir {
            if !child.is_dir() {
                return Err(ENOTDIR);
            }
            if !self.dir_is_empty(&child)? {
                return Err(ENOTEMPTY);
            }
        }
        let t = now();
        match self.dir_remove_exp(&pd, nm, Some(ino)) {
            Ok(_) => {}
            Err(e) if e == ENOENT => {
                self.note_error(format_args!("unlink: entry \"{}\" does not lead to inode {}", name, ino));
                return Err(EIO);
            }
            Err(e) => return Err(e),
        }
        if is_dir {
            child.set_links(0);
            self.dir_links_dec(&mut pd);
        } else {
            child.set_links(child.links().saturating_sub(1));
        }
        child.set_time(Time::Ctime, t);
        self.touch(&mut pd, t);
        self.write_inode(&mut child)?;
        self.write_inode(&mut pd)?;
        if child.links() == 0 {
            self.orphans.insert(ino);
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn do_rename(&mut self, od: u32, on: &str, nd: u32, nn: &str, ino: u32, replaced: Option<u32>) -> Result<(), Errno> {
        self.check_rw()?;
        let onb = valid_name(on)?;
        let nnb = valid_name(nn)?;
        if replaced == Some(ino) {
            return Ok(()); // two names of one inode: nothing to do
        }
        let same = od == nd;
        let mut odi = self.read_inode(od)?;
        let mut ndi_opt = if same { None } else { Some(self.read_inode(nd)?) };
        let mut child = self.read_inode(ino)?;
        let is_dir = child.is_dir();
        if !self.dir_has_entry(&odi, onb, ino)? {
            self.note_error(format_args!("rename: entry \"{}\" does not lead to inode {}", on, ino));
            return Err(EIO);
        }
        let ft = ftype_of(child.mode());
        let t = now();
        let mut repl = match replaced {
            Some(r) => Some(self.read_inode(r)?),
            None => None,
        };
        if let Some(r) = &repl {
            if r.is_dir() && !self.dir_is_empty(r)? {
                return Err(ENOTEMPTY);
            }
        }
        if is_dir && !same && nd != od {
            let n = ndi_opt.as_ref().map_or(0, |d| d.links());
            if n >= 65000 && n != 1 && self.ro_compat & RO_DIR_NLINK == 0 && repl.is_none() {
                return Err(EMLINK);
            }
        }
        // 1. the new name (can fail with ENOSPC: nothing changed yet).
        {
            let ndi = ndi_opt.as_mut().unwrap_or(&mut odi);
            match &repl {
                Some(r) => {
                    let old = self.dir_replace(ndi, nnb, ino, ft)?;
                    if old != r.ino {
                        self.note_error(format_args!("rename: target entry changed under us"));
                        return Err(EIO);
                    }
                }
                None => self.dir_add(ndi, nnb, ino, ft)?,
            }
        }
        // 2. drop the old name.
        {
            let cur = &odi;
            self.dir_remove(cur, onb)?;
        }
        // 3. link counts and "..".
        if let Some(r) = repl.as_mut() {
            if r.is_dir() {
                r.set_links(0);
                let ndi = ndi_opt.as_mut().unwrap_or(&mut odi);
                self.dir_links_dec(ndi);
            } else {
                r.set_links(r.links().saturating_sub(1));
            }
            r.set_time(Time::Ctime, t);
            let rino = r.ino;
            let gone = r.links() == 0;
            self.write_inode(r)?;
            if gone {
                self.orphans.insert(rino);
            }
        }
        if is_dir && !same {
            self.dir_set_parent(&child, nd)?;
            self.dir_links_dec(&mut odi);
            let ndi = ndi_opt.as_mut().unwrap_or(&mut odi);
            self.dir_links_inc(ndi)?;
        }
        child.set_time(Time::Ctime, t);
        self.write_inode(&mut child)?;
        self.touch(&mut odi, t);
        self.write_inode(&mut odi)?;
        if let Some(n) = ndi_opt.as_mut() {
            self.touch(n, t);
            self.write_inode(n)?;
        }
        Ok(())
    }

    fn do_set_attr(&mut self, ino: u32, attr: Attr) -> Result<(), Errno> {
        self.check_rw()?;
        let mut di = self.read_inode(ino)?;
        if let Some(p) = attr.perm {
            di.set_mode((di.mode() & S_IFMT) | (p & 0o7777) as u16);
        }
        if let Some(u) = attr.uid {
            di.set_uid(u);
        }
        if let Some(g) = attr.gid {
            di.set_gid(g);
        }
        let t = attr.mtime.unwrap_or_else(now);
        if let Some(m) = attr.mtime {
            di.set_time(Time::Mtime, m);
        }
        di.set_time(Time::Ctime, t);
        self.write_inode(&mut di)
    }

    /// Store dirty pages of a file; allocates blocks for holes.
    fn do_write_pages(&mut self, ino: u32, size: u64, pages: &[(u64, &[u8])]) -> Result<(), Errno> {
        self.check_rw()?;
        let mut di = self.read_inode(ino)?;
        if !di.is_reg() || di.flags() & FL_INLINE_DATA != 0 {
            return Err(EINVAL);
        }
        let bs = self.bs;
        let per_page = PAGE / bs;
        let nblocks = size.div_ceil(bs as u64);
        let mut wanted: Vec<(u32, &[u8])> = Vec::new();
        for &(idx, data) in pages {
            if idx * PAGE as u64 >= size || data.len() < PAGE {
                continue;
            }
            for k in 0..per_page {
                let l = idx * per_page as u64 + k as u64;
                if l >= nblocks {
                    break;
                }
                wanted.push((u32::try_from(l).map_err(|_| EFBIG)?, &data[k * bs..(k + 1) * bs]));
            }
        }
        let (mut exts, meta) = self.load_map(&di)?;
        let mut changed_map = false;
        // Blocks that need a home: holes, and unwritten extents to convert.
        let mut holes: Vec<u32> = Vec::new();
        let mut convert: Vec<u32> = Vec::new();
        for &(l, _) in &wanted {
            let i = exts.partition_point(|e| (e.l as u64 + e.len as u64) <= l as u64);
            match exts.get(i) {
                Some(e) if e.l <= l => {
                    if e.uninit {
                        convert.push(l);
                    }
                }
                _ => holes.push(l),
            }
        }
        let mut fresh: Vec<Ext> = Vec::new();
        let mut result = Ok(());
        let mut k = 0;
        while k < holes.len() && result.is_ok() {
            let mut run = 1;
            while k + run < holes.len() && holes[k + run] == holes[k] + run as u32 {
                run += 1;
            }
            let l0 = holes[k];
            let prev = exts.iter().rev().find(|e| e.l < l0).or(fresh.last());
            let mut goal = match prev {
                Some(p) => p.p + p.len as u64,
                None => self.group_start((ino - 1) / self.ipg),
            };
            let mut done = 0u32;
            while (done as usize) < run {
                match self.alloc_blocks(goal, run as u32 - done) {
                    Ok((p, n)) => {
                        fresh.push(Ext { l: l0 + done, len: n, p, uninit: false });
                        done += n;
                        goal = p + n as u64;
                    }
                    Err(e) => {
                        result = Err(e);
                        break;
                    }
                }
            }
            k += run;
        }
        if let Err(e) = result {
            for x in &fresh {
                let _ = self.free_blocks_range(x.p, x.len as u64);
            }
            return Err(e);
        }
        if !convert.is_empty() {
            for &l in &convert {
                if let Some(i) = exts.iter().position(|e| e.uninit && e.l <= l && (l as u64) < e.l as u64 + e.len as u64) {
                    let e = exts.remove(i);
                    let before = l - e.l;
                    let after = e.len - before - 1;
                    let mut parts = Vec::new();
                    if before > 0 {
                        parts.push(Ext { l: e.l, len: before, p: e.p, uninit: true });
                    }
                    parts.push(Ext { l, len: 1, p: e.p + before as u64, uninit: false });
                    if after > 0 {
                        parts.push(Ext { l: l + 1, len: after, p: e.p + before as u64 + 1, uninit: true });
                    }
                    for (n, p) in parts.into_iter().enumerate() {
                        exts.insert(i + n, p);
                    }
                    changed_map = true;
                }
            }
        }
        // Where each wanted block goes.
        let mut all = exts.clone();
        all.extend(fresh.iter().copied());
        all.sort_by_key(|e| e.l);
        // Data first.
        let phys = |l: u32| -> Option<u64> {
            let i = all.partition_point(|e| (e.l as u64 + e.len as u64) <= l as u64);
            all.get(i).filter(|e| e.l <= l).map(|e| e.p + (l - e.l) as u64)
        };
        let mut buf: Vec<u8> = Vec::new();
        let mut i = 0;
        while i < wanted.len() {
            let p0 = phys(wanted[i].0).ok_or(EIO)?;
            let mut j = i + 1;
            while j < wanted.len() && (j - i) * bs < (256 << 10) && wanted[j].0 == wanted[j - 1].0 + 1 && phys(wanted[j].0) == Some(p0 + (j - i) as u64) {
                j += 1;
            }
            buf.clear();
            buf.try_reserve((j - i) * bs).map_err(|_| ENOMEM)?;
            for w in &wanted[i..j] {
                buf.extend_from_slice(w.1);
            }
            if let Err(e) = self.dev_write(p0, &buf) {
                for x in &fresh {
                    let _ = self.free_blocks_range(x.p, x.len as u64);
                }
                return Err(e);
            }
            i = j;
        }
        if !fresh.is_empty() || changed_map {
            Fs::normalize(&mut all);
            let goal = all.last().map_or(0, |e| e.p);
            if let Err(e) = self.store_map(&mut di, &all, &meta, goal) {
                for x in &fresh {
                    let _ = self.free_blocks_range(x.p, x.len as u64);
                }
                return Err(e);
            }
        }
        if self.di_size(&di) != size {
            self.set_di_size(&mut di, size)?;
        }
        self.write_inode(&mut di)
    }

    /// Final clean-up: free orphans, write everything, mark the volume clean.
    pub fn finish_unmount(&mut self) {
        if self.ro {
            return;
        }
        let orphans: Vec<u32> = core::mem::take(&mut self.orphans).into_iter().collect();
        for ino in orphans {
            if let Ok(mut di) = self.read_inode(ino) {
                if di.links() == 0 && self.free_inode_full(&mut di).is_err() {
                    self.errors = true;
                }
            }
        }
        let t = now();
        let mut state = le16(&self.sb, 0x3A);
        if self.errors {
            state |= STATE_ERROR;
            state &= !STATE_VALID;
        } else {
            state |= STATE_VALID;
        }
        put16(&mut self.sb, 0x3A, state);
        if self.sync_all(t).is_err() {
            println!("ext4: unmount: write error, volume left unclean");
        }
    }
}

use alloc::string::String;

impl FsBackend for Ext4 {
    fn fs_type(&self) -> &'static str {
        "ext4"
    }

    fn read_only(&self) -> bool {
        self.ro
    }

    fn create(&self, dir: DiskIno, name: &str, kind: NodeType, attr: Attr, target: Option<&str>) -> Result<DiskIno, Errno> {
        let d = u32::try_from(dir).map_err(|_| EINVAL)?;
        self.fs.lock().do_create(d, name, kind, attr, target).map(|i| i as u64)
    }

    fn link(&self, dir: DiskIno, name: &str, ino: DiskIno) -> Result<(), Errno> {
        let (d, i) = (u32::try_from(dir).map_err(|_| EINVAL)?, u32::try_from(ino).map_err(|_| EINVAL)?);
        self.fs.lock().do_link(d, name, i)
    }

    fn unlink(&self, dir: DiskIno, name: &str, ino: DiskIno, is_dir: bool) -> Result<(), Errno> {
        let (d, i) = (u32::try_from(dir).map_err(|_| EINVAL)?, u32::try_from(ino).map_err(|_| EINVAL)?);
        self.fs.lock().do_unlink(d, name, i, is_dir)
    }

    fn rename(&self, od: DiskIno, on: &str, nd: DiskIno, nn: &str, ino: DiskIno, replaced: Option<DiskIno>) -> Result<(), Errno> {
        let c = |v: u64| u32::try_from(v).map_err(|_| EINVAL);
        let repl = match replaced {
            Some(r) => Some(c(r)?),
            None => None,
        };
        self.fs.lock().do_rename(c(od)?, on, c(nd)?, nn, c(ino)?, repl)
    }

    fn set_attr(&self, ino: DiskIno, attr: Attr) -> Result<(), Errno> {
        let i = u32::try_from(ino).map_err(|_| EINVAL)?;
        self.fs.lock().do_set_attr(i, attr)
    }

    fn write_pages(&self, ino: DiskIno, size: u64, pages: &[(u64, &[u8])]) -> Result<(), Errno> {
        let i = u32::try_from(ino).map_err(|_| EINVAL)?;
        self.fs.lock().do_write_pages(i, size, pages)
    }

    fn truncate(&self, ino: DiskIno, size: u64) -> Result<(), Errno> {
        let i = u32::try_from(ino).map_err(|_| EINVAL)?;
        let mut fs = self.fs.lock();
        fs.check_rw()?;
        let mut di = fs.read_inode(i)?;
        if !di.is_reg() {
            return Err(EINVAL);
        }
        fs.truncate_to(&mut di, size, false)
    }

    fn release(&self, ino: DiskIno) {
        let Ok(i) = u32::try_from(ino) else { return };
        let mut fs = self.fs.lock();
        if !fs.orphans.remove(&i) {
            return;
        }
        match fs.read_inode(i) {
            Ok(mut di) if di.links() == 0 => {
                if let Err(e) = fs.free_inode_full(&mut di) {
                    fs.note_error(format_args!("cannot free inode {} (errno {})", i, e.0));
                }
            }
            _ => {}
        }
    }

    fn sync(&self) -> Result<(), Errno> {
        self.fs.lock().sync_all(now())
    }

    fn stats(&self) -> FsStats {
        let fs = self.fs.lock();
        let overhead: u64 = fs.zone.iter().map(|&(s, e)| e - s).sum();
        FsStats {
            magic: 0xEF53,
            block_size: fs.bs as u64,
            blocks: fs.blocks_count.saturating_sub(overhead),
            blocks_free: fs.free_blocks,
            blocks_available: fs.free_blocks.saturating_sub(fs.r_blocks),
            files: fs.inodes_count as u64,
            files_free: fs.free_inodes,
            name_max: 255,
        }
    }

    fn unmount(&self) {
        self.fs.lock().finish_unmount();
    }
}
