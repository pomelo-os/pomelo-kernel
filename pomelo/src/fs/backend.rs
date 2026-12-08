// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! The interface between the in-memory file tree and on-disk file systems.
//!
//! Pomelo keeps every mounted file system's directory tree in memory (the
//! `ramfs` inodes act as the inode and directory cache) and file contents in
//! the page cache.  A disk file system plugs in underneath by implementing
//! [`FsBackend`]:
//!
//! * At mount time it builds the in-memory tree for its directories with
//!   [`ramfs::Inode::new_backed`] and [`ramfs::attach`], and gives regular
//!   files a [`ramfs::PageSource`] so contents are read lazily.
//! * Afterwards the tree is the authority for lookups, and every change made
//!   through system calls is **written through**: the generic code calls the
//!   backend *first* (so `ENOSPC`, `EIO`, `EROFS` reach the caller and the
//!   in-memory tree is only changed when the disk accepted the change), then
//!   updates the tree.
//! * File contents are written back from the page cache: dirty pages are
//!   handed to [`FsBackend::write_pages`] on `fsync`, `sync`, unmount and
//!   shutdown (and periodically, later).
//!
//! All calls are synchronous.  **A backend must never call back into `ramfs`
//! (or anything that takes file-system locks) from these methods**: `create`,
//! `link`, `unlink` and `rename` are called with the affected directories'
//! entry locks held, and `write_pages` with the file's page-cache lock held.
//! `release` runs when the last in-memory reference to an inode is dropped, so
//! it can happen anywhere; it may do disk I/O only for inodes whose link count
//! is zero.  Inode numbers are the file system's own (`DiskIno`).
//!
//! After `Inode::new_backed` a backend should set `inode.nlink` to the real
//! link count if it is not 1 (files) / 2 (directories).

use super::ramfs::Inode;
use crate::errno::Errno;
use alloc::sync::Arc;

pub type DiskIno = u64;

/// The kind of object being created.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NodeType {
    File,
    Dir,
    Symlink,
}

/// Attributes of a new or changed inode.  `None` = leave unchanged.
#[derive(Clone, Copy, Default, Debug)]
pub struct Attr {
    /// Permission bits (0o7777), not the type.
    pub perm: Option<u32>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    /// Modification time, seconds since the epoch (also used as ctime).
    pub mtime: Option<u64>,
}

/// `statfs(2)` numbers.
#[derive(Clone, Copy, Default, Debug)]
pub struct FsStats {
    /// Linux file-system magic, e.g. 0xEF53 for ext2/3/4.
    pub magic: u64,
    pub block_size: u64,
    pub blocks: u64,
    pub blocks_free: u64,
    /// Free blocks available to unprivileged users (excludes the root reserve).
    pub blocks_available: u64,
    pub files: u64,
    pub files_free: u64,
    pub name_max: u64,
}

pub trait FsBackend: Send + Sync {
    /// File-system type as shown in /proc/mounts, e.g. `ext4`.
    fn fs_type(&self) -> &'static str;

    /// Mounted read-only (every modifying call then fails with `EROFS`).
    fn read_only(&self) -> bool;

    /// Create `name` in directory `dir` (which the caller has verified exists
    /// and does not contain `name`).  For `Symlink`, `target` is the link text.
    /// For `Dir`, the new directory gets `.` and `..` and the parent's link
    /// count goes up.  Returns the new inode number.
    fn create(
        &self,
        dir: DiskIno,
        name: &str,
        kind: NodeType,
        attr: Attr,
        target: Option<&str>,
    ) -> Result<DiskIno, Errno>;

    /// Add another name for an existing non-directory inode (hard link).
    fn link(&self, dir: DiskIno, name: &str, ino: DiskIno) -> Result<(), Errno>;

    /// Remove the entry `name` (inode `ino`) from `dir`.  For a directory the
    /// caller has verified it is empty.  The inode's link count drops; its
    /// storage is *not* freed here even at zero links, because the file may
    /// still be open: that happens in [`release`](Self::release).
    fn unlink(&self, dir: DiskIno, name: &str, ino: DiskIno, is_dir: bool) -> Result<(), Errno>;

    /// Move `old_dir/old_name` (inode `ino`) to `new_dir/new_name`.  If that
    /// name exists it refers to `replaced`, which loses this link (the caller
    /// has checked the type rules: dir over empty dir, non-dir over non-dir).
    /// Moving a directory updates its `..` entry and both parents' link counts.
    fn rename(
        &self,
        old_dir: DiskIno,
        old_name: &str,
        new_dir: DiskIno,
        new_name: &str,
        ino: DiskIno,
        replaced: Option<DiskIno>,
    ) -> Result<(), Errno>;

    /// Change attributes.
    fn set_attr(&self, ino: DiskIno, attr: Attr) -> Result<(), Errno>;

    /// Store file contents.  `pages` are (page index, 4096 bytes) of the page
    /// cache, in ascending order; `size` is the file's current size.  Pages
    /// at or beyond `size` must be ignored; the part of the last page beyond
    /// `size` is zero.  Allocates blocks as needed (`ENOSPC` when full).
    fn write_pages(&self, ino: DiskIno, size: u64, pages: &[(u64, &[u8])]) -> Result<(), Errno>;

    /// Set the file size, freeing blocks beyond it (growing creates a hole).
    fn truncate(&self, ino: DiskIno, size: u64) -> Result<(), Errno>;

    /// The in-memory inode for `ino` is gone (every name removed and every
    /// open file closed, or the file system is being unmounted).  If the
    /// on-disk link count is zero, free the inode and its blocks now.
    fn release(&self, ino: DiskIno);

    /// Write all metadata the backend keeps in memory (bitmaps, group
    /// descriptors, superblock counters) and flush the device.
    fn sync(&self) -> Result<(), Errno>;

    fn stats(&self) -> FsStats;

    /// Make `dst` share the stored data of `src` (copy-on-write clone, the
    /// `FICLONE` ioctl): no data is copied.  The caller has written back both
    /// files first.  Returns the new size of `dst`.  Backends without this
    /// feature keep the default.
    fn reflink(&self, _src: DiskIno, _dst: DiskIno) -> Result<u64, Errno> {
        Err(crate::errno::EOPNOTSUPP)
    }

    /// File-system specific control requests (snapshots, ...), reached through
    /// the `PFS_CTL` ioctl on any file of the mount.  `Err(crate::errno::ENOTTY)` if unsupported.
    fn control(&self, _cmd: u32, _arg: &[u8]) -> Result<alloc::vec::Vec<u8>, Errno> {
        Err(crate::errno::ENOTTY)
    }

    /// Share `len` bytes of `src` at `src_off` with `dst` at `dst_off` instead of
    /// copying them.  Returns (bytes shared, new size of `dst`); fewer bytes
    /// than asked, or 0, means the caller copies the rest.
    fn reflink_range(&self, _src: DiskIno, _src_off: u64, _dst: DiskIno, _dst_off: u64, _len: u64) -> Result<(u64, u64), Errno> {
        Err(crate::errno::EOPNOTSUPP)
    }

    /// Linux inode attribute flags of `ino` (`FS_IMMUTABLE_FL` 0x10, `FS_APPEND_FL` 0x20); 0 when the file system has none.
    fn attr_flags(&self, _ino: DiskIno) -> u32 {
        0
    }

    /// Set those flags (`ioctl(FS_IOC_SETFLAGS)`); `ENOTTY` when the file system cannot store them.
    fn set_attr_flags(&self, _ino: DiskIno, _flags: u32) -> Result<(), Errno> {
        Err(crate::errno::ENOTTY)
    }

    /// Where the pages of `ino` come from (used after `reflink` to reload `dst`).
    fn page_source(&self, _ino: DiskIno) -> Option<Arc<dyn super::ramfs::PageSource>> {
        None
    }

    /// Called once when the file system is unmounted, after the final
    /// [`sync`](Self::sync): mark it clean on disk.
    fn unmount(&self) {}

    /// `Some` for a file system served by a user-space process (FUSE): its name space operations sleep until the server answers, so
    /// `ramfs` calls them before taking any directory lock instead of through the methods above.
    fn as_fuse(&self) -> Option<&super::fuse::FuseFs> {
        None
    }
}

/// Where an in-memory inode lives on disk.
#[derive(Clone)]
pub struct DiskLink {
    pub fs: Arc<dyn FsBackend>,
    pub ino: DiskIno,
}

/// The disk link of `inode`, if it belongs to a disk file system.
pub fn link_of(inode: &Inode) -> Option<DiskLink> {
    inode.disk.clone()
}
