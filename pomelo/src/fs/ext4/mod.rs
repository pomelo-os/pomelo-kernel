// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! ext4 (and ext2/ext3) with write support.
//!
//! The in-memory ramfs tree is the directory and inode cache; [`mount`] walks
//! the on-disk directories once and builds it, and from then on the generic
//! code writes every change through to this module via [`FsBackend`].
//!
//! Layout of the implementation:
//!
//! * `cache.rs`   - device I/O, bounded write-back block cache, group
//!                  descriptors, bitmaps, block and inode allocation
//! * `inode.rs`   - raw inodes (checksums, times), block maps and extent trees
//!                  (read, and rewrite from a flat list of extents)
//! * `dir.rs`     - directory blocks (linear; htree is read as linear and
//!                  dropped when a directory is extended)
//! * `journal.rs` - jbd2 replay
//! * `mount.rs`   - superblock, features, orphans, building the tree
//! * `ops.rs`     - the `FsBackend` operations
//! * `selftest.rs`- in-kernel self-test driven by the `ext4.selftest=` boot word
//!
//! Crash guarantee: none beyond "fsck can repair it".  Writes go straight to
//! their final locations (no journal is written); a read-write mount clears
//! `EXT4_VALID_FS` in the superblock first and sets it again only on a clean
//! unmount, so Linux runs `e2fsck` after a crash.  An existing journal is
//! replayed at mount time and left empty.
//!
//! The disk is untrusted: every block number, count and offset is validated,
//! all loops are bounded, and damage costs the affected entries (with a log
//! line) or the read-write mount, never the kernel.

#![allow(dead_code)]

mod cache;
mod crc;
mod dir;
mod inode;
mod journal;
mod mount;
mod ops;
pub mod selftest;
mod util;

pub use mount::mount;
#[allow(unused_imports)]
pub use mount::mount_with_info;

use crate::drivers::block::BlockDevice;
use crate::sync::Spinlock;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::sync::Arc;
use alloc::vec::Vec;

pub(crate) const MAGIC: u16 = 0xEF53;
pub(crate) const ROOT_INO: u32 = 2;
pub(crate) const JOURNAL_INO: u32 = 8;

pub(crate) const COMPAT_HAS_JOURNAL: u32 = 0x4;
pub(crate) const COMPAT_RESIZE_INODE: u32 = 0x10;
pub(crate) const COMPAT_DIR_INDEX: u32 = 0x20;
pub(crate) const COMPAT_SPARSE_SUPER2: u32 = 0x200;
pub(crate) const COMPAT_FAST_COMMIT: u32 = 0x400;
pub(crate) const COMPAT_ORPHAN_FILE: u32 = 0x1000;
/// Compat features whose meaning is known (the others are harmless by definition).
pub(crate) const INCOMPAT_FILETYPE: u32 = 0x2;
pub(crate) const INCOMPAT_RECOVER: u32 = 0x4;
pub(crate) const INCOMPAT_EXTENTS: u32 = 0x40;
pub(crate) const INCOMPAT_64BIT: u32 = 0x80;
pub(crate) const INCOMPAT_FLEX_BG: u32 = 0x200;
pub(crate) const INCOMPAT_CSUM_SEED: u32 = 0x2000;
pub(crate) const INCOMPAT_LARGEDIR: u32 = 0x4000;
pub(crate) const INCOMPAT_INLINE_DATA: u32 = 0x8000;
/// Incompat features this implementation can work with at all.
pub(crate) const INCOMPAT_SUPPORTED: u32 = INCOMPAT_FILETYPE
    | INCOMPAT_RECOVER
    | INCOMPAT_EXTENTS
    | INCOMPAT_64BIT
    | INCOMPAT_FLEX_BG
    | INCOMPAT_CSUM_SEED
    | INCOMPAT_LARGEDIR
    | INCOMPAT_INLINE_DATA
    | 0x400   // ea_inode (xattrs are not interpreted)
    | 0x100; // mmp (read-only)
/// Incompat features that force a read-only mount.
pub(crate) const INCOMPAT_RO_ONLY: u32 = INCOMPAT_INLINE_DATA | 0x400 | 0x100;

pub(crate) const RO_SPARSE_SUPER: u32 = 0x1;
pub(crate) const RO_LARGE_FILE: u32 = 0x2;
pub(crate) const RO_HUGE_FILE: u32 = 0x8;
pub(crate) const RO_GDT_CSUM: u32 = 0x10;
pub(crate) const RO_DIR_NLINK: u32 = 0x20;
pub(crate) const RO_EXTRA_ISIZE: u32 = 0x40;
pub(crate) const RO_METADATA_CSUM: u32 = 0x400;
pub(crate) const RO_ORPHAN_PRESENT: u32 = 0x10000;
/// Ro_compat features we understand well enough to write.
pub(crate) const RO_SUPPORTED: u32 =
    RO_SPARSE_SUPER | RO_LARGE_FILE | 0x4 | RO_HUGE_FILE | RO_GDT_CSUM | RO_DIR_NLINK | RO_EXTRA_ISIZE | RO_METADATA_CSUM | RO_ORPHAN_PRESENT;
/// Features we know but cannot maintain: read-only mount.
pub(crate) const RO_READONLY_ONLY: u32 = 0x80 | 0x100 | 0x800 | 0x1000 | 0x2000 | 0x4000 | 0x8000;
/// Refused outright (the file system cannot be interpreted).
pub(crate) const INCOMPAT_REFUSED: u32 = 0x1 | 0x8 | 0x10 | 0x1000 | 0x10000 | 0x20000;
pub(crate) const RO_REFUSED: u32 = 0x200; // bigalloc

pub(crate) const STATE_VALID: u16 = 1;
pub(crate) const STATE_ERROR: u16 = 2;

pub(crate) const GD_INODE_UNINIT: u16 = 1;
pub(crate) const GD_BLOCK_UNINIT: u16 = 2;
pub(crate) const GD_ITABLE_ZEROED: u16 = 4;

// Inode flags.
pub(crate) const FL_INDEX: u32 = 0x1000;
pub(crate) const FL_HUGE_FILE: u32 = 0x4_0000;
pub(crate) const FL_EXTENTS: u32 = 0x8_0000;
pub(crate) const FL_INLINE_DATA: u32 = 0x1000_0000;

pub(crate) const S_IFMT: u16 = 0o170000;
pub(crate) const S_IFDIR: u16 = 0o040000;
pub(crate) const S_IFREG: u16 = 0o100000;
pub(crate) const S_IFLNK: u16 = 0o120000;

/// Limits that keep a hostile image from using the machine up.
pub(crate) const MAX_GROUPS: u64 = 1 << 17;
pub(crate) const MAX_ENTRIES: usize = 50_000;
pub(crate) const MAX_VISITS: usize = 1_000_000;
pub(crate) const MAX_DIR_BYTES: u64 = 16 << 20;
pub(crate) const MAX_SYMLINK_LEN: u64 = 4095;
pub(crate) const MAX_DEPTH: u32 = 48;
pub(crate) const MAX_WARNINGS: u32 = 24;
pub(crate) const MAX_EXTENTS: usize = 1 << 17;
/// Bytes of metadata kept in the block cache: 1/64 of RAM, at least 2 MiB and at most
/// 16 MiB.  The cache lives in the kernel heap (an eighth of RAM, 4 to 64 MiB), so it
/// must stay a small part of it.  Too small and the inode tables and directories of a
/// few thousand files push each other out, turning every operation into disk I/O.
pub(crate) fn cache_bytes() -> usize {
    let (_, frames) = crate::mm::phys::stats();
    (frames * 4096 / 64).clamp(2 << 20, 16 << 20)
}
pub(crate) const BITMAP_CACHE: usize = 48;

/// One cached metadata block.
pub(crate) struct CEnt {
    pub data: Vec<u8>,
    pub dirty: bool,
    pub stamp: u64,
}

/// One cached allocation bitmap.
pub(crate) struct Bm {
    pub data: Vec<u8>,
    pub dirty: bool,
    pub stamp: u64,
}

/// Everything about a mounted volume.  All fields are protected by the one
/// lock in [`Ext4`].
pub(crate) struct Fs {
    pub disk: Arc<dyn BlockDevice>,
    pub dev: u32,
    /// Nothing is ever written.
    pub ro: bool,
    pub bs: usize,
    pub bs_shift: u32,
    pub blocks_count: u64,
    pub first_data: u32,
    pub bpg: u32,
    pub ipg: u32,
    pub groups: u32,
    pub inode_size: usize,
    pub inodes_count: u32,
    pub desc_size: usize,
    pub gdt_blocks: u32,
    pub first_ino: u32,
    pub compat: u32,
    pub incompat: u32,
    pub ro_compat: u32,
    pub csum: bool,
    pub gdt_csum: bool,
    pub seed: u32,
    pub uuid: [u8; 16],
    pub r_blocks: u64,
    pub reserved_gdt: u32,
    pub backup_bgs: [u32; 2],
    pub extra_isize: usize,
    pub itable_blocks: u32,

    pub sb: Vec<u8>,
    pub gdt: Vec<u8>,
    pub gd_dirty: Vec<bool>,
    pub gdt_dirty: bool,
    pub bad_groups: BTreeSet<u32>,
    pub cache: BTreeMap<u64, CEnt>,
    pub clock: u64,
    pub bms: BTreeMap<(bool, u32), Bm>,
    pub free_blocks: u64,
    pub free_inodes: u64,
    pub orphans: BTreeSet<u32>,
    /// Sorted, merged ranges `[start, end)` of file-system metadata blocks.
    pub zone: Vec<(u64, u64)>,
    /// Corruption was noticed while mounted: do not mark the volume clean.
    pub errors: bool,
    pub kbytes: u64,
    pub sb_dirty: bool,
    pub rng: u64,
    pub dir_rotor: u32,
    /// (directory inode, block) where the last entry was added: tried first by `dir_add`.
    pub dir_hint: (u32, u64),
    /// Capacity of the block cache in bytes (see `cache_bytes`).
    pub cache_max: usize,
    /// Where an entry was last seen: (directory inode, name) -> directory block.  Only a
    /// hint that makes lookups try the right block first; every use is checked against
    /// the block itself and falls back to the full scan.
    pub dir_loc: BTreeMap<(u32, Vec<u8>), u32>,
    pub warnings: u32,
    pub label: [u8; 16],
}

/// A mounted volume; the object behind `Arc<dyn FsBackend>`.
pub struct Ext4 {
    pub(crate) fs: Spinlock<Fs>,
    ro: bool,
}

/// What [`mount`] found, for log lines.
pub struct MountInfo {
    pub entries: usize,
    pub skipped: usize,
    pub block_size: u32,
    pub read_only: bool,
    pub journal_replayed: bool,
}

pub(crate) fn warn(args: core::fmt::Arguments) {
    println!("ext4: {}", args);
}
