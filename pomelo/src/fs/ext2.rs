// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Read-only ext2.
//!
//! The kernel has a single file system tree, the ramfs.  Mounting an ext2
//! volume therefore does not add a second file system implementation behind a
//! VFS switch; instead [`mount`] walks the on-disk directory tree once and
//! creates a matching ramfs node for every directory, symlink and regular
//! file.  Only the *metadata* is read at mount time: a regular file becomes a
//! ramfs file whose pages are fetched from the disk on first use through
//! [`PageSource`], after which the kernel's page cache keeps them.  Writes go
//! to the page cache only and are never written back, so the disk is never
//! modified.
//!
//! Supported: revision 0 and 1, block sizes 1024/2048/4096, any power-of-two
//! inode size, direct and single/double/triple indirect blocks, sparse files,
//! fast and slow symlinks, hard links (one shared inode).  Not supported, and
//! refused at mount time: every INCOMPAT feature except `filetype` (extents,
//! journal recovery, 64bit, meta_bg, inline data, ...) - in other words ext3
//! images that were not cleanly unmounted, and ext4.
//!
//! The disk is untrusted input.  Every block number, offset and length read
//! from it is validated before use, all loops are bounded, and a damaged
//! structure costs the affected entries (with a log line), never the kernel.

use super::ramfs::{self, FileData, Inode, Kind, PageSource};
use crate::drivers::EIO;
use crate::drivers::block::{BlockDevice, SECTOR_SIZE};
use crate::errno::*;
use crate::sync::Spinlock;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;

const SUPERBLOCK_OFFSET: u64 = 1024;
const SUPERBLOCK_LEN: usize = 1024;
const MAGIC: u16 = 0xef53;
const ROOT_INO: u32 = 2;
/// The only INCOMPAT feature understood: directory entries carry a type byte.
const INCOMPAT_FILETYPE: u32 = 0x0002;
/// RO_COMPAT features do not prevent read-only access by definition; these
/// are the ones whose meaning is known here.
const RO_COMPAT_KNOWN: u32 = 0x0001 | 0x0002 | 0x0004; // sparse_super, large_file, btree_dir

const S_IFMT: u16 = 0o170000;
const S_IFDIR: u16 = 0o040000;
const S_IFREG: u16 = 0o100000;
const S_IFLNK: u16 = 0o120000;

/// Inode flags that change how `i_block` is interpreted (ext4 only).
const FLAG_EXTENTS: u32 = 0x0008_0000;
const FLAG_INLINE_DATA: u32 = 0x1000_0000;

const GROUP_DESC_LEN: usize = 32;
/// Limits that keep a hostile image from making the mount run (nearly) forever
/// or exhausting the kernel heap.
const MAX_GROUPS: u64 = 1 << 16;
const MAX_ENTRIES: usize = 200_000;
/// Directory entries examined, including ones that create nothing: bounds the
/// mount time on images whose directories are huge, or share blocks.
const MAX_VISITS: usize = 2_000_000;
const MAX_DIR_BYTES: u64 = 16 << 20;
const MAX_SYMLINK_LEN: u64 = 4095;
/// Dropping the ramfs tree recurses once per directory level, so depth is a
/// kernel stack question, not just a sanity limit.
const MAX_DEPTH: u32 = 48;
/// Log lines per mount; a badly damaged image would otherwise flood the console.
const MAX_WARNINGS: u32 = 24;

/// The cache reads the disk in aligned chunks of this size, whatever block
/// was asked for: neighbouring blocks are almost always needed next (the rest
/// of an inode table, the next pages of a file), and under emulation the cost
/// of a request dwarfs the cost of copying 64 KiB.
const CHUNK: u64 = 64 << 10;
const CACHE_CHUNKS: usize = 8;

fn le16(b: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([b[offset], b[offset + 1]])
}

fn le32(b: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([b[offset], b[offset + 1], b[offset + 2], b[offset + 3]])
}

/// A zeroed buffer, without the kernel-heap-exhaustion panic of `vec![]`.
fn zeroed(len: usize) -> Result<Vec<u8>, Errno> {
    let mut v = Vec::new();
    v.try_reserve_exact(len).map_err(|_| ENOMEM)?;
    v.resize(len, 0);
    Ok(v)
}

struct Chunk {
    index: u64,
    /// Value of `Cache::clock` at the last use (for LRU eviction).
    stamp: u64,
    data: Vec<u8>,
}

struct Cache {
    chunks: Vec<Chunk>,
    clock: u64,
}

/// Indirect blocks are read one block at a time and kept here: with files
/// accessed at random they would otherwise be fetched (as part of a 64 KiB
/// chunk) again and again.
const INDIRECT_CACHE_BLOCKS: usize = 128;

struct IndirectCache {
    /// (volume block, stamp of last use, contents)
    entries: Vec<(u32, u64, Vec<u8>)>,
    clock: u64,
}

/// The fields of an on-disk inode that matter here.
#[derive(Clone, Copy)]
struct RawInode {
    mode: u16,
    size: u64,
    links: u16,
    /// `i_blocks`: 512-byte units allocated, including indirect blocks.
    sectors: u32,
    flags: u32,
    block: [u32; 15],
    file_acl: u32,
    /// (seconds, nanoseconds) of i_atime, i_ctime, i_mtime; the nanoseconds come from the
    /// extra fields of 256-byte inodes (0 in 128-byte ones).
    atime: (u64, u32),
    ctime: (u64, u32),
    mtime: (u64, u32),
}

/// One on-disk timestamp: the 32-bit field is signed, and bits 0-1 of the extra word extend it
/// to 34 bits; the other 30 bits of the extra word are nanoseconds.
fn decode_time(lo: u32, extra: u32) -> (u64, u32) {
    let secs = lo as i32 as i64 + (((extra & 3) as i64) << 32);
    (secs.max(0) as u64, extra >> 2)
}

/// A mounted ext2 volume: geometry plus a small block cache.
pub struct Ext2 {
    disk: Arc<dyn BlockDevice>,
    block_size: u32,
    blocks_count: u32,
    inodes_count: u32,
    inodes_per_group: u32,
    inode_size: u32,
    /// First block of each group's inode table; 0 = descriptor was invalid.
    inode_tables: Vec<u32>,
    cache: Spinlock<Cache>,
    indirect_cache: Spinlock<IndirectCache>,
}

/// What [`mount_with_info`] found.
pub struct MountInfo {
    /// ramfs nodes created.
    pub entries: usize,
    /// Directory entries not represented in the ramfs (unsupported type,
    /// damaged, or shadowed by an existing entry).
    pub skipped: usize,
    pub block_size: u32,
    label: [u8; 16],
}

impl MountInfo {
    /// The volume label (printable ASCII; empty if unset).
    pub fn label(&self) -> &str {
        let len = self.label.iter().position(|&b| b == 0).unwrap_or(self.label.len());
        core::str::from_utf8(&self.label[..len]).unwrap_or("")
    }
}

impl Ext2 {
    /// Read and validate the superblock and the group descriptors.
    ///
    /// `ENODEV`: no ext2 superblock at all.  `EINVAL`: an ext2/3/4 superblock
    /// that is damaged or uses features this reader does not implement (the
    /// reason is logged).
    fn open(disk: &Arc<dyn BlockDevice>) -> Result<(Ext2, [u8; 16]), Errno> {
        let disk_bytes = disk.capacity_sectors().saturating_mul(SECTOR_SIZE as u64);
        if disk_bytes < SUPERBLOCK_OFFSET + SUPERBLOCK_LEN as u64 {
            return Err(ENODEV);
        }
        let mut sb = [0u8; SUPERBLOCK_LEN];
        disk.read(SUPERBLOCK_OFFSET, &mut sb)?;
        if le16(&sb, 56) != MAGIC {
            return Err(ENODEV);
        }
        let reject = |why: fmt::Arguments| {
            println!("ext2: cannot mount: {}", why);
            Err(EINVAL)
        };

        let inodes_count = le32(&sb, 0);
        let blocks_count = le32(&sb, 4);
        let first_data_block = le32(&sb, 20);
        let log_block_size = le32(&sb, 24);
        let blocks_per_group = le32(&sb, 32);
        let inodes_per_group = le32(&sb, 40);
        let revision = le32(&sb, 76);
        let incompat = le32(&sb, 96);
        let ro_compat = le32(&sb, 100);

        if log_block_size > 2 {
            return reject(format_args!("unsupported block size (s_log_block_size = {})", log_block_size));
        }
        let block_size = 1024u32 << log_block_size;
        // Revision 0 has fixed 128-byte inodes and no feature flags.
        let (inode_size, incompat, ro_compat) = match revision {
            0 => (128, 0, 0),
            1 => (le16(&sb, 88) as u32, incompat, ro_compat),
            _ => return reject(format_args!("unknown revision {}", revision)),
        };
        if incompat & !INCOMPAT_FILETYPE != 0 {
            return reject(format_args!(
                "unsupported INCOMPAT features {:#x} (ext3 needing journal recovery, or ext4?)",
                incompat & !INCOMPAT_FILETYPE
            ));
        }
        if ro_compat & !RO_COMPAT_KNOWN != 0 {
            println!("ext2: unknown RO_COMPAT features {:#x}, mounting anyway (read-only)", ro_compat & !RO_COMPAT_KNOWN);
        }
        if !inode_size.is_power_of_two() || inode_size < 128 || inode_size > block_size {
            return reject(format_args!("bad inode size {}", inode_size));
        }
        if blocks_count == 0 || blocks_count as u64 > disk_bytes / block_size as u64 {
            return reject(format_args!(
                "{} blocks of {} bytes do not fit on a disk of {} bytes",
                blocks_count, block_size, disk_bytes
            ));
        }
        // A block bitmap is one block, which bounds the group size.
        let per_group_max = block_size * 8;
        if blocks_per_group == 0 || blocks_per_group > per_group_max {
            return reject(format_args!("bad blocks per group {}", blocks_per_group));
        }
        if inodes_per_group == 0 || inodes_per_group > per_group_max {
            return reject(format_args!("bad inodes per group {}", inodes_per_group));
        }
        if first_data_block >= blocks_count {
            return reject(format_args!("first data block {} is past the end", first_data_block));
        }
        let groups = ((blocks_count - first_data_block) as u64).div_ceil(blocks_per_group as u64);
        if groups > MAX_GROUPS {
            return reject(format_args!("too many block groups ({})", groups));
        }
        if inodes_count == 0 || inodes_count as u64 > groups * inodes_per_group as u64 {
            return reject(format_args!("inode count {} does not match {} groups", inodes_count, groups));
        }

        // The group descriptor table starts in the block after the superblock.
        let table_bytes = groups as usize * GROUP_DESC_LEN;
        let table_offset = (first_data_block as u64 + 1) * block_size as u64;
        if table_offset + table_bytes as u64 > blocks_count as u64 * block_size as u64 {
            return reject(format_args!("group descriptors lie past the end"));
        }
        let mut table = zeroed(table_bytes)?;
        disk.read(table_offset, &mut table)?;
        let table_blocks = (inodes_per_group as u64 * inode_size as u64).div_ceil(block_size as u64);
        let mut inode_tables = Vec::new();
        inode_tables.try_reserve_exact(groups as usize).map_err(|_| ENOMEM)?;
        let mut bad_groups = 0;
        for desc in table.chunks_exact(GROUP_DESC_LEN) {
            let start = le32(desc, 8);
            // A table outside the volume would make every inode read of the
            // group fail later; note it once here instead.
            let ok = start > first_data_block && start as u64 + table_blocks <= blocks_count as u64;
            if !ok {
                bad_groups += 1;
            }
            inode_tables.push(if ok { start } else { 0 });
        }
        if bad_groups > 0 {
            println!("ext2: {} of {} block groups have an invalid inode table; their files are skipped", bad_groups, groups);
        }

        // Keep the label printable: it ends up on the console.
        let mut label = [0u8; 16];
        for (dst, &src) in label.iter_mut().zip(&sb[120..136]) {
            if src == 0 {
                break;
            }
            *dst = if src.is_ascii_graphic() || src == b' ' { src } else { b'?' };
        }

        let fs = Ext2 {
            disk: disk.clone(),
            block_size,
            blocks_count,
            inodes_count,
            inodes_per_group,
            inode_size,
            inode_tables,
            cache: Spinlock::new(Cache { chunks: Vec::new(), clock: 0 }),
            indirect_cache: Spinlock::new(IndirectCache { entries: Vec::new(), clock: 0 }),
        };
        Ok((fs, label))
    }

    /// Run `f` on the contents of file system block `block`.
    ///
    /// `f` runs with the cache locked and must not call back into the file
    /// system.  `EIO` if the block number is outside the volume.
    fn with_block<R>(&self, block: u32, f: impl FnOnce(&[u8]) -> R) -> Result<R, Errno> {
        if block >= self.blocks_count {
            return Err(EIO);
        }
        let bs = self.block_size as u64;
        let offset = block as u64 * bs;
        let index = offset / CHUNK;
        // Block sizes divide the chunk size, so a block never straddles chunks.
        let within = (offset % CHUNK) as usize;

        let mut cache = self.cache.lock();
        cache.clock += 1;
        let clock = cache.clock;
        let slot = match cache.chunks.iter().position(|c| c.index == index) {
            Some(slot) => slot,
            None => {
                // The last chunk of the volume may be short.  `open` checked
                // that all blocks lie on the disk, so `len` covers `block`.
                let start = index * CHUNK;
                let volume = self.blocks_count as u64 * bs;
                let len = (volume - start).min(CHUNK) as usize;
                // Reuse the least recently used buffer once the cache is full.
                let mut data = if cache.chunks.len() >= CACHE_CHUNKS {
                    let lru = (0..cache.chunks.len()).min_by_key(|&i| cache.chunks[i].stamp).unwrap_or(0);
                    cache.chunks.swap_remove(lru).data
                } else {
                    Vec::new()
                };
                data.clear();
                data.try_reserve_exact(len).map_err(|_| ENOMEM)?;
                data.resize(len, 0);
                self.disk.read(start, &mut data)?;
                cache.chunks.try_reserve(1).map_err(|_| ENOMEM)?;
                cache.chunks.push(Chunk { index, stamp: clock, data });
                cache.chunks.len() - 1
            }
        };
        let chunk = &mut cache.chunks[slot];
        chunk.stamp = clock;
        let data = chunk.data.get(within..within + bs as usize).ok_or(EIO)?;
        Ok(f(data))
    }

    /// Free the cache memory (it refills on demand).
    fn drop_cache(&self) {
        self.cache.lock().chunks = Vec::new();
        self.indirect_cache.lock().entries = Vec::new();
    }

    fn read_inode(&self, ino: u32) -> Result<RawInode, Errno> {
        if ino == 0 || ino > self.inodes_count {
            return Err(EIO);
        }
        let group = ((ino - 1) / self.inodes_per_group) as usize;
        let index = (ino - 1) % self.inodes_per_group;
        let table = *self.inode_tables.get(group).ok_or(EIO)?;
        if table == 0 {
            return Err(EIO);
        }
        let byte = index as u64 * self.inode_size as u64;
        let block = (table as u64 + byte / self.block_size as u64).try_into().map_err(|_| EIO)?;
        // The inode size is a power of two no larger than a block, so an
        // inode never straddles blocks and `within + 128` is in range.
        let within = (byte % self.block_size as u64) as usize;
        self.with_block(block, |data| {
            let raw = &data[within..within + 128];
            // i_extra_isize at 0x80 says how much of the extra area (ctime/mtime/atime
            // extras at 0x84/0x88/0x8c) the inode really has.
            let extra = if self.inode_size >= 160 && within + 160 <= data.len() { le16(&data[within..], 0x80) as usize } else { 0 };
            let time = |lo_off: usize, extra_off: usize| {
                let hi = if extra >= extra_off - 0x80 + 4 { le32(&data[within..], extra_off) } else { 0 };
                decode_time(le32(raw, lo_off), hi)
            };
            let mode = le16(raw, 0);
            let mut block = [0u32; 15];
            for (i, b) in block.iter_mut().enumerate() {
                *b = le32(raw, 40 + i * 4);
            }
            // The upper half of the size exists for regular files only (the
            // field is the directory ACL otherwise).
            let high = if mode & S_IFMT == S_IFREG { le32(raw, 108) as u64 } else { 0 };
            RawInode {
                mode,
                size: high << 32 | le32(raw, 4) as u64,
                links: le16(raw, 26),
                sectors: le32(raw, 28),
                flags: le32(raw, 32),
                block,
                file_acl: le32(raw, 104),
                atime: time(8, 0x8c),
                ctime: time(12, 0x84),
                mtime: time(16, 0x88),
            }
        })
    }

    /// Entry `index` of the indirect block `block`; 0 (a hole) if `block` is 0.
    fn indirect(&self, block: u32, index: u64) -> Result<u32, Errno> {
        if block == 0 {
            return Ok(0);
        }
        if block >= self.blocks_count {
            return Err(EIO);
        }
        // `index` is below block_size / 4 by construction in `map_block`.
        let at = index as usize * 4;
        let mut cache = self.indirect_cache.lock();
        cache.clock += 1;
        let clock = cache.clock;
        if let Some(entry) = cache.entries.iter_mut().find(|e| e.0 == block) {
            entry.1 = clock;
            return Ok(le32(&entry.2, at));
        }
        let mut data = Vec::new();
        data.try_reserve_exact(self.block_size as usize).map_err(|_| ENOMEM)?;
        data.resize(self.block_size as usize, 0);
        self.disk.read(block as u64 * self.block_size as u64, &mut data)?;
        let value = le32(&data, at);
        if cache.entries.len() >= INDIRECT_CACHE_BLOCKS {
            let lru = (0..cache.entries.len()).min_by_key(|&i| cache.entries[i].1).unwrap_or(0);
            cache.entries.swap_remove(lru);
        }
        cache.entries.try_reserve(1).map_err(|_| ENOMEM)?;
        cache.entries.push((block, clock, data));
        Ok(value)
    }

    /// Translate block `n` of a file to a volume block.  0 means a hole
    /// (reads as zeros).  `EIO` if the mapping points outside the volume.
    fn map_block(&self, blocks: &[u32; 15], n: u64) -> Result<u32, Errno> {
        let per = self.block_size as u64 / 4; // pointers per indirect block
        let block = if n < 12 {
            blocks[n as usize]
        } else if n - 12 < per {
            self.indirect(blocks[12], n - 12)?
        } else if n - 12 - per < per * per {
            let n = n - 12 - per;
            self.indirect(self.indirect(blocks[13], n / per)?, n % per)?
        } else if n - 12 - per - per * per < per * per * per {
            let n = n - 12 - per - per * per;
            let level1 = self.indirect(blocks[14], n / (per * per))?;
            let level2 = self.indirect(level1, n / per % per)?;
            self.indirect(level2, n % per)?
        } else {
            return Err(EFBIG);
        };
        if block >= self.blocks_count {
            return Err(EIO);
        }
        Ok(block)
    }

    /// Read `out.len()` bytes of a file starting at byte `start`, which must
    /// be a multiple of the block size.  The caller keeps the range inside
    /// the file.  `out` must be zero-filled: holes are simply left alone.
    fn read_data(&self, blocks: &[u32; 15], start: u64, out: &mut [u8]) -> Result<(), Errno> {
        let bs = self.block_size as usize;
        debug_assert!(start % bs as u64 == 0);
        for (i, part) in out.chunks_mut(bs).enumerate() {
            let block = self.map_block(blocks, start / bs as u64 + i as u64)?;
            if block != 0 {
                self.with_block(block, |data| part.copy_from_slice(&data[..part.len()]))?;
            }
        }
        Ok(())
    }
}

/// The contents of one regular file, fetched page by page on demand.
struct Ext2File {
    fs: Arc<Ext2>,
    /// The inode's block map (`i_block`), captured at mount time.
    blocks: [u32; 15],
    size: u64,
}

impl PageSource for Ext2File {
    fn read_page(&self, index: u64, buf: &mut [u8]) -> Result<(), Errno> {
        let start = index.checked_mul(buf.len() as u64).ok_or(EFBIG)?;
        if start >= self.size {
            return Ok(());
        }
        // Small files sit next to each other on disk (directory order), so
        // reading a whole 64 KiB chunk around one brings in the neighbours
        // that are about to be asked for.  Big files are different: random
        // access to them would waste most of every chunk, so they are read
        // exactly (see `read_pages`).
        if self.size > CHUNK {
            return self.read_pages(index, &mut [buf]);
        }
        // Stop at the end of the file: whatever the disk holds in the rest of
        // the last block is not file content.
        let valid = (self.size - start).min(buf.len() as u64) as usize;
        // A page starts on a block boundary because block sizes divide 4096.
        self.fs.read_data(&self.blocks, start, &mut buf[..valid])
    }

    fn prefetchable(&self) -> bool {
        self.size > CHUNK
    }

    /// Big files: the runs of adjacent disk blocks are read straight into the (not cleared) pages.
    fn read_pages_direct(&self, index: u64, buf: &mut [u8]) -> Option<Result<(), Errno>> {
        if self.size <= CHUNK || buf.is_empty() || buf.len() % self.fs.block_size as usize != 0 {
            return None;
        }
        Some((|| {
            let start = index.checked_mul(4096).ok_or(EFBIG)?;
            if start >= self.size {
                buf.fill(0);
                return Ok(());
            }
            let bs = self.fs.block_size as u64;
            let want = (self.size - start).min(buf.len() as u64);
            let first_block = start / bs;
            let nblocks = want.div_ceil(bs);
            let mut disk_blocks: Vec<u32> = Vec::new();
            disk_blocks.try_reserve_exact(nblocks as usize).map_err(|_| ENOMEM)?;
            for i in 0..nblocks {
                let block = self.fs.map_block(&self.blocks, first_block + i)?;
                if block != 0 && block >= self.fs.blocks_count {
                    return Err(EIO);
                }
                disk_blocks.push(block);
            }
            let mut i = 0usize;
            while i < disk_blocks.len() {
                let at = i * bs as usize;
                if disk_blocks[i] == 0 {
                    buf[at..at + bs as usize].fill(0); // a hole
                    i += 1;
                    continue;
                }
                let mut run = 1usize;
                while i + run < disk_blocks.len() && disk_blocks[i + run] == disk_blocks[i] + run as u32 {
                    run += 1;
                }
                self.fs.disk.read(disk_blocks[i] as u64 * bs, &mut buf[at..at + run * bs as usize])?;
                i += run;
            }
            buf[want as usize..].fill(0); // past the end of the file
            Ok(())
        })())
    }

    /// Read consecutive pages with as few disk requests as possible: blocks
    /// that are adjacent on disk are fetched together.
    fn read_pages(&self, index: u64, pages: &mut [&mut [u8]]) -> Result<(), Errno> {
        // Small files: through the chunk cache (see `read_page`).
        if self.size <= CHUNK {
            for (i, page) in pages.iter_mut().enumerate() {
                self.read_page(index + i as u64, page)?;
            }
            return Ok(());
        }
        let Some(page_len) = pages.first().map(|p| p.len() as u64) else { return Ok(()) };
        let start = index.checked_mul(page_len).ok_or(EFBIG)?;
        if start >= self.size {
            return Ok(());
        }
        let bs = self.fs.block_size as u64;
        // Bytes of file content in this range, and the blocks that hold them.
        let want = (self.size - start).min(page_len * pages.len() as u64);
        let first_block = start / bs;
        let nblocks = want.div_ceil(bs);
        let mut disk_blocks: Vec<u32> = Vec::new();
        disk_blocks.try_reserve_exact(nblocks as usize).map_err(|_| ENOMEM)?;
        for i in 0..nblocks {
            let block = self.fs.map_block(&self.blocks, first_block + i)?;
            if block != 0 && block >= self.fs.blocks_count {
                return Err(EIO);
            }
            disk_blocks.push(block);
        }
        // Group runs of consecutive disk blocks (holes, block 0, stay zero).
        let mut tmp: Vec<u8> = Vec::new();
        let mut i = 0usize;
        while i < disk_blocks.len() {
            if disk_blocks[i] == 0 {
                i += 1;
                continue;
            }
            let mut run = 1usize;
            while i + run < disk_blocks.len() && disk_blocks[i + run] == disk_blocks[i] + run as u32 {
                run += 1;
            }
            tmp.clear();
            tmp.try_reserve_exact(run * bs as usize).map_err(|_| ENOMEM)?;
            tmp.resize(run * bs as usize, 0);
            self.fs.disk.read(disk_blocks[i] as u64 * bs, &mut tmp)?;
            // Scatter the run into the pages, never past the end of the file.
            for (j, data) in tmp.chunks(bs as usize).enumerate() {
                let offset = (i + j) as u64 * bs; // within the requested range
                let in_file = want.saturating_sub(offset).min(bs) as usize;
                let page = &mut pages[(offset / page_len) as usize];
                let within = (offset % page_len) as usize;
                page[within..within + in_file].copy_from_slice(&data[..in_file]);
            }
            i += run;
        }
        Ok(())
    }
}

/// State of one mount-time walk.
struct Walker {
    fs: Arc<Ext2>,
    /// Directories already visited: each on-disk directory is entered once,
    /// which is what makes loops and hard-linked directories harmless.
    seen_dirs: BTreeSet<u32>,
    /// Non-directory inodes with more than one link, for sharing.
    links: BTreeMap<u32, Arc<Inode>>,
    created: usize,
    skipped: usize,
    visits: usize,
    warnings: u32,
}

impl Walker {
    fn warn(&mut self, what: fmt::Arguments) {
        self.warnings += 1;
        if self.warnings <= MAX_WARNINGS {
            println!("ext2: {}", what);
        } else if self.warnings == MAX_WARNINGS + 1 {
            println!("ext2: further messages suppressed");
        }
    }

    /// Target of the symlink inode `raw`.
    fn read_symlink(&self, raw: &RawInode) -> Result<String, Errno> {
        if raw.size == 0 || raw.size > MAX_SYMLINK_LEN {
            return Err(EINVAL);
        }
        let len = raw.size as usize;
        // A "fast" symlink stores the target in the block-pointer area and
        // owns no data blocks (an extended-attribute block does not count).
        let xattr_sectors = if raw.file_acl != 0 { self.fs.block_size / SECTOR_SIZE as u32 } else { 0 };
        let bytes = if raw.sectors == xattr_sectors {
            let mut inline = [0u8; 60];
            for (chunk, word) in inline.chunks_exact_mut(4).zip(raw.block.iter()) {
                chunk.copy_from_slice(&word.to_le_bytes());
            }
            inline.get(..len).ok_or(EINVAL)?.to_vec()
        } else {
            let mut data = zeroed(len)?;
            self.fs.read_data(&raw.block, 0, &mut data)?;
            data
        };
        if bytes.contains(&0) {
            return Err(EINVAL);
        }
        String::from_utf8(bytes).map_err(|_| EINVAL)
    }

    /// Create the ramfs node for one directory entry.  Returns the directory
    /// to descend into, if the entry is a directory that should be walked.
    fn add_entry(&mut self, parent: &Arc<Inode>, name: &str, ino: u32, depth: u32) -> Option<(u32, RawInode, Arc<Inode>)> {
        let raw = match self.fs.read_inode(ino) {
            Ok(raw) => raw,
            Err(_) => {
                self.warn(format_args!("\"{}\": cannot read inode {}, skipped", name, ino));
                self.skipped += 1;
                return None;
            }
        };
        let perm = (raw.mode & 0o7777) as u32;
        let existing = ramfs::child(parent, name);
        let mut created_dir = false;

        if raw.mode & S_IFMT == S_IFDIR {
            if !self.seen_dirs.insert(ino) {
                self.warn(format_args!("\"{}\": directory inode {} is linked more than once (loop?), skipped", name, ino));
                self.skipped += 1;
                return None;
            }
            if depth >= MAX_DEPTH {
                self.warn(format_args!("\"{}\": directories nested deeper than {}, skipped", name, MAX_DEPTH));
                self.skipped += 1;
                return None;
            }
            let dir = match existing {
                // Merge into a directory that is already there.
                Some(dir) if dir.is_dir() => dir,
                Some(_) => {
                    self.warn(format_args!("\"{}\": a non-directory of that name exists, directory on disk skipped", name));
                    self.skipped += 1;
                    return None;
                }
                None => match ramfs::create(parent, name, ramfs::new_dir(), perm) {
                    Ok(dir) => {
                        self.created += 1;
                        created_dir = true;
                        dir
                    }
                    Err(_) => {
                        self.skipped += 1;
                        return None;
                    }
                },
            };
            if created_dir {
                dir.set_times(raw.atime, raw.ctime, raw.mtime);
            }
            return Some((ino, raw, dir));
        }

        if existing.is_some() {
            self.warn(format_args!("\"{}\": already exists, entry on disk skipped", name));
            self.skipped += 1;
            return None;
        }
        // A second name for an inode we already created: share it.
        if let Some(inode) = self.links.get(&ino) {
            match ramfs::link(parent, name, inode.clone()) {
                Ok(()) => self.created += 1,
                Err(_) => self.skipped += 1,
            }
            return None;
        }
        let kind = match raw.mode & S_IFMT {
            S_IFREG => {
                if raw.flags & (FLAG_EXTENTS | FLAG_INLINE_DATA) != 0 {
                    self.warn(format_args!("\"{}\": extent-mapped or inline file (ext4), skipped", name));
                    self.skipped += 1;
                    return None;
                }
                if raw.size > ramfs::MAX_FILE_SIZE as u64 {
                    self.warn(format_args!("\"{}\": {} bytes is larger than the kernel supports, skipped", name, raw.size));
                    self.skipped += 1;
                    return None;
                }
                let source = Arc::new(Ext2File { fs: self.fs.clone(), blocks: raw.block, size: raw.size });
                Kind::File(Spinlock::new(FileData::from_source(raw.size, source)))
            }
            S_IFLNK => match self.read_symlink(&raw) {
                Ok(target) => Kind::Symlink(target),
                Err(_) => {
                    self.warn(format_args!("\"{}\": unreadable symlink (inode {}), skipped", name, ino));
                    self.skipped += 1;
                    return None;
                }
            },
            // Device nodes, fifos and sockets: the kernel creates the device
            // nodes it supports itself.
            _ => {
                self.skipped += 1;
                return None;
            }
        };
        // Like the initramfs unpacker: symlink permissions are always 0777.
        let perm = if matches!(kind, Kind::Symlink(_)) { 0o777 } else { perm };
        match ramfs::create(parent, name, kind, perm) {
            Ok(inode) => {
                self.created += 1;
                // The inode is born "now"; what stat reports must be what the disk says.
                inode.set_times(raw.atime, raw.ctime, raw.mtime);
                if raw.links > 1 {
                    self.links.insert(ino, inode);
                }
            }
            Err(_) => self.skipped += 1,
        }
        None
    }

    /// Walk the directory tree below on-disk directory `root` into `target`.
    fn walk(&mut self, root: RawInode, target: Arc<Inode>) {
        let bs = self.fs.block_size as usize;
        let Ok(mut block) = zeroed(bs) else { return };
        target.set_times(root.atime, root.ctime, root.mtime);
        // An explicit stack instead of recursion: kernel stacks are small.
        let mut todo: Vec<(u32, RawInode, Arc<Inode>, u32)> = Vec::new();
        todo.push((ROOT_INO, root, target, 0));
        self.seen_dirs.insert(ROOT_INO);

        while let Some((dir_ino, dir, node, depth)) = todo.pop() {
            if dir.size > MAX_DIR_BYTES {
                self.warn(format_args!("directory inode {}: {} bytes, only the first {} are read", dir_ino, dir.size, MAX_DIR_BYTES));
            }
            let nblocks = dir.size.min(MAX_DIR_BYTES) / bs as u64;
            for n in 0..nblocks {
                // Copy the block out of the cache: handling its entries reads inodes.
                let loaded = self.fs.map_block(&dir.block, n).and_then(|b| {
                    if b == 0 {
                        return Ok(false); // a hole in a directory: nothing to list
                    }
                    self.fs.with_block(b, |data| block.copy_from_slice(data)).map(|_| true)
                });
                match loaded {
                    Ok(true) => {}
                    Ok(false) => continue,
                    Err(_) => {
                        self.warn(format_args!("directory inode {}: cannot read block {}, entries lost", dir_ino, n));
                        continue;
                    }
                }
                let mut offset = 0usize;
                // Every entry is at least 8 bytes, so this loop is bounded.
                while offset + 8 <= bs {
                    let ino = le32(&block, offset);
                    let rec_len = le16(&block, offset + 4) as usize;
                    let name_len = block[offset + 6] as usize;
                    // rec_len chains the entries; a bad one makes the rest of
                    // the block unreachable.
                    if rec_len < 8 || rec_len % 4 != 0 || offset + rec_len > bs || 8 + name_len > rec_len {
                        self.warn(format_args!(
                            "directory inode {}: corrupt entry at block {} offset {} (rec_len {}), rest of block skipped",
                            dir_ino, n, offset, rec_len
                        ));
                        break;
                    }
                    let name = &block[offset + 8..offset + 8 + name_len];
                    offset += rec_len;
                    if ino == 0 || name == b"." || name == b".." {
                        continue; // unused slot, or the directory's own links
                    }
                    let name = match core::str::from_utf8(name) {
                        Ok(s) if !s.is_empty() && !s.contains(['/', '\0']) => s,
                        _ => {
                            self.warn(format_args!("directory inode {}: unusable file name, entry skipped", dir_ino));
                            self.skipped += 1;
                            continue;
                        }
                    };
                    self.visits += 1;
                    if self.created >= MAX_ENTRIES || self.visits > MAX_VISITS {
                        let (created, visits) = (self.created, self.visits);
                        self.warn(format_args!(
                            "too many directory entries ({} created, {} examined); the rest of the volume is not visible",
                            created, visits
                        ));
                        return;
                    }
                    if let Some((ino, raw, child)) = self.add_entry(&node, name, ino, depth + 1)
                        && todo.try_reserve(1).is_ok()
                    {
                        todo.push((ino, raw, child, depth + 1));
                    }
                }
            }
        }
    }
}

/// The ramfs directory `path` (absolute, from the root), created if missing.
fn target_dir(path: &str) -> Result<Arc<Inode>, Errno> {
    let mut dir = ramfs::root();
    for part in path.split('/').filter(|p| !p.is_empty() && *p != ".") {
        if part == ".." {
            return Err(EINVAL);
        }
        dir = match ramfs::child(&dir, part) {
            Some(existing) if existing.is_dir() => existing,
            Some(_) => return Err(ENOTDIR),
            None => ramfs::create(&dir, part, ramfs::new_dir(), 0o755)?,
        };
    }
    Ok(dir)
}

/// Mount the ext2 volume on `disk` at ramfs directory `at` (created if
/// needed) and return details about it.
///
/// The on-disk tree is merged into what is already there: existing
/// directories are descended into, and where a non-directory of the same name
/// exists it wins and the disk's entry is skipped.
///
/// Errors: `ENODEV` if the disk has no ext2 superblock, `EINVAL` if it has
/// one that is damaged or needs unsupported features, `EIO` for read errors
/// on the essential structures.  Damage further down only loses the affected
/// entries.
pub fn mount_with_info(disk: &Arc<dyn BlockDevice>, at: &str) -> Result<MountInfo, Errno> {
    let (fs, label) = Ext2::open(disk)?;
    let block_size = fs.block_size;
    let fs = Arc::new(fs);
    let root = fs.read_inode(ROOT_INO)?;
    if root.mode & S_IFMT != S_IFDIR {
        println!("ext2: cannot mount: the root inode is not a directory");
        return Err(EINVAL);
    }
    let target = target_dir(at)?;
    let mut walker =
        Walker { fs, seen_dirs: BTreeSet::new(), links: BTreeMap::new(), created: 0, skipped: 0, visits: 0, warnings: 0 };
    walker.walk(root, target);
    // The metadata just read is not needed again; file reads refill the cache.
    walker.fs.drop_cache();
    Ok(MountInfo { entries: walker.created, skipped: walker.skipped, block_size, label })
}

/// Mount the ext2 volume on `disk` at `at`; returns the number of ramfs
/// entries created.  See [`mount_with_info`].
#[allow(dead_code)]
pub fn mount(disk: &Arc<dyn BlockDevice>, at: &str) -> Result<usize, Errno> {
    mount_with_info(disk, at).map(|info| info.entries)
}
