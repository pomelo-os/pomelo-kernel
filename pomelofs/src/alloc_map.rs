// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Persistent block reference counts and the allocator built on them.
//!
//! Every block has a 16-bit reference count (snapshots and reflinks share
//! blocks).  The table lives in two on-disk copies; a commit writes the changed
//! chunks into the copy that is *not* current and the superblock then flips to
//! it, so the table changes atomically together with the trees.  It is
//! independent of encryption keys: the allocator never has to read an
//! encrypted tree, so a volume mounts with all of its subvolumes locked.
//!
//! A block whose count drops to zero is *held* until the commit that stops
//! referencing it has completed (the previous superblock still points at it).

use crate::crypto::crc32c;
use crate::disk::{BS, BlockIo};
use crate::error::{Error, Result};
use alloc::collections::BTreeSet;
use alloc::vec::Vec;

/// Reference counts per chunk (one block, with a 16-byte trailer).
pub const PER_CHUNK: usize = 2040;
const STICKY: u16 = u16::MAX;

pub struct AllocMap {
    pub nblocks: u64,
    pub chunks: u32,
    pub first_data: u64,
    rc: Vec<u16>,
    held: Vec<u64>,
    held_list: Vec<u64>,
    dirty: BTreeSet<u32>,
    /// Chunks the non-current copy lacks (changed in the previous commit).
    stale: BTreeSet<u32>,
    /// After mount the stale set is unknown: the first commit rewrites every chunk.
    full_sync: bool,
    pub active: u8,
    hint: u64,
    pub free: u64,
    /// Chunk most recently marked dirty (most changes hit the same chunk in a row).
    last_touched: u32,
}

pub fn chunks_for(nblocks: u64) -> u32 {
    nblocks.div_ceil(PER_CHUNK as u64) as u32
}

pub const REGION_START: u64 = 2;

impl AllocMap {
    /// Minimum size of a file system.
    pub fn min_blocks() -> u64 {
        64
    }

    pub fn format(nblocks: u64) -> AllocMap {
        let chunks = chunks_for(nblocks);
        let first_data = REGION_START + 2 * chunks as u64;
        let mut rc = alloc::vec![0u16; nblocks as usize];
        for b in rc.iter_mut().take(first_data as usize) {
            *b = 1;
        }
        AllocMap {
            nblocks,
            chunks,
            first_data,
            rc,
            held: alloc::vec![0; (nblocks as usize).div_ceil(64)],
            held_list: Vec::new(),
            dirty: (0..chunks).collect(),
            stale: BTreeSet::new(),
            full_sync: true,
            active: 0,
            hint: first_data,
            free: nblocks - first_data,
            last_touched: u32::MAX,
        }
    }

    pub fn load<D: BlockIo>(io: &mut D, nblocks: u64, active: u8) -> Result<AllocMap> {
        let mut m = AllocMap::format(nblocks);
        let start = REGION_START + active as u64 * m.chunks as u64;
        let mut raw = alloc::vec![0u8; m.chunks as usize * BS];
        io.read(start, &mut raw)?;
        for (i, block) in raw.chunks(BS).enumerate() {
            let (crc, index) = (
                u32::from_le_bytes(block[4080..4084].try_into().unwrap()),
                u32::from_le_bytes(block[4084..4088].try_into().unwrap()),
            );
            if crc != crc32c::checksum(&block[..4080]) || index as usize != i {
                return Err(Error::Corrupt);
            }
            for j in 0..PER_CHUNK {
                let b = i * PER_CHUNK + j;
                if b < m.rc.len() {
                    m.rc[b] = u16::from_le_bytes(block[j * 2..j * 2 + 2].try_into().unwrap());
                }
            }
        }
        m.active = active;
        m.dirty.clear();
        m.last_touched = u32::MAX;
        m.full_sync = true;
        m.free = (m.first_data..nblocks).filter(|&b| m.rc[b as usize] == 0).count() as u64;
        m.hint = m.first_data;
        Ok(m)
    }

    pub fn count(&self, block: u64) -> u16 {
        self.rc.get(block as usize).copied().unwrap_or(0)
    }

    fn touch(&mut self, block: u64) {
        let chunk = (block / PER_CHUNK as u64) as u32;
        if chunk != self.last_touched {
            self.dirty.insert(chunk);
            self.last_touched = chunk;
        }
    }

    fn is_held(&self, b: u64) -> bool {
        self.held[(b / 64) as usize] >> (b % 64) & 1 != 0
    }

    /// Allocate `n` contiguous blocks (count 1).
    pub fn alloc(&mut self, n: u64) -> Result<u64> {
        if n == 0 || n > self.nblocks {
            return Err(Error::Invalid);
        }
        let mut run = 0u64;
        let mut b = self.hint.max(self.first_data);
        let mut scanned = 0u64;
        let span = self.nblocks - self.first_data;
        while scanned < span + n {
            if b >= self.nblocks {
                b = self.first_data;
                run = 0;
            }
            if self.rc[b as usize] == 0 && !self.is_held(b) {
                run += 1;
                if run == n {
                    let start = b + 1 - n;
                    for x in start..=b {
                        self.rc[x as usize] = 1;
                        self.touch(x);
                    }
                    self.free -= n;
                    self.hint = b + 1;
                    return Ok(start);
                }
            } else {
                run = 0;
            }
            b += 1;
            scanned += 1;
        }
        Err(Error::NoSpace)
    }

    pub fn inc(&mut self, block: u64) -> Result<()> {
        let c = self.rc.get_mut(block as usize).ok_or(Error::Corrupt)?;
        if *c == 0 {
            return Err(Error::Corrupt);
        }
        if *c != STICKY {
            *c += 1;
        }
        self.touch(block);
        Ok(())
    }

    /// Another reference to each of `n` consecutive blocks.
    pub fn inc_range(&mut self, start: u64, n: u64) -> Result<()> {
        let end = start.checked_add(n).filter(|&e| e <= self.nblocks).ok_or(Error::Corrupt)?;
        for c in &mut self.rc[start as usize..end as usize] {
            if *c == 0 {
                return Err(Error::Corrupt);
            }
            if *c != STICKY {
                *c += 1;
            }
        }
        if n > 0 {
            for chunk in (start / PER_CHUNK as u64)..=((end - 1) / PER_CHUNK as u64) {
                self.dirty.insert(chunk as u32);
            }
        }
        Ok(())
    }

    /// Drop one reference; true if the block is now free (held until commit).
    pub fn dec(&mut self, block: u64) -> Result<bool> {
        if block < self.first_data {
            return Err(Error::Corrupt);
        }
        let c = self.rc.get_mut(block as usize).ok_or(Error::Corrupt)?;
        if *c == 0 {
            return Err(Error::Corrupt);
        }
        if *c == STICKY {
            return Ok(false);
        }
        *c -= 1;
        let zero = *c == 0;
        self.touch(block);
        if zero {
            self.held[(block / 64) as usize] |= 1 << (block % 64);
            self.held_list.push(block);
            self.free += 1;
        }
        Ok(zero)
    }

    /// Free a block allocated and dropped within one transaction without ever
    /// being referenced by a committed tree: reusable at once.
    pub fn dec_fresh(&mut self, block: u64) -> Result<()> {
        let c = self.rc.get_mut(block as usize).ok_or(Error::Corrupt)?;
        if *c != 1 {
            return Err(Error::Corrupt);
        }
        *c = 0;
        self.free += 1;
        self.touch(block);
        Ok(())
    }

    pub fn free_blocks(&self) -> u64 {
        self.free
    }

    /// Held blocks that a commit would release.
    pub fn held_count(&self) -> usize {
        self.held_list.len()
    }

    /// Write the changed chunks into the non-current copy.  Does not flush and
    /// does not switch copies: call [`finish_commit`](Self::finish_commit)
    /// after the superblock has been written.
    pub fn write_inactive<D: BlockIo>(&self, io: &mut D, generation: u64) -> Result<()> {
        let target = REGION_START + (1 - self.active) as u64 * self.chunks as u64;
        let all: Vec<u32>;
        let list: &mut dyn Iterator<Item = u32> = if self.full_sync {
            all = (0..self.chunks).collect();
            &mut all.iter().copied()
        } else {
            all = self.dirty.union(&self.stale).copied().collect();
            &mut all.iter().copied()
        };
        // Neighbouring chunks go out as one request.
        let ids: Vec<u32> = list.collect();
        let mut i = 0;
        while i < ids.len() {
            let mut j = i + 1;
            while j < ids.len() && ids[j] == ids[j - 1] + 1 && j - i < 256 {
                j += 1;
            }
            let mut out = alloc::vec![0u8; (j - i) * BS];
            for (n, &c) in ids[i..j].iter().enumerate() {
                let block = &mut out[n * BS..(n + 1) * BS];
                for k in 0..PER_CHUNK {
                    let b = c as usize * PER_CHUNK + k;
                    if b < self.rc.len() {
                        block[k * 2..k * 2 + 2].copy_from_slice(&self.rc[b].to_le_bytes());
                    }
                }
                let crc = crc32c::checksum(&block[..4080]);
                block[4080..4084].copy_from_slice(&crc.to_le_bytes());
                block[4084..4088].copy_from_slice(&c.to_le_bytes());
                block[4088..4096].copy_from_slice(&generation.to_le_bytes());
            }
            io.write(target + ids[i] as u64, &out)?;
            i = j;
        }
        Ok(())
    }

    /// The superblock naming the other copy is durable.
    pub fn finish_commit(&mut self) {
        self.stale = core::mem::take(&mut self.dirty);
        self.last_touched = u32::MAX;
        self.full_sync = false;
        self.active = 1 - self.active;
        for b in self.held_list.drain(..) {
            self.held[(b / 64) as usize] &= !(1 << (b % 64));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disk::MemDisk;

    #[test]
    fn alloc_free_commit_roundtrip() {
        let mut io = MemDisk::new(8192);
        let mut m = AllocMap::format(8192);
        let a = m.alloc(10).unwrap();
        assert!(a >= m.first_data);
        m.inc(a + 3).unwrap();
        assert!(!m.dec(a + 3).unwrap());
        assert!(m.dec(a + 3).unwrap());
        // Held until the commit: the block is not handed out again.
        let again = m.alloc(1).unwrap();
        assert_ne!(again, a + 3);
        m.write_inactive(&mut io, 1).unwrap();
        m.finish_commit();
        assert_eq!(m.active, 1);
        let loaded = AllocMap::load(&mut io, 8192, 1).unwrap();
        assert_eq!(loaded.count(a), 1);
        assert_eq!(loaded.count(a + 3), 0);
        assert_eq!(loaded.free, m.free);
        // The next commit writes back into copy 0 and must include the chunks
        // changed by the previous one.
        let b = m.alloc(1).unwrap();
        m.write_inactive(&mut io, 2).unwrap();
        m.finish_commit();
        let loaded = AllocMap::load(&mut io, 8192, 0).unwrap();
        assert_eq!(loaded.count(b), 1);
        assert_eq!(loaded.count(a), 1);
    }

    #[test]
    fn full_disk_reports_no_space() {
        let mut m = AllocMap::format(256);
        let free = m.free;
        for _ in 0..free {
            m.alloc(1).unwrap();
        }
        assert_eq!(m.alloc(1), Err(Error::NoSpace));
    }
}
