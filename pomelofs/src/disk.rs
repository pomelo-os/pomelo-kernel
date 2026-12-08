// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Block devices as the engine sees them, plus simulated disks for tests.

use crate::error::{Error, Result};
use alloc::vec::Vec;

/// Every on-disk structure is made of blocks of this size.
pub const BS: usize = 4096;

pub trait BlockIo {
    fn blocks(&self) -> u64;
    /// Read whole blocks starting at `block`; `buf.len()` is a multiple of `BS`.
    fn read(&mut self, block: u64, buf: &mut [u8]) -> Result<()>;
    /// Read several runs `(first block, buffer of whole blocks)`; devices that can keep several requests in flight
    /// do so.  The default reads them one after the other.
    fn read_many(&mut self, reqs: &mut [(u64, &mut [u8])]) -> Result<()> {
        for (block, buf) in reqs.iter_mut() {
            self.read(*block, buf)?;
        }
        Ok(())
    }
    fn write(&mut self, block: u64, buf: &[u8]) -> Result<()>;
    /// Start writing `buf` (whole blocks) and return without waiting for it, if
    /// the device can; the device owns the buffer until the write is done.  The
    /// write is complete (and its error, if any, reported) no later than the next
    /// call that reads, writes with another method, or flushes.  The default
    /// simply writes.
    fn write_async(&mut self, block: u64, buf: Vec<u8>) -> Result<()> {
        self.write(block, &buf)
    }
    /// Like `write_async` for several buffers written back to back starting at `block` as one request (no copying
    /// them together).  The default writes them in one vectored write.
    fn write_async_gather(&mut self, block: u64, bufs: Vec<Vec<u8>>) -> Result<()> {
        let v: Vec<&[u8]> = bufs.iter().map(|b| &b[..]).collect();
        self.write_vectored(block, &v)
    }
    /// Write several buffers (each whole blocks) one after the other starting
    /// at `block`.  Devices that can gather them into one request without an
    /// intermediate copy should override this.
    fn write_vectored(&mut self, block: u64, bufs: &[&[u8]]) -> Result<()> {
        let mut at = block;
        for b in bufs {
            self.write(at, b)?;
            at += (b.len() / BS) as u64;
        }
        Ok(())
    }
    /// Everything written so far is durable when this returns.
    fn flush(&mut self) -> Result<()>;
}

/// A disk in memory.
#[derive(Clone)]
pub struct MemDisk {
    pub data: Vec<u8>,
    pub reads: u64,
    pub writes: u64,
}

impl MemDisk {
    pub fn new(blocks: u64) -> MemDisk {
        MemDisk { data: alloc::vec![0; blocks as usize * BS], reads: 0, writes: 0 }
    }
}

fn range(blocks: u64, block: u64, len: usize) -> Result<core::ops::Range<usize>> {
    if len % BS != 0 {
        return Err(Error::Invalid);
    }
    let end = block.checked_add((len / BS) as u64).ok_or(Error::Io)?;
    if end > blocks {
        return Err(Error::Io);
    }
    Ok(block as usize * BS..end as usize * BS)
}

impl BlockIo for MemDisk {
    fn blocks(&self) -> u64 {
        (self.data.len() / BS) as u64
    }
    fn read(&mut self, block: u64, buf: &mut [u8]) -> Result<()> {
        let r = range(self.blocks(), block, buf.len())?;
        buf.copy_from_slice(&self.data[r]);
        self.reads += 1;
        Ok(())
    }
    fn write(&mut self, block: u64, buf: &[u8]) -> Result<()> {
        let r = range(self.blocks(), block, buf.len())?;
        self.data[r].copy_from_slice(buf);
        self.writes += 1;
        Ok(())
    }
    fn flush(&mut self) -> Result<()> {
        Ok(())
    }
}

/// Small deterministic generator for crash tests and fuzzing (not for keys).
pub struct Lcg(pub u64);

impl Lcg {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        let x = self.0;
        (x ^ (x >> 29)).wrapping_mul(0xbf58476d1ce4e5b9) ^ (x >> 32)
    }
    pub fn below(&mut self, n: u64) -> u64 {
        if n == 0 { 0 } else { self.next() % n }
    }
}

/// A disk that models a volatile write cache: writes sit in `pending` until
/// `flush`; a power cut keeps an arbitrary subset (possibly torn at sector
/// granularity) of them.  `cut_after` makes the device start failing after that
/// many block writes, so a test can stop a commit at every possible point.
pub struct CrashDisk {
    pub durable: Vec<u8>,
    pending: Vec<(u64, Vec<u8>)>,
    pub writes: u64,
    pub cut_after: Option<u64>,
}

impl CrashDisk {
    pub fn new(blocks: u64) -> CrashDisk {
        CrashDisk { durable: alloc::vec![0; blocks as usize * BS], pending: Vec::new(), writes: 0, cut_after: None }
    }

    pub fn from_image(image: Vec<u8>) -> CrashDisk {
        CrashDisk { durable: image, pending: Vec::new(), writes: 0, cut_after: None }
    }

    /// Power loss: of the writes since the last flush, keep a random subset
    /// (in order), each possibly torn after a random number of 512-byte sectors.
    /// Returns the durable image.
    pub fn power_cut(&mut self, rng: &mut Lcg) -> Vec<u8> {
        let pending = core::mem::take(&mut self.pending);
        for (block, data) in pending {
            match rng.below(4) {
                0 => {}
                1 => {
                    let sectors = rng.below(8) as usize;
                    let at = block as usize * BS;
                    self.durable[at..at + sectors * 512].copy_from_slice(&data[..sectors * 512]);
                }
                _ => {
                    let at = block as usize * BS;
                    self.durable[at..at + BS].copy_from_slice(&data);
                }
            }
        }
        self.cut_after = None;
        self.durable.clone()
    }

    /// All writes reach the platter (clean shutdown).
    pub fn image(&mut self) -> Vec<u8> {
        let _ = self.flush();
        self.durable.clone()
    }
}

impl BlockIo for CrashDisk {
    fn blocks(&self) -> u64 {
        (self.durable.len() / BS) as u64
    }
    fn read(&mut self, block: u64, buf: &mut [u8]) -> Result<()> {
        let r = range(self.blocks(), block, buf.len())?;
        buf.copy_from_slice(&self.durable[r]);
        for (i, chunk) in buf.chunks_mut(BS).enumerate() {
            // The newest pending write of a block is what a read sees.
            if let Some((_, data)) = self.pending.iter().rev().find(|(b, _)| *b == block + i as u64) {
                chunk.copy_from_slice(data);
            }
        }
        Ok(())
    }
    fn write(&mut self, block: u64, buf: &[u8]) -> Result<()> {
        range(self.blocks(), block, buf.len())?;
        for (i, chunk) in buf.chunks(BS).enumerate() {
            if let Some(limit) = self.cut_after {
                if self.writes >= limit {
                    return Err(Error::Io);
                }
            }
            self.writes += 1;
            self.pending.push((block + i as u64, chunk.to_vec()));
        }
        Ok(())
    }
    fn flush(&mut self) -> Result<()> {
        if self.cut_after.is_some_and(|l| self.writes >= l) {
            return Err(Error::Io);
        }
        for (block, data) in self.pending.drain(..) {
            let at = block as usize * BS;
            self.durable[at..at + BS].copy_from_slice(&data);
        }
        Ok(())
    }
}
