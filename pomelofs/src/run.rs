// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! How file data is described on disk.
//!
//! * An **extent** ([`Ext`]) maps consecutive file blocks to consecutive disk
//!   blocks: one small item per extent in the file's key range.  Copying or
//!   moving data (reflink, `copy_file_range`) only touches extents.
//! * A **tag run** ([`Run`]) holds the authentication tag (and, for encrypted
//!   volumes, the nonce) of each disk block, keyed by *disk* block, in the
//!   subvolume's own tree.  All files of the subvolume that share a block share
//!   its tag, so sharing data never copies tags, while integrity is still
//!   checked per 4 KiB block under the subvolume's Merkle root.

use crate::block::BlockPtr;
use crate::error::{Error, Result};
use alloc::vec::Vec;

/// Blocks per tag run when every block needs its own stored nonce.
pub const MAX_RUN: usize = 32;
/// Blocks per tag run otherwise (no nonces, or consecutive ones).
pub const MAX_TAG_RUN: usize = 60;
/// Blocks per extent.
pub const MAX_EXT: u64 = 1 << 15;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ext {
    /// First disk block.
    pub disk: u64,
    /// Number of blocks.
    pub n: u64,
}

impl Ext {
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(12);
        v.extend_from_slice(&self.disk.to_le_bytes());
        v.extend_from_slice(&(self.n as u32).to_le_bytes());
        v
    }

    pub fn decode(v: &[u8]) -> Result<Ext> {
        if v.len() != 12 {
            return Err(Error::Corrupt);
        }
        let e = Ext { disk: u64::from_le_bytes(v[..8].try_into().unwrap()), n: u32::from_le_bytes(v[8..].try_into().unwrap()) as u64 };
        if e.n == 0 || e.n > MAX_EXT || e.disk == 0 || e.disk.checked_add(e.n).is_none() {
            return Err(Error::Corrupt);
        }
        Ok(e)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Run {
    /// First disk block; entry `i` belongs to block `block + i`.
    pub block: u64,
    pub nonces: Vec<[u8; 12]>,
    pub tags: Vec<[u8; 16]>,
}

fn nonce_add(base: &[u8; 12], i: u64) -> [u8; 12] {
    let mut n = *base;
    let c = u64::from_le_bytes(base[4..].try_into().unwrap()).wrapping_add(i);
    n[4..].copy_from_slice(&c.to_le_bytes());
    n
}

const FORM_NONE: u8 = 0;
const FORM_SEQ: u8 = 1;
const FORM_EACH: u8 = 2;

impl Run {
    pub fn single(p: &BlockPtr) -> Run {
        Run { block: p.block, nonces: alloc::vec![p.nonce], tags: alloc::vec![p.tag] }
    }

    pub fn from_ptrs(ptrs: &[BlockPtr]) -> Run {
        Run { block: ptrs[0].block, nonces: ptrs.iter().map(|p| p.nonce).collect(), tags: ptrs.iter().map(|p| p.tag).collect() }
    }

    pub fn len(&self) -> usize {
        self.tags.len()
    }

    pub fn is_empty(&self) -> bool {
        self.tags.is_empty()
    }

    pub fn ptr(&self, i: usize) -> BlockPtr {
        BlockPtr { block: self.block + i as u64, nonce: self.nonces[i], tag: self.tags[i] }
    }

    /// Entries `from..to` as a run of their own.
    pub fn slice(&self, from: usize, to: usize) -> Run {
        Run { block: self.block + from as u64, nonces: self.nonces[from..to].to_vec(), tags: self.tags[from..to].to_vec() }
    }

    fn sequential(&self) -> bool {
        self.nonces.iter().enumerate().all(|(i, n)| *n == nonce_add(&self.nonces[0], i as u64))
    }

    /// Cut into pieces that each fit one item.  `plain`: the volume is not
    /// encrypted, nonces are not stored.
    pub fn pieces(&self, plain: bool) -> Vec<Run> {
        let mut out = Vec::new();
        let mut at = 0;
        while at < self.len() {
            let mut end = (at + MAX_TAG_RUN).min(self.len());
            if !plain && !self.slice(at, end).sequential() {
                end = (at + MAX_RUN).min(self.len());
            }
            out.push(self.slice(at, end));
            at = end;
        }
        out
    }

    /// The item value (the first block is the item's key).
    pub fn encode(&self, plain: bool) -> Vec<u8> {
        let n = self.len();
        let form = if plain {
            FORM_NONE
        } else if self.sequential() {
            FORM_SEQ
        } else {
            FORM_EACH
        };
        let mut v = Vec::with_capacity(2 + 12 * n + 16 * n);
        v.push(n as u8);
        v.push(form);
        match form {
            FORM_SEQ => v.extend_from_slice(&self.nonces[0]),
            FORM_EACH => {
                for x in &self.nonces {
                    v.extend_from_slice(x);
                }
            }
            _ => {}
        }
        for t in &self.tags {
            v.extend_from_slice(t);
        }
        v
    }

    pub fn decode(block: u64, v: &[u8]) -> Result<Run> {
        if v.len() < 2 {
            return Err(Error::Corrupt);
        }
        let (n, form) = (v[0] as usize, v[1]);
        let nonce_bytes = match form {
            FORM_NONE => 0,
            FORM_SEQ => 12,
            FORM_EACH => 12 * n,
            _ => return Err(Error::Corrupt),
        };
        let limit = if form == FORM_EACH { MAX_RUN } else { MAX_TAG_RUN };
        if n == 0 || n > limit || v.len() != 2 + nonce_bytes + 16 * n || block.checked_add(n as u64).is_none() {
            return Err(Error::Corrupt);
        }
        let body = &v[2..];
        let nonces: Vec<[u8; 12]> = match form {
            FORM_NONE => alloc::vec![[0u8; 12]; n],
            FORM_SEQ => {
                let base: [u8; 12] = body[..12].try_into().unwrap();
                (0..n).map(|i| nonce_add(&base, i as u64)).collect()
            }
            _ => (0..n).map(|i| body[i * 12..i * 12 + 12].try_into().unwrap()).collect(),
        };
        let t = &body[nonce_bytes..];
        Ok(Run { block, nonces, tags: (0..n).map(|i| t[i * 16..i * 16 + 16].try_into().unwrap()).collect() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nonce(epoch: u32, c: u64) -> [u8; 12] {
        let mut n = [0u8; 12];
        n[..4].copy_from_slice(&epoch.to_le_bytes());
        n[4..].copy_from_slice(&c.to_le_bytes());
        n
    }

    #[test]
    fn all_three_forms_round_trip() {
        let seq = Run { block: 500, nonces: (0..60).map(|i| nonce(3, 1000 + i)).collect(), tags: (0..60u8).map(|i| [i; 16]).collect() };
        // plain: nonces are not stored and come back as zero
        let p = Run::decode(500, &seq.encode(true)).unwrap();
        assert_eq!(p.tags, seq.tags);
        assert!(p.nonces.iter().all(|n| *n == [0; 12]));
        assert_eq!(seq.encode(true).len(), 2 + 60 * 16);
        // sequential nonces: one base
        assert_eq!(seq.encode(false).len(), 2 + 12 + 60 * 16);
        assert_eq!(Run::decode(500, &seq.encode(false)).unwrap(), seq);
        // one block rewritten: explicit nonces, at most MAX_RUN per item
        let mut mixed = seq.clone();
        mixed.nonces[40] = nonce(3, 9999);
        let pieces = mixed.pieces(false);
        assert!(pieces.iter().all(|r| r.len() <= MAX_TAG_RUN && (r.sequential() || r.len() <= MAX_RUN)));
        assert_eq!(pieces.iter().map(|r| r.len()).sum::<usize>(), 60);
        let mut at = 500;
        for piece in &pieces {
            assert_eq!(piece.block, at);
            assert_eq!(Run::decode(piece.block, &piece.encode(false)).unwrap(), *piece);
            at += piece.len() as u64;
        }
        assert_eq!(seq.pieces(true).len(), 1);
        let s = seq.slice(1, 4);
        assert_eq!((s.block, s.len()), (501, 3));
        assert_eq!(s.ptr(0), seq.ptr(1));
    }

    #[test]
    fn damaged_values_are_rejected() {
        assert!(Run::decode(1, &[]).is_err());
        assert!(Run::decode(1, &[0, 0]).is_err());
        assert!(Run::decode(1, &[1, 7, 0, 0]).is_err());
        assert!(Run::decode(1, &[61, 0]).is_err());
        let mut v = alloc::vec![33u8, 2];
        v.resize(2 + 33 * 28, 0);
        assert!(Run::decode(1, &v).is_err(), "explicit nonces allow at most MAX_RUN blocks");
        assert!(Ext::decode(&[0; 12]).is_err());
        assert!(Ext::decode(&[1; 11]).is_err());
        let e = Ext { disk: 77, n: 300 };
        assert_eq!(Ext::decode(&e.encode()).unwrap(), e);
    }
}
