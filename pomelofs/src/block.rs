// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Block pointers and the sealing of blocks.
//!
//! A pointer to a block carries the block's authentication tag, so a tree of
//! pointers is a Merkle tree: the root pointer authenticates everything below.
//! Encrypted trees use ChaCha20-Poly1305 (tag = AEAD tag, the block number is
//! authenticated as associated data so a block cannot be moved); plain trees
//! use the first 16 bytes of SHA-256 over the block number and contents.

use crate::crypto::{aead, ct_eq, fasthash, sha256};
use crate::disk::BS;
use crate::error::{Error, Result};

pub type Key = [u8; 32];

/// Profiling counters (cycles and calls spent sealing / opening blocks).  Cheap enough to stay on.
pub mod prof {
    use core::sync::atomic::Ordering::Relaxed;
    // Targets without 64-bit atomics (every riscv32) have no counters: `add` is then a no-op.
    #[cfg(target_has_atomic = "64")]
    pub use core::sync::atomic::AtomicU64;
    #[cfg(not(target_has_atomic = "64"))]
    pub struct AtomicU64;
    #[cfg(not(target_has_atomic = "64"))]
    impl AtomicU64 {
        pub const fn new(_: u64) -> Self {
            AtomicU64
        }
        pub fn fetch_add(&self, _: u64, _: core::sync::atomic::Ordering) -> u64 {
            0
        }
    }
    pub static SEAL_CYCLES: AtomicU64 = AtomicU64::new(0);
    pub static SEAL_CALLS: AtomicU64 = AtomicU64::new(0);
    pub static OPEN_CYCLES: AtomicU64 = AtomicU64::new(0);
    pub static OPEN_CALLS: AtomicU64 = AtomicU64::new(0);
    #[inline(always)]
    pub fn now() -> u64 {
        #[cfg(target_arch = "x86_64")]
        unsafe {
            core::arch::x86_64::_rdtsc()
        }
        #[cfg(not(target_arch = "x86_64"))]
        0
    }
    pub fn add(c: &AtomicU64, n: &AtomicU64, t0: u64) {
        c.fetch_add(now().wrapping_sub(t0), Relaxed);
        n.fetch_add(1, Relaxed);
    }
}

pub const PTR_LEN: usize = 36;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BlockPtr {
    pub block: u64,
    pub nonce: [u8; 12],
    pub tag: [u8; 16],
}

impl BlockPtr {
    pub const NULL: BlockPtr = BlockPtr { block: 0, nonce: [0; 12], tag: [0; 16] };

    pub fn is_null(&self) -> bool {
        self.block == 0
    }

    pub fn encode(&self, out: &mut [u8]) {
        out[..8].copy_from_slice(&self.block.to_le_bytes());
        out[8..20].copy_from_slice(&self.nonce);
        out[20..36].copy_from_slice(&self.tag);
    }

    pub fn decode(b: &[u8]) -> BlockPtr {
        BlockPtr {
            block: u64::from_le_bytes(b[..8].try_into().unwrap()),
            nonce: b[8..20].try_into().unwrap(),
            tag: b[20..36].try_into().unwrap(),
        }
    }
}

/// How blocks of a volume without encryption are checked.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Plain {
    /// A fast 128-bit hash seeded with the block number: catches accidental
    /// damage (bit rot, torn writes, misdirected writes) at a fraction of
    /// SHA-256's cost.  It does not stop a deliberate forger.
    Fast,
    /// SHA-256: also resists deliberate modification of an unencrypted volume
    /// (the tags form a Merkle tree rooted in the superblock).
    Sha,
}

fn plain_tag(mode: Plain, block: u64, data: &[u8]) -> [u8; 16] {
    match mode {
        Plain::Sha => {
            let mut h = sha256::Sha256::new();
            h.update(&block.to_le_bytes());
            h.update(data);
            h.finish()[..16].try_into().unwrap()
        }
        Plain::Fast => fasthash::hash128(block, data),
    }
}

/// Encrypt `buf` in place (if `key`) and return the tag for the pointer.
pub fn seal(key: Option<&Key>, plain: Plain, block: u64, nonce: &[u8; 12], buf: &mut [u8; BS]) -> [u8; 16] {
    let t0 = prof::now();
    let r = seal_inner(key, plain, block, nonce, buf);
    prof::add(&prof::SEAL_CYCLES, &prof::SEAL_CALLS, t0);
    r
}

fn seal_inner(key: Option<&Key>, plain: Plain, block: u64, nonce: &[u8; 12], buf: &mut [u8; BS]) -> [u8; 16] {
    match key {
        Some(k) => aead::seal(k, nonce, &block.to_le_bytes(), buf),
        None => plain_tag(plain, block, buf),
    }
}

/// Check `buf` against `ptr` and decrypt it in place.
pub fn open(key: Option<&Key>, plain: Plain, ptr: &BlockPtr, buf: &mut [u8; BS]) -> Result<()> {
    let t0 = prof::now();
    let r = open_inner(key, plain, ptr, buf);
    prof::add(&prof::OPEN_CYCLES, &prof::OPEN_CALLS, t0);
    r
}

fn open_inner(key: Option<&Key>, plain: Plain, ptr: &BlockPtr, buf: &mut [u8; BS]) -> Result<()> {
    match key {
        Some(k) => {
            if aead::open(k, &ptr.nonce, &ptr.block.to_le_bytes(), buf, &ptr.tag) { Ok(()) } else { Err(Error::Auth) }
        }
        None => {
            if ct_eq(&plain_tag(plain, ptr.block, buf), &ptr.tag) { Ok(()) } else { Err(Error::Auth) }
        }
    }
}
