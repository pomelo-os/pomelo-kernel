// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Cryptographic primitives: authenticated encryption, hashing, checksums.
//!
//! These are straightforward implementations of published algorithms, checked
//! against the official test vectors and against OpenSSL.  They have **not**
//! been audited; do not trust real secrets to them before that happens.

pub mod aead;
pub mod chacha20;
pub mod crc32c;
pub mod fasthash;
pub mod kdf;
pub mod poly1305;
#[cfg(test)]
mod poly1305_ref;
pub mod sha256;
pub mod simd;

/// Compare two byte strings without stopping at the first difference.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    // `black_box` keeps the optimiser from turning the loop into an early exit.
    core::hint::black_box(diff) == 0
}

/// Overwrite `bytes` with zeros in a way the compiler may not optimise away.
pub fn wipe(bytes: &mut [u8]) {
    for b in bytes.iter_mut() {
        // Safety: `b` is a valid, exclusive reference.
        unsafe { core::ptr::write_volatile(b, 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}
