// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! ChaCha20-Poly1305 authenticated encryption (RFC 8439).
//!
//! `seal` encrypts in place and returns a 16-byte tag; `open` verifies the tag
//! *before* releasing any plaintext and leaves the buffer untouched on failure.
//! A (key, nonce) pair must never be used for two different messages.

use super::{chacha20, ct_eq, poly1305::Poly1305};

pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 12;
pub const TAG_LEN: usize = 16;

fn tag_for(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    // The one-time Poly1305 key is the first half of keystream block 0.
    let block0 = chacha20::block(key, 0, nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&block0[..32]);
    let mut poly = Poly1305::new(&otk);
    super::wipe(&mut otk);
    let zeros = [0u8; 16];
    poly.update(aad);
    poly.update(&zeros[..(16 - aad.len() % 16) % 16]);
    poly.update(ciphertext);
    poly.update(&zeros[..(16 - ciphertext.len() % 16) % 16]);
    poly.update(&(aad.len() as u64).to_le_bytes());
    poly.update(&(ciphertext.len() as u64).to_le_bytes());
    poly.finish()
}

/// Encrypt `data` in place and return the authentication tag.
pub fn seal(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], data: &mut [u8]) -> [u8; 16] {
    chacha20::apply(key, 1, nonce, data);
    tag_for(key, nonce, aad, data)
}

/// Verify `tag` and decrypt `data` in place.  Returns false (and leaves
/// `data` as it was) if the message or the associated data was altered.
pub fn open(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], data: &mut [u8], tag: &[u8; 16]) -> bool {
    let expected = tag_for(key, nonce, aad, data);
    if !ct_eq(&expected, tag) {
        return false;
    }
    chacha20::apply(key, 1, nonce, data);
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    const PLAINTEXT: &[u8] = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";

    fn vector() -> ([u8; 32], [u8; 12], [u8; 12]) {
        let key = core::array::from_fn(|i| 0x80 + i as u8);
        let nonce = [0x07, 0, 0, 0, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47];
        let aad = [0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7];
        (key, nonce, aad)
    }

    #[test]
    fn rfc8439_section_2_8_2() {
        let (key, nonce, aad) = vector();
        let mut data = PLAINTEXT.to_vec();
        let tag = seal(&key, &nonce, &aad, &mut data);
        assert_eq!(&data[..16], &[0xd3, 0x1a, 0x8d, 0x34, 0x64, 0x8e, 0x60, 0xdb, 0x7b, 0x86, 0xaf, 0xbc, 0x53, 0xef, 0x7e, 0xc2]);
        assert_eq!(tag, [0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a, 0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60, 0x06, 0x91]);
        assert!(open(&key, &nonce, &aad, &mut data, &tag));
        assert_eq!(data, PLAINTEXT);
    }

    #[test]
    fn any_change_is_detected() {
        let (key, nonce, aad) = vector();
        let mut sealed = PLAINTEXT.to_vec();
        let tag = seal(&key, &nonce, &aad, &mut sealed);
        // flip every single bit of the ciphertext, the tag, the aad and the nonce in turn
        for bit in 0..sealed.len() * 8 {
            let mut bad = sealed.clone();
            bad[bit / 8] ^= 1 << (bit % 8);
            let before = bad.clone();
            assert!(!open(&key, &nonce, &aad, &mut bad, &tag));
            assert_eq!(bad, before, "failed open must not touch the data");
        }
        for bit in 0..128 {
            let mut bad_tag = tag;
            bad_tag[bit / 8] ^= 1 << (bit % 8);
            assert!(!open(&key, &nonce, &aad, &mut sealed.clone(), &bad_tag));
        }
        let mut bad_aad = aad;
        bad_aad[0] ^= 1;
        assert!(!open(&key, &nonce, &bad_aad, &mut sealed.clone(), &tag));
        let mut bad_nonce = nonce;
        bad_nonce[11] ^= 1;
        assert!(!open(&key, &bad_nonce, &aad, &mut sealed.clone(), &tag));
        assert!(open(&key, &nonce, &aad, &mut sealed, &tag));
    }

    #[test]
    fn every_length_round_trips() {
        let (key, nonce, _) = vector();
        for len in 0..200 {
            let original: std::vec::Vec<u8> = (0..len).map(|i| (i * 13) as u8).collect();
            for aad_len in [0usize, 1, 15, 16, 17] {
                let aad: std::vec::Vec<u8> = (0..aad_len).map(|i| i as u8).collect();
                let mut data = original.clone();
                let tag = seal(&key, &nonce, &aad, &mut data);
                if len > 0 {
                    assert_ne!(data, original);
                }
                assert!(open(&key, &nonce, &aad, &mut data, &tag));
                assert_eq!(data, original);
            }
        }
    }
}
