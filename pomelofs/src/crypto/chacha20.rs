// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! ChaCha20 (RFC 8439): a 256-bit stream cipher.

const SIGMA: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

#[inline(always)]
fn quarter(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(7);
}

/// The 64-byte keystream block for `(key, counter, nonce)`.
pub fn block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut init = [0u32; 16];
    init[..4].copy_from_slice(&SIGMA);
    for i in 0..8 {
        init[4 + i] = u32::from_le_bytes(key[i * 4..i * 4 + 4].try_into().unwrap());
    }
    init[12] = counter;
    for i in 0..3 {
        init[13 + i] = u32::from_le_bytes(nonce[i * 4..i * 4 + 4].try_into().unwrap());
    }
    let mut s = init;
    for _ in 0..10 {
        quarter(&mut s, 0, 4, 8, 12);
        quarter(&mut s, 1, 5, 9, 13);
        quarter(&mut s, 2, 6, 10, 14);
        quarter(&mut s, 3, 7, 11, 15);
        quarter(&mut s, 0, 5, 10, 15);
        quarter(&mut s, 1, 6, 11, 12);
        quarter(&mut s, 2, 7, 8, 13);
        quarter(&mut s, 3, 4, 9, 14);
    }
    let mut out = [0u8; 64];
    for i in 0..16 {
        out[i * 4..i * 4 + 4].copy_from_slice(&s[i].wrapping_add(init[i]).to_le_bytes());
    }
    out
}

/// XOR `data` with the keystream starting at block `counter`.  Encryption and
/// decryption are the same operation.  Panics if the 32-bit block counter
/// would wrap (more than 256 GiB under one nonce).
pub fn apply(key: &[u8; 32], counter: u32, nonce: &[u8; 12], data: &mut [u8]) {
    let mut counter = counter;
    let mut data = data;
    // Eight blocks at a time with AVX2 when the engine may use vector code (see `simd`).
    #[cfg(all(target_arch = "x86_64", not(target_os = "none")))]
    if data.len() >= 512 && super::simd::avx2() {
        let whole = data.len() & !511;
        let (head, tail) = data.split_at_mut(whole);
        let mut init = [0u32; 16];
        init[..4].copy_from_slice(&SIGMA);
        for i in 0..8 {
            init[4 + i] = u32::from_le_bytes(key[i * 4..i * 4 + 4].try_into().unwrap());
        }
        init[12] = counter;
        for i in 0..3 {
            init[13 + i] = u32::from_le_bytes(nonce[i * 4..i * 4 + 4].try_into().unwrap());
        }
        let blocks = (whole / 64) as u32;
        // The counter must not wrap inside the span (the scalar code panics on exhaustion; so do we).
        let next = counter.checked_add(blocks).expect("ChaCha20 block counter exhausted");
        super::simd::batch(|| unsafe { super::simd::chacha20_xor_avx2(&init, head) });
        counter = next;
        data = tail;
    }
    for chunk in data.chunks_mut(64) {
        let stream = block(key, counter, nonce);
        for (d, k) in chunk.iter_mut().zip(stream.iter()) {
            *d ^= k;
        }
        counter = counter.checked_add(1).expect("ChaCha20 block counter exhausted");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> std::vec::Vec<u8> {
        let s: std::string::String = s.split_whitespace().collect();
        (0..s.len() / 2).map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap()).collect()
    }

    #[test]
    fn rfc8439_block_function() {
        // RFC 8439 section 2.3.2
        let key: [u8; 32] = core::array::from_fn(|i| i as u8);
        let nonce: [u8; 12] = hex("00 00 00 09 00 00 00 4a 00 00 00 00").try_into().unwrap();
        let out = block(&key, 1, &nonce);
        let expected = hex(
            "10 f1 e7 e4 d1 3b 59 15 50 0f dd 1f a3 20 71 c4 c7 d1 f4 c7 33 c0 68 03 04 22 aa 9a c3 d4 6c 4e
             d2 82 64 46 07 9f aa 09 14 c2 d7 05 d9 8b 02 a2 b5 12 9c d1 de 16 4e b9 cb d0 83 e8 a2 50 3c 4e",
        );
        assert_eq!(out.to_vec(), expected);
    }

    #[test]
    fn rfc8439_encryption() {
        // RFC 8439 section 2.4.2
        let key: [u8; 32] = core::array::from_fn(|i| i as u8);
        let nonce: [u8; 12] = hex("00 00 00 00 00 00 00 4a 00 00 00 00").try_into().unwrap();
        let mut data = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.".to_vec();
        apply(&key, 1, &nonce, &mut data);
        let expected = hex(
            "6e 2e 35 9a 25 68 f9 80 41 ba 07 28 dd 0d 69 81 e9 7e 7a ec 1d 43 60 c2 0a 27 af cc fd 9f ae 0b
             f9 1b 65 c5 52 47 33 ab 8f 59 3d ab cd 62 b3 57 16 39 d6 24 e6 51 52 ab 8f 53 0c 35 9f 08 61 d8
             07 ca 0d bf 50 0d 6a 61 56 a3 8e 08 8a 22 b6 5e 52 bc 51 4d 16 cc f8 06 81 8c e9 1a b7 79 37 36
             5a f9 0b bf 74 a3 5b e6 b4 0b 8e ed f2 78 5e 42 87 4d",
        );
        assert_eq!(data, expected);
        apply(&key, 1, &nonce, &mut data); // decrypting gives the plaintext back
        assert!(data.starts_with(b"Ladies and Gentlemen"));
    }
}
