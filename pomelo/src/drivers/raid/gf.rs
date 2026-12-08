// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Arithmetic for the parity levels: XOR, and the field GF(2^8) that the
//! RAID 6 "Q" syndrome is computed in (polynomial x^8+x^4+x^3+x^2+1 = 0x11d,
//! generator 2 - the same field Linux uses, or the arrays would not be
//! interchangeable).

/// `EXP[i] = 2^i`; the multiplicative group has order 255.
const EXP: [u8; 255] = {
    let mut table = [0u8; 255];
    let mut x = 1u32;
    let mut i = 0;
    while i < 255 {
        table[i] = x as u8;
        x <<= 1;
        if x & 0x100 != 0 {
            x ^= 0x11d;
        }
        i += 1;
    }
    table
};

/// `LOG[2^i] = i`; `LOG[0]` is unused.
const LOG: [u8; 256] = {
    let mut table = [0u8; 256];
    let mut i = 0;
    while i < 255 {
        table[EXP[i] as usize] = i as u8;
        i += 1;
    }
    table
};

/// 2^n.
pub fn pow2(n: usize) -> u8 {
    EXP[n % 255]
}

pub fn mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        return 0;
    }
    EXP[(LOG[a as usize] as usize + LOG[b as usize] as usize) % 255]
}

/// 1/a for a != 0 (0 maps to 0; callers never ask).
pub fn inv(a: u8) -> u8 {
    if a == 0 {
        return 0;
    }
    EXP[(255 - LOG[a as usize] as usize) % 255]
}

/// `dst ^= src`.
pub fn xor_into(dst: &mut [u8], src: &[u8]) {
    for (d, s) in dst.iter_mut().zip(src) {
        *d ^= *s;
    }
}

/// `dst ^= c * src`.
pub fn mul_xor_into(dst: &mut [u8], c: u8, src: &[u8]) {
    let mut table = [0u8; 256];
    for (i, t) in table.iter_mut().enumerate() {
        *t = mul(c, i as u8);
    }
    for (d, s) in dst.iter_mut().zip(src) {
        *d ^= table[*s as usize];
    }
}

/// `buf = c * buf`.
pub fn scale(buf: &mut [u8], c: u8) {
    let mut table = [0u8; 256];
    for (i, t) in table.iter_mut().enumerate() {
        *t = mul(c, i as u8);
    }
    for b in buf.iter_mut() {
        *b = table[*b as usize];
    }
}
