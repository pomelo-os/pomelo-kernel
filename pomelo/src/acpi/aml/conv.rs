// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Implicit and explicit conversions between AML data types.

use super::*;

pub fn mask(v: u64, int32: bool) -> u64 {
    if int32 { v & 0xffff_ffff } else { v }
}

pub fn ones(int32: bool) -> u64 {
    if int32 { 0xffff_ffff } else { u64::MAX }
}

/// Little-endian buffer to integer (at most 8 bytes are used).
pub fn buf_to_int(b: &[u8], int32: bool) -> u64 {
    let n = b.len().min(if int32 { 4 } else { 8 });
    let mut v = 0u64;
    for (i, x) in b[..n].iter().enumerate() {
        v |= (*x as u64) << (8 * i);
    }
    v
}

/// String to integer: `hex` selects the implicit rule (hexadecimal digits without prefix),
/// otherwise decimal unless "0x" is present (explicit ToInteger).
pub fn str_to_int(s: &[u8], hex: bool, int32: bool) -> u64 {
    let mut s = s;
    while let [b' ' | b'\t', rest @ ..] = s {
        s = rest;
    }
    let mut base = if hex { 16 } else { 10 };
    if s.len() >= 2 && s[0] == b'0' && (s[1] | 0x20) == b'x' {
        base = 16;
        s = &s[2..];
    }
    let mut v = 0u64;
    for &c in s {
        let d = match c {
            b'0'..=b'9' => (c - b'0') as u64,
            b'a'..=b'f' => (c - b'a') as u64 + 10,
            b'A'..=b'F' => (c - b'A') as u64 + 10,
            _ => break,
        };
        if d >= base {
            break;
        }
        v = v.wrapping_mul(base).wrapping_add(d);
    }
    mask(v, int32)
}

pub fn int_to_hex(v: u64) -> Vec<u8> {
    format!("{v:X}").into_bytes()
}

pub fn int_to_dec(v: u64) -> Vec<u8> {
    format!("{v}").into_bytes()
}

/// ToHexString of a buffer: "0x01,0x02".
pub fn buf_to_hex(b: &[u8]) -> Vec<u8> {
    let mut o = String::new();
    for (i, x) in b.iter().enumerate() {
        if i > 0 {
            o.push(',');
        }
        o.push_str(&format!("0x{x:02X}"));
    }
    o.into_bytes()
}

pub fn buf_to_dec(b: &[u8]) -> Vec<u8> {
    let mut o = String::new();
    for (i, x) in b.iter().enumerate() {
        if i > 0 {
            o.push(',');
        }
        o.push_str(&format!("{x}"));
    }
    o.into_bytes()
}
