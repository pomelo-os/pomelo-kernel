// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Little helpers shared by the ext4 modules.

use crate::errno::*;
use alloc::vec::Vec;

pub fn le16(b: &[u8], o: usize) -> u16 {
    match b.get(o..o + 2) {
        Some(s) => u16::from_le_bytes([s[0], s[1]]),
        None => 0,
    }
}

pub fn le32(b: &[u8], o: usize) -> u32 {
    match b.get(o..o + 4) {
        Some(s) => u32::from_le_bytes([s[0], s[1], s[2], s[3]]),
        None => 0,
    }
}

pub fn be32(b: &[u8], o: usize) -> u32 {
    match b.get(o..o + 4) {
        Some(s) => u32::from_be_bytes([s[0], s[1], s[2], s[3]]),
        None => 0,
    }
}

pub fn put16(b: &mut [u8], o: usize, v: u16) {
    if let Some(s) = b.get_mut(o..o + 2) {
        s.copy_from_slice(&v.to_le_bytes());
    }
}

pub fn put32(b: &mut [u8], o: usize, v: u32) {
    if let Some(s) = b.get_mut(o..o + 4) {
        s.copy_from_slice(&v.to_le_bytes());
    }
}

/// A zeroed buffer without the heap-exhaustion panic of `vec![]`.
pub fn zeroed(len: usize) -> Result<Vec<u8>, Errno> {
    let mut v = Vec::new();
    v.try_reserve_exact(len).map_err(|_| ENOMEM)?;
    v.resize(len, 0);
    Ok(v)
}

pub fn copy_vec(src: &[u8]) -> Result<Vec<u8>, Errno> {
    let mut v = Vec::new();
    v.try_reserve_exact(src.len()).map_err(|_| ENOMEM)?;
    v.extend_from_slice(src);
    Ok(v)
}

pub fn test_bit(bm: &[u8], i: usize) -> bool {
    bm.get(i / 8).is_some_and(|b| b & (1 << (i % 8)) != 0)
}

pub fn set_bit(bm: &mut [u8], i: usize) {
    if let Some(b) = bm.get_mut(i / 8) {
        *b |= 1 << (i % 8);
    }
}

pub fn clear_bit(bm: &mut [u8], i: usize) {
    if let Some(b) = bm.get_mut(i / 8) {
        *b &= !(1 << (i % 8));
    }
}

/// First clear bit in `[from, limit)`.
pub fn find_zero(bm: &[u8], from: usize, limit: usize) -> Option<usize> {
    let mut i = from;
    while i < limit {
        if i % 8 == 0 && i + 8 <= limit && bm.get(i / 8) == Some(&0xff) {
            i += 8;
            continue;
        }
        if !test_bit(bm, i) {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// First set bit in `[from, limit)`, or `limit`.
pub fn find_set(bm: &[u8], from: usize, limit: usize) -> usize {
    let mut i = from;
    while i < limit {
        if i % 8 == 0 && i + 8 <= limit && bm.get(i / 8) == Some(&0) {
            i += 8;
            continue;
        }
        if test_bit(bm, i) {
            return i;
        }
        i += 1;
    }
    limit
}
