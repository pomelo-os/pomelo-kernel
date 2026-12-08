// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Fault-safe access to the calling process's memory: `copy_from_user` / `copy_to_user` and friends.
//! They return EFAULT for a bad pointer instead of faulting (see `mm::uvm`: the kernel walks the user
//! tables in software and touches the frame through the direct map).

use crate::errno::*;
use crate::sched;
use alloc::string::String;
use alloc::vec::Vec;

pub fn copy_from_user(uva: u64, buf: &mut [u8]) -> Result<(), Errno> {
    sched::cur().proc.mm().read(uva, buf)
}

pub fn copy_to_user(uva: u64, buf: &[u8]) -> Result<(), Errno> {
    sched::cur().proc.mm().write(uva, buf)
}

pub fn get_u32(uva: u64) -> Result<u32, Errno> {
    let mut b = [0u8; 4];
    copy_from_user(uva, &mut b)?;
    Ok(u32::from_le_bytes(b))
}

pub fn get_u64(uva: u64) -> Result<u64, Errno> {
    let mut b = [0u8; 8];
    copy_from_user(uva, &mut b)?;
    Ok(u64::from_le_bytes(b))
}

pub fn put_u32(uva: u64, v: u32) -> Result<(), Errno> {
    copy_to_user(uva, &v.to_le_bytes())
}

pub fn put_u64(uva: u64, v: u64) -> Result<(), Errno> {
    copy_to_user(uva, &v.to_le_bytes())
}

/// A NUL-terminated string of at most `max` bytes.
pub fn read_cstr_bytes(uva: u64, max: usize) -> Result<Vec<u8>, Errno> {
    let mm = sched::cur().proc.mm();
    let mut out = Vec::new();
    let mut va = uva;
    loop {
        let (chunk, done) = mm.with_page(va, false, |p, avail| {
            let s = unsafe { core::slice::from_raw_parts(p, avail) };
            match s.iter().position(|&c| c == 0) {
                Some(i) => (s[..i].to_vec(), true),
                None => (s.to_vec(), false),
            }
        })?;
        out.extend_from_slice(&chunk);
        if out.len() > max {
            return Err(ENAMETOOLONG);
        }
        if done {
            return Ok(out);
        }
        va += chunk.len() as u64;
    }
}

pub fn read_cstr(uva: u64) -> Result<String, Errno> {
    String::from_utf8(read_cstr_bytes(uva, 4096)?).map_err(|_| EINVAL)
}
