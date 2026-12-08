// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! `ioctl` and `mmap` glue for `/dev/drvhost` (see `drivers::devhost`).

use super::*;
use crate::drivers::devhost::DevFile;

pub fn ioctl(p: &Process, d: &DevFile, request: u64, arg: u64) -> SysResult {
    // Every request takes and returns eight 64-bit words.
    let mut raw = [0u8; 64];
    uread(p, arg, &mut raw)?;
    let mut a = [0u64; 8];
    for (i, w) in a.iter_mut().enumerate() {
        *w = u64::from_le_bytes(raw[i * 8..i * 8 + 8].try_into().unwrap());
    }
    let r = d.ioctl(request as u32, &mut a)?;
    for (i, w) in a.iter().enumerate() {
        raw[i * 8..i * 8 + 8].copy_from_slice(&w.to_le_bytes());
    }
    uwrite(p, arg, &raw)?;
    Ok(r)
}

/// `mmap` of the device file: a BAR, a DMA buffer or the NIC rings, chosen by the offset.
pub fn mmap(d: &DevFile, offset: u64, want: u64, prot: Prot) -> Result<Backing, Errno> {
    if prot.exec() {
        return Err(EACCES);
    }
    let (base, len, cached, keep) = d.mmap_region(offset, want)?;
    Ok(Backing::Device { base, len, name: "/dev/drvhost".into(), keep: if cached { Some(keep.clone()) } else { None }, hold: Some(keep), segs: None, cache: None })
}
