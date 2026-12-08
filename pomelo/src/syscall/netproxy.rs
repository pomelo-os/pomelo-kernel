// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! `ioctl` and `mmap` glue for `/dev/netproxy` (see `drivers::netproxy`, `user/drvhost/netproxy_abi.h`).

use super::*;
use crate::drivers::netproxy::{self, ProxyFile};

const FAMILY_SIZE: usize = 492;

fn cstr(b: &[u8]) -> Result<&str, Errno> {
    let end = b.iter().position(|&c| c == 0).ok_or(EINVAL)?;
    core::str::from_utf8(&b[..end]).map_err(|_| EINVAL)
}

pub fn ioctl(p: &Process, d: &ProxyFile, request: u64, arg: u64) -> SysResult {
    let mut raw = [0u8; 64];
    uread(p, arg, &mut raw)?;
    let mut a = [0u64; 8];
    for (i, w) in a.iter_mut().enumerate() {
        *w = u64::from_le_bytes(raw[i * 8..i * 8 + 8].try_into().unwrap());
    }
    match request as u32 {
        netproxy::NP_GENL_REGISTER => {
            let mut f = [0u8; FAMILY_SIZE];
            uread(p, a[0], &mut f)?;
            let name = cstr(&f[0..24])?;
            let (version, hdrsize, maxattr, ngroups) = (u32::from_le_bytes(f[24..28].try_into().unwrap()), u32::from_le_bytes(f[28..32].try_into().unwrap()), u32::from_le_bytes(f[32..36].try_into().unwrap()), u32::from_le_bytes(f[36..40].try_into().unwrap()) as usize);
            if ngroups > 16 {
                return Err(EINVAL);
            }
            let mut groups = Vec::new();
            for i in 0..ngroups {
                let g = cstr(&f[40 + i * 24..64 + i * 24])?;
                if g.is_empty() {
                    return Err(EINVAL);
                }
                groups.push(String::from(g));
            }
            let (id, gids) = d.genl_register(name, version, hdrsize, maxattr, &groups)?;
            f[424..428].copy_from_slice(&(id as u32).to_le_bytes());
            for (i, g) in gids.iter().enumerate() {
                f[428 + i * 4..432 + i * 4].copy_from_slice(&g.to_le_bytes());
            }
            uwrite(p, a[0], &f)?;
            Ok(0)
        }
        netproxy::NP_GENL_UNREGISTER => {
            d.genl_unregister();
            Ok(0)
        }
        netproxy::NP_NETDEV_REGISTER => {
            let mut name = [0u8; 16];
            uread(p, a[1], &mut name)?;
            let template = String::from(cstr(&name)?);
            let m = (a[0] & 0xffff_ffff_ffff).to_le_bytes();
            let (final_name, ifindex, off, bytes) = d.netdev_register(&template, [m[0], m[1], m[2], m[3], m[4], m[5]], a[2])?;
            let mut out = [0u8; 16];
            out[..final_name.len()].copy_from_slice(final_name.as_bytes());
            uwrite(p, a[1], &out)?;
            a[3] = ifindex as u64;
            a[4] = off;
            a[5] = bytes;
            write_back(p, arg, &a)?;
            Ok(0)
        }
        netproxy::NP_NETDEV_UNREGISTER => {
            d.netdev_unregister(a[0] as u32)?;
            Ok(0)
        }
        netproxy::NP_STATS => {
            let s = d.stats();
            a[..4].copy_from_slice(&s);
            write_back(p, arg, &a)?;
            Ok(0)
        }
        _ => Err(ENOTTY),
    }
}

fn write_back(p: &Process, arg: u64, a: &[u64; 8]) -> Result<(), Errno> {
    let mut raw = [0u8; 64];
    for (i, w) in a.iter().enumerate() {
        raw[i * 8..i * 8 + 8].copy_from_slice(&w.to_le_bytes());
    }
    uwrite(p, arg, &raw)
}

/// `mmap` of an interface's rings.
pub fn mmap(d: &ProxyFile, offset: u64, prot: Prot) -> Result<Backing, Errno> {
    if prot.exec() {
        return Err(EACCES);
    }
    let (base, len, keep) = d.mmap_region(offset)?;
    Ok(Backing::Device { base, len, name: "/dev/netproxy".into(), keep: Some(keep.clone()), hold: Some(keep), segs: None, cache: None })
}
