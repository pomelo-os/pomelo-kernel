// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! LZ4 block decoder (the format SquashFS stores: raw blocks, no frame), bounded by the caller's limit.

use crate::error::{Error, Result};
use alloc::vec::Vec;

fn len_ext(src: &[u8], at: &mut usize, mut n: usize) -> Result<usize> {
    if n == 15 {
        loop {
            let &b = src.get(*at).ok_or(Error::Corrupt)?;
            *at += 1;
            n = n.checked_add(b as usize).ok_or(Error::Corrupt)?;
            if b != 255 {
                break;
            }
        }
    }
    Ok(n)
}

pub fn decompress(src: &[u8], limit: usize, out: &mut Vec<u8>) -> Result<()> {
    let base = out.len();
    let mut at = 0;
    while at < src.len() {
        let token = src[at];
        at += 1;
        let ll = len_ext(src, &mut at, (token >> 4) as usize)?;
        let lit = src.get(at..at.checked_add(ll).ok_or(Error::Corrupt)?).ok_or(Error::Corrupt)?;
        if out.len() + ll > limit {
            return Err(Error::TooBig);
        }
        out.extend_from_slice(lit);
        at += ll;
        if at == src.len() {
            return Ok(()); // the last sequence has literals only
        }
        let o = src.get(at..at + 2).ok_or(Error::Corrupt)?;
        let offset = u16::from_le_bytes([o[0], o[1]]) as usize;
        at += 2;
        let ml = len_ext(src, &mut at, (token & 15) as usize)? + 4;
        if offset == 0 || offset > out.len() - base || out.len() + ml > limit {
            return Err(Error::Corrupt);
        }
        let start = out.len() - offset;
        if offset >= ml {
            out.extend_from_within(start..start + ml);
        } else {
            for k in 0..ml {
                let c = out[start + k];
                out.push(c);
            }
        }
    }
    Ok(())
}
