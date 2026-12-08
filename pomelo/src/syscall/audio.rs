// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! `ioctl` glue for the sound devices: moves the argument between user space
//! and a kernel buffer according to the size and direction in the request
//! number (`_IOC`), then lets `drivers::audio` act on it.

use super::*;
use crate::drivers::audio::{self, AudioFile};
use crate::fs::{File, FileObject};

/// Largest argument any supported request carries.
const MAX_ARG: usize = 2048;

pub fn ioctl(p: &Process, f: &File, a: &AudioFile, request: u64, arg: u64) -> SysResult {
    let req = request as u32;
    if req == audio::SNDCTL_DSP_NONBLOCK {
        f.set_flags(f.flags() | crate::fs::O_NONBLOCK);
        return Ok(0);
    }
    if req == 0x541b {
        // FIONREAD
        let n = a.readable_bytes().ok_or(ENOTTY)?;
        return uwrite(p, arg, &(n as u32).to_le_bytes()).map(|_| 0);
    }
    if req == audio::PCM_WRITEI_FRAMES || req == audio::PCM_READI_FRAMES {
        return xfer(p, f, a, req, arg);
    }
    if req == audio::CTL_ELEM_LIST {
        return elem_list(p, arg);
    }
    if req == audio::TLV_READ {
        return tlv_read(p, arg);
    }
    let (dir, size) = (req >> 30, (req >> 16 & 0x3fff) as usize);
    if size > MAX_ARG {
        return Err(EINVAL);
    }
    let mut buf = alloc::vec![0u8; size.max(4)];
    // Some read-direction requests (PCM_NEXT_DEVICE) take input as well.
    if dir != 0 && size > 0 {
        uread(p, arg, &mut buf[..size])?;
    }
    let ret = audio::ioctl(a, req, &mut buf)?;
    if dir & 2 != 0 && size > 0 {
        uwrite(p, arg, &buf[..size])?;
    }
    Ok(ret as u64)
}

/// `SNDRV_PCM_IOCTL_WRITEI_FRAMES` / `READI_FRAMES`: `struct snd_xferi { long result; void *buf; unsigned long frames; }`.
fn xfer(p: &Process, f: &File, a: &AudioFile, req: u32, arg: u64) -> SysResult {
    let _ = a;
    let mut x = [0u8; 24];
    uread(p, arg, &mut x)?;
    let (buf, frames) = (u64::from_le_bytes(x[8..16].try_into().unwrap()), u64::from_le_bytes(x[16..24].try_into().unwrap()));
    let write = req == audio::PCM_WRITEI_FRAMES;
    let ufb = audio::user_frame_bytes(if write { crate::drivers::hda::Dir::Out } else { crate::drivers::hda::Dir::In });
    let nonblock = f.flags() & crate::fs::O_NONBLOCK != 0;
    let mut done = 0u64;
    let mut result: Result<(), Errno> = Ok(());
    // In chunks, so a huge request never needs a huge kernel buffer.
    while done < frames {
        let n = (frames - done).min((65536 / ufb) as u64) as usize;
        let mut data = alloc::vec![0u8; n * ufb];
        let at = buf.wrapping_add(done * ufb as u64);
        let r = if write {
            uread(p, at, &mut data).and_then(|_| audio::pcm_write(a, &data, nonblock))
        } else {
            audio::pcm_read(a, &mut data, nonblock).and_then(|got| uwrite(p, at, &data[..got * ufb]).map(|_| got))
        };
        match r {
            Ok(got) => {
                done += got as u64;
                if got < n {
                    break; // short: non-blocking, or interrupted
                }
            }
            Err(e) => {
                result = Err(e);
                break;
            }
        }
    }
    // result: frames transferred, or a negative errno when nothing was
    let res: i64 = match result {
        Err(e) if done == 0 => -(e.0 as i64),
        _ => done as i64,
    };
    uwrite(p, arg, &res.to_le_bytes())?;
    if res < 0 { Err(Errno(-res as i32)) } else { Ok(0) }
}

/// `SNDRV_CTL_IOCTL_TLV_READ`: `struct snd_ctl_tlv { numid; length; tlv[] }`; the array follows the
/// 8-byte header, which is all the request number says.
fn tlv_read(p: &Process, arg: u64) -> SysResult {
    let mut h = [0u8; 8];
    uread(p, arg, &mut h)?;
    let (numid, length) = (u32::from_le_bytes(h[0..4].try_into().unwrap()), u32::from_le_bytes(h[4..8].try_into().unwrap()));
    let tlv = audio::tlv_read(numid)?;
    if (length as usize) < 16 {
        return Err(ENOSPC);
    }
    let mut out = [0u8; 16];
    for (i, w) in tlv.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
    uwrite(p, arg + 8, &out).map(|_| 0)
}

/// `SNDRV_CTL_IOCTL_ELEM_LIST`: fills the caller's array with element ids.
fn elem_list(p: &Process, arg: u64) -> SysResult {
    let mut l = [0u8; 80];
    uread(p, arg, &mut l)?;
    let (offset, space) = (u32::from_le_bytes(l[0..4].try_into().unwrap()) as usize, u32::from_le_bytes(l[4..8].try_into().unwrap()) as usize);
    let pids = u64::from_le_bytes(l[16..24].try_into().unwrap());
    let ids = audio::elem_list()?;
    let mut out = alloc::vec![0u8; 0];
    let mut used = 0usize;
    for (i, (numid, name)) in ids.iter().enumerate() {
        if i >= offset && used < space.min(1024) {
            let at = out.len();
            out.resize(at + 64, 0);
            audio::put_elem_id(&mut out, at, *numid, name.as_str());
            used += 1;
        }
    }
    if !out.is_empty() {
        uwrite(p, pids, &out)?;
    }
    l[8..12].copy_from_slice(&(used as u32).to_le_bytes());
    l[12..16].copy_from_slice(&(ids.len() as u32).to_le_bytes());
    uwrite(p, arg, &l)?;
    Ok(0)
}

/// `mmap` of a sound device: the PCM buffer (device memory, like the frame buffer).
pub fn mmap(a: &AudioFile, offset: u64, exec: bool) -> Result<Backing, Errno> {
    if offset % PAGE_SIZE != 0 || exec {
        return Err(EINVAL);
    }
    let (base, len) = audio::mmap_region(a, offset)?;
    Ok(Backing::Device { base, len, name: "/dev/snd/pcm".into(), keep: None, hold: None, segs: None, cache: None })
}
