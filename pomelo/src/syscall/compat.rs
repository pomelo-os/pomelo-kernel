// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Syscalls newer userland (glibc 2.44, coreutils 9.x, util-linux 2.42) asks for before it falls back:
//! `statx`, the xattr family (answered "not supported", which every caller tolerates), `sethostname`.

use super::*;
use crate::sync::Spinlock;

static HOSTNAME: Spinlock<String> = Spinlock::new(String::new());

pub fn hostname() -> String {
    let h = HOSTNAME.lock();
    if h.is_empty() { String::from("pomelo") } else { h.clone() }
}

/// `sethostname(name, len)` (root only; 64 bytes at most, as `utsname` holds).
pub fn sys_sethostname(p: &Process, name: u64, len: u64) -> SysResult {
    if p.cred.lock().euid != 0 {
        return Err(EPERM);
    }
    if len > 64 {
        return Err(EINVAL);
    }
    let bytes = uread_bytes(p, name, len as usize)?;
    let s = core::str::from_utf8(&bytes).map_err(|_| EINVAL)?;
    if s.bytes().any(|b| b == 0 || b.is_ascii_control()) {
        return Err(EINVAL);
    }
    *HOSTNAME.lock() = String::from(s);
    Ok(0)
}

fn uread_bytes(p: &Process, addr: u64, len: usize) -> Result<Vec<u8>, Errno> {
    let mut v = alloc::vec![0u8; len];
    if len > 0 {
        super::uread(p, addr, &mut v)?;
    }
    Ok(v)
}

/// `statx(dirfd, path, flags, mask, buf)`: built from the same data as `stat`, so both agree.
pub fn sys_statx(p: &Process, dirfd: u64, path: u64, flags: u64, _mask: u64, buf: u64) -> SysResult {
    const AT_STATX_SYNC_TYPE: u64 = 0x6000;
    const KNOWN: u64 = AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH | 0x800 /* AT_NO_AUTOMOUNT */ | AT_STATX_SYNC_TYPE;
    if flags & !KNOWN != 0 {
        return Err(EINVAL);
    }
    let path = uread_path(p, path)?;
    let st: [u8; 144] = if path.is_empty() && flags & AT_EMPTY_PATH != 0 {
        file(p, dirfd)?.stat()
    } else {
        let base = at_base(p, dirfd)?;
        fs::stat_path(&base, &path, flags & AT_SYMLINK_NOFOLLOW == 0)?
    };
    let le = |o: usize, n: usize| -> u64 {
        let mut b = [0u8; 8];
        b[..n].copy_from_slice(&st[o..o + n]);
        u64::from_le_bytes(b)
    };
    let mut x = [0u8; 256];
    let put = |x: &mut [u8; 256], o: usize, v: u64, n: usize| x[o..o + n].copy_from_slice(&v.to_le_bytes()[..n]);
    put(&mut x, 0, 0x7ff, 4); // STATX_BASIC_STATS
    put(&mut x, 4, le(56, 8), 4); // blksize
    put(&mut x, 16, le(16, 8), 4); // nlink
    put(&mut x, 20, le(28, 4), 4);
    put(&mut x, 24, le(32, 4), 4);
    put(&mut x, 28, le(24, 4), 2); // mode
    put(&mut x, 32, le(8, 8), 8); // ino
    put(&mut x, 40, le(48, 8), 8); // size
    put(&mut x, 48, le(64, 8), 8); // blocks
    for (dst, src) in [(64usize, 72usize), (96, 104), (112, 88)] {
        // atime, ctime, mtime
        put(&mut x, dst, le(src, 8), 8);
        put(&mut x, dst + 8, le(src + 8, 8), 4);
    }
    let rdev = le(40, 8);
    put(&mut x, 128, (rdev >> 8) & 0xfff, 4);
    put(&mut x, 132, rdev & 0xff, 4);
    put(&mut x, 136, 0, 4);
    put(&mut x, 140, le(0, 8), 4); // dev_minor: the file system's number
    uwrite(p, buf, &x).map(|_| 0)
}

/// xattrs are not implemented: reads see none, writes are refused.
pub fn sys_xattr(nr: u64) -> SysResult {
    match nr {
        191..=193 => Err(Errno(61)), // getxattr
        194..=196 => Ok(0),        // listxattr: empty list
        _ => Err(EOPNOTSUPP),         // set / remove
    }
}

/// Give back what the hostname holds (shutdown leak check).
pub fn reset() {
    *HOSTNAME.lock() = String::new();
}
