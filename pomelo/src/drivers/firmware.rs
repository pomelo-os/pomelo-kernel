// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Device firmware from the root file system: `/lib/firmware/<name>`, as on Linux.
//!
//! `request()` never panics and never blocks on a missing file: drivers carry on without the
//! blob and say so in the boot log.  Names are relative paths such as `rtl_nic/rtl8168e-1.fw`;
//! the files must be uncompressed (distributions ship `.zst`: run `zstd -d` once).
//!
//! The root file system is mounted AFTER the PCI drivers have probed, so a probe-time request
//! only sees what the initramfs contains.  Drivers that can use firmware late therefore retry
//! from `drivers::mount_disk()` (see `r8168::late_firmware`).

use crate::errno::*;
use crate::fs::File;
use alloc::string::String;
use alloc::vec::Vec;

/// Firmware blobs are small (RTL8168: a few KiB); anything bigger is not a blob.
pub const MAX_SIZE: usize = 1 << 20;
pub const DIR: &str = "/lib/firmware/";

#[derive(Debug, PartialEq, Eq)]
pub enum FwError {
    /// The name is not a plain relative path below the firmware directory.
    BadName,
    /// No such file (root file system not mounted yet, or the blob is not installed).
    NotFound,
    /// Not a regular file, empty, or bigger than [`MAX_SIZE`].
    BadFile,
    Io(i32),
}

impl core::fmt::Display for FwError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            FwError::BadName => write!(f, "invalid firmware name"),
            FwError::NotFound => write!(f, "file not found"),
            FwError::BadFile => write!(f, "not a usable regular file (empty, too big or not a file)"),
            FwError::Io(e) => write!(f, "read error (errno {e})"),
        }
    }
}

/// Accept `a/b.fw` style names only: no leading slash, no `..`, no empty or NUL-containing parts.
pub fn valid_name(name: &str) -> bool {
    !name.is_empty() && name.len() < 128 && !name.starts_with('/') && name.split('/').all(|p| !p.is_empty() && p != ".." && p != "." && !p.contains('\0'))
}

/// Read `/lib/firmware/<name>` completely.
pub fn request(name: &str) -> Result<Vec<u8>, FwError> {
    request_max(name, MAX_SIZE)
}

/// Does `/lib/firmware/<name>` exist (as anything)?
pub fn exists(name: &str) -> bool {
    if !valid_name(name) {
        return false;
    }
    let mut path = String::from(DIR);
    path.push_str(name);
    File::open("/", &path, 0, 0).is_ok()
}

/// Like [`request`] with a larger size limit (Bluetooth controller images run to a megabyte or two).
pub fn request_max(name: &str, max_size: usize) -> Result<Vec<u8>, FwError> {
    if !valid_name(name) {
        return Err(FwError::BadName);
    }
    let mut path = String::from(DIR);
    path.push_str(name);
    let file = match File::open("/", &path, 0, 0) {
        Ok(f) => f,
        Err(e) if e == ENOENT || e == ENOTDIR => return Err(FwError::NotFound),
        Err(e) => return Err(FwError::Io(e.0)),
    };
    // st_mode is at offset 24 of the x86-64 `struct stat`; S_IFREG = 0o100000.
    let st = file.stat();
    let mode = u32::from_le_bytes([st[24], st[25], st[26], st[27]]);
    if mode & 0o170000 != 0o100000 {
        return Err(FwError::BadFile);
    }
    let mut data = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match file.read_at(&mut buf, data.len() as u64) {
            Ok(0) => break,
            Ok(n) => {
                if data.len() + n > max_size {
                    return Err(FwError::BadFile);
                }
                data.extend_from_slice(&buf[..n.min(buf.len())]);
            }
            Err(e) => return Err(FwError::Io(e.0)),
        }
    }
    if data.is_empty() { Err(FwError::BadFile) } else { Ok(data) }
}
