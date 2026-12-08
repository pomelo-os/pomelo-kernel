// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Per-mount flags (MS_RDONLY, MS_NOSUID, MS_NODEV, MS_NOEXEC) and their enforcement.
//!
//! The file system tree (`fs::MOUNTS`) knows nothing about flags; this table maps the normalised global path of a
//! mount point to its flags.  A path belongs to the mount with the longest matching path prefix.  Nothing is
//! registered at boot (the initramfs root and /proc, /dev have no flags), so every check starts with one atomic load
//! of `ANY` and costs nothing until someone mounts with flags.  Checks are made only where the flag matters: exec
//! (noexec, nosuid), mmap(PROT_EXEC) of a file (noexec), opening a device node (nodev), creating or writing files on a
//! mount that was remounted read-only.

use crate::errno::*;
use crate::sync::Spinlock;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering::Relaxed};

pub const MS_RDONLY: u32 = 1;
pub const MS_NOSUID: u32 = 2;
pub const MS_NODEV: u32 = 4;
pub const MS_NOEXEC: u32 = 8;
pub const MS_REMOUNT: u32 = 32;
/// Flags that this table stores.
pub const STORED: u32 = MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC;

struct Ent {
    path: String,
    flags: u32,
    /// The file system itself can be written (the device was opened read-write): only then a remount may clear MS_RDONLY.
    fs_rw: bool,
}

static TABLE: Spinlock<Vec<Ent>> = Spinlock::new(Vec::new());
/// Some mount has a non-zero flag set.
static ANY: AtomicBool = AtomicBool::new(false);
/// Some mount is read-only through the table (needed for write-side checks of mounts whose fs is writable).
static ANY_RO: AtomicBool = AtomicBool::new(false);

fn refresh(t: &[Ent]) {
    ANY.store(t.iter().any(|e| e.flags & (MS_NOSUID | MS_NODEV | MS_NOEXEC) != 0), Relaxed);
    ANY_RO.store(t.iter().any(|e| e.flags & MS_RDONLY != 0 && e.fs_rw), Relaxed);
}

/// A mount succeeded at `path` with `flags` (`fs_rw`: the file system is writable at device level).
pub fn register(path: &str, flags: u32, fs_rw: bool) {
    let mut t = TABLE.lock();
    t.retain(|e| e.path != path);
    t.push(Ent { path: String::from(path), flags: flags & STORED, fs_rw });
    refresh(&t);
}

pub fn unregister(path: &str) {
    let mut t = TABLE.lock();
    t.retain(|e| e.path != path);
    refresh(&t);
}

/// MS_REMOUNT: change the flags of the mount at `path` (EINVAL when it is not a mount point we know).
pub fn remount(path: &str, flags: u32) -> Result<(), Errno> {
    let mut t = TABLE.lock();
    let Some(e) = t.iter_mut().find(|e| e.path == path) else { return Err(EINVAL) };
    if flags & MS_RDONLY == 0 && e.flags & MS_RDONLY != 0 && !e.fs_rw {
        return Err(EROFS); // the device was opened read-only: it cannot become writable
    }
    e.flags = flags & STORED;
    refresh(&t);
    Ok(())
}

/// Flags of the mount that contains the global path `path` (0 when none has any).
pub fn flags_of(path: &str) -> u32 {
    if !ANY.load(Relaxed) && !ANY_RO.load(Relaxed) {
        return 0;
    }
    let t = TABLE.lock();
    let mut best: Option<&Ent> = None;
    for e in t.iter() {
        let inside = path == e.path || (path.starts_with(e.path.as_str()) && (e.path == "/" || path.as_bytes().get(e.path.len()) == Some(&b'/')));
        if inside && best.map_or(true, |b| e.path.len() > b.path.len()) {
            best = Some(e);
        }
    }
    best.map_or(0, |e| e.flags)
}

/// exec: refuse programs on MS_NOEXEC mounts.
pub fn check_exec(path: &str) -> Result<(), Errno> {
    if flags_of(path) & MS_NOEXEC != 0 {
        crate::audit::deny("noexec", 0);
        return Err(EACCES);
    }
    Ok(())
}

/// open of a device node: refuse on MS_NODEV mounts.
pub fn check_dev(path: &str) -> Result<(), Errno> {
    if flags_of(path) & MS_NODEV != 0 {
        crate::audit::deny("nodev", 0);
        return Err(EACCES);
    }
    Ok(())
}

/// create / write / truncate below `path` on a mount remounted read-only.
#[inline]
pub fn check_write(path: &str) -> Result<(), Errno> {
    if ANY_RO.load(Relaxed) && flags_of(path) & MS_RDONLY != 0 {
        return Err(EROFS);
    }
    Ok(())
}

/// `/proc/mounts` lines: replace the options field (4th) of the line of a mount we track by the current flags.
pub fn decorate(desc: &str) -> String {
    let mut f = desc.split(' ');
    let (src, path, ty, _opts) = (f.next(), f.next(), f.next(), f.next());
    let rest: Vec<&str> = f.collect();
    let (Some(src), Some(path), Some(ty)) = (src, path, ty) else { return String::from(desc) };
    let t = TABLE.lock();
    let Some(e) = t.iter().find(|e| e.path == path) else { return String::from(desc) };
    let mut o = String::from(if e.flags & MS_RDONLY != 0 || !e.fs_rw { "ro" } else { "rw" });
    for (bit, name) in [(MS_NOSUID, "nosuid"), (MS_NODEV, "nodev"), (MS_NOEXEC, "noexec")] {
        if e.flags & bit != 0 {
            o.push(',');
            o.push_str(name);
        }
    }
    let mut s = alloc::format!("{src} {path} {ty} {o}");
    for r in rest {
        s.push(' ');
        s.push_str(r);
    }
    s
}
