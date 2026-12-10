// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! The mount table: several file systems in one directory tree.
//!
//! The initramfs is the root.  `mount(2)` attaches another file system to an
//! existing directory: path lookup, on reaching that directory, continues in
//! the root of the mounted file system (see `ramfs::walk`).  Every file system
//! has its own device number (`st_dev`), hard links and renames do not cross
//! between them (`EXDEV`), and each can be mounted read-only or with
//! `nosuid` / `nodev` / `noexec`.
//!
//! Supported types: `tmpfs` (RAM), `ext2` / `ext3` / `ext4` (from a block
//! device; read-only with the built-in ext2 reader until the read/write
//! ext4 driver is in), and no-op acceptance of `proc` on `/proc` and
//! `devtmpfs` on `/dev`, which already exist.
//!
//! Only root may mount or unmount.  Mounts cannot be stacked on one directory,
//! bind mounts and `MNT_DETACH` are not implemented.

use super::backend::FsBackend;
use super::ramfs::{self, Dev, Inode, Kind};
use crate::drivers::block::{self, BlockDevice};
use crate::errno::*;
use crate::sync::Spinlock;
use crate::task;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

pub const MS_RDONLY: u64 = 1;
pub const MS_NOSUID: u64 = 2;
pub const MS_NODEV: u64 = 4;
pub const MS_NOEXEC: u64 = 8;
pub const MS_REMOUNT: u64 = 32;
pub const MS_BIND: u64 = 4096;
pub const MS_MOVE: u64 = 8192;
/// Flags this implementation stores and enforces.
const KNOWN_FLAGS: u64 = MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC;

const MNT_FORCE: u64 = 1;

struct Mount {
    dev: u32,
    source: String,
    /// Canonical path of the mount point.
    target: String,
    fstype: String,
    flags: u64,
    /// The directory mounted over (it keeps a pointer to `root`).
    mountpoint: Arc<Inode>,
    root: Arc<Inode>,
    backend: Option<Arc<dyn FsBackend>>,
    /// Index into `block::devices()` of the disk it uses, if any.
    disk: Option<usize>,
}

static MOUNTS: Spinlock<Vec<Mount>> = Spinlock::new(Vec::new());
static NEXT_DEV: AtomicU32 = AtomicU32::new(ramfs::ROOT_DEV + 1);
/// Disks used by something else than the mount table (the boot-time merge into `/`).
static CLAIMED: Spinlock<Vec<usize>> = Spinlock::new(Vec::new());

/// Mark a disk as in use so that it cannot also be mounted separately.
pub fn claim_disk(index: usize) {
    let mut claimed = CLAIMED.lock();
    if !claimed.contains(&index) {
        claimed.push(index);
    }
}

/// True if the disk is in use by something that is not a mount (RAID member, boot disk).
pub fn is_claimed(index: usize) -> bool {
    CLAIMED.lock().contains(&index)
}

/// True if a mounted file system uses block device `index`.
pub fn disk_in_use(index: usize) -> bool {
    MOUNTS.lock().iter().any(|m| m.disk == Some(index))
}

/// The mount flags of file system `dev` (0 for the root).
pub fn flags_of(dev: u32) -> u64 {
    if dev == ramfs::ROOT_DEV {
        return 0;
    }
    MOUNTS.lock().iter().find(|m| m.dev == dev).map_or(0, |m| m.flags)
}

/// File-system type name of the mount with device number `dev`.
pub fn fstype_of(dev: u32) -> Option<String> {
    MOUNTS.lock().iter().find(|m| m.dev == dev).map(|m| m.fstype.clone())
}

/// (source, target, fstype, flags) of every mount, for /proc/mounts.
pub fn list() -> Vec<(String, String, String, u64)> {
    MOUNTS.lock().iter().map(|m| (m.source.clone(), m.target.clone(), m.fstype.clone(), m.flags)).collect()
}

/// Names of the file system types that can be mounted.
pub const TYPES: &[&str] = &["ext2", "ext3", "ext4", "vfat", "exfat", "ntfs", "btrfs", "squashfs", "iso9660", "hfsplus", "apfs", "pomelofs", "tmpfs", "fuse", "fuseblk"];

fn parse_mode(data: &str) -> Option<u32> {
    data.split(',').find_map(|opt| opt.strip_prefix("mode=")).and_then(|m| u32::from_str_radix(m, 8).ok())
}

/// The block device `source` names.
fn disk_of(source: &str, cwd: &str) -> Result<(usize, Arc<dyn BlockDevice>), Errno> {
    let node = ramfs::lookup(cwd, source, true)?;
    let Kind::Dev(Dev::Block(index)) = &node.inode.kind else { return Err(ENOTBLK) };
    let index = *index as usize;
    let disk = block::devices().get(index).cloned().ok_or(ENXIO)?;
    Ok((index, disk))
}

/// `mount(2)`.
pub fn mount(source: &str, target: &str, fstype: &str, flags: u64, data: &str, cwd: &str) -> Result<(), Errno> {
    if task::fs_cred().is_some_and(|c| c.euid != 0) {
        return Err(EPERM);
    }
    if flags & MS_BIND != 0 {
        return Err(EINVAL);
    }
    if flags & MS_MOVE != 0 {
        return move_mount(source, target, cwd);
    }
    // The control group tree is an overlay on /sys (fs::sysfs): "mounting" it where it is succeeds.
    if fstype == "cgroup2" && super::proc_path(cwd, target).is_some_and(|p| p == super::sysfs::CGROUP_ROOT) {
        return Ok(());
    }
    let found = ramfs::lookup(cwd, target, true)?;
    if flags & MS_REMOUNT != 0 {
        return remount(&found.path, flags);
    }
    if !found.inode.is_dir() {
        return Err(ENOTDIR);
    }
    let canonical = found.path.clone();
    // Types that exist already: accept the mount the usual boot scripts do.
    match (fstype, canonical.as_str()) {
        ("proc", "/proc") | ("devtmpfs", "/dev") | ("sysfs", "/sys") => return Ok(()),
        // One devpts instance exists, in /dev/pts; the options only tune the nodes new ptys get.
        ("devpts", "/dev/pts") => {
            super::pty::configure(data);
            return Ok(());
        }
        ("proc" | "devtmpfs" | "sysfs" | "devpts" | "cgroup2" | "mqueue", _) => return Err(ENODEV),
        _ => {}
    }
    if canonical == "/" {
        return Err(EBUSY);
    }
    if MOUNTS.lock().iter().any(|m| m.target == canonical) {
        return Err(EBUSY);
    }
    // `-t auto` / no type: look at the device.  Recognised-but-unsupported kinds say so.
    let detected;
    let fstype = if fstype.is_empty() || fstype == "auto" {
        let (_, device) = disk_of(source, cwd)?;
        let found = crate::fs::probe::probe(&*device);
        let kind = found.as_ref().map_or("", |p| p.kind);
        match crate::fs::probe::mount_type(kind) {
            Some(t) => {
                detected = t;
                detected
            }
            None => {
                println!("mount: {}: {}", source, crate::fs::probe::unsupported_reason(kind));
                return Err(if kind.is_empty() { EINVAL } else { ENODEV });
            }
        }
    } else {
        if fstype == "xfs" {
            println!("mount: {}", crate::fs::probe::unsupported_reason(fstype));
        }
        fstype
    };
    let dev = NEXT_DEV.fetch_add(1, Ordering::Relaxed);
    let flags = flags & KNOWN_FLAGS;

    let (root, backend, disk, flags) = match fstype {
        "tmpfs" => {
            let mode = parse_mode(data).unwrap_or(0o1777);
            (Inode::new_on(ramfs::new_dir(), mode, dev)?, None, None, flags)
        }
        "vfat" | "msdos" | "fat" | "fat32" => {
            let (index, device) = disk_of(source, cwd)?;
            if CLAIMED.lock().contains(&index) || MOUNTS.lock().iter().any(|m| m.disk.is_some_and(|d| crate::drivers::part::related(d, index))) {
                return Err(EBUSY);
            }
            let (root, backend) = crate::fs::fat::mount(device, flags & MS_RDONLY != 0, dev)?;
            (root, Some(backend), Some(index), flags)
        }
        "ntfs" | "ntfs3" => {
            let (index, device) = disk_of(source, cwd)?;
            if CLAIMED.lock().contains(&index) || MOUNTS.lock().iter().any(|m| m.disk.is_some_and(|d| crate::drivers::part::related(d, index))) {
                return Err(EBUSY);
            }
            // Read-only: writing NTFS would need $LogFile handling that is not implemented.
            let (root, backend) = crate::fs::ntfs::mount(device, dev)?;
            (root, Some(backend), Some(index), flags | MS_RDONLY)
        }
        "apfs" => {
            let (index, device) = disk_of(source, cwd)?;
            if CLAIMED.lock().contains(&index) || MOUNTS.lock().iter().any(|m| m.disk.is_some_and(|d| crate::drivers::part::related(d, index))) {
                return Err(EBUSY);
            }
            // Read-only: nothing writes APFS; `-o vol=N` picks the volume of the container.
            let (root, backend) = crate::fs::apfs::mount(device, dev, data)?;
            (root, Some(backend), Some(index), flags | MS_RDONLY)
        }
        "hfsplus" | "hfs+" | "hfsx" => {
            let (index, device) = disk_of(source, cwd)?;
            if CLAIMED.lock().contains(&index) || MOUNTS.lock().iter().any(|m| m.disk.is_some_and(|d| crate::drivers::part::related(d, index))) {
                return Err(EBUSY);
            }
            // Read-only: the journal is not replayed and nothing writes HFS+.
            let (root, backend) = crate::fs::hfsplus::mount(device, dev)?;
            (root, Some(backend), Some(index), flags | MS_RDONLY)
        }
        "iso9660" => {
            let (index, device) = disk_of(source, cwd)?;
            if CLAIMED.lock().contains(&index) || MOUNTS.lock().iter().any(|m| m.disk.is_some_and(|d| crate::drivers::part::related(d, index))) {
                return Err(EBUSY);
            }
            let (root, backend) = crate::fs::iso9660::mount(device, dev)?;
            (root, Some(backend), Some(index), flags | MS_RDONLY)
        }
        "squashfs" => {
            // An image in a regular file (also `-o loop`) is read through that file's page cache; otherwise a block device.
            let image = ramfs::lookup(cwd, source, true).ok().filter(|r| matches!(r.inode.kind, Kind::File(_)));
            if let Some(image) = image {
                let (root, backend) = crate::fs::squashfs::mount_file(image.inode, dev)?;
                (root, Some(backend), None, flags | MS_RDONLY)
            } else {
                let (index, device) = disk_of(source, cwd)?;
                if CLAIMED.lock().contains(&index) || MOUNTS.lock().iter().any(|m| m.disk.is_some_and(|d| crate::drivers::part::related(d, index))) {
                    return Err(EBUSY);
                }
                let (root, backend) = crate::fs::squashfs::mount(device, dev)?;
                (root, Some(backend), Some(index), flags | MS_RDONLY)
            }
        }
        "btrfs" => {
            let (index, device) = disk_of(source, cwd)?;
            if CLAIMED.lock().contains(&index) || MOUNTS.lock().iter().any(|m| m.disk.is_some_and(|d| crate::drivers::part::related(d, index))) {
                return Err(EBUSY);
            }
            let (root, backend) = crate::fs::btrfs::mount(device, dev)?;
            (root, Some(backend), Some(index), flags | MS_RDONLY)
        }
        "exfat" => {
            let (index, device) = disk_of(source, cwd)?;
            if CLAIMED.lock().contains(&index) || MOUNTS.lock().iter().any(|m| m.disk.is_some_and(|d| crate::drivers::part::related(d, index))) {
                return Err(EBUSY);
            }
            let (root, backend) = crate::fs::exfat::mount(device, flags & MS_RDONLY != 0, dev)?;
            let flags = if backend.read_only() { flags | MS_RDONLY } else { flags };
            (root, Some(backend), Some(index), flags)
        }
        "pomelofs" => {
            let (index, device) = disk_of(source, cwd)?;
            // Several subvolumes of one device may be mounted at once; anything else on it is a conflict.
            if CLAIMED.lock().contains(&index) || MOUNTS.lock().iter().any(|m| m.disk.is_some_and(|d| crate::drivers::part::related(d, index) && (d != index || m.fstype != "pomelofs"))) {
                return Err(EBUSY);
            }
            let (root, backend) = crate::fs::pomelofs::mount(device, flags & MS_RDONLY != 0, dev, data)?;
            (root, Some(backend), Some(index), flags)
        }
        "ext2" | "ext3" | "ext4" => {
            let (index, device) = disk_of(source, cwd)?;
            if CLAIMED.lock().contains(&index) || MOUNTS.lock().iter().any(|m| m.disk.is_some_and(|d| crate::drivers::part::related(d, index))) {
                return Err(EBUSY);
            }
            mount_ext(index, device, dev, flags, &canonical, &found.inode)?
        }
        // A file system served by a user-space process through /dev/fuse (fs/fuse.rs).
        t if t == "fuse" || t == "fuseblk" || t.starts_with("fuse.") => {
            let (root, backend, flags) = crate::fs::fuse::mount(data, flags, dev)?;
            (root, Some(backend), None, flags)
        }
        _ => return Err(ENODEV),
    };
    if flags & MS_RDONLY != 0 {
        ramfs::set_read_only(dev, true);
    }
    // The tree of a read-only mount is complete; make it reachable.  (mount_ext
    // has already attached the root of file systems that build their tree
    // through the path.)
    *found.inode.mounted.lock() = Some(root.clone());
    MOUNTS.lock().push(Mount {
        dev,
        source: String::from(if source.is_empty() { fstype } else { source }),
        target: canonical,
        fstype: String::from(fstype),
        flags,
        mountpoint: found.inode,
        root,
        backend,
        disk,
    });
    Ok(())
}

/// Mount an ext2/3/4 file system.  Returns (root, backend, disk index, effective flags).
fn mount_ext(
    index: usize,
    disk: Arc<dyn BlockDevice>,
    dev: u32,
    flags: u64,
    canonical: &str,
    mountpoint: &Arc<Inode>,
) -> Result<(Arc<Inode>, Option<Arc<dyn FsBackend>>, Option<usize>, u64), Errno> {
    // The read/write ext2/3/4 driver builds the tree itself.
    let _ = (canonical, mountpoint);
    match crate::fs::ext4::mount(disk, flags & MS_RDONLY != 0, dev) {
        Ok((root, backend)) => {
            let flags = if backend.read_only() { flags | MS_RDONLY } else { flags };
            Ok((root, Some(backend), Some(index), flags))
        }
        Err(e) => Err(if e == ENODEV { EINVAL } else { e }), // wrong file-system type or damaged
    }
}

fn remount(target: &str, flags: u64) -> Result<(), Errno> {
    let mut mounts = MOUNTS.lock();
    let m = mounts.iter_mut().find(|m| m.target == target).ok_or(EINVAL)?;
    if m.backend.is_some() || m.disk.is_some() {
        // A disk file system cannot change between read-only and writable yet.
        return if (flags & MS_RDONLY != 0) == (m.flags & MS_RDONLY != 0) { Ok(()) } else { Err(EBUSY) };
    }
    m.flags = flags & KNOWN_FLAGS;
    ramfs::set_read_only(m.dev, flags & MS_RDONLY != 0);
    Ok(())
}

/// Is anything using file system `dev` (open files, working directories,
/// running programs, mounts on top of it)?
fn in_use(dev: u32, target: &str, nested: &[(u32, String)]) -> bool {
    if nested.iter().any(|(mountpoint_dev, _)| *mountpoint_dev == dev) {
        return true;
    }
    let prefix = alloc::format!("{}/", target);
    task::any_process(|p| {
        let cwd = p.cwd.lock();
        if *cwd == target || cwd.starts_with(&prefix) {
            return true;
        }
        drop(cwd);
        p.files.lock().any_file(|f| f.dev() == Some(dev)) || p.mm.lock().as_ref().is_some_and(|mm| mm.uses_dev(dev))
    })
}

/// `umount2(2)`.
pub fn umount(target: &str, flags: u64, cwd: &str) -> Result<(), Errno> {
    if task::fs_cred().is_some_and(|c| c.euid != 0) {
        return Err(EPERM);
    }
    if flags & !MNT_FORCE != 0 {
        return Err(EINVAL); // lazy / expire unmounts are not supported
    }
    let found = ramfs::lookup(cwd, target, true)?;
    detach(&found.path, false)
}

/// Unmount the file system mounted on `target`.  `force` skips the busy check
/// (shutdown).
fn detach(target: &str, force: bool) -> Result<(), Errno> {
    let (dev, backend) = {
        let mounts = MOUNTS.lock();
        let m = mounts.iter().find(|m| m.target == target).ok_or(EINVAL)?;
        let nested: Vec<(u32, String)> =
            mounts.iter().map(|other| (other.mountpoint.dev, other.target.clone())).collect();
        // an image file of a squashfs mount lives on this file system
        if !force && (in_use(m.dev, &m.target, &nested) || crate::fs::squashfs::backing_busy(m.dev)) {
            return Err(EBUSY);
        }
        (m.dev, m.backend.clone())
    };
    // Everything the file system has cached goes to disk first; if that
    // fails the mount stays and the caller sees the error.
    let flushed = ramfs::writeback_all(Some(dev)).and_then(|_| backend.as_ref().map_or(Ok(()), |b| b.sync()));
    if flushed.is_err() && !force {
        return flushed;
    }
    let mount = {
        let mut mounts = MOUNTS.lock();
        let index = mounts.iter().position(|m| m.target == target).ok_or(EINVAL)?;
        mounts.remove(index)
    };
    *mount.mountpoint.mounted.lock() = None;
    ramfs::set_read_only(dev, false);
    let Mount { root, backend, disk, .. } = mount;
    drop(root); // the tree goes away; unlinked-but-open files are released now
    if let Some(backend) = backend {
        let _ = backend.sync();
        backend.unmount();
    }
    let _ = disk;
    Ok(())
}

/// `sync(2)`: all dirty file data and all file system metadata.
pub fn sync_all() -> Result<(), Errno> {
    let mut result = ramfs::writeback_all(None);
    let backends: Vec<Arc<dyn FsBackend>> = MOUNTS.lock().iter().filter_map(|m| m.backend.clone()).collect();
    for backend in backends {
        if let Err(e) = backend.sync() {
            result = result.and(Err(e));
        }
    }
    result
}

/// Unmount everything (shutdown), newest mount first.
pub fn shutdown() {
    loop {
        let Some(target) = MOUNTS.lock().last().map(|m| m.target.clone()) else { break };
        if detach(&target, true).is_err() {
            break;
        }
    }
    *MOUNTS.lock() = Vec::new();
    *CLAIMED.lock() = Vec::new(); // release the allocation too (leak check)
}

/// `mount(MS_MOVE)`: re-attach `source` (a mount point, or a plain directory such as the
/// initramfs's /dev) below `target`.  Exists so the early-userspace stage can carry
/// /dev over to the new root before `pivot_root`.
fn move_mount(source: &str, target: &str, cwd: &str) -> Result<(), Errno> {
    let src = ramfs::lookup(cwd, source, true)?;
    let dst = ramfs::lookup(cwd, target, true)?;
    if !src.inode.is_dir() || !dst.inode.is_dir() || src.path == "/" || dst.inode.mounted.lock().is_some() {
        return Err(EINVAL);
    }
    if dst.path == src.path || dst.path.starts_with(&alloc::format!("{}/", src.path)) {
        return Err(EINVAL); // would move a tree below itself
    }
    let mut mounts = MOUNTS.lock();
    if let Some(m) = mounts.iter_mut().find(|m| m.target == src.path) {
        // An existing mount: its root stays, only the attachment point changes.
        let old_point = core::mem::replace(&mut m.mountpoint, dst.inode.clone());
        *old_point.mounted.lock() = None;
        *dst.inode.mounted.lock() = Some(m.root.clone());
        let old = m.target.clone();
        m.target = dst.path.clone();
        let (old_prefix, new_prefix) = (alloc::format!("{old}/"), dst.path.clone());
        for other in mounts.iter_mut().filter(|o| o.target.starts_with(&old_prefix)) {
            other.target = alloc::format!("{}/{}", new_prefix, &other.target[old_prefix.len()..]);
        }
        return Ok(());
    }
    // A plain directory of the current tree (not a mount): it becomes a pseudo mount so that
    // `umount`/shutdown can drop the attachment again.  Its dev stays the initramfs's.
    *dst.inode.mounted.lock() = Some(src.inode.clone());
    mounts.push(Mount {
        dev: src.inode.dev,
        source: String::from("movedir"),
        target: dst.path,
        fstype: String::from("devtmpfs"),
        flags: 0,
        mountpoint: dst.inode,
        root: src.inode,
        backend: None,
        disk: None,
    });
    Ok(())
}

/// `pivot_root(new_root, put_old)`: the mount at `new_root` becomes `/`; the old root is
/// attached at `put_old` (a directory inside the new root) so that it can be unmounted later.
pub fn pivot_root(new_root: &str, put_old: &str, cwd: &str) -> Result<(), Errno> {
    if task::fs_cred().is_some_and(|c| c.euid != 0) {
        return Err(EPERM);
    }
    let new = ramfs::lookup(cwd, new_root, true)?;
    let old = ramfs::lookup(cwd, put_old, true)?;
    let prefix = alloc::format!("{}/", new.path);
    if !old.inode.is_dir() || !old.path.starts_with(&prefix) || old.inode.mounted.lock().is_some() {
        return Err(EINVAL);
    }
    let put_old_rel = String::from(&old.path[new.path.len()..]); // "/oldroot"
    let mut mounts = MOUNTS.lock();
    let index = mounts.iter().position(|m| m.target == new.path).ok_or(EINVAL)?;
    // The mount of the new root becomes the root mount: it is attached to nothing any more.
    let dir_in_old_tree = mounts[index].mountpoint.clone();
    *dir_in_old_tree.mounted.lock() = None;
    let new_root_inode = mounts[index].root.clone();
    for (i, m) in mounts.iter_mut().enumerate() {
        if i == index {
            m.target = String::from("/");
        } else if let Some(rest) = m.target.strip_prefix(&prefix) {
            m.target = alloc::format!("/{rest}"); // already below the new root
        } else {
            m.target = alloc::format!("{}{}", put_old_rel, m.target); // part of the old tree
        }
    }
    let old_root = ramfs::swap_root(new_root_inode);
    *old.inode.mounted.lock() = Some(old_root.clone());
    mounts.push(Mount {
        dev: ramfs::ROOT_DEV,
        source: String::from("rootfs"),
        target: put_old_rel,
        fstype: String::from("rootfs"),
        flags: 0,
        mountpoint: old.inode,
        root: old_root,
        backend: None,
        disk: None,
    });
    Ok(())
}

/// `/proc/<pid>/mountinfo` (what `df`, `findmnt` and libmount read first).
pub fn mountinfo() -> String {
    use core::fmt::Write;
    let mut s = String::new();
    let mounts = MOUNTS.lock();
    if !mounts.iter().any(|m| m.target == "/") {
        let _ = writeln!(s, "1 0 0:{} / / rw - rootfs rootfs rw", ramfs::ROOT_DEV);
    }
    let _ = writeln!(s, "2 1 0:0 / /proc rw,nosuid,nodev,noexec - proc proc rw");
    for (i, m) in mounts.iter().enumerate() {
        let opts = if m.flags & MS_RDONLY != 0 { "ro" } else { "rw" };
        let parent = if m.target == "/" { 0 } else { 1 };
        let _ = writeln!(s, "{} {} 0:{} / {} {} - {} {} {}", 10 + i, parent, m.dev, m.target, opts, m.fstype, m.source, opts);
    }
    s
}
