// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Files, file descriptors and the system-call-facing file operations.

pub mod backend;
pub mod mount;
pub mod epoll;
pub mod eventfd;
pub mod ext2;
pub mod ext4;
pub mod btrfs;
pub mod iso9660;
pub mod exfat;
pub mod fat;
pub mod apfs;
pub mod hfsplus;
pub mod ntfs;
pub mod fuse;
pub mod squashfs;
pub mod probe;
pub mod pomelofs;
pub mod inotify;
pub mod pipe;
pub mod procfs;
pub mod procstat;
pub mod sysfs;
pub mod socket;
pub mod ramfs;
pub mod prefetch;
pub mod tty;
pub mod ldisc;
pub mod pty;

use crate::console;
use crate::drivers::block;
use crate::errno::*;
use crate::rng;
use crate::sync::Spinlock;
use crate::task::WaitQueue;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::any::Any;
use core::sync::atomic::{AtomicU32, Ordering};
use pipe::Pipe;
use ramfs::{Dev, Inode, Kind};

pub const O_ACCMODE: u32 = 0o3;
pub const O_WRONLY: u32 = 0o1;
pub const O_RDWR: u32 = 0o2;
pub const O_CREAT: u32 = 0o100;
pub const O_EXCL: u32 = 0o200;
pub const O_TRUNC: u32 = 0o1000;
pub const O_APPEND: u32 = 0o2000;
pub const O_NONBLOCK: u32 = 0o4000;
pub const O_DIRECTORY: u32 = 0o200000;
pub const O_NOFOLLOW: u32 = 0o400000;
/// Only a location: usable as a base for `*at` calls and (with O_NOFOLLOW) names a symlink itself.
pub const O_PATH: u32 = 0o10000000;
pub const O_CLOEXEC: u32 = 0o2000000;

/// Flags `fcntl(F_SETFL)` may change.
const SETTABLE_FLAGS: u32 = O_APPEND | O_NONBLOCK;
const MAX_FDS: usize = 1024;

// poll(2) / epoll event bits (the two ABIs use the same values).
pub const POLLIN: u32 = 0x1;
pub const POLLPRI: u32 = 0x2;
pub const POLLOUT: u32 = 0x4;
pub const POLLERR: u32 = 0x8;
pub const POLLHUP: u32 = 0x10;
pub const POLLNVAL: u32 = 0x20;
pub const POLLRDHUP: u32 = 0x2000;

/// Everything sleeping in poll/select/epoll_wait.  Any change in the
/// readiness of any file wakes them all to re-evaluate; simple, and wake-ups
/// are immediate rather than tick-quantised.
pub static POLL_WQ: WaitQueue = WaitQueue::new();

/// Report that some file's readiness may have changed.
pub fn notify() {
    POLL_WQ.wake_all();
}

/// A file that is not backed by an inode or a pipe: sockets, epoll instances,
/// eventfds, timerfds, signalfds, inotify instances, /proc snapshots.
pub trait FileObject: Send + Sync + 'static {
    fn read(&self, _out: &mut [u8], _nonblock: bool) -> Result<usize, Errno> {
        Err(EINVAL)
    }
    fn write(&self, _buf: &[u8], _nonblock: bool) -> Result<usize, Errno> {
        Err(EINVAL)
    }
    /// Current readiness as poll event bits.
    fn poll(&self) -> u32;
    /// `st_mode` reported by `fstat`.
    fn mode(&self) -> u32 {
        0o600
    }
    /// `st_rdev` reported by `fstat` (device nodes opened as objects; libdrm and Mesa map an fd to its sysfs entry with it).
    fn rdev(&self) -> u64 {
        0
    }
    /// `fstat` result, for objects that stand for a file with a name (device nodes opened as objects:
    /// `ttyname()` compares the descriptor's device and inode with the path's).
    fn stat(&self) -> Option<[u8; 144]> {
        None
    }
    /// What `/proc/<pid>/fd/N` links to, e.g. `anon_inode:[eventfd]`.
    fn label(&self) -> &'static str;
    /// Bytes available to read right now (`FIONREAD`), if meaningful.
    fn readable_bytes(&self) -> Option<usize> {
        None
    }
    /// Directory listing, for objects that are directories.
    fn getdents(&self, _max: usize) -> Result<Vec<u8>, Errno> {
        Err(ENOTDIR)
    }
    fn is_dir(&self) -> bool {
        false
    }
    fn seek(&self, _offset: i64, _whence: u64) -> Result<u64, Errno> {
        Err(ESPIPE)
    }
    /// The last descriptor referring to this open file description was closed.
    fn on_close(&self) {}
    /// Device-specific ioctl; `None` = not handled here (generic handling follows).
    fn ioctl(&self, _p: &crate::task::Process, _request: u64, _arg: u64) -> Option<Result<u64, Errno>> {
        None
    }
    fn as_any(&self) -> &dyn Any;
}

pub enum Node {
    Inode(Arc<Inode>),
    PipeRead(Arc<Pipe>),
    PipeWrite(Arc<Pipe>),
    Object(Arc<dyn FileObject>),
}

/// Files with a lock-free fast path for read/write (see [`File::fast_kind`]).
pub enum FastKind {
    Null { writable: bool, readable: bool },
    Zero { writable: bool, readable: bool },
    PipeRead(Arc<Pipe>),
    PipeWrite(Arc<Pipe>),
    /// A regular file of a memory-only file system (ramfs/tmpfs/memfd): see [`File::is_ram_regular`].
    Ram(Arc<File>),
}

/// An open file description (shared by `dup` and `fork`).
pub struct File {
    pub node: Node,
    pos: Spinlock<u64>,
    flags: AtomicU32,
    /// Canonical path at open time (used to resolve `*at` calls and `fchdir`).
    pub path: String,
}

impl Drop for File {
    fn drop(&mut self) {
        match &self.node {
            Node::PipeRead(p) => p.close_reader(),
            Node::PipeWrite(p) => p.close_writer(),
            Node::Object(o) => o.on_close(),
            Node::Inode(i) => {
                if matches!(i.kind, Kind::File(_)) && self.flags() & O_ACCMODE != 0 {
                    if let Some(f) = i.disk.as_ref().and_then(|l| l.fs.as_fuse()) {
                        f.close_flush(i); // write-back data goes to the server at close
                    }
                    self.inotify(inotify::IN_CLOSE_WRITE);
                }
            }
        }
        notify();
    }
}

/// Lexically resolve `path` against the directory `base` into an absolute
/// path without `.`, `..` or repeated slashes.  Symlinks are not consulted.
pub fn normalize(base: &str, path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    let sources: [&str; 2] = if path.starts_with('/') { ["", path] } else { [base, path] };
    for source in sources {
        for part in source.split('/') {
            match part {
                "" | "." => {}
                ".." => {
                    parts.pop();
                }
                p => parts.push(p),
            }
        }
    }
    let mut out = String::new();
    for p in &parts {
        out.push('/');
        out.push_str(p);
    }
    if out.is_empty() {
        out.push('/');
    }
    out
}

/// If `path` leads into /proc, the canonical /proc path; `None` for ordinary files.
pub fn proc_path(base: &str, path: &str) -> Option<String> {
    // A chroot()ed process has no /proc and /sys (they are overlays on the global path space, not directories of the tree).
    if crate::task::current_root().is_some() {
        return None;
    }
    // Cheap pre-check: only paths that can reach /proc are normalised.
    // chase()-style walks (systemd, libudev) open "/" and then "sys" relative to it.
    let from_root = base == "/" && (path.starts_with("sys") || path.starts_with("proc"));
    if !(path.starts_with("/proc") || base.starts_with("/proc") || path.starts_with("/sys") || base.starts_with("/sys") || path.contains("..") || from_root) {
        return None;
    }
    if path.starts_with("/sys") || base.starts_with("/sys") || (from_root && path.starts_with("sys")) {
        // /sys is full of symlinks: ".." must mean the real parent, so it is walked, not normalised.
        if let Some(p) = sysfs::walk(base, path) {
            return Some(p);
        }
    }
    let abs = normalize(base, path);
    procfs::covers(&abs).then(|| procfs::canonical(&abs))
}

/// `stat`/`lstat` by path, covering /proc as well as the real file system.
pub fn stat_path(base: &str, path: &str, follow: bool) -> Result<[u8; 144], Errno> {
    if path.is_empty() {
        return Err(ENOENT);
    }
    if let Some(abs) = proc_path(base, path) {
        if follow && let Some(target) = procfs::follow(&abs) {
            return stat_path("/", &target, true);
        }
        if abs == "/sys" || abs.starts_with("/sys/") {
            let (mode, size, ino) = sysfs::stat(&abs)?;
            let mut st = stat_bytes(ino, mode, size, 0);
            st[0..8].copy_from_slice(&sysfs::SYSFS_DEV.to_le_bytes());
            return Ok(st);
        }
        let node = procfs::lookup(&abs)?;
        return Ok(stat_bytes(0, procfs::mode(&node), 0, 0));
    }
    match ramfs::lookup(base, path, follow) {
        Ok(r) => Ok(stat_inode(&r.inode)),
        Err(_) if follow && let Some(target) = ramfs_proc_link(base, path) => stat_path("/", &target, true),
        Err(e) => Err(e),
    }
}

/// `stat`/`lstat` for the lock-free path (syscall/fast.rs): only a path that provably does not lead into /proc or /sys, whose walk
/// needs no FUSE server, in a process that is not chroot()ed.  Anything else (including every error) is `None`: the normal
/// `stat_path` then runs under the big lock and gives the same answer or the errno.
pub fn stat_path_nowait(base: &str, path: &str, follow: bool, proc: &crate::task::Process) -> Option<[u8; 144]> {
    if path.is_empty() {
        return None;
    }
    let from_root = base == "/" && (path.starts_with("sys") || path.starts_with("proc"));
    if path.starts_with("/proc") || base.starts_with("/proc") || path.starts_with("/sys") || base.starts_with("/sys") || path.contains("..") || from_root {
        return None;
    }
    if crate::task::current_root().is_some() {
        return None;
    }
    let inode = match ramfs::lookup_quick(base, path, follow, proc, None) {
        Some(i) => i,
        None => ramfs::lookup_nowait(base, path, follow)?,
    };
    if inode.disk.as_ref().is_some_and(|l| l.fs.as_fuse().is_some()) {
        return None;
    }
    Some(stat_inode(&inode))
}

/// `access`/`faccessat` for the lock-free path: Some(()) only when the walk succeeds and the permission is granted; every other outcome
/// (including a refusal, which needs the exact errno) declines.  Same pre-checks as [`stat_path_nowait`].
pub fn access_nowait(base: &str, path: &str, want: u32, eaccess: bool, proc: &crate::task::Process) -> Option<()> {
    if path.is_empty() {
        return None;
    }
    let from_root = base == "/" && (path.starts_with("sys") || path.starts_with("proc"));
    if path.starts_with("/proc") || base.starts_with("/proc") || path.starts_with("/sys") || base.starts_with("/sys") || path.contains("..") || from_root {
        return None;
    }
    if crate::task::current_root().is_some() {
        return None;
    }
    let inode = ramfs::lookup_quick(base, path, true, proc, None)?;
    if inode.disk.as_ref().is_some_and(|l| l.fs.as_fuse().is_some()) {
        return None;
    }
    ramfs::access_quick(&inode, proc, want, eaccess).then_some(())
}

/// `open(O_RDONLY)` of a regular file of the in-memory tree for the lock-free path (syscall/fast.rs).  Same refusals as
/// [`stat_path_nowait`], plus: anything but a plain regular file without a disk backing and seals, a file of 32 MiB or more (the
/// prefetch hook looks at those), and no read permission.  The returned file is exactly what `File::open` would have made.
pub fn open_nowait(base: &str, path: &str, flags: u32, proc: &crate::task::Process) -> Option<Arc<File>> {
    // Access mode, close-on-exec, append, truncate and "create" (which only counts when the file exists: a new name declines).
    if path.is_empty() || flags & !(O_ACCMODE | O_CLOEXEC | O_APPEND | O_TRUNC | O_CREAT | O_EXCL) != 0 || flags & O_ACCMODE == 3 || flags & O_EXCL != 0 {
        return None;
    }
    let writing = flags & O_ACCMODE != 0;
    if flags & O_TRUNC != 0 && !writing {
        return None;
    }
    let from_root = base == "/" && (path.starts_with("sys") || path.starts_with("proc"));
    if path.starts_with("/proc") || base.starts_with("/proc") || path.starts_with("/sys") || base.starts_with("/sys") || path.contains("..") || from_root {
        return None;
    }
    if crate::task::current_root().is_some() {
        return None;
    }
    let mut full = String::with_capacity(base.len() + path.len() + 2);
    let inode = ramfs::lookup_quick(base, path, true, proc, Some(&mut full))?;
    if !matches!(inode.kind, Kind::File(_)) || inode.disk.is_some() || inode.seals.load(Ordering::Relaxed) != 0 || inode.size() >= (32 << 20) {
        return None;
    }
    let mut want = if flags & O_ACCMODE != O_WRONLY { ramfs::MAY_READ } else { 0 };
    if writing || flags & O_TRUNC != 0 {
        want |= ramfs::MAY_WRITE;
    }
    if !ramfs::may_quick(&inode, proc, want) {
        return None;
    }
    if writing {
        // Same checks as `File::open`; a set-uid/set-gid file (its bits would have to be cleared) and every refusal take the normal path.
        if inode.perm.load(Ordering::Relaxed) & 0o6000 != 0
            || ramfs::check_writable_fs(&inode).is_err()
            || ramfs::check_attr_flags(&inode, true, flags & O_APPEND != 0, flags & O_TRUNC != 0).is_err()
        {
            return None;
        }
        if flags & O_TRUNC != 0 {
            ramfs::truncate(&inode, 0).ok()?; // last step that can fail: nothing is undone after it
        }
    }
    Some(File::new(Node::Inode(inode), flags, full))
}

/// A symbolic link in the root file system whose target lies in /proc or /sys (e.g. /etc/resolv.conf -> /proc/net/resolv.conf).
/// The ramfs walk cannot follow it (those trees are not in the ramfs), so a lookup that failed with ENOENT retries with the target.
fn ramfs_proc_link(base: &str, path: &str) -> Option<String> {
    if crate::task::current_root().is_some() {
        return None;
    }
    let r = ramfs::lookup(base, path, false).ok()?;
    match &r.inode.kind {
        Kind::Symlink(t) if t.starts_with("/proc/") || t.starts_with("/sys/") => Some(t.clone()),
        _ => None,
    }
}

/// `readlink` by path.
pub fn readlink_path(base: &str, path: &str) -> Result<String, Errno> {
    if let Some(abs) = proc_path(base, path) {
        return match procfs::lookup(&abs)? {
            procfs::Node::Link(target) => Ok(target),
            _ => Err(EINVAL),
        };
    }
    match &ramfs::lookup(base, path, false)?.inode.kind {
        Kind::Symlink(target) => Ok(target.clone()),
        _ => Err(EINVAL),
    }
}

/// `mkdir` / `rmdir` inside /sys/fs/cgroup create and remove control groups (root only).  None = not a cgroup path.
pub fn cgroup_dir_op(base: &str, path: &str, remove: bool) -> Option<Result<(), Errno>> {
    let abs = proc_path(base, path)?;
    let rel = alloc::string::String::from(sysfs::cgroup_rel(&abs)?);
    Some(if crate::task::current().cred.lock().euid != 0 {
        Err(EACCES)
    } else if remove {
        crate::task::cgroup::rmdir(&rel, |cg| !crate::task::cgroup_pids(cg).is_empty())
    } else {
        crate::task::cgroup::mkdir(&rel)
    })
}

/// Fail with `EROFS` if `path` is inside the read-only /proc tree.
pub fn check_writable(base: &str, path: &str) -> Result<(), Errno> {
    if proc_path(base, path).is_some() { Err(EROFS) } else { Ok(()) }
}

/// Canonical path of an existing directory (for `chdir`).
pub fn directory_path(base: &str, path: &str) -> Result<String, Errno> {
    if let Some(abs) = proc_path(base, path) {
        return match procfs::lookup(&abs)? {
            procfs::Node::Dir(_) => Ok(abs),
            procfs::Node::Link(_) => directory_path("/", &procfs::follow(&abs).ok_or(ENOENT)?),
            procfs::Node::File(_) => Err(ENOTDIR),
        };
    }
    let dir = ramfs::lookup(base, path, true)?;
    if !dir.inode.is_dir() {
        return Err(ENOTDIR);
    }
    Ok(dir.path)
}

/// One `linux_dirent64` record appended to `out`.
pub fn push_dirent(out: &mut Vec<u8>, ino: u64, next_off: u64, dtype: u8, name: &str) {
    let reclen = (19 + name.len() + 1 + 7) & !7;
    let start = out.len();
    out.resize(start + reclen, 0);
    out[start..start + 8].copy_from_slice(&ino.to_le_bytes());
    out[start + 8..start + 16].copy_from_slice(&next_off.to_le_bytes());
    out[start + 16..start + 18].copy_from_slice(&(reclen as u16).to_le_bytes());
    out[start + 18] = dtype;
    out[start + 19..start + 19 + name.len()].copy_from_slice(name.as_bytes());
}

pub fn dirent_len(name: &str) -> usize {
    (19 + name.len() + 1 + 7) & !7
}

/// Run `f(pointer into the frame buffer, n)` for the `n <= len` bytes that
/// exist at byte offset `pos`.  Returns `n`.
fn fb_copy(pos: u64, len: usize, f: impl FnOnce(*mut u8, usize)) -> usize {
    let Some(fb) = crate::drivers::display::framebuffer() else { return 0 };
    let n = (len as u64).min(fb.size().saturating_sub(pos)) as usize;
    if n > 0 {
        f((fb.virt + pos) as *mut u8, n);
    }
    n
}

pub fn stat_bytes(ino: u64, mode: u32, size: u64, rdev: u64) -> [u8; 144] {
    let mut st = [0u8; 144];
    let nlink: u64 = if mode & ramfs::S_IFMT == ramfs::S_IFDIR { 2 } else { 1 };
    st[0..8].copy_from_slice(&1u64.to_le_bytes()); // st_dev
    st[8..16].copy_from_slice(&ino.to_le_bytes());
    st[16..24].copy_from_slice(&nlink.to_le_bytes());
    st[24..28].copy_from_slice(&mode.to_le_bytes());
    st[40..48].copy_from_slice(&rdev.to_le_bytes());
    st[48..56].copy_from_slice(&size.to_le_bytes());
    st[56..64].copy_from_slice(&4096u64.to_le_bytes()); // st_blksize
    st[64..72].copy_from_slice(&size.div_ceil(512).to_le_bytes()); // st_blocks
    st
}

pub fn stat_inode(inode: &Inode) -> [u8; 144] {
    if let Some(f) = inode.disk.as_ref().and_then(|l| l.fs.as_fuse()) {
        f.revalidate_attr(inode); // FUSE: the server's idea of size and times once the attribute timeout has run out
    }
    let rdev = match inode.kind {
        Kind::Dev(Dev::Console) => (5 << 8) | 1,
        Kind::Dev(Dev::Tty) => 5 << 8,
        Kind::Dev(Dev::Ptmx) => (5 << 8) | 2,
        Kind::Dev(Dev::Pts(n)) => (136 << 8) | n as u64,
        Kind::Dev(Dev::Null) => (1 << 8) | 3,
        Kind::Dev(Dev::Zero) => (1 << 8) | 5,
        Kind::Dev(Dev::Random) => (1 << 8) | 9,
        Kind::Dev(Dev::Fb) => 29 << 8,
        Kind::Dev(Dev::Devhost) => (10 << 8) | 240,
        Kind::Dev(Dev::Netproxy) => (10 << 8) | 241,
        Kind::Dev(Dev::Kvm) => (10 << 8) | 232,
        Kind::Dev(Dev::Fuse) => (10 << 8) | 229,
        Kind::Dev(Dev::Usb(code)) => crate::drivers::usb::rdev(code),
        Kind::Dev(Dev::Audio(n)) => match n {
            0 => (14 << 8) | 3,
            1 => 14 << 8,
            2 => 116 << 8,            // snd/controlC0
            3 => (116 << 8) | 16,     // snd/pcmC0D0p
            5 => (116 << 8) | 33,     // snd/timer
            _ => (116 << 8) | 24,     // snd/pcmC0D0c
        },
        Kind::Dev(Dev::Block(index)) => crate::drivers::part::rdev(index as usize),
        Kind::Dev(Dev::Drm(n)) => (226 << 8) | n as u64,
        Kind::Dev(Dev::Input(n)) => (13 << 8) | (64 + n as u64),
        Kind::Dev(Dev::Rtc) => crate::drivers::rtc::RDEV,
        Kind::Dev(Dev::Uinput) => crate::drivers::uinput::RDEV,
        Kind::Dev(Dev::I2c(n)) => (89 << 8) | n as u64,
        Kind::Dev(Dev::Tpm(n)) => crate::drivers::tpm::dev::rdev(n),
        Kind::Dev(Dev::Gpio(n)) => (254 << 8) | n as u64,
        Kind::Dev(Dev::Spidev(c)) => (153 << 8) | (((c >> 8) as u64) << 4) | (c & 0xff) as u64,
        _ => 0,
    };
    let mut st = stat_bytes(inode.ino, inode.mode(), inode.size(), rdev);
    st[0..8].copy_from_slice(&(inode.dev as u64).to_le_bytes());
    st[16..24].copy_from_slice(&(inode.nlink.load(Ordering::Relaxed) as u64).to_le_bytes());
    st[28..32].copy_from_slice(&inode.uid.load(Ordering::Relaxed).to_le_bytes());
    st[32..36].copy_from_slice(&inode.gid.load(Ordering::Relaxed).to_le_bytes());
    // st_atim, st_mtim, st_ctim, each as seconds and nanoseconds.
    for (off, sec, nsec) in [
        (72, &inode.atime, &inode.atime_ns),
        (88, &inode.mtime, &inode.mtime_ns),
        (104, &inode.ctime, &inode.ctime_ns),
    ] {
        st[off..off + 8].copy_from_slice(&sec.load(Ordering::Relaxed).to_le_bytes());
        st[off + 8..off + 16].copy_from_slice(&(nsec.load(Ordering::Relaxed) as u64).to_le_bytes());
    }
    st
}

impl File {
    fn new(node: Node, flags: u32, path: String) -> Arc<File> {
        Arc::new(File { node, pos: Spinlock::new(0), flags: AtomicU32::new(flags & !O_CLOEXEC), path })
    }

    /// `open(2)` relative to the canonical directory `base`.
    pub fn open(base: &str, path: &str, flags: u32, mode: u32) -> Result<Arc<File>, Errno> {
        let follow = flags & O_NOFOLLOW == 0;
        if let Some(abs) = proc_path(base, path) {
            procfs::check_open(&abs)?;
            if follow && let Some(target) = procfs::follow(&abs) {
                return File::open("/", &target, flags, mode);
            }
            if flags & (O_ACCMODE | O_CREAT | O_TRUNC) != 0 {
                // Only the uevent trigger of /sys can be written.
                if flags & (O_CREAT | O_TRUNC) == 0 && flags & O_ACCMODE != 0 && sysfs::is_uevent(&abs) {
                    return Ok(File::object_at(sysfs::open_uevent(&abs, true)?, flags, abs));
                }
                if flags & O_ACCMODE != 0 && sysfs::is_writable_attr(&abs) {
                    return Ok(File::object_at(sysfs::open_attr(&abs)?, flags, abs));
                }
                if procfs::oom_adj_pid(&abs).is_some() && flags & (O_CREAT | O_TRUNC) == 0 {
                    let snapshot = procfs::Snapshot::new(procfs::lookup(&abs)?, &abs)?;
                    return Ok(File::object_at(snapshot, flags, abs));
                }
                if abs == "/proc/pomelo_splash" || abs == "/proc/net/netctl" {
                    // the boot splash / boot stage control file (docs/BOOT.md) and the network settings file (docs/NETWORK.md; root only, checked on write) are the writable files of /proc
                    let snapshot = procfs::Snapshot::new(procfs::lookup(&abs)?, &abs)?;
                    return Ok(File::object_at(snapshot, flags, abs));
                }
                return Err(EACCES); // /proc is read-only
            }
            let node = procfs::lookup(&abs)?;
            if let procfs::Node::Link(t) = &node
                && flags & O_PATH != 0
            {
                // O_PATH|O_NOFOLLOW on a symlink: a handle on the link itself (readlinkat(fd, "")).
                return Ok(File::object_at(Arc::new(sysfs::LinkFd { target: t.clone() }), flags, abs));
            }
            let snapshot = procfs::Snapshot::new(node, &abs)?;
            return Ok(File::object_at(snapshot, flags, abs));
        }
        let mut created = false;
        let resolved = match ramfs::lookup(base, path, follow) {
            Ok(r) => {
                if flags & (O_CREAT | O_EXCL) == O_CREAT | O_EXCL {
                    return Err(EEXIST);
                }
                r
            }
            Err(_) if follow && let Some(target) = ramfs_proc_link(base, path) => {
                return File::open("/", &target, flags, mode);
            }
            Err(e) if e == ENOENT && flags & O_CREAT != 0 => {
                let (dir, name) = ramfs::lookup_parent(base, path)?;
                let inode = match ramfs::create(&dir.inode, &name, ramfs::new_file(), mode) {
                    Ok(i) => i,
                    Err(e) => return Err(e),
                };
                let mut full = dir.path;
                if !full.ends_with('/') {
                    full.push('/');
                }
                full.push_str(&name);
                created = true;
                ramfs::Resolved { inode, path: full }
            }
            Err(e) => return Err(e),
        };
        // O_DIRECTORY also applies to O_PATH handles: coreutils >= 9 `cp` tests "is the destination a directory?" with open(O_PATH|O_DIRECTORY) and
        // expects ENOTDIR for a regular file (before: "cp: cannot stat 'b/a': Not a directory" for every `cp a b` onto an existing file).
        if flags & O_PATH != 0 {
            if flags & O_DIRECTORY != 0 && !resolved.inode.is_dir() {
                return Err(ENOTDIR);
            }
            return Ok(File::new(Node::Inode(resolved.inode), flags, resolved.path));
        }
        let writing = flags & O_ACCMODE != 0;
        let reading = flags & O_ACCMODE != O_WRONLY;
        let mut want = if reading { ramfs::MAY_READ } else { 0 };
        if writing || flags & O_TRUNC != 0 {
            want |= ramfs::MAY_WRITE;
        }
        // The creator may use the new file as requested whatever mode it was given.
        if !created {
            ramfs::permission(&resolved.inode, want)?;
        }
        if (writing || flags & O_TRUNC != 0) && !matches!(resolved.inode.kind, Kind::Dev(_) | Kind::Dir(_)) {
            ramfs::check_writable_fs(&resolved.inode)?;
            ramfs::check_attr_flags(&resolved.inode, writing, flags & O_APPEND != 0, flags & O_TRUNC != 0)?;
        }
        if matches!(resolved.inode.kind, Kind::Dev(_)) && mount::flags_of(resolved.inode.dev) & mount::MS_NODEV != 0 {
            return Err(EACCES); // device nodes do not work on nodev file systems
        }
        match &resolved.inode.kind {
            Kind::Dev(Dev::Ptmx) => return pty::open_master(flags, resolved.path),
            Kind::Dev(Dev::Pts(n)) => return pty::open_slave(*n, flags, resolved.path),
            Kind::Dev(Dev::Tty) => {
                if let Some(f) = pty::open_ctty(flags, resolved.path.clone())? {
                    return Ok(f);
                }
                // No controlling pty: the console, as before.
                let console = ramfs::lookup_global("/", "/dev/console", true).map_err(|_| ENXIO)?;
                return Ok(File::new(Node::Inode(console.inode), flags, resolved.path));
            }
            _ => {}
        }
        if let Kind::Dev(Dev::Devhost) = &resolved.inode.kind {
            return Ok(File::object_at(crate::drivers::devhost::open(), flags, resolved.path));
        }
        if let Kind::Dev(Dev::Kvm) = &resolved.inode.kind {
            return crate::virt::open(flags, resolved.path);
        }
        if let Kind::Dev(Dev::Fuse) = &resolved.inode.kind {
            return Ok(File::object_at(fuse::open_dev(), flags & !O_CLOEXEC | O_RDWR, resolved.path));
        }
        if let Kind::Dev(Dev::Netproxy) = &resolved.inode.kind {
            return Ok(File::object_at(crate::drivers::netproxy::open()?, flags, resolved.path));
        }
        if let Kind::Dev(Dev::Audio(n)) = &resolved.inode.kind {
            return crate::drivers::audio::open(*n, flags, resolved.path);
        }
        if let Kind::Dev(Dev::Drm(n)) = &resolved.inode.kind {
            return crate::drivers::drm::open(*n, flags, resolved.path);
        }
        if let Kind::Dev(Dev::Input(n)) = &resolved.inode.kind {
            return crate::drivers::input::open(*n, flags, resolved.path);
        }
        if let Kind::Dev(Dev::I2c(n)) = &resolved.inode.kind {
            return crate::drivers::i2c::dev::open(*n, flags, resolved.path);
        }
        if let Kind::Dev(Dev::Gpio(n)) = &resolved.inode.kind {
            return crate::drivers::gpio::cdev::open(*n, flags, resolved.path);
        }
        if let Kind::Dev(Dev::Spidev(c)) = &resolved.inode.kind {
            return crate::drivers::spi::dev::open(*c, flags, resolved.path);
        }
        if let Kind::Dev(Dev::Tpm(n)) = &resolved.inode.kind {
            return crate::drivers::tpm::dev::open(*n, flags, resolved.path);
        }
        if let Kind::Dev(Dev::Uinput) = &resolved.inode.kind {
            return crate::drivers::uinput::open(flags, resolved.path);
        }
        if let Kind::Dev(Dev::Rtc) = &resolved.inode.kind {
            return crate::drivers::rtc::open(flags, resolved.path);
        }
        match &resolved.inode.kind {
            Kind::Dir(_) if writing => return Err(EISDIR),
            Kind::Symlink(_) => return Err(ELOOP), // only reachable with O_NOFOLLOW
            Kind::Socket(_) => return Err(ENXIO),  // sockets are connected to, not opened
            Kind::Dev(Dev::Fb) if crate::drivers::display::framebuffer().is_none() => return Err(ENODEV),
            Kind::File(_) if writing && flags & O_TRUNC != 0 => ramfs::truncate(&resolved.inode, 0)?,
            _ => {}
        }
        // Opening a regular file for writing takes its set-uid / set-gid bits away (Linux drops them on write), so a writable set-uid
        // program cannot be patched and keep its privilege.
        if (writing || flags & O_TRUNC != 0) && !created && matches!(resolved.inode.kind, Kind::File(_)) {
            let perm = resolved.inode.perm.load(core::sync::atomic::Ordering::Relaxed);
            if perm & 0o6000 != 0 {
                let _ = ramfs::set_attr(&resolved.inode, backend::Attr { perm: Some(perm & !0o6000), ..backend::Attr::default() });
            }
        }
        if flags & O_DIRECTORY != 0 && !resolved.inode.is_dir() {
            return Err(ENOTDIR);
        }
        if let Kind::Dev(Dev::Usb(code)) = resolved.inode.kind {
            let obj = crate::drivers::usb::open_node(code, flags)?;
            return Ok(File::new(Node::Object(obj), flags & !O_CLOEXEC, resolved.path));
        }
        Ok(File::new(Node::Inode(resolved.inode), flags, resolved.path))
    }

    /// Device ioctl of an object-backed file (evdev, USB serial); `None` if not handled.
    pub fn object_ioctl(&self, p: &crate::task::Process, request: u64, arg: u64) -> Option<Result<u64, Errno>> {
        match &self.node {
            Node::Object(o) => o.ioctl(p, request, arg),
            _ => None,
        }
    }

    /// Wrap a non-inode object (socket, eventfd, ...) in an open file.
    pub fn object(obj: Arc<dyn FileObject>, flags: u32) -> Arc<File> {
        File::new(Node::Object(obj), (flags & O_NONBLOCK) | O_RDWR, String::new())
    }

    /// Like [`File::object`], for objects that have a path (e.g. /proc entries).
    pub fn object_at(obj: Arc<dyn FileObject>, flags: u32, path: String) -> Arc<File> {
        File::new(Node::Object(obj), flags, path)
    }

    /// Downcast to a concrete object type.
    pub fn as_object<T: 'static>(&self) -> Option<&T> {
        match &self.node {
            Node::Object(o) => o.as_any().downcast_ref::<T>(),
            _ => None,
        }
    }

    pub fn is_dir(&self) -> bool {
        match &self.node {
            Node::Inode(i) => i.is_dir(),
            Node::Object(o) => o.is_dir(),
            _ => false,
        }
    }

    /// The three standard descriptors of the first process.
    pub fn console() -> Result<Arc<File>, Errno> {
        File::open("/", "/dev/console", O_RDWR, 0)
    }

    pub fn pipe(flags: u32) -> Result<(Arc<File>, Arc<File>), Errno> {
        let pipe = Pipe::new()?;
        let status = flags & O_NONBLOCK;
        let read = File::new(Node::PipeRead(pipe.clone()), status, String::new());
        let write = File::new(Node::PipeWrite(pipe), status | O_WRONLY, String::new());
        Ok((read, write))
    }

    pub fn flags(&self) -> u32 {
        self.flags.load(Ordering::Relaxed)
    }

    /// What the system calls that run without the big kernel lock (`syscall/fast.rs`) can do with this file.
    pub fn fast_kind(self: &Arc<Self>) -> Option<FastKind> {
        let acc = self.flags() & O_ACCMODE;
        if self.is_ram_regular() {
            return Some(FastKind::Ram(self.clone()));
        }
        match &self.node {
            Node::PipeRead(p) if acc != O_WRONLY => Some(FastKind::PipeRead(p.clone())),
            Node::PipeWrite(p) if acc != 0 => Some(FastKind::PipeWrite(p.clone())),
            Node::Inode(i) => match &i.kind {
                Kind::Dev(Dev::Null) => Some(FastKind::Null { writable: acc != 0, readable: acc != O_WRONLY }),
                Kind::Dev(Dev::Zero) => Some(FastKind::Zero { writable: acc != 0, readable: acc != O_WRONLY }),
                _ => None,
            },
            _ => None,
        }
    }

    /// An open regular file of a memory-only file system (no `disk` link, no memfd seals): its whole state is the inode's own
    /// locks and atomics (`FileData`, `pos`, times), so reading, writing, seeking and `fstat` need no big kernel lock
    /// (`syscall/fast.rs`).  Disk-backed files (ext2/ext4/FAT/PomeloFS/...) are never "ram": their page sources do device I/O.
    pub fn is_ram_regular(&self) -> bool {
        matches!(&self.node, Node::Inode(i) if matches!(i.kind, Kind::File(_)) && i.disk.is_none() && i.seals.load(Ordering::Relaxed) == 0)
    }

    pub fn set_flags(&self, new: u32) {
        let old = self.flags();
        self.flags.store((old & !SETTABLE_FLAGS) | (new & SETTABLE_FLAGS), Ordering::Relaxed);
    }

    pub fn nonblock(&self) -> bool {
        self.flags() & O_NONBLOCK != 0
    }

    pub fn is_tty(&self) -> bool {
        matches!(&self.node, Node::Inode(i) if matches!(i.kind, Kind::Dev(Dev::Console)))
    }

    /// Current readiness as `poll(2)` event bits.
    pub fn poll(&self) -> u32 {
        match &self.node {
            Node::PipeRead(p) => {
                let (ready, hup) = p.poll_read();
                (if ready { POLLIN } else { 0 }) | (if hup { POLLHUP } else { 0 })
            }
            Node::PipeWrite(p) => {
                let (room, broken) = p.poll_write();
                (if room { POLLOUT } else { 0 }) | (if broken { POLLERR } else { 0 })
            }
            Node::Object(o) => o.poll(),
            Node::Inode(_) if self.is_tty() => POLLOUT | (if tty::readable() { POLLIN } else { 0 }),
            Node::Inode(_) => POLLIN | POLLOUT,
        }
    }

    /// What `/proc/<pid>/fd/N` shows for this file.
    pub fn describe(&self) -> String {
        match &self.node {
            Node::Inode(_) if !self.path.is_empty() => self.path.clone(),
            Node::Inode(_) => String::from("/memfd: (deleted)"),
            Node::PipeRead(_) | Node::PipeWrite(_) => String::from("pipe:[0]"),
            Node::Object(o) if !self.path.is_empty() && matches!(o.label(), "/proc" | "/dev") => self.path.clone(),
            Node::Object(o) => String::from(o.label()),
        }
    }

    /// `FIONREAD`.
    pub fn readable_bytes(&self) -> Result<usize, Errno> {
        match &self.node {
            Node::PipeRead(p) => Ok(p.len()),
            Node::Object(o) => o.readable_bytes().ok_or(ENOTTY),
            Node::Inode(i) if matches!(i.kind, Kind::File(_)) => {
                Ok(i.size().saturating_sub(*self.pos.lock()) as usize)
            }
            _ => Err(ENOTTY),
        }
    }

    pub fn dir_inode(&self) -> Result<&Arc<Inode>, Errno> {
        match &self.node {
            Node::Inode(i) if i.is_dir() => Ok(i),
            _ => Err(ENOTDIR),
        }
    }

    /// Read at the current position (may block on pipes and the terminal).
    pub fn read(&self, out: &mut [u8]) -> Result<usize, Errno> {
        if self.flags() & O_ACCMODE == O_WRONLY {
            return Err(EBADF);
        }
        match &self.node {
            Node::PipeRead(p) => p.read(out, self.nonblock()),
            Node::PipeWrite(_) => Err(EBADF),
            Node::Object(o) => o.read(out, self.nonblock()),
            Node::Inode(inode) => match &inode.kind {
                Kind::File(_) if inode.disk.as_ref().is_some_and(|l| l.fs.as_fuse().is_some()) => {
                    // The server may take long: no lock is held while it works (a shared descriptor's offset may race, as with threads).
                    let p = *self.pos.lock();
                    let n = self.read_at(out, p)?;
                    *self.pos.lock() = p + n as u64;
                    Ok(n)
                }
                Kind::File(_) => {
                    let mut pos = self.pos.lock();
                    let n = self.read_at(out, *pos)?;
                    *pos += n as u64;
                    Ok(n)
                }
                Kind::Dir(_) => Err(EISDIR),
                Kind::Symlink(_) | Kind::Socket(_) => Err(EINVAL),
                Kind::Dev(Dev::Console) => tty::read(out, self.nonblock()),
                Kind::Dev(Dev::Null) => Ok(0),
                Kind::Dev(Dev::Block(index)) => {
                    let disk = block::devices().get(*index as usize).cloned().ok_or(ENXIO)?;
                    let mut pos = self.pos.lock();
                    let capacity = disk.capacity_sectors() * block::SECTOR_SIZE as u64;
                    let n = (out.len() as u64).min(capacity.saturating_sub(*pos)) as usize;
                    if n > 0 {
                        disk.read(*pos, &mut out[..n])?;
                    }
                    *pos += n as u64;
                    Ok(n)
                }
                Kind::Dev(Dev::Fb) => {
                    let mut pos = self.pos.lock();
                    let n = fb_copy(*pos, out.len(), |fb, n| unsafe {
                        core::ptr::copy_nonoverlapping(fb as *const u8, out.as_mut_ptr(), n)
                    });
                    *pos += n as u64;
                    Ok(n)
                }
                Kind::Dev(Dev::Usb(_)) => Err(ENODEV),
                Kind::Dev(Dev::Zero) => {
                    out.fill(0);
                    Ok(out.len())
                }
                Kind::Dev(Dev::Random) => {
                    rng::fill(out);
                    Ok(out.len())
                }
                Kind::Dev(Dev::Audio(_) | Dev::Drm(_) | Dev::Input(_) | Dev::Rtc | Dev::Uinput | Dev::I2c(_) | Dev::Tpm(_) | Dev::Gpio(_) | Dev::Spidev(_) | Dev::Devhost | Dev::Netproxy | Dev::Kvm | Dev::Fuse | Dev::Ptmx | Dev::Pts(_) | Dev::Tty) => Err(ENODEV), // open as their own objects instead
            },
        }
    }

    /// Read a regular file's cached pages straight into user memory (no kernel buffer, no zeroing, one copy).  `at` is the
    /// offset for a positional read, `None` = the file position (which advances).  `None` result: not applicable or
    /// nothing happened (not a regular file, a page not cached, a user page not present): use the general path.
    pub fn read_user_direct(&self, mm: &crate::mm::vm::AddressSpace, uaddr: u64, len: usize, at: Option<u64>) -> Option<usize> {
        if self.flags() & O_ACCMODE == O_WRONLY {
            return None;
        }
        let Node::Inode(inode) = &self.node else { return None };
        let Kind::File(data) = &inode.kind else { return None };
        if inode.disk.as_ref().is_some_and(|l| l.fs.as_fuse().is_some()) {
            return None; // served by FUSE: never from the page cache
        }
        // A user range that wraps around the address space is the general path's EFAULT (and `spans` below must not overflow).
        uaddr.checked_add(len as u64)?;
        let mut pos = if at.is_none() { Some(self.pos.lock()) } else { None };
        let start = match (&pos, at) {
            (Some(g), _) => **g,
            (None, Some(a)) => a,
            _ => return None,
        };
        let data = data.lock();
        let want = (len as u64).min(data.size().saturating_sub(start)) as usize;
        let spans = |a: u64, n: usize| n > 0 && a / 4096 != (a + n as u64 - 1) / 4096;
        if want == 0 || ((spans(uaddr, want) || spans(start, want)) && !mm.present(uaddr, want, true)) {
            return None;
        }
        let n = data.read_cached(start, want, |chunk, done| mm.copy_out_present(uaddr + done as u64, chunk))?;
        if let Some(g) = pos.as_mut() {
            **g += n as u64;
        }
        Some(n)
    }

    /// Write from user memory straight into a memory-only regular file's cached pages (no kernel buffer, one copy), the
    /// same effect as `write` of the same bytes.  `None` when nothing happened (not that kind of file, a user page not
    /// present, an error to be reported by the general path).
    pub fn write_user_direct(&self, mm: &crate::mm::vm::AddressSpace, uaddr: u64, len: usize) -> Option<usize> {
        let n = self.write_user_quiet(mm, uaddr, len, None)?;
        self.inotify(inotify::IN_MODIFY);
        Some(n)
    }

    /// [`write_user_direct`](Self::write_user_direct) without the inotify event (the caller sends it, with the big lock if the
    /// event machinery needs it) and with an optional explicit offset: `Some(at)` is `pwrite` (like `write_at`: the file position and
    /// `O_APPEND` play no part), `None` is `write` (the position, or the end of the file for `O_APPEND`, advances).
    ///
    /// Lock order here: the caller's address-space read guard (the pages checked present stay mapped while it is held) > `pos` > the
    /// inode's `FileData`.  Neither lock is ever held while waiting for the address-space lock (the copy uses the non-faulting
    /// `*_present` helpers), so this may run without the big kernel lock beside a page fault that takes the same inode lock.
    pub fn write_user_quiet(&self, mm: &crate::mm::vm::AddressSpace, uaddr: u64, len: usize, at: Option<u64>) -> Option<usize> {
        if self.flags() & O_ACCMODE == 0 || len == 0 {
            return None;
        }
        let Node::Inode(inode) = &self.node else { return None };
        let Kind::File(data) = &inode.kind else { return None };
        if inode.disk.is_some() || ramfs::check_writable_fs(inode).is_err() {
            return None;
        }
        // Ranges that wrap around (a user address or a file offset near 2^64) are the general path's EFAULT / EFBIG; the
        // arithmetic below must not overflow (overflow checks are on).
        uaddr.checked_add(len as u64)?;
        if let Some(a) = at {
            a.checked_add(len as u64)?;
        }
        let mut pos = if at.is_none() { Some(self.pos.lock()) } else { None };
        let mut data = data.lock();
        let start = match (&pos, at) {
            (_, Some(a)) => a,
            (Some(_), None) if self.flags() & O_APPEND != 0 => data.size(),
            (Some(g), None) => **g,
            (None, None) => return None,
        };
        let spans = |a: u64, n: usize| a / 4096 != (a + n as u64 - 1) / 4096;
        if (spans(uaddr, len) || spans(start, len)) && !mm.present(uaddr, len, false) {
            return None;
        }
        let n = data.write_with(start, len, |chunk, done| mm.copy_in_present(uaddr + done as u64, chunk))?;
        if let Some(g) = pos.as_mut() {
            **g = start + n as u64;
        }
        drop(data);
        drop(pos);
        inode.touch();
        Some(n)
    }

    /// Positional read from a regular file.
    pub fn read_at(&self, out: &mut [u8], pos: u64) -> Result<usize, Errno> {
        // /proc and /sys snapshots are seekable byte strings (lspci preads PCI config space).
        if let Node::Object(o) = &self.node
            && o.label() == "/proc"
            && !o.is_dir()
        {
            let old = o.seek(0, 1)?;
            o.seek(i64::try_from(pos).map_err(|_| EINVAL)?, 0)?;
            let r = o.read(out, false);
            let _ = o.seek(old as i64, 0);
            return r;
        }
        let Node::Inode(inode) = &self.node else { return Err(ESPIPE) };
        match &inode.kind {
            Kind::File(_) if inode.disk.as_ref().is_some_and(|l| l.fs.as_fuse().is_some()) => {
                inode.disk.as_ref().and_then(|l| l.fs.as_fuse()).map_or(Err(EIO), |f| f.read(inode, out, pos))
            }
            Kind::File(data) => data.lock().read_at(out, pos),
            Kind::Dev(Dev::Block(index)) => {
                let disk = block::devices().get(*index as usize).cloned().ok_or(ENXIO)?;
                let capacity = disk.capacity_sectors() * block::SECTOR_SIZE as u64;
                let n = (out.len() as u64).min(capacity.saturating_sub(pos)) as usize;
                if n > 0 {
                    disk.read(pos, &mut out[..n])?;
                }
                Ok(n)
            }
            _ => Err(ESPIPE),
        }
    }

    /// Positional write to a regular file.
    pub fn write_at(&self, buf: &[u8], pos: u64) -> Result<usize, Errno> {
        let Node::Inode(inode) = &self.node else { return Err(ESPIPE) };
        if self.flags() & O_ACCMODE == 0 {
            return Err(EBADF);
        }
        if let Kind::Dev(Dev::Block(index)) = &inode.kind {
            let disk = block::devices().get(*index as usize).cloned().ok_or(ENXIO)?;
            let capacity = disk.capacity_sectors() * block::SECTOR_SIZE as u64;
            let n = (buf.len() as u64).min(capacity.saturating_sub(pos)) as usize;
            if n == 0 && !buf.is_empty() {
                return Err(ENOSPC);
            }
            disk.write(pos, &buf[..n])?;
            return Ok(n);
        }
        let Kind::File(data) = &inode.kind else { return Err(ESPIPE) };
        ramfs::check_writable_fs(inode)?;
        if let Some(f) = inode.disk.as_ref().and_then(|l| l.fs.as_fuse()) {
            let n = f.write(inode, buf, pos)?;
            self.inotify(inotify::IN_MODIFY);
            return Ok(n);
        }
        ramfs::check_attr_flags(inode, true, self.flags() & O_APPEND != 0, false)?;
        if inode.iflags.load(core::sync::atomic::Ordering::Relaxed) & ramfs::FL_APPEND != 0 && pos < data.lock().size() {
            return Err(EPERM); // append-only: no overwriting of what is there
        }
        ramfs::reserve(inode, pos.saturating_add(buf.len() as u64))?;
        let n = data.lock().write_at(buf, pos)?;
        inode.touch();
        ramfs::wrote(inode, n);
        self.inotify(inotify::IN_MODIFY);
        Ok(n)
    }

    /// `copy_file_range` fast path: on a copy-on-write file system a
    /// block-aligned range is shared instead of copied.  Returns the number of
    /// bytes dealt with, or `None` to let the caller copy.
    pub fn try_clone_range(&self, src: &File, read_at: Option<u64>, write_at: Option<u64>, len: u64) -> Option<u64> {
        let (Node::Inode(d), Node::Inode(s)) = (&self.node, &src.node) else { return None };
        if d.disk.is_none() || s.disk.is_none() || len == 0 {
            return None;
        }
        let (sp, dp) = (read_at.unwrap_or_else(|| *src.pos.lock()), write_at.unwrap_or_else(|| *self.pos.lock()));
        if sp % 4096 != 0 || dp % 4096 != 0 {
            return None;
        }
        let n = ramfs::clone_range(s, d, sp, dp, len).ok().filter(|&n| n > 0)?;
        if read_at.is_none() {
            *src.pos.lock() = sp + n;
        }
        if write_at.is_none() {
            *self.pos.lock() = dp + n;
        }
        self.inotify(inotify::IN_MODIFY);
        Some(n)
    }

    /// `FS_IOC_GETFLAGS`.
    pub fn attr_flags(&self) -> Result<u32, Errno> {
        let Node::Inode(inode) = &self.node else { return Err(ENOTTY) };
        if inode.disk.is_none() {
            return Err(ENOTTY);
        }
        Ok(inode.iflags.load(core::sync::atomic::Ordering::Relaxed))
    }

    /// `FS_IOC_SETFLAGS` (the caller checked the privilege).
    pub fn set_attr_flags(&self, flags: u32) -> Result<(), Errno> {
        let Node::Inode(inode) = &self.node else { return Err(ENOTTY) };
        let Some(link) = &inode.disk else { return Err(ENOTTY) };
        ramfs::check_writable_fs(inode)?;
        link.fs.set_attr_flags(link.ino, flags)?;
        inode.iflags.store(flags, core::sync::atomic::Ordering::Relaxed);
        Ok(())
    }

    /// File-system specific control request (see `FsBackend::control`).
    pub fn control(&self, cmd: u32, arg: &[u8]) -> Result<Vec<u8>, Errno> {
        let Node::Inode(inode) = &self.node else { return Err(ENOTTY) };
        let Some(link) = &inode.disk else { return Err(ENOTTY) };
        link.fs.control(cmd, arg)
    }

    /// `ioctl(FICLONE)`: this file becomes a copy-on-write clone of `src`.
    pub fn reflink_from(&self, src: &File) -> Result<(), Errno> {
        if self.flags() & O_ACCMODE == 0 || src.flags() & O_ACCMODE == O_WRONLY {
            return Err(EBADF);
        }
        let (Node::Inode(d), Node::Inode(s)) = (&self.node, &src.node) else { return Err(EINVAL) };
        if let Some(link) = &d.disk {
            ramfs::check_writable_fs(d)?;
            let _ = link;
        }
        ramfs::clone_file(s, d)?;
        self.inotify(inotify::IN_MODIFY);
        Ok(())
    }

    /// `fsync(2)`: this file's contents are on the device when it returns.
    pub fn fsync(&self) -> Result<(), Errno> {
        let Node::Inode(inode) = &self.node else { return Ok(()) };
        if let Kind::Dev(Dev::Block(index)) = &inode.kind {
            // A raw disk: the device's write cache (if it has one) goes to the medium.
            return block::devices().get(*index as usize).cloned().ok_or(ENXIO)?.flush();
        }
        if let Some(link) = &inode.disk {
            ramfs::writeback(inode)?;
            link.fs.sync()?;
        }
        Ok(())
    }

    /// The device number of the file system this file lives on.
    pub fn dev(&self) -> Option<u32> {
        match &self.node {
            Node::Inode(inode) => Some(inode.dev),
            _ => None,
        }
    }

    pub fn inode(&self) -> Option<&Arc<Inode>> {
        match &self.node {
            Node::Inode(inode) => Some(inode),
            _ => None,
        }
    }

    /// Report an inotify event on this file, and on its directory with the file's name.
    pub fn inotify(&self, mask: u32) {
        if !inotify::active() {
            return;
        }
        let Node::Inode(inode) = &self.node else { return };
        inotify::emit(inode, mask, None, 0);
        if let Some(slash) = self.path.rfind('/') {
            let (dir, name) = (&self.path[..slash.max(1)], &self.path[slash + 1..]);
            if !name.is_empty()
                && let Ok(parent) = ramfs::lookup_global("/", dir, true)
            {
                inotify::emit(&parent.inode, mask, Some(name), 0);
            }
        }
    }

    /// An anonymous in-memory file (`memfd_create`, shared anonymous mappings).
    pub fn memfd() -> Result<Arc<File>, Errno> {
        let inode = Inode::new(ramfs::new_file(), 0o600)?;
        Ok(File::new(Node::Inode(inode), O_RDWR, String::new()))
    }

    /// The regular file behind this descriptor, for `mmap`.
    pub fn mappable(&self) -> Result<&Arc<Inode>, Errno> {
        match &self.node {
            Node::Inode(i) if matches!(i.kind, Kind::File(_)) => Ok(i),
            _ => Err(ENODEV),
        }
    }

    /// Index into `block::devices()` if this file is a block device node.
    pub fn block_index(&self) -> Option<usize> {
        match &self.node {
            Node::Inode(inode) => match &inode.kind {
                Kind::Dev(Dev::Block(i)) => Some(*i as usize),
                _ => None,
            },
            _ => None,
        }
    }

    pub fn is_framebuffer(&self) -> bool {
        matches!(&self.node, Node::Inode(i) if matches!(i.kind, Kind::Dev(Dev::Fb)))
    }

    pub fn is_dev_zero(&self) -> bool {
        matches!(&self.node, Node::Inode(i) if matches!(i.kind, Kind::Dev(Dev::Zero)))
    }

    pub fn writable(&self) -> bool {
        self.flags() & O_ACCMODE != 0
    }

    pub fn write(&self, buf: &[u8]) -> Result<usize, Errno> {
        if self.flags() & O_ACCMODE == 0 {
            return Err(EBADF);
        }
        match &self.node {
            Node::PipeWrite(p) => p.write(buf, self.nonblock()),
            Node::PipeRead(_) => Err(EBADF),
            Node::Object(o) => o.write(buf, self.nonblock()),
            Node::Inode(inode) => match &inode.kind {
                Kind::File(_) if inode.disk.as_ref().is_some_and(|l| l.fs.as_fuse().is_some()) => {
                    ramfs::check_writable_fs(inode)?;
                    let p = if self.flags() & O_APPEND != 0 { inode.size() } else { *self.pos.lock() };
                    let n = self.write_at(buf, p)?;
                    *self.pos.lock() = p + n as u64;
                    Ok(n)
                }
                Kind::File(data) => {
                    if inode.disk.is_some() {
                        ramfs::check_writable_fs(inode)?;
                        ramfs::check_attr_flags(inode, true, self.flags() & O_APPEND != 0, false)?;
                        let start = if self.flags() & O_APPEND != 0 { data.lock().size() } else { *self.pos.lock() };
                        ramfs::reserve(inode, start.saturating_add(buf.len() as u64))?;
                    }
                    let mut pos = self.pos.lock();
                    let mut data = data.lock();
                    if self.flags() & O_APPEND != 0 {
                        *pos = data.size();
                    }
                    ramfs::check_writable_fs(inode)?;
                    let n = data.write_at(buf, *pos)?;
                    *pos += n as u64;
                    drop(data);
                    drop(pos);
                    inode.touch();
                    ramfs::wrote(inode, n);
                    self.inotify(inotify::IN_MODIFY);
                    Ok(n)
                }
                Kind::Dir(_) => Err(EISDIR),
                Kind::Symlink(_) | Kind::Socket(_) => Err(EINVAL),
                Kind::Dev(Dev::Console) => {
                    console::write_bytes(buf);
                    Ok(buf.len())
                }
                Kind::Dev(Dev::Block(index)) => {
                    let disk = block::devices().get(*index as usize).cloned().ok_or(ENXIO)?;
                    let mut pos = self.pos.lock();
                    let capacity = disk.capacity_sectors() * block::SECTOR_SIZE as u64;
                    let n = (buf.len() as u64).min(capacity.saturating_sub(*pos)) as usize;
                    if n == 0 && !buf.is_empty() {
                        return Err(ENOSPC);
                    }
                    disk.write(*pos, &buf[..n])?;
                    *pos += n as u64;
                    Ok(n)
                }
                Kind::Dev(Dev::Fb) => {
                    let mut pos = self.pos.lock();
                    let n = fb_copy(*pos, buf.len(), |fb, n| unsafe {
                        core::ptr::copy_nonoverlapping(buf.as_ptr(), fb, n)
                    });
                    if n == 0 && !buf.is_empty() {
                        return Err(ENOSPC);
                    }
                    *pos += n as u64;
                    Ok(n)
                }
                Kind::Dev(_) => Ok(buf.len()),
            },
        }
    }

    pub fn truncate(&self, len: u64) -> Result<(), Errno> {
        let Node::Inode(inode) = &self.node else { return Err(EINVAL) };
        if !matches!(inode.kind, Kind::File(_)) {
            return Err(EINVAL);
        }
        if self.flags() & O_ACCMODE == 0 {
            return Err(EBADF);
        }
        // memfd seals: F_SEAL_SHRINK = 2, F_SEAL_GROW = 4, F_SEAL_WRITE = 8
        let seals = inode.seals.load(Ordering::Relaxed);
        if seals != 0 {
            let size = inode.size();
            if (len < size && seals & 0xa != 0) || (len > size && seals & 0xc != 0) {
                return Err(EPERM);
            }
        }
        ramfs::truncate(inode, len)?;
        self.inotify(inotify::IN_MODIFY);
        Ok(())
    }

    pub fn seek(&self, offset: i64, whence: u64) -> Result<u64, Errno> {
        if let Node::Object(o) = &self.node {
            return o.seek(offset, whence);
        }
        let Node::Inode(inode) = &self.node else { return Err(ESPIPE) };
        if matches!(inode.kind, Kind::Dev(Dev::Console)) {
            return Err(ESPIPE);
        }
        let mut pos = self.pos.lock();
        let base = match whence {
            0 => 0,
            1 => *pos as i64,
            2 => inode.size() as i64,
            _ => return Err(EINVAL),
        };
        let new = base.checked_add(offset).filter(|&n| n >= 0).ok_or(EINVAL)?;
        *pos = new as u64;
        Ok(*pos)
    }

    pub fn stat(&self) -> [u8; 144] {
        match &self.node {
            Node::Inode(inode) => stat_inode(inode),
            Node::Object(o) => o.stat().unwrap_or_else(|| stat_bytes(0, o.mode(), 0, o.rdev())),
            _ => stat_bytes(0, 0o010600, 0, 0), // S_IFIFO
        }
    }

    /// `getdents64`: as many directory records as fit in `max` bytes.
    pub fn getdents(&self, max: usize) -> Result<Vec<u8>, Errno> {
        if let Node::Object(o) = &self.node {
            return o.getdents(max);
        }
        let Node::Inode(inode) = &self.node else { return Err(ENOTDIR) };
        let Kind::Dir(entries) = &inode.kind else { return Err(ENOTDIR) };
        if let Some(f) = inode.disk.as_ref().and_then(|l| l.fs.as_fuse()) {
            // Listed by the server, offsets are its cookies; no lock is held while it works.
            let mut p = *self.pos.lock();
            let out = f.getdents(inode, &mut p, max)?;
            *self.pos.lock() = p;
            return Ok(out);
        }
        let entries = entries.lock();
        let mut pos = self.pos.lock();
        let mut out = Vec::new();
        out.try_reserve(max.min(64 * 1024)).map_err(|_| ENOMEM)?;
        let dots = [(".", inode.ino, 4u8), ("..", inode.ino, 4u8)];
        let listing = dots.into_iter().chain(entries.iter().map(|(name, child)| {
            let dtype = match child.kind {
                Kind::Dir(_) => 4,
                Kind::File(_) => 8,
                Kind::Symlink(_) => 10,
                Kind::Dev(_) => 2,
                Kind::Socket(_) => 12,
            };
            (name.as_str(), child.ino, dtype)
        }));
        for (index, (name, ino, dtype)) in listing.enumerate().skip(*pos as usize) {
            let reclen = (19 + name.len() + 1 + 7) & !7;
            if out.len() + reclen > max.min(out.capacity()) {
                if out.is_empty() {
                    return Err(EINVAL);
                }
                break;
            }
            let start = out.len();
            out.resize(start + reclen, 0);
            out[start..start + 8].copy_from_slice(&ino.to_le_bytes());
            out[start + 8..start + 16].copy_from_slice(&(index as u64 + 1).to_le_bytes());
            out[start + 16..start + 18].copy_from_slice(&(reclen as u16).to_le_bytes());
            out[start + 18] = dtype;
            out[start + 19..start + 19 + name.len()].copy_from_slice(name.as_bytes());
            *pos = index as u64 + 1;
        }
        Ok(out)
    }
}

#[derive(Clone)]
pub struct FdEntry {
    pub file: Arc<File>,
    pub cloexec: bool,
}

/// Per-process descriptor table.
#[derive(Clone)]
pub struct FdTable {
    fds: Vec<Option<FdEntry>>,
    /// RLIMIT_NOFILE (soft): descriptors >= this are refused (EMFILE / EBADF).  Never above MAX_FDS.
    limit: usize,
}

impl Default for FdTable {
    fn default() -> FdTable {
        FdTable::new()
    }
}

impl FdTable {
    pub fn new() -> FdTable {
        FdTable { fds: Vec::new(), limit: MAX_FDS }
    }

    /// Set the RLIMIT_NOFILE soft limit (bounded by the table's hard maximum).
    pub fn set_limit(&mut self, soft: u64) {
        self.limit = usize::try_from(soft).unwrap_or(MAX_FDS).min(MAX_FDS);
    }

    pub fn get(&self, fd: u64) -> Result<Arc<File>, Errno> {
        self.entry(fd).map(|e| e.file.clone())
    }

    pub fn entry(&self, fd: u64) -> Result<&FdEntry, Errno> {
        self.fds.get(usize::try_from(fd).map_err(|_| EBADF)?).and_then(|e| e.as_ref()).ok_or(EBADF)
    }

    pub fn entry_mut(&mut self, fd: u64) -> Result<&mut FdEntry, Errno> {
        self.fds.get_mut(usize::try_from(fd).map_err(|_| EBADF)?).and_then(|e| e.as_mut()).ok_or(EBADF)
    }

    /// Install `file` at the lowest free descriptor >= `min`.
    pub fn install(&mut self, file: Arc<File>, cloexec: bool, min: u64) -> Result<u64, Errno> {
        let min = usize::try_from(min).ok().filter(|&m| m < MAX_FDS).ok_or(EINVAL)?;
        let fd = (min..self.fds.len()).find(|&i| self.fds[i].is_none()).unwrap_or(self.fds.len().max(min));
        if fd >= self.limit {
            return Err(EMFILE);
        }
        self.place(fd, FdEntry { file, cloexec });
        Ok(fd as u64)
    }

    fn place(&mut self, fd: usize, entry: FdEntry) -> Option<FdEntry> {
        if fd >= self.fds.len() {
            self.fds.resize(fd + 1, None);
        }
        self.fds[fd].replace(entry)
    }

    /// `dup2`-style: put `file` at exactly `fd`.  Returns the entry it replaced.
    pub fn set(&mut self, fd: u64, file: Arc<File>, cloexec: bool) -> Result<Option<FdEntry>, Errno> {
        let fd = usize::try_from(fd).ok().filter(|&f| f < self.limit).ok_or(EBADF)?;
        Ok(self.place(fd, FdEntry { file, cloexec }))
    }

    pub fn close(&mut self, fd: u64) -> Result<FdEntry, Errno> {
        self.fds.get_mut(usize::try_from(fd).map_err(|_| EBADF)?).and_then(|e| e.take()).ok_or(EBADF)
    }

    /// Does `f` hold for any open file?
    pub fn any_file(&self, mut f: impl FnMut(&File) -> bool) -> bool {
        self.fds.iter().flatten().any(|e| f(&e.file))
    }

    /// close_range(2): descriptors first..=last.  `cloexec`: only mark them close-on-exec.  The closed entries are returned so the
    /// caller can drop them outside the table lock.
    pub fn close_range(&mut self, first: u64, last: u64, cloexec: bool) -> Vec<FdEntry> {
        let mut closed = Vec::new();
        for (i, slot) in self.fds.iter_mut().enumerate() {
            if (i as u64) < first || (i as u64) > last {
                continue;
            }
            if cloexec {
                if let Some(e) = slot.as_mut() {
                    e.cloexec = true;
                }
            } else {
                closed.extend(slot.take());
            }
        }
        closed
    }

    /// Numbers of all open descriptors, ascending.
    pub fn open_fds(&self) -> Vec<u64> {
        self.fds.iter().enumerate().filter(|(_, e)| e.is_some()).map(|(i, _)| i as u64).collect()
    }

    /// Detach every close-on-exec descriptor (the caller drops them).
    pub fn take_cloexec(&mut self) -> Vec<FdEntry> {
        let mut closed = Vec::new();
        for slot in &mut self.fds {
            if slot.as_ref().is_some_and(|e| e.cloexec) {
                closed.extend(slot.take());
            }
        }
        closed
    }

    /// Detach everything (the caller drops the table contents outside any lock).
    pub fn take_all(&mut self) -> Vec<Option<FdEntry>> {
        core::mem::take(&mut self.fds)
    }
}
