// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! File system calls.

use super::SysResult;
use crate::errno::*;
use crate::fs::{self, *};
use crate::sched;
use crate::signal::ERESTARTSYS;
use crate::uaccess::*;
use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

const AT_FDCWD: i64 = -100;
const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
const AT_REMOVEDIR: u64 = 0x200;
const AT_EMPTY_PATH: u64 = 0x1000;

fn files() -> Arc<FdTable> {
    sched::cur().proc.files()
}

fn getfile(fd: u64) -> Result<Arc<File>, Errno> {
    files().get(fd as i32 as i64)
}

fn cwd() -> Arc<str> {
    sched::cur().proc.with_fs(|g| g.cwd.clone())
}

fn umask() -> u32 {
    sched::cur().proc.with_fs(|g| g.umask)
}

fn nofile_limit() -> usize {
    sched::cur().proc.rlimits.lock()[7].0.min(1 << 16) as usize
}

/// The directory a relative path is resolved against (the cwd string is shared, an open directory is borrowed: no copy).
enum Base {
    Cwd(Arc<str>),
    File(Arc<File>),
}

impl core::ops::Deref for Base {
    type Target = str;
    fn deref(&self) -> &str {
        match self {
            Base::Cwd(s) => s,
            Base::File(f) => &f.path,
        }
    }
}

fn base_of(dirfd: u64) -> Result<Base, Errno> {
    let d = dirfd as i32 as i64;
    if d == AT_FDCWD {
        return Ok(Base::Cwd(cwd()));
    }
    Ok(Base::File(files().get(d)?))
}

fn path_arg(p: u64) -> Result<SStr, Errno> {
    if p == 0 {
        return Err(EFAULT);
    }
    read_cstr_small(p)
}

pub fn getcwd(buf: u64, size: u64) -> SysResult {
    let c = crate::fs::user_path(&cwd());
    if c.len() + 1 > size as usize {
        return Err(ERANGE);
    }
    let mut b = Vec::from(c.as_bytes());
    b.push(0);
    copy_to_user(buf, &b)?;
    Ok(b.len() as u64)
}

pub fn eventfd2(init: u64, flags: u64) -> SysResult {
    if flags & !(O_NONBLOCK as u64 | O_CLOEXEC as u64 | 1) != 0 {
        return Err(EINVAL);
    }
    let f = misc::eventfd(init as u32 as u64, flags as u32);
    crate::cred::charge_file(&f, crate::cred::Obj::Timer)?;
    Ok(files().alloc(f, 0, flags as u32 & O_CLOEXEC != 0, nofile_limit())? as u64)
}

pub fn timerfd_create(clock: u64, flags: u64) -> SysResult {
    if flags & !(O_NONBLOCK as u64 | O_CLOEXEC as u64) != 0 || !matches!(clock, 0 | 1 | 7 | 8 | 9) {
        return Err(EINVAL);
    }
    let f = crate::fs::timerfd::create(clock, flags as u32);
    crate::cred::charge_file(&f, crate::cred::Obj::Timer)?;
    Ok(files().alloc(f, 0, flags as u32 & O_CLOEXEC != 0, nofile_limit())? as u64)
}

pub fn timerfd_settime(fd: u64, flags: u64, new: u64, old: u64) -> SysResult {
    let f = getfile(fd)?;
    crate::fs::timerfd::settime(&f, flags, new, old)?;
    Ok(0)
}

pub fn timerfd_gettime(fd: u64, cur: u64) -> SysResult {
    let f = getfile(fd)?;
    crate::fs::timerfd::gettime(&f, cur)?;
    Ok(0)
}

pub fn signalfd4(fd: u64, mask: u64, size: u64, flags: u64) -> SysResult {
    if size != 8 || flags & !(O_NONBLOCK as u64 | O_CLOEXEC as u64) != 0 {
        return Err(EINVAL);
    }
    let m = get_u64(mask)?;
    if fd as i32 == -1 {
        let f = crate::fs::signalfd::create(m, flags as u32);
        crate::cred::charge_file(&f, crate::cred::Obj::Timer)?;
        return Ok(files().alloc(f, 0, flags as u32 & O_CLOEXEC != 0, nofile_limit())? as u64);
    }
    let f = getfile(fd)?;
    crate::fs::signalfd::set_mask(&f, m)?;
    Ok(fd)
}

pub fn inotify_init1(flags: u64) -> SysResult {
    if flags & !(O_NONBLOCK as u64 | O_CLOEXEC as u64) != 0 {
        return Err(EINVAL);
    }
    let f = crate::fs::inotify::create(flags as u32);
    crate::cred::charge_file(&f, crate::cred::Obj::Inotify)?;
    Ok(files().alloc(f, 0, flags as u32 & O_CLOEXEC != 0, nofile_limit())? as u64)
}

pub fn inotify_add_watch(fd: u64, path: u64, mask: u64) -> SysResult {
    let f = getfile(fd)?;
    let p = path_arg(path)?;
    let r = resolve(&cwd(), &p, mask & 0x0200_0000 == 0)?; // IN_DONT_FOLLOW = 0x02000000
    Ok(crate::fs::inotify::add_watch(&f, r.path, mask as u32)? as u64)
}

pub fn inotify_rm_watch(fd: u64, wd: u64) -> SysResult {
    let f = getfile(fd)?;
    crate::fs::inotify::rm_watch(&f, wd as i32)?;
    Ok(0)
}

pub fn epoll_create1(flags: u64) -> SysResult {
    if flags & !(O_CLOEXEC as u64) != 0 {
        return Err(EINVAL);
    }
    let f = epoll::create(0);
    crate::cred::charge_file(&f, crate::cred::Obj::Epoll)?;
    Ok(files().alloc(f, 0, flags as u32 & O_CLOEXEC != 0, nofile_limit())? as u64)
}

pub fn epoll_ctl(a: &[u64; 6]) -> SysResult {
    let ep = getfile(a[0])?;
    let target = getfile(a[2])?;
    let (mut events, mut data) = (0u32, 0u64);
    if a[1] != 2 {
        events = get_u32(a[3])?;
        data = get_u64(a[3].wrapping_add(8))?;
    }
    epoll::ctl(&ep, a[1] as u32, a[2] as i32 as i64, target, events, data)?;
    Ok(0)
}

fn timeout_ms_deadline(ms: i64) -> Option<u64> {
    if ms < 0 { None } else { Some(crate::timer::now() + sched::ns_to_cnt((ms as u64).saturating_mul(1_000_000))) }
}

pub fn epoll_pwait(a: &[u64; 6], pwait2: bool) -> SysResult {
    let ep = getfile(a[0])?;
    let max = a[2] as i32;
    if max <= 0 || max > 1 << 16 {
        return Err(EINVAL);
    }
    let deadline = if pwait2 {
        timespec_deadline(a[3], false)?
    } else {
        timeout_ms_deadline(a[3] as i32 as i64)
    };
    let sigmask = a[4];
    let saved = sched::cur().sig_blocked.load(core::sync::atomic::Ordering::Relaxed);
    if sigmask != 0 {
        sched::cur().sig_blocked.store(get_u64(sigmask)? & !(1 << 8 | 1 << 18), core::sync::atomic::Ordering::Relaxed);
    }
    let r = epoll::wait(&ep, max as usize, deadline);
    if sigmask != 0 {
        sched::cur().sig_blocked.store(saved, core::sync::atomic::Ordering::Relaxed);
    }
    let evs = r?;
    let mut out = Vec::with_capacity(evs.len() * 16);
    for (e, d) in &evs {
        out.extend_from_slice(&e.to_le_bytes());
        out.extend_from_slice(&[0; 4]);
        out.extend_from_slice(&d.to_le_bytes());
    }
    copy_to_user(a[1], &out)?;
    Ok(evs.len() as u64)
}

/// timespec pointer -> absolute counter deadline (None for a null pointer = wait for ever).
fn timespec_deadline(p: u64, _abs: bool) -> Result<Option<u64>, Errno> {
    if p == 0 {
        return Ok(None);
    }
    let (s, n) = (get_u64(p)? as i64, get_u64(p.wrapping_add(8))? as i64);
    if s < 0 || !(0..1_000_000_000).contains(&n) {
        return Err(EINVAL);
    }
    Ok(Some(crate::timer::now() + sched::ns_to_cnt((s as u64).saturating_mul(1_000_000_000).saturating_add(n as u64))))
}

pub fn dup(fd: u64) -> SysResult {
    let f = getfile(fd)?;
    Ok(files().alloc(f, 0, false, nofile_limit())? as u64)
}

pub fn dup3(old: u64, new: u64, flags: u64) -> SysResult {
    if flags & !(O_CLOEXEC as u64) != 0 || old == new {
        return Err(EINVAL);
    }
    let f = getfile(old)?;
    if new >= nofile_limit() as u64 {
        return Err(EBADF);
    }
    files().set(new as usize, f, flags as u32 & O_CLOEXEC != 0)?;
    Ok(new)
}

pub fn fcntl(fd: u64, cmd: u64, arg: u64) -> SysResult {
    let t = files();
    let fdi = fd as i32 as i64;
    match cmd {
        0 | 1030 => {
            let f = t.get(fdi)?;
            Ok(t.alloc(f, arg as usize, cmd == 1030, nofile_limit())? as u64)
        }
        1 => Ok(t.entry(fdi)?.cloexec as u64),
        2 => {
            t.set_cloexec(fdi, arg & 1 != 0)?;
            Ok(0)
        }
        3 => Ok(t.get(fdi)?.flags.load(core::sync::atomic::Ordering::Relaxed) as u64 | O_LARGEFILE as u64),
        4 => {
            let f = t.get(fdi)?;
            let settable = O_APPEND | O_NONBLOCK | O_DIRECT;
            let cur = f.flags.load(core::sync::atomic::Ordering::Relaxed);
            f.flags.store((cur & !settable) | (arg as u32 & settable), core::sync::atomic::Ordering::Relaxed);
            Ok(0)
        }
        5 | 6 | 7 | 36 | 37 | 38 => {
            let f = t.get(fdi)?;
            crate::fs::flock::fcntl_lock(&f, cmd, arg).map_err(|e| if e == crate::signal::ERESTARTSYS { e } else { e })
        }
        1031 => Ok(65536),
        1032 => Ok(65536),
        1033 | 1034 | 9 | 10 | 8 => Ok(0), // F_ADD_SEALS, F_GET_SEALS, F_GETOWN, F_SETOWN...
        _ => Err(EINVAL),
    }
}

pub fn ioctl(fd: u64, req: u64, arg: u64) -> SysResult {
    let f = getfile(fd)?;
    match req {
        0x5451 => {
            files().set_cloexec(fd as i32 as i64, true)?;
            Ok(0)
        }
        0x5450 => {
            files().set_cloexec(fd as i32 as i64, false)?;
            Ok(0)
        }
        0x5421 => {
            let on = get_u32(arg)? != 0;
            let cur = f.flags.load(core::sync::atomic::Ordering::Relaxed);
            f.flags.store(if on { cur | O_NONBLOCK } else { cur & !O_NONBLOCK }, core::sync::atomic::Ordering::Relaxed);
            Ok(0)
        }
        _ => f.ops.ioctl(&f, req, arg),
    }
}

pub fn flock(fd: u64) -> SysResult {
    getfile(fd)?;
    Ok(0)
}

fn new_node_parent(dirfd: u64, path: u64) -> Result<(Arc<Inode>, String, String), Errno> {
    let p = path_arg(path)?;
    let base = base_of(dirfd)?;
    let (dir, dpath, name) = resolve_parent(&base, &p)?;
    if dir.read_only() {
        return Err(EROFS);
    }
    crate::mntflags::check_write(&dpath)?;
    crate::fs::check_access(&dir, 3)?;
    Ok((dir, dpath, name))
}

pub fn mkdirat(dirfd: u64, path: u64, mode: u64) -> SysResult {
    // mkdir(".") / mkdir("a/..") name an existing directory: EEXIST (GNU tar does this for the "./" entry of every archive)
    if let Ok(p) = path_arg(path) {
        let last = p.trim_end_matches('/').rsplit('/').next().unwrap_or("");
        if last == "." || last == ".." {
            return Err(EEXIST);
        }
    }
    let (dir, dpath, name) = new_node_parent(dirfd, path)?;
    dir.add_child(&name, Inode::new_dir(mode as u32 & !umask() & 0o7777))?;
    crate::fs::inotify::dir_event(&dpath, &name, crate::fs::inotify::IN_CREATE | crate::fs::inotify::IN_ISDIR, 0);
    Ok(0)
}

pub fn unlinkat(dirfd: u64, path: u64, flags: u64) -> SysResult {
    let (dir, dpath, name) = new_node_parent(dirfd, path)?;
    crate::cred::sticky_remove_name(&dir, &name)?;
    dir.remove_child(&name, flags & AT_REMOVEDIR != 0)?;
    let isdir = if flags & AT_REMOVEDIR != 0 { crate::fs::inotify::IN_ISDIR } else { 0 };
    crate::fs::inotify::dir_event(&dpath, &name, crate::fs::inotify::IN_DELETE | isdir, 0);
    Ok(0)
}

pub fn symlinkat(target: u64, dirfd: u64, path: u64) -> SysResult {
    let t = path_arg(target)?;
    let (dir, dpath, name) = new_node_parent(dirfd, path)?;
    dir.add_child(&name, Inode::new_symlink(&t))?;
    crate::fs::inotify::dir_event(&dpath, &name, crate::fs::inotify::IN_CREATE, 0);
    Ok(0)
}

pub fn linkat(a: &[u64; 6]) -> SysResult {
    let src = resolve(&base_of(a[0])?, &path_arg(a[1])?, a[4] & 0x400 != 0)?;
    if src.inode.is_dir() {
        return Err(EPERM);
    }
    let (dir, _, name) = new_node_parent(a[2], a[3])?;
    crate::cred::link_ok(&src.inode)?;
    src.inode.nlink.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    dir.add_child(&name, src.inode)?;
    Ok(0)
}

pub fn renameat(od: u64, op: u64, nd: u64, np: u64) -> SysResult {
    let (odir, odpath, oname) = new_node_parent(od, op)?;
    let (ndir, ndpath, nname) = new_node_parent(nd, np)?;
    let node = odir.child(&oname)?.ok_or(ENOENT)?;
    crate::cred::sticky_remove_ok(&odir, &node)?;
    if let Ok(Some(existing)) = ndir.child(&nname) {
        if Arc::ptr_eq(&existing, &node) {
            return Ok(0);
        }
        crate::cred::sticky_remove_ok(&ndir, &existing)?;
        if existing.is_dir() != node.is_dir() {
            return Err(if existing.is_dir() { EISDIR } else { ENOTDIR });
        }
        // A FUSE server replaces the target atomically in its RENAME; others get the target removed first.
        if !odir.wb.lock().clone().is_some_and(|w| w.blocking()) {
            ndir.remove_child(&nname, existing.is_dir())?;
        }
    }
    // Keep the link count: add first, then drop the old name.
    let was_dir = node.is_dir();
    // A file system served by a user-space process (FUSE) renames on the server itself.
    let ow = odir.wb.lock().clone();
    let server_side = match ow.filter(|w| w.blocking()) {
        Some(w) => w.rename(&oname, &ndir, &nname, &node)?,
        None => false,
    };
    if server_side {
        odir.move_child_local(&oname, &ndir, &nname, &node);
    } else {
        ndir.add_child(&nname, node.clone())?;
        odir.detach_child(&oname)?;
        let _ = node.flush();
    }
    if crate::fs::inotify::active() {
        let d = if was_dir { crate::fs::inotify::IN_ISDIR } else { 0 };
        let ck = crate::fs::inotify::new_cookie();
        crate::fs::inotify::dir_event(&odpath, &oname, crate::fs::inotify::IN_MOVED_FROM | d, ck);
        crate::fs::inotify::dir_event(&ndpath, &nname, crate::fs::inotify::IN_MOVED_TO | d, ck);
    }
    Ok(0)
}

pub fn mount(a: &[u64; 6]) -> SysResult {
    // CAP_SYS_ADMIN (root): an ordinary user must not put a file system (least of all a FUSE one it serves itself) over a directory.
    crate::cred::require_for(crate::cred::Cap::SysAdmin, "mount")?;
    let r = mount_do(a);
    crate::audit::event("mount", r.is_ok(), a[3] & 0xffff);
    r
}

fn mount_do(a: &[u64; 6]) -> SysResult {
    use crate::mntflags as mf;
    let flags = a[3] as u32;
    let source = if a[0] != 0 { path_arg(a[0])? } else { SStr::new() };
    let target = path_arg(a[1])?;
    let fstype = if a[2] != 0 { path_arg(a[2])? } else { SStr::new() };
    let t = resolve(&cwd(), &target, true)?;
    if flags & mf::MS_REMOUNT != 0 {
        // change the flags of an existing mount; the root file system (initramfs) has none to change
        if t.path == "/" {
            return Ok(0);
        }
        mf::remount(&t.path, flags)?;
        return Ok(0);
    }
    match &*fstype {
        "ext2" | "ext3" | "ext4" => {
            let want_rw = a[3] & 1 == 0;
            let (root, rw) = if let Some(label) = source.strip_prefix("LABEL=") {
                ext2::mount_label(label, want_rw)?
            } else {
                let dev = resolve(&cwd(), &source, true)?;
                ext2::mount_device(&dev, want_rw)?
            };
            mount_on(&t.inode, root, &alloc::format!("{} {} ext2 {} 0 0", source, t.path, if rw { "rw" } else { "ro" }))?;
            mf::register(&t.path, flags, rw);
            Ok(0)
        }
        "ntfs" | "ntfs3" | "ntfs-3g" => {
            let dev = resolve(&cwd(), &source, true)?;
            let root = ntfs::mount_device(&dev)?;
            mount_on(&t.inode, root, &alloc::format!("{} {} ntfs ro 0 0", source, t.path))?;
            mf::register(&t.path, flags | mf::MS_RDONLY, false);
            Ok(0)
        }
        ft if ft == "fuse" || ft.starts_with("fuse.") => {
            let data = if a[4] != 0 { path_arg(a[4])? } else { SStr::new() };
            let fd = fs::fuse::parse_fd(&data).ok_or(EINVAL)?;
            let f = getfile(fd)?;
            let rw = a[3] & 1 == 0;
            let root = fs::fuse::mount(&f, rw)?;
            mount_on(&t.inode, root, &alloc::format!("{} {} {} {} 0 0", source, t.path, fstype, if rw { "rw" } else { "ro" }))?;
            mf::register(&t.path, flags, rw);
            Ok(0)
        }
        "proc" | "tmpfs" | "devtmpfs" | "sysfs" | "devpts" => Ok(0),
        _ => Err(ENODEV),
    }
}

pub fn chroot(path: u64) -> SysResult {
    crate::cred::require_for(crate::cred::Cap::SysChroot, "chroot")?;
    let r = resolve(&cwd(), &path_arg(path)?, true)?;
    if !r.inode.is_dir() {
        return Err(ENOTDIR);
    }
    sched::cur().proc.with_fs(|g| g.root = Arc::from(r.path.as_str()));
    Ok(0)
}

pub fn fsync(fd: u64) -> SysResult {
    let f = getfile(fd)?;
    if let Some(i) = f.ops.as_any().downcast_ref::<InodeFile>() {
        i.inode.flush()?;
    }
    ext2::sync_all();
    Ok(0)
}

pub fn umount2(path: u64, _flags: u64) -> SysResult {
    crate::cred::require_for(crate::cred::Cap::SysAdmin, "umount")?;
    let r = resolve(&cwd(), &path_arg(path)?, true)?;
    crate::fs::umount(&r.inode)?;
    crate::mntflags::unregister(&r.path);
    crate::audit::event("umount", true, 0);
    ext2::on_umount(r.inode.dev);
    crate::fs::ntfs::on_umount(r.inode.dev);
    Ok(0)
}

/// mknodat: character and block devices of the kernel's device table, regular files, FIFOs; sockets are not supported.
pub fn mknodat(dirfd: u64, path: u64, mode: u64, dev: u64) -> SysResult {
    use crate::fs::dev::CharDev;
    // devices need root; regular files and FIFOs (mkfifo) do not
    if matches!(mode as u32 & S_IFMT, S_IFCHR | S_IFBLK) {
        crate::cred::require_for(crate::cred::Cap::Mknod, "mknod")?;
    }
    let (dir, _, name) = new_node_parent(dirfd, path)?;
    let perm = mode as u32 & !umask() & 0o7777;
    let (maj, min) = (((dev >> 8) & 0xfff) | ((dev >> 32) & !0xfff), (dev & 0xff) | ((dev >> 12) & !0xff));
    let inode = match mode as u32 & S_IFMT {
        0 | S_IFREG => Inode::new_file(perm),
        S_IFCHR | S_IFBLK => {
            let d = match (maj, min) {
                (1, 3) => CharDev::Null,
                (1, 5) => CharDev::Zero,
                (1, 7) => CharDev::Full,
                (1, 8) => CharDev::Random,
                (1, 9) => CharDev::Urandom,
                (5, 0) => CharDev::Tty,
                (5, 1) => CharDev::Console,
                (5, 2) => CharDev::Ptmx,
                (204, 64) => CharDev::TtyAma,
                (29, 0) if crate::drivers::gpu::get().is_some() => CharDev::Fb,
                (13, m) if m >= 64 && crate::drivers::input::get(m as usize - 64).is_some() => CharDev::Input((m - 64) as u8),
                (254, m) if m % 16 == 0 && crate::drivers::disk((m / 16) as usize).is_some() => CharDev::Blk((m / 16) as u8),
                _ => return Err(ENXIO),
            };
            Inode::new(Kind::Char(d), (mode as u32 & S_IFMT) | perm, 5)
        }
        S_IFIFO => Inode::new(Kind::Fifo(crate::fs::pipe::new_fifo()), S_IFIFO | perm, 5),
        _ => return Err(EOPNOTSUPP),
    };
    dir.add_child(&name, inode)?;
    Ok(0)
}

fn change_inode(inode: &Inode, mode: Option<u32>, uid: Option<u32>, gid: Option<u32>) -> SysResult {
    use core::sync::atomic::Ordering::Relaxed;
    // CAP_FOWNER / CAP_CHOWN / CAP_FSETID semantics, setgid dropping and setuid clearing: cred::change_inode_ok
    let new_mode = crate::cred::change_inode_ok(inode, mode, uid, gid)?;
    if let Some(m) = new_mode {
        let old = inode.mode.load(Relaxed);
        inode.mode.store((old & S_IFMT) | (m & 0o7777), Relaxed);
    }
    if uid.is_some_and(|u| u != inode.uid.load(Relaxed)) || gid.is_some_and(|g| g != inode.gid.load(Relaxed)) {
        // a change of owner clears setuid, and setgid on group-executable files (not on directories)
        if inode.mode.load(Relaxed) & S_IFMT != S_IFDIR {
            let m = inode.mode.load(Relaxed);
            inode.mode.store(cred_core::perm::mode_after_write(m), Relaxed);
        }
    }
    if let Some(u) = uid {
        inode.uid.store(u, Relaxed);
    }
    if let Some(g) = gid {
        inode.gid.store(g, Relaxed);
    }
    Ok(0)
}

/// fchmod (52), fchmodat (53), fchownat (54), fchown (55).
pub fn chmod_chown(nr: u64, a: &[u64; 6]) -> SysResult {
    let id = |v: u64| if v as u32 == u32::MAX { None } else { Some(v as u32) };
    let inode = match nr {
        52 | 55 => {
            let f = getfile(a[0])?;
            // the descriptor's own inode: the name may be gone (shm_open + shm_unlink + fchmod, wlroots/libwayland)
            match f.ops.as_any().downcast_ref::<InodeFile>() {
                Some(i) => i.inode.clone(),
                None => resolve_inode("/", &crate::fs::user_path(&f.path), true)?,
            }
        }
        53 => resolve_inode(&base_of(a[0])?, &path_arg(a[1])?, true)?,
        _ => resolve_inode(&base_of(a[0])?, &path_arg(a[1])?, a[4] & 0x100 == 0)?,
    };
    let r = match nr {
        52 => change_inode(&inode, Some(a[1] as u32), None, None),
        53 => change_inode(&inode, Some(a[2] as u32), None, None),
        54 => change_inode(&inode, None, id(a[2]), id(a[3])),
        _ => change_inode(&inode, None, id(a[1]), id(a[2])),
    };
    let _ = inode.flush();
    r
}

pub fn statfs(path_or_fd: u64, buf: u64, by_fd: bool) -> SysResult {
    if by_fd {
        getfile(path_or_fd)?;
    } else {
        resolve_inode(&cwd(), &path_arg(path_or_fd)?, true)?;
    }
    let (free, total) = crate::mm::phys::stats();
    let mut b = [0u8; 120];
    b[0..8].copy_from_slice(&0x858458f6u64.to_le_bytes()); // RAMFS_MAGIC
    b[8..16].copy_from_slice(&4096u64.to_le_bytes());
    b[16..24].copy_from_slice(&(total as u64).to_le_bytes());
    b[24..32].copy_from_slice(&(free as u64).to_le_bytes());
    b[32..40].copy_from_slice(&(free as u64).to_le_bytes());
    b[40..48].copy_from_slice(&(1u64 << 20).to_le_bytes());
    b[48..56].copy_from_slice(&(1u64 << 19).to_le_bytes());
    b[64..72].copy_from_slice(&255u64.to_le_bytes());
    b[72..80].copy_from_slice(&4096u64.to_le_bytes());
    copy_to_user(buf, &b)?;
    Ok(0)
}

pub fn truncate(path: u64, len: u64) -> SysResult {
    let r = resolve(&cwd(), &path_arg(path)?, true)?;
    if r.inode.is_dir() {
        return Err(EISDIR);
    }
    fs::check_access(&r.inode, 2)?; // write permission, as for open(O_WRONLY)
    crate::mntflags::check_write(&r.path)?;
    crate::cred::fsize_check_len(len)?;
    r.inode.truncate(len)?;
    Ok(0)
}

pub fn ftruncate(fd: u64, len: u64) -> SysResult {
    let f = getfile(fd)?;
    if !f.writable() {
        return Err(EINVAL);
    }
    crate::cred::fsize_check_len(len)?;
    f.ops.truncate(&f, len)?;
    Ok(0)
}

/// fallocate(fd, mode, offset, len): there is no block reservation here (files are sparse), so mode 0 only raises the size, and
/// the other modes validate and succeed.  What is enforced: the range must not overflow, RLIMIT_FSIZE (EFBIG + SIGXFSZ) and the
/// largest file of the file system (EFBIG), exactly like ftruncate and write.
pub fn fallocate(fd: u64, mode: u64, off: u64, len: u64) -> SysResult {
    let f = getfile(fd)?;
    if !f.writable() {
        return Err(EBADF);
    }
    if off > i64::MAX as u64 || len == 0 || len > i64::MAX as u64 {
        return Err(EINVAL);
    }
    let end = off.checked_add(len).filter(|&e| e <= i64::MAX as u64).ok_or(EFBIG)?;
    let Some(i) = f.ops.as_any().downcast_ref::<fs::InodeFile>() else { return Err(ENODEV) };
    if !matches!(i.inode.kind, fs::Kind::File(_)) {
        return Err(if i.inode.is_dir() { EISDIR } else { ENODEV });
    }
    crate::mntflags::check_write(&f.path)?;
    if mode & 0x1 == 0 {
        // (FALLOC_FL_KEEP_SIZE not set: the size may change, so it must pass the limits)
        crate::cred::fsize_check_len(end)?;
        if end > i.inode.max_file_size() {
            return Err(EFBIG);
        }
    }
    if mode == 0 && end > i.inode.size() {
        i.inode.truncate(end)?;
    }
    Ok(0)
}

pub fn faccessat(dirfd: u64, path: u64, mode: u64, flags: u64) -> SysResult {
    let inode = resolve_inode(&base_of(dirfd)?, &path_arg(path)?, flags & AT_SYMLINK_NOFOLLOW == 0)?;
    if mode & !7 != 0 {
        return Err(EINVAL);
    }
    if mode & 2 != 0 && inode.read_only() && !matches!(inode.kind, Kind::Char(_)) {
        return Err(EROFS);
    }
    // real ids (AT_EACCESS = 0x200 asks for the effective ones); F_OK needs only the path walk
    if mode != 0 {
        crate::cred::access_real(&inode, mode as u32, flags & 0x200 != 0)?;
    }
    Ok(0)
}

/// utimensat(dirfd, path, times, flags): times are not stored (no timestamps are kept settable), but a missing file is ENOENT
/// (busybox `touch` creates the file when this fails with ENOENT) and a null path means the fd itself.
pub fn utimensat(dirfd: u64, path: u64, _times: u64, flags: u64) -> SysResult {
    if path == 0 {
        getfile(dirfd)?;
        return Ok(0);
    }
    resolve_inode(&base_of(dirfd)?, &path_arg(path)?, flags & 0x100 == 0)?;
    Ok(0)
}

pub fn chdir(path: u64) -> SysResult {
    let r = resolve(&cwd(), &path_arg(path)?, true)?;
    if !r.inode.is_dir() {
        return Err(ENOTDIR);
    }
    sched::cur().proc.with_fs(|g| g.cwd = Arc::from(r.path.as_str()));
    Ok(0)
}

pub fn fchdir(fd: u64) -> SysResult {
    let f = getfile(fd)?;
    let r = resolve("/", &crate::fs::user_path(&f.path), true)?;
    if !r.inode.is_dir() {
        return Err(ENOTDIR);
    }
    sched::cur().proc.with_fs(|g| g.cwd = Arc::from(r.path.as_str()));
    Ok(0)
}

pub fn openat(dirfd: u64, path: u64, flags: u64, mode: u64) -> SysResult {
    let p = path_arg(path)?;
    let flags = flags as u32;
    let f = open_at(&base_of(dirfd)?, &p, flags, mode as u32, umask())?;
    Ok(files().alloc(f, 0, flags & O_CLOEXEC != 0, nofile_limit())? as u64)
}

pub fn close(fd: u64) -> SysResult {
    files().close(fd as i32 as i64)?;
    Ok(0)
}

pub fn close_range(first: u64, last: u64, flags: u64) -> SysResult {
    if first > last || flags & !(4 | 2) != 0 {
        return Err(EINVAL);
    }
    let t = files();
    for fd in t.open_fds() {
        if fd as u64 >= first && fd as u64 <= last {
            if flags & 4 != 0 {
                let _ = t.set_cloexec(fd as i64, true);
            } else {
                let _ = t.close(fd as i64);
            }
        }
    }
    Ok(0)
}

pub fn pipe2(fds: u64, flags: u64) -> SysResult {
    if flags & !((O_CLOEXEC | O_NONBLOCK | O_DIRECT) as u64) != 0 {
        return Err(EINVAL);
    }
    let (r, w) = pipe::new_pair(flags as u32);
    crate::cred::charge_file(&r, crate::cred::Obj::Pipe)?; // per-uid pipe cap (ENFILE)
    let t = files();
    let cx = flags as u32 & O_CLOEXEC != 0;
    let rfd = t.alloc(r, 0, cx, nofile_limit())?;
    let wfd = match t.alloc(w, 0, cx, nofile_limit()) {
        Ok(v) => v,
        Err(e) => {
            let _ = t.close(rfd as i64);
            return Err(e);
        }
    };
    if let Err(e) = copy_to_user(fds, &[(rfd as u32).to_le_bytes(), (wfd as u32).to_le_bytes()].concat()) {
        let _ = t.close(rfd as i64);
        let _ = t.close(wfd as i64);
        return Err(e);
    }
    Ok(0)
}

pub fn getdents64(fd: u64, buf: u64, count: u64) -> SysResult {
    let f = getfile(fd)?;
    let mut pos = f.pos.lock();
    let data = f.ops.getdents(&f, &mut pos, count.min(1 << 16) as usize)?;
    drop(pos);
    copy_to_user(buf, &data)?;
    Ok(data.len() as u64)
}

pub fn lseek(fd: u64, off: u64, whence: u64) -> SysResult {
    getfile(fd)?.lseek(off as i64, whence as u32)
}

const IO_CHUNK: usize = 1 << 20;

/// Kernel-side bounce buffer of read/write/pread/pwrite: zeroed, on the stack up to `IO_SMALL` bytes (the usual small I/O needs no heap
/// allocation), a zeroed `Vec` above.  Dereferences to the `len` requested bytes; callers wipe it exactly as they wiped the Vec.
const IO_SMALL: usize = 256;

struct IoBuf {
    small: [u8; IO_SMALL],
    big: Vec<u8>,
    len: usize,
}

impl IoBuf {
    fn new(len: usize) -> IoBuf {
        IoBuf { small: [0; IO_SMALL], big: if len > IO_SMALL { alloc::vec![0u8; len] } else { Vec::new() }, len }
    }
}

impl core::ops::Deref for IoBuf {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        if self.len > IO_SMALL { &self.big } else { &self.small[..self.len] }
    }
}

impl core::ops::DerefMut for IoBuf {
    fn deref_mut(&mut self) -> &mut [u8] {
        if self.len > IO_SMALL { &mut self.big } else { &mut self.small[..self.len] }
    }
}

pub fn read(fd: u64, buf: u64, count: u64) -> SysResult {
    let f = getfile(fd)?;
    if count == 0 {
        return f.read(&mut []).map(|n| n as u64);
    }
    if count > i64::MAX as u64 {
        return Err(EINVAL);
    }
    let mut total = 0u64;
    let mut tmp = IoBuf::new((count as usize).min(IO_CHUNK));
    while total < count {
        let want = ((count - total) as usize).min(IO_CHUNK);
        let n = match f.read(&mut tmp[..want]) {
            Ok(n) => n,
            Err(e) if total > 0 && e != EFAULT => return Ok(total),
            Err(e) => return Err(e),
        };
        if n == 0 {
            break;
        }
        if let Err(e) = copy_to_user(buf.wrapping_add(total), &tmp[..n]) {
            return if total > 0 { Ok(total) } else { Err(e) };
        }
        total += n as u64;
        if n < want || !f.ops.seekable() {
            break;
        }
    }
    Ok(total)
}

pub fn write(fd: u64, buf: u64, count: u64) -> SysResult {
    let f = getfile(fd)?;
    if count > i64::MAX as u64 {
        return Err(EINVAL);
    }
    let mut total = 0u64;
    let mut tmp = IoBuf::new((count as usize).min(IO_CHUNK));
    if count == 0 {
        return f.write(&[]).map(|n| n as u64);
    }
    let secret = f.wipes_write_buf();
    while total < count {
        let want = ((count - total) as usize).min(IO_CHUNK);
        if let Err(e) = copy_from_user(buf.wrapping_add(total), &mut tmp[..want]) {
            if secret {
                crate::secstat::wipe(&mut tmp);
            }
            return if total > 0 { Ok(total) } else { Err(e) };
        }
        let r = f.write(&tmp[..want]);
        if secret {
            crate::secstat::wipe(&mut tmp[..want]); // the passphrase must not linger in the kernel heap
        }
        let n = match r {
            Ok(n) => n,
            Err(e) if total > 0 => {
                let _ = e;
                return Ok(total);
            }
            Err(e) => return Err(e),
        };
        total += n as u64;
        if n < want {
            break;
        }
    }
    Ok(total)
}

fn iovecs(iov: u64, cnt: u64) -> Result<Vec<(u64, u64)>, Errno> {
    if cnt > 1024 {
        return Err(EINVAL);
    }
    let mut v = Vec::new();
    let mut sum = 0u64;
    for i in 0..cnt {
        let (b, l) = (get_u64(iov.wrapping_add(i * 16))?, get_u64(iov.wrapping_add(i * 16).wrapping_add(8))?);
        if l > i64::MAX as u64 {
            return Err(EINVAL);
        }
        sum = sum.checked_add(l).filter(|&s| s <= i64::MAX as u64).ok_or(EINVAL)?;
        v.push((b, l));
    }
    Ok(v)
}

pub fn readv(fd: u64, iov: u64, cnt: u64, off: Option<u64>) -> SysResult {
    let f = getfile(fd)?;
    if off.is_some_and(|o| o > i64::MAX as u64) {
        return Err(EINVAL); // negative offset (and `o + total` below must not overflow)
    }
    let v = iovecs(iov, cnt)?;
    let mut total = 0u64;
    for (base, len) in v {
        if len == 0 {
            continue;
        }
        let mut tmp = alloc::vec![0u8; (len as usize).min(IO_CHUNK)];
        let mut done = 0u64;
        while done < len {
            let want = ((len - done) as usize).min(IO_CHUNK);
            let r = match off {
                Some(o) => f.pread(&mut tmp[..want], o + total),
                None => f.read(&mut tmp[..want]),
            };
            let n = match r {
                Ok(n) => n,
                Err(e) => return if total > 0 { Ok(total) } else { Err(e) },
            };
            if n == 0 {
                return Ok(total);
            }
            copy_to_user(base.wrapping_add(done), &tmp[..n])?;
            done += n as u64;
            total += n as u64;
            if n < want {
                return Ok(total);
            }
        }
    }
    Ok(total)
}

pub fn writev(fd: u64, iov: u64, cnt: u64, off: Option<u64>) -> SysResult {
    let f = getfile(fd)?;
    if off.is_some_and(|o| o > i64::MAX as u64) {
        return Err(EINVAL);
    }
    let v = iovecs(iov, cnt)?;
    // Gather first so a pipe write stays atomic.
    let mut all = Vec::new();
    for (base, len) in v {
        // Copy in chunks: the buffer only grows as far as the user memory really is mapped (a length of 1 << 62 used
        // to try a kernel allocation of that size and panic).
        let mut done = 0u64;
        while done < len {
            let n = (len - done).min(IO_CHUNK as u64) as usize;
            let s = all.len();
            all.resize(s + n, 0);
            copy_from_user(base.wrapping_add(done), &mut all[s..])?;
            done += n as u64;
        }
    }
    if all.is_empty() {
        return Ok(0);
    }
    let r = match off {
        Some(o) => f.pwrite(&all, o),
        None => f.write(&all),
    };
    if f.wipes_write_buf() {
        crate::secstat::wipe(&mut all);
    }
    r.map(|n| n as u64)
}

pub fn pread64(fd: u64, buf: u64, count: u64, off: u64) -> SysResult {
    let f = getfile(fd)?;
    if off > i64::MAX as u64 {
        return Err(EINVAL);
    }
    let mut tmp = IoBuf::new((count as usize).min(IO_CHUNK));
    let n = f.pread(&mut tmp, off)?;
    copy_to_user(buf, &tmp[..n])?;
    Ok(n as u64)
}

pub fn pwrite64(fd: u64, buf: u64, count: u64, off: u64) -> SysResult {
    let f = getfile(fd)?;
    if off > i64::MAX as u64 {
        return Err(EINVAL);
    }
    let mut tmp = IoBuf::new((count as usize).min(IO_CHUNK));
    copy_from_user(buf, &mut tmp)?;
    let r = f.pwrite(&tmp, off);
    if f.wipes_write_buf() {
        crate::secstat::wipe(&mut tmp);
    }
    r.map(|n| n as u64)
}

pub fn sendfile(a: &[u64; 6]) -> SysResult {
    let (out, inp) = (getfile(a[0])?, getfile(a[1])?);
    let mut off = if a[2] != 0 { Some(get_u64(a[2])?) } else { None };
    if off.is_some_and(|o| o > i64::MAX as u64) {
        return Err(EINVAL); // `o + total` below must not overflow
    }
    let mut total = 0u64;
    let mut tmp = alloc::vec![0u8; 65536];
    while total < a[3] {
        let want = ((a[3] - total) as usize).min(tmp.len());
        let n = match off {
            Some(o) => inp.pread(&mut tmp[..want], o + total)?,
            None => inp.read(&mut tmp[..want])?,
        };
        if n == 0 {
            break;
        }
        let w = out.write(&tmp[..n])?;
        total += w as u64;
        if w < n {
            break;
        }
    }
    if let Some(o) = off.as_mut() {
        put_u64(a[2], *o + total)?;
    }
    Ok(total)
}

pub fn readlinkat(dirfd: u64, path: u64, buf: u64, size: u64) -> SysResult {
    let p = path_arg(path)?;
    let inode = resolve_inode(&base_of(dirfd)?, &p, false)?;
    let Kind::Symlink(target) = &inode.kind else { return Err(EINVAL) };
    let n = target.len().min(size as usize);
    copy_to_user(buf, &target.as_bytes()[..n])?;
    Ok(n as u64)
}

fn stat_of(dirfd: u64, path: u64, flags: u64) -> Result<Stat, Errno> {
    let p = if path != 0 { path_arg(path)? } else { SStr::new() };
    if p.is_empty() {
        if flags & AT_EMPTY_PATH == 0 {
            return Err(ENOENT);
        }
        let f = getfile(dirfd)?;
        return Ok(f.ops.stat(&f));
    }
    let inode = resolve_inode(&base_of(dirfd)?, &p, flags & AT_SYMLINK_NOFOLLOW == 0)?;
    Ok(inode_stat(&inode))
}

pub fn newfstatat(dirfd: u64, path: u64, buf: u64, flags: u64) -> SysResult {
    let st = stat_of(dirfd, path, flags)?;
    copy_to_user(buf, &st.to_bytes())?;
    Ok(0)
}

pub fn fstat(fd: u64, buf: u64) -> SysResult {
    let f = getfile(fd)?;
    copy_to_user(buf, &f.ops.stat(&f).to_bytes())?;
    Ok(0)
}

pub fn statx(a: &[u64; 6]) -> SysResult {
    let st = stat_of(a[0], a[1], a[2])?;
    copy_to_user(a[4], &st.to_statx())?;
    Ok(0)
}

pub fn memfd_create(name: u64, _flags: u64) -> SysResult {
    let n = path_arg(name)?;
    let inode = Inode::new_file(0o600);
    let f = File::new(Box::new(InodeFile { inode }), O_RDWR, &alloc::format!("/memfd:{n} (deleted)"));
    crate::cred::charge_file(&f, crate::cred::Obj::Shm)?;
    Ok(files().alloc(f, 0, _flags & 1 != 0, nofile_limit())? as u64)
}

// ---- poll / select -------------------------------------------------------------------------------------------

pub fn ppoll(a: &[u64; 6]) -> SysResult {
    let (fds, nfds) = (a[0], a[1]);
    if nfds > 1 << 16 {
        return Err(EINVAL);
    }
    let deadline = timespec_deadline(a[2], false)?;
    do_poll(fds, nfds, deadline, a[3])
}

fn do_poll(fds: u64, nfds: u64, deadline: Option<u64>, sigmask: u64) -> SysResult {
    let mut raw = alloc::vec![0u8; nfds as usize * 8];
    copy_from_user(fds, &mut raw)?;
    let t = files();
    let mut fl = Vec::new();
    let mut ev = Vec::new();
    let mut idx = Vec::new(); // index in the user array of each entry of `fl`
    for i in 0..nfds as usize {
        let fd = i32::from_le_bytes(raw[i * 8..i * 8 + 4].try_into().unwrap());
        let e = u16::from_le_bytes(raw[i * 8 + 4..i * 8 + 6].try_into().unwrap()) as u32;
        // A negative fd is ignored (revents 0, never ready): it must not take part in the wait at all, or it would count as POLLNVAL
        // and poll() would return at once, forever (a program that sets a closed descriptor to -1 would spin at 100% CPU).
        if fd < 0 {
            continue;
        }
        fl.push(t.get(fd as i64).ok());
        ev.push(e);
        idx.push(i);
    }
    let saved = sched::cur().sig_blocked.load(core::sync::atomic::Ordering::Relaxed);
    if sigmask != 0 {
        sched::cur().sig_blocked.store(get_u64(sigmask)?, core::sync::atomic::Ordering::Relaxed);
    }
    let r = epoll::poll_set(&fl, &ev, deadline);
    if sigmask != 0 {
        sched::cur().sig_blocked.store(saved, core::sync::atomic::Ordering::Relaxed);
    }
    let (rev, _) = r?;
    let mut n = 0;
    for i in 0..nfds as usize {
        raw[i * 8 + 6..i * 8 + 8].copy_from_slice(&0u16.to_le_bytes());
    }
    for (k, &i) in idx.iter().enumerate() {
        n += (rev[k] != 0) as u64;
        raw[i * 8 + 6..i * 8 + 8].copy_from_slice(&(rev[k] as u16).to_le_bytes());
    }
    copy_to_user(fds, &raw)?;
    Ok(n)
}

pub fn pselect6(a: &[u64; 6]) -> SysResult {
    let nfds = a[0] as usize;
    if nfds > 1024 {
        return Err(EINVAL);
    }
    let deadline = timespec_deadline(a[4], false)?;
    let words = nfds.div_ceil(64);
    let rd = |p: u64| -> Result<Vec<u64>, Errno> {
        let mut v = alloc::vec![0u64; words];
        if p != 0 {
            for (i, w) in v.iter_mut().enumerate() {
                *w = get_u64(p.wrapping_add(i as u64 * 8))?;
            }
        }
        Ok(v)
    };
    let (rs, ws, es) = (rd(a[1])?, rd(a[2])?, rd(a[3])?);
    let t = files();
    let mut fl = Vec::new();
    let mut ev = Vec::new();
    let mut idx = Vec::new();
    for fd in 0..nfds {
        let m = 1u64 << (fd % 64);
        let e = (if rs[fd / 64] & m != 0 { POLLIN } else { 0 }) | (if ws[fd / 64] & m != 0 { POLLOUT } else { 0 }) | (if es[fd / 64] & m != 0 { POLLPRI } else { 0 });
        if e != 0 {
            fl.push(Some(t.get(fd as i64)?));
            ev.push(e);
            idx.push(fd);
        }
    }
    let (rev, _) = epoll::poll_set(&fl, &ev, deadline)?;
    let (mut ro, mut wo, mut eo) = (alloc::vec![0u64; words], alloc::vec![0u64; words], alloc::vec![0u64; words]);
    let mut n = 0;
    for (k, fd) in idx.iter().enumerate() {
        let m = 1u64 << (fd % 64);
        let r = rev[k];
        if r & (POLLIN | POLLHUP | POLLERR) != 0 && ev[k] & POLLIN != 0 {
            ro[fd / 64] |= m;
            n += 1;
        }
        if r & (POLLOUT | POLLERR) != 0 && ev[k] & POLLOUT != 0 {
            wo[fd / 64] |= m;
            n += 1;
        }
        if r & POLLPRI != 0 {
            eo[fd / 64] |= m;
            n += 1;
        }
    }
    for (p, v) in [(a[1], &ro), (a[2], &wo), (a[3], &eo)] {
        if p != 0 {
            for (i, w) in v.iter().enumerate() {
                put_u64(p.wrapping_add(i as u64 * 8), *w)?;
            }
        }
    }
    Ok(n)
}

// ---- sockets (through the NetOps seam) -------------------------------------------------------------------------

pub fn socket_call(nr: u64, a: &[u64; 6]) -> SysResult {
    let Some(net) = crate::net::get() else {
        return Err(if nr == 198 || nr == 199 { EAFNOSUPPORT } else { ENOSYS });
    };
    let cx = |ty: u64| ty as u32 & O_CLOEXEC != 0;
    match nr {
        198 => {
            let f = net.socket(a[0], a[1], a[2])?;
            crate::cred::charge_file(&f, crate::cred::Obj::Sock)?;
            let flags = (a[1] as u32) & (O_NONBLOCK | O_CLOEXEC);
            f.flags.fetch_or(flags & O_NONBLOCK, core::sync::atomic::Ordering::Relaxed);
            Ok(files().alloc(f, 0, cx(a[1]), nofile_limit())? as u64)
        }
        199 => {
            let (x, y) = net.socketpair(a[0], a[1], a[2])?;
            crate::cred::charge_file(&x, crate::cred::Obj::Sock)?;
            crate::cred::charge_file(&y, crate::cred::Obj::Sock)?;
            let t = files();
            let fx = t.alloc(x, 0, cx(a[1]), nofile_limit())?;
            let fy = t.alloc(y, 0, cx(a[1]), nofile_limit())?;
            copy_to_user(a[3], &[(fx as u32).to_le_bytes(), (fy as u32).to_le_bytes()].concat())?;
            Ok(0)
        }
        202 | 242 => {
            let f = getfile(a[0])?;
            let flags = if nr == 242 { a[3] } else { 0 };
            let n = net.accept(&f, a[1], a[2], flags)?;
            crate::cred::charge_file(&n, crate::cred::Obj::Sock)?;
            if flags as u32 & O_NONBLOCK != 0 {
                n.flags.fetch_or(O_NONBLOCK, core::sync::atomic::Ordering::Relaxed);
            }
            Ok(files().alloc(n, 0, flags as u32 & O_CLOEXEC != 0, nofile_limit())? as u64)
        }
        269 | 243 => {
            // sendmmsg / recvmmsg: struct mmsghdr { struct msghdr hdr (56 bytes); unsigned msg_len } is 64 bytes
            let f = getfile(a[0])?;
            let vlen = (a[2] as usize).min(1024);
            let mut done = 0u64;
            for k in 0..vlen {
                let p = a[1] + 64 * k as u64;
                let flags = if nr == 243 && k > 0 { a[3] | 0x40 } else { a[3] };
                match net.call(if nr == 269 { 211 } else { 212 }, &f, &[a[0], p, flags, 0, 0, 0]) {
                    Ok(n) => {
                        copy_to_user(p.wrapping_add(56), &(n as u32).to_le_bytes())?;
                        done += 1;
                    }
                    Err(e) => return if done > 0 { Ok(done) } else { Err(e) },
                }
            }
            Ok(done)
        }
        _ => {
            let f = getfile(a[0])?;
            net.call(nr, &f, a)
        }
    }
}

#[allow(dead_code)]
fn _unused() {
    let _ = ERESTARTSYS;
}
