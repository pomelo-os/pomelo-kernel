// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! inotify.  Watches are keyed by the normalised path of the watched directory or file (the VFS has no parent pointers
//! or dentries), and events are raised by the file system system calls (create, mkdir, unlink, rename, write, close of a
//! writable file), not by the inodes: a change made through another path name of the same object is not seen.  That is
//! what the desktop's settings/trash/desktop-folder watches need.  With no watch registered `active()` is false and the
//! hooks cost one atomic load.

use super::*;
use crate::sched;
use crate::signal;
use alloc::sync::Weak;

pub const IN_MODIFY: u32 = 0x2;
pub const IN_ATTRIB: u32 = 0x4;
pub const IN_CLOSE_WRITE: u32 = 0x8;
pub const IN_MOVED_FROM: u32 = 0x40;
pub const IN_MOVED_TO: u32 = 0x80;
pub const IN_CREATE: u32 = 0x100;
pub const IN_DELETE: u32 = 0x200;
pub const IN_ISDIR: u32 = 0x4000_0000;
const IN_ALL: u32 = 0xfff;
const IN_MASK_ADD: u32 = 0x2000_0000;
const IN_IGNORED: u32 = 0x8000;

static NWATCH: AtomicU32 = AtomicU32::new(0);
static COOKIE: AtomicU32 = AtomicU32::new(1);
static INSTANCES: Spinlock<Vec<Weak<Inotify>>> = Spinlock::new(Vec::new());

struct State {
    events: VecDeque<Vec<u8>>,
    watches: BTreeMap<i32, (String, u32)>,
    next_wd: i32,
}

pub struct Inotify {
    st: Spinlock<State>,
}

pub fn active() -> bool {
    NWATCH.load(Ordering::Relaxed) != 0
}

pub fn new_cookie() -> u32 {
    COOKIE.fetch_add(1, Ordering::Relaxed)
}

pub fn create(flags: u32) -> Arc<File> {
    let i = Arc::new(Inotify { st: Spinlock::new(State { events: VecDeque::new(), watches: BTreeMap::new(), next_wd: 1 }) });
    INSTANCES.lock().push(Arc::downgrade(&i));
    // The File owns the ops by Box: keep a second handle through a wrapper.
    File::new(Box::new(Handle(i)), O_RDWR | (flags & O_NONBLOCK), "anon_inode:[inotify]")
}

struct Handle(Arc<Inotify>);

fn norm(p: &str) -> &str {
    if p.len() > 1 { p.trim_end_matches('/') } else { p }
}

fn push(i: &Inotify, wd: i32, mask: u32, cookie: u32, name: &str) {
    let mut st = i.st.lock();
    let len = if name.is_empty() { 0 } else { (name.len() + 1 + 15) & !15 };
    // coalesce an identical event at the tail (Linux does the same)
    let mut e = Vec::with_capacity(16 + len);
    e.extend_from_slice(&wd.to_le_bytes());
    e.extend_from_slice(&mask.to_le_bytes());
    e.extend_from_slice(&cookie.to_le_bytes());
    e.extend_from_slice(&(len as u32).to_le_bytes());
    e.extend_from_slice(name.as_bytes());
    e.resize(16 + len, 0);
    if st.events.back().is_some_and(|b| *b == e) && cookie == 0 {
        return;
    }
    if st.events.len() > 16384 {
        return;
    }
    st.events.push_back(e);
}

/// Something happened to the entry `name` of directory `dir` (a global normalised path).
pub fn dir_event(dir: &str, name: &str, mask: u32, cookie: u32) {
    if !active() {
        return;
    }
    let dir = norm(dir);
    let list: Vec<Arc<Inotify>> = INSTANCES.lock().iter().filter_map(|w| w.upgrade()).collect();
    let mut any = false;
    for i in list {
        let hits: Vec<(i32, u32)> = i.st.lock().watches.iter().filter(|(_, (p, m))| norm(p) == dir && m & mask & IN_ALL != 0).map(|(wd, (_, m))| (*wd, *m)).collect();
        for (wd, _) in hits {
            push(&i, wd, mask, cookie, name);
            any = true;
        }
    }
    if any {
        notify();
    }
}

/// Something happened to the file or directory at `path` itself.
pub fn self_event(path: &str, mask: u32) {
    if !active() {
        return;
    }
    let path = norm(path);
    if let Some(pos) = path.rfind('/') {
        let (dir, name) = (if pos == 0 { "/" } else { &path[..pos] }, &path[pos + 1..]);
        dir_event(dir, name, mask, 0);
    }
    let list: Vec<Arc<Inotify>> = INSTANCES.lock().iter().filter_map(|w| w.upgrade()).collect();
    let mut any = false;
    for i in list {
        let hits: Vec<i32> = i.st.lock().watches.iter().filter(|(_, (p, m))| norm(p) == path && m & mask & IN_ALL != 0).map(|(wd, _)| *wd).collect();
        for wd in hits {
            push(&i, wd, mask, 0, "");
            any = true;
        }
    }
    if any {
        notify();
    }
}

pub fn add_watch(f: &File, path: String, mask: u32) -> Result<i32, Errno> {
    let h = f.ops.as_any().downcast_ref::<Handle>().ok_or(EINVAL)?;
    let mut st = h.0.st.lock();
    if let Some((wd, w)) = st.watches.iter_mut().find(|(_, (p, _))| *p == path) {
        w.1 = if mask & IN_MASK_ADD != 0 { w.1 | mask } else { mask };
        return Ok(*wd);
    }
    let wd = st.next_wd;
    st.next_wd += 1;
    st.watches.insert(wd, (path, mask));
    NWATCH.fetch_add(1, Ordering::Relaxed);
    Ok(wd)
}

pub fn rm_watch(f: &File, wd: i32) -> Result<(), Errno> {
    let h = f.ops.as_any().downcast_ref::<Handle>().ok_or(EINVAL)?;
    if h.0.st.lock().watches.remove(&wd).is_none() {
        return Err(EINVAL);
    }
    NWATCH.fetch_sub(1, Ordering::Relaxed);
    push(&h.0, wd, IN_IGNORED, 0, "");
    notify();
    Ok(())
}

impl Drop for Handle {
    fn drop(&mut self) {
        let n = self.0.st.lock().watches.len() as u32;
        NWATCH.fetch_sub(n, Ordering::Relaxed);
        INSTANCES.lock().retain(|w| w.upgrade().is_some_and(|a| !Arc::ptr_eq(&a, &self.0)));
    }
}

impl FileOps for Handle {
    fn read(&self, f: &File, buf: &mut [u8], _off: u64) -> Result<usize, Errno> {
        let nb = f.nonblock();
        let i = &self.0;
        let r = POLL_WQ.wait_until(None, || {
            let mut st = i.st.lock();
            let Some(first) = st.events.front() else { return if nb { Some(Err(EAGAIN)) } else { None } };
            if first.len() > buf.len() {
                return Some(Err(EINVAL));
            }
            let mut out = Vec::new();
            while let Some(e) = st.events.front() {
                if out.len() + e.len() > buf.len() {
                    break;
                }
                out.extend_from_slice(e);
                st.events.pop_front();
            }
            Some(Ok(out))
        });
        match r {
            Ok(Ok(o)) => {
                buf[..o.len()].copy_from_slice(&o);
                Ok(o.len())
            }
            Ok(Err(e)) => Err(e),
            Err(_) => Err(signal::ERESTARTSYS),
        }
    }

    fn poll(&self, _f: &File) -> u32 {
        if self.0.st.lock().events.is_empty() { 0 } else { POLLIN }
    }

    fn ioctl(&self, _f: &File, req: u64, arg: u64) -> Result<u64, Errno> {
        if req == 0x541b {
            let n: usize = self.0.st.lock().events.iter().map(|e| e.len()).sum();
            crate::uaccess::put_u32(arg, n as u32)?;
            return Ok(0);
        }
        Err(ENOTTY)
    }
    fn stat(&self, _f: &File) -> Stat {
        Stat { mode: 0o600, nlink: 1, ..Stat::default() }
    }
    fn label(&self) -> &'static str {
        "anon_inode:[inotify]"
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

#[allow(dead_code)]
fn _u() {
    let _ = sched::cur;
}
