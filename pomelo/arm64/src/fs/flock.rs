// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Advisory record locks: fcntl F_GETLK / F_SETLK / F_SETLKW (POSIX, owner = process) and F_OFD_GETLK / F_OFD_SETLK /
//! F_OFD_SETLKW (owner = open file description).  One global table keyed by inode; a lock remembers the `File` it was
//! set through and goes away when that file is dropped (a simplification: POSIX says closing *any* descriptor of the file
//! drops the process's locks).  No deadlock detection (EDEADLK); F_SETLKW sleeps until the conflicting lock goes.

use super::*;
use crate::sched;
use crate::signal;
use crate::uaccess::*;

#[derive(Clone)]
struct Lock {
    ino: usize,
    owner: u64,
    file: usize,
    write: bool,
    start: u64,
    end: u64, // inclusive, u64::MAX = to EOF
    pid: u32,
}

static LOCKS: Spinlock<Vec<Lock>> = Spinlock::new(Vec::new());
static WQ: WaitQueue = WaitQueue::new();

fn overlap(a: &Lock, s: u64, e: u64) -> bool {
    a.start <= e && s <= a.end
}

fn conflict(l: &[Lock], me: &Lock) -> Option<Lock> {
    l.iter().find(|x| x.ino == me.ino && x.owner != me.owner && overlap(x, me.start, me.end) && (x.write || me.write)).cloned()
}

/// Drop the lock range [s, e] of `owner` on `ino`, splitting locks that stick out.
fn remove_range(l: &mut Vec<Lock>, ino: usize, owner: u64, s: u64, e: u64) {
    let mut out = Vec::with_capacity(l.len() + 1);
    for x in l.drain(..) {
        if x.ino != ino || x.owner != owner || !overlap(&x, s, e) {
            out.push(x);
            continue;
        }
        if x.start < s {
            let mut a = x.clone();
            a.end = s - 1;
            out.push(a);
        }
        if x.end > e {
            let mut b = x.clone();
            b.start = e + 1;
            out.push(b);
        }
    }
    *l = out;
}

/// `cmd`: 5/6/7 POSIX, 36/37/38 OFD.  `arg`: user pointer to `struct flock` (32 bytes on aarch64).
pub fn fcntl_lock(f: &Arc<File>, cmd: u64, arg: u64) -> Result<u64, Errno> {
    let Some(inf) = f.ops.as_any().downcast_ref::<InodeFile>() else {
        return Ok(0); // sockets, pipes, ttys: nothing to lock
    };
    let mut raw = [0u8; 32];
    copy_from_user(arg, &mut raw)?;
    let ty = i16::from_le_bytes([raw[0], raw[1]]);
    let whence = i16::from_le_bytes([raw[2], raw[3]]);
    let start = i64::from_le_bytes(raw[8..16].try_into().unwrap());
    let len = i64::from_le_bytes(raw[16..24].try_into().unwrap());
    if !(0..=2).contains(&ty) {
        return Err(EINVAL);
    }
    let base = match whence {
        0 => 0i64,
        1 => *f.pos.lock() as i64,
        2 => inf.inode.size() as i64,
        _ => return Err(EINVAL),
    };
    let mut s = base.checked_add(start).ok_or(EINVAL)?;
    let mut e: i64 = if len == 0 { i64::MAX } else { s.checked_add(len).ok_or(EINVAL)? - 1 };
    if len < 0 {
        // a negative length locks [start+len, start-1]
        e = s - 1;
        s = s.checked_add(len).ok_or(EINVAL)?;
    }
    if s < 0 || e < s && len != 0 {
        return Err(EINVAL);
    }
    let (s, e) = (s as u64, if len == 0 { u64::MAX } else { e as u64 });
    let ofd = cmd >= 36;
    let proc = sched::cur().proc.clone();
    let owner = if ofd { Arc::as_ptr(f) as usize as u64 } else { Arc::as_ptr(&proc) as usize as u64 };
    let ino = Arc::as_ptr(&inf.inode) as usize;
    let me = Lock { ino, owner, file: Arc::as_ptr(f) as usize, write: ty == 1, start: s, end: e, pid: if ofd { 0 } else { proc.pid }, };
    let acc = f.flags.load(Ordering::Relaxed) & O_ACCMODE;
    match cmd {
        5 | 36 => {
            let found = {
                let l = LOCKS.lock();
                if ty == 2 { None } else { conflict(&l, &me) }
            };
            match found {
                None => copy_to_user(arg, &[2u8, 0])?, // F_UNLCK: nothing in the way
                Some(c) => {
                    let mut o = raw;
                    o[0..2].copy_from_slice(&(if c.write { 1i16 } else { 0 }).to_le_bytes());
                    o[2..4].copy_from_slice(&0i16.to_le_bytes());
                    o[8..16].copy_from_slice(&(c.start as i64).to_le_bytes());
                    let l = if c.end == u64::MAX { 0 } else { (c.end - c.start + 1) as i64 };
                    o[16..24].copy_from_slice(&l.to_le_bytes());
                    o[24..28].copy_from_slice(&(c.pid as i32).to_le_bytes());
                    copy_to_user(arg, &o)?;
                }
            }
            Ok(0)
        }
        _ => {
            if ty == 2 {
                remove_range(&mut LOCKS.lock(), ino, owner, s, e);
                WQ.wake_all();
                return Ok(0);
            }
            if (ty == 0 && acc == O_WRONLY) || (ty == 1 && acc == O_RDONLY) {
                return Err(EBADF);
            }
            let wait = cmd == 7 || cmd == 38;
            let r = WQ.wait_until(None, || {
                let mut l = LOCKS.lock();
                if conflict(&l, &me).is_some() {
                    return if wait { None } else { Some(Err(EAGAIN)) };
                }
                remove_range(&mut l, ino, owner, s, e);
                l.push(me.clone());
                Some(Ok(()))
            });
            match r {
                Ok(Ok(())) => Ok(0),
                Ok(Err(e)) => Err(e),
                Err(_) => Err(signal::ERESTARTSYS),
            }
        }
    }
}

/// A file description went away: its locks go with it.
pub fn release_file(f: *const File) {
    let mut l = LOCKS.lock();
    let n = l.len();
    l.retain(|x| x.file != f as usize);
    let changed = l.len() != n;
    drop(l);
    if changed {
        WQ.wake_all();
    }
}

pub fn any() -> bool {
    !LOCKS.lock().is_empty()
}
