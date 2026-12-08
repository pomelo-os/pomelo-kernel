// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! epoll and the shared poll machinery.  Every readiness change calls `fs::notify()`, which wakes every
//! sleeping poller; each re-evaluates its files.  Edge-triggered mode is treated as level-triggered (a
//! documented gap: applications must already cope with spurious readiness), EPOLLONESHOT is honoured.
//! `struct epoll_event` is 16 bytes on aarch64 (it is only packed on x86).

use super::*;
use crate::sched;
use alloc::sync::Weak;

pub const EPOLLIN: u32 = 1;
pub const EPOLLOUT: u32 = 4;
pub const EPOLLERR: u32 = 8;
pub const EPOLLHUP: u32 = 0x10;
pub const EPOLLONESHOT: u32 = 1 << 30;
pub const EPOLLET: u32 = 1 << 31;

const CTL_ADD: u32 = 1;
const CTL_DEL: u32 = 2;
const CTL_MOD: u32 = 3;

struct Item {
    file: Weak<File>,
    events: u32,
    data: u64,
    armed: bool,
}

pub struct Epoll {
    items: Spinlock<BTreeMap<i64, Item>>,
}

pub fn create(flags: u32) -> Arc<File> {
    File::new(Box::new(Epoll { items: Spinlock::new(BTreeMap::new()) }), O_RDWR | (flags & O_NONBLOCK), "anon_inode:[eventpoll]")
}

pub fn ctl(ep: &File, op: u32, fd: i64, target: Arc<File>, events: u32, data: u64) -> Result<(), Errno> {
    let e = ep.ops.as_any().downcast_ref::<Epoll>().ok_or(EINVAL)?;
    if core::ptr::eq(target.ops.as_any() as *const _ as *const u8, ep.ops.as_any() as *const _ as *const u8) {
        return Err(EINVAL);
    }
    let mut items = e.items.lock();
    match op {
        CTL_ADD => {
            if items.contains_key(&fd) {
                return Err(EEXIST);
            }
            // POLLERR and POLLHUP are always reported.
            items.insert(fd, Item { file: Arc::downgrade(&target), events, data, armed: true });
        }
        CTL_MOD => {
            let it = items.get_mut(&fd).ok_or(ENOENT)?;
            it.events = events;
            it.data = data;
            it.armed = true;
            it.file = Arc::downgrade(&target);
        }
        CTL_DEL => {
            items.remove(&fd).ok_or(ENOENT)?;
        }
        _ => return Err(EINVAL),
    }
    drop(items);
    notify();
    Ok(())
}

impl Epoll {
    fn collect(&self, max: usize) -> Vec<(u32, u64)> {
        let mut out = Vec::new();
        let mut items = self.items.lock();
        let mut dead = Vec::new();
        for (fd, it) in items.iter_mut() {
            if out.len() >= max {
                break;
            }
            let Some(f) = it.file.upgrade() else {
                dead.push(*fd);
                continue;
            };
            if !it.armed {
                continue;
            }
            let ready = f.poll() & (it.events | EPOLLERR | EPOLLHUP);
            if ready != 0 {
                out.push((ready, it.data));
                if it.events & EPOLLONESHOT != 0 {
                    it.armed = false;
                }
            }
        }
        for d in dead {
            items.remove(&d);
        }
        out
    }
}

/// epoll_pwait core: waits until something is ready, `deadline` (counter) passes, or a signal arrives.
pub fn wait(ep: &File, max: usize, deadline: Option<u64>) -> Result<Vec<(u32, u64)>, Errno> {
    let e = ep.ops.as_any().downcast_ref::<Epoll>().ok_or(EINVAL)?;
    let r = POLL_WQ.wait_until(deadline, || {
        let v = e.collect(max);
        if v.is_empty() { None } else { Some(v) }
    });
    match r {
        Ok(v) => Ok(v),
        Err(ETIMEDOUT) => Ok(Vec::new()),
        Err(e) => Err(e),
    }
}

impl FileOps for Epoll {
    fn poll(&self, _f: &File) -> u32 {
        if self.collect_peek() { POLLIN } else { 0 }
    }
    fn stat(&self, _f: &File) -> Stat {
        Stat { mode: 0o600, nlink: 1, ..Stat::default() }
    }
    fn label(&self) -> &'static str {
        "anon_inode:[eventpoll]"
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

impl Epoll {
    fn collect_peek(&self) -> bool {
        let items = self.items.lock();
        items.values().any(|it| it.armed && it.file.upgrade().is_some_and(|f| f.poll() & (it.events | EPOLLERR | EPOLLHUP) != 0))
    }
}

/// One entry of a poll(2) set: (file, requested events).  Returns revents for each.
pub fn poll_set(files: &[Option<Arc<File>>], events: &[u32], deadline: Option<u64>) -> Result<(Vec<u32>, usize), Errno> {
    let eval = || -> (Vec<u32>, usize) {
        let mut n = 0;
        let rev: Vec<u32> = files
            .iter()
            .zip(events)
            .map(|(f, &ev)| match f {
                None => POLLNVAL,
                Some(f) => {
                    let r = f.poll() & (ev | POLLERR | POLLHUP | POLLNVAL);
                    r
                }
            })
            .inspect(|&r| n += (r != 0) as usize)
            .collect();
        (rev, n)
    };
    let r = POLL_WQ.wait_until(deadline, || {
        let (rev, n) = eval();
        if n > 0 { Some((rev, n)) } else { None }
    });
    match r {
        Ok(v) => Ok(v),
        Err(ETIMEDOUT) => Ok((alloc::vec![0; files.len()], 0)),
        Err(e) => Err(e),
    }
}

#[allow(dead_code)]
fn _s() {
    let _ = sched::now_ns;
}
