// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! `epoll`: a kernel-side interest list of files, queried for readiness.
//!
//! Level-triggered.  `EPOLLET` is accepted but behaves level-triggered, which
//! is safe for correctly written edge-triggered code (it only costs spurious
//! wake-ups).  `EPOLLONESHOT` is honoured.

use super::{File, FileObject, POLLERR, POLLHUP, POLLIN};
use crate::errno::*;
use crate::sync::Spinlock;
use alloc::collections::BTreeMap;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::any::Any;
use core::sync::atomic::Ordering;

pub const EPOLLONESHOT: u32 = 1 << 30;
const MAX_NESTING: u32 = 4;
const MAX_ITEMS: usize = 4096;

struct Item {
    /// Weak: closing the last descriptor of a file removes it from every epoll.
    file: Weak<File>,
    events: u32,
    data: u64,
    /// A one-shot item that has fired and not been re-armed.
    disarmed: bool,
}

pub struct Epoll {
    items: Spinlock<BTreeMap<u64, Item>>,
}

/// Nesting guard: the depth of nested `Epoll::poll` calls (epoll fds inside epoll sets) of the *calling thread* (a global
/// counter, as there used to be, lets concurrent scans on several CPUs make each other give up and miss events).
struct Nesting(Option<Arc<crate::task::Thread>>);
impl Nesting {
    /// Enter one level; `ok()` says whether the depth is still within the limit.
    fn enter() -> (Nesting, bool) {
        match crate::task::try_current_thread() {
            Some(t) => {
                let ok = t.epoll_depth.fetch_add(1, Ordering::Relaxed) < MAX_NESTING;
                (Nesting(Some(t)), ok)
            }
            None => (Nesting(None), true),
        }
    }
}
impl Drop for Nesting {
    fn drop(&mut self) {
        if let Some(t) = &self.0 {
            t.epoll_depth.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

impl Epoll {
    pub fn new() -> Epoll {
        Epoll { items: Spinlock::new(BTreeMap::new()) }
    }

    pub fn add(&self, fd: u64, file: &Arc<File>, events: u32, data: u64) -> Result<(), Errno> {
        let mut items = self.items.lock();
        // A stale entry for a closed file may still occupy the fd number.
        if items.get(&fd).is_some_and(|i| i.file.upgrade().is_some()) {
            return Err(EEXIST);
        }
        if items.len() >= MAX_ITEMS {
            return Err(ENOSPC);
        }
        items.insert(fd, Item { file: Arc::downgrade(file), events, data, disarmed: false });
        Ok(())
    }

    pub fn modify(&self, fd: u64, events: u32, data: u64) -> Result<(), Errno> {
        let mut items = self.items.lock();
        let item = items.get_mut(&fd).filter(|i| i.file.upgrade().is_some()).ok_or(ENOENT)?;
        item.events = events;
        item.data = data;
        item.disarmed = false;
        Ok(())
    }

    pub fn remove(&self, fd: u64) -> Result<(), Errno> {
        self.items.lock().remove(&fd).map(|_| ()).ok_or(ENOENT)
    }

    /// Collect up to `max` ready items as (events, data).
    pub fn collect(&self, max: usize) -> Vec<(u32, u64)> {
        let mut ready = Vec::new();
        let (_guard, within) = Nesting::enter();
        if within {
            // Files are polled with the list unlocked: a nested epoll may be this one.
            let snapshot: Vec<(u64, Weak<File>, u32, u64)> = self
                .items
                .lock()
                .iter()
                .filter(|(_, i)| !i.disarmed)
                .map(|(&fd, i)| (fd, i.file.clone(), i.events, i.data))
                .collect();
            let mut dead = Vec::new();
            for (fd, file, events, data) in snapshot {
                let Some(file) = file.upgrade() else {
                    dead.push(fd);
                    continue;
                };
                let revents = file.poll() & (events | POLLERR | POLLHUP);
                drop(file);
                if revents != 0 && ready.len() < max {
                    ready.push((revents, data));
                    if events & EPOLLONESHOT != 0
                        && let Some(item) = self.items.lock().get_mut(&fd)
                    {
                        item.disarmed = true;
                    }
                }
            }
            if !dead.is_empty() {
                let mut items = self.items.lock();
                for fd in dead {
                    if items.get(&fd).is_some_and(|i| i.file.upgrade().is_none()) {
                        items.remove(&fd);
                    }
                }
            }
        }
        ready
    }
}

impl FileObject for Epoll {
    fn poll(&self) -> u32 {
        // Peek without consuming one-shot items.
        let mut any = false;
        let (_guard, within) = Nesting::enter();
        if within {
            let snapshot: Vec<(Weak<File>, u32)> =
                self.items.lock().values().filter(|i| !i.disarmed).map(|i| (i.file.clone(), i.events)).collect();
            any = snapshot
                .iter()
                .any(|(file, events)| file.upgrade().is_some_and(|f| f.poll() & (events | POLLERR | POLLHUP) != 0));
        }
        if any { POLLIN } else { 0 }
    }

    fn label(&self) -> &'static str {
        "anon_inode:[eventpoll]"
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}
