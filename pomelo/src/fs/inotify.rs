// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! `inotify`: file system change notification.
//!
//! Provided events: IN_CREATE, IN_DELETE, IN_MOVED_FROM, IN_MOVED_TO on
//! directories; IN_MODIFY, IN_ATTRIB, IN_CLOSE_WRITE on files (also reported
//! to a watch on the containing directory, with the file name);
//! IN_DELETE_SELF and IN_IGNORED when a watched object goes away.
//! Not provided: IN_OPEN, IN_ACCESS, IN_CLOSE_NOWRITE.

use super::ramfs::Inode;
use super::{FileObject, POLL_WQ, POLLIN, notify};
use crate::errno::*;
use crate::sync::Spinlock;
use crate::task::signal;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::any::Any;
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

pub const IN_MODIFY: u32 = 0x2;
pub const IN_ATTRIB: u32 = 0x4;
pub const IN_CLOSE_WRITE: u32 = 0x8;
pub const IN_MOVED_FROM: u32 = 0x40;
pub const IN_MOVED_TO: u32 = 0x80;
pub const IN_CREATE: u32 = 0x100;
pub const IN_DELETE: u32 = 0x200;
pub const IN_DELETE_SELF: u32 = 0x400;
pub const IN_IGNORED: u32 = 0x8000;
pub const IN_ONLYDIR: u32 = 0x0100_0000;
pub const IN_DONT_FOLLOW: u32 = 0x0200_0000;
pub const IN_MASK_ADD: u32 = 0x2000_0000;
pub const IN_ISDIR: u32 = 0x4000_0000;

const EVENT_BITS: u32 = 0xfff;
const MAX_QUEUED: usize = 4096;
const MAX_WATCHES: usize = 8192;

/// One watch, stored on the watched inode.
pub struct Watch {
    owner: Weak<Inotify>,
    wd: i32,
    mask: u32,
}

struct Event {
    wd: i32,
    mask: u32,
    cookie: u32,
    name: String,
}

struct State {
    next_wd: i32,
    watched: BTreeMap<i32, Arc<Inode>>,
    queue: VecDeque<Event>,
}

pub struct Inotify {
    me: Weak<Inotify>,
    state: Spinlock<State>,
}

/// Number of watches in the system; lets the hot paths skip all work when zero.
static ACTIVE: AtomicUsize = AtomicUsize::new(0);
static COOKIE: AtomicU32 = AtomicU32::new(1);

pub fn active() -> bool {
    ACTIVE.load(Ordering::Relaxed) != 0
}

/// A fresh cookie tying an IN_MOVED_FROM to its IN_MOVED_TO.
pub fn cookie() -> u32 {
    COOKIE.fetch_add(1, Ordering::Relaxed)
}

/// Report `mask` on `inode` to everyone watching it.
pub fn emit(inode: &Inode, mask: u32, name: Option<&str>, cookie: u32) {
    if !active() {
        return;
    }
    let listeners: Vec<(Arc<Inotify>, i32)> = {
        let mut watches = inode.watches.lock();
        watches.retain(|w| w.owner.strong_count() > 0);
        watches
            .iter()
            .filter(|w| w.mask & mask & (EVENT_BITS | IN_IGNORED) != 0 || mask & IN_IGNORED != 0)
            .filter_map(|w| Some((w.owner.upgrade()?, w.wd)))
            .collect()
    };
    for (owner, wd) in &listeners {
        let mut state = owner.state.lock();
        if state.queue.len() < MAX_QUEUED {
            state.queue.push_back(Event { wd: *wd, mask, cookie, name: String::from(name.unwrap_or("")) });
        }
    }
    if !listeners.is_empty() {
        notify();
    }
}

/// `inode` was unlinked: tell its watchers and drop their watches.
pub fn inode_deleted(inode: &Inode) {
    if !active() {
        return;
    }
    emit(inode, IN_DELETE_SELF, None, 0);
    emit(inode, IN_IGNORED, None, 0);
    let watches = core::mem::take(&mut *inode.watches.lock());
    ACTIVE.fetch_sub(watches.len(), Ordering::Relaxed);
    for w in &watches {
        if let Some(owner) = w.owner.upgrade() {
            let removed = owner.state.lock().watched.remove(&w.wd);
            drop(removed); // may drop the last reference to the inode: outside the lock
        }
    }
}

impl Inotify {
    pub fn new() -> Arc<Inotify> {
        Arc::new_cyclic(|me| Inotify {
            me: me.clone(),
            state: Spinlock::new(State { next_wd: 1, watched: BTreeMap::new(), queue: VecDeque::new() }),
        })
    }

    pub fn add_watch(&self, inode: Arc<Inode>, mask: u32) -> Result<i32, Errno> {
        if mask & EVENT_BITS == 0 {
            return Err(EINVAL);
        }
        // Watching the same inode again updates the existing watch.
        let mut watches = inode.watches.lock();
        if let Some(w) = watches.iter_mut().find(|w| w.owner.ptr_eq(&self.me)) {
            w.mask = if mask & IN_MASK_ADD != 0 { w.mask | mask } else { mask };
            return Ok(w.wd);
        }
        let mut state = self.state.lock();
        if state.watched.len() >= MAX_WATCHES {
            return Err(ENOSPC);
        }
        let wd = state.next_wd;
        state.next_wd += 1;
        watches.push(Watch { owner: self.me.clone(), wd, mask });
        drop(watches);
        state.watched.insert(wd, inode);
        ACTIVE.fetch_add(1, Ordering::Relaxed);
        Ok(wd)
    }

    pub fn rm_watch(&self, wd: i32) -> Result<(), Errno> {
        let inode = self.state.lock().watched.remove(&wd).ok_or(EINVAL)?;
        let mut watches = inode.watches.lock();
        let before = watches.len();
        watches.retain(|w| !(w.owner.ptr_eq(&self.me) && w.wd == wd));
        ACTIVE.fetch_sub(before - watches.len(), Ordering::Relaxed);
        drop(watches);
        drop(inode);
        let mut state = self.state.lock();
        if state.queue.len() < MAX_QUEUED {
            state.queue.push_back(Event { wd, mask: IN_IGNORED, cookie: 0, name: String::new() });
        }
        drop(state);
        notify();
        Ok(())
    }
}

fn record_len(name: &str) -> usize {
    // Names are NUL-terminated and padded so records stay 16-byte aligned.
    16 + if name.is_empty() { 0 } else { (name.len() + 1 + 15) & !15 }
}

impl FileObject for Inotify {
    fn read(&self, out: &mut [u8], nonblock: bool) -> Result<usize, Errno> {
        loop {
            {
                let mut state = self.state.lock();
                if let Some(first) = state.queue.front() {
                    if record_len(&first.name) > out.len() {
                        return Err(EINVAL);
                    }
                    let mut written = 0;
                    while let Some(ev) = state.queue.front() {
                        let len = record_len(&ev.name);
                        if written + len > out.len() {
                            break;
                        }
                        let rec = &mut out[written..written + len];
                        rec.fill(0);
                        rec[0..4].copy_from_slice(&ev.wd.to_le_bytes());
                        rec[4..8].copy_from_slice(&ev.mask.to_le_bytes());
                        rec[8..12].copy_from_slice(&ev.cookie.to_le_bytes());
                        rec[12..16].copy_from_slice(&((len - 16) as u32).to_le_bytes());
                        rec[16..16 + ev.name.len()].copy_from_slice(ev.name.as_bytes());
                        written += len;
                        state.queue.pop_front();
                    }
                    return Ok(written);
                }
            }
            if nonblock {
                return Err(EAGAIN);
            }
            if signal::pending() {
                return Err(EINTR);
            }
            POLL_WQ.sleep();
        }
    }

    fn poll(&self) -> u32 {
        if self.state.lock().queue.is_empty() { 0 } else { POLLIN }
    }

    fn label(&self) -> &'static str {
        "anon_inode:inotify"
    }

    fn readable_bytes(&self) -> Option<usize> {
        Some(self.state.lock().queue.iter().map(|e| record_len(&e.name)).sum())
    }

    fn on_close(&self) {
        let watched = core::mem::take(&mut self.state.lock().watched);
        for inode in watched.values() {
            let mut watches = inode.watches.lock();
            let before = watches.len();
            watches.retain(|w| !w.owner.ptr_eq(&self.me));
            ACTIVE.fetch_sub(before - watches.len(), Ordering::Relaxed);
        }
        drop(watched);
        self.state.lock().queue = VecDeque::new();
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}
