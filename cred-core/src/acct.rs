// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Lock-free per-uid resource counters.
//!
//! A fixed open-addressing table of `SLOTS` entries maps a uid to one row of `KINDS` counters.  Looking up a row is a
//! hash plus a short probe (no allocation, no lock); charging is one `fetch_add` and, when the limit is exceeded, one
//! `fetch_sub` back.  Rows are never recycled: when the table is full, further uids share the last "overflow" row (so
//! they are limited together, which fails closed).  Only a privileged process can create that many distinct uids.

use crate::portable::{AtomicU32, Ordering};

/// Resource kinds accounted per uid.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Kind {
    /// Processes and threads (RLIMIT_NPROC).
    Proc = 0,
    Pipe = 1,
    Sock = 2,
    Inotify = 3,
    Epoll = 4,
    /// timerfd, eventfd, signalfd.
    Timer = 5,
    /// memfd / shared memory objects.
    Shm = 6,
}
pub const KINDS: usize = 7;
const SLOTS: usize = 64;
const FREE: u32 = u32::MAX;

struct Row {
    uid: AtomicU32,
    n: [AtomicU32; KINDS],
}

pub struct Table {
    rows: [Row; SLOTS],
}

#[allow(clippy::declare_interior_mutable_const)]
const ZERO: AtomicU32 = AtomicU32::new(0);
#[allow(clippy::declare_interior_mutable_const)]
const ROW: Row = Row { uid: AtomicU32::new(FREE), n: [ZERO; KINDS] };

impl Table {
    pub const fn new() -> Table {
        Table { rows: [ROW; SLOTS] }
    }

    fn row(&self, uid: u32) -> &Row {
        // uid u32::MAX is "free" in the table; map it onto the overflow row instead
        if uid == FREE {
            return &self.rows[SLOTS - 1];
        }
        let start = (uid.wrapping_mul(0x9E37_79B1) >> 8) as usize % (SLOTS - 1);
        for i in 0..SLOTS - 1 {
            let r = &self.rows[(start + i) % (SLOTS - 1)];
            let cur = r.uid.load(Ordering::Acquire);
            if cur == uid {
                return r;
            }
            if cur == FREE {
                match r.uid.compare_exchange(FREE, uid, Ordering::AcqRel, Ordering::Acquire) {
                    Ok(_) => return r,
                    Err(v) if v == uid => return r,
                    Err(_) => continue,
                }
            }
        }
        &self.rows[SLOTS - 1]
    }

    /// Count one more `kind` for `uid` if the result stays `<= limit`; `false` (and nothing counted) otherwise.
    /// `limit == u32::MAX` means unlimited (still counted).
    pub fn charge(&self, uid: u32, kind: Kind, limit: u32) -> bool {
        let c = &self.row(uid).n[kind as usize];
        let v = c.fetch_add(1, Ordering::AcqRel).wrapping_add(1);
        if limit != u32::MAX && v > limit {
            c.fetch_sub(1, Ordering::AcqRel);
            return false;
        }
        true
    }

    /// Release `n` units (saturating: objects created before accounting started were never charged).
    pub fn uncharge(&self, uid: u32, kind: Kind, n: u32) {
        let c = &self.row(uid).n[kind as usize];
        let mut cur = c.load(Ordering::Relaxed);
        loop {
            match c.compare_exchange_weak(cur, cur.saturating_sub(n), Ordering::AcqRel, Ordering::Relaxed) {
                Ok(_) => return,
                Err(v) => cur = v,
            }
        }
    }

    pub fn count(&self, uid: u32, kind: Kind) -> u32 {
        self.row(uid).n[kind as usize].load(Ordering::Relaxed)
    }
}

impl Default for Table {
    fn default() -> Self {
        Self::new()
    }
}
