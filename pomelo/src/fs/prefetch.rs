// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 The Pomelo OS authors
//! Background prefetch of big files (docs/perf-notes.md G).
//!
//! A program that maps a model of hundreds of megabytes spends most of its start-up reading it from the disk, one request after the
//! other, while seven other CPUs sit idle.  `posix_fadvise(POSIX_FADV_WILLNEED)` / `readahead(2)` (the Linux interface for "I will need
//! this file soon") queue the range here, and so does `open()` of a big file whose name is listed in the configuration (`prefetch=`
//! on the kernel command line or `/etc/pomelo/prefetch`, one glob per line; off unless configured).  The idle loop of a CPU that has
//! nothing to run then reads the file into the page cache in pieces of `CHUNK_PAGES`, **without the big kernel lock** (only the
//! file's own lock while pages are inserted), so the program does not wait for it; when it touches the file the pages are there.
//! Nothing changes for the program except time: the same pages end up in the same cache, the file lock is never held across a disk
//! read, and a page somebody else cached first wins.  Only one CPU runs it at a time (the disk serialises the reads anyway), and
//! only sources that are safe without the big lock take part (`PageSource::prefetchable`, ext2 for now).  Page-cache reclaim does not
//! exist, so a job stops (and is dropped) when free memory would fall below an eighth of the total (or 64 MiB).

use super::ramfs::{Inode, Kind};
use super::{File, Node};
use crate::mm::paging::phys_to_virt;
use crate::mm::phys;
use crate::sync::Spinlock;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

const PAGE: u64 = 4096;
/// Pages read per step (one idle-loop visit).
pub static CHUNK_PAGES: AtomicU64 = AtomicU64::new(256);
/// Files smaller than this are not queued by `open()` (fadvise/readahead take any file).
const MIN_AUTO_SIZE: u64 = 32 << 20;

struct Job {
    /// Weak: a queued job must not keep a file system from being unmounted.
    inode: Weak<Inode>,
    next: u64,
    end: u64,
}

static JOBS: Spinlock<Vec<Job>> = Spinlock::new(Vec::new());
/// Something is queued (read by every idle CPU: one relaxed load).
static PENDING: AtomicBool = AtomicBool::new(false);
static RUNNING: AtomicBool = AtomicBool::new(false);
/// `noprefetch` on the kernel command line: queue nothing.
pub static OFF: AtomicBool = AtomicBool::new(false);
/// Configured globs, one per line, in a fixed buffer (no heap: the leak check at shutdown wants every allocation freed).
struct Patterns {
    buf: [u8; 512],
    len: usize,
}
static PATTERNS: Spinlock<Patterns> = Spinlock::new(Patterns { buf: [0; 512], len: 0 });

impl Patterns {
    fn add(&mut self, pat: &str) {
        let p = pat.as_bytes();
        if !p.is_empty() && self.len + p.len() + 1 <= self.buf.len() {
            self.buf[self.len..self.len + p.len()].copy_from_slice(p);
            self.buf[self.len + p.len()] = b'\n';
            self.len += p.len() + 1;
        }
    }
}
static CONFIG_READ: AtomicBool = AtomicBool::new(false);

pub fn boot_args(cmdline: &str) {
    for w in cmdline.split_whitespace() {
        if w == "noprefetch" {
            OFF.store(true, Ordering::Relaxed);
        } else if let Some(v) = w.strip_prefix("prefetch=") {
            let mut pats = PATTERNS.lock();
            for s in v.split(',') {
                pats.add(s);
            }
        } else if let Some(v) = w.strip_prefix("prefetchchunk=").and_then(|v| v.parse::<u64>().ok()) {
            CHUNK_PAGES.store(v.clamp(16, 8192), Ordering::Relaxed);
        }
    }
}

#[inline]
pub fn pending() -> bool {
    PENDING.load(Ordering::Relaxed)
}

/// Queue pages `[first, end)` of `inode` for background reading.  False if nothing was queued (not a disk-backed file of a source
/// that supports it, already queued, prefetch off).
pub fn queue(inode: &Arc<Inode>, first: u64, end: u64) -> bool {
    if OFF.load(Ordering::Relaxed) {
        return false;
    }
    let Kind::File(d) = &inode.kind else { return false };
    if d.lock().prefetch_source().is_none() {
        return false;
    }
    let mut jobs = JOBS.lock();
    if let Some(j) = jobs.iter_mut().find(|j| core::ptr::eq(j.inode.as_ptr(), Arc::as_ptr(inode))) {
        j.next = j.next.min(first);
        j.end = j.end.max(end);
    } else {
        jobs.push(Job { inode: Arc::downgrade(inode), next: first, end });
    }
    PENDING.store(true, Ordering::Release);
    drop(jobs);
    crate::task::kick_one_idle();
    true
}

/// Whole-file variant for `posix_fadvise` / `readahead`: `len == 0` means to the end of the file.
pub fn queue_range(inode: &Arc<Inode>, offset: u64, len: u64) -> bool {
    let Kind::File(d) = &inode.kind else { return false };
    let size = d.lock().size();
    let end_byte = if len == 0 { size } else { offset.saturating_add(len).min(size) };
    if offset >= end_byte {
        return false;
    }
    queue(inode, offset / PAGE, end_byte.div_ceil(PAGE))
}

/// `glob` with `*` and `?`.
fn glob(pat: &[u8], s: &[u8]) -> bool {
    match (pat.first(), s.first()) {
        (None, None) => true,
        (Some(b'*'), _) => glob(&pat[1..], s) || (!s.is_empty() && glob(pat, &s[1..])),
        (Some(b'?'), Some(_)) => glob(&pat[1..], &s[1..]),
        (Some(a), Some(b)) if a == b => glob(&pat[1..], &s[1..]),
        _ => false,
    }
}

fn read_config() {
    if CONFIG_READ.swap(true, Ordering::Relaxed) {
        return;
    }
    if let Ok(f) = File::open("/", "/etc/pomelo/prefetch", 0, 0) {
        let mut text = Vec::new();
        let mut buf = [0u8; 512];
        let mut pos = 0u64;
        while text.len() < 4096 {
            match f.read_at(&mut buf, pos) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    text.extend_from_slice(&buf[..n]);
                    pos += n as u64;
                }
            }
        }
        let mut pats = PATTERNS.lock();
        for line in String::from_utf8_lossy(&text).lines() {
            let line = line.trim();
            if !line.starts_with('#') {
                pats.add(line);
            }
        }
    }
}

/// `open()` hook: a read-only open of a big regular file whose path matches a configured pattern starts the prefetch.
pub fn on_open(f: &File) {
    let Node::Inode(inode) = &f.node else { return };
    let Kind::File(d) = &inode.kind else { return };
    if OFF.load(Ordering::Relaxed) || d.lock().size() < MIN_AUTO_SIZE {
        return;
    }
    read_config();
    let base = f.path.rsplit('/').next().unwrap_or(&f.path);
    let hit = {
        let pats = PATTERNS.lock();
        pats.buf[..pats.len].split(|&c| c == b'\n').filter(|p| !p.is_empty()).any(|p| {
            let target = if p.contains(&b'/') { f.path.as_bytes() } else { base.as_bytes() };
            glob(p, target)
        })
    };
    if hit {
        queue_range(inode, 0, 0);
    }
}

/// An idle CPU claims the (single) prefetch runner role.
pub fn enter() -> bool {
    RUNNING.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_ok()
}

pub fn leave() {
    RUNNING.store(false, Ordering::Release);
}

fn drop_job(inode: &Arc<Inode>) {
    let mut jobs = JOBS.lock();
    jobs.retain(|j| !core::ptr::eq(j.inode.as_ptr(), Arc::as_ptr(inode)));
    if jobs.is_empty() {
        *jobs = Vec::new();
        PENDING.store(false, Ordering::Release);
    }
}

fn drop_all() {
    *JOBS.lock() = Vec::new();
    PENDING.store(false, Ordering::Release);
}

/// One step of the oldest job.  Called with interrupts off and without the big kernel lock.  Returns true if there may be more to do.
pub fn run_one() -> bool {
    crate::mm::tlb::poll();
    let (free, total) = phys::stats();
    let reserve = (total / 8).max(64 << 8);
    if free < reserve {
        drop_all();
        return false;
    }
    let chunk = CHUNK_PAGES.load(Ordering::Relaxed);
    let (inode, from, to) = {
        let mut jobs = JOBS.lock();
        let Some(j) = jobs.first_mut() else {
            PENDING.store(false, Ordering::Release);
            return false;
        };
        let from = j.next;
        let to = (from + chunk).min(j.end);
        j.next = to;
        let inode = j.inode.upgrade();
        if inode.is_none() || to >= j.end {
            jobs.remove(0);
            if jobs.is_empty() {
                *jobs = Vec::new();
                PENDING.store(false, Ordering::Release);
            }
        }
        let Some(inode) = inode else { return true };
        (inode, from, to)
    };
    let Kind::File(d) = &inode.kind else { return true };
    let mut at = from;
    while at < to {
        let plan = {
            let g = d.lock();
            g.prefetch_source().and_then(|s| g.missing_run(at, to, chunk).map(|(a, n)| (s, a, n)))
        };
        let Some((source, start, n)) = plan else { break };
        let t0 = crate::arch::cpu::rdtsc();
        let Some(first) = phys::alloc_user_frames_uninit(n as usize) else {
            drop_job(&inode);
            return false;
        };
        // Safety: the frames were just allocated for this call and are not shared yet.
        let buf = unsafe { core::slice::from_raw_parts_mut(phys_to_virt(first) as *mut u8, (n * PAGE) as usize) };
        match source.read_pages_direct(start, buf) {
            Some(Ok(())) => {}
            _ => {
                for i in 0..n {
                    phys::frame_put(first + i * PAGE);
                }
                drop_job(&inode);
                return false;
            }
        }
        let added = d.lock().insert_prefetched(start, first, n);
        crate::diag::mm(8, added);
        crate::diag::mm(9, crate::arch::cpu::rdtsc().wrapping_sub(t0));
        crate::diag::mm(10, 1);
        at = start + n;
        crate::mm::tlb::poll();
    }
    true
}
