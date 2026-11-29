// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 The Pomelo OS authors
//! Out-of-memory policy (docs/ai-security.md).
//!
//! When a page fault finds no free frame the kernel used to kill whichever process happened to fault, which can be the
//! supervisor or a desktop program while a hog elsewhere holds the memory.  Now the victim is chosen like Linux does: the
//! process with the largest `rss + oom_score_adj * total / 1000` (adj -1000 = never, +1000 = first; PID 1 is never chosen), it gets
//! SIGKILL, and the faulting instruction is retried once memory is back.  A service that sets `oom_score_adj` to 1000 for itself
//! (any user may raise its value, only root lowers it) dies before anything else.  If the faulting process is itself the
//! best victim, or nothing can be killed, it dies as before.

use super::{Process, signal};
use crate::arch::pic;
use crate::errno::*;
use crate::mm::phys;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

/// Process chosen by the last OOM kill that may still be dying, and when (ticks).
static VICTIM: AtomicU32 = AtomicU32::new(0);
static VICTIM_AT: AtomicU64 = AtomicU64::new(0);
/// OOM kills so far (for /proc/vmstat style diagnostics and the tests).
pub static KILLS: AtomicU64 = AtomicU64::new(0);

/// The badness score of a process (Linux's oom_badness): resident pages plus the adjustment; negative = not eligible.
pub fn score(p: &Process) -> i64 {
    let adj = p.oom_adj.load(Ordering::Relaxed) as i64;
    if adj <= -1000 || p.pid == 1 {
        return i64::MIN;
    }
    let rss = p.mm.read().as_ref().map_or(0, |m| m.rss_pages().0 as i64);
    let total = phys::stats().1 as i64;
    rss + adj * total / 1000
}

/// `write(/proc/PID/oom_score_adj)`: the owner may raise the value; lowering it is for root.
pub fn set_adj(pid: u32, buf: &[u8]) -> Result<(), Errno> {
    let text = core::str::from_utf8(buf).map_err(|_| EINVAL)?.trim();
    let v: i32 = text.parse().map_err(|_| EINVAL)?;
    if !(-1000..=1000).contains(&v) {
        return Err(EINVAL);
    }
    let target = super::find_process(pid).ok_or(ESRCH)?;
    let me = super::current();
    let c = me.cred.lock().clone();
    if c.euid != 0 && c.euid != target.cred.lock().ruid {
        return Err(EACCES);
    }
    if c.euid != 0 && v < target.oom_adj.load(Ordering::Relaxed) {
        return Err(EACCES); // lowering needs CAP_SYS_RESOURCE (root here)
    }
    target.oom_adj.store(v, Ordering::Relaxed);
    Ok(())
}

/// A page fault of `faulter` found no free frame.  `true`: retry the instruction (a victim is dying, or was just killed);
/// `false`: nothing else can be killed, or the faulter is the best victim: kill it.
pub fn handle(faulter: &Arc<Process>) -> bool {
    let now = pic::ticks();
    let vic = VICTIM.load(Ordering::Relaxed);
    if vic != 0 && now.saturating_sub(VICTIM_AT.load(Ordering::Relaxed)) < 5 * pic::HZ {
        if let Some(v) = super::find_process(vic)
            && !v.is_zombie()
        {
            super::schedule(); // give the victim the CPU to die
            return true;
        }
    }
    let procs: Vec<Arc<Process>> = super::TABLE.lock().values().cloned().collect();
    let mut best: Option<(i64, Arc<Process>)> = None;
    for p in procs {
        if p.is_zombie() || p.pid == 1 {
            continue;
        }
        let s = score(&p);
        if s <= 0 {
            continue;
        }
        if best.as_ref().is_none_or(|(b, _)| s > *b) {
            best = Some((s, p));
        }
    }
    let Some((s, v)) = best else { return false };
    if Arc::ptr_eq(&v, faulter) || v.pid == vic {
        return false; // the best victim is the faulter itself, or did not die in time after the last kill
    }
    crate::println!("oom: killing pid {} ({}) score {} to free memory for pid {}", v.pid, v.comm.lock().as_str(), s, faulter.pid);
    KILLS.fetch_add(1, Ordering::Relaxed);
    VICTIM.store(v.pid, Ordering::Relaxed);
    VICTIM_AT.store(now, Ordering::Relaxed);
    signal::send(&v, signal::SIGKILL);
    for t in super::threads_of(&v) {
        super::kick_running(&t);
    }
    super::schedule();
    true
}
