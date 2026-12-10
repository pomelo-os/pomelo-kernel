// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Futexes: the kernel half of user-space locks and condition variables.
//!
//! A waiter sleeps on a key derived from the address of a 32-bit word; a
//! waker wakes some number of waiters on that key.  Private futexes (the
//! common case, used by pthreads inside one process) are keyed by
//! (process, virtual address); shared ones by the physical address, so that
//! processes mapping the same memory at different addresses meet.

use super::{Process, Thread, current_thread, signal, wake as wake_thread};
use crate::arch::pic;
use crate::errno::*;
use crate::sync::Spinlock;
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

type Key = (u64, u64);

type Bucket = Spinlock<BTreeMap<Key, Vec<Arc<Thread>>>>;

/// The wait table is split into hash buckets, each with its own lock (lock order: ascending bucket index).  Waking a
/// private futex takes one bucket lock and nothing else, so it needs no big kernel lock.
const BUCKETS: usize = 64;
static WAITERS: [Bucket; BUCKETS] = [const { Spinlock::new(BTreeMap::new()) }; BUCKETS];

fn bucket_of(k: Key) -> usize {
    let h = (k.0 ^ (k.1 >> 2)).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    (h >> 40) as usize % BUCKETS
}

fn key(p: &Arc<Process>, uaddr: u64, private: bool) -> Result<Key, Errno> {
    if uaddr % 4 != 0 {
        return Err(EINVAL);
    }
    // Private mappings are keyed by (process, address) even for non-private futexes: only memory that really
    // is shared between processes can be found through its frame (copy-on-write would move a private page).
    let private = private || p.mm.lock().as_ref().is_some_and(|mm| mm.is_private_mapping(uaddr));
    if private {
        Ok((Arc::as_ptr(p) as u64, uaddr))
    } else {
        Ok((0, p.mm.lock().as_mut().ok_or(EFAULT)?.translate(uaddr)?))
    }
}

fn read_word(p: &Process, uaddr: u64) -> Result<u32, Errno> {
    let mut raw = [0u8; 4];
    p.mm.lock().as_mut().ok_or(EFAULT)?.copy_in(uaddr, &mut raw)?;
    Ok(u32::from_le_bytes(raw))
}

/// Remove `me` from whatever key it waits on (it may have been requeued to another bucket meanwhile).
fn remove_waiter(me: &Arc<Thread>) {
    for b in WAITERS.iter() {
        b.lock().retain(|_, list| {
            list.retain(|t| !Arc::ptr_eq(t, me));
            !list.is_empty()
        });
    }
}

/// Sleep while `*uaddr == expected`, until woken, `deadline` (ticks), or a signal.
pub fn wait(uaddr: u64, expected: u32, deadline: Option<u64>, private: bool) -> Result<(), Errno> {
    let me = current_thread();
    let k = key(&me.proc, uaddr, private)?;
    {
        // Checking the word and queueing must be atomic with respect to wakers;
        // the kernel is not preemptible, so holding the table lock suffices.
        let mut table = WAITERS[bucket_of(k)].lock();
        if read_word(&me.proc, uaddr)? != expected {
            return Err(EAGAIN);
        }
        if signal::pending() {
            return Err(EINTR);
        }
        if deadline.is_some_and(pic::deadline_passed) {
            return Err(ETIMEDOUT); // an absolute deadline in the past: do not sleep at all
        }
        me.futex_woken.store(false, Ordering::Relaxed);
        table.entry(k).or_default().push(me.clone());
    }
    loop {
        me.block(deadline);
        if me.futex_woken.load(Ordering::Relaxed) {
            return Ok(());
        }
        let timed_out = deadline.is_some_and(pic::deadline_passed);
        if timed_out || signal::pending() {
            // We may have been requeued to another key in the meantime.
            remove_waiter(&me);
            if me.futex_woken.load(Ordering::Relaxed) {
                return Ok(()); // woken just before we left the queue
            }
            return Err(if timed_out { ETIMEDOUT } else { EINTR });
        }
    }
}

fn wake_key(table: &mut BTreeMap<Key, Vec<Arc<Thread>>>, k: Key, count: u32) -> u64 {
    let Some(list) = table.get_mut(&k) else { return 0 };
    let n = (count as usize).min(list.len());
    for t in list.drain(..n) {
        t.futex_woken.store(true, Ordering::Relaxed);
        wake_thread(&t);
    }
    if list.is_empty() {
        table.remove(&k);
    }
    n as u64
}

/// Wake up to `count` waiters.  Returns how many were woken.
pub fn wake(p: &Arc<Process>, uaddr: u64, count: u32, private: bool) -> u64 {
    match key(p, uaddr, private) {
        Ok(k) => wake_key(&mut WAITERS[bucket_of(k)].lock(), k, count),
        Err(_) => 0,
    }
}

/// `FUTEX_WAIT` on a private futex without the big kernel lock (`lfsleep=1`): queue the thread and sleep.  `None` =
/// nothing happened (page not present, signal pending, ...), the caller runs the normal path, which also produces
/// every error and restart.  `Some(Err(EAGAIN))`: the word differs.  The word is checked and the thread queued under
/// the bucket lock, which the lock-free `wake_private` takes as well, so a wake-up cannot slip between the two.
pub fn wait_lf(p: &Arc<Process>, uaddr: u64, expected: u32) -> Option<Result<(), Errno>> {
    let me = current_thread();
    let k = (Arc::as_ptr(p) as u64, uaddr);
    {
        let mut table = WAITERS[bucket_of(k)].lock();
        let mut raw = [0u8; 4];
        let present = p.mm.read().as_ref().is_some_and(|mm| mm.copy_in_present(uaddr, &mut raw));
        if !present {
            return None;
        }
        if u32::from_le_bytes(raw) != expected {
            return Some(Err(EAGAIN));
        }
        if signal::pending() {
            return None;
        }
        me.futex_woken.store(false, Ordering::Relaxed);
        me.lf_sleep.store(true, Ordering::Release);
        table.entry(k).or_default().push(me.clone());
    }
    loop {
        me.block(None);
        crate::task::lf_resumed();
        if me.futex_woken.load(Ordering::Relaxed) {
            me.lf_sleep.store(false, Ordering::Release);
            return Some(Ok(()));
        }
        if signal::pending() {
            remove_waiter(&me);
            me.lf_sleep.store(false, Ordering::Release);
            if me.futex_woken.load(Ordering::Relaxed) {
                return Some(Ok(())); // woken just before we left the queue
            }
            return None; // the normal path reports the signal (EINTR / restart) as it always did
        }
    }
}

/// Wake up to `count` waiters of a *private* futex without the big kernel lock (no address-space access needed).
pub fn wake_private(p: &Arc<Process>, uaddr: u64, count: u32) -> Option<u64> {
    if uaddr % 4 != 0 {
        return None;
    }
    let k = (Arc::as_ptr(p) as u64, uaddr);
    let b = &WAITERS[bucket_of(k)];
    // Nothing queued here (checked under the lock, so a waiter that is queueing cannot be missed).
    let mut table = b.lock();
    Some(wake_key(&mut table, k, count))
}

/// Wake `wake_count` waiters on `uaddr` and move up to `requeue_count` of the
/// rest to `uaddr2`.  With `expected`, fails with `EAGAIN` unless `*uaddr` matches.
pub fn requeue(
    uaddr: u64,
    wake_count: u32,
    requeue_count: u32,
    uaddr2: u64,
    expected: Option<u32>,
    private: bool,
) -> Result<u64, Errno> {
    let me = current_thread();
    let from = key(&me.proc, uaddr, private)?;
    let to = key(&me.proc, uaddr2, private)?;
    let (bf, bt) = (bucket_of(from), bucket_of(to));
    // Both buckets in ascending order; the same bucket twice is one lock.
    let (lo, hi) = (bf.min(bt), bf.max(bt));
    let mut first = WAITERS[lo].lock();
    let mut second = (hi != lo).then(|| WAITERS[hi].lock());
    macro_rules! table_of {
        ($b:expr) => {
            if $b == lo { &mut *first } else { &mut **second.as_mut().unwrap() }
        };
    }
    if let Some(expected) = expected
        && read_word(&me.proc, uaddr)? != expected
    {
        return Err(EAGAIN);
    }
    let woken = wake_key(table_of!(bf), from, wake_count);
    let mut moved = 0u64;
    let list = table_of!(bf).remove(&from);
    if from != to && let Some(mut list) = list {
        let n = (requeue_count as usize).min(list.len());
        let movers: Vec<Arc<Thread>> = list.drain(..n).collect();
        moved = movers.len() as u64;
        if !list.is_empty() {
            table_of!(bf).insert(from, list);
        }
        if !movers.is_empty() {
            table_of!(bt).entry(to).or_default().extend(movers);
        }
    } else if let Some(list) = list {
        table_of!(bf).insert(from, list);
    }
    Ok(woken + moved)
}

/// Drop all bookkeeping (shutdown leak check).
pub fn reset() {
    for b in WAITERS.iter() {
        *b.lock() = BTreeMap::new();
    }
}
