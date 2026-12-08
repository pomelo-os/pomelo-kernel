// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! futex(2): WAIT, WAKE, REQUEUE, CMP_REQUEUE, WAKE_OP, WAIT/WAKE_BITSET, LOCK_PI/UNLOCK_PI/TRYLOCK_PI (no
//! priority inheritance: there is one scheduling class), plus the robust list walked at thread exit.
//! Futexes are keyed by the *physical* address of the word, so shared and private futexes, and futexes in
//! shared mappings across processes, all work the same way.

use crate::errno::*;
use crate::mm::paging::direct_base;
use crate::mm::uvm::Mm;
use crate::sched;
use crate::sync::Spinlock;
use crate::task::{ST_BLOCKED, ST_RUN, Task};
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

const WAIT: u32 = 0;
const WAKE: u32 = 1;
const REQUEUE: u32 = 3;
const CMP_REQUEUE: u32 = 4;
const WAKE_OP: u32 = 5;
const LOCK_PI: u32 = 6;
const UNLOCK_PI: u32 = 7;
const TRYLOCK_PI: u32 = 8;
const WAIT_BITSET: u32 = 9;
const WAKE_BITSET: u32 = 10;
const LOCK_PI2: u32 = 13;
const CLOCK_REALTIME_FLAG: u32 = 256;
const WAITERS: u32 = 0x8000_0000;
const OWNER_DIED: u32 = 0x4000_0000;
const TID_MASK: u32 = 0x3fff_ffff;

struct Waiter {
    task: Arc<Task>,
    bitset: u32,
    woken: Arc<AtomicBool>,
}

static TABLE: Spinlock<BTreeMap<Key, Vec<Waiter>>> = Spinlock::new(BTreeMap::new());

pub fn dump() {
    let t = TABLE.lock();
    for (k, q) in t.iter() {
        for w in q {
            crate::println!("  futex key {:#x}: tid {} woken {}", k, w.task.tid, w.woken.load(Ordering::Relaxed));
        }
    }
}

/// Futex hash key: the physical address of the word, or for a word in private anonymous memory (mm, address).
type Key = u128;

/// A private anonymous word must not be keyed by its frame: copy-on-write after `fork` moves it to another frame, and a
/// waiter that went to sleep on the old frame would never be woken (a thread's exit clears its tid word and wakes the joiner).
/// Linux keys such words by (mm, address) as well.
fn key(mm: &Mm, uaddr: u64, write: bool) -> Result<Key, Errno> {
    if uaddr & 3 != 0 {
        return Err(EINVAL);
    }
    let phys = mm.with_page(uaddr, write, |p, _| p as u64 - direct_base())?;
    Ok(if mm.is_private_anon(uaddr) { 1u128 << 127 | (mm.root as u128) << 64 | uaddr as u128 } else { phys as u128 })
}

fn load(mm: &Mm, uaddr: u64) -> Result<u32, Errno> {
    mm.with_word(uaddr, false, |w| w.load(Ordering::SeqCst))
}

fn timeout_deadline(ptr: u64, absolute: bool, realtime: bool) -> Result<Option<u64>, Errno> {
    if ptr == 0 {
        return Ok(None);
    }
    let sec = crate::uaccess::get_u64(ptr)? as i64;
    let nsec = crate::uaccess::get_u64(ptr.wrapping_add(8))? as i64;
    if sec < 0 || !(0..1_000_000_000).contains(&nsec) {
        return Err(EINVAL);
    }
    let mut ns = (sec as u64).saturating_mul(1_000_000_000).saturating_add(nsec as u64);
    if absolute {
        let base = if realtime { crate::time::realtime_ns() } else { sched::now_ns() };
        ns = ns.saturating_sub(base);
    }
    Ok(Some(crate::timer::now().saturating_add(sched::ns_to_cnt(ns))))
}

/// Sleep on `k` if the word still holds `expected`.
fn wait(mm: &Arc<Mm>, uaddr: u64, expected: u32, bitset: u32, deadline: Option<u64>) -> Result<(), Errno> {
    let _ = load(mm, uaddr)?; // fault it in before taking the table lock
    let k = key(mm, uaddr, false)?;
    let me = sched::current();
    let woken = Arc::new(AtomicBool::new(false));
    {
        let mut t = TABLE.lock();
        let v = load(mm, uaddr)?;
        if v != expected {
            return Err(EAGAIN);
        }
        if me.signal_pending() {
            return Err(crate::signal::ERESTARTSYS);
        }
        t.entry(k).or_default().push(Waiter { task: me.clone(), bitset, woken: woken.clone() });
        me.state.store(ST_BLOCKED, Ordering::Release);
    }
    sched::block_current(deadline);
    me.state.store(ST_RUN, Ordering::Release);
    if woken.load(Ordering::Acquire) {
        return Ok(());
    }
    // Timed out or interrupted: leave the queue (a wake may race with us: then it counts as a wake).
    let mut t = TABLE.lock();
    if let Some(q) = t.get_mut(&k) {
        q.retain(|w| !Arc::ptr_eq(&w.woken, &woken));
        if q.is_empty() {
            t.remove(&k);
        }
    }
    drop(t);
    if woken.load(Ordering::Acquire) {
        return Ok(());
    }
    if deadline.is_some_and(|d| crate::timer::now() >= d) {
        return Err(ETIMEDOUT);
    }
    Err(crate::signal::ERESTARTSYS)
}

fn wake_key(k: Key, n: u32, bitset: u32) -> u32 {
    let mut woke = Vec::new();
    {
        let mut t = TABLE.lock();
        if let Some(q) = t.get_mut(&k) {
            let mut i = 0;
            while i < q.len() && (woke.len() as u32) < n {
                if q[i].bitset & bitset != 0 {
                    woke.push(q.remove(i));
                } else {
                    i += 1;
                }
            }
            if q.is_empty() {
                t.remove(&k);
            }
        }
    }
    let c = woke.len() as u32;
    for w in woke {
        w.woken.store(true, Ordering::Release);
        sched::wake(&w.task);
    }
    c
}

/// Wake up to `n` waiters of the word at `uaddr` in `mm` (CLONE_CHILD_CLEARTID).
pub fn wake_addr(mm: &Arc<Mm>, uaddr: u64, n: u32) {
    if let Ok(k) = key(mm, uaddr, false) {
        wake_key(k, n, !0);
    }
}

fn has_waiters(k: Key) -> bool {
    TABLE.lock().get(&k).is_some_and(|q| !q.is_empty())
}

pub fn futex(uaddr: u64, op: u32, val: u32, timeout: u64, uaddr2: u64, val3: u32) -> Result<i64, Errno> {
    let cmd = op & 0x7f;
    let realtime = op & CLOCK_REALTIME_FLAG != 0;
    let me = sched::current();
    let mm = me.proc.mm();
    match cmd {
        WAIT | WAIT_BITSET => {
            let bitset = if cmd == WAIT_BITSET { val3 } else { !0 };
            if bitset == 0 {
                return Err(EINVAL);
            }
            let deadline = timeout_deadline(timeout, cmd == WAIT_BITSET, realtime)?;
            wait(&mm, uaddr, val, bitset, deadline).map(|_| 0)
        }
        WAKE | WAKE_BITSET => {
            let bitset = if cmd == WAKE_BITSET { val3 } else { !0 };
            if bitset == 0 {
                return Err(EINVAL);
            }
            let k = key(&mm, uaddr, false)?;
            Ok(wake_key(k, val, bitset) as i64)
        }
        REQUEUE | CMP_REQUEUE => {
            let (k1, k2) = (key(&mm, uaddr, false)?, key(&mm, uaddr2, false)?);
            if cmd == CMP_REQUEUE && load(&mm, uaddr)? != val3 {
                return Err(EAGAIN);
            }
            let n_requeue = timeout as u32;
            let woke = wake_key(k1, val, !0);
            let mut moved = 0;
            if k1 != k2 {
                let mut t = TABLE.lock();
                let mut take = Vec::new();
                if let Some(q) = t.get_mut(&k1) {
                    while moved < n_requeue && !q.is_empty() {
                        take.push(q.remove(0));
                        moved += 1;
                    }
                    if q.is_empty() {
                        t.remove(&k1);
                    }
                }
                t.entry(k2).or_default().extend(take);
            }
            Ok((woke + moved) as i64)
        }
        WAKE_OP => {
            let k1 = key(&mm, uaddr, false)?;
            let k2 = key(&mm, uaddr2, true)?;
            let enc = val3;
            let (opn, cmpn) = ((enc >> 28) & 7, (enc >> 24) & 15);
            let sign12 = |v: u32| ((v as i32) << 20) >> 20;
            let (mut oparg, cmparg) = (sign12((enc >> 12) & 0xfff), sign12(enc & 0xfff));
            if enc & (8 << 28) != 0 {
                oparg = 1 << (oparg & 31);
            }
            let old = mm.with_word(uaddr2, true, |w| {
                let mut cur = w.load(Ordering::SeqCst);
                loop {
                    let new = match opn {
                        0 => oparg as u32,
                        1 => cur.wrapping_add(oparg as u32),
                        2 => cur | oparg as u32,
                        3 => cur & !(oparg as u32),
                        4 => cur ^ oparg as u32,
                        _ => return Err(ENOSYS),
                    };
                    match w.compare_exchange(cur, new, Ordering::SeqCst, Ordering::SeqCst) {
                        Ok(_) => return Ok(cur),
                        Err(c) => cur = c,
                    }
                }
            })??;
            let (o, c) = (old as i32, cmparg);
            let cond = match cmpn {
                0 => o == c,
                1 => o != c,
                2 => o < c,
                3 => o <= c,
                4 => o > c,
                5 => o >= c,
                _ => return Err(ENOSYS),
            };
            let mut n = wake_key(k1, val, !0);
            if cond {
                n += wake_key(k2, timeout as u32, !0);
            }
            Ok(n as i64)
        }
        LOCK_PI | LOCK_PI2 | TRYLOCK_PI => {
            let tid = me.tid;
            let deadline = if cmd == TRYLOCK_PI { None } else { timeout_deadline(timeout, true, true)? };
            let k = key(&mm, uaddr, true)?;
            loop {
                let v = load(&mm, uaddr)?;
                if v & TID_MASK == 0 {
                    let new = tid | if has_waiters(k) { WAITERS } else { 0 };
                    let ok = mm.with_word(uaddr, true, |w| w.compare_exchange(v, new, Ordering::SeqCst, Ordering::SeqCst).is_ok())?;
                    if ok {
                        return Ok(0);
                    }
                    continue;
                }
                if v & TID_MASK == tid {
                    return Err(EDEADLK);
                }
                if cmd == TRYLOCK_PI {
                    return Err(EAGAIN);
                }
                let marked = v | WAITERS;
                if v != marked {
                    let _ = mm.with_word(uaddr, true, |w| w.compare_exchange(v, marked, Ordering::SeqCst, Ordering::SeqCst))?;
                    continue;
                }
                match wait(&mm, uaddr, marked, !0, deadline) {
                    Ok(()) | Err(EAGAIN) => continue,
                    Err(e) => return Err(e),
                }
            }
        }
        UNLOCK_PI => {
            let k = key(&mm, uaddr, true)?;
            let v = load(&mm, uaddr)?;
            if v & TID_MASK != me.tid {
                return Err(EPERM);
            }
            mm.with_word(uaddr, true, |w| w.store(0, Ordering::SeqCst))?;
            wake_key(k, 1, !0);
            Ok(0)
        }
        _ => Err(ENOSYS),
    }
}

const EDEADLK: Errno = Errno(35);

/// Thread exit: mark robust futexes held by the thread as owner-died and wake a waiter.
pub fn exit_robust_list(t: &Task) {
    let head = t.robust_list.load(Ordering::Acquire);
    if head == 0 {
        return;
    }
    let mm = t.proc.mm();
    let rd = |a: u64| -> Option<u64> {
        let mut b = [0u8; 8];
        mm.read(a, &mut b).ok()?;
        Some(u64::from_le_bytes(b))
    };
    let (Some(first), Some(off), Some(pending)) = (rd(head), rd(head + 8), rd(head + 16)) else { return };
    let off = off as i64;
    let mut handle = |entry: u64| {
        let addr = entry.wrapping_add(off as u64);
        if addr & 3 != 0 {
            return;
        }
        let Ok(old) = mm.with_word(addr, true, |w| {
            let mut cur = w.load(Ordering::SeqCst);
            loop {
                if cur & TID_MASK != t.tid {
                    return None;
                }
                let new = (cur & WAITERS) | OWNER_DIED;
                match w.compare_exchange(cur, new, Ordering::SeqCst, Ordering::SeqCst) {
                    Ok(_) => return Some(cur),
                    Err(c) => cur = c,
                }
            }
        }) else {
            return;
        };
        if old.is_some_and(|o| o & WAITERS != 0) {
            wake_addr(&mm, addr, 1);
        }
    };
    let mut cur = first;
    let mut n = 0;
    while cur != head && n < 2048 {
        if cur != pending {
            handle(cur);
        }
        match rd(cur) {
            Some(next) => cur = next,
            None => break,
        }
        n += 1;
    }
    if pending != 0 {
        handle(pending);
    }
}
