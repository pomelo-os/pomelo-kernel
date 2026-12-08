// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Security audit ring: a small fixed ring of the security-relevant events (failed privilege checks, mount / umount /
//! remount, uid and capability changes, setuid exec, process_vm / signal denials, resource-limit hits), read by root
//! at `/proc/audit`.
//!
//! * Bounded: `RING` entries of fixed size in static memory (no allocation when recording); the oldest is overwritten.
//! * Flood-proof: a repeat of the same (pid-independent) `(uid, op, ok)` as one of the last `COALESCE` entries is
//!   folded into that entry (`xN`), and each uid may add at most `PER_UID` new entries per second (and all together
//!   `GLOBAL`): the rest is only counted (`suppressed=` in the header), so a flooding user cannot push root's records out.  Nothing is ever written to the console.
//! * No secrets: only the operation name, ids, a numeric argument (capability number, target pid, new uid ...).
//!   Paths, arguments and file contents are never recorded.

use crate::sync::Spinlock;
use alloc::string::String;
use core::fmt::Write;

const RING: usize = 128;
const COALESCE: usize = 16;
const PER_UID: u32 = 48;
const GLOBAL: u32 = 256;
const BUDGETS: usize = 16;

#[derive(Clone, Copy)]
struct Ev {
    seq: u64,
    ms: u64,
    pid: u32,
    uid: u32,
    op: &'static str,
    ok: bool,
    arg: u64,
    count: u32,
}

const EMPTY: Ev = Ev { seq: 0, ms: 0, pid: 0, uid: 0, op: "", ok: false, arg: 0, count: 0 };

struct Ring {
    ev: [Ev; RING],
    next: u64,
    lost: u64,
    suppressed: u64,
    window_start_ms: u64,
    window_n: u32,
    /// (uid, new entries in this window) per hash bucket of the uid.
    budget: [(u32, u32); BUDGETS],
}

static AUDIT: Spinlock<Ring> = Spinlock::new(Ring { ev: [EMPTY; RING], next: 0, lost: 0, suppressed: 0, window_start_ms: 0, window_n: 0, budget: [(0, 0); BUDGETS] });

/// Record an event of the calling process.  `op`: a static name ("mount", "kill", "cap:SysAdmin" ...), `ok`: allowed
/// or denied, `arg`: a number that identifies the object (target pid, new uid, capability bit, mount flags).
pub fn event(op: &'static str, ok: bool, arg: u64) {
    let (pid, uid) = match crate::sched::try_cur() {
        Some(t) => (t.proc.pid, t.proc.uid.load(core::sync::atomic::Ordering::Relaxed)),
        None => (0, 0),
    };
    let ms = crate::sched::now_ns() / 1_000_000;
    let mut r = AUDIT.lock();
    // fold into a recent identical event
    let n = r.next;
    let start = n.saturating_sub(COALESCE as u64);
    let mut i = n;
    while i > start {
        i -= 1;
        let e = &mut r.ev[(i % RING as u64) as usize];
        if e.uid == uid && e.op == op && e.ok == ok && e.arg == arg {
            e.count = e.count.saturating_add(1);
            e.ms = ms;
            return;
        }
    }
    if ms.saturating_sub(r.window_start_ms) >= 1000 {
        r.window_start_ms = ms;
        r.window_n = 0;
        r.budget = [(0, 0); BUDGETS];
    }
    // per-uid budget in a small hashed table (a collision makes two uids share a bucket: the owner is replaced and starts again)
    let b = (uid.wrapping_mul(0x9E37_79B1) >> 28) as usize % BUDGETS;
    if r.budget[b].0 != uid {
        r.budget[b] = (uid, 0);
    }
    if r.window_n >= GLOBAL || r.budget[b].1 >= PER_UID {
        r.suppressed += 1;
        return;
    }
    r.budget[b].1 += 1;
    r.window_n += 1;
    if r.next >= RING as u64 {
        r.lost += 1;
    }
    let seq = r.next;
    r.ev[(seq % RING as u64) as usize] = Ev { seq, ms, pid, uid, op, ok, arg, count: 1 };
    r.next += 1;
}

/// A denied operation.
pub fn deny(op: &'static str, arg: u64) {
    event(op, false, arg);
}

/// `/proc/audit`: a header line and the retained events, oldest first.
pub fn dump() -> String {
    let r = AUDIT.lock();
    let mut s = String::new();
    let _ = writeln!(s, "# audit ring: {} slots, events={} overwritten={} suppressed={}", RING, r.next, r.lost, r.suppressed);
    let first = r.next.saturating_sub(RING as u64);
    for i in first..r.next {
        let e = &r.ev[(i % RING as u64) as usize];
        let _ = write!(s, "{} t={}ms pid={} uid={} {} {} arg={:#x}", e.seq, e.ms, e.pid, e.uid, if e.ok { "ok" } else { "deny" }, e.op, e.arg);
        if e.op == "setuid" {
            let _ = write!(s, " to={}", e.arg);
        }
        if e.count > 1 {
            let _ = write!(s, " x{}", e.count);
        }
        s.push('\n');
    }
    s
}
