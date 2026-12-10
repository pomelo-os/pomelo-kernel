//! Control groups, version 2, reduced to what the scheduler can honour: a tree of groups under /sys/fs/cgroup, processes
//! moved between them with `cgroup.procs`, and the CPU controller's `cpu.max` (a hard limit) and `cpu.stat`.
//!
//! Not implemented, on purpose: `cpu.weight` (a fair share between groups needs hierarchical scheduling, not a
//! per-thread factor, which would give a group with more threads more CPU), the memory and io controllers, threaded mode,
//! delegation to non-root users.  A process belongs to one group (all its threads); a child starts in its parent's group.
//!
//! `cpu.max` is "QUOTA PERIOD" in microseconds: within each period the group (all processes in it and in its descendants)
//! may use QUOTA of CPU time, summed over all CPUs; when it is used up the group's threads are not scheduled until the
//! period ends.  Accounting happens when a thread leaves a CPU and at the timer tick, so the limit is enforced to about
//! one tick (10 ms) per CPU running its threads: a group can overshoot its quota by up to (threads running) x 10 ms per
//! period, less in practice (the other CPUs are told to stop as soon as the quota is gone).
use crate::errno::*;
use crate::sync::Spinlock;
use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

pub struct Cg {
    /// Path below the root, "" for the root.
    pub rel: String,
    parent: Option<Arc<Cg>>,
    children: Spinlock<BTreeMap<String, Arc<Cg>>>,
    /// `cpu.max`: quota in microseconds (u64::MAX = max) and period in microseconds.
    quota_us: AtomicU64,
    period_us: AtomicU64,
    /// TSC cycles used in the current period / since the group was created.
    used: AtomicU64,
    usage: AtomicU64,
    period_start: AtomicU64,
    throttled: AtomicBool,
    throttled_since: AtomicU64,
    nr_periods: AtomicU64,
    nr_throttled: AtomicU64,
    throttled_cycles: AtomicU64,
}

impl Cg {
    fn new(rel: String, parent: Option<Arc<Cg>>) -> Arc<Cg> {
        Arc::new(Cg {
            rel,
            parent,
            children: Spinlock::new(BTreeMap::new()),
            quota_us: AtomicU64::new(u64::MAX),
            period_us: AtomicU64::new(100_000),
            used: AtomicU64::new(0),
            usage: AtomicU64::new(0),
            period_start: AtomicU64::new(0),
            throttled: AtomicBool::new(false),
            throttled_since: AtomicU64::new(0),
            nr_periods: AtomicU64::new(0),
            nr_throttled: AtomicU64::new(0),
            throttled_cycles: AtomicU64::new(0),
        })
    }
    pub fn is_root(&self) -> bool {
        self.parent.is_none()
    }
    pub fn children(&self) -> Vec<Arc<Cg>> {
        self.children.lock().values().cloned().collect()
    }
    fn cycles(us: u64) -> u64 {
        us.saturating_mul(crate::drivers::tsc_hz() / 1_000_000)
    }
    fn us(cycles: u64) -> u64 {
        cycles / (crate::drivers::tsc_hz() / 1_000_000).max(1)
    }
    /// The text of `cpu.max`.
    pub fn max_text(&self) -> String {
        let q = self.quota_us.load(Ordering::Relaxed);
        let p = self.period_us.load(Ordering::Relaxed);
        if q == u64::MAX { alloc::format!("max {p}\n") } else { alloc::format!("{q} {p}\n") }
    }
    /// Write `cpu.max`: "max", "QUOTA" or "QUOTA PERIOD" ("max PERIOD" as well).
    pub fn set_max(&self, text: &str) -> Result<(), Errno> {
        let mut it = text.split_whitespace();
        let q = it.next().ok_or(EINVAL)?;
        let p = it.next();
        if it.next().is_some() {
            return Err(EINVAL);
        }
        let quota = if q == "max" { u64::MAX } else { q.parse::<u64>().map_err(|_| EINVAL)? };
        let period = match p {
            Some(p) => p.parse::<u64>().map_err(|_| EINVAL)?,
            None => self.period_us.load(Ordering::Relaxed),
        };
        if !(1_000..=1_000_000).contains(&period) || (quota != u64::MAX && quota < 1_000) {
            return Err(EINVAL);
        }
        self.period_us.store(period, Ordering::Relaxed);
        self.quota_us.store(quota, Ordering::Relaxed);
        self.period_start.store(0, Ordering::Relaxed); // a new period starts at the next tick
        if quota != u64::MAX {
            LIMITED.store(true, Ordering::Release);
        } else {
            self.throttled.store(false, Ordering::Release);
        }
        Ok(())
    }
    /// The text of `cpu.stat`.
    pub fn stat_text(&self) -> String {
        alloc::format!(
            "usage_usec {}\nnr_periods {}\nnr_throttled {}\nthrottled_usec {}\n",
            Self::us(self.usage.load(Ordering::Relaxed)),
            self.nr_periods.load(Ordering::Relaxed),
            self.nr_throttled.load(Ordering::Relaxed),
            Self::us(self.throttled_cycles.load(Ordering::Relaxed))
        )
    }
    fn blocked(&self) -> bool {
        let mut g = Some(self);
        while let Some(c) = g {
            if c.throttled.load(Ordering::Acquire) {
                return true;
            }
            g = c.parent.as_deref();
        }
        false
    }
}

/// Some group has a limit: only then do the scheduler's hot paths look at groups at all.
static LIMITED: Flag = Flag(AtomicBool::new(false));
/// Some group besides the root exists (usage accounting is on).
static ACTIVE: Flag = Flag(AtomicBool::new(false));
/// A flag read on every scheduling decision: alone on its cache line, so that nobody's writes next to it slow those reads.
#[repr(align(64))]
struct Flag(AtomicBool);
impl core::ops::Deref for Flag {
    type Target = AtomicBool;
    fn deref(&self) -> &AtomicBool {
        &self.0
    }
}
/// Bumped when a group is created or removed (/sys is rebuilt then).
static GENERATION: AtomicU64 = AtomicU64::new(0);
static ROOT: Spinlock<Option<Arc<Cg>>> = Spinlock::new(None);

pub fn generation() -> u64 {
    GENERATION.load(Ordering::Acquire)
}

pub fn root() -> Arc<Cg> {
    let mut r = ROOT.lock();
    r.get_or_insert_with(|| Cg::new(String::new(), None)).clone()
}

/// The group at `rel` ("a/b"; "" = the root).
pub fn lookup(rel: &str) -> Option<Arc<Cg>> {
    let mut cur = root();
    for part in rel.split('/').filter(|p| !p.is_empty()) {
        let next = cur.children.lock().get(part)?.clone();
        cur = next;
    }
    Some(cur)
}

fn split(rel: &str) -> Result<(&str, &str), Errno> {
    let rel = rel.trim_matches('/');
    let (parent, name) = rel.rsplit_once('/').unwrap_or(("", rel));
    if name.is_empty() || name == "." || name == ".." || name.len() > 255 {
        return Err(EINVAL);
    }
    Ok((parent, name))
}

pub fn mkdir(rel: &str) -> Result<(), Errno> {
    let (parent, name) = split(rel)?;
    let parent = lookup(parent).ok_or(ENOENT)?;
    let mut kids = parent.children.lock();
    if kids.contains_key(name) {
        return Err(EEXIST);
    }
    let rel = if parent.rel.is_empty() { name.to_string() } else { alloc::format!("{}/{}", parent.rel, name) };
    kids.insert(name.to_string(), Cg::new(rel, Some(parent.clone())));
    ACTIVE.store(true, Ordering::Release);
    GENERATION.fetch_add(1, Ordering::AcqRel);
    Ok(())
}

/// Remove an empty group; `has_procs` says whether any process is in it.
pub fn rmdir(rel: &str, has_procs: impl Fn(&Arc<Cg>) -> bool) -> Result<(), Errno> {
    let (parent, name) = split(rel)?;
    let parent = lookup(parent).ok_or(ENOENT)?;
    let mut kids = parent.children.lock();
    let cg = kids.get(name).ok_or(ENOENT)?.clone();
    if !cg.children.lock().is_empty() || has_procs(&cg) {
        return Err(EBUSY);
    }
    kids.remove(name);
    GENERATION.fetch_add(1, Ordering::AcqRel);
    Ok(())
}

/// A thread of a process in `cg` ran for `ran` cycles.  True when this used up a group's quota (the other CPUs running
/// its threads must be told to stop: they would otherwise run on until their own next tick).
pub fn charge(cg: &Option<Arc<Cg>>, ran: u64) -> bool {
    let Some(cg) = cg else { return false };
    let mut newly = false;
    let mut g = Some(&**cg);
    while let Some(c) = g {
        c.usage.fetch_add(ran, Ordering::Relaxed);
        let q = c.quota_us.load(Ordering::Relaxed);
        if q != u64::MAX {
            let used = c.used.fetch_add(ran, Ordering::Relaxed) + ran;
            if used >= Cg::cycles(q) && !c.throttled.swap(true, Ordering::AcqRel) {
                c.throttled_since.store(crate::arch::cpu::rdtsc(), Ordering::Relaxed);
                c.nr_throttled.fetch_add(1, Ordering::Relaxed);
                newly = true;
            }
        }
        g = c.parent.as_deref();
    }
    newly
}

pub fn accounting() -> bool {
    ACTIVE.load(Ordering::Relaxed)
}

/// May a thread of process `p` be scheduled (is none of its groups out of quota)?  No lock is taken unless some group has a limit.
#[inline]
pub fn may_run(p: &super::Process) -> bool {
    !LIMITED.load(Ordering::Relaxed) || p.cgroup.lock().as_ref().is_none_or(|c| !c.blocked())
}

/// Timer tick: start new periods.  Returns true when a group that was throttled may run again.
pub fn tick() -> bool {
    if !LIMITED.load(Ordering::Acquire) {
        return false;
    }
    let now = crate::arch::cpu::rdtsc();
    let mut released = false;
    let mut stack = alloc::vec![root()];
    while let Some(c) = stack.pop() {
        stack.extend(c.children());
        if c.quota_us.load(Ordering::Relaxed) == u64::MAX {
            continue;
        }
        let start = c.period_start.load(Ordering::Relaxed);
        let len = Cg::cycles(c.period_us.load(Ordering::Relaxed));
        if start != 0 && now.wrapping_sub(start) < len {
            continue;
        }
        if c.period_start.compare_exchange(start, now, Ordering::AcqRel, Ordering::Relaxed).is_err() {
            continue; // another CPU started the period
        }
        c.used.store(0, Ordering::Relaxed);
        if start != 0 {
            c.nr_periods.fetch_add(1, Ordering::Relaxed);
        }
        if c.throttled.swap(false, Ordering::AcqRel) {
            c.throttled_cycles.fetch_add(now.wrapping_sub(c.throttled_since.load(Ordering::Relaxed)), Ordering::Relaxed);
            released = true;
        }
    }
    released
}

/// Drop the group tree (shutdown leak check, like `futex::reset`).
pub fn reset() {
    *ROOT.lock() = None;
}
