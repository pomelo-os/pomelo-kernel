// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Scheduler (phase 2): one locked global run queue shared by all CPUs, round robin driven by the timer tick,
//! one idle task per CPU, wait queues, timed sleeps.
//!
//! Like the x86_64 kernel, kernel code does not take interrupts: every exception from EL0 enters with IRQs
//! masked and stays that way until `eret`.  The only place that runs with IRQs on is the idle loop.  A task
//! therefore is never preempted inside the kernel; the timer tick sets `need_resched` and the work is done
//! on the way back to user mode (`trap::ret_to_user`).
//!
//! Locking: `SCHED` protects the run queue and the `oncpu` flags.  `schedule()` takes it and *keeps* it across
//! the context switch; the task that starts running releases it in `schedule_tail`/`finish_switch` (Linux does
//! the same).  That is what makes it safe for another CPU to wake a task that is still on its way out.

use crate::cpu;
use crate::errno::*;
use crate::mm::{paging, phys, uvm::Mm};
use crate::platform::MAX_CPUS;
use crate::sync::Spinlock;
use crate::task::{Context, ST_BLOCKED, ST_DEAD, ST_RUN, Task};
use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

unsafe extern "C" {
    fn cpu_switch(prev: *mut Context, next: *const Context);
}

pub struct PerCpu {
    current: UnsafeCell<Option<Arc<Task>>>,
    idle: UnsafeCell<Option<Arc<Task>>>,
    /// The task this CPU just switched away from (released in `finish_switch`).
    prev: UnsafeCell<Option<Arc<Task>>>,
    pub need_resched: AtomicBool,
    pub idle_now: AtomicBool,
    /// Consecutive ticks seen while idle (the heap cache is flushed at the second).
    pub idle_ticks: core::sync::atomic::AtomicU32,
    pub started: AtomicBool,
    /// Statistics kept per CPU (one cache line per CPU instead of one global line bounced by every system call / switch); summed when read.
    pub syscalls: AtomicU64,
    pub switches: AtomicU64,
}

unsafe impl Sync for PerCpu {}

static CPUS: [PerCpu; MAX_CPUS] = [const {
    PerCpu {
        current: UnsafeCell::new(None),
        idle: UnsafeCell::new(None),
        prev: UnsafeCell::new(None),
        need_resched: AtomicBool::new(false),
        idle_now: AtomicBool::new(false),
        idle_ticks: core::sync::atomic::AtomicU32::new(0),
        started: AtomicBool::new(false),
        syscalls: AtomicU64::new(0),
        switches: AtomicU64::new(0),
    }
}; MAX_CPUS];

struct Queue {
    q: VecDeque<Arc<Task>>,
}

static SCHED: Spinlock<Queue> = Spinlock::new(Queue { q: VecDeque::new() });
/// Number of tasks in the run queue (read without the lock by idle CPUs).
static QUEUED: AtomicU32 = AtomicU32::new(0);
/// Set when user mode starts: before that the timer interrupt only counts ticks (self-test).
pub static LIVE: AtomicBool = AtomicBool::new(false);

/// Context switches since boot (all CPUs).
pub fn switches() -> u64 {
    CPUS.iter().map(|c| c.switches.load(Ordering::Relaxed)).sum()
}

/// System calls since boot (all CPUs).
#[allow(dead_code)]
pub fn syscalls() -> u64 {
    CPUS.iter().map(|c| c.syscalls.load(Ordering::Relaxed)).sum()
}

pub fn percpu() -> &'static PerCpu {
    &CPUS[cpu::cpu_id()]
}

/// The running task (valid on this CPU with IRQs masked, which is always the case in the kernel).
pub fn cur() -> &'static Task {
    unsafe { (*percpu().current.get()).as_ref().expect("no current task").as_ref() }
}

pub fn current() -> Arc<Task> {
    unsafe { (*percpu().current.get()).clone().expect("no current task") }
}

pub fn try_cur() -> Option<&'static Task> {
    unsafe { (*percpu().current.get()).as_ref().map(|t| &*(t.as_ref() as *const Task)) }
}

pub fn have_current() -> bool {
    unsafe { (*percpu().current.get()).is_some() }
}

/// Register the running context of this CPU as its idle task (boot CPU: the boot stack; secondaries: theirs).
pub fn init_cpu(idle: Arc<Task>) {
    let pc = percpu();
    unsafe {
        *pc.idle.get() = Some(idle.clone());
        *pc.current.get() = Some(idle.clone());
    }
    idle.oncpu.store(true, Ordering::Relaxed);
    pc.started.store(true, Ordering::Release);
}

/// Put a new task on the run queue.
pub fn spawn(t: Arc<Task>) {
    {
        let mut s = SCHED.lock();
        s.q.push_back(t);
        QUEUED.fetch_add(1, Ordering::Relaxed);
    }
    kick_idle();
}

/// Wake an idle CPU (software generated interrupt) if there is one.
fn kick_idle() {
    let me = cpu::cpu_id();
    for (i, pc) in CPUS.iter().enumerate() {
        if i != me && pc.started.load(Ordering::Acquire) && pc.idle_now.load(Ordering::Acquire) {
            crate::gic::send_ipi(i);
            return;
        }
    }
}

/// Make a blocked task runnable.  Spurious wakeups are allowed everywhere.
pub fn wake(t: &Arc<Task>) {
    let mut s = SCHED.lock();
    if t.state.compare_exchange(ST_BLOCKED, ST_RUN, Ordering::AcqRel, Ordering::Acquire).is_ok() && !t.oncpu.load(Ordering::Acquire) {
        s.q.push_back(t.clone());
        QUEUED.fetch_add(1, Ordering::Relaxed);
        drop(s);
        kick_idle();
    }
}

/// Switch to another task (or stay if nothing else is runnable).  IRQs must be masked.
pub fn schedule() {
    let pc = percpu();
    pc.need_resched.store(false, Ordering::Relaxed);
    let s = SCHED.lock_leak();
    let prev = unsafe { (*pc.current.get()).clone().unwrap() };
    let idle = unsafe { (*pc.idle.get()).clone().unwrap() };
    if prev.state.load(Ordering::Acquire) == ST_RUN && !Arc::ptr_eq(&prev, &idle) {
        s.q.push_back(prev.clone());
        QUEUED.fetch_add(1, Ordering::Relaxed);
    }
    let next = match s.q.pop_front() {
        Some(t) => {
            QUEUED.fetch_sub(1, Ordering::Relaxed);
            t
        }
        None => idle,
    };
    if Arc::ptr_eq(&prev, &next) {
        unsafe { SCHED.unlock_leaked() };
        return;
    }
    next.oncpu.store(true, Ordering::Release);
    pc.switches.fetch_add(1, Ordering::Relaxed);
    unsafe {
        *pc.prev.get() = Some(prev.clone());
        *pc.current.get() = Some(next.clone());
    }
    // Per-task CPU state that is not in the kernel context: user FP/SIMD registers, TLS pointer, address space.
    if prev.user {
        prev.save_user_state();
    }
    if next.user {
        next.load_user_state();
    } else if prev.user {
        kernel_mm_switch();
    }
    let pp = prev.ctx.get();
    let np = next.ctx.get();
    drop(prev);
    drop(next);
    unsafe { cpu_switch(pp, np) };
    finish_switch();
}

/// Runs in the context that just started running (after `cpu_switch` returns, or first thing in a new task).
fn finish_switch() {
    let pc = percpu();
    let prev = unsafe { (*pc.prev.get()).take() };
    if let Some(prev) = &prev {
        prev.oncpu.store(false, Ordering::Release);
        if prev.state.load(Ordering::Acquire) == ST_DEAD {
            prev.free_kstack();
        }
    }
    unsafe { SCHED.unlock_leaked() };
    // The last reference to a dead task may be ours: dropping it can wake pollers (pipe ends, files) and so take SCHED again,
    // so it must not happen while the scheduler lock is held.
    drop(prev);
}

#[unsafe(no_mangle)]
extern "C" fn schedule_tail() {
    finish_switch();
}

/// Give up the CPU voluntarily.
pub fn yield_now() {
    schedule();
}

/// Idle loop of a CPU: sleep until something is runnable.
pub fn idle_loop() -> ! {
    let pc = percpu();
    loop {
        cpu::irq_disable();
        if QUEUED.load(Ordering::Relaxed) > 0 || pc.need_resched.load(Ordering::Relaxed) {
            pc.idle_now.store(false, Ordering::Release);
            schedule();
            continue;
        }
        pc.idle_now.store(true, Ordering::Release);
        cpu::irq_enable();
        cpu::wfi();
    }
}

/// Timer interrupt on this CPU: expire sleepers, request a reschedule.
pub static WATCHDOG: AtomicBool = AtomicBool::new(false);

/// arm64.watchdog: every 3 s of CPU 0 ticks, print what every task and CPU is doing (hang diagnosis).
fn watchdog() {
    use core::sync::atomic::AtomicU64;
    static N: AtomicU64 = AtomicU64::new(0);
    if cpu::cpu_id() != 0 || N.fetch_add(1, Ordering::Relaxed) % 300 != 299 {
        return;
    }
    crate::println!("watchdog: queued {} switches {}", QUEUED.load(Ordering::Relaxed), switches());
    for (i, pc) in CPUS.iter().enumerate() {
        if pc.started.load(Ordering::Relaxed) {
            let cur = unsafe { (*pc.current.get()).as_ref().map(|t| t.tid) };
            crate::println!("  cpu {i}: current {:?} idle_now {} need_resched {}", cur, pc.idle_now.load(Ordering::Relaxed), pc.need_resched.load(Ordering::Relaxed));
        }
    }
    crate::task::dump_tasks();
}

/// Stall detector (always on, a few loads per tick): a CPU whose tick has not been counted for 250 ms (interrupts masked / spinning with IRQs off),
/// or a task that has been running on a CPU for 400 ms with a reschedule pending (a long non-preemptible system call) is reported once per
/// episode on the console / dmesg: "stall: ...".  Seen from the tick of ANOTHER CPU for the first kind.
fn stall_check() {
    use core::sync::atomic::AtomicU64;
    static SEEN_TICKS: [AtomicU64; crate::platform::MAX_CPUS] = [const { AtomicU64::new(0) }; crate::platform::MAX_CPUS];
    static SEEN_AT: [AtomicU64; crate::platform::MAX_CPUS] = [const { AtomicU64::new(0) }; crate::platform::MAX_CPUS];
    static REPORTED: [AtomicU64; crate::platform::MAX_CPUS] = [const { AtomicU64::new(0) }; crate::platform::MAX_CPUS];
    static RUN_TID: [AtomicU64; crate::platform::MAX_CPUS] = [const { AtomicU64::new(0) }; crate::platform::MAX_CPUS];
    static RUN_SINCE: [AtomicU64; crate::platform::MAX_CPUS] = [const { AtomicU64::new(0) }; crate::platform::MAX_CPUS];
    let me = cpu::cpu_id();
    let now = crate::timer::now();
    let ms = |c: u64| c * 1000 / crate::timer::frequency();
    for (i, pc) in CPUS.iter().enumerate() {
        if !pc.started.load(Ordering::Relaxed) {
            continue;
        }
        let tk = crate::timer::ticks(i);
        if SEEN_TICKS[i].swap(tk, Ordering::Relaxed) != tk {
            SEEN_AT[i].store(now, Ordering::Relaxed);
            REPORTED[i].store(0, Ordering::Relaxed);
        } else if i != me && now.saturating_sub(SEEN_AT[i].load(Ordering::Relaxed)) > crate::timer::frequency() / 4 && SEEN_AT[i].load(Ordering::Relaxed) != 0
            && REPORTED[i].swap(1, Ordering::Relaxed) == 0
        {
            let cur = unsafe { (*pc.current.get()).as_ref().map(|t| (t.tid, t.cur_nr.load(Ordering::Relaxed), t.in_syscall.load(Ordering::Relaxed))) };
            crate::println!("stall: cpu {i} has had no timer tick for {} ms (interrupts masked?), current {:?} (tid, syscall, in_syscall)", ms(now.saturating_sub(SEEN_AT[i].load(Ordering::Relaxed))), cur);
        }
    }
    // long non-preemptible stretch on THIS cpu: same task current, resched wanted
    if let Some(t) = try_cur() {
        let tid = t.tid as u64;
        if RUN_TID[me].swap(tid, Ordering::Relaxed) != tid {
            RUN_SINCE[me].store(now, Ordering::Relaxed);
        } else if t.user && t.in_syscall.load(Ordering::Relaxed) && now.saturating_sub(RUN_SINCE[me].load(Ordering::Relaxed)) > crate::timer::frequency() * 2 / 5 && RUN_SINCE[me].load(Ordering::Relaxed) != 0 {
            crate::println!("stall: cpu {me} tid {} (pid {}) ran {} ms in system call {} without a reschedule", t.tid, t.proc.pid, ms(now.saturating_sub(RUN_SINCE[me].load(Ordering::Relaxed))), t.cur_nr.load(Ordering::Relaxed));
            RUN_SINCE[me].store(now, Ordering::Relaxed);
        }
    }
}

pub fn tick_hook() {
    if !LIVE.load(Ordering::Acquire) {
        return;
    }
    if WATCHDOG.load(Ordering::Relaxed) {
        watchdog();
    }
    stall_check();
    crate::drivers::input::tick();
    crate::console::tick();
    crate::drivers::gps::tick();
    expire_timers();
    // CPU accounting for /proc/PID/stat: the tick (10 ms) goes to the task that was running, as system time while it is inside a syscall
    if let Some(t) = try_cur() {
        if t.user {
            let tick = 1_000_000_000 / crate::timer::HZ;
            if t.in_syscall.load(Ordering::Relaxed) { t.stime_ns.fetch_add(tick, Ordering::Relaxed); } else { t.utime_ns.fetch_add(tick, Ordering::Relaxed); }
        }
    }
    if have_current() {
        percpu().need_resched.store(true, Ordering::Relaxed);
    }
    // A CPU that has been idle for two ticks gives its per-CPU heap cache (mm/shared) back to the global heap.
    let pc = percpu();
    if pc.idle_now.load(Ordering::Relaxed) {
        if pc.idle_ticks.fetch_add(1, Ordering::Relaxed) == 1 {
            crate::mm::heap::flush_cpu();
        }
    } else {
        pc.idle_ticks.store(0, Ordering::Relaxed);
    }
}

// -------------------------------------------------------------------------------------------------------------
// Time
// -------------------------------------------------------------------------------------------------------------

/// Monotonic nanoseconds (CNTVCT).
pub fn now_ns() -> u64 {
    let f = crate::timer::frequency().max(1);
    (crate::timer::now() as u128 * 1_000_000_000 / f as u128) as u64
}

pub fn ns_to_cnt(ns: u64) -> u64 {
    // saturating: callers add the result to the current counter (a huge user timeout must not overflow that)
    (ns as u128 * crate::timer::frequency() as u128 / 1_000_000_000).min(u64::MAX as u128 >> 2) as u64
}

enum Action {
    Wake(Arc<Task>),
    /// ITIMER_REAL: SIGALRM to the process (`tgen` invalidates a timer that was replaced), re-armed after `interval`.
    Alarm { proc: Arc<crate::task::Process>, tgen: u64, interval: u64 },
    /// timerfd: wake every poller so it re-evaluates its files (`fs::notify`).
    Notify,
}

struct Timer {
    deadline: u64, // counter value
    action: Action,
}

static TIMERS: Spinlock<Vec<Timer>> = Spinlock::new(Vec::new());

/// Drop the pending wake-up timers of `task` after it was woken before their deadline: otherwise each holds an
/// `Arc<Task>` (and through it the whole process) until the deadline, so a killed sleeper pinned kernel heap.
fn cancel_timers(task: &Arc<Task>, deadline: u64) {
    if crate::timer::now() >= deadline {
        return;
    }
    TIMERS.lock().retain(|x| !matches!(&x.action, Action::Wake(t) if Arc::ptr_eq(t, task)));
}

fn add_timer(deadline: u64, task: &Arc<Task>) {
    let mut t = TIMERS.lock();
    let pos = t.partition_point(|x| x.deadline <= deadline);
    t.insert(pos, Timer { deadline, action: Action::Wake(task.clone()) });
    drop(t);
    crate::timer::arm_at(deadline);
}

/// Arm the process's real-time interval timer.
pub fn arm_alarm(proc: &Arc<crate::task::Process>, deadline: u64, interval: u64, tgen: u64) {
    let mut t = TIMERS.lock();
    let pos = t.partition_point(|x| x.deadline <= deadline);
    t.insert(pos, Timer { deadline, action: Action::Alarm { proc: proc.clone(), tgen, interval } });
    drop(t);
    crate::timer::arm_at(deadline);
}

/// Wake all pollers at counter value `deadline` (timerfd expiry).
pub fn arm_notify(deadline: u64) {
    let mut t = TIMERS.lock();
    let pos = t.partition_point(|x| x.deadline <= deadline);
    t.insert(pos, Timer { deadline, action: Action::Notify });
    drop(t);
    crate::timer::arm_at(deadline);
}

fn expire_timers() {
    let now = crate::timer::now();
    loop {
        let fired = {
            let mut t = TIMERS.lock();
            if t.first().is_some_and(|x| x.deadline <= now) { Some(t.remove(0)) } else { None }
        };
        match fired {
            Some(Timer { action: Action::Wake(task), .. }) => wake(&task),
            Some(Timer { action: Action::Notify, .. }) => crate::fs::notify(),
            Some(Timer { deadline, action: Action::Alarm { proc, tgen, interval } }) => {
                if proc.itimer_gen.load(Ordering::Acquire) == tgen && !proc.zombie.load(Ordering::Relaxed) {
                    crate::signal::send_proc(&proc, crate::signal::SIGALRM, crate::signal::SigInfo::kernel_timer());
                    if interval != 0 {
                        let next = (deadline + interval).max(now + 1);
                        *proc.itimer.lock() = (next, interval);
                        arm_alarm(&proc, next, interval, tgen);
                    } else {
                        *proc.itimer.lock() = (0, 0);
                    }
                }
            }
            None => break,
        }
    }
    let next = TIMERS.lock().first().map(|x| x.deadline);
    if let Some(d) = next {
        crate::timer::arm_at(d);
    }
}

// -------------------------------------------------------------------------------------------------------------
// Blocking
// -------------------------------------------------------------------------------------------------------------

/// A signal that interrupts a sleep is pending for the current task (or the group is exiting).
pub fn interrupted() -> bool {
    cur().signal_pending()
}

/// Wait queue: tasks sleeping until a condition holds.  Conditions are checked under the queue's lock, wakers
/// change the state first and then call `wake_*`, so no wakeup is lost.
pub struct WaitQueue {
    q: Spinlock<Vec<Arc<Task>>>,
    /// Upper bound of the number of tasks that are in `q` or on their way into it (announced before the condition is checked,
    /// both under the queue lock).  A waker that finds 0 after a full fence does not take the lock: `fs::notify()` runs on every pipe,
    /// socket and signal event, and almost never finds a poller.
    n: core::sync::atomic::AtomicUsize,
}

impl WaitQueue {
    pub const fn new() -> Self {
        Self { q: Spinlock::new(Vec::new()), n: core::sync::atomic::AtomicUsize::new(0) }
    }

    /// Sleep until `cond` returns Some.  `deadline`: counter value after which ETIMEDOUT is returned.
    /// EINTR if a signal arrives.  `cond` runs with the queue lock held: it must not sleep.
    ///
    /// Lost wake-ups: the waiter announces itself in `n` and issues a full fence BEFORE it evaluates `cond`; a waker changes the state,
    /// issues a full fence and only then reads `n`.  Either the waiter's `cond` sees the new state, or the waker sees `n != 0` and takes
    /// the lock, which the waiter holds until it is in the queue.
    pub fn wait_until<T>(&self, deadline: Option<u64>, mut cond: impl FnMut() -> Option<T>) -> Result<T, Errno> {
        use core::sync::atomic::{fence, Ordering::SeqCst};
        let me = current();
        loop {
            {
                let mut q = self.q.lock();
                self.n.fetch_add(1, Ordering::Relaxed);
                fence(SeqCst);
                if let Some(v) = cond() {
                    self.n.fetch_sub(1, Ordering::Relaxed);
                    return Ok(v);
                }
                if me.signal_pending() {
                    self.n.fetch_sub(1, Ordering::Relaxed);
                    return Err(EINTR);
                }
                if deadline.is_some_and(|d| crate::timer::now() >= d) {
                    self.n.fetch_sub(1, Ordering::Relaxed);
                    return Err(ETIMEDOUT);
                }
                me.state.store(ST_BLOCKED, Ordering::Release);
                q.push(me.clone());
            }
            if let Some(d) = deadline {
                add_timer(d, &me);
            }
            schedule();
            me.state.store(ST_RUN, Ordering::Release);
            if let Some(d) = deadline {
                cancel_timers(&me, d);
            }
            let mut q = self.q.lock();
            let before = q.len();
            q.retain(|t| !Arc::ptr_eq(t, &me));
            self.n.fetch_sub(before - q.len(), Ordering::Relaxed);
        }
    }

    pub fn wake_all(&self) {
        core::sync::atomic::fence(Ordering::SeqCst);
        if self.n.load(Ordering::Relaxed) == 0 {
            return;
        }
        let list = {
            let mut q = self.q.lock();
            let l = core::mem::take(&mut *q);
            self.n.fetch_sub(l.len(), Ordering::Relaxed);
            l
        };
        for t in list {
            wake(&t);
        }
    }

    pub fn wake_one(&self) {
        core::sync::atomic::fence(Ordering::SeqCst);
        if self.n.load(Ordering::Relaxed) == 0 {
            return;
        }
        let t = {
            let mut q = self.q.lock();
            if q.is_empty() {
                None
            } else {
                self.n.fetch_sub(1, Ordering::Relaxed);
                Some(q.remove(0))
            }
        };
        if let Some(t) = t {
            wake(&t);
        }
    }
}

/// Sleep for a while.  Returns Err(EINTR) if a signal interrupted the sleep.
pub fn sleep_until(deadline: u64) -> Result<(), Errno> {
    let me = current();
    loop {
        if me.signal_pending() {
            return Err(EINTR);
        }
        if crate::timer::now() >= deadline {
            return Ok(());
        }
        me.state.store(ST_BLOCKED, Ordering::Release);
        add_timer(deadline, &me);
        schedule();
        me.state.store(ST_RUN, Ordering::Release);
        cancel_timers(&me, deadline);
    }
}

/// Sleep after the caller put the task on some queue and set its state to BLOCKED: returns when woken, when
/// `deadline` (counter value) passes, or at once if a signal is pending.
pub fn block_current(deadline: Option<u64>) {
    let me = current();
    if let Some(d) = deadline {
        add_timer(d, &me);
    }
    if me.signal_pending() {
        me.state.store(ST_RUN, Ordering::Release);
        return;
    }
    schedule();
    me.state.store(ST_RUN, Ordering::Release);
    if let Some(d) = deadline {
        cancel_timers(&me, d);
    }
}

pub fn ipi_hook() {
    percpu().need_resched.store(true, Ordering::Relaxed);
}

pub fn run_queue_len() -> u32 {
    QUEUED.load(Ordering::Relaxed)
}

/// Used by the exit path: this task will never run again.
pub fn exit_current() -> ! {
    let me = current();
    me.state.store(ST_DEAD, Ordering::Release);
    drop(me);
    schedule();
    unreachable!("a dead task was scheduled again");
}

pub fn kernel_mm_switch() {
    // TTBR0 to the empty table (no user mappings), ASID 0.
    let root = paging::kernel_virt_to_phys(&raw const EMPTY_L0 as u64);
    crate::sysreg_write!("ttbr0_el1", root);
}

#[repr(C, align(4096))]
struct Empty([u64; 512]);
static EMPTY_L0: Empty = Empty([0; 512]);

/// Switch the user translation table; true when it changed.
pub fn set_ttbr0(v: u64) -> bool {
    if crate::sysreg_read!("ttbr0_el1") != v {
        crate::sysreg_write!("ttbr0_el1", v);
        return true;
    }
    false
}

#[allow(dead_code)]
fn _unused(_: &Mm) {
    let _ = phys::stats;
}
