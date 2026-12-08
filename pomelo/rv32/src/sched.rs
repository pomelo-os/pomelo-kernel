// SPDX-License-Identifier: GPL-2.0-only
//! Scheduler: round-robin over a fixed task table, driven by the machine timer tick; wait queues; timed sleeps.
//!
//! Interrupt model (as on aarch64): user tasks enter the kernel with interrupts masked (trap clears MIE) and stay masked until
//! `mret`, so a syscall is never preempted; kernel threads run with MIE=1 and ARE preempted by the tick.  All scheduler state
//! is touched only with MIE=0 (single hart: that is the lock).  The task table is a static array: no Arc (alloc::sync does not
//! exist on riscv32imc), no allocation in the scheduling path.  SMP plan (P4, 2 harts, A extension): per-hart `cur`/idle, one
//! global Spinlock<Sched> taken in schedule()/wake() and released by the next task (arm64 `lock_leak` idea), IPI via CLINT msip.
use crate::chip;
use crate::chip::NUM_HARTS;
use crate::smp;
use crate::csr::{self, MSTATUS_MPIE, MSTATUS_MPP};
use crate::errno::*;
use crate::pmp::{self, PmpImage};
use crate::abi::KILLED_BASE;
use crate::sec::{self, Ev};
use crate::task::*;
use crate::trap::{FRAME_SIZE, TrapFrame};
use alloc::alloc::{Layout, alloc, dealloc};
use core::cell::UnsafeCell;

pub const HZ: u64 = 100;
pub const TICK_PERIOD: u64 = chip::TIMEBASE_HZ / HZ;

unsafe extern "C" {
    fn cpu_switch(save_sp: *mut usize, next_sp: usize);
    fn ret_from_fork();
    static __utext_start: u8;
    static __utext_end: u8;
    static __stack_bottom: u8;
}

pub struct Sched {
    pub tasks: [Task; MAX_TASKS],
    /// Slot of the task each hart is running (slot h = idle task of hart h).
    curs: [usize; NUM_HARTS],
    next_pid: u32,
    ticks: u64,
    next_tick: [u64; NUM_HARTS],
    pub preempts: u32,
    pub switches: u32,
    /// Bit i set = task i is Ready (idle, bit 0, is never queued).  Kept in step with `state` at every transition.
    ready: u32,
    last: [usize; NUM_HARTS],
    loaded: [*const PmpImage; NUM_HARTS],
    pub uimage_len: usize,
}
struct Global(UnsafeCell<Sched>);
// SAFETY: one hart; every access is with interrupts masked (see module doc).
unsafe impl Sync for Global {}
static S: Global = Global(UnsafeCell::new(Sched {
    tasks: [TASK_FREE; MAX_TASKS],
    curs: idle_init(),
    next_pid: 1,
    ticks: 0,
    next_tick: [0; NUM_HARTS],
    preempts: 0,
    switches: 0,
    ready: 0,
    last: [usize::MAX; NUM_HARTS],
    loaded: [core::ptr::null(); NUM_HARTS],
    uimage_len: 0,
}));

impl Sched {
    /// Slot of the task running on the calling hart.
    #[inline]
    pub fn cur(&self) -> usize {
        self.curs[csr::hart()]
    }
    /// This hart's PMP just got `img` loaded (a task changed its own image): cache it for this hart only.
    pub fn set_loaded(&mut self, img: &PmpImage) {
        self.loaded[csr::hart()] = img;
    }
    /// Forget the PMP image cached on every hart (an image changed or a slot was reused).
    pub fn invalidate_loaded(&mut self) {
        self.loaded = [core::ptr::null(); NUM_HARTS];
    }
}

const fn idle_init() -> [usize; NUM_HARTS] {
    let mut a = [0; NUM_HARTS];
    let mut i = 0;
    while i < NUM_HARTS {
        a[i] = i;
        i += 1;
    }
    a
}

/// The calling hart's idle slot.
#[inline]
fn idle_slot() -> usize {
    csr::hart()
}

/// The scheduler state.
///
/// # Safety
/// Interrupts must be masked for as long as the reference is used, and no other reference may be live across a `schedule()`.
#[inline]
pub unsafe fn sched() -> &'static mut Sched {
    // SAFETY: caller contract.
    unsafe { &mut *S.0.get() }
}

pub fn ticks() -> u64 {
    // SAFETY: a plain 64-bit read of a counter that only the tick writes; torn read is tolerable only with MIE masked, so mask.
    let g = csr::irq_save();
    let t = unsafe { sched().ticks };
    csr::irq_restore(g);
    t
}
pub fn ms() -> u32 {
    (ticks() * 1000 / HZ) as u32
}

/// The current task.
///
/// # Safety
/// Interrupts masked (true for every syscall path) or the caller only touches fields no other context writes.
#[inline]
pub unsafe fn cur() -> &'static mut Task {
    // SAFETY: caller contract.
    unsafe {
        let s = sched();
        &mut s.tasks[s.cur()]
    }
}

pub fn init(heap_free: usize) {
    // SAFETY: boot, interrupts off.
    let s = unsafe { sched() };
    let _ = heap_free;
    let t = &mut s.tasks[0];
    t.state = State::Running;
    t.pid = 0;
    t.name = *b"idle\0\0\0\0";
    t.kstack = core::ptr::addr_of!(__stack_bottom) as usize;
    s.curs[0] = 0;
    s.uimage_len = (core::ptr::addr_of!(__utext_end) as usize) - (core::ptr::addr_of!(__utext_start) as usize);
    s.next_tick[0] = chip::timer_now() + TICK_PERIOD;
    chip::timer_arm(s.next_tick[0]);
}

/// A secondary hart announces itself: its idle task (slot = hart id, running on `stack`) becomes current, its tick starts.
/// Called with the kernel lock held, on that hart.
pub fn init_secondary(stack: usize) {
    // SAFETY: kernel lock held, MIE masked.
    let s = unsafe { sched() };
    let h = csr::hart();
    let t = &mut s.tasks[h];
    t.state = State::Running;
    t.pid = 0;
    t.name = *b"idle\0\0\0\0";
    t.kstack = stack;
    s.curs[h] = h;
    s.next_tick[h] = chip::timer_now() + TICK_PERIOD;
    chip::timer_arm(s.next_tick[h]);
}

fn find_free(s: &Sched) -> Option<usize> {
    (NUM_HARTS..MAX_TASKS).find(|&i| s.tasks[i].state == State::Free)
}

/// Build a kernel stack whose first "return" goes to ret_from_fork -> trap_exit with `frame`.
fn make_kstack(frame: TrapFrame) -> Option<(usize, usize)> {
    let layout = Layout::from_size_align(KSTACK, 16).ok()?;
    // SAFETY: non-zero size layout.
    let base = unsafe { alloc(layout) } as usize;
    if base == 0 {
        return None;
    }
    let top = base + KSTACK;
    let fa = top - FRAME_SIZE;
    // SAFETY: [base, top) is our fresh allocation; fa and ksp are inside it and aligned.
    unsafe {
        (base as *mut u32).write(KCANARY);
        (fa as *mut TrapFrame).write(frame);
        let ksp = fa - 52;
        let p = ksp as *mut usize;
        for i in 0..13 {
            p.add(i).write(0);
        }
        p.write(ret_from_fork as *const () as usize);
        Some((base, ksp))
    }
}

fn new_task(s: &mut Sched, i: usize, name: &str, user: bool, parent: u32, cred: Cred, kstack: usize, ksp: usize) {
    let pid = s.next_pid;
    s.next_pid = s.next_pid.wrapping_add(1).max(1);
    let t = &mut s.tasks[i];
    *t = TASK_FREE;
    t.state = State::Ready;
    t.kdepth = 1; // a fresh task is created inside the kernel critical section; finish_switch_first leaves it
    s.ready |= 1 << i;
    smp::kick_idle(s.curs);
    t.pid = pid;
    t.parent = parent;
    t.user = user;
    t.cred = cred;
    t.kstack = kstack;
    t.ksp = ksp;
    t.fds[0] = Fd::Console;
    t.fds[1] = Fd::Console;
    t.fds[2] = Fd::Console;
    let n = name.len().min(7);
    t.name[..n].copy_from_slice(&name.as_bytes()[..n]);
}

/// Start a kernel thread (M-mode, own stack, preemptible).  Returns its pid.
pub fn spawn_kernel(name: &str, entry: extern "C" fn(usize), arg: usize) -> Result<u32, Errno> {
    let g = csr::irq_save();
    // SAFETY: MIE masked.
    let s = unsafe { sched() };
    let r = (|| {
        let i = find_free(s).ok_or(EAGAIN)?;
        let mut f = TrapFrame::zero();
        f.mepc = entry as usize;
        f.mstatus = MSTATUS_MPP | MSTATUS_MPIE;
        f.x[0] = kthread_exit as *const () as usize;
        f.set_a(0, arg);
        let (kb, ksp) = make_kstack(f).ok_or(ENOMEM)?;
        // the thread's own sp starts right below its initial frame
        // SAFETY: frame at top - FRAME_SIZE inside the fresh kstack.
        unsafe { (*((kb + KSTACK - FRAME_SIZE) as *mut TrapFrame)).set_sp(kb + KSTACK - FRAME_SIZE) };
        new_task(s, i, name, false, 0, ROOT, kb, ksp);
        s.tasks[i].detached = true;
        Ok(s.tasks[i].pid)
    })();
    csr::irq_restore(g);
    r
}

extern "C" fn kthread_exit() -> ! {
    exit_current(0)
}

/// The embedded U-mode image, placed at ORIGIN(UTEXT) by the linker script (execute-in-place; the user binary is linked there).
#[unsafe(link_section = ".user_text")]
#[used]
static UIMAGE: [u8; include_bytes!(concat!(env!("OUT_DIR"), "/utest.bin")).len()] = *include_bytes!(concat!(env!("OUT_DIR"), "/utest.bin"));

/// The user image embedded in the kernel: (start, len).
pub fn user_image() -> (usize, usize) {
    (core::ptr::addr_of!(__utext_start) as usize, include_bytes!(concat!(env!("OUT_DIR"), "/utest.bin")).len())
}

fn up16(x: usize) -> usize {
    (x + 15) & !15
}

/// Create a user task running the embedded image: `prog`/`arg` arrive in a0/a1 of `_start`.
/// Limits: slot table, per-uid task count (non-root), stack/arena sizes, kernel heap.
pub fn spawn_user(name: &str, prog: usize, arg: usize, stack: usize, arena: usize, parent_pid: u32, cred: Cred) -> Result<u32, Errno> {
    let (text, tlen) = user_image();
    if tlen == 0 {
        return Err(ENOEXEC);
    }
    let stack = if stack == 0 { USTACK_DEFAULT } else { up16(stack) };
    let arena = if arena == 0 { ARENA_DEFAULT } else { up16(arena) };
    let privileged = cred.caps.has(cred_core::caps::Cap::SysResource);
    if stack < 256 || stack > 8192 || arena > if privileged { 64 * 1024 } else { ARENA_MAX_USER } {
        return Err(EINVAL);
    }
    let g = csr::irq_save();
    // SAFETY: MIE masked.
    let s = unsafe { sched() };
    let res = (|| {
        let i = find_free(s).ok_or_else(|| {
            sec::audit(Ev::Limit, parent_pid, 1, 0);
            EAGAIN
        })?;
        if !privileged && cred.uid != 0 {
            let n = s.tasks.iter().filter(|t| t.state != State::Free && t.user && t.cred.uid == cred.uid).count();
            if n >= sec::MAX_TASKS_PER_UID {
                sec::audit(Ev::Limit, parent_pid, 2, cred.uid);
                return Err(EAGAIN);
            }
        }
        // memory block: GUARD | stack | arena, zeroed (no data leaks between tasks)
        let blk_size = GUARD + stack + arena;
        let layout = Layout::from_size_align(blk_size, 16).map_err(|_| EINVAL)?;
        // Policy (docs/P4.md section 5): the kernel stack and every kernel structure stay in SRAM; the user block (stack + arena) goes to
        // PSRAM when there is one and the arena is large (>= psram::MIN_ARENA), else SRAM.  Zeroed in both cases.
        let blk = crate::heap::HEAP.alloc_task_block(layout, crate::psram::prefer(arena)) as usize;
        if blk == 0 {
            sec::audit(Ev::Limit, parent_pid, 3, blk_size as u32);
            return Err(ENOMEM);
        }
        let stack_lo = blk + GUARD;
        let stack_top = stack_lo + stack;
        let mut mem = MEM_NONE;
        mem.regions[0] = Region { base: text, end: text + up16(tlen), perm: pmp::R | pmp::X, owned: false };
        mem.regions[1] = Region { base: stack_lo, end: stack_top, perm: pmp::R | pmp::W, owned: false };
        mem.nreg = 2;
        mem.blk = blk;
        mem.blk_size = blk_size;
        mem.stack_lo = stack_lo;
        mem.stack_top = stack_top;
        mem.arena_base = stack_top;
        mem.arena_brk = stack_top;
        mem.arena_end = stack_top + arena;
        mem.canary = sec::rng::u32() | 1;
        // SAFETY: stack_lo is inside our fresh block.
        unsafe { (stack_lo as *mut u32).write(mem.canary) };
        mem.pmp = match pmp::build(mem.regions()) {
            Ok(p) => p,
            Err(e) => {
                // SAFETY: undo of the allocation above.
                unsafe { dealloc(blk as *mut u8, layout) };
                return Err(e);
            }
        };
        let mut f = TrapFrame::zero();
        f.mepc = text;
        f.mstatus = MSTATUS_MPIE; // MPP = U
        f.set_sp(stack_top);
        f.set_a(0, prog);
        f.set_a(1, arg);
        let Some((kb, ksp)) = make_kstack(f) else {
            // SAFETY: undo.
            unsafe { dealloc(blk as *mut u8, layout) };
            return Err(ENOMEM);
        };
        // new program = exec transition: no capability gain beyond what the parent has
        let caps = cred_core::caps::after_exec(&cred.caps, cred.uid, cred.uid, true);
        new_task(s, i, name, true, parent_pid, Cred { caps, ..cred }, kb, ksp);
        s.tasks[i].mem = mem;
        s.invalidate_loaded();
        s.tasks[i].detached = parent_pid == 0;
        sec::audit(Ev::Spawn, parent_pid, s.tasks[i].pid, cred.uid);
        Ok(s.tasks[i].pid)
    })();
    csr::irq_restore(g);
    res
}

/// Release everything a dead task owns.  Never for the running task.
fn free_task(t: &mut Task) {
    if t.kstack != 0 && t.kstack != core::ptr::addr_of!(__stack_bottom) as usize {
        // SAFETY: allocated in make_kstack with this layout; the task is not running.
        unsafe { dealloc(t.kstack as *mut u8, Layout::from_size_align(KSTACK, 16).unwrap()) };
    }
    if t.mem.blk != 0 {
        // SAFETY: allocated in spawn_user with this layout.
        unsafe { dealloc(t.mem.blk as *mut u8, Layout::from_size_align(t.mem.blk_size, 16).unwrap()) };
    }
    for r in t.mem.regions().iter().skip(2).filter(|r| r.owned) {
        // SAFETY: extra regions are allocated in sys_region with size = end - base, align 16.
        unsafe { dealloc(r.base as *mut u8, Layout::from_size_align(r.end - r.base, 16).unwrap()) };
    }
    *t = TASK_FREE;
}

fn finish_switch() {
    // SAFETY: called with MIE masked in the freshly resumed context.
    let s = unsafe { sched() };
    let h = csr::hart();
    let l = s.last[h];
    s.last[h] = usize::MAX;
    if l < MAX_TASKS && s.tasks[l].state == State::Zombie && s.tasks[l].detached {
        free_task(&mut s.tasks[l]);
    }
}
#[unsafe(no_mangle)]
extern "C" fn finish_switch_first() {
    finish_switch();
    // a fresh task starts with the kernel lock depth it was created with (1): its first "return" is the end of the critical section
    smp::klock_leave();
    // SAFETY: MIE masked in this context.
    let t = unsafe { cur() };
    static SEEN: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
    if t.user && !SEEN.load(core::sync::atomic::Ordering::Relaxed) {
        SEEN.store(true, core::sync::atomic::Ordering::Relaxed);
        let di = chip::instret().wrapping_sub(crate::BOOT_I0.load(core::sync::atomic::Ordering::Relaxed));
        let dt = (chip::timer_now() as u32).wrapping_sub(crate::BOOT_T0.load(core::sync::atomic::Ordering::Relaxed));
        println!("boot: first user task starts {} instructions / {} us after rust_main (QEMU TCG wall clock, relative only)", di, dt as u64 * 1_000_000 / chip::TIMEBASE_HZ);
    }
}

/// Bits of the idle slots (one per hart; never queued).
const IDLE_MASK: u32 = (1 << NUM_HARTS) - 1;

fn pick(s: &Sched) -> usize {
    // round robin without a loop: the next ready bit above `cur`, else the lowest ready bit; idle (0) if none
    let m = s.ready & !IDLE_MASK;
    if m == 0 {
        return idle_slot();
    }
    let above = m & (u32::MAX << (s.cur() + 1));
    (if above != 0 { above } else { m }).trailing_zeros() as usize
}

/// Give up the CPU.  Interrupts must be masked.  The caller has already set its own state (Ready/Blocked/Zombie).
pub fn schedule() {
    // SAFETY: MIE masked by contract.
    let s = unsafe { sched() };
    let h = csr::hart();
    let prev = s.cur();
    if prev >= NUM_HARTS {
        // SAFETY: kstack is our allocation (or boot stack for idle).
        let c = unsafe { (s.tasks[prev].kstack as *const u32).read() };
        if c != KCANARY {
            panic!("kernel stack overflow in task {} ({})", s.tasks[prev].pid, name_of(&s.tasks[prev]));
        }
    }
    if s.tasks[prev].state == State::Running {
        s.tasks[prev].state = State::Ready;
        s.ready |= 1 << prev;
    }
    let next = pick(s);
    s.tasks[next].state = State::Running;
    s.ready &= !(1 << next);
    if next == prev {
        return;
    }
    crate::fpu::switch_out(&mut s.tasks[prev]);
    s.curs[h] = next;
    s.switches = s.switches.wrapping_add(1);
    s.last[h] = prev;
    let img: *const PmpImage = if s.tasks[next].user { &s.tasks[next].mem.pmp } else { core::ptr::null() };
    // user tasks: their PMP image.  Kernel threads: nothing to load, unless Smepmp MML is on (then stale user entries would
    // also confine M-mode), in which case the kernel-only image is loaded.
    if img.is_null() {
        if pmp::smepmp() && !s.loaded[h].is_null() {
            pmp::load(&pmp::empty());
            s.loaded[h] = core::ptr::null();
        }
    } else if img != s.loaded[h] {
        // SAFETY: img points into the static task table.
        pmp::load(unsafe { &*img });
        s.loaded[h] = img;
    }
    // kernel-lock recursion depth travels with the task (smp.rs); a no-op on one hart
    let nd = s.tasks[next].kdepth;
    smp::swap_depth(&mut s.tasks[prev].kdepth, nd);
    let save: *mut usize = &mut s.tasks[prev].ksp;
    let nsp = s.tasks[next].ksp;
    // SAFETY: nsp was produced by make_kstack or a previous cpu_switch of that task.
    unsafe { cpu_switch(save, nsp) };
    finish_switch();
}

fn name_of(t: &Task) -> &str {
    let n = t.name.iter().position(|&c| c == 0).unwrap_or(8);
    core::str::from_utf8(&t.name[..n]).unwrap_or("?")
}
pub fn task_name(t: &Task) -> &str {
    name_of(t)
}

/// Timer tick (from the trap handler, MIE masked).
pub fn tick() {
    // SAFETY: trap context, MIE masked.
    let s = unsafe { sched() };
    let h = csr::hart();
    s.next_tick[h] += TICK_PERIOD;
    let now = chip::timer_now();
    if s.next_tick[h] <= now {
        s.next_tick[h] = now + TICK_PERIOD; // we were late (QEMU pause / long critical section): do not burst
    }
    chip::timer_arm(s.next_tick[h]);
    chip::timer_ack();
    if h != 0 {
        // secondary hart: only preemption; time, timeouts, rng and console polling belong to hart 0's tick
        check_kill(s);
        if s.cur() >= NUM_HARTS {
            s.preempts += 1;
        }
        schedule();
        return;
    }
    s.ticks += 1;
    sec::rng::mix();
    crate::vfs::poll_console();
    let t = s.ticks;
    for (i, task) in s.tasks.iter_mut().enumerate() {
        if task.state == State::Blocked && task.deadline != 0 && t >= task.deadline {
            task.deadline = 0;
            task.timed_out = true;
            task.state = State::Ready;
            s.ready |= 1 << i;
        }
    }
    smp::kick_idle(s.curs);
    let c = s.cur();
    s.tasks[c].ticks = s.tasks[c].ticks.wrapping_add(1);
    if c >= NUM_HARTS {
        s.preempts += 1;
    }
    check_kill(s);
    schedule();
}

/// Software interrupt from another hart (trap context, kernel lock held): a task became ready, or the current one must die.
pub fn ipi() {
    // SAFETY: trap context, kernel lock held.
    let s = unsafe { sched() };
    check_kill(s);
    schedule();
}

/// The running task was killed by another hart while it was in user mode: it dies now.
fn check_kill(s: &mut Sched) {
    let c = s.cur();
    if c >= NUM_HARTS {
        if let Some(code) = s.tasks[c].kill_pending.take() {
            exit_current(code);
        }
    }
}

/// Voluntary yield (kernel threads and syscalls).
pub fn yield_now() {
    let g = csr::irq_save();
    schedule();
    csr::irq_restore(g);
}

pub fn exit_current(code: i32) -> ! {
    csr::irq_save();
    // SAFETY: MIE masked.
    let s = unsafe { sched() };
    let me = s.cur();
    let (mypid, myuid) = (s.tasks[me].pid, s.tasks[me].cred.uid);
    for fd in 0..NFD {
        crate::vfs::close_fd(&mut s.tasks[me].fds[fd]);
    }
    s.tasks[me].exit_code = code;
    s.tasks[me].state = State::Zombie;
    // children: reparent to nobody; their zombies are freed now, live ones become detached
    for i in NUM_HARTS..MAX_TASKS {
        if i != me && s.tasks[i].state != State::Free && s.tasks[i].parent == mypid && mypid != 0 {
            s.tasks[i].parent = 0;
            if s.tasks[i].state == State::Zombie {
                free_task(&mut s.tasks[i]);
            } else {
                s.tasks[i].detached = true;
            }
        }
    }
    if s.tasks[me].user {
        sec::audit(Ev::Exit, mypid, code as u32, myuid);
    }
    if mypid == 1 && s.tasks[me].user {
        println!("pomelo: init exited with status {code}");
        chip::poweroff(if code == 0 { 0 } else { 3 });
    }
    CHILD_WQ.wake_all();
    schedule();
    unreachable!("zombie resumed");
}

/// A user task took a fault: report, audit, kill (the kernel and all other tasks go on).
pub fn user_fault(f: &mut TrapFrame) -> ! {
    // SAFETY: MIE masked in trap context.
    let t = unsafe { cur() };
    let cause = f.mcause & 0x7fff_ffff;
    println!(
        "pomelo: task {} ({}) killed: {} at pc={:#x} addr={:#x}",
        t.pid,
        name_of(t),
        crate::trap::cause_name(cause),
        f.mepc,
        f.mtval
    );
    sec::audit(Ev::Fault, t.pid, cause as u32, f.mtval as u32);
    exit_current(-(KILLED_BASE + cause as i32))
}

/// Wait queue: a bitmask of waiting task slots (no allocation, no Arc).  Conditions are evaluated with interrupts masked, wakers
/// change state first and then wake, so no wake-up is lost.
pub struct WaitQueue {
    mask: UnsafeCell<u32>,
}
// SAFETY: the mask is only touched with MIE masked.
unsafe impl Sync for WaitQueue {}
const _: () = assert!(MAX_TASKS <= 32);

pub static CHILD_WQ: WaitQueue = WaitQueue::new();

impl WaitQueue {
    pub const fn new() -> Self {
        Self { mask: UnsafeCell::new(0) }
    }
    /// Sleep until `cond` gives Some; `timeout_ticks`: give up with ETIMEDOUT.  `cond` runs with interrupts masked and must not sleep.
    pub fn wait_until<T>(&self, timeout_ticks: Option<u64>, mut cond: impl FnMut() -> Option<T>) -> Result<T, Errno> {
        let g = csr::irq_save();
        // SAFETY: MIE masked from here to irq_restore.
        let deadline = timeout_ticks.map(|t| unsafe { sched().ticks } + t.max(1));
        let r = loop {
            if let Some(v) = cond() {
                break Ok(v);
            }
            // SAFETY: MIE masked; no reference lives across schedule().
            unsafe {
                let s = sched();
                if deadline.is_some_and(|d| s.ticks >= d) {
                    break Err(ETIMEDOUT);
                }
                let me = s.cur();
                *self.mask.get() |= 1 << me;
                s.tasks[me].state = State::Blocked;
                s.tasks[me].deadline = deadline.unwrap_or(0);
                s.tasks[me].timed_out = false;
            }
            schedule();
            // SAFETY: as above.
            unsafe {
                let s = sched();
                *self.mask.get() &= !(1 << s.cur());
            }
        };
        csr::irq_restore(g);
        r
    }
    pub fn wake_all(&self) {
        let g = csr::irq_save();
        // SAFETY: MIE masked.
        unsafe {
            let m = core::mem::take(&mut *self.mask.get());
            let s = sched();
            for i in 0..MAX_TASKS {
                if m & (1 << i) != 0 && s.tasks[i].state == State::Blocked {
                    s.tasks[i].state = State::Ready;
                    s.ready |= 1 << i;
                    s.tasks[i].deadline = 0;
                }
            }
            smp::kick_idle(s.curs);
        }
        csr::irq_restore(g);
    }
    pub fn wake_one(&self) {
        let g = csr::irq_save();
        // SAFETY: MIE masked.
        unsafe {
            let m = &mut *self.mask.get();
            if *m != 0 {
                let i = m.trailing_zeros() as usize;
                *m &= !(1 << i);
                let s = sched();
                if s.tasks[i].state == State::Blocked {
                    s.tasks[i].state = State::Ready;
                    s.ready |= 1 << i;
                    s.tasks[i].deadline = 0;
                    smp::kick_idle(s.curs);
                }
            }
        }
        csr::irq_restore(g);
    }
}

/// Sleep `ms` milliseconds (rounded up to ticks).
pub fn sleep_ms(ms: u32) {
    static NEVER: WaitQueue = WaitQueue::new();
    let ticks = (ms as u64 * HZ).div_ceil(1000).max(1);
    let _ = NEVER.wait_until::<()>(Some(ticks), || None);
}

/// Reap a child: Some(code) if `pid` is our zombie child (freed), None if still running; Err(ECHILD) if not ours.
pub fn try_reap(pid: u32) -> Result<Option<i32>, Errno> {
    let g = csr::irq_save();
    // SAFETY: MIE masked.
    let s = unsafe { sched() };
    let me = s.tasks[s.cur()].pid;
    let r = match (NUM_HARTS..MAX_TASKS).find(|&i| s.tasks[i].state != State::Free && s.tasks[i].pid == pid && s.tasks[i].parent == me && me != 0) {
        None => Err(ECHILD),
        Some(i) if s.tasks[i].state == State::Zombie => {
            let c = s.tasks[i].exit_code;
            free_task(&mut s.tasks[i]);
            Ok(Some(c))
        }
        Some(_) => Ok(None),
    };
    csr::irq_restore(g);
    r
}

/// Kill a task by pid (kernel-side; used by SYS_KILL after the permission check).  Does not return if it kills the caller.
pub fn kill(pid: u32, code: i32) -> Result<(), Errno> {
    let g = csr::irq_save();
    // SAFETY: MIE masked.
    let s = unsafe { sched() };
    let Some(i) = (NUM_HARTS..MAX_TASKS).find(|&i| s.tasks[i].state != State::Free && s.tasks[i].state != State::Zombie && s.tasks[i].pid == pid) else {
        csr::irq_restore(g);
        return Err(ESRCH);
    };
    if i == s.cur() {
        exit_current(code);
    }
    if s.tasks[i].state == State::Running {
        // SMP: it runs on another hart right now (in user mode: this hart holds the kernel lock, so that one is not in the kernel).
        // Ask it to die at its next kernel entry and interrupt it.
        s.tasks[i].kill_pending = Some(code);
        smp::kick_all_others();
        csr::irq_restore(g);
        return Ok(());
    }
    // Killing another task that is not running (Ready or Blocked).  Release its fds and make it a zombie; its stack is freed at reap.
    for fd in 0..NFD {
        crate::vfs::close_fd(&mut s.tasks[i].fds[fd]);
    }
    s.tasks[i].exit_code = code;
    s.tasks[i].state = State::Zombie;
    s.ready &= !(1 << i);
    s.tasks[i].deadline = 0;
    if s.tasks[i].parent == 0 {
        free_task(&mut s.tasks[i]);
    }
    CHILD_WQ.wake_all();
    csr::irq_restore(g);
    Ok(())
}

pub fn live_tasks() -> usize {
    let g = csr::irq_save();
    // SAFETY: MIE masked.
    let n = unsafe { sched().tasks.iter().skip(NUM_HARTS).filter(|t| t.state != State::Free).count() + 1 };
    csr::irq_restore(g);
    n
}
pub fn uid_tasks(uid: u32) -> usize {
    let g = csr::irq_save();
    // SAFETY: MIE masked.
    let n = unsafe { sched().tasks.iter().filter(|t| t.state != State::Free && t.user && t.cred.uid == uid).count() };
    csr::irq_restore(g);
    n
}
pub fn counters() -> (u32, u32) {
    let g = csr::irq_save();
    // SAFETY: MIE masked.
    let r = unsafe { (sched().preempts, sched().switches) };
    csr::irq_restore(g);
    r
}

/// Number of harts currently running a user task (the caller's own hart included when called from a syscall).
pub fn user_harts() -> usize {
    let g = csr::irq_save();
    // SAFETY: kernel lock held.
    let n = unsafe { sched().curs.iter().filter(|&&c| c >= NUM_HARTS).count() };
    csr::irq_restore(g);
    n
}
