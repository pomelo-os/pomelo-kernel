# x86 big kernel lock (BKL): where it is taken, what it protects, what can leave it

Read from `pomelo/src` at 2bc8cbb (x86_64 only).  Nothing here was measured; there is no KVM and no x86 test suite in this tree.
"Safe" below means: argued from the source, then exercised by a freestanding guest test under QEMU TCG (smoke only).

## 1. Where the BKL is taken (`sync::bkl`, src/sync.rs:406, ticket lock, owned by a CPU, recursive)
* `syscall/mod.rs:118` `syscall_handler`: every syscall that `fast::syscall` (fast.rs) declines.  Held from here to `trap::return_to_user` (arch/trap.rs:867), which releases it.
* `arch/trap.rs:713` `trap_handler`: every exception and interrupt (timer vec 32, IPIs, device IRQs, slow page faults) except the lock-free anonymous page fault (`fast::page_fault`, trap.rs:~707).  Unlocked at trap.rs:819 for kernel-mode traps.
* `arch/trap.rs:655` compat `syscall` (always SIGILL).
* `task/mod.rs:1040,1077,1094,1117`: the idle loop holds the BKL except while halted / prefetching / polling the NIC; the scheduler (`schedule`, task/mod.rs:1223) runs with it held, so a context switch hands the lock from thread to thread on the same CPU (the owner is the CPU, not the thread).  `task/mod.rs:1989` `run_init`.  `virt/vm.rs:856` drops it around guest entry.
* `syscall/fast.rs:107,264,275`: the fast path falls back to it to leave via `return_to_user` when a signal is pending (`signal::fast_return_ok` false), and to drop the last reference of a file / send inotify.

## 2. What each class holds it for
* Every non-fast syscall: whole call, including path walks, file system backends (ext4/ntfs/... may wait for a disk under it; `Deadline` waits count as watchdog progress), page-fault repair, sleeping calls (they sleep with the lock handed on by `schedule`).  So open/stat/mmap/munmap/mprotect/brk/clone/fork/execve/exit/wait4/pipe/dup/fcntl/ioctl/poll/epoll/select/socket calls all serialise.
* All timer ticks and device IRQs (scheduler tick, `pic::tick`, net poll, drivers): also serialise against syscalls.
* The `bklprof` feature (src/bklprof.rs, /proc/pomelo_bklprof) and `diag=1` (/proc/pomelo_syscalls, `bkl hold by entry`) attribute hold time per entry (sys:N / vec:N); docs/BKL-PROFILE.md is not in this tree.

## 3. Already lock-free (src/syscall/fast.rs, `bkl_free`)
read 0, write 1, close 3, fstat 5, lseek 8, pread 17, pwrite 18, sched_yield 24 (idle queue only), getpid 39, gettimeofday 96, getuid/gid/euid/egid 102/104/107/108, getppid 110, getpgrp 111, gettid 186, time 201, futex 202 (private WAKE only), clock_gettime 228; only for Linux personality, no seccomp filter, no `strace` mode, `nofast` not set.  Fd calls only for pipe/null/zero and memory-only files (tmpfs/ramfs/memfd).  Each handler returns `None` with no side effect to fall back.
Added by this work (section 6): uname 63, clock_getres 229, getrlimit 97, getresuid 118, getresgid 120, getpgid(0) 121, getsid 124, set_tid_address 218, umask 95, set_robust_list 273.  `fastoff=MASK` bits 20..29 of `LIST` switch them off individually.  Section 6b adds getcpu 309, getrandom 318, sysinfo 99, getgroups 115, times 100, getrusage 98 (bits 30..35).

## 4. What the BKL implicitly protects (not locked by any data lock)
Established by reading; a call is only a candidate when it touches none of these.
* Wake/sleep protocol: a thread checks a condition and registers on a wait queue under the BKL; lock-free wakers bump `WAKE_GEN` (task/mod.rs:565) to avoid lost wakeups.  Any new lock-free *sleeper* (poll, epoll_wait, futex wait) would have to join this protocol.
* Process table changes: fork/clone/exit/wait4/setpgid/setsid mutate `TABLE`, `children`, `ppid/pgid/sid` as a group; readers of single fields use atomics, readers of relations (kill, wait, getpgid(pid)) rely on the BKL.
* VFS: path walk, mount table, procfs/sysfs generators, backends, dentry-like caches, inotify watches, `Process.cwd/root` consistency (cwd and root are separate Spinlocks, set non-atomically).
* Address space *structure changes* take `Process.mm` as a write lock, but VMA-spanning decisions (mmap placement, RLIMIT_AS checks `vm_limit_ok`, mlock accounting) are check-then-act under the BKL.
* Signal state changes (sigaction, sigprocmask, delivery in `return_to_user`) and exec/exit teardown.
* Net stack, devhost, USB, block layer: entirely BKL-serialised.
Hooks that run before dispatch: seccomp (`seccomp::check` after the BKL is taken; fast.rs refuses when `has_seccomp`), `STRACE` (fast.rs refuses), personality dispatch for NT/Darwin (fast.rs refuses non-Linux).  There is no ptrace syscall and no audit hook in this tree (`grep ptrace` finds only comments; the AUDIT_ constants in seccomp.rs are `seccomp_data.arch`), so fast.rs bypasses nothing there.  `note_wake_base()` and `restartable()` only matter for calls that can sleep or return EINTR; none of the new calls can.  `fast::finish` re-checks pending signals before returning to user.

## 5. Ranking of further candidates (most to least valuable/safe)
Safe-now (implemented): see section 6.
1. `getcwd` 79: DONE (section 6c).
2. `getgroups` 115, `sysinfo` 99, `times` 100 / `getrusage` 98: DONE (section 6b).
3. (merged into 2)
4. `getcpu` 309 (without node pointer), `getrandom` 318 (<= 256 bytes): DONE (section 6b).
5. `stat/lstat/newfstatat/statx/access/readlink` 4/6/262/332/21/269/439/89/267: UNSAFE to move.  Path copy uses faulting `uread` (exclusive `mm.lock()`), `fs::stat_path` crosses the mount table, procfs/sysfs generators and disk backends that may sleep or do I/O and assume the BKL.  A ramfs-only variant (`ramfs::lookup` on tmpfs paths) would be the only plausible subset; needs a per-mount "memory only" test and a non-faulting `copy_in_present` path read; not attempted.  fstat on non-ram files: also left (backend `stat`).
6. `epoll_wait/poll/ppoll/select` 232/281/7/271/23/270: UNSAFE.  They register on wait queues and sleep; correctness rests on the BKL + `WAKE_GEN` protocol.  A non-blocking (timeout 0) epoll_wait that only scans a ready list might be done later; the ready-list locking was not audited.
7. `open/openat/mmap/munmap/mprotect/brk/mremap/clone/fork/execve/exit/wait4/kill/sigaction/sigprocmask/setuid family/setpgid/pipe/dup*/fcntl/ioctl/sockets`: UNSAFE (see section 4); the gains need real work (per-mount VFS locks, VMA locking, process-table locking), not a fast.rs entry.
8. `sigaltstack` 131 (pure no-op write), `clock_nanosleep`, `nanosleep`, `sched_getaffinity` (find_thread table lock), `prlimit64` with pid != 0 or set: not done (sleep / table lock / RLIMIT_NOFILE side effect).
9. The run queue is one global `RUNQ` spinlock (task/mod.rs:630) plus BKL-held scheduling; per-CPU queues are a separate, larger change.
Expected effect of the BKL on the other side: ticks and IRQs still take the BKL, so a lock-free syscall can still wait for a CPU that is in an interrupt.

## 6. What was implemented, and why each is safe
All in `fast::run` (src/syscall/fast.rs); each returns `None` before any side effect for every error / unusual case so the old code produces the errno.
| nr | call | reads/writes | locks | declined (-> normal path) |
|---|---|---|---|---|
| 63 | uname | const strings + hostname | `HOSTNAME` spinlock (own lock, sethostname writes under it) | destination not present/writable (EFAULT) |
| 229 | clock_getres | constant | none | clock > 11 (EINVAL), null ptr, bad ptr |
| 97 | getrlimit | `rlim`/`memlock` atomics via shared `rlimit_get` (same code as prlimit64) | none | resource >= 16 (EINVAL), bad ptr |
| 118/120 | getresuid/gid | one snapshot of `cred` | `cred` spinlock, then `mm.read()`; all 3 pointers checked present+writable first, so no partial store | any pointer not present |
| 121 | getpgid(0) | `pgid` atomic | none | pid != 0 (table lookup) |
| 124 | getsid | `sid` atomic | none | never |
| 218 | set_tid_address | `Thread.clear_child_tid` atomic store | none | never |
| 95 | umask | `Process.umask` atomic swap (it is one atomic RMW in the old code too) | none | never |
| 273 | set_robust_list | old code is `Ok(0)` | none | never |
Differences from the BKL path: values are read without excluding a concurrent setuid/sethostname/setrlimit in another thread; each result is one of the values that call could legally return (a snapshot), which is the Linux behaviour too.  `uname_bytes()` and `rlimit_get()` were factored out of `sys_uname`/`sys_prlimit64` so both paths share code.
Not added: a boot selftest (the fast path needs a user thread context; a kernel-side self-call would not exercise the real entry).  Instead a guest program was run (section 7).

## 6b. getcpu, getrandom, sysinfo, getgroups, times, getrusage (fast.rs bits 30..35: 309, 318, 99, 115, 100, 98)
Lock facts (read from source): `Spinlock` does not mask interrupts, but the syscall entry masks IF (SFMASK bit 0x200, arch/trap.rs:555), so the whole fast path runs with IF=0 and no interrupt handler can re-enter a lock this CPU holds.  Interrupt handlers and BKL-holding callers take these locks only briefly and never wait for anything (the BKL) while holding them, so a fast-path spinner always makes progress.  `TABLE` holders (task/mod.rs fork 1645, exit 1717, wait4 1833/1872, kill 1896, count 1958, oom/rlimit scan) only walk or edit the map; `signal::send`, drops and schedule happen after the guard is released.  `FRAMES` holders (mm/phys.rs) are bitmap operations only.  Lock order used: `mm` (read) > `RNG`; `cred` and `children` are leaves released before `mm`; `FRAMES` and `TABLE` are taken one at a time, with nothing else held.  The BKL is never taken, and nothing here is held while taking it.
| nr | call | locks | declined (-> normal path, before any side effect) |
|---|---|---|---|
| 309 | getcpu | none (`cpu_id()`, valid because IF=0 means no migration) | node pointer != 0 (`numa()` builds its table lazily from ACPI under a lock, with allocation), bad cpu pointer |
| 318 | getrandom | `mm` read, then `RNG` spinlock (leaf; ChaCha block) | len 0 or > 256, destination not present+writable (checked with `present` before any byte is drawn).  `flags` is ignored in both paths. |
| 99 | sysinfo | `FRAMES` (inside `phys::stats`), then `TABLE` (inside `task::count`), sequentially; atomics; then `mm` read | bad pointer.  Image built by shared `sysinfo_bytes()` |
| 115 | getgroups | `cred` (copied to a 32-entry stack array, released), then `mm` read | more than 32 groups, size too small (EINVAL), empty list with size != 0, bad pointer.  `size == 0` returns the count. |
| 100 | times | `rusage()`: atomics, per-CPU current-thread slot, `mm` read (released); `children` leaf lock; then `mm` read for the store | bad pointer (buf == 0 is fine).  Shared `times_bytes()` |
| 98 | getrusage | same as times | who not in {0, 1, -1} (EINVAL), bad pointer |
Differences from the BKL path: results are snapshots without excluding concurrent setgroups / wait4 / fork / exit in other threads, which is what each call may return on Linux too (each field is read atomically, as before: even under the BKL `rusage()` read atomics written by other CPUs' ticks, which ran under the BKL only on their own CPU).  Not done: getcwd (cwd and root are two locks set non-atomically by chdir/chroot; a lock-free reader could see a pair that never existed), and getcpu with a node pointer.

## 6c. getcwd (fast.rs bit 36, nr 79)
`visible_cwd` used to clone `cwd` and then `root` in two separate lock sections; chdir and chroot each write one of them, so a reader racing with `chdir(A); chroot(R); chdir(B)` in another thread could see (A, R), a pair that never existed (the BKL used to exclude that).  Now `visible_cwd` holds both locks (cwd, then root; no other place takes two, `current_root` takes only root) and builds the string under them, so the pair is a real snapshot.  The fast path calls it, then copies out with `copy_out_present`; a buffer that is too small (ERANGE) or a bad pointer returns `None` and the normal path reports the errno.
Test: `user-tests/x86_getcwd_ftest.c` (freestanding, `init=/gctest` in a throwaway kernel whose initramfs had it appended).  Checks "/" , ERANGE, exact size, EFAULT, cwd after chdir, a second thread flipping cwd between /gca and /gca/b while the main thread calls getcwd 300000 times (always one of the two), and the chroot view; PASSED at smp 1, 2, 4 (TCG) with the fast path on and off, no leaks.
Throughput (KVM, `-cpu host`, 4 threads x 200000 calls, ops/s, 2 boots each, same binary, `fastoff=68719476736` = off):
| smp | off | on |
|---|---|---|
| 1 | 2.38 M / 2.38 M | 3.08 M / 3.09 M |
| 4 | 0.60 M / 0.59 M | 1.17 M / 1.15 M |
Still decided by the BKL only in the sense that the old path serialises; the new path scales only as far as the two spinlocks (per process) allow.  Not tested: seccomp / non-Linux personalities (declined by the existing guards).

## 7. Verification actually done (QEMU TCG only)
* `./build-kernel.sh --package`: builds; 222 `warning` lines before and after (identical set, none introduced).
* TCG smoke boot with -smp 1, 2, 4 reaches `starting /init` and the emergency shell.
* A freestanding static test (no libc, gcc -nostdlib, 4 threads via clone; source not committed to the tree) was appended to a *copy* of the frozen initramfs, built into a throwaway kernel and run with `init=/ftest` on -smp 1/2/4: it hammers all 10 calls 3000x per thread, checks values against slow-path equivalents (prlimit64 for getrlimit, getuid family for getres*, getpgid(pid), gettid) and the EFAULT/EINVAL cases.  Result `FTEST OK` on all three.  With `diag=1`, `/proc/pomelo_syscalls` showed calls_lockfree counts (e.g. nr 97: 12000 lock-free, 48000 locked = the error cases) so the fast path was really taken.
* Not verified: any performance, KVM behaviour, the user-land test suite, seccomp/NT/Darwin personalities with the new calls (they are declined by the existing guards, by reading).
* Section 6b (KVM, `-cpu host`, threads = vCPUs, 2 s per phase, median of 3 boots, ops/s, baseline = HEAD before the change, `--features bklprof`; own workload, not committed):
  | call | smp1 | smp4 | smp8 |
  |---|---|---|---|
  | getcpu | 3.96M -> 4.99M | 1.05M -> 4.95M | 1.02M -> 4.33M |
  | getrandom 32 B | 2.52M -> 2.89M | 0.74M -> 1.26M | 0.75M -> 1.12M |
  | sysinfo | 2.73M -> 3.28M | 0.79M -> 2.18M | 0.77M -> 1.52M |
  | getgroups (0 then 8 entries) | 2.45M -> 2.37M | 0.55M -> 0.92M | 0.54M -> 1.01M |
  | times | 3.16M -> 3.94M | 0.85M -> 2.75M | 0.82M -> 2.42M |
  | getrusage | 3.48M -> 4.51M | 1.04M -> 3.01M | 1.05M -> 2.82M |
  The old existing phases (fast/stat/open/mmap/pipe/cpu) are unchanged within noise (pipe 0.91-0.96x, 3 runs, noise of this host).  getrandom/sysinfo scale less because of the `RNG` / `FRAMES`+`TABLE` locks they now contend on.  Correctness phase (getcpu range, getrandom bytes differ, sysinfo plausible, getgroups after setgroups, times monotonic and non-zero, getrusage fields, EFAULT/EINVAL cases): `CHECK OK`, `BAD=0` and "no leaks" on all 18 boots.  218 warnings before and after.  Not verified: real hardware, seccomp/NT/Darwin personalities (declined by existing guards by reading), `fastoff` bits 30..35 were not exercised individually.

## 8. Local timer tick without the big lock (`task::tick_quiet`, `tickfast=0` to switch it off)
Measured with QEMU/KVM (AMD EPYC host, `-cpu host`), kernel built with `--features bklprof`, workload `ftest` (N threads, 2 s per phase: fast getpid/gettid, stat, open/close, mmap/munmap, pipe, cpu loop, mix = half cpu threads + half stat threads).  Phase deltas of `/proc/pomelo_bklprof`; cycles are TSC (2.5 GHz).

### 8.1 What the profile says (before the change)
* Hold time is almost entirely the system calls themselves: with 4..16 threads stat (262) holds 4.2-4.3 G cycles of a 2 s phase (7.4 K cycles per call), open+close 3.9 G, mmap+munmap 4.5-4.8 G; the lock is saturated and every other syscall waits for the sum of the others (stat wait 15 G at smp 4, 35 G at smp 8, 74 G at smp 16 = about N-1 holders ahead).  Ticks are not the cause of syscall waiting.
* Vector 32 (the global tick on CPU 0, `on_tick`): 250-480 calls per phase, 55-60 M cycles hold per phase = 0.9-1.4 % of the hold time, avg 0.2 M cycles (88 us) per tick, independent of the CPU count.  An instrumented run (smp 1) split it: `tty::poll_input` 30 us, `net::poll` 45 us, `devhost/devreg::on_tick` + iommu/stall checks 83 us per tick (the THREADS scan for sleepers 0.2 us, waking 0.02 us).  These are device polls (port/MMIO accesses, VM exits under QEMU); they must keep running under the big lock, so nothing was changed there.  The 57 M-cycle `hold_max` (23 ms) is a single boot-time tick (constant in every phase of every run).
* Vector 240 (per-CPU local APIC timer, `smp::timer_irq` only counts): 100 Hz per CPU, 7 K cycles (3 us) per tick, hold 0.2-0.7 % of the total, but the tick has to queue like a syscall: its wait is 31 M (stat, smp 4), 171 M (stat, smp 8), 1.8 G (mmap, smp 8), 14.5 G (mmap, smp 16) cycles per phase, i.e. a CPU that runs user code (a pure compute thread) loses its time in the queue 100 times a second although the tick does nothing (empty run queue: `schedule` picks the thread that was already running).
* Not a tick effect, but it distorts the numbers: the profile dump printed to the console after each phase holds the lock for 0.4-0.7 s (key 1, write), so the vector-32 tick shows a 1.5-1.7 G wait in the phase after each dump.  Compare per-phase hold, not those waits.
* Idle/scheduler key 767: 35 calls per run, negligible.

### 8.2 The change
`trap_handler` (arch/trap.rs): a vector 240 interrupt taken in user mode calls `task::tick_quiet` before it takes the big lock.  If the tick would have been a no-op under the lock it is served lock-free (count, `apic::dispatch(240)` = counter + EOI, return to user mode without `bkl::lock`).  Otherwise nothing has happened and the normal path runs unchanged.  The vector 32 tick, the reschedule IPI (241), the one-shot timer vector, device IRQs, kernel-mode interrupts and every driver handler keep taking the lock exactly as before; no driver file was touched.

Conditions (all must hold, read on this CPU at the time of the tick; any failed `try_lock` means "full path"):
1. `tickfast=0` / `nofast` not given (`TICK_QUIET_OFF`).
2. `RESCHED[cpu]` false: no reschedule IPI is on its way (the full path clears it in `schedule`; a waker that saw it set sent no IPI).
3. `PM_ONLY == 0`: no system-sleep freeze, which relies on the next tick pushing every other thread off its CPU.
4. `cpufreq::poll_pending()` false (new read-only helper: governor never configured; `cpufreq::poll` returns at once then) and `ramfs::writeback_due()` false (new read-only helper: the 500-tick interval of `maybe_writeback`, which does disk I/O, has not elapsed; one tick per 5 s per CPU thus still takes the full path).
5. The running thread (`cur`) is Runnable, allowed on this CPU, and `RUNQ` and `DEAD` are empty.  `schedule` would then re-queue the thread, pop it again and take its `Arc::ptr_eq` branch, whose effects we repeat: `advance_min_vr` (the scheduler clock; factored out of `pop_runnable` and shared; skipping it made new threads start ahead of old ones: a first version without it starved the main thread of ftest for 0.68 s), `sched::cpu_enter`, `nivcsw += 1` (kept so that `ru_nivcsw` is unchanged).  `account_slice` was already done by `account_user_tick`, which runs before.
6. `signal::fast_return_ok` (the check the lock-free system calls use before returning without the lock): no pending/unblocked signal, not stopped, no exit order, no saved mask, sane frame.  A signal posted later is picked up at the next entry like before (the old path also checked only once, under the lock).

### 8.3 Locks and order
`tick_quiet` runs with interrupts off and without the big lock.  It takes only leaf spinlocks, never nested, never while waiting for the big lock: `cur[cpu]` (try), `RUNQ` (try), `DEAD` (try), `Thread::state` (try), `Thread::mask` (inside `fast_return_ok`).  The old path took the same locks inside `schedule` from the same interrupt context, so no new interrupt-time lock use appears.  Order (documented rule): big lock > spinlocks; this path takes no big lock, so it cannot invert.  Data it reads without the big lock (atomics: `RESCHED`, `PM_ONLY`, `vr`, `nice`, `policy`, `on_since`, `MIN_VR`, `CpuStat`) are the ones `account_user_tick` and the lock-free futex/sched_yield paths already use without it.  Wake-up race: a thread made runnable after the `RUNQ` test finds `RESCHED[cpu]` false and sends vector 241, which always takes the big lock; the worst case is the same as in the old path (the tick that ran just before the wake).

### 8.4 Measurements (medians of 3 runs, same binary, `tickfast=0` vs default; ops/s; wait = sum of all CPUs' wait cycles per phase from the profiler)
| smp | phase | ops/s off | ops/s on | vec-240 tick wait off -> on (M cycles) |
|---|---|---|---|---|
| 4 | stat | 277548 | 281121 | 31.3 -> 0.4 |
| 4 | open | 235035 | 235104 | 20.1 -> 0.0 |
| 4 | mmap | 24881 | 25013 | 153.3 -> 0.4 |
| 4 | pipe | 783563 | 771421 | 1.9 -> 0.2 |
| 4 | cpu | 120121 | 119947 | 2.0 -> 0.5 |
| 4 | mix (cpu threads / stat threads) | 59269 / 292993 | 60098 / 297421 | 10.8 -> 0.4 |
| 8 | stat | 272155 | 275068 | 171.2 -> 0.6 |
| 8 | open | 226528 | 227453 | 109.4 -> 1.1 |
| 8 | mmap | 12068 | 12110 | 1838.3 -> 9.9 |
| 8 | pipe | 714175 | 716869 | 5.0 -> 0.7 |
| 8 | cpu | 240814 | 241745 | 5.2 -> 0.8 |
| 8 | mix (cpu threads / stat threads) | 119452 / 260520 | 120255 / 262573 | 84.9 -> 0.5 |
At smp 1 there is no local timer (only vector 32): identical (stat 1037653 / 1039714, cpu 30217 / 30226).  The big lock hold of vector 240 drops from 8-24 M to under 1 M cycles per phase (about 1000-2800 acquisitions per phase removed).  Honest summary: the throughput gain is within run-to-run noise (+0.3 % to +1.4 %; pipe at smp 4 -1.6 %, same noise); the real effect is that a CPU in user mode is no longer stalled by the queue for each tick (up to 2.4 M cycles = 1 ms per tick at smp 16 under mmap load).  A bigger win for ticks would need the device polls in `on_tick` off the big lock, which is driver work and was not attempted.
Checks (smp 1, 4, 8, on and off): all ftest phases complete, `no leaks`, `uptime N ticks (100 Hz)` (about 2300-2390 ticks for the whole run, same with the switch off), `nanosleep(5ms)` x100 with N-1 spinning threads: avg 5.02-5.2 ms, max 5.0-6.0 ms (same as off), 10 ms `ITIMER_REAL` delivered to a spinning thread: 50 SIGALRM in 0.50 s (same as off), boot reaches `starting /init` at -smp 4.  Not verified: real hardware (APIC timer behaviour, cpufreq/ACPI platforms, NUMA), other personalities, more than 16 CPUs, long soak.

## 9. Is the global `RUNQ` lock worth splitting into per-CPU queues?  Measured: no (no code change)
Question: does the `RUNQ` spinlock (task/mod.rs, taken by `runq_push`, `pop_runnable`, `runq_has_for`, `runq_is_empty`) cost anything on the wake path, e.g. for lock-free wakers (futex WAKE, `WaitQueue::wake_all`) racing with schedulers?

Method.  Temporary instrumentation (not committed): every `RUNQ.lock()` call site wrapped to count calls, calls whose lock acquisition took more than 400 TSC cycles ("contended"), the cycles spent waiting in those, and the cycles the lock was held; printed at shutdown.  Workload: a static guest program (not committed) with five 2 s phases that generate cross-CPU wake-ups: mutex/condvar ping-pong between thread pairs, raw futex wait/wake pairs, pipe ping-pong between two threads, a futex token ring over N threads (every thread blocks, one wakes the next), pthread barrier rounds.  QEMU/KVM, TSC 2.5 GHz, `-smp N` with N threads (2 at smp 1, 8 ring threads minimum), 3 runs each, kernel `--features bklprof`.  Every phase completed, "no leaks", boot reached `starting /init`, shutdown `uptime N ticks (100 Hz)`.

Totals over the 10 s run (sum over the four call sites; range of 3 runs):

| smp | RUNQ calls | contended | wait cycles | hold cycles | wait / (10 s x 2.5 GHz x N) |
|----:|-----------:|----------:|------------:|------------:|-----------------------------:|
| 1 | 15.9-16.1 M | 180-223 | 1.7-2.2 M | 1.91 G | 0.01 % |
| 4 | 1.25-1.34 M | 60-88 k | 45-71 M | 0.67-0.70 G | 0.05-0.07 % |
| 8 | 0.86-0.97 M | 37-45 k | 33-39 M | 0.45-0.50 G | 0.02 % |
| 16 | 1.45-1.48 M | 123-125 k | 128-132 M | 0.80 G | 0.03 % |

Per wake-up operation the RUNQ wait is about 20-100 cycles against 4000+ cycles per operation (ops/s per phase were 0.25-0.9 M/s); the longest single hold was about 66 k cycles (26 us), at smp 1.  So even with 16 CPUs the lock is contended on ~9 % of acquisitions but the total wait is three hundredths of a percent of CPU time.  The `pop_runnable` O(n) scan matters little because the queue is short in these workloads.

What does show up is that throughput does not scale: ops/s per phase at smp 16 is the same or lower than at smp 1 (condvar 600 k/s vs 730 k/s, pipe 404 k/s vs 720 k/s, barrier 375 k/s vs 840 k/s), i.e. the cost is cross-CPU wake-up itself (reschedule IPIs = VM exits under KVM, idle CPUs entering/leaving halt, the BKL that `schedule()` and the idle loop take), not the run-queue lock.  This was not decomposed further here.

Conclusion: per-CPU run queues would not pay off now, and they would have to re-implement the weighted-fair `vr` / `MIN_VR` / `cpu_start_vr` ordering and affinity / `pm_may_run` selection across queues.  No scheduler code was changed and no kernel command-line switch was added.  Unverified: real hardware (QEMU/KVM guest only; a real machine has cheaper IPIs and a different cache-line transfer cost), workloads with very long run queues.

## 10. Why paired sleep/wake workloads do not scale to 16 CPUs, and a lock-free `FUTEX_WAIT` check that did not help (no code change)
Question: after section 9 ruled out the `RUNQ` lock, where does the time go when many independent thread pairs block and wake each other (condvar, futex, pipe) on 16 CPUs?

Method.  Same QEMU/KVM host (`-cpu host`, TSC 2.5 GHz), same guest program as section 9 (`wk`: condvar, futex, pipe, ring, barrier; 2 s per phase; N threads at `-smp N`), kernel `--features bklprof`; `/proc/pomelo_bklprof` read before and after every phase (kept in memory, printed at the end so the console write does not hold the lock during a phase).  For comparison the same binary ran as init of a stock Ubuntu 6.8.0-155 guest kernel on the same host.  Throughput numbers are medians of 3 runs; the BKL tables are single runs.

### 10.1 Pomelo against Linux (k ops/s, median of 3)
| phase | smp | Linux | Pomelo | Pomelo / Linux |
|---|---|---|---|---|
| ring (serial token) | 4 | 105 | 256 | 2.4 |
| ring | 16 | 107 | 255 | 2.4 |
| barrier | 4 / 16 | 121 / 150 | 506 / 451 | 4.2 / 3.0 |
| condvar (pairs) | 4 / 16 | 219 / 929 | 684 / 713 | 3.1 / 0.77 |
| futex (pairs) | 4 / 16 | 223 / 993 | 729 / 806 | 3.3 / 0.81 |
| pipe (pairs) | 4 / 16 | 205 / 866 | 463 / 471 | 2.3 / 0.54 |
At smp 1 Pomelo is 2.9-3.9 times faster than Linux in every phase.  One cross-CPU hand-off (ring) costs about 3.9 us on Pomelo and 9.5 us on Linux, so the wake-up latency itself is not the problem.  The problem is the pair phases: Linux goes from smp 4 to smp 16 by about 4x (condvar 219 k -> 929 k), Pomelo stays flat (684 k -> 713 k).  The Linux guest is a stock distribution kernel with its mitigations, so the factor in Pomelo's favour at low CPU counts is not a pure design advantage.

### 10.2 What the big lock does at smp 16 (one run per phase)
| phase | BKL acquisitions | hold, % of wall time | CPUs waiting (sum of wait / wall) | main key | avg hold / avg wait (cycles) |
|---|---|---|---|---|---|
| condvar | 1.43 M | 54 | 14.3 | futex | 1819 / 50502 |
| futex | 1.58 M | 57 | 14.6 | futex | 1746 / 46693 |
| pipe | 0.94 M | 74 | 14.1 | read | 3859 / 75963 |
| ring | 0.75 M | 74 | 13.6 | futex + idle/sched | 6868 / 91911 |
| barrier | 1.68 M | 60 | 14.7 | futex | 1745 / 43924 |
Every operation costs one acquisition: `FUTEX_WAKE` and the pipe `write` are already lock-free, the sleeping side (`FUTEX_WAIT`, a `read` that blocks) takes the lock.  At smp 4 the hold share is the same (56-77 %) but only 2.2-2.9 CPUs wait, with 8.8 k-15 k cycles per wait.  The hold is only 54-74 % of the wall time while 14 CPUs wait, so the hand-over of the lock between CPUs costs time as well; that part was not separated.

Where a sleeping `FUTEX_WAIT` spends its hold (temporary instrumentation, averages over the whole run, cycles):
| stage | smp 1 | smp 16 |
|---|---|---|
| key, user-word read, queueing (`futex::wait` up to `block`) | 326 | 1783 |
| `block` -> `schedule` | 29 | 39 |
| `schedule`: run-queue operations | 279 | 1467 |
| `switch_in` (CR3, MSRs, xsave) | 778 | 1807 |
| total | 1412 | 5096 |
The same code is 3.6 times slower at smp 16; cache lines moving between CPUs and allocator/run-queue contention are the likely cause, not measured separately.

### 10.3 A lock-free `FUTEX_WAIT` check: tried, measured, dropped
Of 5.21 M `FUTEX_WAIT` calls under the lock in one run, 4.69 M (90 %) returned `EAGAIN` and 0.52 M slept; `FUTEX_WAKE` never took the lock.  It looked like waste, so a fast path was written (private futex, no timeout, aligned, page present: read the word under the shared `mm` lock and return `EAGAIN` without the big lock when it differs).  Result: the fast path answered `EAGAIN` 4243 times and found the word still equal 4.89 M times; the locked path then returned `EAGAIN` 4.38 M times.  The word changes while the thread waits (about 20 us) for the lock: the `EAGAIN` is a consequence of the queue, not an independent cost.  A/B throughput (plain build, 3 runs, k ops/s, smp 16): condvar 648 -> 628, futex 744 -> 674, pipe 473 -> 467, ring 255 -> 245, barrier 444 -> 430; at smp 4 within +-7 %.  No gain, so nothing was committed.

### 10.4 Conclusion
The limit is that a thread that goes to sleep takes the big lock to queue itself and to switch out (`futex::wait`, `block`, `schedule`, `switch_in`, idle loop).  Scaling past about 4 CPUs for blocking wake-up pairs needs that path to run without the big lock, which means the scheduler entry points and the idle loop can no longer assume it is held.  Not done; not measured on real hardware; one run per BKL table.

## 11. `lfsleep=1`: private `FUTEX_WAIT` that queues and sleeps without the big lock (experimental, off by default)
Section 10 found that the sleeping side of a wake-up pair takes the big lock to queue itself and to switch out.  This section describes a prototype that removes the lock from that path for one system call, and what it measured.  It is **off by default**; with `lfsleep=1` on the kernel command line it is on.  With it off, throughput is unchanged (smp 16, k ops/s, 3 runs, plain build, before/after the patch: condvar 648/665, futex 744/735, pipe 473/474, ring 255/252, barrier 444/440).

### 11.1 The change
* `syscall/fast.rs` (202): `FUTEX_WAIT` / `FUTEX_WAIT_BITSET` with `FUTEX_PRIVATE_FLAG`, no timeout, aligned address calls `futex::wait_lf`.  `None` means nothing happened and the normal path runs (page not present, signal pending); the check and the queueing happen under one bucket lock, so no wake-up can fall between them; an unequal word returns `EAGAIN`.  A signal that interrupts the sleep leaves the queue and returns `None`, so the normal path reports `EINTR` / restarts exactly as before.
* `futex::wait_lf`: under the bucket spinlock (the one the lock-free `wake_private` takes) read the word with `copy_in_present` under the shared `mm` lock, compare, queue the thread, mark it `lf_sleep`; then `block(None)` until `futex_woken`.
* `schedule()` and the idle loop no longer assume that the big lock is held (only with `lfsleep`): a thread that sleeps lock-free (`Thread::lf_sleep`) can be switched in without the lock, any other thread needs it first (`need_bkl()` before the switch), and the idle loop takes the lock only for the work that needs it (USB, boot log, prefetch, the writeback of CPU 0 when due, a busy NIC) and no longer takes it after every halt.  `bkl_leave_user` already releases the lock only if the CPU holds it, so a lock-free sleeper that is woken by a CPU that holds the lock returns to user mode correctly.
* `wake()` also leaves `wake_token` for a thread in `lf_sleep` when the waker holds the big lock (before, only a lock-free waker did): a locked waker used to be excluded from the window between "queued" and "blocked" because the sleeper held the lock.

### 11.2 A race that the lock used to hide
First version: double fault in `context_switch` with `rsp = 0`.  A woken thread was queued before the CPU that was switching it out had saved its registers, and an idle CPU (now without the lock) popped it.  Under the big lock nobody could pop it before the switch-out finished.  Fix: with `lfsleep`, `block()` and `schedule()` set `Thread::ctx_rsp` to the marker `CTX_UNSAVED` before the thread can be queued (the assembly stores the real value when it saves), `pop_runnable` and `runq_has_for` skip such threads, except the thread that `schedule` on this CPU is switching away from (it may be picked again at once, nothing to save).  A thread skipped in that short window stays in the queue until a CPU looks again (the switching CPU does, right after its save).

### 11.3 Results (same binary, `lfsleep=0` against `=1`, median of 3, k ops/s)
| smp | phase | off | on | on / off | Linux (section 10) |
|---|---|---|---|---|---|
| 16 | futex (pairs) | 735 | 3695 | 5.03 | 993 |
| 16 | ring | 252 | 380 | 1.50 | 107 |
| 16 | pipe (blocking `read` not covered) | 474 | 472 | 1.00 | 866 |
| 16 | condvar | 665 | 416 | 0.63 | 929 |
| 16 | barrier | 440 | 282 | 0.64 | 150 |
| 4 | futex | 680 | 1262 | 1.85 | 223 |
| 4 | ring | 250 | 377 | 1.51 | 105 |
| 4 | condvar | 647 | 311 | 0.48 | 219 |
| 4 | barrier | 492 | 316 | 0.64 | 121 |
All 12 runs completed, `no leaks`, no panic.  With the switch on and `bklprof` (smp 16): ring 1.4 k and barrier 4.6 k big-lock acquisitions per 2 s (before 0.75 M and 1.68 M); the futex phases still show about 70 k lock acquisitions from the reschedule IPI (vector 241, 26-28 k cycles each, about 38 % of the time) that wakes an idle CPU.

### 11.4 Why condvar and barrier get slower (counters per phase, smp 16, `lfsleep` off -> on)
| phase | lock-free sleeps | IPIs sent | wake-ups served by the idle poll (no IPI) |
|---|---|---|---|
| condvar | 0 -> 667 k | 230 -> 56 k | 1.4 k -> 480 k |
| barrier | 0 -> 721 k | 227 -> 3.3 k | 7.8 k -> 716 k |
| futex | 0 -> 673 k | 227 -> 57 k | 1.9 k -> 471 k |
| ring | 0 -> 712 k | 28.6 k -> 11.9 k | 248 k -> 704 k |
With the switch off, condvar and barrier hardly ever sleep: a thread queues for the big lock, the partner changes the word meanwhile (section 10.3) and the call returns `EAGAIN`, so the threads effectively spin through system calls and that looks fast.  With it on, about one real sleep and wake-up per operation (condvar 0.87, barrier 1.3) goes through the whole sleep/wake path.  Most wake-ups are found by the idle poll, so IPIs are not the cost (barrier: 3.3 k IPIs and still slower).  The remaining cost is therefore in the wake-up path itself; suspected, not measured: `wake_key` calling `runq_push` and `kick_idle` (a scan over all CPUs) once per woken thread, and the global `RUNQ` `BTreeMap`.  Against Linux at smp 16 the switch on gives: barrier 277 k vs 150 k, futex 2.0-3.7 M vs 993 k, condvar 385-416 k vs 929 k (still 2.2-2.4 times slower).

### 11.5 What was not done or checked
* Only `wk` was run (futex, condvar, ring, barrier, pipe); signals during the sleep, `fork`/`exec`/`clone` while others sleep, several processes, shared futexes (not lock-free), real hardware, `PM` freeze, NUMA and more than 16 CPUs were not tested.  The lock-state rule (a thread that slept lock-free may resume with or without the lock) is new and has had little testing, which is why it stays off.
* The blocking pipe `read` and other sleeping calls still take the lock; the `read` path is where pipe pairs lose against Linux (0.54).
* Correction to sections 9 and 10: the kernel passes only the program name after `init=` to the program, so `wk` never received its thread count; it used `get_nprocs()` (the number of CPUs, at least 2).  That is what the tables describe (2 threads at smp 1, N threads at smp N); the arguments written in the notes were ignored.  This section reads `wkmask=N` from `/proc/cmdline` to run single phases (test program only, not committed).

### 11.6 With `lfsleep=1` the next limit is the global `RUNQ` lock (measured), and two cheap fixes that did not help
Temporary instrumentation (not committed), smp 16, `lfsleep=1`, one phase per run (`wkmask`), cycles are TSC; a window is 2 s = 5 G cycles on each of 16 CPUs = 80 G CPU cycles.

| phase | ops/s | `wake()` avg | `pop_runnable` avg | wake -> switched in, avg | `RUNQ` wait, push + pop (total) |
|---|---|---|---|---|---|
| ring | 335 k | 1.1 k | 0.55 k | 2.9 k | 0.19 G |
| barrier | 275 k | 3.9 k | 2.3 k | 10.9 k | 5.5 G |
| condvar | 450 k | 30.1 k | 24.3 k | 42.3 k | 54.3 G (68 % of all CPU time) |
In condvar 98 % of the `RUNQ` acquisitions were contended (push 652 k, average wait 28.8 k cycles, hold 1.4 k; pop 1362 k, wait 26.1 k, hold 1.5 k), while the lock was busy only about 40 % of the time: the cost is the hand-over, not the work under the lock.  `kick_idle` is a small part of `wake()` (condvar 3.5 k of 30 k cycles), the scheduler-clock update `advance_min_vr` about 0.3 k, the kernel heap lock 0.2 % of CPU time (alloc/dealloc 0.7 M each, wait about 150 and 100 cycles).  Roughly half of all `pop_runnable` calls find nothing (idle CPUs asking).  `Spinlock` is a plain test-and-test-and-set lock without queueing, and the queue is a `BTreeMap` whose nodes move between CPUs' caches.

Tried and dropped (smp 16 / smp 4, `lfsleep=1`, median of 3, k ops/s, before -> after): (a) an atomic length of `RUNQ` so that an empty queue is answered without the lock, plus `advance_min_vr` moved out of the lock; (b) `kick_idle` trying the CPU the woken thread ran on last first (instead of always starting at CPU 0).  Together: futex 3300 -> 2426 / 1342 -> 816, condvar 417 -> 371 / 310 -> 343, ring 385 -> 358 / 382 -> 363, barrier 281 -> 309 / 317 -> 299.  No gain, a loss in the futex phase, so neither was committed; with `lfsleep=0` the numbers are unchanged (condvar 648, futex 755, pipe 474, ring 239, barrier 438).

Conclusion: to make the sleeping path scale, the wake-up of a thread onto an idle CPU must not go through one shared queue lock (per-CPU run queues, or a per-CPU hand-off slot that an idle CPU checks before the shared queue).  That is a scheduler change (weighted-fair ordering, affinity, `pm_may_run`, preemption of busy CPUs, races between a CPU that stops being idle and a waker that already chose it) and is not started.  Section 9's conclusion (not worth splitting) was measured while the big lock serialised everything; with `lfsleep=1` it no longer holds.

### 11.7 Per-CPU hand-off slot for wake-ups (`lfsleep=1`): condvar and barrier recover
Change (task/mod.rs, only with `lfsleep=1`): `wake()` first tries `mailbox_wake`: pick an idle CPU allowed by the thread's affinity (the one it ran on last first), put the thread into that CPU's slot (`MAILBOX[c]`, a one-element slot with its own spinlock, `MB_FULL[c]` as the lock-free test), then set `KICKED[c]` (IPI only if the CPU halts, a spinning idle CPU sees the flag), then look at `IDLE[c]` again: if the CPU left its idle loop in the meantime the thread is taken back out of the slot and takes the old path (`RUNQ` and `kick_idle`), so it cannot wait for the next tick on a busy CPU.  `pop_runnable` looks at the CPU's own slot first; `runq_has_for` (the idle CPU's last check before halting) and `tick_quiet` count the slot.  A taken thread whose registers are not saved yet (11.2) is waited for, unless this CPU holds the big lock (the saving CPU may be waiting for it): then it goes to `RUNQ`.  Lock order: thread `state` > slot > nothing else (the slot lock is dropped before `RUNQ` is taken).

Result (same kernel build, `lfsleep` 1 before / 1 now / 0, smp 16, median of 3 runs, k ops/s; Linux from section 10):
| phase | on, before | on, now | off | Linux |
|---|---|---|---|---|
| condvar | 422 | 624 | 634 | 929 |
| futex | 3581 | 3687 | 746 | 993 |
| pipe | 477 | 467 | 476 | 866 |
| ring | 386 | 379 | 253 | 107 |
| barrier | 285 | 406 | 433 | 150 |
smp 4: condvar 341 -> 529 (off 629), futex 1361 -> 1367, ring 372 -> 351, barrier 322 -> 425 (off 480).  All 27 runs completed with `no leaks` and no panic; with `lfsleep=0` the numbers did not change.  So the regression of 11.3/11.4 is mostly gone (condvar -2 % and barrier -6 % against off at smp 16) while futex stays 4.9 times and ring 1.5 times faster than off.  Still behind Linux: condvar (624 against 929) and pipe (the blocking `read` is not lock-free yet).

### 11.8 Lock-free blocking pipe read, allocator/files findings, stress test

**Changes.** (1) `read` on an empty blocking pipe sleeps without the big lock under `lfsleep=1` (`Pipe::wait_readable_lf`,
`WaitQueue::sleep_lf_unless`: queue first, then re-check the condition, so a wake-up cannot be lost).  (2) A lock profile
showed the global heap lock was the next limit for the pipe workload: draining a pipe replaced its buffer with
`VecDeque::new()`, so every write allocated again.  The buffer is now kept up to 4 KiB (`KEEP`), and `wake_all` keeps the
waiter vector.  This also helps `lfsleep=0`.  (3) `Process.files` is an `RwSpinlock` (lookups are shared).

**Bugs found by `lfstress`** (signals, EOF/O_NONBLOCK, fork+exec with sleepers, SIGKILL of sleeping threads, requeue,
timeouts, four processes ping-ponging):
* smp 4: a lock-free sleeper resumed while its CPU still held the big lock; the normal path then nested it (depth 2),
  idle released once and halted holding it.  Fix: `lf_resumed()` after every block on a lock-free path, and idle releases
  fully under `lfsleep`.
* smp 16: `mailbox_take` spun on `ctx_saved` without servicing TLB shoot-downs, while the CPU being waited for was
  waiting for our acknowledgement.  Fix: `tlb::poll()` in that loop.
* smp 4/16 (about half of the runs): a dying thread was put on `DEAD` before its CPU switched away, and another CPU
  (no big lock any more) freed its kernel stack while it was still running on it (double fault in `KStack::drop`).
  Fix: under `lfsleep` the reaper keeps entries whose `ctx_rsp` is still `CTX_UNSAVED`.

**Result.** `lfstress` PASSED with no leaks: smp 1/4/16 with lfsleep=1 (5 runs each at 4 and 16) and lfsleep=0.

**Throughput** (k ops/s, median of 3, all runs clean; prev = commit dee1ef5):

| smp | phase | prev lf0 | now lf0 | prev lf1 | now lf1 |
|---|---|---|---|---|---|
| 16 | condvar | 631 | 637 | 609 | 597 |
| 16 | futex | 759 | 761 | 3373 | 3136 |
| 16 | pipe | 474 | 534 | 472 | 882 |
| 16 | ring | 255 | 253 | 369 | 387 |
| 16 | barrier | 434 | 433 | 407 | 398 |
| 4 | condvar | 616 | 632 | 495 | 454 |
| 4 | futex | 627 | 687 | 1484 | 1381 |
| 4 | pipe | 443 | 530 | 445 | 419 |
| 4 | ring | 225 | 234 | 356 | 380 |
| 4 | barrier | 453 | 477 | 420 | 416 |

Linux guest at smp 16: pipe 866, condvar 929.  `lfsleep=1` pipe at 16 CPUs now matches Linux; at smp 4 it is still below
`lfsleep=0` pipe (419 vs 530), and condvar/barrier at smp 4 lose to `lfsleep=0`, so it stays off by default.  Remaining
limits: global `RUNQ` when no CPU is idle, the heap lock for allocation-heavy paths, real hardware untested.

### 11.9 Sharded run queue (`lfsleep=1`)

The global `RUNQ` lock was the limit once the big lock was out of the sleep path (§11.6).  The queue is now one
`BTreeMap` per CPU ("shard", chosen by the CPU the thread ran on last; per-shard sequence number, entry count and smallest
virtual runtime as atomics).  A pick takes from its own shard first, then from the others, so no CPU idles while another
has work.  The scheduler clock still advances to the smallest virtual runtime over all shards.  Without `lfsleep=1`
everything lives in shard 0: same order, same behaviour as before.  Cost: with `lfsleep=1` the order is "own shard first",
not strictly global virtual-runtime order (like per-CPU queues elsewhere).

**Result** (smp 16, k ops/s, median of 3, all clean; before = §11.8):

| phase | lf1 before | lf1 now | lf0 now (was) | Linux guest |
|---|---|---|---|---|
| condvar | 597 | 1481 | 647 (637) | 929 |
| futex | 3136 | 6743 | 798 (761) | 993 |
| pipe | 882 | 972 | 538 (534) | 866 |
| ring | 387 | 386 | 243 (253) | 107 |
| barrier | 398 | 413 | 441 (433) | 150 |

smp 4, lf1 now: condvar 603, futex 1160, pipe 429, ring 368, barrier 441 (lf0: 671, 704, 544, 239, 489): at 4 CPUs
`lfsleep=1` still loses on condvar, pipe and barrier, so it stays off by default.  `lfstress` PASSED with no leaks:
smp 1, 4 and 16 with lfsleep=1 (4 runs each) and smp 4, 16 with lfsleep=0.

**Real hardware** (not done: only QEMU/KVM available here).  To check on a machine: boot with `lfsleep=1 init=/lfstress`
(must print `lfstress PASSED`, then `no leaks`), repeat several times, then compare `init=/wk` with `lfsleep=0` and `=1`
(`wkmask=N` limits the CPUs used).  Only if it passes many times and wins at the real CPU count should the default change.

**Where `lfsleep=1` wins** (after §11.9; k ops/s, median of 5, `lf1/lf0` ratio, > 1 = `lfsleep=1` faster):

| smp | condvar | futex | pipe | ring | barrier |
|---|---|---|---|---|---|
| 2 | 0.69 | 0.29 | 1.23 | 1.31 | 0.61 |
| 4 | 0.92 | 2.00 | 0.80 | 1.50 | 0.89 |
| 8 | 1.49 | 3.98 | 1.44 | 1.40 | 0.84 |
| 16 | 2.29 | 8.45 | 1.81 | 1.59 | 0.94 |

(smp 16: median of 3.)  Break-even is around 4 to 8 CPUs; below that it loses on condvar, futex and barrier, and barrier
loses at every size.  A default of "on from 8 CPUs up" would fit these numbers, but only after the real-hardware check.
Why futex at 2 CPUs is slower with `lfsleep=1`: explained in §11.11 (the two settings do different work).

### 11.10 Default: `lfsleep` on from 8 CPUs

With no `lfsleep=` on the command line the switch is now on when 8 or more CPUs are online at boot and off below that;
`lfsleep=1` / `lfsleep=0` still force it.  The run queue shards cover every CPU the machine has (`present`, not
`online`, which drops to 1 while the other CPUs restart after a system sleep).  Suspend/resume with `lfsleep` on: §11.12.
Not tested: real hardware (see §11.9).

Default boot (no argument), k ops/s, median of 3, all clean:

| smp | condvar | futex | pipe | ring | barrier |
|---|---|---|---|---|---|
| 16 | 1722 | 7475 | 966 | 365 | 408 |
| 8 | 1044 | 4311 | 748 | 356 | 390 |
| 4 | 670 | 715 | 520 | 245 | 509 |
| 2 | 929 | 4465 | 295 | 292 | 691 |

`lfstress` with the default: PASSED, no leaks, smp 4, 8 and 16 (3 runs each).

### 11.11 Why futex at 2 CPUs is "slower" with `lfsleep=1`: `lfsleep=0` hardly sleeps there

smp 2, KVM, `wk` with a context-switch count per phase (`ctxt` of `/proc/stat` before and after; test program only, not committed), 2 s per phase, one boot each, same kernel:

| phase | lfsleep | ops/s | context switches | switches per op |
|---|---|---|---|---|
| futex | 0 | 4.14 M | 7.9 k | 0.001 |
| futex | 1 | 0.83 M | 975 k | 0.59 |
| condvar | 0 | 0.89 M | 3.9 k | 0.002 |
| condvar | 1 | 0.47 M | 918 k | 0.97 |
| pipe | 0 | 0.27 M | 480 k | 0.89 |
| pipe | 1 | 0.35 M | 693 k | 1.00 |

With `lfsleep=0`, futex and condvar threads at 2 CPUs almost never sleep: a `FUTEX_WAIT` waits for the big lock, the partner changes the word meanwhile and the call returns `EAGAIN` (the mechanism of §11.4), so the pair spins through system calls.  With `lfsleep=1` every operation is a real sleep and wake-up, so the two settings do not do the same work and the ratio (5 to 6 times in this run, 3.4 in the earlier table; the runs differ by about 10 %) compares a spin loop with a sleep/wake cycle.  The pipe phase, where both settings really sleep (0.9 to 1.0 switches per op), shows `lfsleep=1` ahead (1.29 times).  The cost of one real sleep and wake-up with `lfsleep=1` at 2 CPUs is about 2 us of wall time per switch (975 k switches in 2 s on 2 CPUs).

It is not the idle CPU waking up: with `idle.poll=0` (halt at once) `lfsleep=1` gets worse (futex 0.43 M, condvar 0.08 M) and with 200 us (default) or 2000 us it stays at 0.77 to 0.98 M futex, so the spin window is not what limits it.  Not measured: Linux at smp 2 (whether it sleeps on this workload), and where the 2 us go inside the sleep/wake path.  That is why the default stays "off below 8 CPUs": at small CPU counts the lock-free sleep is paid for with real sleeps that the locked path avoids by accident.

### 11.12 Suspend/resume with `lfsleep=1`

Test program (not committed): 4 threads (2 pairs) ping-pong on private futexes for the whole run, so there are always lock-free sleepers; the main thread sets `/sys/class/rtc/rtc0/wakealarm` to now+3 s, writes the state to `/sys/power/state`, and after the write returns checks that the pairs make progress again (> 1000 ops in 1 s).  Two cycles per boot.  QEMU 8.2.2, KVM.

| state | smp | lfsleep | result |
|---|---|---|---|
| freeze | 1 | 0 / 1 | 2 cycles each: PASSED (0.84 M / 0.91 M ops per s after wake, same as before), no leaks |
| freeze | 4 | 0 / 1 | 2 cycles each: PASSED (0.66 M / 1.18 M ops per s after wake), no leaks, `pm_stats freeze 2` |
| mem (S3) | 1, 4 | 1 (and 0 at smp 1) | **not verified**: the guest reaches `entering S3`, QEMU reports `paused (suspended)`, but after `system_wakeup` from the monitor the guest printed nothing more, with `lfsleep=0` as well as `=1` |

So `freeze` (s2idle) with lock-free sleepers is fine; for S3 the harness did not show a resume at all, with or without `lfsleep`, so this says nothing against `lfsleep`, and nothing for it either.  Unresolved: whether S3 resume works in this QEMU setup (`-global PIIX4_PM.disable_s3=0`, wake by monitor `system_wakeup`, no RTC wake: `wake GPEs []`); the next step would be the same test with a guest that does not use `lfsleep` and no threads (plain sleep), to separate a harness limit from a kernel problem.  `lfsleep` on by default from 8 CPUs therefore has only the freeze result behind it for system sleep.

The control run was done: `lfsleep=0`, smp 1, no worker threads at all (`pmthreads=0`), S3 with the same monitor wake-up: the guest again prints nothing after `entering S3`.  So the missing resume does not depend on `lfsleep` or on sleeping threads; it is the S3 path or the QEMU wake-up in this setup (`wake GPEs []`, wake by monitor only).  Why it does not resume under QEMU: §11.13.

### 11.13 Why S3 never resumed in these runs: QEMU `-kernel` (found, not a kernel bug as far as can be seen)

Under TCG with `-d int,cpu_reset` the guest does wake (the RTC alarm, 3 s, wakes it; `system_wakeup` was not needed, and QEMU had already exited by the time the monitor script sent it, because `-no-reboot` turns the following triple fault into an exit).  After the CPU reset, `pm_resume_entry` loads CR4 from `PM_CTX` and the next instruction fetch faults (#PF at `pm_resume_entry+0xe`, then #DF, triple fault); the log shows CR4 = 0 at that point.  A temporary print in `sleep::enter` (removed again) showed the saved context was fine before the sleep: `cr0=0x80010033 cr4=0x340ea0 efer=0x1d01`.  So `PM_CTX` reads back as zero after the wake.

Explanation: QEMU resets the machine on wake from S3 and a reset rewrites every ROM blob loaded with `-kernel`, including the zero fill of the ELF's `.bss` (where `PM_CTX` lives) and the initialised `.data`; real firmware never touches RAM like that.  With `-kernel` the whole kernel state is reloaded, so no S3 result under this harness means anything, for any `lfsleep` setting.  Not proven by a run that works (that needs a boot path that is not `-kernel`: the UEFI loader `uefi/` is not in this tree, and the kernel has only the PVH entry), so S3 stays unverified.  Do not read S3 failures under `-kernel` as a bug.

## 12. `stat`/`lstat`/`newfstatat` without the big lock (fast.rs bits 37..39: 4, 6, 262; `fastoff` can switch each off)
Measured 2026-12-12, QEMU/KVM `-cpu host`, kernel `--features bklprof`, benchmark `user-tests/x86_vfs_bench.c` (N threads = CPUs, 2 s per phase, `stat("/init")` and `open("/init")`+`close`, root file system = in-memory tree).
Before (profile, smp 4): stat 620,288 calls held the lock 4.29 G cycles (about 6,900 cycles per call, 86 % of the phase); open 628,929 calls 4.21 G.  The lock was saturated: 1 CPU 1.28 M stat/s, 4 CPUs 0.23 M, 8 CPUs 0.29 M.
**What runs lock-free:** the path is read from user memory only if it lies in one mapped page (`copy_in_present`); the result is written with `copy_out_present`.  `fs::stat_path_nowait` declines (returns `None`, the normal path then runs under the big lock and gives the same answer or the errno) for: any error, a path that can lead into /proc or /sys (same pre-check as `proc_path`), `..` in the path, a chroot()ed process, FUSE (a lookup there can wait for a server), a relative path against a directory descriptor, `AT_EMPTY_PATH` and other flags.  Two walks: `ramfs::lookup_quick` (no allocation: names borrowed, credentials checked in place, declines on symbolic links) and, if it declines, `ramfs::lookup_nowait` (the general walk, symbolic links allowed).  Locks taken: the per-directory entry spinlocks, the mount-point lock, `ROOT`, the credentials lock.  None of them is held while another is waited for.
**Why the second walk exists:** the first version (only `lookup_nowait`) gave +32 % at 1 CPU but nothing at 4 (265 K/s): the walk builds a `Vec`/`String` per component and clones the credentials, and every allocation takes the one global heap spinlock (`mm/heap.rs` `HEAP`).  Removing the allocations from the common case is what made it scale.
| stat ops/s | before | first version | with `lookup_quick` |
|---|---|---|---|
| smp 1 | 1,281,922 | 1,687,942 | 2,065,888 |
| smp 4 | 232,727 | 264,875 | 1,144,717 |
| smp 8 | 286,674 | 282,081 | 1,359,034 |
Single runs (no medians), noisy host.  `open+close` is unchanged (0.23 M at smp 4): `open` still takes the big lock.
**Test:** `user-tests/x86_stat_ftest.c` prints the results of 93 cases (regular files, directories, trailing slash, symbolic links and loops, dangling links, `..`, /proc, /sys, relative paths, directory descriptors, EFAULT on path and buffer, a path ending at an unmapped page, non-root user and permission denial, chroot, over-long names) and runs a 300,000-stat race against a thread that renames the file back and forth (the result must be a valid stat or ENOENT).  Run with the default kernel and with `nofast=1`: the two outputs are identical (smp 1 and 4), `STATFTEST OK`.  **Correction (2026-12-12):** the first comparison of this section was made with a bare `nofast` word, which the kernel does not recognise (command-line words are `key=value`), so both runs had the fast paths on, and the test dropped to uid 1000 with `setuid`, which cannot go back, so the later race ran as a non-root user.  Both were fixed (`nofast=1`, `setresuid` keeping the saved uid) and the comparison repeated: identical output (smp 1 and 4) except the console timing line, `STATFTEST OK`, race 0 unexpected results; `nofast=1` really disables the paths (stat at smp 4: 236 K/s with, 1.12 M/s without the big lock).  Not verified: other file systems than the in-memory tree (ext4/FAT mounts are looked up in the same tree), seccomp/NT/Darwin personalities (declined by the existing guards by reading), real hardware.

## 13. `open`/`openat` read-only without the big lock (fast.rs: 2, 257)
Measured 2026-12-12, same setup as §12.  Covers only `O_RDONLY` (optionally `|O_CLOEXEC`) on a regular in-memory file: `fs::open_nowait` walks with `lookup_quick` (which also builds the canonical path string recorded in the file object), requires `Kind::File`, no disk backing, no seals, size < 32 MiB (so the prefetch hook is not needed), and read permission.  Everything else (any other flag, directories, symbolic links, devices, /proc, /sys, `..`, chroot, FUSE, EMFILE, any error) returns `None` and the normal path runs under the big lock.  The descriptor is installed under the files-table lock; on failure the file reference is released.
| open+close ops/s | before | after |
|---|---|---|
| smp 1 | 1,105,000 | 1,595,281 |
| smp 4 | 236,000 | 329,620 |
| smp 8 | 287,000 | 368,369 |
bklprof at smp 4 shows `open` (257) and `close` (3) with 1 call each under the lock, so the big lock is no longer the limit; what remains is the global heap spinlock (the `File` and path `String` allocations per open) and the files-table lock.  Single runs, noisy host.
**Test:** `user-tests/x86_open_ftest.c` (43 cases: files, empty file, symbolic links, dangling, directories, trailing slash, `.`/`..`, /dev/null, /proc, flag variants, relative paths, directory descriptors, descriptor numbering, EFAULT, non-root permission denial, `/proc/self/fd` path check, rename race 100,000 opens, 4-thread open/read/close churn).  Default kernel vs `nofast=1` (the first run of this comparison used a bare `nofast`, which is ignored; repeated, see §12 correction): identical output at smp 1 and 4 except the console timing line; `OPENFTEST OK`; no frame or heap leak at exit.  Not verified: ext4/FAT mounts, seccomp/NT/Darwin personalities, real hardware, EMFILE line (printed but not captured by the diff filter).

### 11.14 S3 resume verified on a firmware boot path (2026-12-12)
The UEFI loader (`pomelo/uefi/`, now in git) was rebuilt (`-Z build-std` with `RUSTC_BOOTSTRAP=1`; needs `r-efi` 5.3.0 and `r-efi-alloc` 2.1.0 from crates.io, built outside the repo tree because the repo vendors its crates) and used instead of `-kernel`: QEMU 8.2.2 KVM, OVMF 4M, `-machine q35,smm=on -global ICH9-LPC.disable_s3=0`, FAT image with `EFI/BOOT/BOOTX64.EFI`, `EFI/pomelo/kernel.elf` (stripped) and `cmdline.txt`.  Test `user-tests/x86_s3_ftest.c` (no worker threads): RTC wakealarm now+3 s, write `mem` to `/sys/power/state`, two cycles per boot.
Result: smp 1 and smp 4 each: both cycles print `pm: resumed from S3`, the program continues, no frame or heap leak at exit.  This confirms §11.13 (the earlier failure was the `-kernel` harness, not the kernel).  Not covered: S3 with sleeping lock-free (`lfsleep`) threads, other firmware or real hardware, devices beyond what this QEMU machine has (NIC/GPU/NVMe state restore).

## 14. `statx`, `access`/`faccessat`/`faccessat2`, and `open` for writing (existing in-memory files) without the big lock
Measured 2026-12-12, same setup as §12, benchmark phases of `user-tests/x86_vfs_bench.c` (single runs, noisy host); "before" = same kernel with `nofast=1` (all lock-free paths off), so the numbers are a real A/B.
**What runs lock-free:** `statx` (332, no `AT_EMPTY_PATH`; the `struct stat` of §12 converted by the shared `statx_bytes`), `access` (21), `faccessat` (269), `faccessat2` (439; only `AT_EACCESS`): the walk of §12 plus `ramfs::access_quick` (real ids, or effective ids with `AT_EACCESS`); a refusal declines so the normal path gives the exact errno.  `open`/`openat` of an existing regular in-memory file with `O_RDONLY`/`O_WRONLY`/`O_RDWR`, `O_CLOEXEC`, `O_APPEND`, `O_TRUNC` (writing only) and `O_CREAT` (the file must exist; a new name, `O_EXCL`, set-uid/set-gid files, read-only file systems, immutable/append-only attributes, seals, disk backing, other flags decline).  `O_TRUNC` truncates under the file's data lock as the normal path does.
| ops/s (before → after) | smp 1 | smp 4 | smp 8 |
|---|---|---|---|
| stat | 1.22 M → 2.02 M | 0.24 M → 1.12 M | 0.29 M → 1.26 M |
| statx | 1.20 M → 2.05 M | 0.24 M → 1.12 M | 0.28 M → 1.24 M |
| access | 1.42 M → 2.47 M | 0.26 M → 1.06 M | 0.31 M → 1.01 M |
| open+close (read) | 1.04 M → 1.53 M | 0.17 M → 0.35 M | 0.20 M → 0.29 M |
| open+close (write-only) | 1.04 M → 1.53 M | 0.16 M → 0.34 M | 0.19 M → 0.30 M |
Opens stop scaling at the global heap lock (one `File` and one path `String` per open), as noted in §13.
**Tests:** `x86_statx_access_ftest.c` (108 lines: every §12 case through statx and through access/faccessat/faccessat2 with all modes, `AT_EACCESS`, `AT_SYMLINK_NOFOLLOW`, bad flags and modes, directory descriptors, EFAULT, real-id vs effective-id with `setresuid(1000,0,0)`, a rename race) and the write cases added to `x86_open_ftest.c` (80 lines: truncate, append, create existing/new, `O_EXCL`, directories, symbolic links, devices, set-uid bit cleared, relative/dirfd, non-root denial, two descriptors on one file, rename race, 4-thread churn).  All three: default vs `nofast=1` identical at smp 1 and 4 except the console timing line, all `OK`, churn 0 bad.  Not verified: ext4/FAT mounts, seccomp/NT/Darwin personalities, real hardware, a non-root user who may write.

## 15. `mmap`/`munmap`/`mprotect`/`madvise`/`brk` on private anonymous memory without the big lock (fast.rs: 9, 10, 11, 12, 28)
Measured 2026-12-12, same setup; "before" = `nofast=1`.  The address space already has its own lock (`Process::mm`, a spin lock that polls TLB requests while it waits) and `mm/tlb.rs` was written for page-table changes without the big lock, so the calls only had to be moved: `mmap` with `MAP_PRIVATE|MAP_ANONYMOUS` (plus `MAP_NORESERVE`/`MAP_STACK`, kernel-chosen address; declines for `MAP_FIXED`, shared, populate, locked, `mlockall(MCL_FUTURE)`, huge pages, limits exceeded), `munmap` of a range whose mappings are all anonymous (holes allowed), `mprotect` and `madvise(DONTNEED/FREE)` of a fully mapped anonymous range, and `brk`.  File, device and shared mappings keep per-inode state and take the normal path.  Every refusal happens before anything is changed.
| ops/s (before → after) | smp 1 | smp 4 | smp 8 |
|---|---|---|---|
| mmap+munmap 64 KiB | 1.06 M → 1.24 M | 0.21 M → 0.31 M | 0.26 M → 0.22 M |
| mmap+touch 16 pages+munmap | 89 K → 102 K | 11.9 K → 16.5 K | 8.3 K → 9.8 K |
| mprotect | 2.12 M → 2.49 M | 21 K → 24 K | 11.2 K → 9.2 K |
| brk (grow, shrink) | 0.77 M → 0.91 M | 0.21 M → 0.27 M | 0.25 M → 0.23 M |
(smp 1 and 4: one run each; smp 8: an earlier run of the same kernel.)  **Honest reading:** all threads of the benchmark work on ONE address space, so what limits them now is that process's own lock and, for `munmap`/`mprotect`, the TLB shoot-down (one request slot, every other CPU running the address space must answer).  The big lock was a small part of it: +17 % at 1 CPU, +40..60 % for mmap and brk at 4 CPUs, +14 % for mprotect at 1 CPU and nothing at 4, and at 8 CPUs the numbers are slightly worse (more CPUs now spin on the address-space lock instead of queueing on the big lock; within noise of one run, not verified).  Programs with one address space per process (the usual case: many processes, each with its own lock) do not share this limit; they were not benchmarked.  Scaling many threads of one process needs a finer address-space lock (per-VMA locks, a lock-free fault path that already exists for anonymous page faults, batched shoot-downs); that was not started.
**Test:** `user-tests/x86_mm_ftest.c`: 50 single-thread cases (addresses printed relative to the first mapping because of ASLR; `kread`/`kwrite` probe protections through a pipe; flags, lengths, alignment, W+X, `MAP_FIXED`, shared, file mappings, holes, `brk` limits, `RLIMIT_AS`, `mlockall`), then a stress: 4 threads map/touch/protect/discard/unmap 4,000 regions each while the main thread forks 300 times (each child checks a canary page) and moves the heap.  Default vs `nofast=1`: identical output at smp 1, `MMFTEST OK`, 0 mismatches, no frame or heap leak at exit.  **Correction (2026-12-12):** the claim "identical at smp 1 and 4" was wrong for the stress part at smp 4: that run crashed (a test bug and a kernel page-fault-guard false positive, §18), so the comparison was vacuous.  The single-thread cases (50 lines) were identical at smp 4; the stress part passes at smp 4 only since §18.  Not verified: other personalities, seccomp, real hardware, long soak runs.
## 16. `clone` (threads): measured, not changed
The benchmark phase "thread create+exit+join" (each thread creates a child thread that exits at once, with `CLONE_CHILD_CLEARTID`, then waits on it) at smp 4: `clone` (56) is 4,806 calls holding the lock 126 M cycles (about 26 K cycles per call) in 2 s, i.e. about 2.5 % of the CPU time of one core; waiting for it 457 M cycles.  The rate is 1.7 K-2.6 K creates per second (56/s at smp 1, bound by the 100 Hz tick because parent and child cannot run at the same time), so the cost is latency in scheduling and the join, not the lock.  By the rule used here (split only what the profile shows is worth it) `clone` was left alone.

## 17. Shoot-down outside the address-space lock; no IPI when `mprotect` widens
Measured 2026-12-12 (`--features bklprof` rows 709/710/711/712 = wait and hold cycles of the address-space lock in the lock-free `mmap`/`mprotect`/`munmap`/`brk`; `user-tests/x86_vfs_bench.c`, 4 CPUs, all threads in one process).
**What the profile said (before this section):** `munmap` of 64 KiB that had been touched held the lock about 90,000 cycles per call (36 µs) and `mprotect` about 84,000: the TLB shoot-down (inter-processor interrupts, wait for every acknowledgement) ran *inside* the lock, so every other thread's `mmap`, `munmap` and even page fault waited for it.  Untouched memory had no shoot-down at all and held about 2,000 cycles per call (but twice that under contention: the VMA tree moves between caches).
**Changes:** (1) `AddressSpace::{unmap,discard,protect}_deferred` clear the page-table entries and edit the VMAs under the lock and hand back a `Deferred` (filled in place: the 512-entry batch of cleared entries is never copied); the lock-free callers run it after dropping the lock: flush the other CPUs, *then* release the frames (the order that was always required).  Larger ranges still flush in batches of 512 inside the lock.  The normal-path calls use the same code and finish inline.  (2) `mprotect` only sends the shoot-down when a permission was taken away (present/user/write cleared or NX set); widening, such as an allocator's `mprotect(RW)` over reserved memory, needs none: a CPU with a stale, too strict entry takes a spurious fault that `arch::trap` repairs with `invlpg` (`access_already_allowed`; the repeat guard turns a fault that does not go away into SIGSEGV).  (3) `map` no longer calls `unmap` on a range that is free already (the kernel-chosen case).
| ops/s, 4 CPUs | before §17 | after §17 |
|---|---|---|
| mmap+munmap 64 KiB | 0.31 M | 0.32 M |
| mmap+touch 16 pages+munmap | 16.5 K | 23.6 K (munmap hold 90,000 → about 2,000 cycles) |
| mprotect to the protection the range already has | 24 K | 0.97 M |
| brk | 0.27 M | 0.26 M |
smp 1: 1.20 M / 102 K / 2.12 M / 0.78 M (unchanged within noise); smp 8: 0.30 M / 11.4 K / 0.73 M / 0.26 M.  Single runs; the `mprotect` row is the no-change/widening case (no IPI at all), not a permission-removing `mprotect`, which still needs the shoot-down.
**What is left:** with the lock no longer held, the touched-`munmap` rate is bounded by the shoot-down itself: one global request slot (`SEND_LOCK` in `mm/tlb.rs`, shared by all processes) and the IPI round trip (about 85,000 cycles on this KVM host), about 24 K/s at 4 CPUs and 11 K/s at 8 (more CPUs to wait for).  `mmap`/`munmap` of untouched memory is limited by the lock's own cache-line and VMA-tree traffic (hold about 2,000 cycles per call under contention, wait about 9,000).  Both need larger designs (several shoot-down slots or batching, a VMA tree that is read without the exclusive lock); not started.
**Test:** `x86_mm_ftest.c` as in §15, plus a widening test: 3 helper threads on other CPUs read a read-only page (caching a read-only translation), the main thread `mprotect`s it read-write (no IPI), the helpers write it (spurious fault, must succeed), 300 rounds: 0 failures.  Default vs `nofast=1` identical output at smp 1, `MMFTEST OK`, no frame or heap leak (smp 4 was not valid when written; see the correction in §15 and §18).  Not tested: a permission-removing `mprotect` racing with writers on other CPUs (that path still flushes before returning, as before), other personalities, real hardware.

## 18. Multi-slot shoot-down; two bugs found on the way (2026-12-12)

**Change (`mm/tlb.rs`):** the single request slot (one shoot-down in flight, everyone else queued behind `SEND_LOCK`) became `NSLOTS = 32` slots.  A sender flushes its own TLB, takes a free slot (bitmask `BUSY`), posts start/end and the target CPU mask, sets the slot's bit in each target's `TODO` word and sends the IPI, then waits until every target cleared its bit in the slot **while still answering other senders' requests** (`poll()`; without that two senders waiting for each other deadlock).  A target takes its whole `TODO` word and flushes each requested slot separately (an early version merged them into one CR3 reload, which does not flush global kernel pages).  `/proc/pomelo_bklprof` prints `# shootdowns N max_inflight M`.

**Numbers (one run each, `--features bklprof`, ops/s, 1 CPU / 4 / 8):** mmap+touch+munmap 102 K / 36.1 K / 40.6 K (single slot, §17: 4 CPUs 23.6 K, 8 CPUs 11.4 K); mmap+munmap 1.20 M / 222 K / 301 K (earlier runs at 4 CPUs between 222 K and 369 K: noisy); mprotect 2.13 M / 0.99 M / 0.79 M; brk 770 K / 226 K / 263 K.  About 100 K shoot-downs per phase, at most 4 in flight at 4 CPUs and 8 at 8 CPUs.

**Bug 1 (test):** the stress workers unmapped `len` bytes including the hole another thread had re-mapped.  Fixed in `x86_mm_ftest.c` (unmap the two pieces around the hole).  Reproduced on commit 7954e85, which has no mm changes at all.

**Bug 2 (kernel, `arch/trap.rs`):** the page-fault loop guard `pf_spurious_repeat` sent SIGSEGV after 3 identical "spurious" faults (same rip, address, error code) in a row.  A program that maps and unmaps the same address again and again (the widening test, and in principle a multi-thread allocator) hits this legitimately, because another CPU's fast path may map the page first, so the fault finds the page present.  Now repeats further apart than `PF_SPURIOUS_WINDOW` (50,000 cycles, about 20 us) are progress, not a loop; a real loop faults every ~1 us.  `pf.selftest=1` has a new check for it (`PASSED`).  Also new: `widen_test()` and non-blocking pipe in the test.

**Tests:** `x86_mm_ftest.c` default vs `nofast=1`: identical output at smp 1 and 4 (50 + stress + widen lines), `MMFTEST OK`, stress 0 bad, widen 0 bad, no frame or heap leak.  Repeated 5 times each at smp 4 and 8: all 10 runs `MMFTEST OK`, no leak (before the two fixes every smp 4 or 8 run died with SIGSEGV).  Not verified: real hardware, other personalities, long soaks, more than 8 vCPUs.
