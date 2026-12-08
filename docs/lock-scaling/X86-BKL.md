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
Added by this work (section 6): uname 63, clock_getres 229, getrlimit 97, getresuid 118, getresgid 120, getpgid(0) 121, getsid 124, set_tid_address 218, umask 95, set_robust_list 273.  `fastoff=MASK` bits 20..29 of `LIST` switch them off individually.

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
1. `getcwd` 79: reads `cwd` then `root` (two locks).  Faultless copy is available, but a concurrent chdir+chroot by another thread could yield a mixed pair (transient "/" or odd path) that never existed; the BKL prevented that.  Needs a decision (one lock for both, or a seqlock).  Not done.
2. `getgroups` 115, `sysinfo` 99 (`task::count` takes `TABLE`, `phys::stats` takes `FRAMES`): probably safe (short spinlocks, BKL outermost) but lock order against fork/exit paths holding `TABLE` was not audited.  Not done.
3. `times` 100 / `getrusage` 98: `rusage()` reads `mm.read()`, `children` lock and atomics; likely safe, not audited for `mm` write-lock holders waiting on the BKL.  Not done.
4. `getcpu` 309 (cpu_id + NUMA table; needs only atomics), `getrandom` 318 (`rng::fill` lock/reseed behaviour unaudited): unverified.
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

## 7. Verification actually done (QEMU TCG only)
* `./build-kernel.sh --package`: builds; 222 `warning` lines before and after (identical set, none introduced).
* TCG smoke boot with -smp 1, 2, 4 reaches `starting /init` and the emergency shell.
* A freestanding static test (no libc, gcc -nostdlib, 4 threads via clone; source not committed to the tree) was appended to a *copy* of the frozen initramfs, built into a throwaway kernel and run with `init=/ftest` on -smp 1/2/4: it hammers all 10 calls 3000x per thread, checks values against slow-path equivalents (prlimit64 for getrlimit, getuid family for getres*, getpgid(pid), gettid) and the EFAULT/EINVAL cases.  Result `FTEST OK` on all three.  With `diag=1`, `/proc/pomelo_syscalls` showed calls_lockfree counts (e.g. nr 97: 12000 lock-free, 48000 locked = the error cases) so the fast path was really taken.
* Not verified: any performance, KVM behaviour, the user-land test suite, seccomp/NT/Darwin personalities with the new calls (they are declined by the existing guards, by reading).
