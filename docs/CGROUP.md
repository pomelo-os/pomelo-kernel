# Control groups (cgroup v2), CPU controller

The tree appears at `/sys/fs/cgroup` (an overlay on /sys like the rest of it, see `fs/sysfs.rs`; `mount -t cgroup2 none
/sys/fs/cgroup` succeeds and changes nothing).  `mkdir` / `rmdir` there create and remove groups (root only; a group with
processes or child groups gives EBUSY).  Code: `pomelo/src/task/cgroup.rs`.

| file | |
|---|---|
| `cgroup.procs` | read: pids in the group; write a pid: move that process (all its threads) here |
| `cgroup.controllers`, `cgroup.subtree_control` | `cpu`; writing `+cpu` / `-cpu` is accepted, anything else EINVAL |
| `cpu.max` | `QUOTA PERIOD` in microseconds or `max`: the group and its descendants may use QUOTA of CPU time per PERIOD, summed over all CPUs (PERIOD 1000..1000000, QUOTA >= 1000) |
| `cpu.stat` | `usage_usec`, `nr_periods`, `nr_throttled`, `throttled_usec` |

A child process starts in its parent's group.  When a group is out of quota its threads are not scheduled until the period
ends; the CPUs running them are interrupted at once.  Accounting is done when a thread leaves a CPU and at the timer tick, so the
limit holds to about one tick (10 ms) per CPU running the group: a 20% limit measured 24 to 25% with one thread, 31 to 39%
with three.  The test accepts up to limit + 10% per running thread.

Not implemented, on purpose: `cpu.weight` (a fair share between groups needs hierarchical scheduling; a per-thread factor would
give a group with more threads more CPU), the memory and io controllers, threaded mode, non-root delegation, `cgroup.events`,
`cpu.pressure`.  Also not tested: real hardware.

Checked on QEMU/KVM, smp 4 and 16 (`cgtest`): hierarchy and error codes, inheritance on fork, EBUSY, limit with 1 and 3 busy
threads, unlimited group (4.00 s of CPU in 4 s), limit removed with `max`.  No leaks at shutdown.

# Per-CPU scheduler flags

`IDLE`, `KICKED`, `POLLING`, `MB_FULL`, `RESCHED`, `SELF_OUT`, `IDLE_RSP` and the mailbox slots (`task/mod.rs`) each take a cache
line per CPU.  Packed, the entries of 64 CPUs shared one line and every write bounced it between CPUs; adding unrelated
statics moved the arrays against other hot data and the 16-CPU condvar result swung between 1250 and 1730 k ops/s with no
code change on the path.  Padded (smp 16, median of 4, before -> now): condvar 1693 -> 1741, futex 7160 -> 6881, pipe 972 ->
1061, ring 386 -> 412, barrier 409 -> 508; smp 4 unchanged (641 -> 638, 682 -> 679, 532 -> 511, 246 -> 246, 472 -> 488).
