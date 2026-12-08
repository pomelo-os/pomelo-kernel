# Lock inventory of pomelo/arm64 (tree sec2/ac, image Image.acv)

Method: `grep -rnE "Spinlock<|Spinlock::new|WaitQueue::new|static .*Atomic"` over `pomelo/arm64/src` plus reading of the callers
(sched.rs, futex.rs, task.rs, mm/uvm.rs, mm/phys.rs, fs/mod.rs, fs/pipe.rs, netstack.rs, tcp.rs, syscall/*).  Line numbers are in
`sec2/ac/pomelo/arm64/src` (the heap is `pomelo/src/mm/heap.rs`, compiled into arm64 through `mm/shared`).  The hold-time classes are
my reading of the code, NOT measured (the kernel has no lock statistics):
S = a few loads/stores or one BTreeMap/Vec op (< ~0.3 us on real hardware); M = allocation, page-table walk or a few map ops
(~0.3-3 us); L = loops over unbounded data, TLB invalidation broadcast, or the whole context switch.

All locks are the one type `sync::Spinlock` (sync.rs:15): a test-and-set (CAS 0 -> cpu+1) lock, no ticket / queue (not fair, every
waiter hammers the same line), **it masks IRQs on `lock()` and restores on drop** (sync.rs:36 `irq_save`), has no lock statistics, and
panics on same-CPU re-entry.  Nothing in the kernel sleeps while holding one (checked: the only hold across a switch is SCHED, below);
`WaitQueue::wait_until` calls `cond()` under the queue lock but drops it before `schedule()`.

IRQ column: all Spinlocks are IRQ-masked while held (by construction).  "IRQ ctx" = also taken from the timer tick / device IRQ.

## Measured status of the ranking (details and method in SCALING.md, "Result 3")
Sampling of the 4 vCPUs (QEMU gdbstub, spin-loop PC classification) saw waiting ONLY on: (1) HEAP (open/stat: 4-15% of all samples waiting, ~half of the kernel-state samples inside alloc/dealloc), (2) the per-process `Mm.inner`
(threads: mmap_touch 26%, thread_cs 6%, fork ~17-23% in `do_clone`), (3) SCHED/futex TABLE in the wake/sleep ping-pong (2-4%).  Never seen waiting: FRAMES, POLL_WQ, MOUNTS, ROOT, WX_LOCK, CONNS, TIMERS, ASIDS (but see the caveat: 4 vCPUs,
TB-weighted sampling, one run per op; low hold time is not "no contention" on 16+ CPUs).  "contention rank" below = my a-priori rank; the measured rank is HEAP > Mm.inner > SCHED > rest.

## A. Global (static) locks on paths that user programs can reach in a loop

| # | lock (file:line) | type / data | protects | hot syscall path? | hold | IRQ ctx | held across blocking? | contention rank |
|---|---|---|---|---|---|---|---|---|
| 1 | `HEAP` (../src/mm/heap.rs:102) | Spinlock<Heap> | kernel heap (size-class free lists + address-ordered list, <=64 regions) | YES: every Box/Vec/String/Arc, 10-40 per path-walking syscall (String joins in `resolve`, `walk` work queue, `path_arg`, `cwd()` clone, Arc<File>, Box<dyn FileOps>) | S for the size-class cache hit; L for refill / `alloc_list_walk` (walks the free list) / grow (calls `FRAMES.lock` while holding HEAP) | yes (tick allocs) | no (grow takes FRAMES, nested) | 1 (by acquisition count) |
| 2 | `SCHED` (sched.rs:58) | Spinlock<Queue{VecDeque<Arc<Task>>}> | THE one global run queue | every block/wake (pipe, futex, socket, wait4, thread create/exit), every tick-driven preemption, `spawn`, idle CPUs poll `QUEUED` | M in `wake`/`spawn`; **L in `schedule()`: `lock_leak` is held across `save_user_state` (FP regs), `load_user_state`, TTBR0/ASID switch and `cpu_switch`, released by the next task in `finish_switch`** | yes (tick -> `wake`) | held across the context switch (by design, released by the successor) | 2 |
| 3 | `FRAMES` (mm/phys.rs:35) | Spinlock<Bitmap> | physical frame bitmap | every anon page fault, page-table page, kernel stack, ramfs page, heap grow; `free_frame` on every munmap/exit page | S (zeroing is done after unlock, good) | no | no | 3 |
| 4 | `TIMERS` (sched.rs:328) | Spinlock<Vec<Timer>> sorted, `remove(0)` | sleepers, itimers, timerfd | `expire_timers()` from the tick of EVERY CPU (2-3 lock/unlock per tick per CPU); `add_timer`/`cancel_timers` on every timed wait (futex/poll with timeout, nanosleep); `cancel_timers` is an O(n) `retain` | S..M (O(n)) | yes (tick) | no | 4 (low rate: 100 Hz/CPU + timed waits) |
| 5 | `ROOT` (fs/mod.rs:792) | Spinlock<Option<Arc<Inode>>> | root inode pointer | every path resolution (`root()` clone, `cross(root())`) | S | no | no | 5 |
| 6 | `MOUNTS` (fs/mod.rs:793) | Spinlock<Vec<(key,Arc<Inode>,String)>> | mount table | **`cross()` on every path component** + once for the root (fs/mod.rs:834 loop over all mounts under the lock) | S, O(#mounts) | no | no | 5 (read-mostly: RCU/seqlock candidate) |
| 7 | `FUTEX TABLE` (futex.rs:41) | Spinlock<BTreeMap<u128, Vec<Waiter>>> | ALL futex waiters, one lock for the whole system | every futex wait/wake incl. `wake_addr` at every thread exit (CLONE_CHILD_CLEARTID) and uncontended mutex wakes; `has_waiters` | M (BTreeMap + `Vec` alloc/free of the bucket under the lock: `t.remove(&k)`, `or_default`) | no | no (dropped before `block_current`) | 3-4 for futex-heavy programs |
| 8 | `POLL_WQ` (fs/mod.rs:121, WaitQueue.q) | WaitQueue (Spinlock<Vec<Arc<Task>>>) | ALL poll/epoll/select sleepers system-wide | `fs::notify()` = `POLL_WQ.wake_all()` on EVERY pipe read/write/close, socket send/recv, signal send, console, input, tty write (fs/pipe.rs:55,92,156,185,218; netstack.rs:184; signal.rs:260,283); with N pollers every readiness change wakes ALL of them (thundering herd) and each re-takes it in `wait_until` | S when no poller; O(pollers) wake storm with pollers | yes (tick: timerfd Notify, console, input) | no | 3 for pipe/socket-heavy; unbounded with epoll users |
| 9 | `TASKS` / `PROCS` (task.rs:268,269) | Spinlock<BTreeMap<u32,Arc<..>>> | tid->Task, pid->Process tables | clone, exit, wait4 reaping, kill/tgkill, `/proc` | M (BTreeMap insert/remove) | no | no | 5 for fork/clone-heavy |
| 10 | `ASIDS` (mm/uvm.rs:190) | Spinlock<AsidMap> | ASID bitmap (255 or 65535 ids) | fork/exec/exit (alloc/free of an address space); `asid_free` does `tlbi aside1is` BEFORE the lock (good) | S (linear bit scan of up to 1024 words) | no | no | 6 |
| 11 | `WX_LOCK` (mm/uvm.rs:129) | Spinlock<()> | check+insert of file mappings carrying W or X (W^X rule across processes) | NO for anonymous mmap/munmap/mprotect of anon memory (only taken when `file` is Some and shared-write or exec: mmap :674, map_fixed :715 on every ELF segment/exec, mprotect :777) | S | no | no (lock order mm.inner -> WX_LOCK) | 8 (exec-heavy only) |
| 12 | `AUDIT` (audit.rs:49) | Spinlock<Ring> | audit ring + rate budgets | only `audit::event/deny` (mount, setuid, capset, denied ops: cred.rs:237..341, fsops.rs:380, uvm.rs wx-file, rlimit-stack) | S | no | no | 9 (cold unless a process provokes denials: then it is an attacker-reachable global lock, see plan 8) |
| 13 | `UIDS` (cred.rs:651, `acct::Table`, cred-core) | lock-free hash + fetch_add | per-uid object/task charge counters | pipe2/socket/inotify/epoll create, clone (`charge_task`) | S, **no lock** | - | - | 10 (not a lock) |
| 14 | `STATE` (rng.rs:21) | Spinlock<Rng> | CSPRNG state | getrandom, /dev/urandom reads, stack canaries/ASLR at exec | S..M | no | no | 7 for getrandom loops |
| 15 | `LOCK`/`KMSG` (console.rs:39,144) | Spinlock<()>, Spinlock<Ring 128 KiB> | UART output serialiser, dmesg ring | `println!` and writes to /dev/console only; **UART output is done with the lock held, IRQs masked** (a 115200-baud-class busy loop on real hardware: L) | L (UART) / M | yes | no | 9 (cold; but a fault/stall report storm makes it the longest IRQ-off window) |
| 16 | `NET` (net.rs:27) | Spinlock<Option<&dyn NetOps>> | net ops pointer | every socket syscall (`net()` clone) | S | no | no | 6 |
| 17 | netstack `TABLE` (netstack.rs:126), `RAW_ICMP` (:1431) | Spinlock<BTreeMap<Key,Weak<Sock>>> | AF_UNIX/UDP/TCP bind table | bind/connect/close/`lookup` per datagram (netstack.rs:166,364,398,421,426); NOT for send/recv on a connected stream socketpair | M | no | no | 6 |
| 18 | `CONNS` (tcp.rs:115) | Spinlock<BTreeMap<Key,Arc<Sock>>> | all TCP connections | every incoming segment (:736), connect/accept/close (:811,:848,:930,:1051), `scan` of all conns (:1294 clones all), cap checks (:789,:901,:1016) | M..L (scan/clone of up to MAX_CONNS entries under the lock at :1294 is L) | probably (rx from the net poll / tick) | no | 4 for network servers, 0 for everything else |
| 19 | `SIGPAGE_LOCK` (signal.rs:472) | Spinlock<()> | one-time signal-trampoline page creation | first signal delivery per boot | S | no | no | 10 |
| 20 | `HOSTNAME`, `CMDLINE`, `MNTFLAGS TABLE` (procops.rs:793, platform.rs:24, mntflags.rs:33) | Spinlock<String/Vec> | uname/hostname, /proc/cmdline, mount flags | `uname`, `check_write` reads atomics first (`ANY_RO`) so no lock normally | S | no | no | 10 |
| 21 | `pfilter` TABLE/CONNTRACK (pfilter.rs:67,73) | Spinlock<..> | packet filter rules / conntrack | per network packet only | M | probably | no | 8 |
| 22 | `inet` CFG/ARP/DHCP/CTL (inet.rs:61,152,501,654), `netdef` LIM/KEY (netdef.rs:154,221) | Spinlock | IP config, ARP table, DHCP state, rate limiters, SYN-cookie key | per packet / per connection setup | S..M | yes (rx) | no | 8 |
| 23 | `flock` LOCKS (fs/flock.rs:24), inotify INSTANCES (fs/inotify.rs:28), PTYS (fs/tty.rs:126), ext2 RWFS/MOUNTED (fs/ext2.rs:330,332), ntfs MOUNTED (fs/ntfs.rs:147), DRM DEVICES, FUSE, I2C, BT, touch, GPS, IR, gpu, sdhci, emmc, snd, input, wlan, nic, virtio_net DEV, DISKS, MMIO_NEXT (mm/paging.rs:288), IRQS ... | Spinlock | subsystem registries / device state | only when a program uses that subsystem (flock(2), inotify event -> `INSTANCES` on every create/unlink/write in `inotify::self_event` ... see note) | S..M | some yes | no | 9-10 |

Note on inotify: `self_event` returns early via `active()` (fs/inotify.rs:103) when no inotify instance exists, so INSTANCES is not taken on file-creating paths in the common case (checked).

## B. Per-object locks that become global-in-practice because the benchmark threads share one process / one file

| lock (file:line) | protects | where taken | hold | notes |
|---|---|---|---|---|
| `Process.mm` `Spinlock<Arc<Mm>>` (task.rs:210) | the pointer to the address space | `proc.mm()` on every futex, fault, mmap, uaccess slow path | S | + `Arc` refcount atomic on the shared `Mm` (one cache line for all threads) |
| `Mm.inner` (mm/uvm.rs:178) | VMA tree, brk, gap hint, generation counter | every mmap/munmap/mprotect/**every page fault**/`with_page`/`with_word`/futex `key()`/`copy_{to,from}_user` slow path; **held across `zap` = page-table walk + `tlbi vae1is; dsb ish` + `free_frame` calls** (uvm.rs:519-565, :1020-1075 fault) | L for munmap, M for fault (`Vma.clone()` incl. Arc, PTE install, `alloc_frame_user` -> FRAMES nested, `flush_va`) | per process; all threads of a process serialise here. A TLB broadcast under it is the longest hold. |
| `Process.files` `Spinlock<Arc<FdTable>>` (task.rs:211) | pointer to fd table | `files()` at the start of every fd syscall (`Arc` clone = refcount atomic) | S | |
| `FdTable.slots` (fs/mod.rs:1484) | `Vec<Option<FdEntry>>` | every open/close/read/write/dup (`get` clones Arc<File>), `alloc` scans for lowest free fd (O(open fds)) | S..M | per process; shared by all threads |
| `Process.fs` `Spinlock<Arc<Spinlock<FsState>>>` (task.rs:212) | cwd / root / umask | two nested locks in `cwd()`, `umask()`, `jail_path()`: taken on every path syscall; `cwd()` clones a String (heap) | S+alloc | per process |
| `Process.rlimits` (task.rs:233) | rlimits | `nofile_limit()` on openat, charge paths | S | per process |
| `Process.threads/children/sig_info/comm/...` (task.rs:216..253) | thread list, child list | clone/exit/wait4/signals | S | per process; `children` is the wait4 rendez-vous |
| `Process.seccomp` (task.rs:251) | filter list | every syscall IF `seccomp_on` (clones the Arc<Vec>) | S | only for sandboxed processes |
| `Dir.entries` (fs/mod.rs:191) | directory map | every path component (`child()` at :328) | S | per directory; `/` and `/scale` (the benchmark dir) are shared by all threads |
| `FileData.cache` / `dirty` (fs/mod.rs:197,202) | page cache map (index -> frame) / dirty set of a regular file | every read/write/mmap fault of that inode; also `alloc_frame_user` | S..M | per inode: same-file benchmark shares it |
| `File.pos` (fs/mod.rs:1105) | file offset | read/write/lseek; NOT pread/pwrite | S | per open file |
| `Pipe.buf` (fs/pipe.rs:12) + `Pipe.wq` | pipe buffer / wait queue | pipe read/write | S | per pipe; then global `notify()` |
| `Sock.inner` (netstack.rs:112), `Sock.wq` | per-socket state | send/recv | S | per socket; wakes also take `POLL_WQ` |
| `WaitQueue.q` (sched.rs:408) | waiters of one object | every `wait_until` takes it 2x (`wait_until` 2 lock/unlock + `retain` O(n)) | S | |
| `Task.sig_info`, `altstack` (task.rs:75,77), `SigHand.actions` (signal.rs:119) | signal state | signal delivery / sigaction | S | |
| `SharedAnon.pages` (mm/uvm.rs:383) | shared-anon page map | MAP_SHARED|MAP_ANONYMOUS faults | S..M | |
| `TASKS`-like atomics: `SYSCALLS` (syscall/mod.rs:22,43 `fetch_add` on every syscall), `NEXT_TID`, `LIVE_THREADS`, `SWITCHES`, `QUEUED` (sched.rs:60,61), `secstat::*` | counters | every syscall / switch | - | not locks, but ONE global cache line written by every CPU on every syscall (`SYSCALLS`); real hardware pays a coherence miss per syscall per CPU (~100 ns when bouncing); on QEMU it is a host atomic RMW on a line shared by all vCPU threads |

## C. Things that are NOT locks but behave like one under QEMU TCG (and partly on hardware)

* `tlbi vae1is` / `tlbi aside1is` + `dsb ish` (mm/uvm.rs:215-284): inner-shareable TLB maintenance.  On real arm64 it is a hardware broadcast.  In QEMU TCG it
  becomes `tlb_flush_*_all_cpus_synced`, which queues "safe" work on the other vCPUs and waits for all of them to reach a safe point (a stop-the-world
  style rendez-vous).  It is issued for every PTE removal / permission change (`zap`, COW break, mprotect, fork's `flush_asid`).  It is emulator cost,
  not a kernel lock, but the kernel does it while holding `Mm.inner`.
* `kick_idle()` IPI (sched.rs:108): every `spawn`/`wake` sends an SGI to the first idle CPU; with `-smp 4` TCG that is a host-thread wake-up.
* `Spinlock` has no backoff or fairness: with >2 spinners the winner is the CPU whose host thread happens to run.

## D. Observations on lock correctness found while reading (not performance)

* `SCHED.lock_leak()` ... `unlock_leaked()` pair: lock acquired by task A's CPU and released by the successor `finish_switch` or `schedule_tail`; fine as designed, but it makes SCHED's hold time = full switch time and means a lock-stat wrapper cannot be placed around it.
* `futex::wait` returns `Err(EAGAIN)` / `ERESTARTSYS` with `TABLE` guard dropped by RAII; `me.state` is stored BLOCKED under the TABLE lock: correct against `wake_key` (which takes TABLE first).
