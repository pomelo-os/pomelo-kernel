# Scalability numbers of pomelo/arm64 (Image.acv = sec2/ac build), QEMU 8.2.2 TCG, multi-threaded TCG

## Method
* Benchmark: new ktest group `m38` = `utest/ktest_scale.rs` (copy in this directory; hook patch `ktest_m38_hook.patch` = 3 lines in ktest.rs:
  the `matches!` list, the dispatch and the `include!`).  Built from the private copy `sec2/lock/src` (a copy of sec2/ac), no kernel file touched,
  `sec2/ac` and `/home/pake/pomelo-src` untouched.  NOTE: `arm64-build-utest.sh` decides "up to date" by comparing only with `ktest.rs`;
  after editing an `include!`d file `touch ktest.rs` (I lost one build to this).
* `ktest m38` runs for each op and each N in {1,2,4}: N units, each doing `iters` iterations after a common barrier (std `Barrier`);
  wall = max(end) - min(start) of the timed threads; ops/s = N*iters/wall.  Syscalls are raw `svc` (no libc in the loop).  The units are
  threads of ONE process (std::thread, 64 KiB stacks) unless `mode=proc`.  `*_pp` ops are ping-pong PAIRS: N units = 2N threads (only role 0 is timed;
  one iteration = one round trip); `*_self` ops do both halves in one thread (no blocking).  Files are in the initramfs ramfs (`/scale`).
* Iterations: 200000 per unit for all ops except `thread_cs` and `fork` (4000 per unit: ~3.3k/s, 200000 would be 60 s per cell).
* Ops: getpid; open_sep/open_same (openat O_RDONLY + close, own file vs the same file); stat_sep/stat_same (newfstatat); rw_sep/rw_same
  (pwrite 16 B + pread 16 B on own file / shared fd); pipe_self, pipe_pp (1-byte pipe round trip); mmap (mmap+munmap 4 KiB, no touch), mmap_touch (+ one write
  fault); futex_nowait (FUTEX_WAKE without waiters = futex table lock only), futex_pp (wake/wait ping-pong); sock_self / sock_pp (AF_UNIX
  socketpair, 1 byte sendto/recvfrom); thread_cs (spawn thread + join = clone+exit+futex wake+wait4-like); fork (clone SIGCHLD, child exits at once, wait4);
  `spin` = pure user-mode arithmetic (control, added later, only in E1).
* Main run: `-machine virt,gic-version=3 -cpu max -m 512M`, `-smp 4` and `-smp 1` (no -icount: the smp1 case is plain time slicing of 4 threads over 1 vCPU),
  5 boots of each, alternating smp4,smp1,smp4,smp1... (logs/smp{4,1}-r{1..5}.log); one boot runs all ops and all N.  Medians of 5; "spread" = (max-min)/median.
  Host: 96 cores, load average 1.5-4.9 at the start of the 10 boots (other agents' QEMUs ran concurrently; `uptime` of each run is the first line of its log).
* Every number is a TCG number.  Host threads are real, so inter-vCPU contention is real, but see the emulator ceiling below.

## Result 1: speedup N=1,2,4 on -smp 4 and the control -smp 1 (medians of 5 boots, ops/s; "x2","x4" = speedup vs N=1)
### -smp 4
| op | reps | N=1 ops/s (min-max) | N=2 ops/s | N=4 ops/s | x2 | x4 | spread% N=1/2/4 |
|---|---|---|---|---|---|---|---|
| getpid | 5 | 688,947 (676,862-721,068) | 459,801 (458,932-467,522) | 378,847 (371,531-386,651) | 0.67 | 0.55 | 6/2/4 |
| open_sep | 5 | 49,936 (48,522-50,389) | 56,294 (55,334-57,363) | 57,715 (57,142-62,342) | 1.13 | 1.16 | 4/4/9 |
| open_same | 5 | 49,242 (47,653-50,001) | 57,447 (56,067-57,727) | 58,838 (57,996-63,759) | 1.17 | 1.19 | 5/3/10 |
| stat_sep | 5 | 67,203 (66,872-67,630) | 76,533 (72,988-77,552) | 75,175 (72,468-77,450) | 1.14 | 1.12 | 1/6/7 |
| stat_same | 5 | 66,156 (62,333-66,739) | 72,835 (70,889-77,510) | 74,736 (69,849-75,508) | 1.10 | 1.13 | 7/9/8 |
| rw_sep | 5 | 89,491 (87,318-90,289) | 126,710 (125,269-130,676) | 173,722 (171,973-180,034) | 1.42 | 1.94 | 3/4/5 |
| rw_same | 5 | 89,483 (87,601-89,984) | 115,736 (113,143-119,235) | 167,231 (164,348-168,855) | 1.29 | 1.87 | 3/5/3 |
| pipe_self | 5 | 96,196 (94,600-97,969) | 140,372 (128,622-145,204) | 193,711 (189,132-196,592) | 1.46 | 2.01 | 4/12/4 |
| pipe_pp | 5 | 27,690 (27,045-28,141) | 25,285 (24,757-25,675) | 72,172 (69,941-73,790) | 0.91 | 2.61 | 4/4/5 |
| mmap | 5 | 112,495 (109,089-112,640) | 115,912 (112,990-120,107) | 130,897 (126,394-134,678) | 1.03 | 1.16 | 3/6/6 |
| mmap_touch | 5 | 36,624 (36,279-37,282) | 35,534 (33,632-37,470) | 30,926 (29,350-31,469) | 0.97 | 0.84 | 3/11/7 |
| futex_nowait | 5 | 313,656 (300,775-318,585) | 355,728 (351,567-419,888) | 376,168 (364,932-380,890) | 1.13 | 1.20 | 6/19/4 |
| futex_pp | 5 | 27,253 (27,191-29,159) | 43,742 (41,495-45,134) | 70,857 (69,539-73,088) | 1.61 | 2.60 | 7/8/5 |
| sock_self | 5 | 73,201 (72,186-75,226) | 110,023 (106,883-115,245) | 180,792 (176,519-181,665) | 1.50 | 2.47 | 4/8/3 |
| sock_pp | 5 | 11,086 (10,813-11,286) | 19,133 (18,784-19,179) | 59,252 (56,182-60,068) | 1.73 | 5.34 | 4/2/7 |
| thread_cs | 5 | 3,157 (3,118-3,335) | 3,638 (3,544-3,662) | 4,210 (4,189-4,358) | 1.15 | 1.33 | 7/3/4 |
| fork | 5 | 3,201 (3,117-3,246) | 3,842 (3,663-3,864) | 4,066 (3,864-4,296) | 1.20 | 1.27 | 4/5/11 |

### -smp 1
| op | reps | N=1 ops/s (min-max) | N=2 ops/s | N=4 ops/s | x2 | x4 | spread% N=1/2/4 |
|---|---|---|---|---|---|---|---|
| getpid | 5 | 732,366 (715,553-735,939) | 738,170 (724,194-740,039) | 737,482 (713,174-740,325) | 1.01 | 1.01 | 3/2/4 |
| open_sep | 5 | 56,353 (55,141-56,609) | 56,560 (55,070-56,729) | 56,381 (55,040-56,715) | 1.00 | 1.00 | 3/3/3 |
| open_same | 5 | 55,554 (54,426-56,737) | 55,770 (54,595-56,248) | 55,819 (54,772-56,171) | 1.00 | 1.00 | 4/3/3 |
| stat_sep | 5 | 78,870 (76,819-79,247) | 79,027 (77,157-79,809) | 79,071 (77,356-79,626) | 1.00 | 1.00 | 3/3/3 |
| stat_same | 5 | 78,053 (75,935-78,628) | 77,855 (76,167-78,023) | 77,739 (76,155-78,167) | 1.00 | 1.00 | 3/2/3 |
| rw_sep | 5 | 112,258 (111,383-113,876) | 112,418 (109,149-114,682) | 112,614 (111,110-114,094) | 1.00 | 1.00 | 2/5/3 |
| rw_same | 5 | 113,301 (112,988-114,269) | 112,470 (110,605-114,662) | 112,859 (111,121-114,972) | 0.99 | 1.00 | 1/4/3 |
| pipe_self | 5 | 108,981 (106,917-111,057) | 109,238 (106,166-109,522) | 109,279 (107,535-109,924) | 1.00 | 1.00 | 4/3/2 |
| pipe_pp | 5 | 37,813 (37,173-38,216) | 37,522 (37,247-38,029) | 37,757 (37,524-38,142) | 0.99 | 1.00 | 3/2/2 |
| mmap | 5 | 134,900 (130,482-135,916) | 121,124 (118,595-123,067) | 116,394 (113,992-117,209) | 0.90 | 0.86 | 4/4/3 |
| mmap_touch | 5 | 75,646 (74,070-76,605) | 70,690 (69,370-72,035) | 69,382 (67,381-70,389) | 0.93 | 0.92 | 3/4/4 |
| futex_nowait | 5 | 391,093 (380,327-395,321) | 386,224 (380,219-394,219) | 386,892 (379,450-393,221) | 0.99 | 0.99 | 4/4/4 |
| futex_pp | 5 | 41,981 (41,817-42,519) | 42,044 (41,926-42,540) | 41,636 (41,162-42,201) | 1.00 | 0.99 | 2/1/2 |
| sock_self | 5 | 85,336 (82,822-86,317) | 85,017 (83,725-85,294) | 85,203 (83,483-86,160) | 1.00 | 1.00 | 4/2/3 |
| sock_pp | 5 | 31,674 (31,200-31,947) | 31,692 (31,201-31,888) | 31,658 (31,209-31,886) | 1.00 | 1.00 | 2/2/2 |
| thread_cs | 5 | 8,480 (8,263-8,594) | 7,997 (7,646-8,209) | 7,355 (7,167-7,543) | 0.94 | 0.87 | 4/7/5 |
| fork | 5 | 4,516 (4,467-4,565) | 4,468 (4,268-4,527) | 4,378 (4,166-4,414) | 0.99 | 0.97 | 2/6/6 |


## The emulator ceiling (this changes how the table must be read)
`getpid` gets SLOWER with more vCPUs (x4 = 0.55) although the kernel code path is a handful of per-task stores and one global `fetch_add`.  I tested the causes:
* Control `spin` (user-mode arithmetic, no exception), steady state, smp4: N=1 1.78 M/s, N=2 3.56 M/s, N=4 7.09 M/s = 4.0x (perfect).  (The very first op of a
  boot, and the first `spin` run in E1, is ~3x slow: TB translation / warm-up; keep that in mind for the first row of any boot.)  So the host scales.
* Removing the kernel's only global write on that path (`SYSCALLS.fetch_add`, syscall/mod.rs:43) by patching the 4 instructions of the ldxr/stxr loop out of a copy of the
  image (`Image.nosysc`, byte patch at Image file offset 0x88ff8 = ELF vaddr 0xffffffff80088ff8: ldxr replaced by `b +16`): getpid 700k / 453k / 365k for N=1/2/4,
  unchanged.  So it is not that counter.
* The same ceiling for any op that is just exceptions: getpid x1, futex_nowait x1, rw_sep x2, pipe_self x2, sock_self x2 syscalls per iteration at N=4 give
  379k, 376k, 347k, 387k, 362k exceptions/s: a constant ~350-390k exceptions/s TOTAL on this host, whatever the kernel does between them (and 2.0x of the N=1 rate
  of rw/pipe/sock is exactly this ceiling, not kernel scaling).  Per-process vs per-thread makes no difference (E1b: `getpid/proc` 698k, 463k, 370k).
* `strace -f -c -e trace=futex` on the QEMU process, getpid, 200000 iterations per thread: N=1: 2989 host futex calls (620 errors) for 200k guest syscalls;
  N=4: 202264 host futex calls (76423 errors) for 800k guest syscalls.  The host-side mutex is contended per guest exception.  This matches the well-known
  structure of QEMU 8.2 TCG: `cpu_handle_exception()` calls `do_interrupt` under the big QEMU lock (BQL) - I could not look at the QEMU source here, so
  "BQL" is an inference from the futex counts + the constant ceiling, not a proof.
  Consequence: for ops whose total exception rate at N=4 is near ~380k/s the speedup shown is an emulator property; it can neither prove nor disprove kernel scalability.
  Ops far below the ceiling (open ~116k/s, stat 75k/s, fork, thread_cs, mmap_touch 3 exceptions x 31k = 93k/s) are real kernel (or TLB-emulation) limits.
* `-smp 1` shows no speedup (1.00) for every op (time slicing), and N=1 on smp1 is 5-25% faster than N=1 on smp4 (e.g. open 56.4k vs 49.9k, stat 78.9k vs 67.2k,
  rw 112k vs 89k): the 4-vCPU configuration pays for the other vCPUs (IPIs on wakeups, BQL, 4 timer tick streams).  Real baseline for "scaling efficiency" is smp1 N=1.
* Noise: spread (max-min)/median between the 5 boots is 1-12% for almost every cell (see table), up to ~19-23% for futex_nowait N=2 and mmap N=4 in the shorter E1 runs.
  Differences below ~10% are not significant.

## Result 2: which resource limits the non-scaling ops (controlled experiments)
E1 = same ops with 1/4 of the iterations (50000), 3 boots alternating thread-mode / process-mode (`mode=proc`: the N units are N forked processes, so no per-process lock
(Mm.inner, FdTable, Process.fs/rlimits/files) is shared; the objects are inherited).  smp4.
### E1a threads in one process (div=4 iterations, smp4, 3 reps)
| op | reps | N=1 ops/s (min-max) | N=2 ops/s | N=4 ops/s | x2 | x4 | spread% N=1/2/4 |
|---|---|---|---|---|---|---|---|
| spin | 3 | 697,749 (697,483-698,595) | 3,555,837 (3,549,071-3,567,245) | 7,083,062 (7,070,816-7,105,789) | 5.10 | 10.15 | 0/1/0 |
| getpid | 3 | 693,576 (662,150-698,543) | 459,756 (451,843-463,031) | 373,471 (366,719-394,963) | 0.66 | 0.54 | 5/2/8 |
| open_sep | 3 | 53,095 (53,088-54,292) | 58,080 (56,552-59,830) | 57,663 (57,659-59,201) | 1.09 | 1.09 | 2/6/3 |
| open_same | 3 | 52,647 (52,001-52,694) | 59,819 (57,003-59,998) | 57,897 (57,404-58,428) | 1.14 | 1.10 | 1/5/2 |
| stat_sep | 3 | 74,031 (72,103-74,063) | 75,991 (75,804-78,738) | 73,760 (72,936-75,609) | 1.03 | 1.00 | 3/4/4 |
| rw_sep | 3 | 104,099 (99,689-105,883) | 149,239 (143,626-149,782) | 176,447 (175,604-176,625) | 1.43 | 1.69 | 6/4/1 |
| pipe_self | 3 | 99,096 (94,620-101,261) | 141,445 (132,455-143,160) | 197,705 (194,733-203,279) | 1.43 | 2.00 | 7/8/4 |
| mmap | 3 | 128,360 (119,045-128,466) | 154,151 (150,124-154,276) | 134,731 (127,870-145,130) | 1.20 | 1.05 | 7/3/13 |
| mmap_touch | 3 | 38,531 (37,945-38,766) | 34,612 (34,342-34,941) | 28,605 (28,387-29,285) | 0.90 | 0.74 | 2/2/3 |
| futex_nowait | 3 | 350,211 (322,198-362,728) | 470,963 (403,543-505,852) | 373,769 (371,973-379,641) | 1.34 | 1.07 | 12/22/2 |

### E1b N separate processes (mode=proc), same iterations
| op | reps | N=1 ops/s (min-max) | N=2 ops/s | N=4 ops/s | x2 | x4 | spread% N=1/2/4 |
|---|---|---|---|---|---|---|---|
| spin/proc | 3 | 828,384 (756,397-969,939) | 3,576,210 (3,569,608-3,578,430) | 7,104,841 (7,091,629-7,132,138) | 4.32 | 8.58 | 26/0/1 |
| getpid/proc | 3 | 697,821 (685,159-699,890) | 462,965 (455,198-479,619) | 369,558 (364,369-376,119) | 0.66 | 0.53 | 2/5/3 |
| open_sep/proc | 3 | 50,637 (46,669-50,750) | 62,387 (61,164-64,071) | 57,283 (56,227-58,398) | 1.23 | 1.13 | 8/5/4 |
| open_same/proc | 3 | 52,414 (51,392-53,343) | 62,863 (62,346-64,279) | 58,873 (57,366-60,191) | 1.20 | 1.12 | 4/3/5 |
| stat_sep/proc | 3 | 72,977 (71,981-74,676) | 83,944 (80,711-85,578) | 75,435 (72,771-75,956) | 1.15 | 1.03 | 4/6/4 |
| rw_sep/proc | 3 | 105,377 (101,481-105,817) | 150,074 (147,830-154,625) | 176,792 (175,277-179,801) | 1.42 | 1.68 | 4/5/3 |
| pipe_self/proc | 3 | 99,287 (98,935-99,776) | 139,832 (137,918-160,548) | 199,896 (195,807-200,976) | 1.41 | 2.01 | 1/16/3 |
| mmap/proc | 3 | 125,451 (110,622-126,464) | 219,953 (183,738-223,327) | 189,354 (187,389-195,356) | 1.75 | 1.51 | 13/18/4 |
| mmap_touch/proc | 3 | 36,934 (34,646-37,872) | 39,502 (39,116-43,102) | 38,052 (37,763-38,113) | 1.07 | 1.03 | 9/10/1 |
| futex_nowait/proc | 3 | 357,016 (350,077-358,676) | 441,598 (437,153-485,965) | 375,862 (373,013-376,857) | 1.24 | 1.05 | 2/11/1 |


Reading of E1 (differences below ~10-15% are noise here):
* open_sep/open_same/stat_sep: the same ~58k/s (open) and ~75k/s (stat) at N=2 and N=4 in threads, in processes, on the same file and on separate files.  So it is neither a per-process
  lock, nor the per-inode/per-directory locks (same file = same Dir.entries and FileData.cache: no difference), but a GLOBAL resource used by every open: the kernel heap
  (see sampler below), possibly together with the emulator exception ceiling.  Not scaling at all (x4 = 1.1) is also what x86's BKL gives, but here for a different reason.
* mmap: threads x4 = 1.05, processes x2 = 1.75 / x4 = 1.51 (189k x 2 exceptions = 379k/s = the ceiling): the per-process `Mm.inner` lock is what stops threads of one process
  (4 threads mmap/munmap the same address space); across processes mmap scales until the emulator ceiling.
* mmap_touch (one page fault per iteration): threads x4 = 0.74 (sampler: 26% of all samples spinning on Mm.inner in mmap/munmap/fault), processes x4 = 1.03: even without a shared mm it does
  not scale and the sampler (below) shows NO lock spinning, but `Mm::zap` (munmap: `tlbi vae1is; dsb ish`) + the zeroing `memset` at the top: the inner-shareable TLB invalidation
  of QEMU TCG (a synchronised flush of every vCPU's TLB) - an emulator cost the kernel pays per unmapped page; on real hardware it is a cheap-ish broadcast.  Not a kernel lock.

## Result 3: where do the vCPUs wait (sampling profile; no kernel change)
Tool: `prof/sampler.py` talks the GDB remote protocol to QEMU (`-gdb tcp::PORT`), stops the VM about every 0.5 s (60 stops x 4 vCPUs = 240 samples per run), reads x0-x30/PC/CPSR of every
vCPU, `prof/analyze.py` maps the PC with `nm -S` of `tgt/.../pomelo-arm64` (same build as Image.acv).  A sample counts as "waiting" when the PC lies in the retry loop of `Spinlock::lock`
(`isb` followed by `ldaxr`; the out-of-line `Spinlock<T>::lock` functions and the inlined copies in alloc/dealloc/mmap/... look the same); the lock is named by the static lock whose address is in a
register when there is one, else by the function that inlined the lock.  Limits: the stop is serviced at translation-block boundaries, so the profile is TB-weighted, not time-weighted
(the user-mode share is exaggerated: ~50-90% "user" even for kernel-bound loops; only ratios WITHIN the kernel part and "which lock" are meaningful); 240 samples per run = +-6% absolute at 1 sigma
per category; one run per op (not repeated).  Observer effect: stops perturb throughput.  `perf` is not usable (perf_event_paranoid=4), no QEMU plugins in this build.

| workload (N=4, smp4) | waiting (spin) share of all samples | where / which lock |
|---|---|---|
| open_sep | 7% and 15% (two runs) | 100% in the kernel heap `alloc`/`dealloc` (`heap::HEAP`), callers fs::resolve, fs::open_at, finish_grow (Vec growth), jail_path; plus 35-40% of all samples inside alloc/dealloc without spinning (critical section + lock hand-over) = ~half of the kernel-state samples |
| open_same | 9% | heap alloc/dealloc (callers fs::walk, resolve, open_at) |
| stat_sep | 4% | heap alloc/dealloc (resolve, cwd) |
| open_sep processes | 5% | heap alloc/dealloc again (so not a per-process lock) |
| mmap_touch threads | 26% | Mm.inner (inlined in `procops::munmap` 13%, `procops::mmap` 10%, `Mm::fault` 2.5%) |
| mmap_touch processes | 0% | none; `Mm::zap` 27%, memset 9% (TLBI + page zeroing) |
| thread_cs | 9% | Mm.inner in munmap (5.8%: thread stacks), Mm read/write, SCHED/futex TABLE in `futex::wait` (0.4%) |
| fork | 23% | `task::do_clone` 16.7% (an inlined non-static lock: the parent's per-process locks, most likely `Mm.inner` through `Mm::fork`; not identified for sure), Mm::fault 4.6%; also memset 18% (page-table / COW zeroing) |
| futex_pp (4 pairs) | 4% | `sched::wake` 1.7% and `sched::schedule` 1.7% (SCHED, with futex TABLE held at the same time), futex::wake_key 0.4% |
| getpid, futex_nowait, rw_sep, pipe_self, sock_self | 0% | no lock waiting: emulator exception ceiling |

So: with 4 vCPUs the dominant kernel lock is the HEAP lock (VFS ops), then the per-process address-space lock (threads), then SCHED (only visible in the wake/sleep ping-pong ops, 2-4% at 4 CPUs;
it will grow with CPU count since it is one lock for the whole machine and is held across the whole context switch).  FRAMES, FUTEX TABLE, POLL_WQ, CONNS, WX_LOCK, ROOT, MOUNTS did not show up in any sample.

## What I could not determine
* Real hold times / lock wait times (the kernel has no lock statistics and QEMU has no cheap way to get them): hold-time classes in LOCKS.md are from reading code.
* Whether the exception ceiling is the BQL (inference only; see above), and therefore how much of the open/stat flatness (58k/s x 2 syscalls = 116k exceptions/s, far below the ceiling but with
  contended host mutex traffic) is the HEAP lock and how much is emulator coupling.  A kernel experiment (per-CPU heap cache, plan item 1) is the clean test; it was out of scope (no kernel rebuild).
* Scaling beyond 4 vCPUs, and anything on real hardware (cache-line bouncing of the global atomics and the non-queued spinlock only shows on hardware).
* The effect of IRQ masking on scalability (cannot be toggled without a kernel change); only reasoned: tick latency is bounded by the longest IRQ-off hold (zap/UART/context switch).
* fork's `do_clone` lock identity; mmap N=4 in thread mode is partly noise (spread 23% in E1).
* The x86 report was not available to me; my x86 statements come from reading `/home/pake/pomelo-src/pomelo/src` (see the plan file).

## Comparison with x86 (read from /home/pake/pomelo-src/pomelo/src, design only)
* x86: `syscall_handler` (syscall/mod.rs:109) first tries `fast::syscall` = lock-free getpid/gettid/getppid/getuid.../read/write/pread/pwrite/lseek/fstat/close/futex
  (syscall/fast.rs:117-170); everything else (open, stat, mmap, clone, exit, wait4, pipes' blocking paths) takes the big kernel lock (`sync::bkl::lock()`, mod.rs:118),
  being narrowed step by step.  Run queue: one global `RUNQ: Spinlock<BTreeMap>` (task/mod.rs:630): same single-queue design as arm64's `SCHED`.
  Lock order documented in sync.rs:29 (bkl > process table > Process.mm RW > Process.files > object locks > RUNQ > frame allocator/heap).
* arm64 has no BKL: open+close did NOT get slower with more vCPUs here (x2 1.13, x4 1.16, never < 1; BKL hand-off makes x86 open+close slower than 1 core).  But it does not speed up either:
  the arm64 limit is not one named lock but the kernel heap lock that every path-walking syscall hits 10-40 times, plus (threads of one process) Mm.inner.
  So "remove the BKL" has no arm64 counterpart; the arm64 equivalent of the x86 `fast.rs` is already the default for fd I/O (rw/pipe/socket are lock-light), and the
  arm64 weakness is allocation-heavy metadata paths and process/thread lifecycle (thread_cs x4 1.33, fork x4 1.27).
* arm64 locks mask IRQs (x86 kernel code runs with IRQs off anyway), the arm64 lock has no deadlock watchdog/TLB-shootdown service in its spin loop (x86's has), and is not fair on either.

## Plan (ranked by benefit/risk; none implemented; estimates are reasoning, not measurements)
Order of work for after the integrator lands.  "Hunks" are the places in `sec2/ac/pomelo/arm64/src` (heap = `pomelo/src/mm/heap.rs`, shared with x86).
1. Cut allocations in path resolution and per-syscall helpers (VFS).  Why: ~30 heap allocs per openat (String join in `resolve`, `VecDeque<String>` + `Vec<(String,Arc<Inode>)>` in `walk`, `jail_path()` and `cwd()`
   String clones, `path_arg`, `File.path` String, `base_of`).  Do: walk over `&str` slices with a fixed `[ (&str,&Arc<Inode>); 16 ]` stack / SmallVec, `Arc<str>` for cwd/root/File.path, no clone when path is absolute.
   Benefit: single-thread open/stat +30-50% (guess) and HEAP lock rate / 5-10; this is the cheapest way to move the measured open/stat ceiling.  Risk: medium (symlink/jail/".." semantics of `walk`; the fuzzers
   m33 and the FS tests cover it).  Hunks: fs/mod.rs:865-1035 (jail_path, walk, resolve, resolve_parent), syscall/fsops.rs:21-56 (cwd, umask, path_arg, base_of), fs/mod.rs `File::new`.
2. Per-CPU magazine in front of the kernel heap.  Why: `HEAP` is THE lock seen by the sampler.  Do: an arm64-side `GlobalAlloc` wrapper (mm/shared/mod.rs, not heap.rs, so x86 is untouched) with, per CPU, a small stack of
   free blocks per size class (<= 512 B), refill/flush in batches of 16-32 under HEAP (IRQs masked while touching the per-CPU array; blocks freed on another CPU just join that CPU's magazine).  Benefit: HEAP acquisitions / ~16;
   expected: open/stat x4 from 1.1 to 2-3 at 4 vCPUs, higher on hardware.  Risk: medium: memory accounting (`used`, `cached`, `/proc/meminfo`), `dealloc` sanity checks (`contains`), OOM when magazines hoard (cap them),
   allocation from IRQ context (tick) fine if IRQs are masked during access.  Hunks: mm/shared/mod.rs, heap.rs:405-410 (`alloc`/`dealloc` entry points only, via a cfg) and `used()/grown_frames` readers.
3. Narrow `Mm.inner` (threads of one process): (a) in `unmap_locked`/`zap`: collect PTEs and frames under the lock, drop it, then `tlbi` + `free_frame` (the frames must still be freed AFTER the flush: keep that order);
   (b) page-fault path: look up the VMA under the lock, install the PTE with a compare-exchange on the leaf PTE after dropping it (re-check `gen_`), (c) a read/write lock or seqlock for VMA lookups (`with_page`, `with_word`, futex `key()`, copy_{to,from}_user slow path).
   Why: threads mmap_touch x4 = 0.74 with 26% of samples spinning; thread_cs and fork spin here; every futex and every uaccess slow path takes it.  Benefit: multi-threaded programs (any server) get fault/mmap/munmap scaling; IRQ-off windows (zap holds IRQs off over a TLB broadcast)
   shrink.  Risk: high-ish (stale-translation / use-after-free races: the comment at uvm.rs:544 explains the order), needs the W^X and m31 kernel-integrity tests.  Hunks: mm/uvm.rs:519-600 (unmap_locked/zap/release), 1020-1160 (fault), 1243 (fork), 602-700 (mmap), 454-470.
4. `fs::notify()` / POLL_WQ: keep an atomic count of waiters on POLL_WQ and return without taking its lock when it is 0 (register the sleeper before it evaluates its condition, SeqCst); longer term per-file wait lists for poll/epoll instead of
   one global queue woken on every pipe/socket/signal/console event (thundering herd with many pollers).  Benefit: removes a global lock from every pipe/socket/signal operation (not visible in the 4-vCPU samples: tiny hold), and the O(pollers) wake storm.
   Risk: low for the counter (lost-wakeup ordering must be right), medium for per-file lists.  Hunks: fs/mod.rs:121-125, fs/epoll.rs:103,154, fs/inotify.rs:162, signalfd.rs:33, timerfd.rs:88, tty.rs, touch.rs:430, gps.rs, ir.rs, fbdev.rs:145.
5. Per-CPU run queues for SCHED.  Why: one lock for the whole machine, held across the whole context switch (FP save/restore + TTBR switch inside `lock_leak`); only 2-4% of samples at 4 vCPUs, but it is the lock that gets worse with CPU count
   and every wake/block/clone/exit goes through it.  Do: `[Spinlock<VecDeque>; MAX_CPUS]` + `last_cpu` hint in Task, wake pushes to the waker-selected CPU (previous CPU if idle else current), idle CPUs and the tick steal from the longest queue,
   `QUEUED` per CPU; keep the `oncpu`/lock-leak hand-off protocol per queue; keep a global fallback for affinity.  Benefit: futex/pipe/socket ping-pong and thread create/exit; unmeasurable under the emulator ceiling, expected to matter at >= 8 CPUs.
   Risk: high (lost wake-ups, migration vs `oncpu`, the stall detector, `kick_idle`).  Hunks: sched.rs:58-200 (SCHED, spawn, wake, schedule, finish_switch, idle_loop), task.rs spawn paths, smp.rs idle bring-up.
6. Mount lookup without the lock: `fs::cross()` locks MOUNTS and scans all mounts for every path component and `root()` locks ROOT.  Do: an `is_mountpoint: AtomicBool` bit in `Inode` (set by mount_on, cleared by umount) so non-mount components skip MOUNTS entirely;
   `ROOT` as an `AtomicPtr`/OnceCell.  Benefit: 2 lock round trips per component removed (small after item 1, nothing else global in the walk).  Risk: low.  Hunks: fs/mod.rs:792-840, `Inode` struct (:219).
7. Futex table: 64-256 hash buckets each with its own Spinlock instead of one `BTreeMap` (and a per-bucket waiter count so FUTEX_WAKE without waiters - the common mutex unlock - does not lock or allocate).  Benefit: futex-heavy
   programs and every thread exit (`wake_addr` on the child tid); BTreeMap node alloc/free removed from the lock.  Risk: low-medium (REQUEUE two-bucket lock order, PI futexes).  Hunks: futex.rs:41-170 (+ requeue/wake_op/pi code below).
8. Per-CPU counters instead of global atomics: `SYSCALLS` (syscall/mod.rs:22,43), `SWITCHES`, `QUEUED`, secstat; cache-line aligned, summed on read.  Benefit: nothing measurable under QEMU (I removed SYSCALLS and getpid did not change), real on hardware (one
   bouncing line per syscall).  Risk: trivial.
9. Per-process fd/fs/rlimit state without locks on the read side: `Process.files` (Spinlock<Arc<FdTable>>) + `FdTable.slots` lock + `Process.fs` (two nested locks, String clone) + `rlimits` lock are 4-5 lock round trips and 2 Arc refcount RMWs per fd syscall of a multi-threaded
   process.  Do: `ArcSwap`-style pointer or `RwLock` with a read fast path, fixed-size slot array of `AtomicPtr` for fd < 64, rlimit/umask/cwd read from atomics/`Arc<str>`.  Benefit: multi-threaded I/O servers; invisible in my benchmarks (the threads were not limited by these: rw_same/rw_sep scale to the ceiling).
   Risk: medium (close/dup races).  Hunks: task.rs:210-233, fs/mod.rs:1484-1600 (FdTable), syscall/fsops.rs files()/cwd()/umask()/nofile_limit().
10. Lock hygiene / moving work out of IRQ-masked sections (cheap, mostly latency): (a) split `Spinlock` into irq-safe and plain; the plain one (Dir.entries, FileData.cache, FdTable, Mm.inner, Process.*, per-socket) needs no `irq_save` (saves 2 sysreg accesses per lock) and, together with a
    `debug_assert!(!in_irq())`, removes IRQ-off time from the long sections; (b) `Mm::zap` TLBI+free off the lock (item 3); (c) UART output outside the console LOCK (write into KMSG then drain with IRQs on / per-CPU buffer); (d) `tcp::scan`
    (tcp.rs:1294) clones all conns under CONNS: iterate in chunks; (e) `TIMERS` is a sorted Vec with `remove(0)` and an O(n) `retain` in `cancel_timers`: use a BinaryHeap/timer wheel with lazy cancellation; (f) `FdTable::alloc` is an O(open fds) scan: keep a lowest-free hint;
    (g) replace the test-and-set loop by a ticket lock (fairness) or `wfe`/`sev` waiting (QEMU: fewer host CPU cycles burned by spinning vCPUs).  Risk: (a) medium (a lock used from an IRQ by mistake deadlocks), the rest low.
Suggested order: 1 -> 2 -> 4 -> 6 (all small, measurable with m38 open/stat) -> 3 -> 7 -> 8/9/10 -> 5.  After each step re-run `ktest m38` (smp1 N=1 is the efficiency baseline; do not trust x2/x4 above ~2.0 for syscall-light ops because of the emulator ceiling).
