# Scalability numbers of pomelo/arm64 (Image.acv = sec2/ac build), QEMU 8.2.2 TCG, multi-threaded TCG

## Method
* Benchmark: new ktest group `m38` = `utest/ktest_scale.rs` (copy in this directory; hook patch `ktest_m38_hook.patch` = 3 lines in ktest.rs:
  the `matches!` list, the dispatch and the `include!`).  Built from the private copy `sec2/lock/src` (a copy of sec2/ac), no kernel file touched,
  `sec2/ac` and `pomelo-src` untouched.  NOTE: `arm64-build-utest.sh` decides "up to date" by comparing only with `ktest.rs`;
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
* The x86 report was not available to me; my x86 statements come from reading `pomelo-src/pomelo/src` (see the plan file).

## Comparison with x86 (read from pomelo-src/pomelo/src, design only)
* x86: `syscall_handler` (syscall/mod.rs:109) first tries `fast::syscall` = lock-free getpid/gettid/getppid/getuid.../read/write/pread/pwrite/lseek/fstat/close/futex
  (syscall/fast.rs:117-170); everything else (open, stat, mmap, clone, exit, wait4, pipes' blocking paths) takes the big kernel lock (`sync::bkl::lock()`, mod.rs:118),
  being narrowed step by step.  Run queue: one global `RUNQ: Spinlock<BTreeMap>` (task/mod.rs:630): same single-queue design as arm64's `SCHED`.
  Lock order documented in sync.rs:29 (bkl > process table > Process.mm RW > Process.files > object locks > RUNQ > frame allocator/heap).
* arm64 has no BKL: open+close did NOT get slower with more vCPUs here (x2 1.13, x4 1.16, never < 1; BKL hand-off makes x86 open+close slower than 1 core).  But it does not speed up either:
  the arm64 limit is not one named lock but the kernel heap lock that every path-walking syscall hits 10-40 times, plus (threads of one process) Mm.inner.
  So "remove the BKL" has no arm64 counterpart; the arm64 equivalent of the x86 `fast.rs` is already the default for fd I/O (rw/pipe/socket are lock-light), and the
  arm64 weakness is allocation-heavy metadata paths and process/thread lifecycle (thread_cs x4 1.33, fork x4 1.27).
* arm64 locks mask IRQs (x86 kernel code runs with IRQs off anyway), the arm64 lock has no deadlock watchdog/TLB-shootdown service in its spin loop (x86's has), and is not fair on either.

## Plan (ranked by benefit/risk; items 1, 2, 4, 6 and 8 are implemented, see "Implemented" at the end; the estimates are reasoning, not measurements)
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


## Implemented (round 2: plan items 1, 2, 4, 6, 8 and the small-I/O buffer; measured against the original tree)

Everything below is in the tree `lock2` (= the main tree at 2bc8cbb plus these changes).  Nothing was reverted: every step helped or was neutral and kept all tests green.
Images compared (all built from the same tree, `./build-arm64.sh`): **base** = unchanged; **step 1** = path-resolution allocations; **step 2** = step 1 + per-CPU heap cache
(`heap.pcpu=0` on the kernel command line switches the cache off in the same image: "cache off"); **step 3** = step 2 + the low-risk items.

### What changed
1. **Fewer heap allocations in the VFS paths** (`fs/mod.rs`, `syscall/fsops.rs`, `uaccess.rs`, `task.rs`, `exec.rs`, `fs/procfs.rs`).
   * `fs::walk`/`resolve` rewritten around a `Walker`: path text is walked as `&str` slices (symlink targets are frames over the symlink inode, no `VecDeque<String>`), the entry
     stack is inline for the first 16 components (`PStack`, spills to a `Vec` beyond), the normalised path is ONE `String` built in place (and not at all for `resolve_inode()`,
     used by the stat family, faccessat, readlinkat, utimensat and statfs, which only need the inode).  `..` pops by truncating that string; a chroot is the first `depth`
     entries, so "back to the root" is a truncate instead of a clone.  Semantics unchanged (checked below).
   * `FsState.cwd/root` are `Arc<str>` (a lookup takes a reference count, not a copy), `Process::with_fs()` reads them without cloning the `Arc<Spinlock<FsState>>`,
     `base_of()` borrows the directory fd's path (`Base` enum), `path_arg()` reads the user string into an inline buffer (`uaccess::SStr`, 160 bytes, spills to a `Vec`; same 4096/ENAMETOOLONG/EINVAL rules),
     `File::with_path()` takes over the already built path string, `readlinkat` no longer clones the target.
   * `read/write/pread64/pwrite64`: the bounce buffer is on the stack up to 256 bytes (`IoBuf`), zeroed as before; the secret-wipe of `wipe_write_buf()` files is unchanged.
2. **Per-CPU free-block cache in front of the global heap** (`mm/shared/mod.rs`, `mm/shared/heap_hooks.inc`, `build.rs`, `sched.rs` idle flush, `main.rs`).
   * `pomelo/src/mm/heap.rs` is NOT edited.  It declares its own `#[global_allocator]`, and a crate can have one, so `pomelo/arm64/build.rs` derives `$OUT_DIR/heap_raw.rs` from it
     (drops that one line and the `//!` docs, appends `heap_hooks.inc`: batch alloc/free under one lock acquisition, a lock-free copy of the region list); it fails the build if the
     attribute is not found exactly once.  The cost: the arm64 build now compiles one host program, so it needs a host `cc` (BUILD.md, build-arm64.sh updated).
   * Per CPU and per size class (16..512 B in steps of 16, the heap's own small classes) a stack of free blocks; `alloc`/`dealloc` touch it with IRQs masked (+ compiler fences), no lock and no
     atomic read-modify-write; refill/flush move 4..16 blocks (about 2 KiB) per global-lock acquisition, a class holds at most 2 batches (<= 4 KiB, ~100 KiB per CPU worst case).
     Allocation from IRQ context is safe (IRQs are masked inside; a `busy` flag sends a recursive call, e.g. from a panic inside the section, straight to the heap).  A block freed on another CPU
     joins the freeing CPU's stack.  A CPU that was idle for two ticks gives everything back (`flush_cpu` from `sched::tick_hook`).  Larger or over-aligned requests, and everything with `heap.pcpu=0`, go to the heap as before.
   * Accounting and checks: `heap::used()` subtracts the blocks parked in the stacks (the leak checks of the self-test / `/proc/meminfo` count as before); `grown_frames()` unchanged; the heap's
     `dealloc` checks (16-byte alignment, pointer inside a heap region) are repeated against a seqlock copy of the region list on every free, and a double free of the block on top of a stack panics (the heap's
     own small cache never detected that).  No zeroing/poisoning existed before and none was added or removed (contents are untouched except the 8-byte link, exactly like the heap's cache);
     secrets are still wiped by their owners (`secstat::wipe`, `wipe_write_buf`).
   * `/proc/heapstat` (mode 0444): used, allocs, deallocs, global-lock acquisitions, cache hits/refills/flushes, cached bytes, uncached allocations by size.
3. **Low-risk items**: `WaitQueue` keeps an announced-waiter count (`wait_until` announces + full fence BEFORE it evaluates the condition, wakers fence AFTER changing state and skip the lock when the count is 0:
   `fs::notify()`/POLL_WQ and every pipe/socket/signal wake without a poller no longer touches a lock); `fs::cross()` skips the mount table (and its lock) for every directory without the new `Inode.mounted` flag and `fs::root()` is a
   lock-free load (`ROOT` is an `AtomicPtr`, set once); `SYSCALLS` and `SWITCHES` are per-CPU counters (summed on read; `SYSCALLS` was never read).  Plan items 3, 5, 7, 9 and 10 were not attempted.

### Verification of the semantics (nothing weakened)
* **Differential test of the path walker**: a special kernel build (`docs/lock-scaling/walkdiff/`: the OLD `resolve` copied next to the new one, `/proc/walkdiff`) fed by `ktest p-walkdiff` (utest/ktest_heap.rs):
  120,072 random paths x 3 results compared (old `resolve` vs new `resolve` vs new `resolve_inode`: inode identity, normalised path, errno): 0 differences.  Tree: nested dirs, ~25 symlinks (relative, absolute, loops, 40/41/45-link chains,
  link to a link to ".."), 255/256-byte names, `..` chains, trailing slashes, a dir without search permission, a 0600 dir; bases include symlinks, missing paths and "/w/a/.."; as root, as uid 1000, and in five chroots (one chosen through a symlink);
  outcome mix of the old implementation: 48.0k OK, 62.6k ENOENT, 6.1k ENOTDIR, 3.1k ELOOP, 0.3k EACCES, 11 ENAMETOOLONG.  /proc paths are compared by path (dynamic inodes are new on every lookup).
* New tests, group `m39` (4 cases in `arm64-user-test.py`: smp4, smp1/a72/gic2, smp3/gic2, smp4 with `heap.pcpu=0`; 38-39 checks each): 4 threads x 4000 random-size kernel buffers (1..6000 B), 2 producer + 2 consumer threads
  over datagram socketpairs (blocks allocated on one CPU, freed on another; payload pattern checked), global-lock acquisitions < 1/4 of the heap calls, cache hit rate, `cached_bytes` < 16 KiB after the CPUs went idle, no heap/frame
  leak, 6000 lookups without a leak; path edge cases (40 symlinks OK / 41st ELOOP, 4096-byte path OK / 4097 ENAMETOOLONG, 255/256-byte names, 40 nested directories and `..` back out, chdir/getcwd/openat(dirfd)/readlinkat, chroot with absolute
  and `..` symlinks, `..` above the root, a directory fd opened outside the jail, uid 1000 denied on a 0700 directory in a symlink / `..` / direct walk); a poll/epoll ping-pong that fails on any 5 s timeout (lost wake-up).
  The path checks pass unchanged on the ORIGINAL image (they pin the old behaviour).
* Suites: `./run-arm64-tests.sh all`: virt 19/19, a53 9/9, pi: the 4 cases that need no busybox pass (the 3 busybox cases cannot run here, as before);
  user suite `arm64-user-test.py --jobs 3`: 84 cases / 3838 checks (80 / 3683 before + the 4 m39 cases) all pass; with the step-1-only image the old 80 cases / 3683 checks passed too.

### Result A: allocations and global heap lock acquisitions per call (deterministic; `ktest p-heapcnt`, `-smp 1`, per call, steady state)
| call | base: allocs / lock acq. | step 1 | step 1+2 | all |
|---|---|---|---|---|
| openat+close /tmp/bench | 14 / 28 | 3 / 6 | 3 / **0** | 3 / 0 |
| openat+close /tmp/a/b/c/d/e/f/g (7 components) | 23 / 46 | 3 / 6 | 3 / 0 | 3 / 0 |
| stat /tmp/bench | 11 / 22 | **0** / 0 | 0 / 0 | 0 / 0 |
| stat /tmp/a/b/c/d/e/f/g | 20 / 40 | 0 / 0 | 0 / 0 | 0 / 0 |
| pwrite or pread 16 B | 1 / 2 | 1 / 2 | 1 / 0 | 0 / 0 |
| mmap+munmap 4 KiB | 1 / 2 | 1 / 2 | 1 / 0 | 1 / 0 |
| pipe2 + 2 x close | 8 / 16 | 8 / 16 | 8 / 0 | 8 / 0 |
| fork+exit+wait | 25 / 50 | 23 / 46 | 23 / 16 | 23 / 16 |
| fork+exec(/init)+wait | 76 / 152 | 67 / 134 | 67 / 24 | 67 / 24 |
(The remaining 3 allocations of an open are the file path string, `Box<InodeFile>` and `Arc<File>`.  fork/exec keep 16 / 24 acquisitions because their larger blocks (> 512 B: task, mm, page-table bookkeeping) are not cached.)
Under the 4-thread stress of m39 the cache turned 107k heap calls into 5.7k lock acquisitions (5%), 1.4k refills, 1.3k flushes.

### Result B: instruction counts (`-icount shift=0`, `ktest p-bench`, uid 0; 1 ns = 1 instruction; deterministic except fork +-1500)
| call | previous baseline | base (re-measured, identical) | step 1 | step 1+2 | cache off | all (final image) |
|---|---|---|---|---|---|---|
| getpid | 247 | 247 | 247 | 247 | 247 | 254 |
| openat+close | 5667 | 5667 | 3987 (-30%) | 3957 | 4203 | 3822 (-33%) |
| stat | 4708 | 4708 | 2793 (-41%) | 2793 | 2793 | 2672 (-43%) |
| pread 16 B | 962 | 962 | 1012 | 1002 | 1084 | 944 (-2%) |
| pwrite 16 B | 1165 | 1165 | 1215 | 1205 | 1287 | 1147 (-2%) |
| mmap+munmap | 3183 | 3183 | 3233 | 3223 | 3305 | 3239 (+1.8%) |
| fork+exit+wait | ~80100 | 80401 | 82463 | 82619 | 84347 | 82219 (+2.3%, inside the +-1500 noise band, not significant) |
| pipe round trip | 5587 | 5587 | 5887 | 5827 | 6319 | 5641 (+1%) |
Notes: the "step 1" column carries the call-counting wrapper (two atomic increments per heap call, +50 instructions per alloc/free pair), which the later columns replace by plain per-CPU counters;
the cache path is cheaper than the lock path ("cache off" 4203 vs 3957 for open).  Net effect on single-CPU instruction counts: open/stat 30-43% fewer, everything else within about +-2%.
Boot (`arm64.boot_time`): instruction-count boot to `starting /init` base 61.73 ms (smp1) / 92.72 ms (smp4) -> final 61.84 / 93.31 (+0.2% / +0.6%); wall clock, 25 alternating runs on -smp 4, median to `starting /init`: base 125.6 ms, step 1+2 131.4 ms, final 127.0 ms
(min-max 116-144 ms: host load; the final-vs-base +1.1% is inside that spread, and step 1+2 at +4.6% vs final at +1.1% shows how much of it is noise: both run the same cache code).

### Result C: m38 scalability, -smp 4 (median of 5 boots, ops/s; the images of one round ran concurrently, rounds alternate smp4/smp1; host load average 2-8 from other agents; x4 = N=4 / N=1 of the same tree)
Run A (base, step 1, step 1+2, step 1+2 with the cache off), 200000 iterations per thread:
| op | tree | N=1 | N=2 | N=4 | x4 | spread% (max of N) |
|---|---|---|---|---|---|---|
| open_sep | base (original) | 54,359 | 62,945 | 64,714 | 1.19 | 10 |
| open_sep | step 1 | 76,121 | 103,181 | 155,175 | 2.04 | 6 |
| open_sep | step 1+2 | 77,991 | 114,071 | 169,151 | 2.17 | 17 |
| open_sep | step 1+2, cache off (heap.pcpu=0) | 71,446 | 97,553 | 151,018 | 2.11 | 8 |
| open_same | base (original) | 53,944 | 60,867 | 63,666 | 1.18 | 58 |
| open_same | step 1 | 74,230 | 98,431 | 154,636 | 2.08 | 10 |
| open_same | step 1+2 | 77,580 | 115,864 | 172,865 | 2.23 | 32 |
| open_same | step 1+2, cache off (heap.pcpu=0) | 71,593 | 98,553 | 149,586 | 2.09 | 15 |
| stat_sep | base (original) | 73,246 | 78,985 | 81,545 | 1.11 | 13 |
| stat_sep | step 1 | 128,506 | 163,536 | 293,169 | 2.28 | 8 |
| stat_sep | step 1+2 | 130,383 | 193,570 | 325,519 | 2.50 | 19 |
| stat_sep | step 1+2, cache off (heap.pcpu=0) | 133,614 | 180,706 | 303,193 | 2.27 | 8 |
| stat_same | base (original) | 73,613 | 79,259 | 82,308 | 1.12 | 20 |
| stat_same | step 1 | 127,923 | 166,284 | 295,636 | 2.31 | 29 |
| stat_same | step 1+2 | 127,308 | 188,654 | 328,640 | 2.58 | 32 |
| stat_same | step 1+2, cache off (heap.pcpu=0) | 132,986 | 182,109 | 301,490 | 2.27 | 12 |
| mmap_touch | base (original) | 39,146 | 38,378 | 35,473 | 0.91 | 6 |
| mmap_touch | step 1 | 39,930 | 39,650 | 35,171 | 0.88 | 7 |
| mmap_touch | step 1+2 | 39,895 | 39,673 | 33,989 | 0.85 | 10 |
| mmap_touch | step 1+2, cache off (heap.pcpu=0) | 39,427 | 38,994 | 34,150 | 0.87 | 10 |
| getpid | base (original) | 688,570 | 468,873 | 419,740 | 0.61 | 13 |
| getpid | step 1 | 715,127 | 465,203 | 412,689 | 0.58 | 10 |
| getpid | step 1+2 | 709,728 | 469,448 | 408,456 | 0.58 | 7 |
| getpid | step 1+2, cache off (heap.pcpu=0) | 708,747 | 472,907 | 403,769 | 0.57 | 8 |

Run B (base, step 1+2, all), same method:
| op | tree | N=1 | N=2 | N=4 | x4 | spread% (max of N) |
|---|---|---|---|---|---|---|
| open_sep | base (original, run B) | 53,887 | 61,704 | 63,890 | 1.19 | 5 |
| open_sep | step 1+2 (run B) | 78,525 | 118,198 | 166,096 | 2.12 | 14 |
| open_sep | steps 1+2+3 | 82,161 | 124,795 | 177,932 | 2.17 | 24 |
| stat_sep | base (original, run B) | 74,364 | 76,970 | 84,174 | 1.13 | 6 |
| stat_sep | step 1+2 (run B) | 134,642 | 191,006 | 335,209 | 2.49 | 33 |
| stat_sep | steps 1+2+3 | 144,675 | 215,843 | 336,880 | 2.33 | 25 |
| rw_sep | base (original, run B) | 110,876 | 152,912 | 182,929 | 1.65 | 17 |
| rw_sep | step 1+2 (run B) | 110,528 | 178,826 | 179,655 | 1.63 | 23 |
| rw_sep | steps 1+2+3 | 122,218 | 186,717 | 181,059 | 1.48 | 16 |
| pipe_self | base (original, run B) | 102,327 | 147,211 | 199,367 | 1.95 | 20 |
| pipe_self | step 1+2 (run B) | 105,517 | 165,439 | 200,055 | 1.90 | 13 |
| pipe_self | steps 1+2+3 | 120,575 | 195,291 | 197,232 | 1.64 | 7 |
| pipe_pp | base (original, run B) | 27,698 | 24,471 | 72,146 | 2.60 | 10 |
| pipe_pp | step 1+2 (run B) | 28,356 | 25,720 | 83,679 | 2.95 | 5 |
| pipe_pp | steps 1+2+3 | 27,623 | 25,674 | 84,422 | 3.06 | 8 |
| sock_pp | base (original, run B) | 10,943 | 18,784 | 60,242 | 5.51 | 12 |
| sock_pp | step 1+2 (run B) | 11,521 | 19,244 | 64,250 | 5.58 | 10 |
| sock_pp | steps 1+2+3 | 12,537 | 19,365 | 65,160 | 5.20 | 6 |
| futex_pp | base (original, run B) | 28,545 | 44,299 | 70,986 | 2.49 | 8 |
| futex_pp | step 1+2 (run B) | 28,110 | 44,088 | 77,784 | 2.77 | 15 |
| futex_pp | steps 1+2+3 | 27,253 | 43,135 | 78,634 | 2.89 | 15 |
| mmap | base (original, run B) | 133,703 | 139,819 | 155,009 | 1.16 | 64 |
| mmap | step 1+2 (run B) | 127,990 | 140,808 | 158,550 | 1.24 | 16 |
| mmap | steps 1+2+3 | 123,412 | 146,911 | 137,494 | 1.11 | 14 |
| thread_cs | base (original, run B) | 3,368 | 3,857 | 4,638 | 1.38 | 3 |
| thread_cs | step 1+2 (run B) | 3,482 | 3,978 | 4,655 | 1.34 | 5 |
| thread_cs | steps 1+2+3 | 3,397 | 3,883 | 4,564 | 1.34 | 6 |
| fork | base (original, run B) | 3,400 | 3,873 | 3,986 | 1.17 | 12 |
| fork | step 1+2 (run B) | 3,186 | 4,079 | 4,355 | 1.37 | 6 |
| fork | steps 1+2+3 | 3,140 | 4,020 | 4,285 | 1.36 | 6 |

Control `-smp 1` (time slicing: speedup must stay 1.00; N=1 ops/s shows the single-vCPU cost), run A and run B:
| op | tree | N=1 | N=2 | N=4 | x4 | spread% (max of N) |
|---|---|---|---|---|---|---|
| open_sep | base (original) | 56,924 | 55,626 | 56,004 | 0.98 | 8 |
| open_sep | step 1 | 81,659 | 80,222 | 80,903 | 0.99 | 7 |
| open_sep | step 1+2 | 82,853 | 82,757 | 82,599 | 1.00 | 3 |
| open_sep | step 1+2, cache off (heap.pcpu=0) | 74,803 | 74,800 | 74,600 | 1.00 | 1 |
| open_same | base (original) | 52,052 | 54,092 | 56,132 | 1.08 | 2 |
| open_same | step 1 | 77,150 | 79,066 | 80,839 | 1.05 | 3 |
| open_same | step 1+2 | 82,105 | 81,285 | 81,691 | 0.99 | 3 |
| open_same | step 1+2, cache off (heap.pcpu=0) | 73,980 | 74,080 | 73,852 | 1.00 | 2 |
| stat_sep | base (original) | 77,013 | 78,139 | 79,120 | 1.03 | 3 |
| stat_sep | step 1 | 143,805 | 144,246 | 143,786 | 1.00 | 2 |
| stat_sep | step 1+2 | 141,587 | 142,329 | 142,095 | 1.00 | 4 |
| stat_sep | step 1+2, cache off (heap.pcpu=0) | 143,342 | 144,011 | 142,556 | 0.99 | 2 |
| stat_same | base (original) | 75,575 | 77,119 | 77,599 | 1.03 | 3 |
| stat_same | step 1 | 141,409 | 141,523 | 141,158 | 1.00 | 3 |
| stat_same | step 1+2 | 140,284 | 139,894 | 138,952 | 0.99 | 4 |
| stat_same | step 1+2, cache off (heap.pcpu=0) | 139,638 | 139,444 | 140,730 | 1.01 | 3 |

| op | tree | N=1 | N=2 | N=4 | x4 | spread% (max of N) |
|---|---|---|---|---|---|---|
| open_sep | base (original, run B) | 57,024 | 56,836 | 55,526 | 0.97 | 5 |
| open_sep | step 1+2 (run B) | 82,627 | 82,930 | 82,496 | 1.00 | 4 |
| open_sep | steps 1+2+3 | 87,662 | 87,327 | 87,288 | 1.00 | 2 |
| stat_sep | base (original, run B) | 72,599 | 75,206 | 77,430 | 1.07 | 4 |
| stat_sep | step 1+2 (run B) | 140,899 | 141,307 | 142,656 | 1.01 | 6 |
| stat_sep | steps 1+2+3 | 157,179 | 156,882 | 155,481 | 0.99 | 3 |
| rw_sep | base (original, run B) | 116,088 | 116,574 | 116,554 | 1.00 | 3 |
| rw_sep | step 1+2 (run B) | 115,342 | 115,930 | 115,589 | 1.00 | 4 |
| rw_sep | steps 1+2+3 | 127,709 | 130,030 | 130,097 | 1.02 | 3 |
| pipe_self | base (original, run B) | 109,465 | 110,148 | 111,150 | 1.02 | 5 |
| pipe_self | step 1+2 (run B) | 109,042 | 108,196 | 108,686 | 1.00 | 4 |
| pipe_self | steps 1+2+3 | 131,222 | 131,428 | 131,561 | 1.00 | 3 |
| pipe_pp | base (original, run B) | 37,536 | 37,656 | 37,657 | 1.00 | 3 |
| pipe_pp | step 1+2 (run B) | 37,109 | 37,111 | 37,220 | 1.00 | 3 |
| pipe_pp | steps 1+2+3 | 41,510 | 41,477 | 41,248 | 0.99 | 2 |
| sock_pp | base (original, run B) | 31,289 | 31,445 | 31,323 | 1.00 | 3 |
| sock_pp | step 1+2 (run B) | 30,903 | 30,959 | 30,944 | 1.00 | 5 |
| sock_pp | steps 1+2+3 | 32,543 | 32,644 | 32,520 | 1.00 | 2 |
| futex_pp | base (original, run B) | 40,867 | 41,600 | 40,694 | 1.00 | 5 |
| futex_pp | step 1+2 (run B) | 41,921 | 42,020 | 41,166 | 0.98 | 6 |
| futex_pp | steps 1+2+3 | 42,541 | 42,409 | 41,580 | 0.98 | 2 |
| mmap | base (original, run B) | 138,649 | 126,291 | 116,642 | 0.84 | 1 |
| mmap | step 1+2 (run B) | 134,710 | 122,691 | 114,249 | 0.85 | 3 |
| mmap | steps 1+2+3 | 126,827 | 114,118 | 97,643 | 0.77 | 3 |
| thread_cs | base (original, run B) | 8,383 | 8,369 | 8,058 | 0.96 | 13 |
| thread_cs | step 1+2 (run B) | 8,441 | 8,071 | 7,870 | 0.93 | 11 |
| thread_cs | steps 1+2+3 | 8,521 | 7,964 | 7,649 | 0.90 | 4 |
| fork | base (original, run B) | 4,568 | 4,491 | 4,407 | 0.96 | 4 |
| fork | step 1+2 (run B) | 4,295 | 4,247 | 4,101 | 0.95 | 2 |
| fork | steps 1+2+3 | 4,332 | 4,264 | 4,099 | 0.95 | 5 |

### How to read it (honestly)
* **open and stat**: the plan's prediction came true.  Step 1 alone (14 -> 3 allocations per open, 11 -> 0 per stat) lifts N=4 from 64k to 155k open/s (x2.4) and from 82k to 293k stat/s (x3.6), and x4 from 1.19/1.11 to 2.04/2.28;
  at N=1 on `-smp 1` open is 1.4x and stat 1.9x faster (fewer instructions).  Step 2 adds on top 7-16% at N=4 (open 169k vs 151k with the cache off, stat 326k vs 303k) and 11% at N=1 on smp1 for open: that is the size of the
  spread of those cells (8-17%), so it is "probably real, small", not proven by itself; what is certain is that it removes the heap lock from these paths (28 -> 0 acquisitions per open) at no instruction cost.
* **The QEMU ceiling now hides the rest.**  The earlier analysis measured a constant ~350-390k guest exceptions/s for the whole machine: open N=4 = 170-178k x 2 syscalls = 340-356k/s and stat N=4 = 326-337k x 1 = 326-337k/s are AT that ceiling,
  so the ratios above are lower bounds of the kernel improvement and "x4 = 2.2-2.5" is the emulator's limit, not the kernel's.  Whether the kernel would scale further (and what the cache buys on real hardware, where the global lock and its cache line
  are the dominant cost) cannot be shown here.  Exception-only ops (getpid, rw, pipe/sock/futex ping-pong) show no kernel scaling and none was claimed: their changes between rows are noise or single-core cost
  (rw_sep +10%, pipe_self +18% and pipe_pp +10% at N=1 for the final image come from the stack bounce buffer and the lock-free wake path; pipe_self N=2/N=4 stay at the ceiling).
* **mmap (and mmap_touch, thread_cs, fork)**: threads of one process still serialise on `Mm.inner` (mmap_touch x4 0.85-0.91 as before; thread_cs/fork x4 1.2-1.4 unchanged within noise: fork +0-9% from fewer heap lock acquisitions).
  One regression was found and fixed: in run B (image s3) `mmap` was 8% slower than base at N=1 on smp1 and 16% at N=4 although its instruction count differed by only +1.8%.
  Bisecting showed the cause: the WaitQueue count field changed `Process`'s size and moved hot fields across cache-line/soft-TLB-sensitive boundaries; after TLBI QEMU's soft TLB makes layout visible.
  `#[repr(align(128))]` on `Process` (task.rs, commented) fixed it: in run C (final image) mmap is 1.01-1.02x of base.  Fork N=1 wall clock was 6% (smp1) / 12% (smp4) faster in run C with unchanged instruction count; I did not explain that and treat it as layout luck, not a gain.
  Run B's 'all' image is s3 (before the alignment and the counter tweak); the final image is s5/s6 (84 user cases, 3838 checks, all pass).
* **Boot time**: no regression (above).  **Memory**: at most ~100 KiB per CPU can sit in the caches, returned after two idle ticks; the heap region list is mirrored in 64 pairs (1 KiB).

### Opinion on the high-risk items (not attempted)
* Narrowing `Mm.inner` (plan 3): worth doing next for multi-threaded programs: after this round it is the only lock that still shows as a scalability wall in the m38 thread tests (mmap_touch x4 < 1, fork/thread_cs x4 ~1.3), and `Mm::zap` holds IRQs off across a TLB broadcast.
  Needs the stale-translation ordering care of plan item 3 and the W^X/m31 tests.
* Per-CPU run queues (plan 5): not worth it yet.  SCHED showed only 2-4% waiting at 4 vCPUs, ping-pong ops sit at the emulator ceiling, and the risk (lost wake-ups, `oncpu` hand-off) is high.  Revisit with real >= 8 core hardware or a ceiling-free emulator.
* Next cheap step if the heap lock still matters on hardware: cache the medium classes (<= 4 KiB, 12 classes) the same way (fork keeps 16 acquisitions per call because its task/mm blocks are > 512 B).

### Remaining risks
* `build.rs` text-transforms heap.rs (fails loudly if the attribute moves); the x86 kernel is untouched but a future change of heap.rs that adds a second allocator-related item would need the script updated.
* The per-CPU stacks are only safe because every access runs with IRQs masked on the owning CPU (documented in `mm/shared/mod.rs`); a new NMI-like context (FIQ) that allocates would break it.
* `WaitQueue`'s fast path relies on every waker changing its state BEFORE calling `wake_*` (already required by the old code) and on the fence pair described in `sched.rs`; m39's poll/epoll ping-pong exercises it (2500 rounds x 4 pairs) but a lost wake-up needs a very narrow window.
* `Inode.mounted` keeps the dead target inode's allocation alive (Weak) until umount.
