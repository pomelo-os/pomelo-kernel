# Pomelo OS (x86_64): security posture

Status of 2026-12-12.  Everything here was read from the source or measured on one machine (AMD EPYC 8434P, Zen 4, under QEMU/KVM
`-cpu host`); "not verified" marks what was not run.  This is a first audit, not a certification.

## 1. What is there

| Area | State |
|---|---|
| Kernel/user separation | SMEP, SMAP (the kernel never sets AC; user memory is reached through the address-space lock), UMIP, NX, WP, W^X for the kernel image (the boot log says "W^X on"; the policy for user mappings was not re-checked in this audit) |
| Kernel stacks | per-task stacks in their own region with 8 unmapped guard pages each |
| User address space | ASLR for user mappings |
| Randomness | ChaCha20 seeded from RDSEED/RDRAND and TSC jitter |
| Privilege model | uid/gid and supplementary groups; **root (euid 0) can do everything**: 62 `euid == 0` checks, no capability sets, no user namespaces, no LSM |
| Sandboxing | seccomp filters, `no_new_privs`; set-uid/set-gid exec refused under `no_new_privs` and on `nosuid` mounts |
| Information leaks | `/proc/kmsg`, `kvm`, `iommu`, `firmware`, `interrupts`, `nvme`, `pomelo_*` root-only; other users see only stat/status/cmdline/comm of foreign processes; the kernel log is for root (dmesg_restrict) |
| Raw sockets | packet sockets need euid 0 (CAP_NET_RAW) |
| Mount | root only |
| Secure Boot command line | `nosmap`, `nosmep`, `nopti`, `nokaslr`, `noibrs`, `noibpb`, `iommu=`, `mitigations=`, `lockdown=` are dropped from the command line on a locked-down boot |

## 2. What is not there (honest gaps)

1. **No login, no PAM.**  init runs as root; there is no `/etc/passwd`/`shadow` handling, no `login`, no password check.  Anyone who gets a
   shell (for example through a network service bug) is root.
2. **No KASLR.**  The kernel image is linked at `0xffffffff80000000` and the direct map at `0xffff800000000000`.  A kernel read primitive
   needs no leak first.  (The `nokaslr` word in the lockdown list is a placeholder.)
3. **No capabilities.**  Root is all-or-nothing; a service that only needs to bind a low port or open a raw socket must be root.
4. **No page-table isolation** (KPTI).  Only matters for CPUs affected by Meltdown (Intel before the fix); this AMD CPU is not.  On an
   affected CPU `/sys/devices/system/cpu/vulnerabilities/meltdown` says `Vulnerable`.
5. **Spectre v1: no array index masking, no `lfence`**; reported as `Vulnerable`.  SMAP does not stop a speculative out-of-bounds read in a kernel array indexed by a user value.  No audit of such gadgets was done.
6. **No buffer clearing on return to user** (VERW for MDS/TAA), **no SSBD use, no retpolines, no IBRS-on-entry** for CPUs without
   enhanced/automatic IBRS.  Reported as `Vulnerable` where the CPU is affected.
7. No audit log, no per-process resource accounting for security events, no kernel module signing (there are no loadable modules).
8. The lock-free system-call fast paths (`syscall/fast.rs`) were written for speed; they were tested for equal behaviour against the slow
   paths, not reviewed for security.  Pointer arguments go through the same checked user-memory path as the slow paths.

## 3. Added on 2026-12-12: speculative-execution reporting and mitigations (`arch/spec.rs`)

* **Detection** from CPUID and `IA32_ARCH_CAPABILITIES`, by vendor: AMD/Hygon are not affected by Meltdown, MDS, TAA, L1TF, SRBDS (as in
  Linux); Intel says so in the MSR.  Boot log line `spec: ...`; `/sys/devices/system/cpu/vulnerabilities/{meltdown, spectre_v1,
  spectre_v2, spec_store_bypass, mds, tsx_async_abort, l1tf, srbds, retbleed}` with Linux's wording (readable by everyone).
* **Spectre v2**: Intel enhanced IBRS (SPEC_CTRL.IBRS set once per CPU) or **AMD Automatic IBRS** (EFER.AIBRS, Zen 4) when present;
  STIBP otherwise; **IBPB** on a process switch when the *trust domain* changes: effective uid, `no_new_privs`, or "has seccomp" differ
  from the last user process that ran on that CPU.  `spec=always` flushes at every process switch, `spec=off` turns the barrier and the
  MSR writes off.  If the credential lock is busy the barrier is taken (never skipped on a guess).
* **Cost, measured** (`user-tests/x86_ctxsw_bench.c`, two processes bouncing a byte over pipes, smp 1, 3 runs each, ns per round trip =
  2 process switches):

  | policy | same user | child runs as uid 1000 |
  |---|---|---|
  | `spec=off` | 2673 | 2674 |
  | default (flush on domain change) | 2678 | 7713 |
  | `spec=always` | 7735 | 7736 |

  One IBPB costs about 2.5 us here, so flushing at every switch nearly triples the cost of a process switch; the default pays it only
  where a trust boundary is crossed.  At smp 4 the processes sit on different CPUs and the numbers are dominated by wake-up placement
  (off 4.2-4.3 us, default 3.8-4.4 us, always 3.6-3.7 us); no conclusion from them.
* **Not verified:** that IBPB actually stops a cross-process Spectre v2 attack (no exploit was written); behaviour on Intel hardware (the
  Intel paths were written from the CPUID/MSR documentation and not run); real hardware (all runs are under KVM).

## 4. Candidate next steps, by value

1. Login and password verification (a small `login`, salted slow hash), then dropping privileges in init-spawned services.
2. A threat model per network-facing component (TCP/IP parsing, DHCP, DNS, any listening service) and fuzzing of the parsers.
3. Capability sets (at least CAP_NET_BIND_SERVICE, CAP_NET_RAW, CAP_SYS_ADMIN split) so services need not be root.
4. KASLR (needs a relocatable kernel image or a boot-time slide of the linked address; the loader and the page-table setup assume a fixed base).
5. VERW on return to user and SSBD via `prctl` for the CPUs that need them; KPTI if Intel hardware without RDCL_NO is a target.
6. Security review of `syscall/fast.rs`.
