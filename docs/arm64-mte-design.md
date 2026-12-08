# arm64: Memory Tagging Extension (MTE) - evaluation and design

Status: **detected only, not supported.**  `/proc/hardening` prints `mte: detected FEAT_MTE=N ... UNSUPPORTED by this kernel, off`
(or `not implemented by this CPU`).  SCTLR_EL1.ATA/ATA0/TCF/TCF0 stay 0, so no tag is ever checked or accessed, and the user ID
register emulation hides MTE.  `prctl(PR_SET_TAGGED_ADDR_CTRL)`, `prctl(PR_GET_TAGGED_ADDR_CTRL)` and `PROT_MTE` (0x20) are refused.
Kernel-side MTE (KASAN-style heap/stack tagging of the kernel's own memory) is out of scope.

QEMU facts (8.2.2): `-cpu max` reports ID_AA64PFR1_EL1.MTE = 1 (instructions only) unless the machine has tag memory
(`-machine virt,mte=on`), then MTE = 2 or 3.  Without tag memory no allocation tag can be stored, so user tag checks cannot be tested.
Test case `m36-mte-smp2` boots that machine and checks that the kernel still behaves and still says UNSUPPORTED.  The test
`ktest m36` ends with a line `NOT IMPLEMENTED, test ignored` for the user tag-fault check (no ok/FAIL line, so it is neither a pass nor a failure).

## What a real implementation needs (nothing of this exists)

1. Detection and enabling, per CPU (`hardening::init_cpu`): MTE >= 2; SCTLR_EL1.ATA = ATA0 = 1; GCR_EL1 (RRND = 0, Exclude = 0x0001 so
   tag 0 is never generated); RGSR_EL1.SEED non-zero; TCR_EL1.TBI0 = 1 (user pointers carry the tag in bits 59:56; the uaccess walk
   in mm/uvm.rs refuses addresses >= 2^47 today and would have to untag when PR_TAGGED_ADDR_ENABLE is set).  If the kernel is entered
   at EL2, HCR_EL2.ATA (bit 56) must be set in boot.S `el_setup`; with an EL3 firmware, SCR_EL3.ATA too.
2. Memory attribute: MAIR_EL1 attr 3 = 0xf0 (Normal, Tagged, write-back).  User pages of a `PROT_MTE` VMA use AttrIndx 3.  Adding an unused
   MAIR slot is harmless, so it can be done from Rust after the MMU is on.
3. Per-thread mode: SCTLR_EL1.TCF0 (bits 39:38) = 01 sync / 10 async / 11 asymmetric, chosen by prctl and switched in
   `Task::load_user_state`; the per-thread include mask (PR_MTE_TAG_MASK) goes to GCR_EL1.Exclude.  Inherited over fork/clone, reset by exec.
4. Tag storage lifetime (the hard part): a frame's tags persist in tag RAM after the frame is freed.  A recycled frame mapped into a
   PROT_MTE VMA must have its tags cleared (STZ2G loop, 128 iterations per 4 KiB page, or DC GZVA) together with the zeroing that
   `mm::phys` already does, otherwise a stale tag causes a spurious fault in the new owner.  Tags are only reachable through a Tagged
   mapping, and the direct map is Normal (attr 0): either the whole direct map must become Tagged (Linux does that; changing the memory
   type of live mappings needs break-before-make, i.e. a paging.rs rework) or tag clear/copy needs a Tagged alias window.
5. Copy-on-write and fork: the page copy in `mm::uvm` must copy tags too (LDGM/STGM, or LDG/STG per 16-byte granule) for pages of
   PROT_MTE VMAs, and swapping does not exist, so nothing else moves tagged pages.  `mremap`, `madvise(DONTNEED)` (tags cleared with the page),
   `mprotect` (PROT_MTE may be added to anonymous private and file-less mappings only) and `/proc/<pid>/smaps` (`VmFlags: mt`) need to learn the flag.
6. Faults: a synchronous tag check fault is a data abort with DFSC 0x11 at EL0.  `trap.rs user_sync` must turn it into SIGSEGV with
   si_code SEGV_MTESERR (9) and the faulting (tagged) address; the async mode sets TFSR_EL1.TF0, checked on every kernel entry/exit
   and reported as SEGV_MTEAERR (8).  Today `fsc & 0x3c == 0x10` falls into the "not fixable -> SIGBUS" arm.
7. Kernel accesses to user memory go through the software walk and the direct map (attr 0): they are never tag-checked.  That matches
   what Linux documents as "the kernel may bypass checks for uaccess in async mode" but is weaker than Linux's sync behaviour; say so.
8. Tests: with `-machine virt,mte=on -cpu max`: IRG/STG a page, load with the right tag (ok) and the wrong tag (SIGSEGV, si_code 9, si_addr),
   fork a child that sees the parent's tags after COW and a different tag after the child's own write, munmap + mmap again sees tag 0 everywhere,
   exec resets the mode, and a thread with TCF0 = none does not fault.

Until at least items 1-6 work and a case like the one in 8 passes, `/proc/hardening` must not say MTE is on.
