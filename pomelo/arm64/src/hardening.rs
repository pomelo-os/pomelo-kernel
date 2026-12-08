// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Kernel integrity and memory hardening switches of the aarch64 port: what is on this boot (`/proc/hardening`, root
//! only), address-space randomisation of user space and of the direct map, privileged access to other processes'
//! information (`may_access`), PAN, user-space pointer authentication keys and BTI, the OOM victim choice, a
//! `zeroize` helper for secrets, and the `/proc/meminfo` text.
//!
//! What this file does NOT do is said in `/proc/hardening` itself (`not_done:` lines) and in docs/arm64.md: the kernel
//! image is slid at boot (kaslr.rs, boot.S) unless `arm64.noaslr`; compiled Rust code has no pointer authentication or BTI (stable rustc cannot: see kprot.rs for
//! the assembly-level subset that exists); kernel stacks have guard pages (mm/kstack.rs); KPTI and MTE are absent (spec.rs
//! has the Spectre and MTE parts).  Everything was exercised on QEMU only (TCG, `-cpu max` for the optional CPU features),
//! never on real hardware.

use crate::platform::Platform;
use crate::task::Process;
use alloc::format;
use alloc::string::String;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

// ---------------------------------------------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------------------------------------------

/// User-space address-space layout randomisation (stack, mmap area, brk, PIE and interpreter bases).  `arm64.noaslr` turns it off.
static ASLR: AtomicBool = AtomicBool::new(true);
/// The direct map was slid at boot (decided before the page tables exist, so `arm64.noaslr` from the device tree only).
static DIRECT_SLID: AtomicBool = AtomicBool::new(false);
static ENTRY_EL: AtomicU32 = AtomicU32::new(1);
static PAN: AtomicBool = AtomicBool::new(false);
static BTI_USER: AtomicBool = AtomicBool::new(false);
static PAC_USER: AtomicBool = AtomicBool::new(false);
/// Faults that ended in the OOM path / processes killed by it.
pub static OOM_EVENTS: AtomicU64 = AtomicU64::new(0);
pub static OOM_KILLS: AtomicU64 = AtomicU64::new(0);

/// `PROT_BTI` (arch/arm64 mmap flag): map the pages as BTI-guarded.
pub const PROT_BTI: u32 = 0x10;

fn field(v: u64, lo: u32) -> u64 {
    (v >> lo) & 0xf
}

fn pan_supported() -> bool {
    field(crate::sysreg_read!("id_aa64mmfr1_el1"), 20) >= 1
}

fn bti_supported_hw() -> bool {
    field(crate::sysreg_read!("id_aa64pfr1_el1"), 0) >= 1
}

/// Address authentication (APA: architected algorithm, API: implementation defined) and generic authentication.
pub(crate) fn pac_hw() -> bool {
    pac_supported_hw()
}

fn pac_supported_hw() -> bool {
    let isar1 = crate::sysreg_read!("id_aa64isar1_el1");
    (field(isar1, 4) >= 1 || field(isar1, 8) >= 1) && (field(isar1, 24) >= 1 || field(isar1, 28) >= 1)
}

// ---------------------------------------------------------------------------------------------------------------
// Boot
// ---------------------------------------------------------------------------------------------------------------

/// Before the kernel page tables are built: collect entropy (device tree `rng-seed` / `kaslr-seed`, RNDR, the counter) and slide
/// the direct map.  Costs a few hundred nanoseconds.
pub fn init_early(p: &Platform, entry_el: u64) {
    ENTRY_EL.store(entry_el as u32, Ordering::Relaxed);
    let mut from = 0;
    if p.rng_seed_len > 0 {
        crate::rng::add_entropy(&p.rng_seed[..p.rng_seed_len]);
        from |= 1;
    }
    if p.kaslr_seed != 0 {
        crate::rng::add_entropy(&p.kaslr_seed.to_le_bytes());
        from |= 2;
    }
    let mut hw = [0u8; 32];
    for c in hw.chunks_mut(8) {
        c.copy_from_slice(&crate::rng::hw_random().to_le_bytes());
    }
    if hw.iter().any(|&b| b != 0) {
        crate::rng::add_entropy(&hw);
        from |= 4;
    }
    // The counter and the CPU id: always mixed in, but weak (boot time is guessable), so it is not counted as a source.
    let mut c = [0u8; 16];
    c[..8].copy_from_slice(&crate::timer::now().to_le_bytes());
    c[8..].copy_from_slice(&crate::timer::frequency().to_le_bytes());
    crate::rng::add_entropy(&c);
    crate::rng::SEEDED_FROM.store(from, Ordering::Relaxed);
    crate::kprot::init_key(); // the kernel's own pointer authentication key (before any task context exists)
    if !p.has_arg("arm64.noaslr") {
        let mut b = [0u8; 8];
        crate::rng::fill(&mut b);
        crate::mm::paging::randomize_direct_map(u64::from_le_bytes(b));
        DIRECT_SLID.store(true, Ordering::Relaxed);
    }
}

/// After the boot arguments are complete (initrd flags merged).
pub fn init_late(p: &Platform) {
    if p.has_arg("arm64.noaslr") {
        ASLR.store(false, Ordering::Relaxed);
    }
}

/// Every CPU, once it can run Rust: PAN, and the user-space PAC / BTI enables of SCTLR_EL1.
pub fn init_cpu() {
    let mut sctlr = crate::sysreg_read!("sctlr_el1");
    let old = sctlr;
    if pan_supported() {
        sctlr &= !(1 << 23); // SPAN = 0: PSTATE.PAN is set on every exception to EL1
    }
    if bti_supported_hw() {
        sctlr |= 1 << 35; // BT0: guarded pages are enforced at EL0
    }
    // Pointer authentication needs HCR_EL2.API/APK when the kernel was entered at EL2: boot.S el_setup sets them (an earlier version
    // did not, and PAC stayed off in that case).  EnIA is also what makes the kernel's own signed context pointers real (kprot.rs).
    if pac_supported_hw() {
        sctlr |= (1 << 31) | (1 << 30) | (1 << 27) | (1 << 13); // EnIA, EnIB, EnDA, EnDB
    }
    if sctlr != old {
        crate::sysreg_write!("sctlr_el1", sctlr);
    }
    if pan_supported() {
        // SAFETY: `msr pan, #1` (encoded by hand; the assembler needs +pan) only sets PSTATE.PAN: from here on the kernel faults
        // on any direct load/store to user memory.  The kernel reaches user memory only through the software walk in mm::uvm.
        unsafe { core::arch::asm!(".inst 0xd500419f", options(nomem, nostack)) };
        PAN.store(true, Ordering::Relaxed);
    }
    if bti_supported_hw() {
        BTI_USER.store(true, Ordering::Relaxed);
    }
    if pac_supported_hw() {
        PAC_USER.store(true, Ordering::Relaxed);
    }
    crate::kprot::init_cpu(pac_supported_hw());
    crate::spec::init_cpu();
}

pub fn bti_supported() -> bool {
    BTI_USER.load(Ordering::Relaxed)
}

pub fn pac_active() -> bool {
    PAC_USER.load(Ordering::Relaxed)
}

// ---------------------------------------------------------------------------------------------------------------
// User pointer authentication keys: one set per address space (fork inherits, exec makes new ones), loaded when the
// translation table changes.
// ---------------------------------------------------------------------------------------------------------------

/// APIAKey, APIBKey, APDAKey, APDBKey, APGAKey (lo, hi each).
pub fn new_pac_keys() -> [u64; 10] {
    let mut k = [0u64; 10];
    if pac_active() {
        let mut b = [0u8; 80];
        crate::rng::fill(&mut b);
        for (i, c) in b.chunks(8).enumerate() {
            k[i] = u64::from_le_bytes(c.try_into().unwrap());
        }
        zeroize(&mut b);
    }
    k
}

/// Load the keys of `p`'s address space into this CPU (before returning to user mode).
pub fn pac_switch(p: &Process) {
    if !pac_active() {
        return;
    }
    let k = p.mm.lock().pac;
    // The A key also goes to the per-CPU slot cpu_switch puts back after it has used the kernel's own APIAKey (kprot.rs).
    crate::kprot::set_user_ia(k[0], k[1]);
    // SAFETY: writes the PAC key registers (EL1 may; HCR_EL2 trapping was excluded in `init_cpu`).  The kernel key is in APIAKey only
    // inside cpu_switch / kprot::sign_lr (IRQs masked), never when this runs; the exception return to EL0 synchronises these.
    unsafe {
        core::arch::asm!(
            "msr s3_0_c2_c1_0, {0}", "msr s3_0_c2_c1_1, {1}",
            "msr s3_0_c2_c1_2, {2}", "msr s3_0_c2_c1_3, {3}",
            "msr s3_0_c2_c2_0, {4}", "msr s3_0_c2_c2_1, {5}",
            "msr s3_0_c2_c2_2, {6}", "msr s3_0_c2_c2_3, {7}",
            "msr s3_0_c2_c3_0, {8}", "msr s3_0_c2_c3_1, {9}",
            in(reg) k[0], in(reg) k[1], in(reg) k[2], in(reg) k[3], in(reg) k[4],
            in(reg) k[5], in(reg) k[6], in(reg) k[7], in(reg) k[8], in(reg) k[9],
            options(nomem, nostack, preserves_flags)
        );
    }
}

// ---------------------------------------------------------------------------------------------------------------
// ASLR of user space.  All are drawn from the ChaCha20 generator seeded in `init_early`.
// ---------------------------------------------------------------------------------------------------------------

fn rnd() -> u64 {
    let mut b = [0u8; 8];
    crate::rng::fill(&mut b);
    u64::from_le_bytes(b)
}

pub fn aslr_enabled() -> bool {
    ASLR.load(Ordering::Relaxed)
}

/// Stack top: up to 128 MiB below the default (15 bits, page granular).
pub fn aslr_stack_top() -> u64 {
    if !aslr_enabled() {
        return crate::mm::uvm::STACK_TOP;
    }
    crate::mm::uvm::STACK_TOP - (rnd() % (1 << 15)) * 4096
}

/// Where `mmap` starts searching downwards: up to 64 GiB below the default (24 bits).
pub fn aslr_mmap_top() -> u64 {
    if !aslr_enabled() {
        return crate::mm::uvm::MMAP_TOP;
    }
    crate::mm::uvm::MMAP_TOP - (rnd() % (1 << 24)) * 4096
}

/// Load address of a position independent executable: up to 16 GiB above the default, 64 KiB granular (18 bits).
pub fn aslr_pie_base(default: u64) -> u64 {
    if !aslr_enabled() {
        return default;
    }
    default + (rnd() % (1 << 18)) * 0x1_0000
}

/// Dynamic loader base: 16 MiB below the address space's mmap top and up to 256 MiB further down (12 bits, 64 KiB granular).
pub fn aslr_interp_base(mmap_top: u64) -> u64 {
    let base = mmap_top - (16 << 20);
    if !aslr_enabled() {
        return base;
    }
    base - (rnd() % (1 << 12)) * 0x1_0000
}

/// The program break starts up to 32 MiB above the end of the image (13 bits).
pub fn aslr_brk_slide() -> u64 {
    if !aslr_enabled() {
        return 0;
    }
    (rnd() % (1 << 13)) * 4096
}

/// The initial stack pointer sits up to 4080 bytes below the strings (16-byte steps).
pub fn aslr_sp_slide() -> u64 {
    if !aslr_enabled() {
        return 0;
    }
    (rnd() % 256) * 16
}

// ---------------------------------------------------------------------------------------------------------------
// Who may look at whom (kernel pointer / layout hiding, ptrace-like checks)
// ---------------------------------------------------------------------------------------------------------------

/// May the calling process inspect / modify `target` (its memory map, memory, limits)?  Root, or the same user and group in
/// every one of uid/euid/suid and gid/egid/sgid (the ptrace access rule), and of course itself.
pub fn may_access(target: &Process) -> bool {
    let Some(t) = crate::sched::try_cur() else { return true };
    let me = &t.proc;
    if core::ptr::eq(&**me, target) || me.euid.load(Ordering::Relaxed) == 0 {
        return true;
    }
    let (eu, eg) = (me.euid.load(Ordering::Relaxed), me.egid.load(Ordering::Relaxed));
    [&target.uid, &target.euid, &target.suid].iter().all(|u| u.load(Ordering::Relaxed) == eu)
        && [&target.gid, &target.egid, &target.sgid].iter().all(|g| g.load(Ordering::Relaxed) == eg)
}

/// Make a /proc/<pid>/... node readable only by the user who owns the process (and root), instead of everybody.
pub fn restrict_to_owner(inode: alloc::sync::Arc<crate::fs::Inode>, p: &Process) -> alloc::sync::Arc<crate::fs::Inode> {
    inode.uid.store(p.euid.load(Ordering::Relaxed), Ordering::Relaxed);
    inode.gid.store(p.egid.load(Ordering::Relaxed), Ordering::Relaxed);
    let m = inode.mode.load(Ordering::Relaxed);
    inode.mode.store((m & !0o777) | if inode.is_dir() { 0o500 } else { 0o400 }, Ordering::Relaxed);
    inode
}

// ---------------------------------------------------------------------------------------------------------------
// Zeroizing secrets
// ---------------------------------------------------------------------------------------------------------------

/// Overwrite `buf` with zeros in a way the compiler may not remove (volatile stores plus a fence).  For keys, passphrases and
/// the like: call it before the buffer is freed or goes out of scope.
pub fn zeroize(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid, exclusive reference to a byte.
        unsafe { core::ptr::write_volatile(b, 0) };
    }
    core::sync::atomic::compiler_fence(Ordering::SeqCst);
}

pub trait Zeroize {
    fn zeroize(&mut self);
}

impl Zeroize for [u8] {
    fn zeroize(&mut self) {
        zeroize(self)
    }
}

impl<const N: usize> Zeroize for [u8; N] {
    fn zeroize(&mut self) {
        zeroize(self)
    }
}

impl Zeroize for alloc::vec::Vec<u8> {
    /// The whole allocation (a Vec that was shrunk or cleared still holds the old bytes in its spare capacity).
    fn zeroize(&mut self) {
        let p = self.as_mut_ptr();
        for i in 0..self.capacity() {
            // SAFETY: the allocation is `capacity()` bytes long and exclusively ours.
            unsafe { core::ptr::write_volatile(p.add(i), 0) };
        }
        core::sync::atomic::compiler_fence(Ordering::SeqCst);
    }
}

impl Zeroize for String {
    fn zeroize(&mut self) {
        // SAFETY: zero bytes are valid UTF-8, so the String stays valid.
        unsafe { self.as_mut_vec().zeroize() }
    }
}

/// A value that is zeroized when dropped: `let key = Zeroizing::new(vec![...]);`.
pub struct Zeroizing<T: Zeroize>(T);

impl<T: Zeroize> Zeroizing<T> {
    #[allow(dead_code)]
    pub fn new(v: T) -> Self {
        Zeroizing(v)
    }
}

impl<T: Zeroize> core::ops::Deref for Zeroizing<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T: Zeroize> core::ops::DerefMut for Zeroizing<T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.0
    }
}

impl<T: Zeroize> Drop for Zeroizing<T> {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Out of memory
// ---------------------------------------------------------------------------------------------------------------

static OOM_RETRY_PID: AtomicU32 = AtomicU32::new(0);
static OOM_RETRIES: AtomicU32 = AtomicU32::new(0);

/// A user page fault could not get a frame (only the kernel reserve is left).  Choose the process with the most resident
/// memory (never pid 1, never the kernel) and kill it.  Returns true when the faulting access should simply be retried
/// (the victim is somebody else and is dying; the caller gives it time), false when the faulting process itself must die.
pub fn oom_fault(me: &crate::task::Task) -> bool {
    use crate::signal::{SIGKILL, SigInfo, send_proc};
    OOM_EVENTS.fetch_add(1, Ordering::Relaxed);
    let mut victim: Option<(u64, alloc::sync::Arc<Process>)> = None;
    for pid in crate::task::all_pids() {
        if pid <= 1 {
            continue;
        }
        let Some(p) = crate::task::find_proc(pid) else { continue };
        if p.zombie.load(Ordering::Acquire) || p.exiting.load(Ordering::Acquire) {
            continue; // already on its way out: its memory comes back soon
        }
        let rss = p.mm().resident_pages();
        if victim.as_ref().is_none_or(|(best, _)| rss > *best) {
            victim = Some((rss, p));
        }
    }
    let mine = &me.proc;
    // Somebody is already dying: wait for it (bounded), do not start a second kill.
    let dying = crate::task::all_pids().into_iter().any(|pid| pid > 1 && crate::task::find_proc(pid).is_some_and(|p| !p.zombie.load(Ordering::Acquire) && p.exiting.load(Ordering::Acquire)));
    if dying {
        let n = if OOM_RETRY_PID.swap(mine.pid, Ordering::Relaxed) == mine.pid { OOM_RETRIES.fetch_add(1, Ordering::Relaxed) } else { OOM_RETRIES.store(0, Ordering::Relaxed); 0 };
        if n < 200 {
            crate::sched::yield_now();
            return true;
        }
    }
    let (rss, v) = match victim {
        Some(v) => v,
        None => (0, mine.clone()), // only init and the kernel are left: the faulting process pays
    };
    OOM_KILLS.fetch_add(1, Ordering::Relaxed);
    crate::println!("oom: out of memory: killing pid {} ({}), {} kB resident", v.pid, v.comm.lock().clone(), rss * 4);
    send_proc(&v, SIGKILL, SigInfo::kernel_timer());
    if core::ptr::eq(&*v, &**mine) {
        return false;
    }
    crate::sched::yield_now();
    true
}

// ---------------------------------------------------------------------------------------------------------------
// /proc/meminfo and /proc/hardening
// ---------------------------------------------------------------------------------------------------------------

pub fn meminfo() -> String {
    let (free, total) = crate::mm::phys::stats();
    let reserve = crate::mm::phys::reserve();
    let kb = |f: usize| f * 4;
    let heap_used = crate::mm::heap::used() / 1024;
    let heap_grown = crate::mm::heap::grown_frames() * 4;
    format!(
        "MemTotal:       {:8} kB\nMemFree:        {:8} kB\nMemAvailable:   {:8} kB\nBuffers:               0 kB\nCached:                0 kB\nShmem:                 0 kB\nSReclaimable:          0 kB\nSwapTotal:             0 kB\nSwapFree:              0 kB\n\
         KernelReserve:  {:8} kB\nSlab:           {:8} kB\nKernelHeap:     {:8} kB\nMaxMapCount:    {:8}\nOomEvents:      {:8}\nOomKills:       {:8}\n",
        kb(total),
        kb(free),
        kb(free.saturating_sub(reserve)),
        kb(reserve),
        heap_used,
        heap_grown,
        crate::mm::uvm::MAX_MAP_COUNT,
        OOM_EVENTS.load(Ordering::Relaxed),
        OOM_KILLS.load(Ordering::Relaxed),
    )
}

/// /proc/heapstat: kernel heap call counters ("allocs deallocs global-lock-acquisitions ..."), snapshot taken first thing so that the
/// tests can diff two reads (the read itself allocates; calibrate with an empty interval).
pub fn heapstat() -> String {
    let s = crate::mm::heap::stats();
    format!("used {}\nallocs {}\ndeallocs {}\nlocks {}\nhits {}\nrefills {}\nflushes {}\ncached_bytes {}\npcpu {}\nuncached_le1K {}\nuncached_le2K {}\nuncached_le4K {}\nuncached_le8K {}\nuncached_le16K {}\nuncached_le64K {}\nuncached_le1M {}\nuncached_gt1M {}\n", crate::mm::heap::used(), s.allocs, s.deallocs, s.locks, s.hits, s.refills, s.flushes, s.cached_bytes, s.enabled as u8, s.big[0], s.big[1], s.big[2], s.big[3], s.big[4], s.big[5], s.big[6], s.big[7])
}

/// The text of /proc/hardening (the node is mode 0400, root only).
pub fn proc_hardening() -> String {
    let sctlr = crate::sysreg_read!("sctlr_el1");
    let audit = crate::mm::paging::audit();
    let from = crate::rng::SEEDED_FROM.load(Ordering::Relaxed);
    let mut seeded = String::new();
    for (bit, name) in [(1, "dtb-rng-seed"), (2, "dtb-kaslr-seed"), (4, "rndr")] {
        if from & bit != 0 {
            seeded.push_str(name);
            seeded.push(' ');
        }
    }
    if seeded.is_empty() {
        seeded.push_str("counter-only(WEAK) ");
    }
    let (kstart, _, _, _) = crate::mm::paging::kernel_layout();
    let kernel_lines = crate::kprot::proc_lines(pac_supported_hw(), bti_supported_hw(), ENTRY_EL.load(Ordering::Relaxed));
    let kaslr = if crate::kaslr::active() {
        format!(
            "yes (image at {:#x}, physical {:#x}; {} bits: 2 MiB steps over 318 x 512 GiB slots; sources: {}; PIE, boot.S applies .rela.dyn before kmain)",
            kstart,
            crate::mm::paging::kernel_phys_range().0,
            crate::kaslr::entropy_bits(),
            crate::kaslr::sources().trim_end()
        )
    } else if crate::kaslr::disabled() {
        format!("no (off: arm64.noaslr / nokaslr; image at {:#x}, the link address)", kstart)
    } else {
        format!("no (not slid; image at {:#x})", kstart)
    };

    let aslr = if aslr_enabled() { "active" } else { "off (arm64.noaslr)" };
    format!(
        "kernel_wxn: {}\n\
         kernel_wx_mappings: {} (leaves writable and executable at EL1)\n\
         kernel_exec_outside_text: {}\n\
         kernel_nx_direct_map: {}\n\
         kernel_user_leaves_in_ttbr1: {}\n\
         user_wx: enforced (mmap/mprotect/ELF refuse W+X; RW->RX by mprotect is allowed; a file (inode or shared object) with a MAP_SHARED PROT_WRITE mapping anywhere cannot also be mapped PROT_EXEC, and vice versa: EACCES; write(2) to a mapped file is not covered)\n\
         user_stack_guard: gap (no growth; unmapped hole below the 8 MiB stack)\n\
         kernel_stack_guard: yes (task and secondary-CPU stacks: 8 frames mapped at the top of a 64 KiB slot of a vmap-style region, the lower 32 KiB unmapped; boot CPU stack the same in the image; overflow = panic \"kernel stack overflow\" on a per-CPU emergency stack; live stacks {}, overflows {}; no separate IRQ stacks: interrupts run on the interrupted stack)\n\
         pan: {}\n\
         pxn_user_pages: active (every user PTE has PXN; the kernel never executes user memory)\n\
         uaccess: software walk of the user tables, addresses >= 2^47 refused with EFAULT, no kernel address can be named\n\
         bti_user: {} (PROT_BTI and ELF GNU property honoured; SCTLR_EL1.BT0={})\n\
         pac_user: {} (per-address-space APIA/APIB/APDA/APDB/APGA keys; entered at EL{})\n\
         {}\
         aslr_user_stack: {} (15 bits)\n\
         aslr_user_mmap: {} (24 bits)\n\
         aslr_user_brk: {} (13 bits)\n\
         aslr_user_pie_base: {} (18 bits)\n\
         aslr_user_interp_base: {} (12 bits)\n\
         direct_map_slide: {} (base {:#x}, 16 bits, 1 GiB steps)\n\
         kernel_image_kaslr: {}\n\
         kptr_restrict: active (no kernel address is written to any /proc or /sys file; kmsg and syslog(2) are root only)\n\
         dmesg_restrict: active\n\
         proc_pid_restrict: active (maps, threads: owner and root only; stat/status address fields hidden from others; process_vm_* and prlimit on others: same user or root)\n\
         proc_hardening: root only\n\
         no_kcore_kmem_mem: yes (no /dev/mem, /dev/kmem, /proc/kcore, /proc/kallsyms, /proc/modules)\n\
         no_module_loading: yes (init_module/finit_module/kexec_load return ENOSYS)\n\
         ptrace: refused (EPERM)\n\
         perf_events_debug_regs_user: none (perf_event_open returns ENOSYS; EL0 debug registers are not reachable)\n\
         rng: chacha20, fast key erasure; seeded from: {}\n\
         {}\
         frames_zeroed_on_alloc: yes (every frame handed out is zeroed)\n\
         oom: reserve {} frames kept for the kernel; user allocations beyond it fail (ENOMEM) and the biggest process is killed; events {} kills {}\n\
         max_map_count: {}\n\
         rlimit_as: enforced for mmap, mremap, brk; rlimit_data: private writable mappings and brk (mmap, brk, mprotect); rlimit_stack: depth of the fixed 8 MiB stack (RLIMIT_RSS not enforced)\n\
         user_arith_overflow: mm syscalls and ELF loader use checked arithmetic (overflow panics were remotely triggerable)\n\
         not_done: compiler-inserted kernel PAC/BTI (stable rustc cannot: Rust code has no return address signing and no landing pads), MTE (detected only), KPTI (Meltdown), per-process SSBD prctl, hardware verification (QEMU only)\n",
        if sctlr & (1 << 19) != 0 { "active" } else { "no" },
        audit.writable_exec,
        audit.exec_outside_text,
        if audit.writable_exec == 0 && audit.exec_outside_text == 0 { "active (all RAM mappings PXN)" } else { "NO" },
        audit.user,
        crate::mm::kstack::STACKS_LIVE.load(Ordering::Relaxed),
        crate::mm::kstack::OVERFLOWS.load(Ordering::Relaxed),
        if PAN.load(Ordering::Relaxed) { "active (SCTLR_EL1.SPAN=0 and PSTATE.PAN=1 on every CPU)" } else { "not supported by this CPU" },
        if bti_supported() { "active" } else { "not supported by this CPU" },
        sctlr >> 35 & 1,
        if pac_active() { "active" } else if pac_supported_hw() { "off (kernel entered at EL2)" } else { "not supported by this CPU" },
        ENTRY_EL.load(Ordering::Relaxed),
        kernel_lines,
        aslr, aslr, aslr, aslr, aslr,
        if DIRECT_SLID.load(Ordering::Relaxed) { "active" } else { "off" },
        crate::mm::paging::direct_base(),
        kaslr,
        seeded.trim_end(),
        crate::spec::proc_lines(),
        crate::mm::phys::reserve(),
        OOM_EVENTS.load(Ordering::Relaxed),
        OOM_KILLS.load(Ordering::Relaxed),
        crate::mm::uvm::MAX_MAP_COUNT,
    )
}

/// The /proc/hardening inode (mode 0400, root).
pub fn proc_node() -> alloc::sync::Arc<crate::fs::Inode> {
    crate::fs::Inode::new_gen(0o400, || { let mut s = proc_hardening(); s.push_str(&crate::secstat::render()); s.into_bytes() })
}
