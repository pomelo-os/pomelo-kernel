// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Kernel pointer authentication (PAC) and BTI, as far as a stable Rust toolchain allows.
//!
//! What the compiler cannot do: rustc 1.99 (stable) has no `-C branch-protection`; `-Z branch-protection` is nightly only, and
//! `-C target-feature=+pauth,+bti` merely lets the assembler accept the instructions: no `paciasp`/`autiasp` is emitted into
//! compiled Rust functions and no `bti` landing pads either.  So Rust code of the kernel is NOT protected.
//!
//! What this file and boot.S do instead (assembly level, all of it exercised by `arm64.hardening_test`, see `boot_test`):
//! * a kernel APIAKey drawn from the ChaCha20 generator at boot, installed on every CPU.  The user's APIAKey (per address space,
//!   hardening.rs) is swapped out only for the few instructions that use the kernel key (cpu_switch, `sign_lr`, IRQs masked) and
//!   put back right after, so exception entry and exit pay nothing and user code never runs with the kernel key: it cannot use it
//!   as a signing oracle nor see it (key registers are not accessible from EL0: an `mrs` of them is an undefined instruction -> SIGILL);
//! * the saved return address of every task context (`cpu_switch`, boot.S) is signed with PACIA, modifier = the saved stack pointer,
//!   and authenticated on resume: a corrupted or replaced saved LR panics with a message before the `ret`;
//! * the hand-written entry code (vectors, trap_common/trap_exit, cpu_switch, enter_user, ret_from_fork, kthread_entry) sits on
//!   pages of its own (`.text.gp`, `__gp_start..__gp_end`) that are mapped with PTE.GP and checked with SCTLR_EL1.BT1: an indirect
//!   branch into them that does not hit a `bti` landing pad raises a BTI exception.
//!
//! What is not covered: every compiled Rust function (no return-address signing, no landing pads, and GP is not set on the
//! pages that hold them, since they have no landing pads); the saved ELR/SPSR in trap frames; kernel data pointers.
//! CPUs without PAC / BTI (Cortex-A53, A72 as in the Raspberry Pi 3 / 4): all instructions used are hints (NOPs there), the
//! system register accesses are guarded by the flags below, GP and BT1 are not set.

use crate::platform::MAX_CPUS;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// Read by boot.S: [0] [1] kernel APIAKey lo/hi, [2] flags (bit 0: kernel PAC on, cpu_switch installs the kernel key; the rest belong to spec.rs),
/// [3] SMCCC function id for the Spectre workaround call.
#[unsafe(no_mangle)]
pub static KENTRY: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];
/// Read by boot.S on the way back to EL0: the user's APIAKey of the address space loaded on each CPU.
#[unsafe(no_mangle)]
pub static USER_IA: [[AtomicU64; 2]; MAX_CPUS] = [const { [AtomicU64::new(0), AtomicU64::new(0)] }; MAX_CPUS];

pub const F_PAC: u64 = 1;

static KPAC: AtomicBool = AtomicBool::new(false);
static KBTI: AtomicBool = AtomicBool::new(false);
/// `arm64.hardening_test_ctxpanic`: corrupt the next context signed (the panic test).
static CORRUPT_NEXT: AtomicBool = AtomicBool::new(false);

unsafe extern "C" {
    static __gp_start: u8;
    static __gp_end: u8;
    fn probe_exec(addr: u64) -> u64;
    fn probe_exec_fault();
    fn bti_probe_ok();
    fn bti_probe_bad();
    fn trap_exit();
    fn kthread_entry();
    fn kprot_autia(ptr: u64, modifier: u64) -> u64;
    fn kprot_autia_fault();
}

core::arch::global_asm!(
    r#"
    .section .text
    .global kprot_autia
kprot_autia:                            // x0 = signed pointer, x1 = modifier: autia1716 (hint #12); x0 = result
    mov     x17, x0
    mov     x16, x1
    hint    #12
    mov     x0, x17
    ret
    .global kprot_autia_fault
kprot_autia_fault:                      // the trap handler continues here when the authentication itself trapped (FEAT_FPAC)
    mov     x0, xzr
    ret
"#
);

/// Virtual range of the guarded (GP) pages: the hand-written entry code, page aligned.
pub fn guarded_range() -> (u64, u64) {
    (&raw const __gp_start as u64, &raw const __gp_end as u64)
}

pub fn bti_hw() -> bool {
    crate::sysreg_read!("id_aa64pfr1_el1") & 0xf >= 1
}

/// Boot CPU, once the entropy pool is seeded and before any context exists: the kernel key.
pub fn init_key() {
    if !crate::hardening::pac_hw() {
        return;
    }
    let mut b = [0u8; 16];
    crate::rng::fill(&mut b);
    KENTRY[0].store(u64::from_le_bytes(b[..8].try_into().unwrap()), Ordering::Relaxed);
    KENTRY[1].store(u64::from_le_bytes(b[8..].try_into().unwrap()), Ordering::Relaxed);
    crate::hardening::zeroize(&mut b);
}

/// Every CPU, after SCTLR_EL1 got EnIA/EnIB/BT0 (hardening::init_cpu): install the kernel key, turn on BTI checking at EL1.
pub fn init_cpu(sctlr_pac: bool) {
    if sctlr_pac && crate::hardening::pac_hw() {
        // The kernel key is not installed here: it lives in the registers only inside cpu_switch / sign_lr (see boot.S).
        KENTRY[2].fetch_or(F_PAC, Ordering::Release);
        KPAC.store(true, Ordering::Relaxed);
    }
    if bti_hw() {
        let sctlr = crate::sysreg_read!("sctlr_el1");
        crate::sysreg_write!("sctlr_el1", sctlr | 1 << 36); // BT1: guarded pages are enforced at EL1
        KBTI.store(true, Ordering::Relaxed);
    }
    let cmd = crate::platform::CMDLINE.lock();
    if cmd.split_ascii_whitespace().any(|w| w == "arm64.hardening_test_ctxpanic") && KPAC.load(Ordering::Relaxed) {
        CORRUPT_NEXT.store(true, Ordering::Relaxed);
    }
}

pub fn pac_active() -> bool {
    KPAC.load(Ordering::Relaxed)
}

pub fn bti_active() -> bool {
    KBTI.load(Ordering::Relaxed)
}

/// The user's APIAKey of the address space just loaded on this CPU (written back by boot.S on the way to EL0).
pub fn set_user_ia(lo: u64, hi: u64) {
    let c = crate::cpu::cpu_id();
    USER_IA[c][0].store(lo, Ordering::Relaxed);
    USER_IA[c][1].store(hi, Ordering::Relaxed);
}

fn install_ia(lo: u64, hi: u64) {
    // SAFETY: APIAKeyLo/Hi_EL1 exist (callers check KPAC, i.e. FEAT_PAuth was detected).
    unsafe { core::arch::asm!("msr s3_0_c2_c1_0, {0}", "msr s3_0_c2_c1_1, {1}", "isb", in(reg) lo, in(reg) hi, options(nomem, nostack)) };
}

/// Run `f` with the kernel APIAKey installed (IRQs masked), then put this CPU's user key back, exactly like cpu_switch does.
fn with_kernel_key<R>(f: impl FnOnce() -> R) -> R {
    let daif = crate::cpu::irq_save();
    let c = crate::cpu::cpu_id();
    install_ia(KENTRY[0].load(Ordering::Relaxed), KENTRY[1].load(Ordering::Relaxed));
    let r = f();
    install_ia(USER_IA[c][0].load(Ordering::Relaxed), USER_IA[c][1].load(Ordering::Relaxed));
    crate::cpu::irq_restore(daif);
    r
}

/// PACIA (kernel key) of `lr` with modifier `sp`; `lr` unchanged where the CPU has no PAC.
pub fn sign_lr(lr: u64, sp: u64) -> u64 {
    if !KPAC.load(Ordering::Relaxed) {
        return lr;
    }
    with_kernel_key(|| {
        let mut x17 = lr;
        // SAFETY: pacia1716 (hint #8) only changes x17.
        unsafe { core::arch::asm!("hint #8", inout("x17") x17, in("x16") sp, options(nomem, nostack)) };
        x17
    })
}

/// Sign the saved LR of a context that was just built by hand (x30 = r[11], sp = r[12]); `cpu_switch` authenticates it.
pub fn sign_ctx(c: &mut crate::task::Context) {
    let first_run_of_kthread = c.r[11] == kthread_entry as *const () as u64; // (make_user_task's context of pid 1 is rebuilt after it)
    c.r[11] = sign_lr(c.r[11], c.r[12]);
    if first_run_of_kthread && CORRUPT_NEXT.swap(false, Ordering::Relaxed) {
        crate::println!("hardening-test: ctxpanic: corrupting a signed saved LR; the next switch to that task must panic");
        c.r[11] ^= 1 << 3;
    }
}

#[unsafe(no_mangle)]
extern "C" fn kprot_ctx_auth_failed(sp: u64, _lr: u64) -> ! {
    // The console lock may be held by the code that was running.
    unsafe { crate::console::force_unlock() };
    crate::println!("kprot: kernel pointer authentication failure: the saved return address of a task context failed PACIA authentication on cpu {} (saved sp {:#x}): corrupted kernel context or stack", crate::cpu::cpu_id(), sp);
    panic!("kernel PAC: corrupted task context (saved LR)");
}

/// Called by the fatal exception path: say what an EL1 BTI / FPAC exception is.
pub fn explain(esr: u64) {
    match esr >> 26 & 0x3f {
        0x0d => crate::println!("kprot: BTI violation in the kernel: an indirect branch hit a guarded page without a landing pad (BTYPE {})", esr & 3),
        0x1c => crate::println!("kprot: kernel pointer authentication failure (FEAT_FPAC trap on a failed autia/autib)"),
        _ => {}
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Boot self-test: `arm64.hardening_test` (bti, signed pointers).  Prints `hardening-test:` lines the test cases look for.
// ---------------------------------------------------------------------------------------------------------------

fn fault_of(f: impl FnOnce() -> u64, recover: u64) -> Option<u64> {
    crate::trap::expect_fault(recover, false);
    let r = f();
    crate::trap::expect_none();
    let esr = crate::trap::LAST_ESR.load(Ordering::Relaxed);
    let _ = r;
    (esr != 0).then_some(esr)
}

pub fn boot_test() {
    let on = crate::platform::CMDLINE.lock().split_ascii_whitespace().any(|w| w == "arm64.hardening_test");
    if !on {
        return;
    }
    let (gs, ge) = guarded_range();
    crate::println!("hardening-test: guarded text {:#x}..{:#x} ({} pages), BT1 {}, kernel PAC {}", gs, ge, (ge - gs) / 4096, bti_active(), pac_active());
    if bti_active() {
        let ok = unsafe { probe_exec(bti_probe_ok as *const () as u64) };
        let bad = fault_of(|| unsafe { probe_exec(bti_probe_bad as *const () as u64) }, probe_exec_fault as *const () as u64);
        let mid = fault_of(|| unsafe { probe_exec(trap_exit as *const () as u64) }, probe_exec_fault as *const () as u64);
        let is_bti = |e: Option<u64>| e.is_some_and(|e| e >> 26 & 0x3f == 0x0d);
        let verdict = ok == 0 && is_bti(bad) && is_bti(mid);
        crate::println!(
            "hardening-test: bti: blr to a landing pad {}, blr to an instruction without one {} (ESR {:#x}), blr into trap_exit {} (ESR {:#x}): {}",
            if ok == 0 { "runs" } else { "FAILED" },
            if is_bti(bad) { "raises a BTI exception" } else { "was NOT stopped" },
            bad.unwrap_or(0),
            if is_bti(mid) { "raises a BTI exception" } else { "was NOT stopped" },
            mid.unwrap_or(0),
            if verdict { "PASS" } else { "FAIL" }
        );
    } else {
        crate::println!("hardening-test: bti: skipped (CPU has no FEAT_BTI)");
    }
    if pac_active() {
        let lr = 0xffff_ffff_8000_1234u64;
        let m = 0xffff_0000_1234_5000u64;
        let s = sign_lr(lr, m);
        let signed = s != lr;
        let strip = |p: u64| p | 0xffff_0000_0000_0000;
        let auth = |p: u64, md: u64| -> Result<u64, u64> {
            let mut r = 0;
            match with_kernel_key(|| fault_of(|| { r = unsafe { kprot_autia(p, md) }; 0 }, kprot_autia_fault as *const () as u64)) {
                Some(esr) => Err(esr),
                None => Ok(r),
            }
        };
        let good = auth(s, m) == Ok(lr);
        // A failure shows as an FPAC trap, or as a pointer that is not the plain one (error code in the top bits).
        let rejects = |r: Result<u64, u64>| match r { Err(_) => true, Ok(v) => v != strip(lr) };
        let wrong_mod = rejects(auth(s, m + 8));
        let flipped = rejects(auth(s ^ (1 << 49), m));
        let fpac = matches!(auth(s, m + 8), Err(e) if e >> 26 & 0x3f == 0x1c);
        let verdict = signed && good && wrong_mod && flipped;
        crate::println!(
            "hardening-test: pac: signature added {}, authenticates with the right modifier {}, rejected with a wrong modifier {}, rejected after a bit flip {} (failure shows as {}): {}",
            signed, good, wrong_mod, flipped, if fpac { "an FPAC trap, EC 0x1c" } else { "error bits in the pointer, caught by the compare in cpu_switch" },
            if verdict { "PASS" } else { "FAIL" }
        );
    } else {
        crate::println!("hardening-test: pac: skipped (CPU has no pointer authentication)");
    }
}

/// The `bti_kernel:` / `pac_kernel:` lines of /proc/hardening.
pub fn proc_lines(pac_hw: bool, bti_hw: bool, entry_el: u32) -> alloc::string::String {
    use alloc::format;
    let (gs, ge) = guarded_range();
    let bti = if bti_active() {
        format!("active for hand-written code only: {} guarded page(s) (vectors, trap entry/exit, cpu_switch, enter_user, ret_from_fork, kthread_entry; SCTLR_EL1.BT1=1, PTE.GP); compiled Rust code has no landing pads and is NOT guarded (stable rustc has no branch-protection)", (ge - gs) / 4096)
    } else if bti_hw {
        alloc::string::String::from("off (CPU has BTI but it was not enabled)")
    } else {
        alloc::string::String::from("not supported by this CPU (FEAT_BTI absent)")
    };
    let pac = if pac_active() {
        format!("active for hand-written code only: random kernel APIAKey (installed only inside cpu_switch / sign_lr, the user's APIAKey is back right after; entered at EL{}), task contexts' saved LR signed with PACIA (modifier sp) and authenticated by cpu_switch; compiled Rust code does NOT use return address signing (stable rustc has no branch-protection)", entry_el)
    } else if pac_hw {
        alloc::string::String::from("off (CPU has pointer authentication but it was not enabled)")
    } else {
        alloc::string::String::from("not supported by this CPU (no FEAT_PAuth): saved context LRs are unsigned")
    };
    format!("bti_kernel: {}\npac_kernel: {}\n", bti, pac)
}
