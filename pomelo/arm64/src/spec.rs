// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Speculative execution mitigations and the memory tagging evaluation (what /proc/hardening says about them comes from here).
//!
//! * Spectre v1 (bounds check bypass): `index_nospec` (the array_index_nospec pattern: compare, conditional mask, CSDB) on the system
//!   call number, the descriptor table lookups, the rlimit resource and the signal action index.  Other user-controlled indices were
//!   not audited exhaustively.
//! * Spectre v2 (branch target injection) and Spectre-BHB: decided per CPU in `init_cpu`, executed by boot.S `el0_entry` on every
//!   entry from EL0 (never on EL1 -> EL1 exceptions) and only when flagged: a CPU that needs nothing pays one load and a branch (with
//!   kernel PAC on, the key swap is the only work: QEMU `-cpu max` has CSV2 = 3 and ECBHB).
//!     - CSV2 >= 1, or an in-order core without branch prediction attacks (Cortex-A35/A53/A55/A510/A520): nothing.
//!     - otherwise SMCCC_ARCH_FEATURES(SMCCC_ARCH_WORKAROUND_1) through the PSCI conduit: 0 -> call WORKAROUND_1 on every entry,
//!       1 -> not needed, unsupported -> affected, no mitigation (said so in /proc/hardening).
//!     - BHB: ECBHB or CSV2 >= 3: nothing; CLEARBHB (ID_AA64ISAR2.CLRBHB): the `clearbhb` hint; else the "k-loop" for the cores Linux lists
//!       (k=8: Cortex-A57, A72; k=24: A76, A77, N1; k=32: A78, A78AE, A78C, X1, X2, A710, V1, N2; k=11: Ampere1), else
//!       SMCCC_ARCH_WORKAROUND_3 when the firmware has it.  The loop is `k` taken branches followed by `dsb nsh; isb`.  Unknown cores are
//!       reported as affected and unmitigated.
//!   Only the code path is tested here (QEMU has no branch predictor model): that registers survive it and that it runs on every
//!   entry (`arm64.spec_force` forces the loop, CLEARBHB and an HVC/SMC workaround call to QEMU's PSCI, which answers NOT_SUPPORTED).
//! * Spectre v4 (store bypass): detected (ID_AA64PFR1_EL1.SSBS); the kernel does not touch SSBS (SCTLR_EL1.DSSBS stays 0, so PSTATE.SSBS
//!   is cleared on every exception to EL1: store bypass disabled while in the kernel).  No per-process prctl(PR_SET_SPECULATION_CTRL).
//! * Meltdown: detected (CSV3 / core list); no KPTI, so an affected core (Cortex-A57/A72/A73/A75) keeps the kernel mapped at EL0
//!   (TTBR1 is always live).
//! * MTE: detected only; not enabled, not supported (see `mte_line`).

use crate::cpu::IDREGS;
use alloc::format;
use alloc::string::String;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// Spectre v1: `idx` if `idx < size`, else 0, without a conditional branch the CPU could speculate through.  The sequence Arm
/// recommends (CMP, CSEL, CSDB): CSDB stops the CPU from predicting the selected value.
#[inline(always)]
pub fn index_nospec(idx: usize, size: usize) -> usize {
    let r: usize;
    unsafe { core::arch::asm!("cmp {i}, {s}", "csel {r}, {i}, xzr, lo", "hint #20", i = in(reg) idx, s = in(reg) size, r = lateout(reg) r, options(pure, nomem, nostack)) };
    r
}

/// Like `index_nospec`, but an out-of-range index becomes `oob` (a value the caller treats as "invalid") instead of 0.
#[inline(always)]
pub fn index_nospec_or(idx: usize, size: usize, oob: usize) -> usize {
    let r: usize;
    unsafe { core::arch::asm!("cmp {i}, {s}", "csel {r}, {i}, {o}, lo", "hint #20", i = in(reg) idx, s = in(reg) size, o = in(reg) oob, r = lateout(reg) r, options(pure, nomem, nostack)) };
    r
}

unsafe extern "C" {
    static vectors_spec: u8;
}

// flags in KENTRY[2] (boot.S el0_entry)
const F_CALL: u64 = 1 << 1;
const F_SMC: u64 = 1 << 2;
const F_CLRBHB: u64 = 1 << 4;
const LOOP_SHIFT: u32 = 8;

const SMCCC_WA1: u64 = 0x8000_8000;
const SMCCC_WA3: u64 = 0x8000_3fff;

#[derive(Clone, Copy, PartialEq, Eq)]
enum V2 {
    CpuNotAffected(u64),
    CoreNotAffected,
    Firmware(bool),
    FirmwareNotNeeded,
    Unmitigated,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Bhb {
    NotAffected,
    CoreNotAffected,
    ClearBhb,
    Loop(u64),
    Firmware(bool),
    Unmitigated,
}

static V2_STATE: AtomicU64 = AtomicU64::new(0);
static BHB_STATE: AtomicU64 = AtomicU64::new(0);
static FORCED: AtomicBool = AtomicBool::new(false);
static MIDR0: AtomicU64 = AtomicU64::new(0);

fn field(v: u64, lo: u32) -> u64 {
    (v >> lo) & 0xf
}

fn idr(i: usize) -> u64 {
    let v = IDREGS[i].load(Ordering::Relaxed);
    if v == u64::MAX { 0 } else { v }
}

fn part(midr: u64) -> (u64, u64) {
    (midr >> 24 & 0xff, midr >> 4 & 0xfff)
}

/// In-order Arm cores that Arm lists as not affected by branch target injection / BHB.
fn inorder_safe(midr: u64) -> bool {
    matches!(part(midr), (0x41, 0xd04 | 0xd03 | 0xd05 | 0xd46 | 0xd80))
}

fn bhb_loop_count(midr: u64) -> u64 {
    match part(midr) {
        (0x41, 0xd41 | 0xd42 | 0xd4b | 0xd44 | 0xd48 | 0xd47 | 0xd40 | 0xd49) => 32,
        (0x41, 0xd0b | 0xd0d | 0xd0c) => 24,
        (0xc0, 0xac3) => 11,
        (0x41, 0xd08 | 0xd07) => 8,
        _ => 0,
    }
}

fn core_name(midr: u64) -> &'static str {
    match part(midr) {
        (0x41, 0xd03) => "Cortex-A53",
        (0x41, 0xd04) => "Cortex-A35",
        (0x41, 0xd05) => "Cortex-A55",
        (0x41, 0xd07) => "Cortex-A57",
        (0x41, 0xd08) => "Cortex-A72",
        (0x41, 0xd09) => "Cortex-A73",
        (0x41, 0xd0a) => "Cortex-A75",
        (0x41, 0xd0b) => "Cortex-A76",
        (0x41, 0xd0c) => "Neoverse-N1",
        (0x41, 0xd0d) => "Cortex-A77",
        (0x41, 0xd40) => "Neoverse-V1",
        (0x41, 0xd41) => "Cortex-A78",
        (0x41, 0xd46) => "Cortex-A510",
        (0x41, 0xd47) => "Cortex-A710",
        (0x41, 0xd48) => "Cortex-X2",
        (0x41, 0xd49) => "Neoverse-N2",
        (0x41, 0xd4f) => "Neoverse-V2",
        (0x41, 0xd80) => "Cortex-A520",
        (0x41, 0xd81) => "Cortex-A720",
        (0x51, _) => "Qualcomm core",
        (0x61, _) => "Apple core",
        (0x41, _) => "other Arm core",
        _ => "unknown core",
    }
}

/// Every CPU, after SCTLR_EL1 and the kernel key are set up (psci is known by now).
pub fn init_cpu() {
    let midr = crate::cpu::midr();
    let forced = crate::platform::CMDLINE.lock().split_ascii_whitespace().any(|w| w == "arm64.spec_force");
    let pfr0 = crate::sysreg_read!("id_aa64pfr0_el1");
    let csv2 = field(pfr0, 56);
    let mmfr1 = idr(6);
    let isar2 = idr(4);
    let conduit_smc = matches!(crate::psci::method(), Some(crate::platform::PsciMethod::Smc));
    let mut flags = 0u64;
    let mut fid = 0u64;
    let mut loopk = 0u64;

    // Spectre v2
    let v2 = if csv2 >= 1 {
        V2::CpuNotAffected(csv2)
    } else if inorder_safe(midr) {
        V2::CoreNotAffected
    } else {
        match crate::psci::smccc_arch_features(SMCCC_WA1) {
            Some(0) => {
                flags |= F_CALL;
                fid = SMCCC_WA1;
                V2::Firmware(conduit_smc)
            }
            Some(_) => V2::FirmwareNotNeeded,
            None => V2::Unmitigated,
        }
    };

    // Spectre-BHB
    let bhb = if field(mmfr1, 60) >= 1 || csv2 >= 3 {
        Bhb::NotAffected
    } else if inorder_safe(midr) {
        Bhb::CoreNotAffected
    } else if field(isar2, 28) >= 1 {
        flags |= F_CLRBHB;
        Bhb::ClearBhb
    } else if bhb_loop_count(midr) != 0 {
        let k = bhb_loop_count(midr);
        loopk = k;
        Bhb::Loop(k)
    } else if crate::psci::smccc_arch_features(SMCCC_WA3) == Some(0) {
        if fid == 0 {
            flags |= F_CALL;
            fid = SMCCC_WA3;
        }
        Bhb::Firmware(conduit_smc)
    } else {
        Bhb::Unmitigated
    };
    if forced {
        // Exercise the paths: loop, CLEARBHB (a NOP where unimplemented) and a workaround call (QEMU's PSCI says NOT_SUPPORTED).
        loopk = loopk.max(32);
        flags |= F_CLRBHB;
        if crate::psci::method().is_some() {
            flags |= F_CALL;
            if fid == 0 {
                fid = SMCCC_WA1;
            }
        }
        FORCED.store(true, Ordering::Relaxed);
    }
    if flags & F_CALL != 0 && conduit_smc {
        flags |= F_SMC;
    }
    flags |= loopk << LOOP_SHIFT;
    if crate::cpu::cpu_id() == 0 || V2_STATE.load(Ordering::Relaxed) == 0 {
        V2_STATE.store(v2_code(v2), Ordering::Relaxed);
        BHB_STATE.store(bhb_code(bhb), Ordering::Relaxed);
        MIDR0.store(midr, Ordering::Relaxed);
    }
    // Merge into what boot.S reads: the loop count is the largest any CPU needs, the other bits are OR-ed (bit 0 belongs to kprot).
    if fid != 0 {
        crate::kprot::KENTRY[3].store(fid, Ordering::Relaxed);
    }
    if flags != 0 {
        // This CPU has work on EL0 entry: use the vector table whose lower-EL entries do it (boot.S vectors_spec).
        let v = &raw const vectors_spec as u64;
        crate::sysreg_write!("vbar_el1", v);
    }
    let _ = crate::kprot::KENTRY[2].try_update(Ordering::Release, Ordering::Relaxed, |old| {
        let k = (old >> LOOP_SHIFT & 0xff).max(flags >> LOOP_SHIFT & 0xff);
        Some((old | flags) & !(0xff << LOOP_SHIFT) | k << LOOP_SHIFT)
    });
}

fn v2_code(v: V2) -> u64 {
    match v {
        V2::CpuNotAffected(c) => 0x100 | c,
        V2::CoreNotAffected => 2,
        V2::Firmware(smc) => 0x300 | smc as u64,
        V2::FirmwareNotNeeded => 4,
        V2::Unmitigated => 5,
    }
}

fn bhb_code(b: Bhb) -> u64 {
    match b {
        Bhb::NotAffected => 1,
        Bhb::CoreNotAffected => 2,
        Bhb::ClearBhb => 3,
        Bhb::Loop(k) => 0x1000 | k,
        Bhb::Firmware(smc) => 0x100 | smc as u64,
        Bhb::Unmitigated => 0x200,
    }
}

fn conduit() -> &'static str {
    match crate::psci::method() {
        Some(crate::platform::PsciMethod::Smc) => "smc",
        Some(crate::platform::PsciMethod::Hvc) => "hvc",
        None => "none",
    }
}

/// The Spectre / Meltdown / SSBS / MTE lines of /proc/hardening.
pub fn proc_lines() -> String {
    let midr = MIDR0.load(Ordering::Relaxed);
    let pfr0 = crate::sysreg_read!("id_aa64pfr0_el1");
    let pfr1 = idr(1);
    let csv3 = field(pfr0, 60);
    let flags = crate::kprot::KENTRY[2].load(Ordering::Relaxed);
    let forced = if FORCED.load(Ordering::Relaxed) { "; FORCED by arm64.spec_force (loop 32, CLEARBHB, workaround call attempted: tests only)" } else { "" };
    let v2 = V2_STATE.load(Ordering::Relaxed);
    let v2s = match v2 >> 8 {
        1 => format!("not affected (CSV2={})", v2 & 0xff),
        0 if v2 == 2 => format!("not affected ({}: in-order core, no branch predictor attack)", core_name(midr)),
        0 if v2 == 4 => format!("not needed per firmware (SMCCC_ARCH_WORKAROUND_1 returned 1; conduit {})", conduit()),
        0 if v2 == 5 => format!("AFFECTED, NOT MITIGATED ({}: CSV2=0 and the firmware offers no SMCCC_ARCH_WORKAROUND_1; conduit {})", core_name(midr), conduit()),
        3 => format!("mitigated by firmware: SMCCC_ARCH_WORKAROUND_1 over {} on every entry from EL0", if v2 & 1 == 1 { "smc" } else { "hvc" }),
        _ => String::from("unknown"),
    };
    let b = BHB_STATE.load(Ordering::Relaxed);
    let bhbs = match b {
        1 => String::from("not affected (ECBHB or CSV2>=3)"),
        2 => format!("not affected ({}: in-order core)", core_name(midr)),
        3 => String::from("mitigated: CLEARBHB instruction on every entry from EL0"),
        0x100 | 0x101 => format!("mitigated by firmware: SMCCC_ARCH_WORKAROUND_3 over {} on every entry from EL0", if b & 1 == 1 { "smc" } else { "hvc" }),
        0x200 => format!("UNKNOWN, NOT MITIGATED ({}: no ECBHB, CSV2<3, no CLEARBHB, not in the known loop lists, no firmware WORKAROUND_3: affectedness cannot be determined)", core_name(midr)),
        x if x >> 12 == 1 => format!("mitigated: {}-iteration branch history clearing loop (+dsb nsh, isb) on every entry from EL0 ({})", x & 0xfff, core_name(midr)),
        _ => String::from("unknown"),
    };
    let meltdown = if csv3 >= 1 {
        format!("not affected (CSV3={})", csv3)
    } else if inorder_safe(midr) {
        format!("not affected ({}: in-order core)", core_name(midr))
    } else {
        format!("AFFECTED, NOT MITIGATED ({}: CSV3=0; no KPTI, the kernel stays mapped in TTBR1 while user code runs)", core_name(midr))
    };
    let ssbs = match field(pfr1, 4) {
        0 => String::from("not implemented by this CPU (no PSTATE.SSBS; no SMCCC_ARCH_WORKAROUND_2 call; core may or may not be affected)"),
        n => format!("PSTATE.SSBS present (SSBS={}); SCTLR_EL1.DSSBS=0 so store bypass is disabled in the kernel; user code may set SSBS itself (no prctl(PR_SET_SPECULATION_CTRL))", n),
    };
    format!(
        "spectre_v1: index masking + CSDB on: syscall number, fd table (get/entry), rlimit resource, signal action index; NOT audited exhaustively: other user-controlled indices\n\
         spectre_v2: {}{}\n\
         spectre_bhb: {}{}\n\
         spectre_v4_ssbs: {}\n\
         meltdown_kpti: {}\n\
         el0_entry_spectre_work: flags {:#x} (call {}, clearbhb {}, loop {})\n\
         {}\n",
        v2s, forced, bhbs, forced, ssbs, meltdown,
        flags & !crate::kprot::F_PAC, flags >> 1 & 1, flags >> 4 & 1, flags >> LOOP_SHIFT & 0xff,
        mte_line(pfr1),
    )
}

/// FEAT_MTE is detected and reported, nothing more: SCTLR_EL1.ATA/ATA0/TCF/TCF0 stay 0 (no tag checks, no tag access), the
/// attribute index for Tagged Normal memory is not in MAIR_EL1, prctl(PR_SET_TAGGED_ADDR_CTRL) and PROT_MTE are refused, and user ID
/// register reads hide MTE (trap.rs emulate_idreg).  See docs/arm64-mte-design.md for what a real implementation needs.
fn mte_line(pfr1: u64) -> String {
    let mte = field(pfr1, 8);
    match mte {
        0 => String::from("mte: not implemented by this CPU"),
        1 => String::from("mte: detected FEAT_MTE=1 (instructions only, no tag checking in hardware): UNSUPPORTED by this kernel, off"),
        n => format!("mte: detected FEAT_MTE{} (tag checking present): UNSUPPORTED by this kernel, off: no PROT_MTE, no prctl(PR_SET_TAGGED_ADDR_CTRL), no tag fault reporting; user tag checks do not work", n),
    }
}
