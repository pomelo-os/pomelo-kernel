// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Speculative-execution mitigations: what the CPU says it is (not) affected by, what Pomelo does about it, and the text for
//! `/sys/devices/system/cpu/vulnerabilities/*`.
//!
//! Done: enhanced IBRS set once per CPU when the CPU has it (covers kernel indirect branches), STIBP when there is no eIBRS, and an
//! IBPB (indirect branch predictor barrier) when a CPU switches to a thread of another process.  NOT done (reported as
//! "Vulnerable" when the CPU is affected): page-table isolation (Meltdown), VERW buffer clearing on return to user (MDS/TAA),
//! retpolines or IBRS-on-entry for CPUs without eIBRS, SSBD.  `spec=off` on the command line turns the switch-time barrier and the
//! MSR writes off, `spec=always` flushes at every process switch (for A/B measurements).

use super::cpu;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

const MSR_SPEC_CTRL: u32 = 0x48;
const MSR_PRED_CMD: u32 = 0x49;
const MSR_ARCH_CAPABILITIES: u32 = 0x10a;

/// Bits of CPUID.7.0:EDX.
const D_IBRS_IBPB: u32 = 1 << 26;
const D_STIBP: u32 = 1 << 27;
const D_MD_CLEAR: u32 = 1 << 10;
const D_ARCH_CAP: u32 = 1 << 29;
const D_SSBD: u32 = 1 << 31;

pub static OFF: AtomicBool = AtomicBool::new(false);
/// 0 off, 1 conditional (domain change), 2 always.
static MODE: AtomicU64 = AtomicU64::new(1);
static LAST: [AtomicU64; super::acpi::MAX_CPUS] = [const { AtomicU64::new(0) }; super::acpi::MAX_CPUS];
static IBPB: AtomicBool = AtomicBool::new(false);
static EIBRS: AtomicBool = AtomicBool::new(false);
static STIBP: AtomicBool = AtomicBool::new(false);
static CAPS: AtomicU64 = AtomicU64::new(0); // CPUID.7.0:EDX in the low half, ARCH_CAPABILITIES in the high half
static IBPB_COUNT: AtomicU64 = AtomicU64::new(0);

/// 0 = Intel/other, 1 = AMD or Hygon.
static AMD: AtomicBool = AtomicBool::new(false);
static AUTOIBRS: AtomicBool = AtomicBool::new(false);
static FAMILY: AtomicU64 = AtomicU64::new(0);
const MSR_EFER: u32 = 0xc000_0080;
const EFER_AIBRS: u64 = 1 << 21;

/// Boot CPU: read the CPU's claims, apply them on this CPU.  `args_off`: the `spec=off` command-line switch.
pub fn init(arg: Option<&str>) {
    let args_off = arg == Some("off");
    OFF.store(args_off, Ordering::Relaxed);
    MODE.store(match arg { Some("off") => 0, Some("always") => 2, _ => 1 }, Ordering::Relaxed);
    let (max, ..) = cpu::cpuid(0, 0);
    let edx = if max >= 7 { cpu::cpuid(7, 0).3 } else { 0 };
    let arch = if edx & D_ARCH_CAP != 0 { unsafe { cpu::rdmsr_safe(MSR_ARCH_CAPABILITIES) }.unwrap_or(0) } else { 0 };
    CAPS.store(edx as u64 | arch << 32, Ordering::Relaxed);
    let amd_ibpb = {
        let (ext, ..) = cpu::cpuid(0x8000_0000, 0);
        ext >= 0x8000_0008 && cpu::cpuid(0x8000_0008, 0).1 & (1 << 12) != 0
    };
    let (_, vb, vc, vd) = cpu::cpuid(0, 0);
    let amd = (vb, vd, vc) == (0x6874_7541, 0x6974_6e65, 0x444d_4163) || (vb, vd, vc) == (0x6f67_7948, 0x6e65_476e, 0x656e_6975);
    AMD.store(amd, Ordering::Relaxed);
    let (fa, ..) = cpu::cpuid(1, 0);
    let family = if (fa >> 8) & 0xf == 0xf { ((fa >> 8) & 0xf) + ((fa >> 20) & 0xff) } else { (fa >> 8) & 0xf };
    FAMILY.store(family as u64, Ordering::Relaxed);
    let autoibrs = amd && cpu::cpuid(0x8000_0000, 0).0 >= 0x8000_0021 && cpu::cpuid(0x8000_0021, 0).0 & (1 << 8) != 0;
    AUTOIBRS.store(autoibrs, Ordering::Relaxed);
    IBPB.store(edx & D_IBRS_IBPB != 0 || amd_ibpb, Ordering::Relaxed);
    EIBRS.store((arch & 2 != 0 && edx & D_IBRS_IBPB != 0) || autoibrs, Ordering::Relaxed);
    STIBP.store(edx & D_STIBP != 0, Ordering::Relaxed);
    per_cpu();
}

/// Every CPU (boot CPU from `init`, others from `ap_main`).
pub fn per_cpu() {
    if OFF.load(Ordering::Relaxed) {
        return;
    }
    let mut v = 0u64;
    if AUTOIBRS.load(Ordering::Relaxed) {
        // AMD automatic IBRS (Zen 4): one EFER bit, kernel and user predictions are kept apart by the CPU
        unsafe {
            if let Some(e) = cpu::rdmsr_safe(MSR_EFER) {
                cpu::wrmsr_safe(MSR_EFER, e | EFER_AIBRS);
            }
        }
    } else if EIBRS.load(Ordering::Relaxed) {
        v |= 1; // IBRS: stays set, the CPU's enhanced IBRS keeps user and kernel predictions apart
    } else if STIBP.load(Ordering::Relaxed) {
        v |= 2; // STIBP: sibling threads do not share indirect predictions
    }
    if v != 0 {
        unsafe {
            cpu::wrmsr_safe(MSR_SPEC_CTRL, v);
        }
    }
}

/// Context switch to a user process on `cpu` whose trust domain is `key` (effective uid and sandbox flags).  The predictors are flushed
/// so the previous process cannot steer the next one's branches (Spectre v2 across processes) -- but only when the domain changes
/// (policy `cond`, the default: root vs user, one user vs another, sandboxed vs not); `spec=always` flushes at every process
/// switch, `spec=off` never.  Measured on EPYC 8434P under KVM an IBPB costs about 2.5 us, which tripled a process ping-pong.
#[inline]
pub fn switch_barrier(cpu: usize, key: u64) {
    if !IBPB.load(Ordering::Relaxed) {
        return;
    }
    let mode = MODE.load(Ordering::Relaxed);
    if mode == 0 {
        return;
    }
    let last = LAST[cpu].swap(key, Ordering::Relaxed);
    if mode == 2 || last != key || key == u64::MAX {
        unsafe { cpu::wrmsr(MSR_PRED_CMD, 1) };
        IBPB_COUNT.fetch_add(1, Ordering::Relaxed);
    }
}

pub fn barriers() -> u64 {
    IBPB_COUNT.load(Ordering::Relaxed)
}

fn edx() -> u32 {
    CAPS.load(Ordering::Relaxed) as u32
}
fn arch() -> u64 {
    CAPS.load(Ordering::Relaxed) >> 32
}

/// One line for the boot log.
pub fn summary() -> alloc::string::String {
    use alloc::format;
    format!(
        "spec: {} family {:#x}, ibpb {}, eibrs {}, autoibrs {}, stibp {}, ssbd-cpu {}, md_clear {}, rdcl_no {}, mds_no {}, switch barrier {}",
        if AMD.load(Ordering::Relaxed) { "amd" } else { "intel/other" },
        FAMILY.load(Ordering::Relaxed),
        IBPB.load(Ordering::Relaxed),
        EIBRS.load(Ordering::Relaxed),
        AUTOIBRS.load(Ordering::Relaxed),
        STIBP.load(Ordering::Relaxed),
        edx() & D_SSBD != 0,
        edx() & D_MD_CLEAR != 0,
        arch() & 1 != 0,
        arch() & (1 << 5) != 0,
        if OFF.load(Ordering::Relaxed) { "off" } else if !IBPB.load(Ordering::Relaxed) { "unavailable" } else if MODE.load(Ordering::Relaxed) == 2 { "always" } else { "on domain change" }
    )
}

/// `(file name, text)` for /sys/devices/system/cpu/vulnerabilities.  Text follows Linux's wording.
pub fn vulnerabilities() -> alloc::vec::Vec<(&'static str, alloc::string::String)> {
    use alloc::string::{String, ToString};
    let a = arch();
    let v = |s: &str| s.to_string();
    let amd = AMD.load(Ordering::Relaxed);
    let na = || v("Not affected");
    // AMD and Hygon CPUs are not affected by the Intel data-sampling and Meltdown families; Intel says so in ARCH_CAPABILITIES.
    let meltdown = if amd || a & 1 != 0 { na() } else { v("Vulnerable: no page table isolation") };
    let mds = if amd || a & (1 << 5) != 0 { na() } else { v("Vulnerable: no buffer clearing on return to user") };
    let taa = if amd || a & (1 << 8) != 0 { na() } else { v("Vulnerable: no buffer clearing on return to user") };
    let ssb = if a & (1 << 4) != 0 { na() } else { v("Vulnerable: speculative store bypass disable is not used") };
    let l1tf = if amd || a & 8 != 0 || a & 1 != 0 { na() } else { v("Vulnerable: no PTE inversion") };
    let retbleed = if amd && FAMILY.load(Ordering::Relaxed) >= 0x19 { na() } else if amd || a & 2 == 0 { v("Vulnerable: no untrained return thunk, no IBRS on entry") } else { na() };
    let srbds = if amd { na() } else { v("Unknown: not checked") };
    let v2: String = {
        let mut s = String::new();
        s.push_str(if AUTOIBRS.load(Ordering::Relaxed) { "Mitigation: Automatic IBRS" } else if EIBRS.load(Ordering::Relaxed) { "Mitigation: Enhanced IBRS" } else { "Vulnerable: no kernel indirect branch protection" });
        if IBPB.load(Ordering::Relaxed) && !OFF.load(Ordering::Relaxed) {
            s.push_str(if MODE.load(Ordering::Relaxed) == 2 { ", IBPB: always" } else { ", IBPB: conditional (user or sandbox change)" });
        }
        if STIBP.load(Ordering::Relaxed) && !EIBRS.load(Ordering::Relaxed) && !OFF.load(Ordering::Relaxed) {
            s.push_str(", STIBP: forced");
        }
        s
    };
    alloc::vec![
        ("meltdown", meltdown),
        ("spectre_v1", v("Vulnerable: no array index masking or lfence (SMAP only stops direct misuse of user pointers)")),
        ("spectre_v2", v2),
        ("spec_store_bypass", ssb),
        ("mds", mds),
        ("tsx_async_abort", taa),
        ("l1tf", l1tf),
        ("srbds", srbds),
        ("retbleed", retbleed),
    ]
}
