// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Guest CPUID: what KVM_GET_SUPPORTED_CPUID offers (the host's leaves with everything Pomelo does not virtualise
//! masked out) and the lookup done when a guest executes CPUID.  No kernel dependencies (host-testable).

use super::abi::{CpuidEntry, KVM_CPUID_FLAG_SIGNIFCANT_INDEX};
use alloc::vec::Vec;

// Leaf 1 ECX.
const F1C_KEEP: u32 = 1 << 0 // sse3
    | 1 << 1 // pclmulqdq
    | 1 << 9 // ssse3
    | 1 << 13 // cx16
    | 1 << 19 // sse4.1
    | 1 << 20 // sse4.2
    | 1 << 22 // movbe
    | 1 << 23 // popcnt
    | 1 << 25 // aes
    | 1 << 30; // rdrand
/// "Running under a hypervisor".
pub const F1C_HYPERVISOR: u32 = 1 << 31;
// Leaf 1 EDX: fpu vme(no) de(no) pse tsc msr pae mce(no) cx8 apic(no: no local APIC model) sep mtrr(no) pge mca(no) cmov pat
// pse36 clflush mmx fxsr sse sse2.
const F1D_KEEP: u32 = 1 << 0 | 1 << 3 | 1 << 4 | 1 << 5 | 1 << 6 | 1 << 8 | 1 << 11 | 1 << 13 | 1 << 15 | 1 << 16 | 1 << 17 | 1 << 19 | 1 << 23 | 1 << 24 | 1 << 25 | 1 << 26;
// Leaf 7.0 EBX: fsgsbase bmi1 bmi2 smep erms rdseed adx smap clflushopt clwb sha.
const F7B_KEEP: u32 = 1 << 0 | 1 << 3 | 1 << 7 | 1 << 8 | 1 << 9 | 1 << 18 | 1 << 19 | 1 << 20 | 1 << 23 | 1 << 24 | 1 << 29;
// Leaf 0x80000001 ECX: lahf_lm cr8_legacy abm sse4a misalignsse 3dnowprefetch.
const F81C_KEEP: u32 = 1 << 0 | 1 << 4 | 1 << 5 | 1 << 6 | 1 << 7 | 1 << 8;
// Leaf 0x80000001 EDX: syscall nx mmxext fxsr_opt pdpe1gb lm (+ the bits AMD mirrors from leaf 1 EDX).
const F81D_KEEP: u32 = 1 << 11 | 1 << 20 | 1 << 22 | 1 << 25 | 1 << 26 | 1 << 29;
const F81D_MIRROR: u32 = F1D_KEEP & 0x0183_f3ff & !(1 << 11);

/// Signature leaf of the hypervisor range.
pub const HV_BASE: u32 = 0x4000_0000;

fn entry(function: u32, index: u32, flags: u32, r: [u32; 4]) -> CpuidEntry {
    CpuidEntry { function, index, flags, eax: r[0], ebx: r[1], ecx: r[2], edx: r[3] }
}

/// The leaves offered to user space.  `host(leaf, subleaf)` is the real CPUID; `amd` selects the vendor's
/// treatment of leaf 0x80000001.
pub fn supported(host: &dyn Fn(u32, u32) -> [u32; 4], amd: bool) -> Vec<CpuidEntry> {
    let mut v = Vec::new();
    let l0 = host(0, 0);
    let max_basic = l0[0].min(7);
    v.push(entry(0, 0, 0, [max_basic, l0[1], l0[2], l0[3]]));
    if max_basic >= 1 {
        let l1 = host(1, 0);
        // EBX: keep brand index and CLFLUSH size; one logical processor, initial APIC id 0.
        v.push(entry(1, 0, 0, [l1[0], l1[1] & 0xffff | 1 << 16, l1[2] & F1C_KEEP | F1C_HYPERVISOR, l1[3] & F1D_KEEP]));
    }
    for leaf in 2..=6u32.min(max_basic) {
        // Cache descriptors (2) pass; processor serial (3), deterministic cache (4), MONITOR (5), thermal/power (6): empty.
        let r = if leaf == 2 { host(2, 0) } else { [0; 4] };
        v.push(entry(leaf, 0, 0, r));
    }
    if max_basic >= 7 {
        let l7 = host(7, 0);
        v.push(entry(7, 0, KVM_CPUID_FLAG_SIGNIFCANT_INDEX, [0, l7[1] & F7B_KEEP, 0, 0]));
    }
    // Hypervisor leaves: the KVM signature without any paravirtual feature.
    v.push(entry(HV_BASE, 0, 0, [HV_BASE + 1, 0x4b4d_564b, 0x564b_4d56, 0x4d]));
    v.push(entry(HV_BASE + 1, 0, 0, [0; 4]));
    let e0 = host(0x8000_0000, 0);
    if e0[0] >> 16 == 0x8000 && e0[0] >= 0x8000_0001 {
        let max_ext = e0[0].min(0x8000_0008);
        v.push(entry(0x8000_0000, 0, 0, [max_ext, e0[1], e0[2], e0[3]]));
        let e1 = host(0x8000_0001, 0);
        let edx_keep = if amd { F81D_KEEP | F81D_MIRROR } else { F81D_KEEP };
        v.push(entry(0x8000_0001, 0, 0, [e1[0], if amd { e1[1] } else { 0 }, e1[2] & F81C_KEEP, e1[3] & edx_keep]));
        for leaf in 0x8000_0002..=max_ext.min(0x8000_0004) {
            v.push(entry(leaf, 0, 0, host(leaf, 0))); // brand string
        }
        for leaf in 0x8000_0005..=max_ext.min(0x8000_0006) {
            v.push(entry(leaf, 0, 0, host(leaf, 0))); // cache/TLB information
        }
        if max_ext >= 0x8000_0007 {
            v.push(entry(0x8000_0007, 0, 0, [0; 4]));
        }
        if max_ext >= 0x8000_0008 {
            // Address sizes only (no core counts, no extended feature bits).
            let e8 = host(0x8000_0008, 0);
            v.push(entry(0x8000_0008, 0, 0, [e8[0] & 0xffff, 0, 0, 0]));
        }
    }
    v
}

/// What a guest's CPUID(`leaf`, `sub`) returns: the entry user space installed with KVM_SET_CPUID2, or zeros.
pub fn lookup(table: &[CpuidEntry], leaf: u32, sub: u32) -> [u32; 4] {
    table
        .iter()
        .find(|e| e.function == leaf && (e.flags & KVM_CPUID_FLAG_SIGNIFCANT_INDEX == 0 || e.index == sub))
        .map(|e| [e.eax, e.ebx, e.ecx, e.edx])
        .unwrap_or([0; 4])
}
