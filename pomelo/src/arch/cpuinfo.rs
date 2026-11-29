// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Truthful processor description: CPUID decoding (vendor, family/model, brand, feature flags under the names
//! Linux prints in /proc/cpuinfo), cache hierarchy, and the topology (package / die / core / thread) derived
//! from the APIC ids.
//!
//! The decoder is pure: it takes a `cpuid(leaf, sub)` closure and never touches hardware, so the very same file
//! is compiled as an ordinary Linux program by tools/cpuinfo-host and checked against the host's own
//! /proc/cpuinfo and sysfs, and against recorded CPUID dumps of Intel parts.  The kernel glue at the end
//! (cfg target_os = "none") runs CPUID on the boot CPU only.  Application processors are not asked: the
//! feature set is assumed identical on all CPUs (true for every VM and for all non-hybrid parts) and the
//! topology comes from the APIC ids the firmware listed, sliced with the level widths of leaf 0xB/0x1F, exactly
//! as Linux slices them.  CPUID values come from a hypervisor and may be garbage: nothing here can panic or
//! loop unboundedly.

extern crate alloc;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

/// `cpuid(leaf, subleaf) -> [eax, ebx, ecx, edx]`.
pub type CpuidFn<'a> = &'a dyn Fn(u32, u32) -> [u32; 4];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Vendor {
    Intel,
    Amd,
    Hygon,
    Centaur,
    Other,
}

// ---------------------------------------------------------------------------------------------------------
// Feature table.  Bit positions and names follow Linux 7.3.5 arch/x86/include/asm/cpufeatures.h (the words that
// come straight from a CPUID register); the first field indexes SRC.
// ---------------------------------------------------------------------------------------------------------

/// (leaf, subleaf, register: 0 eax, 1 ebx, 2 ecx, 3 edx) of every feature word.  Indexes 0..=15; see `gated`.
const SRC: &[(u32, u32, usize)] = &[
    (0x1, 0, 3),        // 0  Linux word 0
    (0x80000001, 0, 3), // 1  word 1 (AMD extended)
    (0x1, 0, 2),        // 2  word 4
    (0xC0000001, 0, 3), // 3  word 5 (Centaur/Zhaoxin)
    (0x80000001, 0, 2), // 4  word 6
    (0x7, 0, 1),        // 5  word 9
    (0xd, 1, 0),        // 6  word 10 (xsave extensions)
    (0x7, 1, 0),        // 7  word 12
    (0x80000008, 0, 1), // 8  word 13
    (0x6, 0, 0),        // 9  word 14 (thermal and power)
    (0x8000000a, 0, 3), // 10 word 15 (SVM)
    (0x7, 0, 2),        // 11 word 16
    (0x80000007, 0, 1), // 12 word 17 (AMD RAS)
    (0x7, 0, 3),        // 13 word 18
    (0x8000001f, 0, 0), // 14 word 19 (memory encryption)
    (0x80000021, 0, 0), // 15 word 20
];

include!("cpuinfo_features.in");

/// Words that only mean something on some vendors (the register is reserved or means something else elsewhere).
fn gated(word: u8, v: Vendor, svm: bool, xsave: bool, have_c000: bool) -> bool {
    match word {
        5 => have_c000 && v == Vendor::Centaur,
        10 => xsave,
        13 | 17 | 19 | 20 => matches!(v, Vendor::Amd | Vendor::Hygon),
        15 => svm,
        _ => true,
    }
}

/// THE hook that decides which hardware features user space may use.  The kernel saves only FXSAVE state and
/// does not set CR4.OSXSAVE/FSGSBASE/PKE, so everything that needs XSAVE state or one of those CR4 bits is
/// withheld from `flags`; the XSAVE/AVX family follows what src/arch/xsave.rs actually enabled.
pub fn user_usable(name: &str) -> bool {
    const WITHHELD: &[&str] = &[
        "xsaves", "xsaveerptr", "pku", "ospke", "fsgsbase", "mpx", "xop", "fma4", "lwp", "sha512", "sm3", "sm4", "user_shstk", "ibt",
        "la57", "lam", "apx_f", "apx", "tbm", "sme", "sev", "sev_es", "sev_snp", "sme_coherent",
    ];
    if name.starts_with("amx") || WITHHELD.contains(&name) {
        return false;
    }
    let (xsave, avx, avx512) = xsave_state();
    match name {
        // Hardware virtualisation is shown when /dev/kvm can really run guests (src/virt).
        "svm" | "vmx" => virt_usable(name),
        "xsave" | "osxsave" | "xsaveopt" | "xsavec" | "xgetbv1" => xsave,
        "fma" | "f16c" | "vaes" | "vpclmulqdq" => avx,
        n if n.starts_with("avx512") => avx512,
        n if n.starts_with("avx") => avx,
        _ => true,
    }
}

#[cfg(target_os = "none")]
fn virt_usable(name: &str) -> bool {
    crate::virt::flag_usable(name)
}
#[cfg(not(target_os = "none"))]
fn virt_usable(_name: &str) -> bool {
    false
}

/// (XSAVE in use, YMM usable, ZMM usable): what the kernel really enabled (src/arch/xsave.rs).
#[cfg(target_os = "none")]
fn xsave_state() -> (bool, bool, bool) {
    (crate::arch::xsave::xsave_enabled(), crate::arch::xsave::avx_enabled(), crate::arch::xsave::avx512_enabled())
}
/// Host builds (decoder tests): nothing is enabled, like a kernel without XSAVE.
#[cfg(not(target_os = "none"))]
fn xsave_state() -> (bool, bool, bool) {
    (false, false, false)
}

fn reg_of(c: CpuidFn, max: &[u32; 3], leaf: u32, sub: u32, reg: usize) -> u32 {
    let range_max = match leaf >> 28 {
        0 => max[0],
        8 => max[1],
        0xC => max[2],
        _ => u32::MAX,
    };
    if leaf > range_max {
        return 0;
    }
    c(leaf, sub)[reg]
}

/// Everything CPUID says about one logical processor except topology and caches.
#[derive(Clone, Debug)]
pub struct Ident {
    pub vendor: Vendor,
    pub vendor_id: String,
    pub family: u32,
    pub model: u32,
    pub stepping: u32,
    pub brand: String,
    pub max_basic: u32,
    pub max_ext: u32,
    /// Raw hardware feature names (Linux spelling).
    pub raw_flags: Vec<&'static str>,
    pub clflush_size: u32,
    pub phys_bits: u32,
    pub virt_bits: u32,
    pub hypervisor: Option<String>,
    pub initial_apicid: u32,
}

impl Ident {
    /// The flags user space can really use (see `user_usable`).
    pub fn user_flags(&self) -> Vec<&'static str> {
        self.raw_flags.iter().copied().filter(|n| user_usable(n)).collect()
    }
}

fn text_of(regs: &[u32]) -> String {
    let mut b = Vec::new();
    for r in regs {
        b.extend_from_slice(&r.to_le_bytes());
    }
    // Garbage from a hypervisor must still print as a single clean line.
    b.iter().map(|&c| if (0x20..0x7f).contains(&c) { c as char } else { '.' }).collect()
}

pub fn vendor_of(id: &str) -> Vendor {
    match id {
        "GenuineIntel" => Vendor::Intel,
        "AuthenticAMD" => Vendor::Amd,
        "HygonGenuine" => Vendor::Hygon,
        "CentaurHauls" | "  Shanghai  " => Vendor::Centaur,
        _ => Vendor::Other,
    }
}

pub fn identify(c: CpuidFn) -> Ident {
    let l0 = c(0, 0);
    let max_basic = l0[0].min(0x3fff_ffff);
    let vendor_id = text_of(&[l0[1], l0[3], l0[2]]);
    let vendor = vendor_of(&vendor_id);
    let ext = c(0x8000_0000, 0);
    let max_ext = if ext[0] >> 28 == 8 { ext[0] } else { 0x8000_0000 };
    let cen = c(0xC000_0000, 0);
    let max_cen = if vendor == Vendor::Centaur && cen[0] >> 24 == 0xC0 { cen[0] } else { 0xC000_0000 };
    let max = [max_basic, max_ext, max_cen];

    let (mut family, mut model, mut stepping, mut clflush, mut initial) = (0, 0, 0, 64, 0);
    let l1 = if max_basic >= 1 { c(1, 0) } else { [0; 4] };
    if max_basic >= 1 {
        let a = l1[0];
        family = (a >> 8) & 0xf;
        model = (a >> 4) & 0xf;
        stepping = a & 0xf;
        if family == 0xf {
            family += (a >> 20) & 0xff;
        }
        if family >= 6 {
            model += ((a >> 16) & 0xf) << 4;
        }
        if l1[3] & (1 << 19) != 0 {
            clflush = ((l1[1] >> 8) & 0xff) * 8;
        }
        initial = l1[1] >> 24;
    }
    if clflush == 0 {
        clflush = 64;
    }

    let mut brand = String::new();
    if max_ext >= 0x8000_0004 {
        let mut regs = Vec::new();
        for l in 0x8000_0002..=0x8000_0004 {
            regs.extend_from_slice(&c(l, 0));
        }
        brand = text_of(&regs).trim_matches(|ch: char| ch == '.' || ch == ' ').to_string();
    }

    // Feature words.
    let svm = {
        let e1 = if max_ext >= 0x8000_0001 { c(0x8000_0001, 0)[2] } else { 0 };
        e1 & (1 << 2) != 0
    };
    let xsave = l1[2] & (1 << 26) != 0;
    let have_c000 = max_cen >= 0xC000_0001;
    let mut flags: Vec<&'static str> = Vec::new();
    let mut vals = [0u32; 16];
    for (i, &(leaf, sub, reg)) in SRC.iter().enumerate() {
        vals[i] = reg_of(c, &max, leaf, sub, reg);
        if leaf == 7 && sub == 1 && max_basic < 7 {
            vals[i] = 0;
        }
        if leaf == 7 && sub == 1 && c(7, 0)[0] < 1 {
            vals[i] = 0; // subleaf 1 exists only if subleaf 0 reports it
        }
    }
    // Linux-synthesised flags that are plain CPUID facts, placed where Linux prints them.
    let ext7d = reg_of(c, &max, 0x8000_0007, 0, 3);
    let t6c = reg_of(c, &max, 6, 0, 2);
    let mut late: Vec<&'static str> = Vec::new();
    for &(wi, bit, name) in FEATURES {
        let word = SRC_WORD[wi as usize];
        if !gated(word, vendor, svm, xsave, have_c000) {
            continue;
        }
        if vals[wi as usize] & (1 << bit) != 0 && !flags.contains(&name) {
            flags.push(name);
        }
    }
    let inv_tsc = ext7d & (1 << 8) != 0;
    let pre: Vec<&'static str> = {
        let mut p = Vec::new();
        if inv_tsc {
            p.push("constant_tsc");
        }
        if family >= 6 {
            p.push("rep_good");
        }
        p.push("nopl");
        if inv_tsc {
            p.push("nonstop_tsc");
        }
        p.push("cpuid");
        if t6c & 1 != 0 {
            p.push("aperfmperf");
        }
        p
    };
    if matches!(vendor, Vendor::Amd | Vendor::Hygon) {
        if ext7d & (1 << 14) != 0 {
            late.push("rapl");
        }
        if ext7d & (1 << 7) != 0 {
            late.push("hw_pstate");
        }
        if ext7d & (1 << 9) != 0 {
            late.push("cpb");
        }
        if ext7d & (1 << 11) != 0 {
            late.push("proc_feedback");
        }
        let e8 = reg_of(c, &max, 0x8000_0008, 0, 1);
        for (bit, name) in [(12, "ibpb"), (14, "ibrs"), (15, "stibp"), (24, "ssbd")] {
            if e8 & (1 << bit) != 0 {
                late.push(name);
            }
        }
        late.push("vmmcall");
        if family > 0x16 {
            late.push("extd_apicid");
        }
        if reg_of(c, &max, 0x8000_0020, 0, 1) & 2 != 0 {
            late.push("mba");
        }
        let e22 = reg_of(c, &max, 0x8000_0022, 0, 0);
        if max_ext >= 0x8000_0022 {
            if e22 & 1 != 0 {
                late.push("perfmon_v2");
            }
            if e22 & 2 != 0 {
                late.push("amd_lbr_v2");
            }
        }
    }
    if t6c & (1 << 3) != 0 {
        late.push("epb");
    }
    if vendor == Vendor::Intel && max_basic >= 0xA && c(0xA, 0)[0] & 0xff != 0 {
        late.push("arch_perfmon");
    }
    if max_basic >= 0x10 && vendor != Vendor::Other {
        let r = c(0x10, 0)[1];
        if r & 2 != 0 {
            late.push("cat_l3");
        }
        if r & 4 != 0 {
            late.push("cat_l2");
        }
        if r & 8 != 0 && vendor == Vendor::Intel {
            late.push("mba");
        }
        if c(0x10, 1)[2] & 4 != 0 {
            late.push("cdp_l3");
        }
    }
    // The TSC frequency is known when the hypervisor or the crystal leaf says so.
    let hyp_bit = l1[2] & (1 << 31) != 0;
    let mut hypervisor = None;
    if hyp_bit {
        let h = c(0x4000_0000, 0);
        {
            // The signature is 12 bytes, NUL padded ("KVMKVMKVM\0\0\0"); anything unprintable is not one.
            let mut b = Vec::new();
            for r in [h[1], h[2], h[3]] {
                b.extend_from_slice(&r.to_le_bytes());
            }
            while b.last() == Some(&0) {
                b.pop();
            }
            if !b.is_empty() && b.iter().all(|c| (0x20..0x7f).contains(c)) {
                hypervisor = Some(b.iter().map(|&c| c as char).collect::<String>().trim_end().to_string());
            }
        }
        if h[0] >= 0x4000_0010 && c(0x4000_0010, 0)[0] != 0 {
            late.push("tsc_known_freq");
        }
    } else if vendor == Vendor::Intel && max_basic >= 0x15 {
        let t = c(0x15, 0);
        if t[0] != 0 && t[1] != 0 && t[2] != 0 {
            late.push("tsc_known_freq");
        }
    }
    // Final order: Linux prints by word, so the synthetic block (word 3) goes after the "ht syscall nx" word 1 flags
    // and before word 4; for a flag line that parsers only search that precision is not needed, only completeness.
    let split = flags.iter().position(|&f| f == "pni" || f == "pclmulqdq").unwrap_or(flags.len());
    let mut all: Vec<&'static str> = flags[..split].to_vec();
    for p in pre {
        if !all.contains(&p) {
            all.push(p);
        }
    }
    for f in late.iter().copied().filter(|f| *f != "tsc_known_freq" && *f != "hypervisor") {
        if !all.contains(&f) {
            all.push(f);
        }
    }
    all.extend_from_slice(&flags[split..]);
    if late.contains(&"tsc_known_freq") {
        all.push("tsc_known_freq");
    }

    let (mut pb, mut vb) = (36, 48);
    if max_ext >= 0x8000_0008 {
        let e = c(0x8000_0008, 0)[0];
        pb = e & 0xff;
        vb = (e >> 8) & 0xff;
        if pb == 0 || pb > 52 {
            pb = 36;
        }
        if vb == 0 || vb > 57 {
            vb = 48;
        }
    } else if l1[3] & (1 << 6) == 0 {
        pb = 32;
    }
    Ident {
        vendor,
        vendor_id,
        family,
        model,
        stepping,
        brand,
        max_basic,
        max_ext,
        raw_flags: all,
        clflush_size: clflush,
        phys_bits: pb,
        virt_bits: vb,
        hypervisor,
        initial_apicid: initial,
    }
}

// ---------------------------------------------------------------------------------------------------------
// Topology
// ---------------------------------------------------------------------------------------------------------

/// Widths of the APIC-id fields (Linux's "domain shifts"): an id shifted right by `smt` is the core within its
/// die/package; by `core` the die within the package; by `pkg` the package.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shifts {
    pub smt: u32,
    pub core: u32,
    pub die: u32,
    pub pkg: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Topo {
    pub package: u32,
    pub die: u32,
    pub core: u32,
    pub thread: u32,
}

fn order(n: u32) -> u32 {
    // ceil(log2(n)), 0 for n <= 1
    if n <= 1 { 0 } else { 32 - (n - 1).leading_zeros() }
}

/// Decode the level widths: leaf 0x1F, else 0xB (type 1 SMT, 2 core, 3 module, 4 tile, 5 die, 6 die group),
/// else the legacy leaf 1 / leaf 4 / AMD leaf 0x80000008 counts.
pub fn shifts(c: CpuidFn, id: &Ident) -> Shifts {
    for leaf in [0x1Fu32, 0xB] {
        if id.max_basic < leaf {
            continue;
        }
        let (mut smt, mut core_end, mut die_end, mut seen_smt, mut last) = (0u32, 0u32, 0u32, false, 0u32);
        for sub in 0..8 {
            let r = c(leaf, sub);
            let kind = (r[2] >> 8) & 0xff;
            if kind == 0 {
                break;
            }
            let sh = r[0] & 0x1f;
            if sh < last {
                return legacy_shifts(c, id); // not monotonic: the hypervisor made it up
            }
            last = sh;
            match kind {
                1 => {
                    smt = sh;
                    seen_smt = true;
                }
                2..=4 => core_end = core_end.max(sh),
                5 | 6 => die_end = die_end.max(sh),
                _ => {}
            }
        }
        if !seen_smt && leaf == 0xB {
            continue;
        }
        let core = core_end.max(smt);
        let die = die_end.max(core);
        return Shifts { smt, core, die, pkg: last.max(die) };
    }
    legacy_shifts(c, id)
}

fn legacy_shifts(c: CpuidFn, id: &Ident) -> Shifts {
    if id.max_basic < 1 {
        return Shifts { smt: 0, core: 0, die: 0, pkg: 0 };
    }
    let l1 = c(1, 0);
    if l1[3] & (1 << 28) == 0 {
        return Shifts { smt: 0, core: 0, die: 0, pkg: 0 };
    }
    let logical = ((l1[1] >> 16) & 0xff).max(1);
    if matches!(id.vendor, Vendor::Amd | Vendor::Hygon) {
        let mut nc = 1;
        let mut pkg_bits = 0;
        if id.max_ext >= 0x8000_0008 {
            let e = c(0x8000_0008, 0)[2];
            nc = (e & 0xff) + 1;
            pkg_bits = (e >> 12) & 0xf;
        }
        let mut tpc = 1;
        if id.max_ext >= 0x8000_001E && c(0x8000_0001, 0)[2] & (1 << 22) != 0 {
            tpc = ((c(0x8000_001E, 0)[1] >> 8) & 0xff) + 1;
        }
        let smt = order(tpc);
        let pkg = (if pkg_bits != 0 { pkg_bits } else { order(nc) }).max(smt);
        return Shifts { smt, core: pkg, die: pkg, pkg };
    }
    let mut cores = 1;
    if id.max_basic >= 4 {
        cores = ((c(4, 0)[0] >> 26) & 0x3f) + 1;
    }
    let smt = order((logical / cores).max(1));
    let pkg = order(logical).max(smt).max(order(cores) + smt);
    Shifts { smt, core: pkg, die: pkg, pkg }
}

fn mask(bits: u32) -> u32 {
    if bits >= 32 { u32::MAX } else { (1u32 << bits) - 1 }
}

pub fn locate(s: &Shifts, apic: u32) -> Topo {
    let sh = |n: u32| if n >= 32 { 0 } else { apic >> n };
    Topo {
        package: sh(s.pkg),
        die: sh(s.core) & mask(s.die - s.core),
        // package-relative, so SMT siblings share it and distinct cores (also across dies) differ
        core: (apic & mask(s.pkg)) >> s.smt.min(31),
        thread: apic & mask(s.smt),
    }
}

// ---------------------------------------------------------------------------------------------------------
// Caches
// ---------------------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cache {
    pub level: u32,
    /// 1 data, 2 instruction, 3 unified
    pub kind: u32,
    pub size: u64,
    pub line: u32,
    pub sets: u32,
    pub ways: u32,
    /// Width in bits of the APIC-id prefix that identifies the sharing domain (Linux: index_msb).
    pub share_shift: u32,
}

impl Cache {
    pub fn kind_name(&self) -> &'static str {
        match self.kind {
            1 => "Data",
            2 => "Instruction",
            _ => "Unified",
        }
    }
}

pub fn caches(c: CpuidFn, id: &Ident, sh: &Shifts) -> Vec<Cache> {
    let mut out = Vec::new();
    let leaf = match id.vendor {
        Vendor::Intel | Vendor::Centaur if id.max_basic >= 4 => Some(4),
        Vendor::Amd | Vendor::Hygon if id.max_ext >= 0x8000_001D && c(0x8000_0001, 0)[2] & (1 << 22) != 0 => Some(0x8000_001D),
        Vendor::Other if id.max_basic >= 4 => Some(4),
        _ => None,
    };
    if let Some(leaf) = leaf {
        for sub in 0..16 {
            let r = c(leaf, sub);
            let kind = r[0] & 0x1f;
            if kind == 0 {
                break;
            }
            if kind > 3 {
                continue;
            }
            let level = (r[0] >> 5) & 7;
            let sharing = ((r[0] >> 14) & 0xfff) + 1;
            let ways = (r[1] >> 22) + 1;
            let parts = ((r[1] >> 12) & 0x3ff) + 1;
            let line = (r[1] & 0xfff) + 1;
            let sets = r[2].wrapping_add(1);
            let size = ways as u64 * parts as u64 * line as u64 * sets as u64;
            if level == 0 || size == 0 {
                continue;
            }
            out.push(Cache { level, kind, size, line, sets, ways, share_shift: order(sharing).min(sh.pkg.max(order(sharing))) });
        }
        return out;
    }
    if id.vendor == Vendor::Amd && id.max_ext >= 0x8000_0006 {
        let thr = 1u32 << sh.smt.min(8);
        let pk = 1u32 << sh.pkg.min(8);
        let assoc = |e: u32| match e {
            1 => 1,
            2 => 2,
            4 => 4,
            6 => 8,
            8 => 16,
            0xA => 32,
            0xB => 48,
            0xC => 64,
            0xD => 96,
            0xE => 128,
            _ => 0,
        };
        let l5 = c(0x8000_0005, 0);
        for (kind, r) in [(1u32, l5[2]), (2, l5[3])] {
            let kb = r >> 24;
            let ways = (r >> 16) & 0xff;
            let line = r & 0xff;
            if kb != 0 && ways != 0 && line != 0 {
                let size = kb as u64 * 1024;
                out.push(Cache { level: 1, kind, size, line, sets: (size / (ways as u64 * line as u64)) as u32, ways, share_shift: order(thr) });
            }
        }
        let l6 = c(0x8000_0006, 0);
        let l2 = [(2u32, (l6[2] >> 16) as u64 * 1024, assoc((l6[2] >> 12) & 0xf), l6[2] & 0xff, thr)];
        let l3 = [(3u32, (l6[3] >> 18) as u64 * 512 * 1024, assoc((l6[3] >> 12) & 0xf), l6[3] & 0xff, pk)];
        for (level, size, ways, line, share) in l2.into_iter().chain(l3) {
            if size != 0 && ways != 0 && line != 0 {
                out.push(Cache { level, kind: 3, size, line, sets: (size / (ways as u64 * line as u64)) as u32, ways, share_shift: order(share) });
            }
        }
    }
    out
}

/// The "cache size" of /proc/cpuinfo in KB: AMD prints the L2, Intel the largest level (as Linux does).
pub fn cpuinfo_cache_kb(id: &Ident, caches: &[Cache]) -> u64 {
    let pick = if matches!(id.vendor, Vendor::Amd | Vendor::Hygon) {
        caches.iter().filter(|k| k.level == 2).map(|k| k.size).max()
    } else {
        caches.iter().filter(|k| k.kind != 2).max_by_key(|k| k.level).map(|k| k.size)
    };
    pick.unwrap_or(0) / 1024
}

// ---------------------------------------------------------------------------------------------------------
// CPU sets
// ---------------------------------------------------------------------------------------------------------

/// "0-3,8" (Linux's list format).
pub fn cpulist(mask: u64) -> String {
    let mut s = String::new();
    let mut i = 0;
    while i < 64 {
        if mask >> i & 1 == 0 {
            i += 1;
            continue;
        }
        let mut j = i;
        while j + 1 < 64 && mask >> (j + 1) & 1 != 0 {
            j += 1;
        }
        if !s.is_empty() {
            s.push(',');
        }
        if i == j {
            s += &i.to_string();
        } else {
            s += &format!("{i}-{j}");
        }
        i = j + 1;
    }
    s
}

/// Hex bitmap like Linux's "%*pb": ceil(nbits/4) digits in groups of 8 separated by commas.
pub fn cpumap(mask: u64, nbits: usize) -> String {
    let digits = nbits.max(1).div_ceil(4);
    let mut s = String::new();
    for d in (0..digits).rev() {
        let nib = if d < 16 { (mask >> (4 * d)) & 0xf } else { 0 };
        s.push(char::from_digit(nib as u32, 16).unwrap());
        if d % 8 == 0 && d != 0 {
            s.push(',');
        }
    }
    s
}

// ---------------------------------------------------------------------------------------------------------
// Whole-machine view
// ---------------------------------------------------------------------------------------------------------

pub struct Machine {
    pub id: Ident,
    pub shifts: Shifts,
    pub caches: Vec<Cache>,
    pub apic: Vec<u32>,
    pub topo: Vec<Topo>,
}

impl Machine {
    pub fn new(c: CpuidFn, apic: &[u32]) -> Machine {
        let id = identify(c);
        let sh = shifts(c, &id);
        let caches = caches(c, &id, &sh);
        let topo = apic.iter().map(|&a| locate(&sh, a)).collect();
        Machine { id, shifts: sh, caches, apic: apic.to_vec(), topo }
    }

    pub fn n(&self) -> usize {
        self.apic.len().min(64)
    }

    pub fn package_mask(&self, cpu: usize) -> u64 {
        (0..self.n()).filter(|&j| self.topo[j].package == self.topo[cpu].package).fold(0, |m, j| m | 1 << j)
    }

    pub fn die_mask(&self, cpu: usize) -> u64 {
        (0..self.n())
            .filter(|&j| self.topo[j].package == self.topo[cpu].package && self.topo[j].die == self.topo[cpu].die)
            .fold(0, |m, j| m | 1 << j)
    }

    pub fn thread_mask(&self, cpu: usize) -> u64 {
        (0..self.n())
            .filter(|&j| self.topo[j].package == self.topo[cpu].package && self.topo[j].core == self.topo[cpu].core)
            .fold(0, |m, j| m | 1 << j)
    }

    /// Cores (distinct core ids) among the CPUs of the package.
    pub fn cores_in_package(&self, cpu: usize) -> usize {
        let mut ids: Vec<u32> = (0..self.n()).filter(|&j| self.topo[j].package == self.topo[cpu].package).map(|j| self.topo[j].core).collect();
        ids.sort_unstable();
        ids.dedup();
        ids.len()
    }

    pub fn cache_mask(&self, cpu: usize, k: &Cache) -> u64 {
        let s = k.share_shift.min(31);
        (0..self.n()).filter(|&j| self.apic[j] >> s == self.apic[cpu] >> s).fold(0, |m, j| m | 1 << j)
    }

    /// `/proc/cpuinfo` text.  `raw` prints every hardware flag instead of the user-usable ones.
    pub fn cpuinfo(&self, mhz_khz: u64, raw: bool) -> String {
        let id = &self.id;
        let flags = if raw { id.raw_flags.clone() } else { id.user_flags() };
        let kb = cpuinfo_cache_kb(id, &self.caches);
        let mut s = String::new();
        for i in 0..self.n() {
            let t = &self.topo[i];
            let name = if id.brand.is_empty() { "Unknown CPU".to_string() } else { id.brand.clone() };
            s += &format!(
                "processor\t: {i}\nvendor_id\t: {}\ncpu family\t: {}\nmodel\t\t: {}\nmodel name\t: {}\nstepping\t: {}\nmicrocode\t: 0x0\ncpu MHz\t\t: {}.{:03}\n",
                id.vendor_id, id.family, id.model, name, id.stepping, mhz_khz / 1000, mhz_khz % 1000
            );
            if kb != 0 {
                s += &format!("cache size\t: {kb} KB\n");
            }
            s += &format!(
                "physical id\t: {}\nsiblings\t: {}\ncore id\t\t: {}\ncpu cores\t: {}\napicid\t\t: {}\ninitial apicid\t: {}\nfpu\t\t: yes\nfpu_exception\t: yes\ncpuid level\t: {}\nwp\t\t: yes\nflags\t\t: {}\n",
                t.package,
                self.package_mask(i).count_ones(),
                t.core,
                self.cores_in_package(i),
                self.apic[i],
                self.apic[i],
                id.max_basic,
                flags.join(" ")
            );
            let bogo100 = mhz_khz * 2 / 10;
            s += &format!(
                "bogomips\t: {}.{:02}\nclflush size\t: {}\ncache_alignment\t: {}\naddress sizes\t: {} bits physical, {} bits virtual\npower management:\n\n",
                bogo100 / 100,
                bogo100 % 100,
                id.clflush_size,
                id.clflush_size,
                id.phys_bits,
                id.virt_bits
            );
        }
        s
    }
}

// ---------------------------------------------------------------------------------------------------------
// Kernel glue
// ---------------------------------------------------------------------------------------------------------

#[cfg(target_os = "none")]
mod glue {
    use super::*;
    use crate::arch::{cpu, numa, smp};
    use crate::sync::Spinlock;
    use alloc::sync::Arc;

    static CACHE: Spinlock<Option<Arc<Machine>>> = Spinlock::new(None);
    static NUMA: Spinlock<Option<Arc<numa::Numa>>> = Spinlock::new(None);

    /// The machine as seen at boot (computed on first use, after all CPUs are up).
    pub fn machine() -> Arc<Machine> {
        if let Some(m) = CACHE.lock().as_ref() {
            return m.clone();
        }
        let n = smp::online().min(64);
        let apic: Vec<u32> = (0..n).map(|i| smp::stats(i).0).collect();
        let f = |l: u32, s: u32| {
            let (a, b, c, d) = cpu::cpuid(l, s);
            [a, b, c, d]
        };
        let m = Arc::new(Machine::new(&f, &apic));
        *CACHE.lock() = Some(m.clone());
        m
    }

    /// Drop the cached views so the shutdown leak check sees the heap empty (they are rebuilt on demand).
    pub fn shutdown() {
        *CACHE.lock() = None;
        *NUMA.lock() = None;
    }

    pub fn tsc_khz() -> u64 {
        crate::drivers::tsc_hz() / 1000
    }

    pub fn numa() -> Arc<numa::Numa> {
        if let Some(n) = NUMA.lock().as_ref() {
            return n.clone();
        }
        let m = machine();
        let tables = crate::acpi::table_files();
        let find = |sig: &str| tables.iter().find(|(n, _)| n == sig).map(|(_, d)| d.clone());
        let srat = find("SRAT");
        let slit = find("SLIT");
        let total_kb = (crate::mm::phys::stats().1 * 4) as u64;
        let n = Arc::new(numa::build(srat.as_deref().map(|v| v.as_slice()), slit.as_deref().map(|v| v.as_slice()), &m.apic, total_kb));
        *NUMA.lock() = Some(n.clone());
        n
    }

    /// The Cpus_allowed / Mems_allowed lines of /proc/PID/status (libnuma reads them; there is no per-process
    /// restriction, so they list every online CPU and node).
    pub fn allowed_status() -> String {
        let m = machine();
        let nm = numa();
        let n = m.n();
        let all = if n >= 64 { u64::MAX } else { (1u64 << n) - 1 };
        let k = nm.nodes.len();
        let nall = if k >= 64 { u64::MAX } else { (1u64 << k) - 1 };
        format!(
            "Cpus_allowed:\t{}\nCpus_allowed_list:\t{}\nMems_allowed:\t{}\nMems_allowed_list:\t{}\n",
            cpumap(all, n),
            cpulist(all),
            cpumap(nall, k),
            cpulist(nall)
        )
    }

    /// /proc/hypervisor: the vendor string of leaf 0x40000000 (empty file when not virtualised).
    pub fn hypervisor() -> String {
        machine().id.hypervisor.clone().map(|h| h + "\n").unwrap_or_default()
    }
}

#[cfg(target_os = "none")]
pub use glue::*;
