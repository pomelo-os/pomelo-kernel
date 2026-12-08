// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! System register access and per-CPU identity.

use core::arch::asm;
use core::sync::atomic::{AtomicU64, Ordering};

/// Read a system register by name.
#[macro_export]
macro_rules! sysreg_read {
    ($name:literal) => {{
        let v: u64;
        unsafe { core::arch::asm!(concat!("mrs {}, ", $name), out(reg) v, options(nomem, nostack, preserves_flags)) };
        v
    }};
}

/// Write a system register by name (followed by an ISB).
#[macro_export]
macro_rules! sysreg_write {
    ($name:literal, $val:expr) => {{
        let v: u64 = $val;
        unsafe { core::arch::asm!(concat!("msr ", $name, ", {}"), "isb", in(reg) v, options(nomem, nostack, preserves_flags)) };
    }};
}

/// Index of the running CPU (0 = boot CPU), kept in TPIDR_EL1.
#[inline]
pub fn cpu_id() -> usize {
    sysreg_read!("tpidr_el1") as usize
}

pub fn set_cpu_id(id: usize) {
    sysreg_write!("tpidr_el1", id as u64);
}

/// MPIDR affinity fields (Aff3..Aff0) as the device tree's cpu `reg` and PSCI use them.
pub fn mpidr() -> u64 {
    sysreg_read!("mpidr_el1") & 0xff_00ff_ffff
}

pub fn current_el() -> u64 {
    (sysreg_read!("CurrentEL") >> 2) & 3
}

/// Mask IRQs; returns the previous DAIF for `irq_restore`.
#[inline]
pub fn irq_save() -> u64 {
    let daif = sysreg_read!("daif");
    unsafe { asm!("msr daifset, #2", options(nomem, nostack, preserves_flags)) };
    daif
}

#[inline]
pub fn irq_restore(daif: u64) {
    unsafe { asm!("msr daif, {}", in(reg) daif, options(nomem, nostack, preserves_flags)) };
}

pub fn irq_enable() {
    unsafe { asm!("msr daifclr, #2", options(nomem, nostack, preserves_flags)) };
}

pub fn irq_disable() {
    unsafe { asm!("msr daifset, #2", options(nomem, nostack, preserves_flags)) };
}

pub fn irqs_enabled() -> bool {
    sysreg_read!("daif") & (1 << 7) == 0
}

/// Wait for an interrupt.
pub fn wfi() {
    unsafe { asm!("wfi", options(nomem, nostack, preserves_flags)) };
}

/// Stop this CPU for good.
pub fn park() -> ! {
    irq_disable();
    loop {
        unsafe { asm!("wfe", options(nomem, nostack, preserves_flags)) };
    }
}

fn field(v: u64, lo: u32) -> u64 {
    (v >> lo) & 0xf
}

/// ID registers: [pfr0, pfr1, isar0, isar1, isar2, mmfr0, mmfr1, mmfr2, zfr0]; u64::MAX = not readable (undefined).
pub static IDREGS: [AtomicU64; 9] = [const { AtomicU64::new(u64::MAX) }; 9];
pub const IDREG_NAMES: [&str; 9] = [
    "ID_AA64PFR0_EL1", "ID_AA64PFR1_EL1", "ID_AA64ISAR0_EL1", "ID_AA64ISAR1_EL1", "ID_AA64ISAR2_EL1", "ID_AA64MMFR0_EL1",
    "ID_AA64MMFR1_EL1", "ID_AA64MMFR2_EL1", "ID_AA64ZFR0_EL1",
];

unsafe extern "C" {
    fn probe_mrs_pfr1(out: *mut u64) -> u64;
    fn probe_mrs_isar2(out: *mut u64) -> u64;
    fn probe_mrs_mmfr1(out: *mut u64) -> u64;
    fn probe_mrs_mmfr2(out: *mut u64) -> u64;
    fn probe_mrs_zfr0(out: *mut u64) -> u64;
    fn probe_fault();
}

/// Read the ID registers once, on the boot CPU (those a hypervisor may not provide are read with a recoverable fault).
pub fn init_idregs() {
    let tryread = |f: unsafe extern "C" fn(*mut u64) -> u64| -> u64 {
        let mut v = 0u64;
        crate::trap::expect_fault(probe_fault as *const () as u64, false);
        let r = unsafe { f(&mut v) };
        crate::trap::expect_none();
        if r == 0 { v } else { u64::MAX }
    };
    let pfr0 = sysreg_read!("id_aa64pfr0_el1");
    let pfr1 = tryread(probe_mrs_pfr1);
    let isar0 = sysreg_read!("id_aa64isar0_el1");
    let isar1 = sysreg_read!("id_aa64isar1_el1");
    let isar2 = tryread(probe_mrs_isar2);
    let mmfr0 = sysreg_read!("id_aa64mmfr0_el1");
    let mmfr1 = tryread(probe_mrs_mmfr1);
    let mmfr2 = tryread(probe_mrs_mmfr2);
    let zfr0 = if field(pfr0, 32) != 0 { tryread(probe_mrs_zfr0) } else { 0 };
    for (i, v) in [pfr0, pfr1, isar0, isar1, isar2, mmfr0, mmfr1, mmfr2, zfr0].into_iter().enumerate() {
        IDREGS[i].store(v, Ordering::Relaxed);
    }
}

fn idreg(i: usize) -> u64 {
    let v = IDREGS[i].load(Ordering::Relaxed);
    if v == u64::MAX { 0 } else { v }
}

/// (AT_HWCAP, AT_HWCAP2) as Linux would report them for this CPU, from the ID registers.  Only features that need
/// no kernel support are advertised (plain user-mode instructions): not CPUID, SVE/SME, pointer authentication,
/// BTI, MTE.  `hardware_features` lists the rest as the CPU reports it.
pub fn hwcap() -> (u64, u64) {
    let (pfr0, pfr1, isar0, isar1, isar2, mmfr1, mmfr2) = (idreg(0), idreg(1), idreg(2), idreg(3), idreg(4), idreg(6), idreg(7));
    let mut h = 0u64;
    let mut h2 = 0u64;
    let mut set = |bit: u32, cond: bool| {
        if cond {
            h |= 1 << bit;
        }
    };
    let fp = field(pfr0, 16);
    let simd = field(pfr0, 20);
    set(0, fp != 0xf);
    set(1, simd != 0xf);
    set(9, fp == 1);
    set(10, simd == 1);
    set(3, field(isar0, 4) >= 1);
    set(4, field(isar0, 4) >= 2);
    set(5, field(isar0, 8) >= 1);
    set(6, field(isar0, 12) >= 1);
    set(7, field(isar0, 16) >= 1);
    set(8, field(isar0, 20) >= 2);
    set(12, field(isar0, 28) >= 1);
    set(17, field(isar0, 32) >= 1);
    set(18, field(isar0, 36) >= 1);
    set(19, field(isar0, 40) >= 1);
    set(20, field(isar0, 44) >= 1);
    set(21, field(isar0, 12) >= 2);
    set(23, field(isar0, 48) >= 1);
    set(27, field(isar0, 52) >= 1);
    set(13, field(isar1, 12) >= 1);
    set(14, field(isar1, 16) >= 1);
    set(15, field(isar1, 20) >= 1);
    set(26, field(isar1, 20) >= 2);
    set(16, field(isar1, 0) >= 1);
    set(29, field(isar1, 36) >= 1); // sb
    set(28, field(pfr1, 4) >= 1); // ssbs
    set(25, field(mmfr2, 32) >= 1); // uscat (FEAT_LSE2)
    set(24, field(pfr0, 48) >= 1);
    let mut set2 = |bit: u32, cond: bool| {
        if cond {
            h2 |= 1 << bit;
        }
    };
    set2(0, field(isar1, 0) >= 2); // dcpodp
    set2(7, field(isar0, 52) >= 2); // flagm2
    set2(8, field(isar1, 32) >= 1); // frint
    set2(13, field(isar1, 52) >= 1); // i8mm
    set2(14, field(isar1, 44) >= 1); // bf16
    set2(15, field(isar1, 48) >= 1); // dgh
    set2(16, field(isar0, 60) >= 1); // rng
    set2(20, field(mmfr1, 44) >= 1); // afp
    set2(21, field(isar2, 4) >= 1); // rpres
    (h, h2)
}

/// Linux names, by bit, of AT_HWCAP and AT_HWCAP2.
pub const HWCAP_NAMES: [&str; 32] = [
    "fp", "asimd", "evtstrm", "aes", "pmull", "sha1", "sha2", "crc32", "atomics", "fphp", "asimdhp", "cpuid", "asimdrdm", "jscvt",
    "fcma", "lrcpc", "dcpop", "sha3", "sm3", "sm4", "asimddp", "sha512", "sve", "asimdfhm", "dit", "uscat", "ilrcpc", "flagm",
    "ssbs", "sb", "paca", "pacg",
];
pub const HWCAP2_NAMES: [&str; 24] = [
    "dcpodp", "sve2", "sveaes", "svepmull", "svebitperm", "svesha3", "svesm4", "flagm2", "frint", "svei8mm", "svef32mm", "svef64mm",
    "svebf16", "i8mm", "bf16", "dgh", "rng", "bti", "mte", "ecv", "afp", "rpres", "mte3", "sme",
];

/// Features the CPU reports that this kernel does not support for user space (not in AT_HWCAP): Linux names.
pub fn hardware_features() -> alloc::vec::Vec<&'static str> {
    let (pfr0, pfr1, isar1, mmfr0, zfr0) = (idreg(0), idreg(1), idreg(3), idreg(5), idreg(8));
    let mut v = alloc::vec::Vec::new();
    let mut add = |n: &'static str, c: bool| {
        if c {
            v.push(n)
        }
    };
    add("sve", field(pfr0, 32) >= 1);
    add("sve2", field(zfr0, 0) >= 1);
    add("sveaes", field(zfr0, 4) >= 1);
    add("svebitperm", field(zfr0, 16) >= 1);
    add("svebf16", field(zfr0, 20) >= 1);
    add("svesha3", field(zfr0, 32) >= 1);
    add("svei8mm", field(zfr0, 44) >= 1);
    add("svef32mm", field(zfr0, 52) >= 1);
    add("svef64mm", field(zfr0, 56) >= 1);
    add("paca", field(isar1, 4) >= 1 || field(isar1, 8) >= 1);
    add("pacg", field(isar1, 24) >= 1 || field(isar1, 28) >= 1);
    add("bti", field(pfr1, 0) >= 1);
    add("mte", field(pfr1, 8) >= 1);
    add("ecv", field(mmfr0, 60) >= 1);
    add("sme", field(pfr1, 24) >= 1);
    v
}

pub fn midr() -> u64 {
    sysreg_read!("midr_el1")
}

// ---------------------------------------------------------------------------------------------------------------
// CPU identification (MIDR), errata, cache geometry and cluster topology.  Nothing here writes an
// implementation-defined register: errata that Linux works around through CPUACTLR / ACTLR_EL1 are owned by EL3
// firmware (TF-A, Pi armstub8) and are only reported (docs/arm64-pi.md, "Cortex-A53").
// ---------------------------------------------------------------------------------------------------------------

pub const IMPL_ARM: u64 = 0x41;

/// Name of a CPU core from MIDR_EL1 (implementer, part); `None` when this table does not know it.
pub fn part_name(midr: u64) -> Option<&'static str> {
    if midr >> 24 & 0xff != IMPL_ARM {
        return None;
    }
    Some(match midr >> 4 & 0xfff {
        0xd01 => "Cortex-A32",
        0xd03 => "Cortex-A53",
        0xd04 => "Cortex-A35",
        0xd05 => "Cortex-A55",
        0xd07 => "Cortex-A57",
        0xd08 => "Cortex-A72",
        0xd09 => "Cortex-A73",
        0xd0a => "Cortex-A75",
        0xd0b => "Cortex-A76",
        0xd0c => "Neoverse-N1",
        0xd0d => "Cortex-A77",
        0xd40 => "Neoverse-V1",
        0xd41 => "Cortex-A78",
        0xd44 => "Cortex-X1",
        0xd46 => "Cortex-A510",
        0xd47 => "Cortex-A710",
        0xd48 => "Cortex-X2",
        0xd49 => "Neoverse-N2",
        _ => return None,
    })
}

pub fn is_cortex_a53(midr: u64) -> bool {
    midr >> 24 & 0xff == IMPL_ARM && midr >> 4 & 0xfff == 0xd03
}

/// "r0p4" from the variant and revision fields of MIDR_EL1.
pub fn rev_string(midr: u64) -> alloc::string::String {
    alloc::format!("r{}p{}", midr >> 20 & 0xf, midr & 0xf)
}

/// One published erratum that concerns this CPU revision, and what this kernel does about it.
pub struct Erratum {
    pub id: &'static str,
    pub what: &'static str,
    pub handling: &'static str,
}

/// Cortex-A53 errata the kernel can say something definite about, by (variant, revision) of MIDR_EL1.  The ranges are the
/// ones Linux's arch/arm64/kernel/cpu_errata.c uses; they were written down from memory of that table, not checked against the
/// Arm Software Developer Errata Notice here (no network access / no copy of the SDEN): treat them as unverified.
pub fn errata(midr: u64) -> alloc::vec::Vec<Erratum> {
    let mut v = alloc::vec::Vec::new();
    if !is_cortex_a53(midr) {
        return v;
    }
    let var = midr >> 20 & 0xf;
    let rev = midr & 0xf;
    let r = |lo: u64, hi: u64| var == 0 && rev >= lo && rev <= hi;
    if r(0, 1) {
        v.push(Erratum { id: "819472", what: "DC CVAC may not clean to the point of coherency", handling: "workaround in the kernel: DC CIVAC instead of DC CVAU in mm/uvm.rs sync_icache while CLEAN_CACHE_WORKAROUND is set (the spin-table release uses DC CIVAC always); user-space DC CVAU (libgcc __clear_cache) cannot be fixed by the kernel" });
    }
    if r(0, 2) {
        v.push(Erratum { id: "824069", what: "DC CVAC / CVAU may corrupt (same family as 819472)", handling: "same workaround as 819472" });
        v.push(Erratum { id: "826319", what: "L2 store/evict race, CPUACTLR", handling: "firmware-owned (EL3): reported only, no register written" });
        v.push(Erratum { id: "827319", what: "DMB ST / L2 interaction, CPUACTLR", handling: "firmware-owned (EL3): reported only, no register written" });
    }
    if r(0, 4) {
        v.push(Erratum { id: "835769", what: "multiply-accumulate after a memory access may produce a wrong result", handling: "compiler: +fix-cortex-a53-835769 (arm64/.cargo/config.toml), checked by tools/arm64-a53-scan.py" });
        v.push(Erratum { id: "843419", what: "ADRP at the end of a 4 KiB page followed by a load/store may load a wrong address", handling: "no linker fix available (rust-lld has none): the ELF is scanned for the sequence by tools/arm64-a53-scan.py" });
        v.push(Erratum { id: "845719", what: "AArch32 only (conditional load/store)", handling: "not applicable: the kernel has no AArch32 user mode" });
    }
    v
}

/// Per-CPU MIDR_EL1 and MPIDR_EL1 as each CPU read them when it came up (index = kernel CPU number).
pub static CPU_MIDR: [AtomicU64; 8] = [const { AtomicU64::new(0) }; 8];

/// Set when a CPU with the DC CVAC/CVAU errata (Cortex-A53 r0p0 - r0p2: 819472, 824069) is present: cache maintenance by
/// virtual address to the point of unification must then be DC CIVAC.
pub static CLEAN_CACHE_WORKAROUND: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

pub fn record_midr(cpu: usize) {
    let m = midr();
    if is_cortex_a53(m) && m >> 20 & 0xf == 0 && m & 0xf <= 2 {
        CLEAN_CACHE_WORKAROUND.store(true, Ordering::Release);
    }
    if cpu < CPU_MIDR.len() {
        CPU_MIDR[cpu].store(m, Ordering::Release);
    }
}

pub fn cpu_midr(cpu: usize) -> u64 {
    CPU_MIDR.get(cpu).map(|m| m.load(Ordering::Acquire)).filter(|&m| m != 0).unwrap_or_else(midr)
}

/// True when all `n` online CPUs report the same MIDR (the kernel assumes a homogeneous system: one HWCAP word, one cache
/// description; a big.LITTLE system is not supported and is reported at boot).
pub fn homogeneous(n: usize) -> bool {
    (1..n.min(CPU_MIDR.len())).all(|i| cpu_midr(i) == cpu_midr(0))
}

/// Where a CPU sits, from MPIDR_EL1 as Linux's store_cpu_topology does: with the MT bit (bit 24) Aff0 is the SMT thread,
/// Aff1 the core and Aff2 the package; without it Aff0 is the core and Aff1 the cluster (package).
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Topo {
    pub thread: u64,
    pub core: u64,
    pub package: u64,
}

pub fn topo_of(mpidr: u64) -> Topo {
    let (a0, a1, a2) = (mpidr & 0xff, mpidr >> 8 & 0xff, mpidr >> 16 & 0xff);
    if mpidr & (1 << 24) != 0 {
        Topo { thread: a0, core: a1, package: a2 }
    } else {
        Topo { thread: 0, core: a0, package: a1 }
    }
}

/// One cache level / type as CLIDR_EL1 + CCSIDR_EL1 describe it.
#[derive(Clone, Copy)]
pub struct CacheDesc {
    pub level: u32,
    /// 1 = instruction, 2 = data, 3 = unified
    pub kind: u32,
    pub line: u32,
    pub ways: u32,
    pub sets: u32,
}

impl CacheDesc {
    pub fn size(&self) -> u64 {
        self.line as u64 * self.ways as u64 * self.sets as u64
    }
    pub fn type_name(&self) -> &'static str {
        match self.kind {
            1 => "Instruction",
            2 => "Data",
            _ => "Unified",
        }
    }
}

/// Walk the cache hierarchy of the running CPU: CLIDR_EL1 gives the type of each level, CSSELR_EL1 + CCSIDR_EL1 the geometry.
/// Read-only apart from CSSELR_EL1 (a selector, restored; IRQs are masked meanwhile).
pub fn for_each_cache(mut f: impl FnMut(CacheDesc)) {
    let clidr = sysreg_read!("clidr_el1");
    let ccidx = field(idreg(7), 20) >= 1; // ID_AA64MMFR2_EL1.CCIDX: the 64-bit CCSIDR layout
    let daif = irq_save();
    let saved = sysreg_read!("csselr_el1");
    for lvl in 0..7u32 {
        let ctype = clidr >> (3 * lvl) & 7;
        if ctype == 0 {
            break; // no cache at this level or above
        }
        for kind in [1u32, 2] {
            // ctype: 1 I only, 2 D only, 3 separate I and D, 4 unified
            let present = match ctype {
                1 => kind == 1,
                2 => kind == 2,
                3 => true,
                4 => kind == 2,
                _ => false,
            };
            if !present {
                continue;
            }
            let ind = (kind == 1) as u64;
            sysreg_write!("csselr_el1", (lvl as u64) << 1 | ind);
            let c = sysreg_read!("ccsidr_el1");
            let (ways, sets) = if ccidx { ((c >> 3 & 0x1f_ffff) + 1, (c >> 32 & 0xff_ffff) + 1) } else { ((c >> 3 & 0x3ff) + 1, (c >> 13 & 0x7fff) + 1) };
            f(CacheDesc { level: lvl + 1, kind: if ctype == 4 { 3 } else { kind }, line: 16u32 << (c & 7), ways: ways as u32, sets: sets as u32 });
        }
    }
    sysreg_write!("csselr_el1", saved);
    irq_restore(daif);
}

/// Boot report of the CPUs (after SMP bring-up, heap available): identity, topology, caches, ISA features that matter to the
/// user-space binaries (LSE, dot product, crypto), errata and what the kernel does about them.
pub fn report(n: usize) {
    use crate::println;
    let m0 = cpu_midr(0);
    let name = part_name(m0);
    match name {
        Some(nm) => println!("cpu: {}x {} {} (MIDR_EL1 {:#010x}, implementer {:#04x} part {:#05x})", n, nm, rev_string(m0), m0, m0 >> 24 & 0xff, m0 >> 4 & 0xfff),
        None => println!("cpu: {}x unknown core, MIDR_EL1 {:#010x} (implementer {:#04x} part {:#05x})", n, m0, m0 >> 24 & 0xff, m0 >> 4 & 0xfff),
    }
    if !homogeneous(n) {
        println!("cpu: WARNING: the CPUs report different MIDR values (big.LITTLE?): this kernel assumes identical cores, hwcap and cache geometry are those of cpu 0");
        for i in 1..n {
            if cpu_midr(i) != m0 {
                println!("cpu: cpu {} MIDR_EL1 {:#010x}", i, cpu_midr(i));
            }
        }
    }
    let mut clusters = [u64::MAX; 8];
    let mut ncl = 0;
    for i in 0..n.min(8) {
        let t = topo_of(crate::smp::MPIDR[i].load(Ordering::Relaxed));
        if !clusters[..ncl].contains(&t.package) {
            clusters[ncl] = t.package;
            ncl += 1;
        }
    }
    println!("cpu: {} cluster(s), {} cpu(s) (cluster = MPIDR Aff1 without MT, Aff2 with MT)", ncl, n);
    for_each_cache(|c| {
        println!("cpu: L{} {} cache {} KiB, {} B line, {} way, {} sets", c.level, c.type_name(), c.size() >> 10, c.line, c.ways, c.sets)
    });
    let isar0 = idreg(2);
    let lse = field(isar0, 20) >= 2;
    let dp = field(isar0, 44) >= 1;
    println!(
        "cpu: ISA from ID_AA64ISAR0_EL1 {:#x}: lse {} dotprod {} aes {} pmull {} sha1 {} sha2 {} crc32 {}; outline atomics fall back to ldxr/stxr when lse is no",
        isar0, yn(lse), yn(dp), yn(field(isar0, 4) >= 1), yn(field(isar0, 4) >= 2), yn(field(isar0, 8) >= 1), yn(field(isar0, 12) >= 1), yn(field(isar0, 16) >= 1)
    );
    let mut seen = alloc::vec::Vec::new();
    for i in 0..n {
        for e in errata(cpu_midr(i)) {
            if !seen.contains(&e.id) {
                println!("cpu: erratum {} ({}): {}", e.id, e.what, e.handling);
                seen.push(e.id);
            }
        }
    }
}

fn yn(b: bool) -> &'static str {
    if b { "yes" } else { "no" }
}
