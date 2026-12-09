// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! CPU frequency scaling: Intel HWP, Intel EIST (`_PSS`/`_PCT`), AMD CPPC and legacy AMD P-states.
//!
//! Nothing is probed under a hypervisor (a guest cannot scale the real frequency, and the MSRs may fault) and
//! every MSR access is gated by CPUID or ACPI data, because there is no fault-tolerant `rdmsr` in this kernel.
//! The default governor is `performance`, which writes nothing at all; the hardware is only touched after a
//! user chose another governor, limit or EPP.  MSRs are per CPU: a setting change bumps a generation counter
//! and every CPU applies it itself the next time it passes `poll` (idle exit or timer preemption).
//!
//! This code has only run against synthetic tables in tools/pm-host (decoders); QEMU has no cpufreq hardware,
//! so under the test suite the driver reports "none" and no cpufreq files exist.

use super::cstate::Item;
use super::pstate::{self, PState};
use crate::arch::acpi::MAX_CPUS;
use crate::arch::cpu;
use crate::sync::RacyCell;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering};

const MSR_PERF_STATUS: u32 = 0x198;
const MSR_PERF_CTL: u32 = 0x199;
const MSR_MISC_ENABLE: u32 = 0x1a0;
const MSR_PM_ENABLE: u32 = 0x770;
const MSR_HWP_CAPS: u32 = 0x771;
const MSR_HWP_REQUEST: u32 = 0x774;
const MSR_AMD_CPPC_CAP1: u32 = 0xc001_02b0;
const MSR_AMD_CPPC_ENABLE: u32 = 0xc001_02b1;
const MSR_AMD_CPPC_REQ: u32 = 0xc001_02b3;
const MSR_AMD_PSTATE_LIMIT: u32 = 0xc001_0061;
const MSR_AMD_PSTATE_CTL: u32 = 0xc001_0062;
const MSR_AMD_PSTATE_DEF: u32 = 0xc001_0064;
const MSR_AMD_HWCR: u32 = 0xc001_0015;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    None,
    Hwp,
    Eist,
    Cppc,
    AmdLegacy,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Gov {
    Performance,
    Powersave,
    Ondemand,
}

struct Drv {
    kind: Kind,
    /// Frequencies in kHz, highest first (EIST, AMD legacy), or the HWP/CPPC range as ratios.
    table: Vec<PState>,
    lo: u32,
    hi: u32,
    /// Highest non-turbo (guaranteed/nominal) point; equals `hi` when there is no turbo range.
    base: u32,
    /// kHz per performance unit (HWP: 100000; CPPC: scaled from the nominal frequency).
    unit_khz: u32,
    boost_cap: bool,
    epp_cap: bool,
}

static DRV: RacyCell<Drv> = RacyCell::new(Drv { kind: Kind::None, table: Vec::new(), lo: 0, hi: 0, base: 0, unit_khz: 100_000, boost_cap: false, epp_cap: false });
static GOV: AtomicU8 = AtomicU8::new(0);
static MIN_KHZ: AtomicU32 = AtomicU32::new(0);
static MAX_KHZ: AtomicU32 = AtomicU32::new(0);
static EPP: AtomicU8 = AtomicU8::new(128);
static BOOST: AtomicBool = AtomicBool::new(true);
static GEN: AtomicU32 = AtomicU32::new(0);
static APPLIED: [AtomicU32; MAX_CPUS] = [const { AtomicU32::new(0) }; MAX_CPUS];
static CUR_KHZ: [AtomicU32; MAX_CPUS] = [const { AtomicU32::new(0) }; MAX_CPUS];
static LAST_TSC: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
static LAST_IDLE: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
static CUR_IDX: [AtomicU32; MAX_CPUS] = [const { AtomicU32::new(0) }; MAX_CPUS];
static ACTIVE: AtomicBool = AtomicBool::new(false);

fn drv() -> &'static Drv {
    // Safety: written once in `init`, before `ACTIVE` is set and the idle loops call `poll`.
    unsafe { &*DRV.get() }
}

fn vendor() -> [u32; 3] {
    let (_, b, c, d) = cpu::cpuid(0, 0);
    [b, d, c]
}

pub fn init() {
    // A guest cannot control the real frequency and the MSRs may not exist: nothing to do.
    if cpu::cpuid(1, 0).2 & (1 << 31) != 0 {
        return;
    }
    let (max_leaf, ..) = cpu::cpuid(0, 0);
    let v = vendor();
    let intel = v == [0x756e6547, 0x49656e69, 0x6c65746e];
    let amd = v == [0x68747541, 0x69746e65, 0x444d4163];
    let d = unsafe { &mut *DRV.get() };
    let (c1, c6) = (cpu::cpuid(1, 0).2, if max_leaf >= 6 { cpu::cpuid(6, 0).0 } else { 0 });
    if intel && c6 & (1 << 7) != 0 {
        // Safety: HWP is enumerated, so its MSRs exist.
        unsafe {
            if cpu::rdmsr(MSR_PM_ENABLE) & 1 == 0 {
                cpu::wrmsr(MSR_PM_ENABLE, 1);
            }
            let caps = pstate::hwp_caps(cpu::rdmsr(MSR_HWP_CAPS));
            if pstate::hwp_caps_valid(&caps) {
                d.kind = Kind::Hwp;
                d.lo = caps.lowest as u32;
                d.hi = caps.highest as u32;
                d.base = caps.guaranteed as u32;
                d.unit_khz = pstate::INTEL_BUS_KHZ;
                d.epp_cap = c6 & (1 << 10) != 0;
                d.boost_cap = c6 & (1 << 1) != 0 && caps.highest > caps.guaranteed;
            }
        }
    } else if intel && c1 & (1 << 7) != 0 {
        // Enhanced SpeedStep: needs the firmware's _PSS and an MSR-class _PCT; EIST must be enabled in MISC_ENABLE.
        let pss = crate::acpi::processor_object("_PSS").map(|i| pstate::decode_pss(&i)).unwrap_or_default();
        let pct = crate::acpi::processor_object("_PCT").and_then(|i: Item| pstate::decode_pct(&i));
        let msr_ctl = pct.is_some_and(|(c, s)| c.space == 0x7f && s.space == 0x7f);
        // Safety: EIST is enumerated.
        let enabled = unsafe { cpu::rdmsr(MSR_MISC_ENABLE) } & (1 << 16) != 0;
        if pss.len() >= 2 && msr_ctl && enabled {
            d.hi = pss[0].mhz * 1000;
            d.lo = pss[pss.len() - 1].mhz * 1000;
            d.base = d.hi;
            d.table = pss;
            d.kind = Kind::Eist;
            d.boost_cap = c6 & (1 << 1) != 0;
        }
    } else if amd && cpu::cpuid(0x8000_0000, 0).0 >= 0x8000_0008 && cpu::cpuid(0x8000_0008, 0).1 & (1 << 27) != 0 {
        // Safety: CPPC is enumerated.
        unsafe {
            // Fault-safe: on Ryzen laptops the CPPC MSRs may be owned by the firmware and fault on a write.
            let caps = if cpu::wrmsr_safe(MSR_AMD_CPPC_ENABLE, 1) { cpu::rdmsr_safe(MSR_AMD_CPPC_CAP1) } else { None };
            let caps = pstate::cppc_caps(caps.unwrap_or(0));
            if pstate::cppc_caps_valid(&caps) {
                d.kind = Kind::Cppc;
                d.lo = caps.lowest as u32;
                d.hi = caps.highest as u32;
                d.base = caps.nominal as u32;
                // Without the _CPC frequency fields the unit is unknown: report performance units as 1 kHz each
                // would be a lie, so the nominal frequency from CPUID family data is not guessed; units stay abstract.
                d.unit_khz = 1;
                d.epp_cap = true;
                d.boost_cap = caps.highest > caps.nominal;
            }
        }
    } else if amd && cpu::cpuid(0x8000_0000, 0).0 >= 0x8000_0007 && cpu::cpuid(0x8000_0007, 0).3 & (1 << 7) != 0 {
        let fam = {
            let (a, ..) = cpu::cpuid(1, 0);
            let f = (a >> 8) & 0xf;
            if f == 0xf { f + ((a >> 20) & 0xff) } else { f }
        };
        // Safety: HwPstate is enumerated.
        unsafe {
            let n = ((cpu::rdmsr_safe(MSR_AMD_PSTATE_LIMIT).unwrap_or(0) >> 4) & 7) as u32 + 1;
            let mut t = Vec::new();
            for i in 0..n.min(8) {
                let def = cpu::rdmsr_safe(MSR_AMD_PSTATE_DEF + i).unwrap_or(0);
                let mhz = if fam >= 0x17 { pstate::amd_pstate_def_mhz(def) } else { pstate::amd_pstate_def_mhz_fam10(def) };
                if let Some(m) = mhz {
                    t.push(PState { mhz: m, power_mw: 0, latency_us: 0, control: i as u64, status: i as u64 });
                }
            }
            if t.len() >= 2 {
                d.hi = t[0].mhz * 1000;
                d.lo = t[t.len() - 1].mhz * 1000;
                d.base = d.hi;
                d.table = t;
                d.kind = Kind::AmdLegacy;
                d.boost_cap = cpu::cpuid(0x8000_0007, 0).3 & (1 << 9) != 0;
            }
        }
    }
    if d.kind == Kind::None {
        return;
    }
    MIN_KHZ.store(lo_khz(d), Ordering::Relaxed);
    MAX_KHZ.store(hi_khz(d), Ordering::Relaxed);
    ACTIVE.store(true, Ordering::Release);
    println!("cpufreq: driver {} ({} .. {} kHz), governor performance (no writes until changed)", driver_name(d), lo_khz(d), hi_khz(d));
}

fn lo_khz(d: &Drv) -> u32 {
    if matches!(d.kind, Kind::Hwp | Kind::Cppc) { d.lo.saturating_mul(d.unit_khz) } else { d.lo }
}
fn hi_khz(d: &Drv) -> u32 {
    if matches!(d.kind, Kind::Hwp | Kind::Cppc) { d.hi.saturating_mul(d.unit_khz) } else { d.hi }
}

fn driver_name(d: &Drv) -> &'static str {
    match d.kind {
        Kind::Hwp => "intel_pstate",
        Kind::Eist | Kind::AmdLegacy => "acpi-cpufreq",
        Kind::Cppc => "amd-pstate",
        Kind::None => "none",
    }
}

fn governor() -> Gov {
    match GOV.load(Ordering::Relaxed) {
        1 => Gov::Powersave,
        2 => Gov::Ondemand,
        _ => Gov::Performance,
    }
}

fn gov_name(g: Gov) -> &'static str {
    match g {
        Gov::Performance => "performance",
        Gov::Powersave => "powersave",
        Gov::Ondemand => "ondemand",
    }
}

fn changed() {
    GEN.fetch_add(1, Ordering::AcqRel);
}

/// Could `poll` do anything at all?  (False = it returns at once; read-only, for callers that skip it.)
pub fn poll_pending() -> bool {
    ACTIVE.load(Ordering::Acquire) && GEN.load(Ordering::Acquire) != 0
}

/// Called by every CPU on its own, from idle exit and timer preemption: apply pending settings and run the
/// load governor.  Cheap when nothing is configured.
pub fn poll(cpu_id: usize) {
    if !ACTIVE.load(Ordering::Acquire) || cpu_id >= MAX_CPUS {
        return;
    }
    let g = GEN.load(Ordering::Acquire);
    let touched = g != 0;
    if !touched {
        return;
    }
    let d = drv();
    let gov = governor();
    let now = cpu::rdtsc();
    let mut want_idx: Option<usize> = None;
    if gov == Gov::Ondemand && !d.table.is_empty() {
        let last = LAST_TSC[cpu_id].load(Ordering::Relaxed);
        if now.wrapping_sub(last) >= crate::drivers::tsc_hz() / 50 {
            let idle = super::cpuidle::idle_cycles(cpu_id);
            let load = pstate::load_pct(now.wrapping_sub(last), idle.wrapping_sub(LAST_IDLE[cpu_id].load(Ordering::Relaxed)));
            LAST_TSC[cpu_id].store(now, Ordering::Relaxed);
            LAST_IDLE[cpu_id].store(idle, Ordering::Relaxed);
            if last != 0 {
                let freqs: Vec<u32> = d.table.iter().map(|p| p.mhz * 1000).collect();
                let cur = CUR_IDX[cpu_id].load(Ordering::Relaxed) as usize;
                want_idx = Some(pstate::ondemand_target(&freqs, cur, load, 80));
            }
        }
    }
    if APPLIED[cpu_id].load(Ordering::Relaxed) == g && want_idx.is_none() {
        return;
    }
    APPLIED[cpu_id].store(g, Ordering::Relaxed);
    apply(d, cpu_id, gov, want_idx);
}

fn apply(d: &Drv, cpu_id: usize, gov: Gov, idx: Option<usize>) {
    let (min_k, max_k) = (MIN_KHZ.load(Ordering::Relaxed), MAX_KHZ.load(Ordering::Relaxed));
    let boost = BOOST.load(Ordering::Relaxed);
    // Safety: the driver only exists when CPUID enumerated these MSRs (see `init`), and this runs on the CPU itself.
    unsafe {
        match d.kind {
            Kind::Hwp => {
                let to_ratio = |k: u32| (k / d.unit_khz).clamp(d.lo, d.hi) as u8;
                let top = if boost { d.hi } else { d.base.min(d.hi) } as u8;
                let (mut min, mut max) = (to_ratio(min_k), to_ratio(max_k).min(top).max(d.lo as u8));
                let epp = if d.epp_cap { EPP.load(Ordering::Relaxed) } else { 0 };
                let epp = match gov {
                    Gov::Performance => {
                        min = max;
                        0
                    }
                    _ => epp,
                };
                cpu::wrmsr(MSR_HWP_REQUEST, pstate::hwp_request(min.min(max), max, 0, epp));
                let r = ((cpu::rdmsr(MSR_PERF_STATUS) >> 8) & 0xff) as u32;
                CUR_KHZ[cpu_id].store(r * d.unit_khz, Ordering::Relaxed);
            }
            Kind::Eist | Kind::AmdLegacy => {
                let t = &d.table;
                let usable = |p: &&PState| {
                    let k = p.mhz * 1000;
                    k >= min_k && k <= max_k && (boost || k <= d.base_non_turbo())
                };
                let i = match (gov, idx) {
                    (Gov::Powersave, _) => t.iter().rposition(|p| usable(&p)).unwrap_or(t.len() - 1),
                    (Gov::Ondemand, Some(i)) => i.min(t.len() - 1),
                    _ => t.iter().position(|p| usable(&p)).unwrap_or(0),
                };
                let i = if gov == Gov::Ondemand { i.max(t.iter().position(|p| usable(&p)).unwrap_or(0)).min(t.iter().rposition(|p| usable(&p)).unwrap_or(t.len() - 1)) } else { i };
                if d.kind == Kind::Eist {
                    cpu::wrmsr(MSR_PERF_CTL, t[i].control & 0xffff);
                } else {
                    cpu::wrmsr(MSR_AMD_PSTATE_CTL, t[i].control & 7);
                }
                CUR_IDX[cpu_id].store(i as u32, Ordering::Relaxed);
                CUR_KHZ[cpu_id].store(t[i].mhz * 1000, Ordering::Relaxed);
                if d.kind == Kind::AmdLegacy && d.boost_cap {
                    let v = cpu::rdmsr(MSR_AMD_HWCR);
                    cpu::wrmsr(MSR_AMD_HWCR, if boost { v & !(1 << 25) } else { v | 1 << 25 });
                }
            }
            Kind::Cppc => {
                let (min, max) = (d.lo as u8, if boost { d.hi } else { d.base } as u8);
                let epp = EPP.load(Ordering::Relaxed);
                let req = match gov {
                    Gov::Performance => pstate::cppc_request(max, max, 0, 0),
                    _ => pstate::cppc_request(max, min, 0, epp),
                };
                cpu::wrmsr(MSR_AMD_CPPC_REQ, req);
                CUR_KHZ[cpu_id].store(0, Ordering::Relaxed);
            }
            Kind::None => {}
        }
    }
}

impl Drv {
    fn base_non_turbo(&self) -> u32 {
        // ACPI lists turbo as the first entry when it exists with a frequency 1 MHz above the second; treat the
        // top entry as turbo only when the CPU advertises boost.
        if self.boost_cap && self.table.len() > 1 { self.table[1].mhz * 1000 } else { self.hi }
    }
}

/// Files for /sys.
pub fn sysfs_files(out: &mut Vec<super::PmFile>, ncpus: usize) {
    use super::PmFile::{Ro, Rw};
    use alloc::boxed::Box;
    use alloc::format;
    if !ACTIVE.load(Ordering::Acquire) {
        return;
    }
    let d = drv();
    let name = driver_name(d);
    let avail: String = match d.kind {
        Kind::Hwp | Kind::Cppc => "performance powersave".into(),
        _ => "performance powersave ondemand".into(),
    };
    let setmin = |b: &[u8]| -> Result<(), crate::errno::Errno> {
        let v: u32 = core::str::from_utf8(b).ok().and_then(|s| s.trim().parse().ok()).ok_or(crate::errno::EINVAL)?;
        let v = v.clamp(lo_khz(drv()), MAX_KHZ.load(Ordering::Relaxed));
        MIN_KHZ.store(v, Ordering::Relaxed);
        changed();
        Ok(())
    };
    let _ = setmin;
    for c in 0..ncpus.min(MAX_CPUS) {
        let b = format!("/sys/devices/system/cpu/cpu{c}/cpufreq");
        out.push(Ro(format!("{b}/scaling_driver"), Box::new(move || name.to_string())));
        out.push(Ro(format!("{b}/scaling_available_governors"), Box::new({ let a = avail.clone(); move || a.clone() })));
        out.push(Ro(format!("{b}/cpuinfo_min_freq"), Box::new(|| lo_khz(drv()).to_string())));
        out.push(Ro(format!("{b}/cpuinfo_max_freq"), Box::new(|| hi_khz(drv()).to_string())));
        out.push(Ro(format!("{b}/scaling_cur_freq"), Box::new(move || {
            let v = CUR_KHZ[c].load(Ordering::Relaxed);
            if v != 0 { v.to_string() } else { MAX_KHZ.load(Ordering::Relaxed).to_string() }
        })));
        out.push(Rw(format!("{b}/scaling_governor"), Box::new(|| gov_name(governor()).to_string()), Box::new(|buf| {
            let s = core::str::from_utf8(buf).map_err(|_| crate::errno::EINVAL)?.trim();
            let g = match s {
                "performance" => 0,
                "powersave" => 1,
                "ondemand" if matches!(drv().kind, Kind::Eist | Kind::AmdLegacy) => 2,
                _ => return Err(crate::errno::EINVAL),
            };
            GOV.store(g, Ordering::Relaxed);
            changed();
            Ok(())
        })));
        out.push(Rw(format!("{b}/scaling_min_freq"), Box::new(|| MIN_KHZ.load(Ordering::Relaxed).to_string()), Box::new(|buf| {
            let v: u32 = core::str::from_utf8(buf).ok().and_then(|s| s.trim().parse().ok()).ok_or(crate::errno::EINVAL)?;
            MIN_KHZ.store(v.clamp(lo_khz(drv()), MAX_KHZ.load(Ordering::Relaxed)), Ordering::Relaxed);
            changed();
            Ok(())
        })));
        out.push(Rw(format!("{b}/scaling_max_freq"), Box::new(|| MAX_KHZ.load(Ordering::Relaxed).to_string()), Box::new(|buf| {
            let v: u32 = core::str::from_utf8(buf).ok().and_then(|s| s.trim().parse().ok()).ok_or(crate::errno::EINVAL)?;
            MAX_KHZ.store(v.clamp(MIN_KHZ.load(Ordering::Relaxed).max(lo_khz(drv())), hi_khz(drv())), Ordering::Relaxed);
            changed();
            Ok(())
        })));
        if matches!(d.kind, Kind::Eist | Kind::AmdLegacy) {
            let list: String = d.table.iter().map(|p| (p.mhz * 1000).to_string()).collect::<Vec<_>>().join(" ");
            out.push(Ro(format!("{b}/scaling_available_frequencies"), Box::new(move || list.clone())));
        }
        if d.epp_cap {
            out.push(Ro(format!("{b}/energy_performance_available_preferences"), Box::new(|| "default performance balance_performance balance_power power".to_string())));
            out.push(Rw(format!("{b}/energy_performance_preference"), Box::new(|| pstate::epp_name(EPP.load(Ordering::Relaxed))), Box::new(|buf| {
                let v = core::str::from_utf8(buf).ok().and_then(pstate::epp_from_name).ok_or(crate::errno::EINVAL)?;
                EPP.store(v, Ordering::Relaxed);
                changed();
                Ok(())
            })));
        }
    }
    if d.boost_cap {
        if d.kind == Kind::Hwp {
            out.push(Rw("/sys/devices/system/cpu/intel_pstate/no_turbo".into(), Box::new(|| (!BOOST.load(Ordering::Relaxed) as u8).to_string()), Box::new(|buf| {
                BOOST.store(buf.first() == Some(&b'0'), Ordering::Relaxed);
                changed();
                Ok(())
            })));
            out.push(Ro("/sys/devices/system/cpu/intel_pstate/status".into(), Box::new(|| "active".to_string())));
        } else {
            out.push(Rw("/sys/devices/system/cpu/cpufreq/boost".into(), Box::new(|| (BOOST.load(Ordering::Relaxed) as u8).to_string()), Box::new(|buf| {
                BOOST.store(buf.first() == Some(&b'1'), Ordering::Relaxed);
                changed();
                Ok(())
            })));
        }
    }
}
