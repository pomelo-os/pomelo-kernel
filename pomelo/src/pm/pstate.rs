// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! P-state decoding (ACPI `_PSS`/`_PCT`/`_PPC`, Intel HWP and AMD CPPC register layouts) and the load governor,
//! free of hardware access so tools/pm-host can test the same file.  ACPI data is untrusted: counts are
//! bounded, frequencies range-checked, nothing panics.

use super::cstate::{parse_gas, Item};
use alloc::vec::Vec;

pub const MAX_PSTATES: usize = 32;
/// 100 MHz bus clock of every Intel core since Sandy Bridge (HWP/EIST ratios are multiples of it).
pub const INTEL_BUS_KHZ: u32 = 100_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PState {
    pub mhz: u32,
    pub power_mw: u32,
    pub latency_us: u32,
    pub control: u64,
    pub status: u64,
}

/// `_PSS`: `{ { CoreFreq, Power, Latency, BusMasterLatency, Control, Status } ... }`, highest frequency first.
/// Entries with zero or absurd (> 20 GHz) frequency are dropped; the list is sorted by falling frequency.
pub fn decode_pss(item: &Item) -> Vec<PState> {
    let mut out = Vec::new();
    let Item::Pkg(top) = item else { return out };
    for e in top.iter().take(MAX_PSTATES) {
        let Item::Pkg(f) = e else { continue };
        if f.len() < 6 {
            continue;
        }
        let (Some(mhz), Some(pw), Some(lat), Some(ctl), Some(st)) = (f[0].int(), f[1].int(), f[2].int(), f[4].int(), f[5].int()) else { continue };
        if mhz == 0 || mhz > 20_000 {
            continue;
        }
        out.push(PState { mhz: mhz as u32, power_mw: pw.min(u32::MAX as u64) as u32, latency_us: lat.min(1_000_000) as u32, control: ctl, status: st });
    }
    out.sort_by(|a, b| b.mhz.cmp(&a.mhz));
    out.dedup_by_key(|p| p.mhz);
    out
}

/// `_PCT`: where the control and status values go: `(control GAS, status GAS)`.
pub fn decode_pct(item: &Item) -> Option<(super::cstate::Gas, super::cstate::Gas)> {
    let Item::Pkg(top) = item else { return None };
    let (Some(Item::Buf(c)), Some(Item::Buf(s))) = (top.first(), top.get(1)) else { return None };
    Some((parse_gas(c)?, parse_gas(s)?))
}

/// `_PPC`: the highest P-state index the platform currently allows (clamped to the table).
pub fn clamp_ppc(ppc: u64, n: usize) -> usize {
    (ppc as usize).min(n.saturating_sub(1))
}

// ---- Intel HWP ----

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HwpCaps {
    pub highest: u8,
    pub guaranteed: u8,
    pub most_efficient: u8,
    pub lowest: u8,
}

/// IA32_HWP_CAPABILITIES (0x771).
pub fn hwp_caps(v: u64) -> HwpCaps {
    HwpCaps { highest: v as u8, guaranteed: (v >> 8) as u8, most_efficient: (v >> 16) as u8, lowest: (v >> 24) as u8 }
}

/// IA32_HWP_REQUEST (0x774): minimum, maximum, desired performance and energy-performance preference.
pub fn hwp_request(min: u8, max: u8, desired: u8, epp: u8) -> u64 {
    min as u64 | (max as u64) << 8 | (desired as u64) << 16 | (epp as u64) << 24
}

pub fn hwp_request_fields(v: u64) -> (u8, u8, u8, u8) {
    (v as u8, (v >> 8) as u8, (v >> 16) as u8, (v >> 24) as u8)
}

/// Sanity of the capability MSR value: ratios must be non-zero and ordered, or the register is not trusted.
pub fn hwp_caps_valid(c: &HwpCaps) -> bool {
    c.lowest != 0 && c.lowest <= c.highest && c.lowest <= c.guaranteed && c.guaranteed <= c.highest
}

pub fn ratio_khz(ratio: u8) -> u32 {
    ratio as u32 * INTEL_BUS_KHZ
}

pub const EPP_NAMES: [(&str, u8); 5] = [("performance", 0), ("balance_performance", 128), ("default", 128), ("balance_power", 192), ("power", 255)];

pub fn epp_from_name(s: &str) -> Option<u8> {
    let s = s.trim();
    EPP_NAMES.iter().find(|(n, _)| *n == s).map(|x| x.1).or_else(|| s.parse::<u8>().ok())
}

pub fn epp_name(v: u8) -> alloc::string::String {
    use alloc::string::ToString;
    match v {
        0 => "performance".into(),
        128 => "balance_performance".into(),
        192 => "balance_power".into(),
        255 => "power".into(),
        x => x.to_string(),
    }
}

// ---- AMD ----

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CppcCaps {
    pub highest: u8,
    pub nominal: u8,
    pub lowest_nonlinear: u8,
    pub lowest: u8,
}

/// MSR_AMD_CPPC_CAP1 (0xC00102B0).
pub fn cppc_caps(v: u64) -> CppcCaps {
    CppcCaps { highest: (v >> 24) as u8, nominal: (v >> 16) as u8, lowest_nonlinear: (v >> 8) as u8, lowest: v as u8 }
}

/// MSR_AMD_CPPC_REQ (0xC00102B3): max in bits 7:0, min 15:8, desired 23:16, EPP 31:24.
pub fn cppc_request(max: u8, min: u8, desired: u8, epp: u8) -> u64 {
    max as u64 | (min as u64) << 8 | (desired as u64) << 16 | (epp as u64) << 24
}

pub fn cppc_caps_valid(c: &CppcCaps) -> bool {
    c.lowest != 0 && c.lowest <= c.nominal && c.nominal <= c.highest
}

/// Legacy AMD P-state definition MSR (0xC0010064 + n), family 17h layout: CoreCOF = FID / DID * 200 MHz
/// (FID bits 7:0, DID bits 13:8, enable bit 63).  Returns MHz, or `None` for a disabled or invalid entry.
pub fn amd_pstate_def_mhz(v: u64) -> Option<u32> {
    if v >> 63 == 0 {
        return None;
    }
    let (fid, did) = (v & 0xff, (v >> 8) & 0x3f);
    if fid < 0x10 || did == 0 {
        return None;
    }
    Some((fid * 200 / did) as u32)
}

/// Family 10h-15h layout: CoreCOF = 100 MHz * (CpuFid + 16) / 2^CpuDid (fam 10h).
pub fn amd_pstate_def_mhz_fam10(v: u64) -> Option<u32> {
    if v >> 63 == 0 {
        return None;
    }
    let (fid, did) = (v & 0x3f, (v >> 6) & 7);
    Some((100 * (fid + 16) >> did) as u32)
}

// ---- governor ----

/// Load-based target ("ondemand"): jump to the top above `up` percent, otherwise the lowest frequency that
/// keeps the load under `up` (so a 40 % load at the top state settles near 2/3 of it).  `freqs` is sorted by
/// falling frequency (index 0 is the highest); `cur` is the present index; `load_pct` 0..=100.
pub fn ondemand_target(freqs: &[u32], cur: usize, load_pct: u32, up: u32) -> usize {
    if freqs.is_empty() {
        return 0;
    }
    let cur = cur.min(freqs.len() - 1);
    if load_pct >= up {
        return 0;
    }
    // Work done is load * cur_freq; pick the slowest state that still stays under `up` percent of itself.
    let busy_khz = freqs[cur] as u64 * load_pct as u64;
    let need = busy_khz * 100 / up.max(1) as u64;
    let mut best = 0;
    for (i, &f) in freqs.iter().enumerate() {
        if f as u64 * 100 >= need * 100 / 100 {
            best = i;
        }
    }
    best
}

/// Load in percent from idle and total cycle deltas (saturating, never above 100).
pub fn load_pct(total: u64, idle: u64) -> u32 {
    if total == 0 {
        return 0;
    }
    let busy = total.saturating_sub(idle);
    (busy.saturating_mul(100) / total).min(100) as u32
}
