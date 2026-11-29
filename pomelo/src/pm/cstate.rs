// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! C-state decoding and the idle governor, free of any hardware access so that tools/pm-host can run the same
//! file under `cargo test`.
//!
//! Everything that comes from ACPI is untrusted firmware data: counts are bounded, values are range-checked,
//! nothing here panics or loops on a length read from a table.

use alloc::vec::Vec;

/// Most states kept per CPU (C1 .. C8 as MWAIT enumerates them).
pub const MAX_STATES: usize = 8;
/// A state with a longer exit latency than this is dropped as nonsense (ACPI: latencies are microseconds, <= 1000 for C3).
pub const MAX_LATENCY_US: u32 = 100_000;

/// A tree of the values an ACPI object can hold, independent of the interpreter's own types.
#[derive(Clone, Debug, PartialEq)]
pub enum Item {
    Int(u64),
    Buf(Vec<u8>),
    Pkg(Vec<Item>),
    Other,
}

impl Item {
    pub fn int(&self) -> Option<u64> {
        match self {
            Item::Int(v) => Some(*v),
            _ => None,
        }
    }
}

/// Convert an interpreter value (bounded depth and width: a hostile package cannot make this run away).
pub fn item_of(v: &crate::acpi::aml::Val, depth: u8) -> Item {
    use crate::acpi::aml::Val;
    match v {
        Val::Int(i) => Item::Int(*i),
        Val::Buf(b) => Item::Buf(b.borrow().iter().copied().take(256).collect()),
        Val::Pkg(p) if depth < 4 => Item::Pkg(p.borrow().iter().take(64).map(|x| item_of(x, depth + 1)).collect()),
        _ => Item::Other,
    }
}

/// How a CPU enters a state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Entry {
    /// `hlt`.
    Halt,
    /// `mwait` with this hint (EAX).
    Mwait(u32),
    /// A read of this I/O port (ACPI `P_LVL2`/`P_LVL3` style).
    Io(u16),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CState {
    /// ACPI C-state type (1 = C1 ... 3 = C3) or the MWAIT C-state number for CPUID-enumerated states.
    pub kind: u8,
    pub entry: Entry,
    /// Worst-case exit latency in microseconds.
    pub latency_us: u32,
    /// Average power in mW (0 = unknown).
    pub power_mw: u32,
    /// Minimum time the CPU should stay idle for the state to pay off, microseconds.
    pub residency_us: u32,
}

pub fn state_name(kind: u8) -> &'static str {
    match kind {
        1 => "C1",
        2 => "C2",
        3 => "C3",
        4 => "C4",
        5 => "C5",
        6 => "C6",
        7 => "C7",
        _ => "C8",
    }
}

/// A Generic Address Structure as `Register()` encodes it in a buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Gas {
    pub space: u8,
    pub width: u8,
    pub offset: u8,
    pub access: u8,
    pub addr: u64,
}

/// Decode a `Register()` buffer: a large resource descriptor (tag 0x82, 12 bytes) or a bare 12-byte GAS.
pub fn parse_gas(b: &[u8]) -> Option<Gas> {
    let g = if b.len() >= 15 && b[0] == 0x82 && b[1] as usize | (b[2] as usize) << 8 >= 12 {
        &b[3..15]
    } else if b.len() >= 12 && b[0] != 0x82 {
        &b[..12]
    } else {
        return None;
    };
    Some(Gas { space: g[0], width: g[1], offset: g[2], access: g[3], addr: u64::from_le_bytes(g[4..12].try_into().ok()?) })
}

pub const SPACE_IO: u8 = 1;
pub const SPACE_FFH: u8 = 0x7f;

/// Decode the package `_CST` returns: `{ Count, { Register, Type, Latency, Power } ... }`.
/// States are returned sorted by type; entries that cannot be used (unknown register space, MWAIT without CPU
/// support, nonsense latency) are dropped.  `can_mwait`: the CPU has MONITOR/MWAIT.
pub fn decode_cst(item: &Item, can_mwait: bool) -> Vec<CState> {
    let mut out = Vec::new();
    let Item::Pkg(top) = item else { return out };
    if top.len() < 2 {
        return out;
    }
    let declared = top[0].int().unwrap_or(0) as usize;
    for sub in top[1..].iter().take(declared.min(16)) {
        let Item::Pkg(f) = sub else { continue };
        if f.len() < 4 {
            continue;
        }
        let (Item::Buf(reg), Some(ty), Some(lat), Some(pow)) = (&f[0], f[1].int(), f[2].int(), f[3].int()) else { continue };
        if !(1..=3).contains(&ty) || lat > MAX_LATENCY_US as u64 {
            continue;
        }
        let Some(g) = parse_gas(reg) else { continue };
        let entry = match g.space {
            SPACE_FFH => {
                // Intel: bit offset 2 = "beyond HALT" = MWAIT with the hint in the address; anything else is HLT.
                if g.offset == 2 {
                    if !can_mwait {
                        continue;
                    }
                    Entry::Mwait(g.addr as u32)
                } else {
                    Entry::Halt
                }
            }
            SPACE_IO if g.addr != 0 && g.addr <= 0xffff => Entry::Io(g.addr as u16),
            _ => continue,
        };
        let latency_us = lat as u32;
        out.push(CState {
            kind: ty as u8,
            entry,
            latency_us,
            power_mw: pow.min(u32::MAX as u64) as u32,
            // ACPI gives no residency: Linux uses 3x the latency as target for C2/C3 states; do the same.
            residency_us: if ty == 1 { latency_us } else { latency_us.saturating_mul(3) },
        });
    }
    out.sort_by_key(|s| (s.kind, s.latency_us));
    out.dedup_by_key(|s| s.kind);
    // Latencies must not decrease with depth, or the governor's ordering assumption breaks.
    let mut keep: Vec<CState> = Vec::new();
    for s in out {
        if keep.last().is_none_or(|p| s.latency_us >= p.latency_us) {
            keep.push(s);
        }
    }
    keep
}

/// `_CSD`: one coordination domain description (informational; the idle code does not coordinate).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Csd {
    pub domain: u32,
    pub coord_type: u32,
    pub num_procs: u32,
}

pub fn decode_csd(item: &Item) -> Option<Csd> {
    let Item::Pkg(top) = item else { return None };
    let Item::Pkg(f) = top.first()? else { return None };
    if f.len() < 5 {
        return None;
    }
    Some(Csd { domain: f[2].int()? as u32, coord_type: f[3].int()? as u32, num_procs: f[4].int()? as u32 })
}

/// States for processors without `_CST`: the legacy `P_LVL2`/`P_LVL3` registers of the FADT.  `pblk` is the
/// processor block address of the `Processor()` declaration (P_LVL2 at +4, P_LVL3 at +5).  Latencies above
/// 100 us (C2) or 1000 us (C3) mean "not supported".
pub fn from_fadt(p_lvl2_lat: u16, p_lvl3_lat: u16, pblk: u32) -> Vec<CState> {
    let mut v = Vec::new();
    v.push(CState { kind: 1, entry: Entry::Halt, latency_us: 1, power_mw: 0, residency_us: 1 });
    if pblk == 0 || pblk > 0xfff8 {
        return v;
    }
    if (1..=100).contains(&p_lvl2_lat) {
        v.push(CState { kind: 2, entry: Entry::Io(pblk as u16 + 4), latency_us: p_lvl2_lat as u32, power_mw: 0, residency_us: p_lvl2_lat as u32 * 3 });
    }
    if (1..=1000).contains(&p_lvl3_lat) && p_lvl3_lat >= p_lvl2_lat {
        v.push(CState { kind: 3, entry: Entry::Io(pblk as u16 + 5), latency_us: p_lvl3_lat as u32, power_mw: 0, residency_us: p_lvl3_lat as u32 * 3 });
    }
    v
}

/// Find `Processor()` declarations in raw AML (`5B 83 PkgLen NameSeg ProcID PblkAddr(4) PblkLen`) and return the
/// `(processor id, pblk address)` pairs.  The interpreter does not keep the block address; this scan is bounded
/// by the table size and ignores anything that does not fit.
pub fn scan_processors(aml: &[u8]) -> Vec<(u8, u32)> {
    let mut out = Vec::new();
    let mut i = 0;
    while i + 6 < aml.len() && out.len() < 256 {
        if aml[i] == 0x5b && aml[i + 1] == 0x83 {
            let lead = aml[i + 2];
            let n = 1 + (lead >> 6) as usize;
            // name (4 bytes, no prefix handling: a Processor() name is a plain NameSeg), id, pblk(4), len
            let p = i + 2 + n;
            if p + 4 + 1 + 4 + 1 <= aml.len() && aml[p..p + 4].iter().all(|&c| c == b'_' || c.is_ascii_uppercase() || c.is_ascii_digit()) {
                let id = aml[p + 4];
                let pblk = u32::from_le_bytes([aml[p + 5], aml[p + 6], aml[p + 7], aml[p + 8]]);
                out.push((id, pblk));
                i = p + 9;
                continue;
            }
        }
        i += 1;
    }
    out
}

/// What CPUID leaf 5 (MONITOR/MWAIT) says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MwaitInfo {
    pub min_line: u32,
    pub max_line: u32,
    pub extensions: bool,
    /// Interrupts break MWAIT even with IF=0 (ECX bit 1 of the enumeration).
    pub ibe: bool,
    /// Number of sub-states of C0..C7 (C0 here is MWAIT's "C1").
    pub substates: [u8; 8],
}

pub fn mwait_info(eax: u32, ebx: u32, ecx: u32, edx: u32) -> MwaitInfo {
    let mut substates = [0u8; 8];
    for (i, s) in substates.iter_mut().enumerate() {
        *s = ((edx >> (4 * i)) & 0xf) as u8;
    }
    MwaitInfo { min_line: eax & 0xffff, max_line: ebx & 0xffff, extensions: ecx & 1 != 0, ibe: ecx & 2 != 0, substates }
}

/// States CPUID leaf 5 advertises, with guessed latencies (the leaf carries none).  Only the first sub-state of
/// each C-state is used.  `deep`: include everything beyond C1; otherwise only C1.
pub fn from_mwait(info: &MwaitInfo, deep: bool) -> Vec<CState> {
    let mut v = Vec::new();
    // Rough, deliberately pessimistic numbers: (exit latency, target residency) in microseconds by MWAIT C-state.
    const GUESS: [(u32, u32); 8] = [(2, 2), (20, 60), (100, 300), (150, 450), (200, 600), (250, 750), (300, 900), (400, 1200)];
    for i in 0..8usize {
        if info.substates[i] == 0 {
            continue;
        }
        if i > 0 && !deep {
            break;
        }
        v.push(CState { kind: i as u8 + 1, entry: Entry::Mwait((i as u32) << 4), latency_us: GUESS[i].0, power_mw: 0, residency_us: GUESS[i].1 });
    }
    v
}

/// May this state be used?  Deep states (C3 and beyond) can stop the local APIC timer and the TSC on old CPUs.
pub fn usable(s: &CState, arat: bool, invariant_tsc: bool, max_cstate: u8) -> bool {
    if s.kind > max_cstate.max(1) {
        return false;
    }
    if s.kind >= 3 && !(arat && invariant_tsc) {
        return false;
    }
    true
}

/// Idle-duration predictor: the mean of the last eight idle periods, capped by the time to the next tick.
pub struct Predictor {
    ring: [u32; 8],
    pos: usize,
    filled: usize,
}

impl Predictor {
    pub const fn new() -> Predictor {
        Predictor { ring: [0; 8], pos: 0, filled: 0 }
    }
    pub fn record(&mut self, us: u32) {
        self.ring[self.pos] = us;
        self.pos = (self.pos + 1) % 8;
        self.filled = (self.filled + 1).min(8);
    }
    /// Expected idle time in us.  With fewer than 4 samples the CPU has not shown it idles long: assume shortest.
    pub fn predict(&self, next_tick_us: u32) -> u32 {
        if self.filled < 4 {
            return 0;
        }
        let sum: u64 = self.ring[..self.filled].iter().map(|&x| x as u64).sum();
        let avg = (sum / self.filled as u64) as u32;
        // A single short period in the window pulls the estimate down: a CPU that was woken early may be woken early again.
        let min = self.ring[..self.filled].iter().copied().min().unwrap_or(0);
        avg.min(min.saturating_mul(2)).min(next_tick_us)
    }
}

/// Pick the deepest allowed state whose target residency fits `predicted_us` and whose exit latency does not
/// exceed `latency_limit_us`.  `states` is sorted by depth; `allowed` is a bit mask of usable indices.
/// Index 0 is always acceptable.
pub fn choose(states: &[CState], allowed: u32, predicted_us: u32, latency_limit_us: u32) -> usize {
    let mut best = 0;
    for (i, s) in states.iter().enumerate().skip(1) {
        if allowed >> i & 1 != 0 && s.residency_us <= predicted_us && s.latency_us <= latency_limit_us {
            best = i;
        }
    }
    best
}
