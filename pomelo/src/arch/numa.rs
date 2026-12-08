// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! NUMA topology from the ACPI SRAT (which CPUs and memory ranges belong to which proximity domain) and SLIT
//! (the distance matrix).  Information only: nothing allocates or schedules by node.
//!
//! Both tables are firmware input and untrusted: every length is checked against the table, node numbers are
//! capped, overlapping or wrapping memory ranges are dropped, a SLIT that breaks its own rules is ignored, and
//! each loop advances by at least one entry header so it ends.  Pure code (no kernel dependencies) so the host
//! tests in tools/cpuinfo-host compile this very file.

extern crate alloc;
use alloc::vec;
use alloc::vec::Vec;

pub const MAX_NODES: usize = 64;
const LOCAL: u8 = 10;
const REMOTE: u8 = 20;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Range {
    pub base: u64,
    pub len: u64,
    pub hotplug: bool,
}

#[derive(Clone, Debug)]
pub struct Node {
    pub id: usize,
    /// ACPI proximity domain this node was made from.
    pub pxm: u32,
    /// Bit i = logical CPU i.
    pub cpus: u64,
    pub ranges: Vec<Range>,
    /// Memory that is present now (non-hot-pluggable ranges; without an SRAT the machine total).
    pub mem_kb: u64,
}

#[derive(Clone, Debug)]
pub struct Numa {
    pub nodes: Vec<Node>,
    /// dist[i][j] between node indexes.
    pub dist: Vec<Vec<u8>>,
    /// An SRAT was found and used (otherwise the single node 0 is made up, as Linux does without NUMA data).
    pub from_srat: bool,
    pub slit_ok: bool,
}

impl Numa {
    pub fn node_of_cpu(&self, cpu: usize) -> usize {
        self.nodes.iter().position(|n| n.cpus >> cpu & 1 != 0).unwrap_or(0)
    }
    pub fn mask_with_cpus(&self) -> u64 {
        self.nodes.iter().enumerate().filter(|(_, n)| n.cpus != 0).fold(0, |m, (i, _)| m | 1 << i)
    }
    pub fn mask_with_mem(&self) -> u64 {
        self.nodes.iter().enumerate().filter(|(_, n)| n.mem_kb != 0).fold(0, |m, (i, _)| m | 1 << i)
    }
}

fn u16le(b: &[u8], o: usize) -> Option<u32> {
    Some(u16::from_le_bytes(b.get(o..o + 2)?.try_into().ok()?) as u32)
}
fn u32le(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?))
}
fn u64le(b: &[u8], o: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(o..o + 8)?.try_into().ok()?))
}

fn sum_ok(t: &[u8]) -> bool {
    t.iter().fold(0u8, |a, &b| a.wrapping_add(b)) == 0
}

/// A table whose header length and checksum are consistent, as a slice trimmed to its own length.
fn checked<'a>(t: &'a [u8], sig: &[u8; 4]) -> Option<&'a [u8]> {
    if t.len() < 36 || &t[0..4] != sig {
        return None;
    }
    let len = u32le(t, 4)? as usize;
    if len < 36 || len > t.len() || !sum_ok(&t[..len]) {
        return None;
    }
    Some(&t[..len])
}

struct Builder {
    pxms: Vec<u32>,
    cpus: Vec<u64>,
    ranges: Vec<Vec<Range>>,
}

impl Builder {
    fn node(&mut self, pxm: u32) -> Option<usize> {
        if let Some(i) = self.pxms.iter().position(|&p| p == pxm) {
            return Some(i);
        }
        if self.pxms.len() >= MAX_NODES {
            return None;
        }
        self.pxms.push(pxm);
        self.cpus.push(0);
        self.ranges.push(Vec::new());
        Some(self.pxms.len() - 1)
    }

    fn add_range(&mut self, n: usize, base: u64, len: u64, hotplug: bool) {
        let Some(end) = base.checked_add(len) else { return };
        if len == 0 {
            return;
        }
        for rs in &self.ranges {
            for r in rs {
                if base < r.base + r.len && r.base < end {
                    return; // overlaps an earlier range: first one wins
                }
            }
        }
        self.ranges[n].push(Range { base, len, hotplug });
    }
}

/// Build the node list.  `apic[i]` is the local APIC id of logical CPU i; `total_kb` is the machine's RAM, used
/// only when no SRAT gives per-node ranges.
pub fn build(srat: Option<&[u8]>, slit: Option<&[u8]>, apic: &[u32], total_kb: u64) -> Numa {
    let ncpu = apic.len().min(64);
    let fake = |total_kb: u64| Numa {
        nodes: vec![Node { id: 0, pxm: 0, cpus: if ncpu == 64 { u64::MAX } else { (1u64 << ncpu) - 1 }, ranges: Vec::new(), mem_kb: total_kb }],
        dist: vec![vec![LOCAL]],
        from_srat: false,
        slit_ok: false,
    };
    let Some(srat) = srat.and_then(|t| checked(t, b"SRAT")) else { return fake(total_kb) };
    let mut b = Builder { pxms: Vec::new(), cpus: Vec::new(), ranges: Vec::new() };
    let mut off = 48; // 36-byte header, 4 reserved, 8 reserved
    while off + 2 <= srat.len() {
        let kind = srat[off];
        let len = srat[off + 1] as usize;
        if len < 2 || off + len > srat.len() {
            break;
        }
        let e = &srat[off..off + len];
        match kind {
            0 if len >= 16 => {
                // processor local APIC / SAPIC affinity
                if u32le(e, 4).unwrap_or(0) & 1 != 0 {
                    let pxm = e[2] as u32 | (e[9] as u32) << 8 | (e[10] as u32) << 16 | (e[11] as u32) << 24;
                    if let (Some(n), Some(cpu)) = (b.node(pxm), apic.iter().position(|&a| a == e[3] as u32)) {
                        if cpu < ncpu {
                            b.cpus[n] |= 1 << cpu;
                        }
                    }
                }
            }
            1 if len >= 40 => {
                // memory affinity
                let flags = u32le(e, 28).unwrap_or(0);
                if flags & 1 != 0 {
                    if let (Some(pxm), Some(base), Some(l)) = (u32le(e, 2), u64le(e, 8), u64le(e, 16)) {
                        if let Some(n) = b.node(pxm) {
                            b.add_range(n, base, l, flags & 2 != 0);
                        }
                    }
                }
            }
            2 if len >= 24 => {
                // processor x2APIC affinity
                if u32le(e, 12).unwrap_or(0) & 1 != 0 {
                    if let (Some(pxm), Some(id)) = (u32le(e, 4), u32le(e, 8)) {
                        if let (Some(n), Some(cpu)) = (b.node(pxm), apic.iter().position(|&a| a == id)) {
                            if cpu < ncpu {
                                b.cpus[n] |= 1 << cpu;
                            }
                        }
                    }
                }
            }
            _ => {} // generic initiator, GICC, ITS, ...: not needed
        }
        off += len;
    }
    if b.pxms.is_empty() {
        return fake(total_kb);
    }
    // CPUs the SRAT does not mention (or lists as disabled) join node 0 rather than belonging nowhere.
    let all = if ncpu == 64 { u64::MAX } else { (1u64 << ncpu) - 1 };
    let seen = b.cpus.iter().fold(0, |m, &c| m | c);
    b.cpus[0] |= all & !seen;
    let nodes: Vec<Node> = (0..b.pxms.len())
        .map(|i| Node {
            id: i,
            pxm: b.pxms[i],
            cpus: b.cpus[i],
            mem_kb: b.ranges[i].iter().filter(|r| !r.hotplug).map(|r| r.len / 1024).fold(0u64, |a, x| a.saturating_add(x)),
            ranges: b.ranges[i].clone(),
        })
        .collect();
    let n = nodes.len();
    let mut dist: Vec<Vec<u8>> = (0..n).map(|i| (0..n).map(|j| if i == j { LOCAL } else { REMOTE }).collect()).collect();
    let mut slit_ok = false;
    if let Some(s) = slit.and_then(|t| checked(t, b"SLIT")) {
        if let Some(count) = u64le(s, 36) {
            // The matrix is indexed by proximity-domain number, like Linux does.
            if count >= 1 && count <= 256 && 44 + count * count <= s.len() as u64 {
                let c = count as usize;
                let m = &s[44..44 + c * c];
                let good = (0..c).all(|i| (0..c).all(|j| if i == j { m[i * c + j] == LOCAL } else { m[i * c + j] >= LOCAL }));
                if good {
                    for i in 0..n {
                        for j in 0..n {
                            let (pi, pj) = (nodes[i].pxm as usize, nodes[j].pxm as usize);
                            if pi < c && pj < c {
                                dist[i][j] = m[pi * c + pj];
                            }
                        }
                    }
                    slit_ok = true;
                }
            }
        }
    }
    Numa { nodes, dist, from_srat: true, slit_ok }
}
