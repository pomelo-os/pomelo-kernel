// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Self-test of the NVMe driver against a software model of a controller
//! (kernel command line `nvme.selftest=1`).
//!
//! The model implements the registers and queue protocol of the NVMe base
//! specification as far as the driver uses them (CC/CSTS enable and shutdown
//! handshake, admin and I/O queues with phase tags, Identify, Set Features
//! including the Host Memory Buffer, Create/Delete queue, Read, Write, Flush,
//! Dataset Management, Write Zeroes, PRP lists with chaining) and processes
//! commands in guest memory like a bus-mastering device would.  It can be told
//! to misbehave: lost completions, wrong command ids, wrong phase tags, a fatal
//! controller status, all-ones register reads (surprise removal), failing
//! statuses, a lying MDTS, a controller that never becomes ready.
//!
//! What this proves: the driver's *use* of the specification is self-consistent
//! and it survives these failures without panic, hang or leaked memory.  It does
//! NOT prove that a real SSD accepts it; the model is written from the same
//! reading of the specification as the driver.

use super::*;
use crate::mm::paging::phys_to_virt;

// ---------------------------------------------------------------------------
// The model.
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct NsCfg {
    pub nsid: u32,
    pub blocks: u64,
    pub shift: u32,
    /// Metadata bytes per block in the (only) LBA format.
    pub ms: u16,
    /// EUI-64 reported (0 = none).
    pub eui: u64,
}

#[derive(Clone)]
pub struct Cfg {
    pub mdts: u8,
    /// What the model enforces (differs from `mdts` for a lying controller).
    pub mdts_enforced: u8,
    pub vwc: bool,
    pub oncs: u16,
    pub nss: Vec<NsCfg>,
    pub hmpre: u32,
    pub hmmin: u32,
    pub needs_hmb: bool,
    pub version: u32,
}

impl Cfg {
    pub fn simple() -> Cfg {
        Cfg {
            mdts: 3,
            mdts_enforced: 3,
            vwc: true,
            oncs: ONCS_DATASET_MGMT | ONCS_WRITE_ZEROES,
            nss: alloc::vec![NsCfg { nsid: 1, blocks: 16384, shift: 9, ms: 0, eui: 0 }],
            hmpre: 0,
            hmmin: 0,
            needs_hmb: false,
            version: 0x0002_0000,
        }
    }
}

/// Misbehaviour switches (set by the test, consumed by the model).
#[derive(Default)]
pub struct Faults {
    /// Do not post the completions of the next N I/O commands.
    pub drop_completions: u32,
    pub drop_forever: bool,
    /// Post the next N I/O completions with the wrong command id / phase / SQ head.
    pub wrong_cid: u32,
    pub bad_phase: u32,
    pub bad_sq_head: u32,
    /// On the next I/O command: set CSTS.CFS and post nothing.
    pub set_cfs: u32,
    /// Every register reads as all ones.
    pub all_ones: bool,
    /// Complete the next N I/O commands with this status (15-bit, SCT/SC/DNR).
    pub fail_status: u16,
    pub fail_count: u32,
    /// CSTS.RDY never rises after CC.EN is set.
    pub never_ready: bool,
    /// The first enable ends in CSTS.CFS.
    pub cfs_on_first_enable: bool,
    /// Refuse Set Features Host Memory Buffer.
    pub hmb_refuse: bool,
}

#[derive(Default)]
struct Q {
    sq: u64,
    cq: u64,
    depth: u16,
    sq_head: u16,
    cq_tail: u16,
    phase: bool,
    exists: bool,
}

struct State {
    cfg: Cfg,
    cc: u32,
    csts: u32,
    aqa: u32,
    asq: u64,
    acq: u64,
    queues: [Q; 2],
    disks: Vec<Vec<u8>>,
    faults: Faults,
    hmb_pages: u64,
    hmb_on: bool,
    // observations
    violations: Vec<&'static str>,
    max_transfer: usize,
    resets: u32,
    shutdown_seen: bool,
    io_cmds: [u64; 5],
    enables: u32,
}

pub struct Model {
    st: Spinlock<State>,
}

const OP_READ: usize = 0;
const OP_WRITE: usize = 1;
const OP_FLUSH: usize = 2;
const OP_DSM: usize = 3;
const OP_WZ: usize = 4;

impl Model {
    pub fn new(cfg: Cfg, faults: Faults) -> Arc<Model> {
        let disks = cfg.nss.iter().map(|n| alloc::vec![0u8; (n.blocks << n.shift) as usize]).collect();
        Arc::new(Model {
            st: Spinlock::new(State {
                cfg,
                cc: 0,
                csts: 0,
                aqa: 0,
                asq: 0,
                acq: 0,
                queues: [Q::default(), Q::default()],
                disks,
                faults,
                hmb_pages: 0,
                hmb_on: false,
                violations: Vec::new(),
                max_transfer: 0,
                resets: 0,
                shutdown_seen: false,
                io_cmds: [0; 5],
                enables: 0,
            }),
        })
    }

    fn with<R>(&self, f: impl FnOnce(&mut State) -> R) -> R {
        f(&mut self.st.lock())
    }

    pub fn read32(&self, off: u64) -> u32 {
        let s = self.st.lock();
        if s.faults.all_ones {
            return u32::MAX;
        }
        // CAP: MQES 63, CQR, TO 1 (500 ms), DSTRD 0, NSSRS 0, CSS bit 37, MPSMIN 0, MPSMAX 0.
        let cap: u64 = 63 | 1 << 16 | 1 << 24 | 1 << 37;
        match off {
            0x00 => cap as u32,
            0x04 => (cap >> 32) as u32,
            0x08 => s.cfg.version,
            0x14 => s.cc,
            0x1c => s.csts,
            0x24 => s.aqa,
            0x28 => s.asq as u32,
            0x2c => (s.asq >> 32) as u32,
            0x30 => s.acq as u32,
            0x34 => (s.acq >> 32) as u32,
            _ => 0,
        }
    }

    pub fn write32(&self, off: u64, v: u32) {
        let mut s = self.st.lock();
        if s.faults.all_ones {
            return;
        }
        match off {
            0x14 => s.write_cc(v),
            0x24 => s.aqa = v,
            0x28 => s.asq = s.asq & !0xffff_ffff | v as u64,
            0x2c => s.asq = s.asq & 0xffff_ffff | (v as u64) << 32,
            0x30 => s.acq = s.acq & !0xffff_ffff | v as u64,
            0x34 => s.acq = s.acq & 0xffff_ffff | (v as u64) << 32,
            o if o >= 0x1000 => {
                let idx = ((o - 0x1000) / 4) as usize;
                let (qid, is_cq) = (idx / 2, idx % 2 == 1);
                if qid > 1 || s.csts & CSTS_RDY == 0 {
                    s.violations.push("doorbell of a queue that does not exist or controller not ready");
                } else if !is_cq {
                    s.ring_sq(qid, v as u16);
                }
            }
            _ => {}
        }
    }
}

fn mem(pa: u64, len: usize) -> &'static mut [u8] {
    // Safety: the driver hands the model physical addresses of its own DMA buffers, which are mapped in the direct map.
    unsafe { core::slice::from_raw_parts_mut(phys_to_virt(pa) as usize as *mut u8, len) }
}

impl State {
    fn write_cc(&mut self, v: u32) {
        let was = self.cc & CC_EN != 0;
        let en = v & CC_EN != 0;
        self.cc = v;
        if !was && en {
            self.enables += 1;
            let ok = v & (7 << 4) == 0 && (v >> 16) & 0xf == 6 && (v >> 20) & 0xf == 4 && (v >> 7) & 0xf == 0 && v & CC_SHN_MASK == 0;
            if !ok {
                self.violations.push("CC written with unsupported field values");
            }
            let depth = |x: u32| (x & 0xfff) as u16 + 1;
            if self.aqa & 0xfff == 0 || (self.aqa >> 16) & 0xfff == 0 || self.asq & 0xfff != 0 || self.acq & 0xfff != 0 || self.asq == 0 || self.acq == 0 {
                self.violations.push("admin queue registers invalid at enable");
            }
            self.queues = [
                Q { sq: self.asq, cq: self.acq, depth: depth(self.aqa), sq_head: 0, cq_tail: 0, phase: true, exists: true },
                Q::default(),
            ];
            if self.faults.never_ready {
                return;
            }
            if self.faults.cfs_on_first_enable {
                self.faults.cfs_on_first_enable = false;
                self.csts = CSTS_CFS;
                return;
            }
            self.csts = CSTS_RDY;
        } else if was && !en {
            self.resets += 1;
            self.csts = 0;
            self.hmb_on = false;
            self.queues = [Q::default(), Q::default()];
        } else if en && v & CC_SHN_MASK == CC_SHN_NORMAL {
            self.shutdown_seen = true;
            self.csts = (self.csts & !CSTS_SHST_MASK) | CSTS_SHST_COMPLETE;
        }
    }

    fn ring_sq(&mut self, qid: usize, tail: u16) {
        if !self.queues[qid].exists || tail >= self.queues[qid].depth {
            self.violations.push("submission doorbell value out of range");
            return;
        }
        while self.queues[qid].sq_head != tail {
            if self.csts & CSTS_CFS != 0 {
                return;
            }
            let q = &self.queues[qid];
            let mut e = [0u8; SQ_ENTRY];
            e.copy_from_slice(mem(q.sq + q.sq_head as u64 * SQ_ENTRY as u64, SQ_ENTRY));
            let depth = q.depth;
            self.queues[qid].sq_head = (self.queues[qid].sq_head + 1) % depth;
            self.execute(qid, &e);
        }
    }

    fn post(&mut self, qid: usize, cid: u16, dw0: u32, status: u16, io: bool) {
        let mut cid = cid;
        let mut phase_flip = false;
        let mut sq_head = self.queues[qid].sq_head;
        if io {
            if self.faults.drop_forever {
                return;
            }
            if self.faults.drop_completions > 0 {
                self.faults.drop_completions -= 1;
                return;
            }
            if self.faults.wrong_cid > 0 {
                self.faults.wrong_cid -= 1;
                cid = cid.wrapping_add(7);
            }
            if self.faults.bad_phase > 0 {
                self.faults.bad_phase -= 1;
                phase_flip = true;
            }
            if self.faults.bad_sq_head > 0 {
                self.faults.bad_sq_head -= 1;
                sq_head = 0xffff;
            }
        }
        let q = &mut self.queues[qid];
        let at = q.cq + q.cq_tail as u64 * CQ_ENTRY as u64;
        let m = mem(at, CQ_ENTRY);
        let phase = q.phase != phase_flip;
        m[0..4].copy_from_slice(&dw0.to_le_bytes());
        m[4..8].copy_from_slice(&0u32.to_le_bytes());
        m[8..10].copy_from_slice(&sq_head.to_le_bytes());
        m[10..12].copy_from_slice(&(qid as u16).to_le_bytes());
        m[12..14].copy_from_slice(&cid.to_le_bytes());
        m[14..16].copy_from_slice(&(status << 1 | phase as u16).to_le_bytes());
        q.cq_tail += 1;
        if q.cq_tail == q.depth {
            q.cq_tail = 0;
            q.phase = !q.phase;
        }
    }

    /// Resolve PRP1/PRP2 into (physical address, length) pieces, checking the rules of the specification.
    fn gather(&mut self, prp1: u64, prp2: u64, len: usize) -> Result<Vec<(u64, usize)>, ()> {
        let mut segs = Vec::new();
        if prp1 == 0 || prp1 & 3 != 0 {
            self.violations.push("PRP1 null or not dword aligned");
            return Err(());
        }
        let first = len.min(PAGE - (prp1 as usize & (PAGE - 1)));
        segs.push((prp1, first));
        let mut rem = len - first;
        if rem == 0 {
            return Ok(segs);
        }
        if prp2 == 0 || prp2 & 3 != 0 {
            self.violations.push("PRP2 missing");
            return Err(());
        }
        if rem <= PAGE {
            if prp2 & (PAGE as u64 - 1) != 0 {
                self.violations.push("PRP2 data pointer not page aligned");
                return Err(());
            }
            segs.push((prp2, rem));
            return Ok(segs);
        }
        let mut list = prp2;
        let mut idx = 0usize;
        while rem > 0 {
            if list & 3 != 0 {
                self.violations.push("PRP list pointer not dword aligned");
                return Err(());
            }
            let pages_left = rem.div_ceil(PAGE);
            let entry = u64::from_le_bytes(mem(list + idx as u64 * 8, 8).try_into().unwrap());
            if idx == PAGE / 8 - 1 && pages_left > 1 {
                list = entry; // chain to the next list page
                idx = 0;
                continue;
            }
            if entry == 0 || entry & (PAGE as u64 - 1) != 0 {
                self.violations.push("PRP list entry null or not page aligned");
                return Err(());
            }
            let n = rem.min(PAGE);
            segs.push((entry, n));
            rem -= n;
            idx += 1;
        }
        Ok(segs)
    }

    fn execute(&mut self, qid: usize, e: &[u8; SQ_ENTRY]) {
        let op = e[0];
        let cid = u16::from_le_bytes([e[2], e[3]]);
        let u32_at = |o: usize| u32::from_le_bytes(e[o..o + 4].try_into().unwrap());
        let u64_at = |o: usize| u64::from_le_bytes(e[o..o + 8].try_into().unwrap());
        let (nsid, prp1, prp2) = (u32_at(4), u64_at(24), u64_at(32));
        let (d10, d11, d12, d13, d14, d15) = (u32_at(40), u32_at(44), u32_at(48), u32_at(52), u32_at(56), u32_at(60));
        if qid == 0 {
            let (dw0, status) = self.admin(op, nsid, prp1, d10, d11, d12, d13, d14, d15);
            self.post(0, cid, dw0, status, false);
            return;
        }
        // I/O commands.
        if self.faults.set_cfs > 0 {
            self.faults.set_cfs -= 1;
            self.csts |= CSTS_CFS;
            return;
        }
        if self.faults.fail_count > 0 {
            self.faults.fail_count -= 1;
            let st = self.faults.fail_status;
            self.post(1, cid, 0, st, true);
            return;
        }
        if self.cfg.needs_hmb && !self.hmb_on {
            self.post(1, cid, 0, 0x4006, true); // internal error, do not retry
            return;
        }
        let status = self.io(op, nsid, prp1, prp2, d10, d11, d12);
        self.post(1, cid, 0, status, true);
    }

    fn ns_index(&self, nsid: u32) -> Option<usize> {
        self.cfg.nss.iter().position(|n| n.nsid == nsid)
    }

    fn io(&mut self, op: u8, nsid: u32, prp1: u64, prp2: u64, d10: u32, d11: u32, d12: u32) -> u16 {
        const INVALID_NS: u16 = 0x4000 | 0x0b;
        const INVALID_FIELD: u16 = 0x4000 | 0x02;
        const LBA_RANGE: u16 = 0x4000 | 0x80;
        let Some(i) = self.ns_index(nsid) else { return INVALID_NS };
        let ns = self.cfg.nss[i].clone();
        let slba = d10 as u64 | (d11 as u64) << 32;
        match op {
            NVM_FLUSH => {
                self.io_cmds[OP_FLUSH] += 1;
                if !self.cfg.vwc {
                    self.violations.push("flush sent to a controller without volatile write cache");
                }
                0
            }
            NVM_READ | NVM_WRITE => {
                let nlb = (d12 & 0xffff) as u64 + 1;
                if d12 >> 16 != 0 {
                    self.violations.push("unexpected CDW12 flags on read/write");
                }
                if slba.checked_add(nlb).is_none_or(|end| end > ns.blocks) {
                    return LBA_RANGE;
                }
                let len = (nlb << ns.shift) as usize;
                self.max_transfer = self.max_transfer.max(len);
                if len > (PAGE << self.cfg.mdts_enforced) && self.cfg.mdts_enforced != 0 {
                    self.violations.push("transfer larger than MDTS");
                    return INVALID_FIELD;
                }
                let Ok(segs) = self.gather(prp1, prp2, len) else { return INVALID_FIELD };
                let disk = &mut self.disks[i];
                let mut at = (slba << ns.shift) as usize;
                self.io_cmds[if op == NVM_READ { OP_READ } else { OP_WRITE }] += 1;
                for (pa, n) in segs {
                    if op == NVM_READ {
                        mem(pa, n).copy_from_slice(&disk[at..at + n]);
                    } else {
                        disk[at..at + n].copy_from_slice(mem(pa, n));
                    }
                    at += n;
                }
                0
            }
            NVM_WRITE_ZEROES => {
                let nlb = (d12 & 0xffff) as u64 + 1;
                self.io_cmds[OP_WZ] += 1;
                if self.cfg.oncs & ONCS_WRITE_ZEROES == 0 {
                    self.violations.push("write zeroes sent although ONCS does not advertise it");
                }
                if slba.checked_add(nlb).is_none_or(|end| end > ns.blocks) {
                    return LBA_RANGE;
                }
                let at = (slba << ns.shift) as usize;
                self.disks[i][at..at + (nlb << ns.shift) as usize].fill(0);
                0
            }
            NVM_DATASET_MGMT => {
                self.io_cmds[OP_DSM] += 1;
                if self.cfg.oncs & ONCS_DATASET_MGMT == 0 {
                    self.violations.push("dataset management sent although ONCS does not advertise it");
                }
                let nr = (d10 & 0xff) as usize + 1;
                if d11 & 4 == 0 {
                    return INVALID_FIELD;
                }
                let Ok(segs) = self.gather(prp1, 0, nr * 16) else { return INVALID_FIELD };
                let mut raw = Vec::new();
                for (pa, n) in segs {
                    raw.extend_from_slice(mem(pa, n));
                }
                for r in 0..nr {
                    let n = u32::from_le_bytes(raw[r * 16 + 4..r * 16 + 8].try_into().unwrap()) as u64;
                    let s = u64::from_le_bytes(raw[r * 16 + 8..r * 16 + 16].try_into().unwrap());
                    if s.checked_add(n).is_none_or(|end| end > ns.blocks) {
                        return LBA_RANGE;
                    }
                    let at = (s << ns.shift) as usize;
                    self.disks[i][at..at + (n << ns.shift) as usize].fill(0); // this model reads deallocated blocks as zeros
                }
                0
            }
            _ => 0x01, // invalid opcode
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn admin(&mut self, op: u8, nsid: u32, prp1: u64, d10: u32, d11: u32, d12: u32, d13: u32, d14: u32, d15: u32) -> (u32, u16) {
        const INVALID_FIELD: u16 = 0x4000 | 0x02;
        match op {
            ADMIN_IDENTIFY => {
                let mut page = alloc::vec![0u8; PAGE];
                match d10 & 0xff {
                    0 => {
                        let Some(i) = self.ns_index(nsid) else { return (0, 0x4000 | 0x0b) };
                        let n = &self.cfg.nss[i];
                        page[0..8].copy_from_slice(&n.blocks.to_le_bytes());
                        page[8..16].copy_from_slice(&n.blocks.to_le_bytes());
                        page[16..24].copy_from_slice(&n.blocks.to_le_bytes());
                        page[26] = 0; // FLBAS: format 0
                        page[120..128].copy_from_slice(&n.eui.to_le_bytes());
                        page[128..132].copy_from_slice(&((n.ms as u32) | n.shift << 16).to_le_bytes());
                    }
                    1 => {
                        let c = &self.cfg;
                        page[4..24].copy_from_slice(b"      SN0123456789ab");
                        page[24..64].copy_from_slice(b"Pomelo NVMe model                       ");
                        page[64..72].copy_from_slice(b"1.0     ");
                        page[77] = c.mdts;
                        page[80..84].copy_from_slice(&c.version.to_le_bytes());
                        page[111] = 1;
                        page[128..130].copy_from_slice(&1u16.to_le_bytes()); // CRDT1: 100 ms
                        page[272..276].copy_from_slice(&c.hmpre.to_le_bytes());
                        page[276..280].copy_from_slice(&c.hmmin.to_le_bytes());
                        page[512] = 0x66;
                        page[513] = 0x44;
                        let nn = c.nss.iter().map(|n| n.nsid).max().unwrap_or(0);
                        page[516..520].copy_from_slice(&nn.to_le_bytes());
                        page[520..522].copy_from_slice(&c.oncs.to_le_bytes());
                        page[525] = c.vwc as u8;
                    }
                    2 => {
                        let mut ids: Vec<u32> = self.cfg.nss.iter().map(|n| n.nsid).filter(|&i| i > nsid).collect();
                        ids.sort();
                        for (k, id) in ids.iter().take(1024).enumerate() {
                            page[k * 4..k * 4 + 4].copy_from_slice(&id.to_le_bytes());
                        }
                    }
                    _ => return (0, INVALID_FIELD),
                }
                if prp1 == 0 || prp1 & (PAGE as u64 - 1) != 0 {
                    self.violations.push("identify buffer not page aligned");
                    return (0, INVALID_FIELD);
                }
                mem(prp1, PAGE).copy_from_slice(&page);
                (0, 0)
            }
            ADMIN_SET_FEATURES => match d10 & 0xff {
                7 => (0, 0), // one queue pair of each kind
                0x0d => {
                    if self.faults.hmb_refuse {
                        return (0, 0x4000 | 0x02);
                    }
                    if d11 & 1 == 0 {
                        self.hmb_on = false;
                        return (0, 0);
                    }
                    let base = d13 as u64 | (d14 as u64) << 32;
                    if base & 0xf != 0 || d15 == 0 {
                        return (0, INVALID_FIELD);
                    }
                    let mut total = 0u64;
                    for k in 0..d15 as u64 {
                        let ent = mem(base + k * 16, 16);
                        let badd = u64::from_le_bytes(ent[0..8].try_into().unwrap());
                        let bsize = u32::from_le_bytes(ent[8..12].try_into().unwrap()) as u64;
                        if badd & (PAGE as u64 - 1) != 0 || badd == 0 || bsize == 0 {
                            self.violations.push("HMB descriptor invalid");
                            return (0, INVALID_FIELD);
                        }
                        total += bsize;
                    }
                    if total != d12 as u64 || total < self.cfg.hmmin as u64 || total > self.cfg.hmpre.max(self.cfg.hmmin) as u64 {
                        self.violations.push("HMB size outside HMMIN..HMPRE or not equal to the descriptors");
                        return (0, INVALID_FIELD);
                    }
                    self.hmb_pages = total;
                    self.hmb_on = true;
                    (0, 0)
                }
                _ => (0, INVALID_FIELD),
            },
            ADMIN_CREATE_CQ => {
                let (qid, size) = ((d10 & 0xffff) as usize, (d10 >> 16) as u16 + 1);
                if qid != 1 || size > 64 || self.queues[1].exists || prp1 & (PAGE as u64 - 1) != 0 || prp1 == 0 || d11 & 1 == 0 {
                    return (0, 0x4000 | 0x01);
                }
                self.queues[1].cq = prp1;
                self.queues[1].depth = size;
                self.queues[1].phase = true;
                self.queues[1].cq_tail = 0;
                (0, 0)
            }
            ADMIN_CREATE_SQ => {
                let (qid, size) = ((d10 & 0xffff) as usize, (d10 >> 16) as u16 + 1);
                if qid != 1 || self.queues[1].cq == 0 || size != self.queues[1].depth || prp1 & (PAGE as u64 - 1) != 0 || prp1 == 0 || d11 >> 16 != 1 {
                    return (0, 0x4000 | 0x01);
                }
                self.queues[1].sq = prp1;
                self.queues[1].sq_head = 0;
                self.queues[1].exists = true;
                (0, 0)
            }
            ADMIN_DELETE_SQ => {
                if d10 != 1 || !self.queues[1].exists {
                    return (0, 0x4000 | 0x01);
                }
                self.queues[1].exists = false;
                self.queues[1].sq = 0;
                (0, 0)
            }
            ADMIN_DELETE_CQ => {
                if d10 != 1 || self.queues[1].cq == 0 || self.queues[1].exists {
                    self.violations.push("completion queue deleted while its submission queue exists");
                    return (0, 0x4000 | 0x01);
                }
                self.queues[1].cq = 0;
                (0, 0)
            }
            _ => (0, 0x4000 | 0x01),
        }
    }
}

// ---------------------------------------------------------------------------
// Scenarios.
// ---------------------------------------------------------------------------

struct Suite {
    checks: u32,
    failed: u32,
}

impl Suite {
    fn check(&mut self, what: &str, ok: bool) {
        self.checks += 1;
        if !ok {
            self.failed += 1;
            println!("nvme: model-test FAILED: {}", what);
        } else if verbose() {
            println!("nvme: model-test ok: {}", what);
        }
    }
}

type Shared = Arc<Spinlock<Controller>>;

/// A controller on top of a model, brought up with short time-outs.
fn make(cfg: Cfg, faults: Faults) -> (Arc<Model>, Option<Shared>) {
    let model = Model::new(cfg, faults);
    let regs = Regs { base: 0, len: 0x2000, model: Some(model.clone()) };
    let ctrl = match Controller::probe(90, regs, None) {
        Ok(mut c) => {
            c.cmd_timeout_ms = 60;
            match c.bring_up_retrying() {
                Ok(()) => Some(Arc::new(Spinlock::new(c))),
                Err(_) => None,
            }
        }
        Err(_) => None,
    };
    (model, ctrl)
}

fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len).map(|i| (i as u8).wrapping_mul(31) ^ seed ^ (i >> 8) as u8).collect()
}

fn namespaces(shared: &Shared) -> Vec<Namespace> {
    let ids = namespace_ids(&mut shared.lock());
    let mut seen = Vec::new();
    ids.into_iter().filter_map(|id| probe_namespace(shared, id, &mut seen)).collect()
}

fn roundtrip(t: &mut Suite, ns: &Namespace, offset: u64, len: usize, seed: u8, what: &str) {
    let data = pattern(len, seed);
    let w = ns.write(offset, &data);
    let mut back = alloc::vec![0u8; len];
    let r = ns.read(offset, &mut back);
    t.check(what, w.is_ok() && r.is_ok() && back == data);
}

fn free_frames() -> usize {
    // Counted like the leak check at the end of `main`.
    crate::mm::phys::stats().0 + crate::mm::paging::kernel_table_frames() + crate::mm::heap::grown_frames()
}

pub fn run() {
    let mut t = Suite { checks: 0, failed: 0 };
    let frames_before = free_frames();
    let heap_before = crate::mm::heap::used();
    let start = crate::arch::cpu::rdtsc();

    // --- 1. identify, namespaces, data path, MDTS splitting, flush, discard, bounds -------------------------
    {
        let mut cfg = Cfg::simple();
        cfg.nss = alloc::vec![
            NsCfg { nsid: 1, blocks: 16384, shift: 9, ms: 0, eui: 0 },
            NsCfg { nsid: 5, blocks: 2048, shift: 12, ms: 0, eui: 0 },
            NsCfg { nsid: 7, blocks: 0, shift: 9, ms: 0, eui: 0 },
            NsCfg { nsid: 9, blocks: 1024, shift: 9, ms: 8, eui: 0 },
            NsCfg { nsid: 12, blocks: 1024, shift: 11, ms: 0, eui: 0 },
        ];
        let (model, ctrl) = make(cfg, Faults::default());
        t.check("bring-up against the model", ctrl.is_some());
        if let Some(shared) = ctrl {
            let ids = namespace_ids(&mut shared.lock());
            t.check("active namespace list is sparse (1,5,7,9,12)", ids == [1, 5, 7, 9, 12]);
            let list = namespaces(&shared);
            t.check("zero-size, metadata and 2 KiB namespaces skipped, 512 B and 4 KiB kept", list.len() == 2);
            let (n1, n5) = (&list[0], &list[1]);
            t.check("capacities in 512-byte sectors", n1.capacity_sectors() == 16384 && n5.capacity_sectors() == 2048 * 8);
            t.check("max transfer follows MDTS 3 (32 KiB)", shared.lock().max_transfer == 32768);
            roundtrip(&mut t, n1, 0, 4096, 1, "512 B: aligned page");
            roundtrip(&mut t, n1, 513, 70_000, 2, "512 B: unaligned, 70 KB (split at MDTS)");
            roundtrip(&mut t, n1, 8 * 1024 * 1024 - 1000, 1000, 3, "512 B: very end of the namespace");
            roundtrip(&mut t, n5, 0, 4096, 4, "4Kn: aligned");
            roundtrip(&mut t, n5, 100, 200_000, 5, "4Kn: unaligned 200 KB (read-modify-write at both ends)");
            roundtrip(&mut t, n5, 4096 * 2047 + 17, 100, 6, "4Kn: tail inside the last block");
            let mut b = [0u8; 2];
            t.check("read beyond the end refused", n1.read(8 * 1024 * 1024 - 1, &mut b).is_err() && n5.write(2048 * 4096, &b[..1]).is_err());
            t.check("flush works with VWC", n1.flush().is_ok() && model.with(|s| s.io_cmds[OP_FLUSH]) >= 1);
            // discard and write zeroes
            let data = pattern(100_000, 9);
            let _ = n1.write(0, &data);
            t.check("discard of a ragged range succeeds", n1.discard(100, 50_000).is_ok());
            let mut back = alloc::vec![0u8; 100_000];
            let _ = n1.read(0, &mut back);
            // bytes fully inside whole blocks (512..49,664 rounded) are zero, the ragged ends untouched
            t.check(
                "discard zeroed whole blocks only",
                back[512..49_664].iter().all(|&x| x == 0) && back[..100] == data[..100] && back[50_200..] == data[50_200..],
            );
            let _ = n5.write(0, &pattern(40_000, 3));
            t.check("write zeroes (4Kn, ragged ends)", n5.write_zeroes(1000, 30_000).is_ok());
            let mut back = alloc::vec![0u8; 40_000];
            let _ = n5.read(0, &mut back);
            let exp = pattern(40_000, 3);
            t.check("write zeroes content", back[1000..31_000].iter().all(|&x| x == 0) && back[..1000] == exp[..1000] && back[31_000..] == exp[31_000..]);
            t.check("discard beyond the end refused", n1.discard(8 * 1024 * 1024 - 10, 100).is_err());
            let (viol, maxx) = model.with(|s| (s.violations.len(), s.max_transfer));
            t.check("model saw no protocol violation", viol == 0);
            t.check("no command exceeded MDTS", maxx <= 32768);
            t.check("PRP lists were used", model.with(|s| s.io_cmds[OP_READ] + s.io_cmds[OP_WRITE]) > 10);
            // orderly shutdown
            drop(list);
            shared.lock().shutdown();
            let (seen, csts, resets) = model.with(|s| (s.shutdown_seen, s.csts, s.resets));
            t.check("shutdown notification sent and acknowledged", seen && csts == 0 && resets >= 1);
            t.check("controller dead after shutdown, I/O refused", shared.lock().dead);
        }
    }

    // --- 2. recovery from transport failures ------------------------------------------------------------------
    type Setup = fn(&mut Faults);
    let transport: [(&str, Setup); 4] = [
        ("lost completion", |f| f.drop_completions = 1),
        ("wrong command id", |f| f.wrong_cid = 1),
        ("wrong phase tag", |f| f.bad_phase = 1),
        ("controller fatal status", |f| f.set_cfs = 1),
    ];
    for (name, setup) in transport {
        let (model, ctrl) = make(Cfg::simple(), Faults::default());
        let shared = ctrl.expect("model comes up");
        let ns = namespaces(&shared).remove(0);
        roundtrip(&mut t, &ns, 0, 5000, 1, "write before the failure");
        model.with(|s| setup(&mut s.faults));
        let data = pattern(3000, 7);
        let r = ns.write(1000, &data);
        t.check(&format!("{}: command survives one reset", name), r.is_ok());
        let mut back = alloc::vec![0u8; 3000];
        t.check(&format!("{}: data correct after the reset", name), ns.read(1000, &mut back).is_ok() && back == data);
        let resets = shared.lock().stats.resets;
        t.check(&format!("{}: exactly one reset", name), resets == 1);
        let mut old = alloc::vec![0u8; 5000];
        t.check(&format!("{}: earlier data intact", name), ns.read(0, &mut old).is_ok() && old[..1000] == pattern(5000, 1)[..1000]);
        t.check(&format!("{}: no protocol violation", name), model.with(|s| s.violations.is_empty()));
        // A second failure straight away: no more resets, controller given up, nothing hangs.
        model.with(|s| setup(&mut s.faults));
        let r1 = ns.write(0, &data);
        model.with(|s| setup(&mut s.faults));
        let r2 = ns.write(0, &data);
        let _ = (r1, r2);
        let dead = shared.lock().dead;
        t.check(&format!("{}: repeated failure ends in a dead controller or a clean recovery", name), dead || shared.lock().stats.resets <= 2);
        if dead {
            let mut b = [0u8; 8];
            t.check(&format!("{}: dead controller fails I/O with EIO", name), ns.read(0, &mut b) == Err(EIO) && ns.write(0, &b) == Err(EIO));
        }
        drop(ns);
    }

    // --- 3. persistent time-out: one reset, then give up, memory freed ---------------------------------------------
    {
        let (model, ctrl) = make(Cfg::simple(), Faults::default());
        let shared = ctrl.expect("model comes up");
        let ns = namespaces(&shared).remove(0);
        model.with(|s| s.faults.drop_forever = true);
        let begin = crate::arch::cpu::rdtsc();
        let r = ns.write(0, &[1, 2, 3]);
        let ms = (crate::arch::cpu::rdtsc() - begin) as u128 * 1000 / super::super::tsc_hz() as u128;
        t.check("dead controller: write fails with EIO", r == Err(EIO));
        t.check("dead controller: bounded wait (a few time-outs, no hang)", ms < 3000);
        let (dead, resets) = {
            let c = shared.lock();
            (c.dead, c.stats.resets)
        };
        t.check("dead controller: one reset attempted, then dead", dead && resets == 1);
        let mut b = [0u8; 4];
        t.check("dead controller: later reads fail immediately", ns.read(0, &mut b) == Err(EIO));
        t.check("dead controller stopped (CC.EN cleared)", model.with(|s| s.cc & CC_EN == 0));
    }

    // --- 4. surprise removal ------------------------------------------------------------------------------------
    {
        let (model, ctrl) = make(Cfg::simple(), Faults::default());
        let shared = ctrl.expect("model comes up");
        let ns = namespaces(&shared).remove(0);
        roundtrip(&mut t, &ns, 0, 2000, 1, "before removal");
        model.with(|s| s.faults.all_ones = true);
        let begin = crate::arch::cpu::rdtsc();
        let r = ns.read(0, &mut [0u8; 100]);
        let ms = (crate::arch::cpu::rdtsc() - begin) as u128 * 1000 / super::super::tsc_hz() as u128;
        let (gone, dead, resets) = {
            let c = shared.lock();
            (c.gone, c.dead, c.stats.resets)
        };
        t.check("removal: EIO", r == Err(EIO));
        t.check("removal: flagged gone, no reset attempted, fast", gone && dead && resets == 0 && ms < 1000);
        t.check("removal: later I/O fails", ns.write(0, &[0; 8]) == Err(EIO) && ns.flush().is_err());
    }

    // --- 5. command statuses --------------------------------------------------------------------------------------
    {
        let (model, ctrl) = make(Cfg::simple(), Faults::default());
        let shared = ctrl.expect("model comes up");
        let ns = namespaces(&shared).remove(0);
        model.with(|s| {
            s.faults.fail_status = 0x0006; // internal error, may be retried
            s.faults.fail_count = 2;
        });
        let mut b = [0u8; 100];
        let r = ns.read(0, &mut b);
        let retries = shared.lock().stats.retries;
        t.check("transient status retried and succeeds", r.is_ok() && retries == 2);
        model.with(|s| {
            s.faults.fail_status = 0x0006;
            s.faults.fail_count = 100;
        });
        let r = ns.read(0, &mut b);
        let retries = shared.lock().stats.retries;
        t.check("persistent transient status gives up after a bounded number of retries", r == Err(EIO) && retries == 2 + MAX_RETRIES as u64);
        model.with(|s| {
            s.faults.fail_status = 0x4000 | 0x0281; // unrecovered read error, do not retry
            s.faults.fail_count = 1;
        });
        let before = shared.lock().stats.retries;
        let r = ns.read(0, &mut b);
        t.check("do-not-retry status fails at once", r == Err(EIO) && shared.lock().stats.retries == before);
        model.with(|s| {
            s.faults.fail_status = 0x4000 | 0x20;
            s.faults.fail_count = 1;
        });
        t.check("write-protected status maps to EROFS", ns.write(0, &[1]) == Err(EROFS));
        model.with(|s| s.faults.fail_count = 0);
        t.check("controller still usable after failures", ns.read(0, &mut b).is_ok() && !shared.lock().dead);
    }

    // --- 6. a controller that lies about MDTS --------------------------------------------------------------------
    {
        let mut cfg = Cfg::simple();
        cfg.mdts = 5;
        cfg.mdts_enforced = 2;
        let (model, ctrl) = make(cfg, Faults::default());
        let shared = ctrl.expect("model comes up");
        let ns = namespaces(&shared).remove(0);
        let r = ns.write(0, &pattern(100_000, 1));
        t.check("MDTS violation reported as an error, no panic", r == Err(EIO) && !model.with(|s| s.violations.is_empty()));
        t.check("small transfers still work", ns.write(0, &pattern(8000, 1)).is_ok());
    }

    // --- 6b. no volatile write cache: flush is a no-op that sends nothing ------------------------------------------------
    {
        let mut cfg = Cfg::simple();
        cfg.vwc = false;
        let (model, ctrl) = make(cfg, Faults::default());
        let shared = ctrl.expect("model comes up");
        let ns = namespaces(&shared).remove(0);
        t.check("no VWC: flush succeeds without a command", ns.flush().is_ok() && model.with(|s| s.io_cmds[OP_FLUSH] == 0));
        let _ = ns.write(0, &[1; 100]);
        shared.lock().shutdown();
        t.check("no VWC: no flush at shutdown, no violations", model.with(|s| s.io_cmds[OP_FLUSH] == 0 && s.violations.is_empty()));
    }

    // --- 7. bring-up failures ----------------------------------------------------------------------------------------
    {
        let f = Faults { never_ready: true, ..Faults::default() };
        let begin = crate::arch::cpu::rdtsc();
        let (_model, ctrl) = make(Cfg::simple(), f);
        let ms = (crate::arch::cpu::rdtsc() - begin) as u128 * 1000 / super::super::tsc_hz() as u128;
        t.check("controller that never becomes ready is refused after CAP.TO", ctrl.is_none() && ms >= 900 && ms < 6000);
        let f = Faults { cfs_on_first_enable: true, ..Faults::default() };
        let (_model, ctrl) = make(Cfg::simple(), f);
        t.check("fatal status at the first enable: second attempt succeeds", ctrl.is_some());
        let mut cfg = Cfg::simple();
        cfg.version = 0;
        let (_m, ctrl) = make(cfg, Faults::default());
        t.check("version 0 refused", ctrl.is_none());
        let f = Faults { all_ones: true, ..Faults::default() };
        let (_m, ctrl) = make(Cfg::simple(), f);
        t.check("all-ones device refused", ctrl.is_none());
    }

    // --- 8. host memory buffer ----------------------------------------------------------------------------------------
    {
        let mut cfg = Cfg::simple();
        cfg.hmpre = 2048; // 8 MiB
        cfg.hmmin = 512; // 2 MiB
        let (model, ctrl) = make(cfg.clone(), Faults::default());
        let shared = ctrl.expect("model comes up");
        let (on, pages) = model.with(|s| (s.hmb_on, s.hmb_pages));
        t.check("HMB enabled with the preferred size", on && pages == 2048);
        let ns = namespaces(&shared).remove(0);
        model.with(|s| s.faults.drop_completions = 1);
        t.check("I/O survives a reset with HMB", ns.write(0, &[5; 600]).is_ok());
        t.check("HMB enabled again after the reset", model.with(|s| s.hmb_on && s.hmb_pages == 2048));
        shared.lock().shutdown();
        t.check("HMB returned at shutdown, no violations", model.with(|s| !s.hmb_on && s.violations.is_empty()));
        drop(ns);
        // The controller needs the buffer: it comes up and works because the driver provides it.
        cfg.needs_hmb = true;
        let (_m, ctrl) = make(cfg.clone(), Faults::default());
        let shared = ctrl.expect("model comes up");
        let ns = namespaces(&shared).remove(0);
        roundtrip(&mut t, &ns, 0, 3000, 2, "HMB-requiring controller works");
        drop(ns);
        // ... and when the buffer is refused it fails cleanly instead of hanging.
        let f = Faults { hmb_refuse: true, ..Faults::default() };
        let (_m, ctrl) = make(cfg, f);
        let shared = ctrl.expect("model comes up");
        let ns = namespaces(&shared).remove(0);
        let r = ns.write(0, &[1; 100]);
        t.check("HMB-requiring controller without HMB: EIO, not a hang", r == Err(EIO) && !shared.lock().dead);
    }

    // --- 9. PRP lists spanning several pages (chained) --------------------------------------------------------------------
    {
        BOUNCE_KIB.store(4096, Ordering::Relaxed);
        let mut cfg = Cfg::simple();
        cfg.mdts = 10; // 4 MiB
        cfg.mdts_enforced = 10;
        cfg.nss[0].blocks = 8192; // 4 MiB (the kernel heap is small)
        let (model, ctrl) = make(cfg, Faults::default());
        BOUNCE_KIB.store(0, Ordering::Relaxed);
        let shared = ctrl.expect("model comes up");
        t.check("large bounce buffer: 4 MiB transfers", shared.lock().max_transfer == 4 << 20);
        let ns = namespaces(&shared).remove(0);
        roundtrip(&mut t, &ns, 0, 2_621_440, 1, "2.5 MiB aligned in one command (2 list pages)");
        roundtrip(&mut t, &ns, 3, 2_300_000, 2, "2.3 MB unaligned (chained list)");
        roundtrip(&mut t, &ns, 512 * 7, 2 * 1024 * 1024 + 4096 * 3, 3, "2 MiB + 3 pages (list exactly at the page boundary)");
        let viol = model.with(|s| s.violations.len());
        t.check("chained PRP lists accepted by the model", viol == 0 && model.with(|s| s.max_transfer) > 2 << 20);
    }

    // --- 10. the same namespace through two controllers --------------------------------------------------------------------
    {
        let mut cfg = Cfg::simple();
        cfg.nss[0].eui = 0x0102_0304_0506_0708;
        let (_m1, c1) = make(cfg.clone(), Faults::default());
        let (_m2, c2) = make(cfg, Faults::default());
        let (c1, c2) = (c1.expect("up"), c2.expect("up"));
        let mut seen = Vec::new();
        let a = probe_namespace(&c1, 1, &mut seen);
        let b = probe_namespace(&c2, 1, &mut seen);
        t.check("multipath duplicate namespace registered once", a.is_some() && b.is_none());
    }

    // --- no leaks ----------------------------------------------------------------------------------------------------------
    let frames_after = free_frames();
    t.check("no DMA frames leaked by any scenario", frames_after + 8 >= frames_before && frames_before + 8 >= frames_after);
    t.check("kernel heap back to where it was", crate::mm::heap::used() <= heap_before);
    let secs = (crate::arch::cpu::rdtsc() - start) as u128 / super::super::tsc_hz() as u128;
    if t.failed == 0 {
        println!("nvme: model self-test PASSED ({} checks, {} s)", t.checks, secs);
    } else {
        println!("nvme: model self-test FAILED ({} of {} checks failed)", t.failed, t.checks);
    }
}
