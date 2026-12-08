// SPDX-License-Identifier: GPL-2.0-only
//! PFS: a tiny log-structured file system for NOR flash (and, through an adapter, for any block device).
//!
//! # Design
//! * The area is `sectors` erase units.  Each starts with a 32-byte header `{magic "PFS1", seq, erase count, crc32, retire word}`.
//!   Behind it records are appended, 16-byte aligned: `{kind, len u16, file id u32, offset u32, crc32}` + payload.  The CRC covers
//!   the 12 header bytes before it and the payload.  A record is valid iff its CRC matches; a torn record ends the scan of its
//!   sector (the rest of that sector is dead until it is garbage collected).
//! * Records: CREATE (name, uid, gid, mode), DATA (bytes at a file offset), UNLINK, RENAME (atomic, replaces the target), TRUNC (to 0).
//!   The newest record wins; the *state of the file system after recovery is the state after some prefix of the operations*,
//!   plus possibly the one that was in flight.  A DATA record is at most `page` bytes, so `write` of more is a sequence of
//!   records (prefix-atomic, not all-or-nothing); `rename` over an existing name, `create`, `unlink`, `truncate` are single records.
//!   The all-or-nothing replace idiom is: write `name.tmp`, then `rename(name.tmp, name)`.
//! * Wear levelling: the next sector to open is the free one with the lowest erase count (dynamic), and garbage collection always
//!   takes the *oldest* active sector (static: cold data is moved too).  Retired sectors keep their header (and erase count) until
//!   they are reused; erase happens lazily when a sector is opened, so a sector is never erased twice without being written.
//! * GC copies only live data to the head, then sets the sector's retire word (a single 4-byte program that can be torn without
//!   harm: any 0 bit means retired).  Ids are never reused, so a tombstone may be dropped once the sector holding it is the oldest.
//! * Safety: mount refuses (`NotFound`) an area that holds neither a PFS header nor only blank headers, so a foreign partition is never
//!   adopted as free space.  `format` is a separate explicit call.
//!
//! # Limits (4 KiB sectors, defaults)
//! * names: 1..=31 bytes of 0x21..=0x7E except '/', flat namespace (no directories).  Files: `max_files` (default 64), each up to 4 GiB-1
//!   in theory; in practice bounded by free space and `max_extents` (12 bytes of RAM per extent; one extent per <= `page` bytes written,
//!   more after overwrites).  With `page = 512` and 16 MiB: about 29 000 extents = 350 KiB RAM for a full device.
//! * usable capacity = (good sectors - 3) * (sector - 32 - (16 + page)) = about 86 % of the device for 4 KiB / 512; below that GC always makes progress.
//! * mount reads every used sector once (O(used bytes)); lookup/read/write after that are RAM-indexed.
//!
//! # Not covered
//! A flash that loses data after the fact (read disturb, retention) is detected by CRC (read returns `Corrupt`), not repaired.
//! There is no ECC.  Deleted data stays on flash until its sector is reused (no secure delete).
use crate::crc::{crc32, update};
use alloc::vec::Vec;
use nor_core::{Error, NorFlash, Result};

pub const SEC_HDR: u32 = 32;
pub const REC_HDR: u32 = 16;
pub const NAME_MAX: usize = 31;
const MAGIC: u32 = 0x3153_4650;
const RETIRED: u32 = 0;
const K_CREATE: u8 = 1;
const K_DATA: u8 = 2;
const K_UNLINK: u8 = 3;
const K_RENAME: u8 = 4;
const K_TRUNC: u8 = 5;

fn align16(x: u32) -> u32 {
    (x + 15) & !15
}
fn rec_cost(len: u32) -> u32 {
    align16(REC_HDR + len)
}
fn meta_cost(nlen: usize) -> u32 {
    rec_cost(12 + nlen as u32)
}

#[derive(Clone, Copy, Debug)]
pub struct Config {
    /// Byte offset of the area in the flash (multiple of the erase size).
    pub base: u32,
    pub sectors: u32,
    pub max_files: u16,
    pub max_extents: u32,
    /// Largest DATA payload per record (16..=1024, multiple of 16).
    pub page: u16,
}

impl Config {
    pub fn new(base: u32, sectors: u32) -> Config {
        Config { base, sectors, max_files: 64, max_extents: 32768, page: 512 }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum St {
    /// Header all 0xFF (body verified blank before use).
    Free,
    /// Garbage, torn header, or retired: erase before use.
    Dirty,
    Active,
}

#[derive(Clone, Copy, Debug)]
struct Sec {
    st: St,
    seq: u32,
    ec: u32,
    bad: bool,
}

#[derive(Clone, Copy, Debug)]
struct Ext {
    off: u32,
    len: u32,
    /// Absolute flash address of the record header.
    rec: u32,
    /// Offset of this extent's bytes inside the record payload.
    delta: u32,
}
impl Ext {
    fn end(&self) -> u32 {
        self.off + self.len
    }
}

struct FileEnt {
    id: u32,
    name: [u8; NAME_MAX],
    nlen: u8,
    uid: u32,
    gid: u32,
    mode: u16,
    size: u32,
    /// Sector index of the record that carries the newest name/owner/mode.
    meta_sec: u32,
    has_meta: bool,
    exts: Vec<Ext>,
}

impl FileEnt {
    fn name(&self) -> &[u8] {
        &self.name[..self.nlen as usize]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileInfo {
    pub id: u32,
    pub size: u32,
    pub uid: u32,
    pub gid: u32,
    pub mode: u16,
    pub nlen: u8,
    pub name: [u8; NAME_MAX],
}
impl FileInfo {
    pub fn name(&self) -> &[u8] {
        &self.name[..self.nlen as usize]
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub files: u32,
    pub extents: u32,
    pub live_bytes: u64,
    /// Bytes that can still be written (new records) before `NoSpace`.
    pub free_bytes: u64,
    pub sectors: u32,
    pub free_sectors: u32,
    pub bad_sectors: u32,
    pub gc_runs: u32,
    pub gc_moved_bytes: u64,
    pub erases: u32,
    pub ec_min: u32,
    pub ec_max: u32,
    pub ec_total: u64,
    /// Records ignored at mount because their CRC failed.
    pub torn_records: u32,
    pub replayed: u32,
    pub read_only: bool,
}

pub struct Pfs<F: NorFlash> {
    f: F,
    cfg: Config,
    es: u32,
    secs: Vec<Sec>,
    head: Option<u32>,
    head_off: u32,
    files: Vec<FileEnt>,
    next_id: u32,
    next_seq: u32,
    n_ext: u32,
    live: u64,
    ro: bool,
    in_gc: bool,
    buf: Vec<u8>,
    rc_addr: u32,
    rc_ok: bool,
    rc: Vec<u8>,
    st: Stats,
}

fn all_ff(b: &[u8]) -> bool {
    b.iter().all(|&x| x == 0xFF)
}
fn le32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

impl<F: NorFlash> Pfs<F> {
    fn check_cfg(f: &F, cfg: &Config) -> Result<u32> {
        let es = f.erase_size();
        let page = cfg.page as u32;
        if es < 512 || es > 65536 || cfg.base % es != 0 || cfg.sectors < 6 || cfg.sectors > 1 << 20 {
            return Err(Error::InvalidArg);
        }
        if !(16..=1024).contains(&page) || page % 16 != 0 || es < SEC_HDR + 4 * (REC_HDR + page) || cfg.max_files == 0 || cfg.max_files > 1024 {
            return Err(Error::InvalidArg);
        }
        let end = (cfg.base as u64) + cfg.sectors as u64 * es as u64;
        if end > f.capacity() as u64 {
            return Err(Error::OutOfBounds);
        }
        Ok(es)
    }
    fn saddr(&self, i: u32) -> u32 {
        self.cfg.base + i * self.es
    }

    /// Erase every sector of the area that is not blank.  Destroys the contents; the caller decides when that is allowed.
    pub fn format(f: &mut F, cfg: Config) -> Result<()> {
        let es = Self::check_cfg(f, &cfg)?;
        let mut b = Vec::new();
        b.try_reserve_exact(256).map_err(|_| Error::NoSpace)?;
        b.resize(256, 0);
        for i in 0..cfg.sectors {
            let a = cfg.base + i * es;
            let mut blank = true;
            let mut o = 0;
            while o < es && blank {
                f.read(a + o, &mut b)?;
                blank = all_ff(&b);
                o += 256;
            }
            if !blank {
                f.erase(a, es)?;
            }
        }
        Ok(())
    }

    pub fn mount(mut f: F, cfg: Config) -> Result<Self> {
        let es = Self::check_cfg(&f, &cfg)?;
        let mut scratch = Vec::new();
        scratch.try_reserve_exact((REC_HDR + cfg.page as u32 + 16) as usize).map_err(|_| Error::NoSpace)?;
        scratch.resize((REC_HDR + cfg.page as u32 + 16) as usize, 0);
        let mut secs = Vec::new();
        secs.try_reserve_exact(cfg.sectors as usize).map_err(|_| Error::NoSpace)?;
        let mut seen_pfs = false;
        let mut all_blank = true;
        let mut max_ec = 0u32;
        let mut hdr = [0u8; SEC_HDR as usize];
        for i in 0..cfg.sectors {
            f.read(cfg.base + i * es, &mut hdr)?;
            let s = if all_ff(&hdr) {
                Sec { st: St::Free, seq: 0, ec: 0, bad: false }
            } else {
                all_blank = false;
                if le32(&hdr[0..]) == MAGIC && crc32(&hdr[..12]) == le32(&hdr[12..]) {
                    seen_pfs = true;
                    let ec = le32(&hdr[8..]);
                    max_ec = max_ec.max(ec);
                    let st = if le32(&hdr[16..]) == 0xFFFF_FFFF { St::Active } else { St::Dirty };
                    Sec { st, seq: le32(&hdr[4..]), ec, bad: false }
                } else {
                    // A header whose programming was cut: bytes can only have lost 1-bits, so every byte of the magic is a
                    // superset of the real one.  That proves it is ours (a foreign partition does not look like this).
                    let m = MAGIC.to_le_bytes();
                    if (0..4).all(|k| hdr[k] & m[k] == m[k]) {
                        seen_pfs = true;
                    }
                    Sec { st: St::Dirty, seq: 0, ec: u32::MAX, bad: false }
                }
            };
            secs.push(s);
        }
        if !seen_pfs && !all_blank {
            return Err(Error::NotFound);
        }
        for s in secs.iter_mut() {
            if s.ec == u32::MAX {
                s.ec = max_ec;
            }
        }
        let mut order: Vec<u32> = (0..cfg.sectors).filter(|&i| secs[i as usize].st == St::Active).collect();
        order.sort_by_key(|&i| (secs[i as usize].seq, i));
        let mut p = Pfs {
            f,
            cfg,
            es,
            secs,
            head: None,
            head_off: 0,
            files: Vec::new(),
            next_id: 1,
            next_seq: 1,
            n_ext: 0,
            live: 0,
            ro: false,
            in_gc: false,
            buf: scratch,
            rc_addr: 0,
            rc_ok: false,
            rc: Vec::new(),
            st: Stats::default(),
        };
        p.rc.try_reserve_exact(p.buf.len()).map_err(|_| Error::NoSpace)?;
        p.rc.resize(p.buf.len(), 0);
        let mut last_end = 0;
        for &i in &order {
            p.next_seq = p.next_seq.max(p.secs[i as usize].seq.wrapping_add(1));
            last_end = p.scan_sector(i)?;
        }
        // drop ghosts (data whose CREATE is gone) and recompute the accounting
        p.files.retain(|f| f.has_meta);
        p.recount();
        if let Some(&h) = order.last() {
            // append to the newest sector only if what follows its last valid record is blank
            if last_end + REC_HDR <= es && p.tail_blank(h, last_end)? {
                p.head = Some(h);
                p.head_off = last_end;
            }
        }
        Ok(p)
    }

    fn tail_blank(&mut self, i: u32, from: u32) -> Result<bool> {
        let a = self.saddr(i);
        let mut o = from;
        let n = self.buf.len();
        while o < self.es {
            let k = ((self.es - o) as usize).min(n);
            self.f.read(a + o, &mut self.buf[..k])?;
            if !all_ff(&self.buf[..k]) {
                return Ok(false);
            }
            o += k as u32;
        }
        Ok(true)
    }

    /// Replay one active sector; returns the offset after its last valid record.
    fn scan_sector(&mut self, i: u32) -> Result<u32> {
        let a = self.saddr(i);
        let mut off = SEC_HDR;
        let page = self.cfg.page as u32;
        loop {
            if off + REC_HDR > self.es {
                break;
            }
            let mut h = [0u8; REC_HDR as usize];
            self.f.read(a + off, &mut h)?;
            if all_ff(&h) {
                break;
            }
            let (kind, len, id, roff, crc) = (h[0], u16::from_le_bytes([h[2], h[3]]) as u32, le32(&h[4..]), le32(&h[8..]), le32(&h[12..]));
            let max = if kind == K_DATA { page } else { 12 + NAME_MAX as u32 };
            if !(K_CREATE..=K_TRUNC).contains(&kind) || h[1] != 0 || len > max || off + REC_HDR + len > self.es {
                self.st.torn_records += 1;
                break;
            }
            let l = len as usize;
            if l > 0 {
                self.f.read(a + off + REC_HDR, &mut self.buf[..l])?;
            }
            let c = !update(update(!0, &h[..12]), &self.buf[..l]);
            if c != crc {
                self.st.torn_records += 1;
                break;
            }
            let payload: Vec<u8> = self.buf[..l].to_vec();
            self.apply(kind, id, roff, &payload, a + off, i)?;
            self.st.replayed += 1;
            off += rec_cost(len);
        }
        Ok(off)
    }

    fn fidx(&self, id: u32) -> Option<usize> {
        self.files.iter().position(|f| f.id == id)
    }
    fn nidx(&self, name: &[u8]) -> Option<usize> {
        self.files.iter().position(|f| f.has_meta && f.name() == name)
    }
    fn ghost(&mut self, id: u32) -> Result<usize> {
        if let Some(i) = self.fidx(id) {
            return Ok(i);
        }
        if self.files.len() >= self.cfg.max_files as usize + 16 {
            return Err(Error::NoSpace);
        }
        self.files.try_reserve(1).map_err(|_| Error::NoSpace)?;
        self.files.push(FileEnt { id, name: [0; NAME_MAX], nlen: 0, uid: 0, gid: 0, mode: 0, size: 0, meta_sec: 0, has_meta: false, exts: Vec::new() });
        Ok(self.files.len() - 1)
    }
    fn drop_file(&mut self, i: usize) {
        let f = self.files.remove(i);
        self.n_ext -= f.exts.len() as u32;
        let mut c = if f.has_meta { meta_cost(f.nlen as usize) as u64 } else { 0 };
        c += f.exts.iter().map(|e| rec_cost(e.len) as u64).sum::<u64>();
        self.live -= c.min(self.live);
    }
    fn recount(&mut self) {
        self.n_ext = self.files.iter().map(|f| f.exts.len() as u32).sum();
        self.live = self.files.iter().map(|f| meta_cost(f.nlen as usize) as u64 + f.exts.iter().map(|e| rec_cost(e.len) as u64).sum::<u64>()).sum();
    }

    /// Apply one record (replay or live).  Never panics on arbitrary ids / offsets.
    fn apply(&mut self, kind: u8, id: u32, roff: u32, payload: &[u8], rec: u32, sec: u32) -> Result<()> {
        if id == 0 {
            return Ok(());
        }
        self.next_id = self.next_id.max(id.saturating_add(1));
        match kind {
            K_CREATE | K_RENAME => {
                let (uid, gid, mode, name) = if kind == K_CREATE {
                    if payload.len() < 12 {
                        return Ok(());
                    }
                    let nl = payload[10] as usize;
                    if nl == 0 || nl > NAME_MAX || 12 + nl != payload.len() {
                        return Ok(());
                    }
                    (le32(&payload[0..]), le32(&payload[4..]), u16::from_le_bytes([payload[8], payload[9]]), &payload[12..])
                } else {
                    if payload.is_empty() || payload[0] as usize != payload.len() - 1 || payload.len() - 1 > NAME_MAX || payload.len() == 1 {
                        return Ok(());
                    }
                    (0, 0, 0, &payload[1..])
                };
                if !valid_name(name) {
                    return Ok(());
                }
                self.ghost(id)?;
                if let Some(o) = self.nidx(name) {
                    if self.files[o].id != id {
                        self.drop_file(o); // the name is taken over: the old file is replaced
                    }
                }
                let i = self.fidx(id).ok_or(Error::Corrupt)?; // indices may have shifted
                let f = &mut self.files[i];
                if f.has_meta {
                    self.live -= (meta_cost(f.nlen as usize) as u64).min(self.live);
                }
                if kind == K_CREATE || !f.has_meta {
                    f.uid = uid;
                    f.gid = gid;
                    f.mode = mode;
                }
                f.name = [0; NAME_MAX];
                f.name[..name.len()].copy_from_slice(name);
                f.nlen = name.len() as u8;
                f.has_meta = true;
                f.meta_sec = sec;
                self.live += meta_cost(name.len()) as u64;
            }
            K_DATA => {
                let len = payload.len() as u32;
                if len == 0 || roff.checked_add(len).is_none() {
                    return Ok(());
                }
                let i = self.ghost(id)?;
                self.insert_ext(i, Ext { off: roff, len, rec, delta: 0 })?;
            }
            K_UNLINK => {
                if let Some(i) = self.fidx(id) {
                    self.drop_file(i);
                }
            }
            K_TRUNC => {
                let i = self.ghost(id)?;
                let f = &mut self.files[i];
                let c: u64 = f.exts.iter().map(|e| rec_cost(e.len) as u64).sum();
                self.n_ext -= f.exts.len() as u32;
                f.exts.clear();
                f.size = 0;
                self.live -= c.min(self.live);
            }
            _ => {}
        }
        Ok(())
    }

    /// Insert `e`, cutting whatever it overlaps.  Keeps `exts` sorted and non-overlapping; maintains `n_ext`, `live`, `size`.
    fn insert_ext(&mut self, fi: usize, e: Ext) -> Result<()> {
        let end = e.off + e.len; // callers checked for overflow
        if self.n_ext + 2 > self.cfg.max_extents {
            return Err(Error::NoSpace);
        }
        let f = &mut self.files[fi];
        let mut i = f.exts.partition_point(|x| x.end() <= e.off);
        f.exts.try_reserve(2).map_err(|_| Error::NoSpace)?;
        let mut d_live: i64 = rec_cost(e.len) as i64;
        let mut d_ext: i64 = 1;
        while i < f.exts.len() {
            let x = f.exts[i];
            if x.off >= end {
                break;
            }
            let left = e.off > x.off;
            let right = x.end() > end;
            if left && right {
                d_live -= rec_cost(x.len) as i64;
                let l = Ext { off: x.off, len: e.off - x.off, rec: x.rec, delta: x.delta };
                let r = Ext { off: end, len: x.end() - end, rec: x.rec, delta: x.delta + (end - x.off) };
                d_live += rec_cost(l.len) as i64 + rec_cost(r.len) as i64;
                f.exts[i] = l;
                f.exts.insert(i + 1, r);
                d_ext += 1;
                break;
            } else if left {
                d_live -= rec_cost(x.len) as i64;
                f.exts[i].len = e.off - x.off;
                d_live += rec_cost(f.exts[i].len) as i64;
                i += 1;
            } else if right {
                d_live -= rec_cost(x.len) as i64;
                let cut = end - x.off;
                f.exts[i] = Ext { off: end, len: x.len - cut, rec: x.rec, delta: x.delta + cut };
                d_live += rec_cost(f.exts[i].len) as i64;
                break;
            } else {
                d_live -= rec_cost(x.len) as i64;
                f.exts.remove(i);
                d_ext -= 1;
            }
        }
        // position of the new extent: after the left remainder (if any)
        let pos = f.exts.partition_point(|x| x.off < e.off);
        f.exts.insert(pos, e);
        f.size = f.size.max(end);
        self.n_ext = (self.n_ext as i64 + d_ext) as u32;
        self.live = (self.live as i64 + d_live).max(0) as u64;
        Ok(())
    }

    // ------------------------------------------------------------------ allocation, append, GC

    fn pool(&self) -> usize {
        self.secs.iter().filter(|s| s.st != St::Active && !s.bad).count()
    }
    fn good(&self) -> u32 {
        self.secs.iter().filter(|s| !s.bad).count() as u32
    }
    fn limit(&self) -> u64 {
        let per = (self.es - SEC_HDR - (REC_HDR + self.cfg.page as u32)) as u64;
        (self.good() as u64).saturating_sub(3) * per
    }

    fn open_head(&mut self) -> Result<()> {
        let need = if self.in_gc { 1 } else { 2 };
        let mut guard = 0;
        while self.pool() < need {
            if self.in_gc || guard > self.cfg.sectors {
                return Err(Error::NoSpace);
            }
            guard += 1;
            self.gc_one()?;
        }
        if self.next_seq == u32::MAX {
            return Err(Error::Overflow);
        }
        loop {
            let cand = (0..self.cfg.sectors).filter(|&i| self.secs[i as usize].st != St::Active && !self.secs[i as usize].bad).min_by_key(|&i| (self.secs[i as usize].ec, i));
            let Some(i) = cand else { return Err(Error::NoSpace) };
            match self.prepare_sector(i) {
                Ok(()) => {
                    self.head = Some(i);
                    self.head_off = SEC_HDR;
                    return Ok(());
                }
                Err(Error::PowerLoss) => return Err(Error::PowerLoss),
                Err(_) => {
                    self.secs[i as usize].bad = true;
                    if self.good() < 6 {
                        self.ro = true;
                        return Err(Error::NoSpace);
                    }
                }
            }
        }
    }

    /// Make sector `i` the new head: erase if needed, write the header.
    fn prepare_sector(&mut self, i: u32) -> Result<()> {
        let a = self.saddr(i);
        let mut need_erase = self.secs[i as usize].st == St::Dirty;
        if !need_erase {
            need_erase = !self.tail_blank(i, 0)?;
        }
        let mut ec = self.secs[i as usize].ec;
        if need_erase {
            self.f.erase(a, self.es)?;
            self.st.erases += 1;
            self.rc_ok = false;
            ec = ec.saturating_add(1);
        }
        let seq = self.next_seq;
        let mut h = [0xFFu8; SEC_HDR as usize];
        h[0..4].copy_from_slice(&MAGIC.to_le_bytes());
        h[4..8].copy_from_slice(&seq.to_le_bytes());
        h[8..12].copy_from_slice(&ec.to_le_bytes());
        let c = crc32(&h[..12]);
        h[12..16].copy_from_slice(&c.to_le_bytes());
        self.f.program(a, &h)?;
        let mut back = [0u8; SEC_HDR as usize];
        self.f.read(a, &mut back)?;
        if back != h {
            return Err(Error::Verify);
        }
        self.secs[i as usize] = Sec { st: St::Active, seq, ec, bad: false };
        self.next_seq += 1;
        Ok(())
    }

    /// Append a record to the head, opening a new head when it does not fit.  Returns (sector, record address).
    fn append(&mut self, kind: u8, id: u32, off: u32, payload: &[u8]) -> Result<(u32, u32)> {
        if self.ro {
            return Err(Error::WriteProtected);
        }
        let need = rec_cost(payload.len() as u32);
        loop {
            match self.head {
                Some(_) if self.head_off + need <= self.es => break,
                _ => {
                    self.head = None;
                    self.open_head()?;
                }
            }
        }
        let h = self.head.ok_or(Error::Corrupt)?;
        let addr = self.saddr(h) + self.head_off;
        let n = REC_HDR as usize + payload.len();
        self.buf[0] = kind;
        self.buf[1] = 0;
        self.buf[2..4].copy_from_slice(&(payload.len() as u16).to_le_bytes());
        self.buf[4..8].copy_from_slice(&id.to_le_bytes());
        self.buf[8..12].copy_from_slice(&off.to_le_bytes());
        self.buf[REC_HDR as usize..n].copy_from_slice(payload);
        let c = !update(update(!0, &self.buf[..12]), payload);
        self.buf[12..16].copy_from_slice(&c.to_le_bytes());
        // whatever happens below, the record may be partially on flash: this sector is closed for appends on any error
        let r = self.f.program(addr, &self.buf[..n]).and_then(|_| {
            let mut back = [0u8; 16];
            let mut o = 0;
            while o < n {
                let k = (n - o).min(16);
                self.f.read(addr + o as u32, &mut back[..k])?;
                if back[..k] != self.buf[o..o + k] {
                    return Err(Error::Verify);
                }
                o += k;
            }
            Ok(())
        });
        if let Err(e) = r {
            self.head = None;
            return Err(e);
        }
        self.head_off += need;
        Ok((h, addr))
    }

    fn sector_of(&self, addr: u32) -> u32 {
        (addr - self.cfg.base) / self.es
    }

    /// Read + verify the record at `addr`; the result is in `self.rc[..16+len]`.
    fn load_rec(&mut self, addr: u32) -> Result<usize> {
        if self.rc_ok && self.rc_addr == addr {
            let l = u16::from_le_bytes([self.rc[2], self.rc[3]]) as usize;
            return Ok(l);
        }
        self.rc_ok = false;
        self.f.read(addr, &mut self.rc[..REC_HDR as usize])?;
        let len = u16::from_le_bytes([self.rc[2], self.rc[3]]) as usize;
        if len > self.cfg.page as usize || self.rc[0] != K_DATA {
            return Err(Error::Corrupt);
        }
        if len > 0 {
            self.f.read(addr + REC_HDR, &mut self.rc[REC_HDR as usize..REC_HDR as usize + len])?;
        }
        let c = !update(update(!0, &self.rc[..12]), &self.rc[REC_HDR as usize..REC_HDR as usize + len]);
        if c != le32(&self.rc[12..16]) {
            return Err(Error::Corrupt);
        }
        self.rc_addr = addr;
        self.rc_ok = true;
        Ok(len)
    }

    fn create_payload(f: &FileEnt, out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(&f.uid.to_le_bytes());
        out.extend_from_slice(&f.gid.to_le_bytes());
        out.extend_from_slice(&f.mode.to_le_bytes());
        out.push(f.nlen);
        out.push(0);
        out.extend_from_slice(f.name());
    }

    /// Move the live content of the oldest active sector to the head and retire it.
    fn gc_one(&mut self) -> Result<()> {
        let victim = (0..self.cfg.sectors).filter(|&i| self.secs[i as usize].st == St::Active && Some(i) != self.head).min_by_key(|&i| (self.secs[i as usize].seq, i));
        let Some(v) = victim else { return Err(Error::NoSpace) };
        self.in_gc = true;
        let r = self.gc_move(v);
        self.in_gc = false;
        r?;
        // retire: a single word, a torn program still reads as "not active"
        let a = self.saddr(v) + 16;
        self.f.program(a, &RETIRED.to_le_bytes())?;
        self.secs[v as usize].st = St::Dirty;
        self.st.gc_runs += 1;
        Ok(())
    }

    fn gc_move(&mut self, v: u32) -> Result<()> {
        let mut tmp: Vec<u8> = Vec::new();
        for fi in 0..self.files.len() {
            if self.files[fi].meta_sec == v {
                Self::create_payload(&self.files[fi], &mut tmp);
                let id = self.files[fi].id;
                let (s, _) = self.append(K_CREATE, id, 0, &tmp)?;
                self.files[fi].meta_sec = s;
                self.st.gc_moved_bytes += tmp.len() as u64;
            }
            for ei in 0..self.files[fi].exts.len() {
                let e = self.files[fi].exts[ei];
                if self.sector_of(e.rec) != v {
                    continue;
                }
                if let Err(er) = self.load_rec(e.rec) {
                    if er == Error::Corrupt {
                        self.ro = true;
                    }
                    return Err(er);
                }
                tmp.clear();
                tmp.extend_from_slice(&self.rc[(REC_HDR + e.delta) as usize..(REC_HDR + e.delta + e.len) as usize]);
                let id = self.files[fi].id;
                let (_, addr) = self.append(K_DATA, id, e.off, &tmp)?;
                let x = &mut self.files[fi].exts[ei];
                x.rec = addr;
                x.delta = 0;
                self.st.gc_moved_bytes += e.len as u64;
            }
        }
        Ok(())
    }

    fn room_for(&self, bytes: u64) -> Result<()> {
        if self.live + bytes > self.limit() {
            return Err(Error::NoSpace);
        }
        Ok(())
    }

    // ------------------------------------------------------------------ public API

    pub fn read_only(&self) -> bool {
        self.ro
    }
    pub fn config(&self) -> Config {
        self.cfg
    }
    pub fn into_flash(self) -> F {
        self.f
    }
    pub fn flash(&mut self) -> &mut F {
        &mut self.f
    }

    pub fn lookup(&self, name: &[u8]) -> Option<FileInfo> {
        self.nidx(name).map(|i| self.info(i))
    }
    pub fn info_id(&self, id: u32) -> Option<FileInfo> {
        self.fidx(id).filter(|&i| self.files[i].has_meta).map(|i| self.info(i))
    }
    fn info(&self, i: usize) -> FileInfo {
        let f = &self.files[i];
        FileInfo { id: f.id, size: f.size, uid: f.uid, gid: f.gid, mode: f.mode, nlen: f.nlen, name: f.name }
    }
    pub fn file_count(&self) -> usize {
        self.files.len()
    }
    pub fn list(&self, mut g: impl FnMut(&FileInfo)) {
        for i in 0..self.files.len() {
            g(&self.info(i));
        }
    }

    /// Create an empty file.  `Err(InvalidArg)` bad name, `Err(Busy)` name exists.
    pub fn create(&mut self, name: &[u8], uid: u32, gid: u32, mode: u16) -> Result<u32> {
        if !valid_name(name) {
            return Err(Error::InvalidArg);
        }
        if self.nidx(name).is_some() {
            return Err(Error::Busy);
        }
        if self.files.len() >= self.cfg.max_files as usize {
            return Err(Error::NoSpace);
        }
        self.room_for(meta_cost(name.len()) as u64)?;
        if self.next_id == u32::MAX {
            return Err(Error::Overflow);
        }
        let id = self.next_id;
        let mut p: Vec<u8> = Vec::new();
        p.extend_from_slice(&uid.to_le_bytes());
        p.extend_from_slice(&gid.to_le_bytes());
        p.extend_from_slice(&mode.to_le_bytes());
        p.push(name.len() as u8);
        p.push(0);
        p.extend_from_slice(name);
        let (s, addr) = self.append(K_CREATE, id, 0, &p)?;
        self.apply(K_CREATE, id, 0, &p, addr, s)?;
        Ok(id)
    }

    /// Write at `off` (<= size: no holes).  Returns the bytes written; fewer than `data.len()` only when space ran out
    /// after a partial write (the written prefix is durable and visible).
    pub fn write(&mut self, id: u32, off: u32, data: &[u8]) -> Result<usize> {
        let fi = self.fidx(id).filter(|&i| self.files[i].has_meta).ok_or(Error::NotFound)?;
        if off > self.files[fi].size {
            return Err(Error::InvalidArg);
        }
        let mut done = 0usize;
        let page = self.cfg.page as usize;
        while done < data.len() {
            let n = (data.len() - done).min(page);
            let o = match off.checked_add((done + n) as u32) {
                Some(_) => off + done as u32,
                None => break,
            };
            if let Err(e) = self.room_for(rec_cost(n as u32) as u64).and_then(|_| if self.n_ext + 2 > self.cfg.max_extents { Err(Error::NoSpace) } else { Ok(()) }) {
                return if done > 0 { Ok(done) } else { Err(e) };
            }
            match self.append(K_DATA, id, o, &data[done..done + n]) {
                Ok((_, addr)) => {
                    let fi = self.fidx(id).ok_or(Error::Corrupt)?;
                    self.insert_ext(fi, Ext { off: o, len: n as u32, rec: addr, delta: 0 })?;
                    done += n;
                }
                Err(e) => return if done > 0 { Ok(done) } else { Err(e) },
            }
        }
        Ok(done)
    }

    pub fn read(&mut self, id: u32, off: u32, buf: &mut [u8]) -> Result<usize> {
        let fi = self.fidx(id).filter(|&i| self.files[i].has_meta).ok_or(Error::NotFound)?;
        let size = self.files[fi].size;
        if off >= size {
            return Ok(0);
        }
        let want = buf.len().min((size - off) as usize);
        let mut done = 0;
        while done < want {
            let pos = off + done as u32;
            let fi = self.fidx(id).ok_or(Error::Corrupt)?;
            let exts = &self.files[fi].exts;
            let k = exts.partition_point(|x| x.end() <= pos);
            let n;
            match exts.get(k) {
                Some(&x) if x.off <= pos => {
                    let into = pos - x.off;
                    n = ((x.len - into) as usize).min(want - done);
                    self.load_rec(x.rec)?;
                    let s = (REC_HDR + x.delta + into) as usize;
                    buf[done..done + n].copy_from_slice(&self.rc[s..s + n]);
                }
                other => {
                    // hole (only reachable through a forged log): reads as zeros up to the next extent
                    let upto = other.map_or(size, |x| x.off).min(size);
                    n = ((upto - pos) as usize).min(want - done).max(1);
                    buf[done..done + n].fill(0);
                }
            }
            done += n;
        }
        Ok(done)
    }

    pub fn truncate(&mut self, id: u32) -> Result<()> {
        let fi = self.fidx(id).filter(|&i| self.files[i].has_meta).ok_or(Error::NotFound)?;
        if self.files[fi].size == 0 {
            return Ok(());
        }
        self.room_for(rec_cost(0) as u64)?;
        let (s, addr) = self.append(K_TRUNC, id, 0, &[])?;
        self.apply(K_TRUNC, id, 0, &[], addr, s)
    }

    pub fn unlink(&mut self, name: &[u8]) -> Result<()> {
        let i = self.nidx(name).ok_or(Error::NotFound)?;
        let id = self.files[i].id;
        let (s, addr) = self.append(K_UNLINK, id, 0, &[])?;
        self.apply(K_UNLINK, id, 0, &[], addr, s)
    }

    /// Atomically rename `old` to `new`, replacing an existing `new`.
    pub fn rename(&mut self, old: &[u8], new: &[u8]) -> Result<()> {
        if !valid_name(new) {
            return Err(Error::InvalidArg);
        }
        let i = self.nidx(old).ok_or(Error::NotFound)?;
        if old == new {
            return Ok(());
        }
        let id = self.files[i].id;
        let mut p: Vec<u8> = Vec::new();
        p.push(new.len() as u8);
        p.extend_from_slice(new);
        let grow = meta_cost(new.len()) as u64;
        self.room_for(grow)?;
        let (s, addr) = self.append(K_RENAME, id, 0, &p)?;
        self.apply(K_RENAME, id, 0, &p, addr, s)
    }

    pub fn stats(&self) -> Stats {
        let mut s = self.st;
        s.files = self.files.len() as u32;
        s.extents = self.n_ext;
        s.live_bytes = self.live;
        s.free_bytes = self.limit().saturating_sub(self.live);
        s.sectors = self.cfg.sectors;
        s.free_sectors = self.pool() as u32;
        s.bad_sectors = self.secs.iter().filter(|x| x.bad).count() as u32;
        s.ec_min = self.secs.iter().map(|x| x.ec).min().unwrap_or(0);
        s.ec_max = self.secs.iter().map(|x| x.ec).max().unwrap_or(0);
        s.ec_total = self.secs.iter().map(|x| x.ec as u64).sum();
        s.read_only = self.ro;
        s
    }

    /// Re-derive the accounting from the in-RAM index and verify every live extent against the flash (diagnostics, tests).
    /// Returns (extents checked, extents whose record failed its CRC).
    pub fn audit(&mut self) -> Result<(u32, u32)> {
        let (n0, l0) = (self.n_ext, self.live);
        self.recount();
        if (n0, l0) != (self.n_ext, self.live) {
            return Err(Error::Corrupt);
        }
        let (mut n, mut bad) = (0, 0);
        for fi in 0..self.files.len() {
            let mut prev_end = 0u32;
            for ei in 0..self.files[fi].exts.len() {
                let e = self.files[fi].exts[ei];
                if e.off < prev_end || e.len == 0 {
                    return Err(Error::Corrupt);
                }
                prev_end = e.end();
                n += 1;
                match self.load_rec(e.rec) {
                    Ok(l) if (e.delta + e.len) as usize <= l => {}
                    Ok(_) | Err(Error::Corrupt) => bad += 1,
                    Err(er) => return Err(er),
                }
            }
        }
        Ok((n, bad))
    }
}

pub fn valid_name(n: &[u8]) -> bool {
    !n.is_empty() && n.len() <= NAME_MAX && n.iter().all(|&b| (0x21..0x7F).contains(&b) && b != b'/')
}
