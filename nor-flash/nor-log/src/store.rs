// SPDX-License-Identifier: GPL-2.0-only
use nor_core::crc::Crc32;
use nor_core::{Error, NorFlash, Result};

pub const MAX_SECTORS: usize = 64;
pub const MAX_KEY: usize = 64;
pub const MAX_BATCH: usize = 8;
const HDR: u32 = 16;
const MAGIC: u32 = 0x3147_4C4E; // "NLG1"
const KIND_PUT: u8 = 0xA5;
const KIND_DEL: u8 = 0x5A;
const MIN_REC: u32 = 16;

#[derive(Clone, Copy, Debug)]
pub struct Config {
    /// Byte offset of the area (multiple of the erase size).
    pub base: u32,
    /// Number of erase sectors, 3..=64.
    pub sectors: u32,
    /// Longest key, 1..=64.
    pub max_key: u8,
    /// Longest value.  `sector payload >= 4 * max record` is required.
    pub max_value: u16,
}

/// Position of a [`Store::live_next`] iteration.
#[derive(Clone, Copy, Debug, Default)]
pub struct LiveCursor {
    started: bool,
    seq: u32,
    skip: u32,
}

#[derive(Clone, Copy, Debug)]
pub enum Op<'a> {
    Put(&'a [u8], &'a [u8]),
    Delete(&'a [u8]),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SecKind {
    Used,
    Blank,
    /// Header not valid (invalidated, torn, or garbage): must be erased before reuse.
    Dirty,
}

#[derive(Clone, Copy, Debug)]
struct SecInfo {
    kind: SecKind,
    seq: u32,
    ec: u32,
    ec_known: bool,
}

const SEC0: SecInfo = SecInfo { kind: SecKind::Dirty, seq: 0, ec: 0, ec_known: false };

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counters {
    pub gc_runs: u32,
    pub sectors_allocated: u32,
    pub sector_erases: u32,
    pub records_written: u32,
    pub records_copied: u32,
    pub remounts: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stats {
    pub sectors: u32,
    pub used_sectors: u32,
    pub free_sectors: u32,
    pub active: Option<u32>,
    pub write_off: u32,
    pub next_seq: u32,
    /// Bytes a caller can still append before GC has to reclaim space (reserve sector excluded).
    pub free_bytes: u32,
    pub max_erase_count: u32,
    pub min_erase_count: u32,
}

/// Result of [`Store::audit`]: recomputed from flash, compared with the in-RAM bookkeeping.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Audit {
    pub live_keys: u32,
    pub live_bytes: u32,
    pub record_bytes: u32,
    pub stats: Stats,
}

#[derive(Clone, Copy, Debug)]
struct Geo {
    base: u32,
    ssz: u32,
    max_key: u32,
    max_value: u32,
}

#[derive(Clone, Copy, Debug, Default)]
struct Meta {
    off: u32,
    total: u32,
    kind: u8,
    rem: u8,
    klen: u8,
    vlen: u16,
}

impl Meta {
    fn put(&self) -> bool {
        self.kind == KIND_PUT
    }
}

#[derive(Clone, Copy, Debug)]
struct Loc {
    sector: u32,
    meta: Meta,
}

enum Parsed {
    /// Blank (or no room for a record): clean end of the log.
    End,
    Bad,
    Rec(Meta),
}

fn rec_len(klen: usize, vlen: usize) -> u32 {
    ((8 + klen + vlen + 3) & !3) as u32 + 4
}

fn saddr(g: &Geo, sector: u32, off: u32) -> u32 {
    g.base + sector * g.ssz + off
}

fn parse<F: NorFlash>(f: &mut F, g: &Geo, sector: u32, off: u32, mut out: Option<&mut [u8]>) -> Result<Parsed> {
    if off.checked_add(MIN_REC).is_none_or(|e| e > g.ssz) {
        return Ok(Parsed::End);
    }
    let mut h = [0u8; 8];
    f.read(saddr(g, sector, off), &mut h)?;
    if h[0] == 0xFF {
        return Ok(Parsed::End);
    }
    let (kind, rem, klen, vlen) = (h[0], h[1], h[2], u16::from_le_bytes([h[4], h[5]]));
    if (kind != KIND_PUT && kind != KIND_DEL)
        || rem as usize >= MAX_BATCH
        || klen == 0
        || klen as u32 > g.max_key
        || vlen as u32 > g.max_value
        || (kind == KIND_DEL && vlen != 0)
        || h[3] != 0
        || h[6] != 0
        || h[7] != 0
    {
        return Ok(Parsed::Bad);
    }
    let total = rec_len(klen as usize, vlen as usize);
    if off + total > g.ssz {
        return Ok(Parsed::Bad);
    }
    let mut crc = Crc32::new();
    crc.feed(&h);
    let mut key = [0u8; MAX_KEY];
    f.read(saddr(g, sector, off + 8), &mut key[..klen as usize])?;
    crc.feed(&key[..klen as usize]);
    let mut done = 0usize;
    let vstart = off + 8 + klen as u32;
    let mut chunk = [0u8; 32];
    while done < vlen as usize {
        let n = (vlen as usize - done).min(32);
        f.read(saddr(g, sector, vstart + done as u32), &mut chunk[..n])?;
        crc.feed(&chunk[..n]);
        if let Some(o) = out.as_deref_mut() {
            if let Some(d) = o.get_mut(done..done + n) {
                d.copy_from_slice(&chunk[..n]);
            }
        }
        done += n;
    }
    let mut c = [0u8; 4];
    f.read(saddr(g, sector, off + total - 4), &mut c)?;
    if u32::from_le_bytes(c) != crc.finish() {
        return Ok(Parsed::Bad);
    }
    Ok(Parsed::Rec(Meta { off, total, kind, rem, klen, vlen }))
}

/// Iterates the committed records of one sector in log order.
struct Cursor {
    sector: u32,
    pos: u32,
    buf: [Meta; MAX_BATCH],
    np: usize,
    nb: usize,
    emit: usize,
    done: bool,
    clean: bool,
    key: [u8; MAX_KEY],
}

impl Cursor {
    fn new(sector: u32) -> Cursor {
        Cursor { sector, pos: HDR, buf: [Meta::default(); MAX_BATCH], np: 0, nb: 0, emit: 0, done: false, clean: false, key: [0; MAX_KEY] }
    }
    /// Next committed record; its key is in `self.key[..klen]`.
    fn next<F: NorFlash>(&mut self, f: &mut F, g: &Geo) -> Result<Option<Meta>> {
        loop {
            if self.emit < self.nb {
                let m = self.buf[self.emit];
                self.emit += 1;
                f.read(saddr(g, self.sector, m.off + 8), &mut self.key[..m.klen as usize])?;
                return Ok(Some(m));
            }
            if self.done {
                return Ok(None);
            }
            self.nb = 0;
            self.emit = 0;
            match parse(f, g, self.sector, self.pos, None)? {
                Parsed::End => {
                    self.done = true;
                    self.clean = true;
                }
                Parsed::Bad => {
                    self.done = true;
                    self.clean = false;
                }
                Parsed::Rec(m) => {
                    self.pos = m.off + m.total;
                    if self.np > 0 && m.rem + 1 != self.buf[self.np - 1].rem {
                        self.np = 0; // broken chain: the unfinished batch never committed
                    }
                    self.buf[self.np] = m;
                    self.np += 1;
                    if m.rem == 0 {
                        self.nb = self.np;
                        self.np = 0;
                    }
                }
            }
        }
    }
}

enum Src<'a> {
    Slice(&'a [u8]),
    Flash { sector: u32, off: u32 },
}

pub struct Store<F: NorFlash> {
    flash: F,
    g: Geo,
    n: usize,
    secs: [SecInfo; MAX_SECTORS],
    active: Option<u32>,
    wo: u32,
    next_seq: u32,
    poisoned: bool,
    pub counters: Counters,
}

impl<F: NorFlash> Store<F> {
    /// Check the geometry and read the sector headers and the tail of the newest sector.  Writes nothing.
    pub fn mount(flash: F, cfg: Config) -> Result<Self> {
        let ssz = flash.erase_size();
        if cfg.sectors < 3 || cfg.sectors as usize > MAX_SECTORS || cfg.max_key == 0 || cfg.max_key as usize > MAX_KEY || cfg.max_value == 0 {
            return Err(Error::InvalidArg);
        }
        if ssz < 128 || ssz % 4 != 0 || cfg.base % ssz != 0 {
            return Err(Error::Unaligned);
        }
        let end = (cfg.sectors as u64) * ssz as u64 + cfg.base as u64;
        if end > flash.capacity() as u64 {
            return Err(Error::OutOfBounds);
        }
        let max_rec = rec_len(cfg.max_key as usize, cfg.max_value as usize);
        if (ssz - HDR) < 4 * max_rec {
            return Err(Error::InvalidArg);
        }
        let mut s = Store {
            flash,
            g: Geo { base: cfg.base, ssz, max_key: cfg.max_key as u32, max_value: cfg.max_value as u32 },
            n: cfg.sectors as usize,
            secs: [SEC0; MAX_SECTORS],
            active: None,
            wo: 0,
            next_seq: 1,
            poisoned: false,
            counters: Counters::default(),
        };
        s.load()?;
        Ok(s)
    }

    pub fn into_flash(self) -> F {
        self.flash
    }
    pub fn flash(&mut self) -> &mut F {
        &mut self.flash
    }
    fn payload(&self) -> u32 {
        self.g.ssz - HDR
    }
    /// Largest key/value record this store accepts.
    pub fn max_value(&self) -> usize {
        self.g.max_value as usize
    }

    // ---- bookkeeping derived from flash -------------------------------------------------------------------------

    fn read_hdr(&mut self, i: usize) -> Result<SecInfo> {
        let mut h = [0u8; 16];
        self.flash.read(saddr(&self.g, i as u32, 0), &mut h)?;
        let magic = u32::from_le_bytes([h[0], h[1], h[2], h[3]]);
        let seq = u32::from_le_bytes([h[4], h[5], h[6], h[7]]);
        let ec = u32::from_le_bytes([h[8], h[9], h[10], h[11]]);
        let crc = u32::from_le_bytes([h[12], h[13], h[14], h[15]]);
        if h.iter().all(|&b| b == 0xFF) {
            return Ok(SecInfo { kind: SecKind::Blank, seq: 0, ec: 0, ec_known: false });
        }
        let mut c = Crc32::new();
        c.feed(&h[..12]);
        if magic == MAGIC && crc == c.finish() && seq != 0 && seq != u32::MAX {
            return Ok(SecInfo { kind: SecKind::Used, seq, ec, ec_known: true });
        }
        if magic == 0 && ec != u32::MAX {
            // invalidated by GC: magic zeroed, the erase count stays readable
            return Ok(SecInfo { kind: SecKind::Dirty, seq: 0, ec, ec_known: true });
        }
        Ok(SecInfo { kind: SecKind::Dirty, seq: 0, ec: 0, ec_known: false })
    }

    /// Everything the RAM state holds, recomputed from flash.
    fn derive(&mut self) -> Result<([SecInfo; MAX_SECTORS], Option<u32>, u32, u32)> {
        let mut secs = [SEC0; MAX_SECTORS];
        let mut max_seq = 0u32;
        let mut active = None;
        for i in 0..self.n {
            secs[i] = self.read_hdr(i)?;
            if secs[i].kind == SecKind::Used {
                if secs[i].seq == max_seq && max_seq != 0 {
                    return Err(Error::Corrupt);
                }
                if secs[i].seq > max_seq {
                    max_seq = secs[i].seq;
                    active = Some(i as u32);
                }
            }
        }
        for i in 0..self.n {
            if secs[i].kind == SecKind::Used && secs[i].seq == max_seq && active != Some(i as u32) {
                return Err(Error::Corrupt);
            }
        }
        let mut wo = 0;
        if let Some(a) = active {
            let mut c = Cursor::new(a);
            while c.next(&mut self.flash, &self.g)?.is_some() {}
            let tail = c.pos;
            wo = if c.clean && c.np == 0 && self.tail_blank(a, tail)? { tail } else { self.g.ssz };
        }
        let next_seq = max_seq.checked_add(1).ok_or(Error::Overflow)?;
        Ok((secs, active, wo, next_seq))
    }

    fn tail_blank(&mut self, sector: u32, from: u32) -> Result<bool> {
        let mut b = [0u8; 64];
        let mut o = from;
        while o < self.g.ssz {
            let n = ((self.g.ssz - o) as usize).min(64);
            self.flash.read(saddr(&self.g, sector, o), &mut b[..n])?;
            if b[..n].iter().any(|&x| x != 0xFF) {
                return Ok(false);
            }
            o += n as u32;
        }
        Ok(true)
    }

    fn load(&mut self) -> Result<()> {
        let (secs, active, wo, next_seq) = self.derive()?;
        self.secs = secs;
        self.active = active;
        self.wo = wo;
        self.next_seq = next_seq;
        self.poisoned = false;
        self.counters.remounts += 1;
        Ok(())
    }

    fn ready(&mut self) -> Result<()> {
        if self.poisoned {
            self.load()?;
        }
        Ok(())
    }

    fn n_free(&self) -> u32 {
        self.secs[..self.n].iter().filter(|s| s.kind != SecKind::Used).count() as u32
    }

    fn compute_stats(&self) -> Stats {
        let free = self.n_free();
        let (mut mn, mut mx) = (u32::MAX, 0);
        for s in self.secs[..self.n].iter().filter(|s| s.kind == SecKind::Used) {
            mn = mn.min(s.ec);
            mx = mx.max(s.ec);
        }
        let in_active = match self.active {
            Some(_) if self.wo < self.g.ssz => self.g.ssz - self.wo,
            _ => 0,
        };
        Stats {
            sectors: self.n as u32,
            used_sectors: self.n as u32 - free,
            free_sectors: free,
            active: self.active,
            write_off: self.wo,
            next_seq: self.next_seq,
            free_bytes: in_active + free.saturating_sub(1) * self.payload(),
            max_erase_count: mx,
            min_erase_count: if mn == u32::MAX { 0 } else { mn },
        }
    }

    pub fn stats(&self) -> Stats {
        self.compute_stats()
    }

    /// Recompute the bookkeeping from flash and compare it with the incremental state; also totals the live data.
    /// `Err(Corrupt)` on any mismatch.  O(area) reads.
    pub fn audit(&mut self) -> Result<Audit> {
        self.ready()?;
        let (secs, active, wo, next_seq) = self.derive()?;
        for i in 0..self.n {
            let (a, b) = (secs[i], self.secs[i]);
            if (a.kind == SecKind::Used) != (b.kind == SecKind::Used) || (a.kind == SecKind::Used && (a.seq != b.seq || a.ec != b.ec)) {
                return Err(Error::Corrupt);
            }
        }
        if active != self.active || next_seq != self.next_seq || (active.is_some() && wo != self.wo && self.wo != self.g.ssz) {
            return Err(Error::Corrupt);
        }
        let (mut live_keys, mut live_bytes, mut record_bytes) = (0u32, 0u32, 0u32);
        for i in 0..self.n {
            if self.secs[i].kind != SecKind::Used {
                continue;
            }
            let mut c = Cursor::new(i as u32);
            while let Some(m) = c.next(&mut self.flash, &self.g)? {
                record_bytes += m.total;
                if m.put() {
                    let mut k = [0u8; MAX_KEY];
                    let kl = m.klen as usize;
                    k[..kl].copy_from_slice(&c.key[..kl]);
                    if let Some(l) = self.find_latest(&k[..kl])? {
                        if l.sector == i as u32 && l.meta.off == m.off {
                            live_keys += 1;
                            live_bytes += m.total;
                        }
                    }
                }
            }
        }
        Ok(Audit { live_keys, live_bytes, record_bytes, stats: self.compute_stats() })
    }

    // ---- lookups -----------------------------------------------------------------------------------------------

    /// Sector with the highest seq strictly below `bound` (`u32::MAX` = no bound).
    fn next_below(&self, bound: u32) -> Option<u32> {
        let mut best: Option<(u32, u32)> = None;
        for i in 0..self.n {
            let s = &self.secs[i];
            if s.kind == SecKind::Used && s.seq < bound && best.is_none_or(|(_, q)| s.seq > q) {
                best = Some((i as u32, s.seq));
            }
        }
        best.map(|b| b.0)
    }
    fn oldest(&self) -> Option<u32> {
        let mut best: Option<(u32, u32)> = None;
        for i in 0..self.n {
            let s = &self.secs[i];
            if s.kind == SecKind::Used && best.is_none_or(|(_, q)| s.seq < q) {
                best = Some((i as u32, s.seq));
            }
        }
        best.map(|b| b.0)
    }

    /// Newest committed record for `key`, found by scanning sectors from the newest.
    fn find_latest(&mut self, key: &[u8]) -> Result<Option<Loc>> {
        let mut bound = u32::MAX;
        while let Some(sec) = self.next_below(bound) {
            bound = self.secs[sec as usize].seq;
            let mut c = Cursor::new(sec);
            let mut last: Option<Meta> = None;
            while let Some(m) = c.next(&mut self.flash, &self.g)? {
                if m.klen as usize == key.len() && c.key[..key.len()] == *key {
                    last = Some(m);
                }
            }
            if let Some(m) = last {
                return Ok(Some(Loc { sector: sec, meta: m }));
            }
        }
        Ok(None)
    }

    fn check_key(&self, key: &[u8]) -> Result<()> {
        if key.is_empty() || key.len() as u32 > self.g.max_key {
            return Err(Error::InvalidArg);
        }
        Ok(())
    }

    /// Length of the value of `key`.
    pub fn value_len(&mut self, key: &[u8]) -> Result<Option<usize>> {
        self.check_key(key)?;
        self.ready()?;
        Ok(match self.find_latest(key)? {
            Some(l) if l.meta.put() => Some(l.meta.vlen as usize),
            _ => None,
        })
    }

    /// Copy the value of `key` into `buf`; `Ok(None)` if absent.  `buf` must hold the value (`InvalidArg` otherwise;
    /// see [`Store::value_len`]).  The record's CRC is verified again while reading.
    pub fn get(&mut self, key: &[u8], buf: &mut [u8]) -> Result<Option<usize>> {
        self.check_key(key)?;
        self.ready()?;
        let Some(l) = self.find_latest(key)? else { return Ok(None) };
        if !l.meta.put() {
            return Ok(None);
        }
        let n = l.meta.vlen as usize;
        if buf.len() < n {
            return Err(Error::InvalidArg);
        }
        match parse(&mut self.flash, &self.g, l.sector, l.meta.off, Some(&mut buf[..n]))? {
            Parsed::Rec(m) if m.off == l.meta.off => Ok(Some(n)),
            _ => Err(Error::Corrupt),
        }
    }

    fn next_above(&self, bound: u32) -> Option<u32> {
        let mut best: Option<(u32, u32)> = None;
        for i in 0..self.n {
            let s = &self.secs[i];
            if s.kind == SecKind::Used && s.seq > bound && best.is_none_or(|(_, q)| s.seq < q) {
                best = Some((i as u32, s.seq));
            }
        }
        best.map(|b| b.0)
    }

    /// Resumable iteration over the live records, oldest sector first.  Between calls the caller may read from the
    /// store (`get`, `value_len`) but must not write; after a write start a new `LiveCursor`.
    /// Returns `(key length, value length)`; the key is copied into `key`.
    pub fn live_next(&mut self, c: &mut LiveCursor, key: &mut [u8; MAX_KEY]) -> Result<Option<(usize, usize)>> {
        self.ready()?;
        loop {
            let sec = if !c.started {
                c.started = true;
                c.skip = 0;
                match self.next_above(0) {
                    Some(s) => {
                        c.seq = self.secs[s as usize].seq;
                        s
                    }
                    None => return Ok(None),
                }
            } else {
                match (0..self.n).find(|&i| self.secs[i].kind == SecKind::Used && self.secs[i].seq == c.seq) {
                    Some(i) => i as u32,
                    None => match self.next_above(c.seq) {
                        // the sector vanished (GC between calls): continue with the next one
                        Some(s) => {
                            c.seq = self.secs[s as usize].seq;
                            c.skip = 0;
                            s
                        }
                        None => return Ok(None),
                    },
                }
            };
            let mut cur = Cursor::new(sec);
            for _ in 0..c.skip {
                if cur.next(&mut self.flash, &self.g)?.is_none() {
                    break;
                }
            }
            while let Some(m) = cur.next(&mut self.flash, &self.g)? {
                c.skip += 1;
                if !m.put() {
                    continue;
                }
                let kl = m.klen as usize;
                key[..kl].copy_from_slice(&cur.key[..kl]);
                let kcopy = *key;
                if let Some(l) = self.find_latest(&kcopy[..kl])? {
                    if l.sector == sec && l.meta.off == m.off {
                        return Ok(Some((kl, m.vlen as usize)));
                    }
                }
                // find_latest reused nothing of `cur`; keep going
            }
            match self.next_above(c.seq) {
                Some(s) => {
                    c.seq = self.secs[s as usize].seq;
                    c.skip = 0;
                }
                None => return Ok(None),
            }
        }
    }

    /// Visit every live key (oldest sector first).  `f` must not call back into the store.  Returns the count.
    pub fn for_each_live(&mut self, mut f: impl FnMut(&[u8], usize)) -> Result<u32> {
        let mut c = LiveCursor::default();
        let mut key = [0u8; MAX_KEY];
        let mut n = 0;
        while let Some((kl, vl)) = self.live_next(&mut c, &mut key)? {
            f(&key[..kl], vl);
            n += 1;
        }
        Ok(n)
    }

    // ---- writing -----------------------------------------------------------------------------------------------

    fn prog(&mut self, sector: u32, off: u32, data: &[u8]) -> Result<()> {
        let a = saddr(&self.g, sector, off);
        self.flash.program(a, data)?;
        let mut b = [0u8; 64];
        let mut o = 0;
        while o < data.len() {
            let n = (data.len() - o).min(64);
            self.flash.read(a + o as u32, &mut b[..n])?;
            if b[..n] != data[o..o + n] {
                return Err(Error::Verify);
            }
            o += n;
        }
        Ok(())
    }

    fn sector_blank(&mut self, sector: u32) -> Result<bool> {
        self.tail_blank(sector, 0)
    }

    /// Take the free sector with the lowest erase count, make it blank and give it a header.  It becomes active.
    fn alloc_sector(&mut self) -> Result<u32> {
        let min_ec = self.secs[..self.n].iter().filter(|s| s.kind == SecKind::Used).map(|s| s.ec).min().unwrap_or(0);
        let mut tried = 0u64;
        loop {
            let mut best: Option<(usize, u32)> = None;
            for i in 0..self.n {
                let s = &self.secs[i];
                if s.kind == SecKind::Used || tried & (1 << i) != 0 {
                    continue;
                }
                let rank = if s.ec_known { s.ec } else { min_ec };
                if best.is_none_or(|(_, r)| rank < r) {
                    best = Some((i, rank));
                }
            }
            let Some((i, mut ec)) = best else { return Err(Error::NoSpace) };
            tried |= 1 << i;
            let sector = i as u32;
            let mut need_erase = self.secs[i].kind == SecKind::Dirty;
            if !need_erase && !self.sector_blank(sector)? {
                need_erase = true;
            }
            if need_erase {
                match self.flash.erase(saddr(&self.g, sector, 0), self.g.ssz) {
                    Ok(()) => {}
                    Err(Error::PowerLoss) => return Err(Error::PowerLoss),
                    Err(_) => continue,
                }
                self.counters.sector_erases += 1;
                ec = ec.wrapping_add(1);
                if !self.sector_blank(sector)? {
                    continue;
                }
            }
            let seq = self.next_seq;
            let mut h = [0u8; 16];
            h[0..4].copy_from_slice(&MAGIC.to_le_bytes());
            h[4..8].copy_from_slice(&seq.to_le_bytes());
            h[8..12].copy_from_slice(&ec.to_le_bytes());
            let mut c = Crc32::new();
            c.feed(&h[..12]);
            h[12..16].copy_from_slice(&c.finish().to_le_bytes());
            match self.prog(sector, 0, &h) {
                Ok(()) => {}
                Err(Error::PowerLoss) => return Err(Error::PowerLoss),
                Err(_) => {
                    self.secs[i] = SecInfo { kind: SecKind::Dirty, seq: 0, ec, ec_known: true };
                    continue;
                }
            }
            self.next_seq = seq.checked_add(1).ok_or(Error::Overflow)?;
            self.secs[i] = SecInfo { kind: SecKind::Used, seq, ec, ec_known: true };
            self.active = Some(sector);
            self.wo = HDR;
            self.counters.sectors_allocated += 1;
            return Ok(sector);
        }
    }

    /// Append one record to the active sector (room must have been ensured).
    fn write_rec(&mut self, kind: u8, rem: u8, key: &[u8], vlen: usize, src: Src<'_>) -> Result<()> {
        let sector = self.active.ok_or(Error::Corrupt)?;
        let total = rec_len(key.len(), vlen);
        let off = self.wo;
        if off + total > self.g.ssz {
            return Err(Error::Corrupt);
        }
        let mut head = [0u8; 8 + MAX_KEY];
        head[0] = kind;
        head[1] = rem;
        head[2] = key.len() as u8;
        head[4..6].copy_from_slice(&(vlen as u16).to_le_bytes());
        head[8..8 + key.len()].copy_from_slice(key);
        let hl = 8 + key.len();
        let mut crc = Crc32::new();
        crc.feed(&head[..hl]);
        self.prog(sector, off, &head[..hl])?;
        match src {
            Src::Slice(v) => {
                crc.feed(v);
                if !v.is_empty() {
                    self.prog(sector, off + hl as u32, v)?;
                }
            }
            Src::Flash { sector: s, off: o } => {
                let mut done = 0usize;
                let mut chunk = [0u8; 32];
                while done < vlen {
                    let n = (vlen - done).min(32);
                    self.flash.read(saddr(&self.g, s, o + done as u32), &mut chunk[..n])?;
                    crc.feed(&chunk[..n]);
                    self.prog(sector, off + hl as u32 + done as u32, &chunk[..n])?;
                    done += n;
                }
            }
        }
        self.prog(sector, off + total - 4, &crc.finish().to_le_bytes())?;
        self.wo = off + total;
        Ok(())
    }

    /// Make `need` bytes available in the active sector, allocating or garbage collecting as required.
    fn ensure_room(&mut self, need: u32) -> Result<()> {
        for _ in 0..(2 * self.n + 4) {
            let free = self.n_free();
            let fits = self.active.is_some() && self.wo + need <= self.g.ssz;
            if free >= 1 && fits {
                return Ok(());
            }
            if free >= 2 {
                self.alloc_sector()?;
                continue;
            }
            self.gc_one()?;
        }
        Err(Error::NoSpace)
    }

    /// Room for a GC copy: may take the reserve sector.
    fn gc_room(&mut self, need: u32) -> Result<()> {
        if self.active.is_some() && self.wo + need <= self.g.ssz {
            return Ok(());
        }
        if self.n_free() == 0 {
            return Err(Error::Corrupt);
        }
        self.alloc_sector()?;
        Ok(())
    }

    /// Reclaim the oldest sector: copy its live records forward, then invalidate it.
    fn gc_one(&mut self) -> Result<()> {
        let victim = self.oldest().ok_or(Error::NoSpace)?;
        self.counters.gc_runs += 1;
        if self.active == Some(victim) || self.active.is_none() {
            if self.n_free() == 0 {
                return Err(Error::NoSpace);
            }
            self.alloc_sector()?;
        }
        let mut c = Cursor::new(victim);
        while let Some(m) = c.next(&mut self.flash, &self.g)? {
            if !m.put() {
                continue; // the victim is the oldest sector: nothing older for a tombstone to hide
            }
            let mut k = [0u8; MAX_KEY];
            let kl = m.klen as usize;
            k[..kl].copy_from_slice(&c.key[..kl]);
            let live = matches!(self.find_latest(&k[..kl])?, Some(l) if l.sector == victim && l.meta.off == m.off);
            if !live {
                continue;
            }
            self.gc_room(m.total)?;
            self.write_rec(KIND_PUT, 0, &k[..kl], m.vlen as usize, Src::Flash { sector: victim, off: m.off + 8 + kl as u32 })?;
            self.counters.records_copied += 1;
        }
        // invalidate: zero the magic (erase count stays readable); the erase happens lazily at reuse
        self.prog(victim, 0, &[0u8; 4])?;
        let ec = self.secs[victim as usize].ec;
        self.secs[victim as usize] = SecInfo { kind: SecKind::Dirty, seq: 0, ec, ec_known: true };
        Ok(())
    }

    fn append(&mut self, ops: &[Op<'_>]) -> Result<()> {
        let n = ops.len();
        if n == 0 || n > MAX_BATCH {
            return Err(Error::InvalidArg);
        }
        let mut total = 0u32;
        for op in ops {
            let (k, v) = match op {
                Op::Put(k, v) => (*k, v.len()),
                Op::Delete(k) => (*k, 0),
            };
            self.check_key(k)?;
            if v as u32 > self.g.max_value {
                return Err(Error::InvalidArg);
            }
            total += rec_len(k.len(), v);
        }
        if n > 1 && total > self.payload() / 2 {
            return Err(Error::InvalidArg);
        }
        self.ready()?;
        let r = self.fix_reserve().and_then(|_| self.append_inner(ops, total));
        if r.is_err() {
            self.poisoned = true;
        }
        r
    }

    /// Free sectors only drop to zero inside a GC (the copy target took the reserve).  Finding zero at the start of an
    /// operation therefore means a power cut interrupted a GC: the newest sector holds nothing but copies of records
    /// that still exist in the (not yet invalidated) victim, and may have a torn tail that makes it unusable.  Drop it
    /// (zero its magic, no free space needed) so that the GC can be redone.
    fn fix_reserve(&mut self) -> Result<()> {
        if self.n_free() != 0 {
            return Ok(());
        }
        let a = self.active.ok_or(Error::NoSpace)?;
        self.prog(a, 0, &[0u8; 4])?;
        self.load()
    }

    fn append_inner(&mut self, ops: &[Op<'_>], total: u32) -> Result<()> {
        self.ensure_room(total)?;
        let n = ops.len();
        for (i, op) in ops.iter().enumerate() {
            let rem = (n - 1 - i) as u8;
            match op {
                Op::Put(k, v) => self.write_rec(KIND_PUT, rem, k, v.len(), Src::Slice(v))?,
                Op::Delete(k) => self.write_rec(KIND_DEL, rem, k, 0, Src::Slice(&[]))?,
            }
            self.counters.records_written += 1;
        }
        Ok(())
    }

    /// Store `value` under `key` (atomic: after a power cut either the old or the new value is seen).
    pub fn put(&mut self, key: &[u8], value: &[u8]) -> Result<()> {
        self.append(&[Op::Put(key, value)])
    }

    /// Remove `key` (no-op, and no write, if it does not exist).
    pub fn delete(&mut self, key: &[u8]) -> Result<()> {
        self.check_key(key)?;
        self.ready()?;
        match self.find_latest(key)? {
            Some(l) if l.meta.put() => self.append(&[Op::Delete(key)]),
            _ => Ok(()),
        }
    }

    /// Apply 1..=8 operations all-or-nothing (total encoded size at most half a sector).
    pub fn batch(&mut self, ops: &[Op<'_>]) -> Result<()> {
        self.append(ops)
    }
}
