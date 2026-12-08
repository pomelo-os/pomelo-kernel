// SPDX-License-Identifier: GPL-2.0-only
//! Block device layer: the [`BlockDev`] trait, a bounded LRU sector cache ([`Cached`]) and a registry of at most
//! [`MAX_DEVS`] devices ([`Registry`]).
//!
//! # Power-fail considerations
//! * A `BlockDev::write` that returns `Ok` has reached the device's own volatile buffers at least; only `flush` returning
//!   `Ok` promises it is durable (eMMC cache flush, NOR: nothing is buffered).  A power cut while a sector write is in
//!   progress can leave that sector (SD/eMMC: the 512 B unit; NOR: the 4 KiB erase unit) torn: old, new, or garbage.
//!   Neither the cache nor the registry hides that; PFS (see `pfs`) is the layer that makes it safe: every record carries
//!   a CRC and nothing is overwritten in place.
//! * [`Cached`] is **write-through by default** (a `write` returns after the device accepted it).  In write-back mode dirty
//!   sectors stay in RAM until eviction or `flush`; a power cut loses them, and eviction order (LRU) is NOT the order the
//!   caller wrote in, so write-back must only be used for data where a lost tail is acceptable or behind explicit `flush`
//!   barriers.  PFS needs write order and runs write-through (or on NOR, uncached).
//! * Cache memory is bounded: `max_entries * sector_size` bytes, allocated up front lazily (never above that).
use alloc::boxed::Box;
use alloc::vec::Vec;

pub const MAX_DEVS: usize = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlkError {
    Io,
    Crc,
    Timeout,
    NoMedia,
    WriteProtected,
    OutOfRange,
    Unaligned,
    Unsupported,
    NoSpace,
    Corrupt,
    Busy,
    Full,
}

pub type BlkResult<T> = Result<T, BlkError>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlkKind {
    Nor,
    Sd,
    Emmc,
    Ram,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlkInfo {
    /// Unit of `read`/`write` in bytes (512 for SD/eMMC, the erase unit for NOR).
    pub sector_size: u32,
    pub sectors: u64,
    /// Erase unit in bytes; 0 = the device overwrites in place and needs no erase.
    pub erase_size: u32,
    pub write_protected: bool,
    pub kind: BlkKind,
}

pub trait BlockDev {
    fn info(&self) -> BlkInfo;
    /// `buf.len()` must be a multiple of `sector_size`.
    fn read(&mut self, sector: u64, buf: &mut [u8]) -> BlkResult<()>;
    /// `buf.len()` must be a multiple of `sector_size`.  `Err(WriteProtected)` when the device (or its WP switch) refuses.
    fn write(&mut self, sector: u64, buf: &[u8]) -> BlkResult<()>;
    /// Erase `count` sectors (NOR: sets them to 0xFF; SD/eMMC: discard/trim, contents afterwards unspecified).
    fn erase(&mut self, _sector: u64, _count: u64) -> BlkResult<()> {
        Err(BlkError::Unsupported)
    }
    /// Make everything written so far durable.
    fn flush(&mut self) -> BlkResult<()> {
        Ok(())
    }
    fn write_protected(&self) -> bool {
        self.info().write_protected
    }
    /// Erase-count statistics (NOR) if the device keeps them.
    fn wear(&self) -> Option<Wear> {
        None
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Wear {
    pub total_erases: u64,
    pub max_erases: u32,
    pub min_erases: u32,
    pub units: u32,
}

impl BlockDev for Box<dyn BlockDev> {
    fn info(&self) -> BlkInfo {
        (**self).info()
    }
    fn read(&mut self, s: u64, b: &mut [u8]) -> BlkResult<()> {
        (**self).read(s, b)
    }
    fn write(&mut self, s: u64, b: &[u8]) -> BlkResult<()> {
        (**self).write(s, b)
    }
    fn erase(&mut self, s: u64, c: u64) -> BlkResult<()> {
        (**self).erase(s, c)
    }
    fn flush(&mut self) -> BlkResult<()> {
        (**self).flush()
    }
    fn write_protected(&self) -> bool {
        (**self).write_protected()
    }
    fn wear(&self) -> Option<Wear> {
        (**self).wear()
    }
}

/// Check a request against the geometry; returns the sector count.
pub fn check_req(info: &BlkInfo, sector: u64, len: usize) -> BlkResult<u64> {
    let ss = info.sector_size as usize;
    if ss == 0 || len % ss != 0 {
        return Err(BlkError::Unaligned);
    }
    let n = (len / ss) as u64;
    match sector.checked_add(n) {
        Some(e) if e <= info.sectors => Ok(n),
        _ => Err(BlkError::OutOfRange),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Policy {
    WriteThrough,
    WriteBack,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CacheStats {
    pub hits: u32,
    pub misses: u32,
    pub evictions: u32,
    pub writebacks: u32,
    pub bypass: u32,
}

struct Ent {
    sector: u64,
    data: Vec<u8>,
    dirty: bool,
    stamp: u32,
}

/// LRU sector cache over any device.  At most `max_entries` sectors are resident (hard bound).
pub struct Cached<D: BlockDev> {
    dev: D,
    ents: Vec<Ent>,
    max: usize,
    tick: u32,
    pub policy: Policy,
    pub stats: CacheStats,
}

impl<D: BlockDev> Cached<D> {
    pub fn new(dev: D, max_entries: usize, policy: Policy) -> Self {
        Cached { dev, ents: Vec::new(), max: max_entries.clamp(1, 64), tick: 0, policy, stats: CacheStats::default() }
    }
    pub fn inner(&mut self) -> &mut D {
        &mut self.dev
    }
    pub fn into_inner(self) -> D {
        self.dev
    }
    pub fn resident(&self) -> usize {
        self.ents.len()
    }
    pub fn dirty(&self) -> usize {
        self.ents.iter().filter(|e| e.dirty).count()
    }
    /// Bytes the cache can hold at most.
    pub fn capacity_bytes(&self) -> usize {
        self.max * self.dev.info().sector_size as usize
    }
    fn touch(&mut self) -> u32 {
        self.tick = self.tick.wrapping_add(1);
        self.tick
    }
    fn find(&self, s: u64) -> Option<usize> {
        self.ents.iter().position(|e| e.sector == s)
    }
    /// Index of a slot for sector `s`, evicting the least recently used entry if the cache is full.
    fn slot_for(&mut self, s: u64, ss: usize) -> BlkResult<usize> {
        if self.ents.len() < self.max {
            let mut data = Vec::new();
            data.try_reserve_exact(ss).map_err(|_| BlkError::NoSpace)?;
            data.resize(ss, 0);
            self.ents.push(Ent { sector: s, data, dirty: false, stamp: 0 });
            return Ok(self.ents.len() - 1);
        }
        // least recently used = largest age (wrapping tick difference)
        let victim = (0..self.ents.len()).max_by_key(|&i| self.tick.wrapping_sub(self.ents[i].stamp)).unwrap_or(0);
        if self.ents[victim].dirty {
            let e = &self.ents[victim];
            self.dev.write(e.sector, &e.data)?;
            self.stats.writebacks += 1;
        }
        self.stats.evictions += 1;
        let e = &mut self.ents[victim];
        e.sector = s;
        e.dirty = false;
        Ok(victim)
    }
    fn drop_range(&mut self, lo: u64, hi: u64) {
        self.ents.retain(|e| e.sector < lo || e.sector >= hi);
    }
    fn write_back_range(&mut self, lo: u64, hi: u64) -> BlkResult<()> {
        for i in 0..self.ents.len() {
            if self.ents[i].dirty && self.ents[i].sector >= lo && self.ents[i].sector < hi {
                let (s, ref d) = (self.ents[i].sector, &self.ents[i].data);
                self.dev.write(s, d)?;
                self.ents[i].dirty = false;
                self.stats.writebacks += 1;
            }
        }
        Ok(())
    }
}

impl<D: BlockDev> BlockDev for Cached<D> {
    fn info(&self) -> BlkInfo {
        self.dev.info()
    }
    fn read(&mut self, sector: u64, buf: &mut [u8]) -> BlkResult<()> {
        let info = self.dev.info();
        let n = check_req(&info, sector, buf.len())?;
        let ss = info.sector_size as usize;
        if n as usize > self.max {
            // larger than the cache: do not thrash it; write back what overlaps and read straight from the device
            self.write_back_range(sector, sector + n)?;
            self.stats.bypass += 1;
            return self.dev.read(sector, buf);
        }
        for i in 0..n as usize {
            let s = sector + i as u64;
            let out = &mut buf[i * ss..(i + 1) * ss];
            if let Some(k) = self.find(s) {
                self.stats.hits += 1;
                let t = self.touch();
                self.ents[k].stamp = t;
                out.copy_from_slice(&self.ents[k].data);
                continue;
            }
            self.stats.misses += 1;
            self.dev.read(s, out)?;
            let k = self.slot_for(s, ss)?;
            let t = self.touch();
            let e = &mut self.ents[k];
            e.data.copy_from_slice(out);
            e.stamp = t;
        }
        Ok(())
    }
    fn write(&mut self, sector: u64, buf: &[u8]) -> BlkResult<()> {
        let info = self.dev.info();
        if info.write_protected {
            return Err(BlkError::WriteProtected);
        }
        let n = check_req(&info, sector, buf.len())?;
        let ss = info.sector_size as usize;
        if self.policy == Policy::WriteThrough || n as usize > self.max {
            // device first: if it fails the cache must not claim the new data
            self.dev.write(sector, buf)?;
            if n as usize > self.max {
                self.drop_range(sector, sector + n);
                self.stats.bypass += 1;
                return Ok(());
            }
            for i in 0..n as usize {
                let s = sector + i as u64;
                let k = match self.find(s) {
                    Some(k) => k,
                    None => match self.slot_for(s, ss) {
                        Ok(k) => k,
                        Err(_) => continue, // cache is only an accelerator
                    },
                };
                let t = self.touch();
                let e = &mut self.ents[k];
                e.data.copy_from_slice(&buf[i * ss..(i + 1) * ss]);
                e.dirty = false;
                e.stamp = t;
            }
            return Ok(());
        }
        for i in 0..n as usize {
            let s = sector + i as u64;
            let k = match self.find(s) {
                Some(k) => k,
                None => self.slot_for(s, ss)?,
            };
            let t = self.touch();
            let e = &mut self.ents[k];
            e.sector = s;
            e.data.copy_from_slice(&buf[i * ss..(i + 1) * ss]);
            e.dirty = true;
            e.stamp = t;
        }
        Ok(())
    }
    fn erase(&mut self, sector: u64, count: u64) -> BlkResult<()> {
        let info = self.dev.info();
        if info.write_protected {
            return Err(BlkError::WriteProtected);
        }
        let end = sector.checked_add(count).ok_or(BlkError::OutOfRange)?;
        // dirty data inside the range is dead; drop it, then erase
        self.drop_range(sector, end);
        self.dev.erase(sector, count)
    }
    fn flush(&mut self) -> BlkResult<()> {
        self.write_back_range(0, u64::MAX)?;
        self.dev.flush()
    }
    fn write_protected(&self) -> bool {
        self.dev.write_protected()
    }
    fn wear(&self) -> Option<Wear> {
        self.dev.wear()
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DevStats {
    pub reads: u32,
    pub writes: u32,
    pub errors: u32,
}

struct Slot {
    name: [u8; 8],
    nlen: u8,
    dev: Box<dyn BlockDev>,
    stats: DevStats,
}

/// Up to [`MAX_DEVS`] block devices by index.  The registry is policy-free: who may open a device is decided by the
/// kernel (root only, see `storage.rs`).
pub struct Registry {
    slots: [Option<Slot>; MAX_DEVS],
}

impl Default for Registry {
    fn default() -> Self {
        Self::new()
    }
}

impl Registry {
    pub const fn new() -> Self {
        Registry { slots: [None, None, None, None] }
    }
    pub fn register(&mut self, name: &str, dev: Box<dyn BlockDev>) -> BlkResult<usize> {
        if name.is_empty() || name.len() > 8 || self.find(name).is_some() {
            return Err(BlkError::Unsupported);
        }
        let i = self.slots.iter().position(|s| s.is_none()).ok_or(BlkError::Full)?;
        let mut n = [0u8; 8];
        n[..name.len()].copy_from_slice(name.as_bytes());
        self.slots[i] = Some(Slot { name: n, nlen: name.len() as u8, dev, stats: DevStats::default() });
        Ok(i)
    }
    pub fn unregister(&mut self, i: usize) -> Option<Box<dyn BlockDev>> {
        let mut d = self.slots.get_mut(i)?.take()?.dev;
        let _ = d.flush();
        Some(d)
    }
    pub fn find(&self, name: &str) -> Option<usize> {
        self.slots.iter().position(|s| s.as_ref().is_some_and(|s| &s.name[..s.nlen as usize] == name.as_bytes()))
    }
    pub fn name(&self, i: usize) -> Option<&str> {
        self.slots.get(i)?.as_ref().and_then(|s| core::str::from_utf8(&s.name[..s.nlen as usize]).ok())
    }
    pub fn count(&self) -> usize {
        self.slots.iter().filter(|s| s.is_some()).count()
    }
    pub fn info(&self, i: usize) -> Option<BlkInfo> {
        self.slots.get(i)?.as_ref().map(|s| s.dev.info())
    }
    pub fn stats(&self, i: usize) -> Option<DevStats> {
        self.slots.get(i)?.as_ref().map(|s| s.stats)
    }
    pub fn dev(&mut self, i: usize) -> Option<&mut dyn BlockDev> {
        match self.slots.get_mut(i)?.as_mut() {
            Some(s) => Some(&mut *s.dev),
            None => None,
        }
    }
    pub fn read(&mut self, i: usize, sector: u64, buf: &mut [u8]) -> BlkResult<()> {
        let s = self.slots.get_mut(i).and_then(|s| s.as_mut()).ok_or(BlkError::NoMedia)?;
        s.stats.reads += 1;
        let r = s.dev.read(sector, buf);
        if r.is_err() {
            s.stats.errors += 1;
        }
        r
    }
    pub fn write(&mut self, i: usize, sector: u64, buf: &[u8]) -> BlkResult<()> {
        let s = self.slots.get_mut(i).and_then(|s| s.as_mut()).ok_or(BlkError::NoMedia)?;
        s.stats.writes += 1;
        let r = s.dev.write(sector, buf);
        if r.is_err() {
            s.stats.errors += 1;
        }
        r
    }
    pub fn flush(&mut self, i: usize) -> BlkResult<()> {
        self.slots.get_mut(i).and_then(|s| s.as_mut()).ok_or(BlkError::NoMedia)?.dev.flush()
    }
}

/// A RAM disk (tests; also a handy `/dev/blkN` without hardware).  Overwrites in place, no erase.
pub struct RamDisk {
    data: Vec<u8>,
    ss: u32,
    wp: bool,
    pub reads: u32,
    pub writes: u32,
}

impl RamDisk {
    pub fn new(sectors: u32, ss: u32) -> Self {
        RamDisk { data: alloc::vec![0; (sectors * ss) as usize], ss, wp: false, reads: 0, writes: 0 }
    }
    pub fn set_wp(&mut self, wp: bool) {
        self.wp = wp;
    }
    pub fn bytes(&self) -> &[u8] {
        &self.data
    }
}

impl BlockDev for RamDisk {
    fn info(&self) -> BlkInfo {
        BlkInfo { sector_size: self.ss, sectors: (self.data.len() / self.ss as usize) as u64, erase_size: 0, write_protected: self.wp, kind: BlkKind::Ram }
    }
    fn read(&mut self, sector: u64, buf: &mut [u8]) -> BlkResult<()> {
        check_req(&self.info(), sector, buf.len())?;
        self.reads += 1;
        let o = sector as usize * self.ss as usize;
        buf.copy_from_slice(&self.data[o..o + buf.len()]);
        Ok(())
    }
    fn write(&mut self, sector: u64, buf: &[u8]) -> BlkResult<()> {
        if self.wp {
            return Err(BlkError::WriteProtected);
        }
        check_req(&self.info(), sector, buf.len())?;
        self.writes += 1;
        let o = sector as usize * self.ss as usize;
        self.data[o..o + buf.len()].copy_from_slice(buf);
        Ok(())
    }
}

/// A block device lent to two users (the registry for raw access and a file system mounted on it).  Single hart / callers
/// serialise (the kernel storage lock); `RefCell` turns a locking bug into a panic instead of a data race.
pub struct SharedBlk(alloc::rc::Rc<core::cell::RefCell<Box<dyn BlockDev>>>);
impl SharedBlk {
    pub fn new(d: Box<dyn BlockDev>) -> Self {
        SharedBlk(alloc::rc::Rc::new(core::cell::RefCell::new(d)))
    }
}
impl Clone for SharedBlk {
    fn clone(&self) -> Self {
        SharedBlk(self.0.clone())
    }
}
impl BlockDev for SharedBlk {
    fn info(&self) -> BlkInfo {
        self.0.borrow().info()
    }
    fn read(&mut self, s: u64, b: &mut [u8]) -> BlkResult<()> {
        self.0.borrow_mut().read(s, b)
    }
    fn write(&mut self, s: u64, b: &[u8]) -> BlkResult<()> {
        self.0.borrow_mut().write(s, b)
    }
    fn erase(&mut self, s: u64, c: u64) -> BlkResult<()> {
        self.0.borrow_mut().erase(s, c)
    }
    fn flush(&mut self) -> BlkResult<()> {
        self.0.borrow_mut().flush()
    }
    fn write_protected(&self) -> bool {
        self.0.borrow().write_protected()
    }
    fn wear(&self) -> Option<Wear> {
        self.0.borrow().wear()
    }
}
