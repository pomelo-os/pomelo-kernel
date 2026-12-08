// SPDX-License-Identifier: GPL-2.0-only
//! NOR flash in the kernel: a shareable flash handle, [`NorBlk`] (block device with erase-unit sectors and wear
//! counters), partitions from the ESP partition table (`nor-part`) and the OTA A/B service (`OtaService`).
//!
//! `NorBlk::write` of a whole erase unit is *not* power-fail safe by itself (erase, then program: a cut in between loses the
//! unit).  Use it for raw/maintenance access by root; use [`crate::pfs`], `nor-log` or the OTA writer for data that must survive.
use crate::blk::{BlkError, BlkInfo, BlkKind, BlkResult, BlockDev, Wear, check_req};
use alloc::rc::Rc;
use alloc::vec::Vec;
use core::cell::RefCell;
use nor_core::{Error, NorFlash, Region};
use nor_part::ota::{self, Boot, Layout, OtaWriter, SlotKind, Verifier};
use nor_part::table::{ParseOpts, PartError, Table};
use spi_nor::{Op, SpiBus};

/// A flash lent to several users (partitions, the file system, OTA).  Single hart / callers serialise: `RefCell` panics on
/// re-entrancy, which would be a kernel locking bug, not a user-reachable condition (every use is under the storage lock).
pub struct SharedNor<F: NorFlash>(Rc<RefCell<F>>);
impl<F: NorFlash> SharedNor<F> {
    pub fn new(f: F) -> Self {
        SharedNor(Rc::new(RefCell::new(f)))
    }
    pub fn with<R>(&self, g: impl FnOnce(&mut F) -> R) -> R {
        g(&mut self.0.borrow_mut())
    }
    pub fn strong_count(&self) -> usize {
        Rc::strong_count(&self.0)
    }
}
impl<F: NorFlash> Clone for SharedNor<F> {
    fn clone(&self) -> Self {
        SharedNor(self.0.clone())
    }
}
impl<F: NorFlash> NorFlash for SharedNor<F> {
    fn capacity(&self) -> u32 {
        self.0.borrow().capacity()
    }
    fn erase_size(&self) -> u32 {
        self.0.borrow().erase_size()
    }
    fn write_size(&self) -> u32 {
        self.0.borrow().write_size()
    }
    fn read(&mut self, a: u32, b: &mut [u8]) -> nor_core::Result<()> {
        self.0.borrow_mut().read(a, b)
    }
    fn program(&mut self, a: u32, d: &[u8]) -> nor_core::Result<()> {
        self.0.borrow_mut().program(a, d)
    }
    fn erase(&mut self, a: u32, l: u32) -> nor_core::Result<()> {
        self.0.borrow_mut().erase(a, l)
    }
}

/// `SpiBus` behind a box, so the kernel can hold "the board's SPI flash bus" without being generic over the chip.
pub struct DynSpi(pub alloc::boxed::Box<dyn SpiBus>);
impl SpiBus for DynSpi {
    fn exec(&mut self, op: Op<'_>) -> nor_core::Result<()> {
        self.0.exec(op)
    }
    fn delay_us(&mut self, us: u32) {
        self.0.delay_us(us)
    }
}

pub fn map_err(e: Error) -> BlkError {
    match e {
        Error::OutOfBounds | Error::InvalidArg => BlkError::OutOfRange,
        Error::Unaligned => BlkError::Unaligned,
        Error::WriteProtected => BlkError::WriteProtected,
        Error::Timeout | Error::Busy => BlkError::Timeout,
        Error::NoDevice | Error::PowerLoss => BlkError::NoMedia,
        Error::Unsupported => BlkError::Unsupported,
        Error::Corrupt | Error::Verify | Error::BadSfdp => BlkError::Corrupt,
        Error::NoSpace => BlkError::NoSpace,
        _ => BlkError::Io,
    }
}

/// NOR as a block device.  Sector = one erase unit.  Counts erases per unit since the object was created.
pub struct NorBlk<F: NorFlash> {
    f: F,
    es: u32,
    sectors: u64,
    wp: bool,
    ec: Vec<u32>,
    scratch: Vec<u8>,
    pub erases: u64,
    pub programs: u64,
}

impl<F: NorFlash> NorBlk<F> {
    pub fn new(f: F, write_protected: bool) -> BlkResult<Self> {
        let es = f.erase_size();
        if es == 0 || f.capacity() % es != 0 {
            return Err(BlkError::Unaligned);
        }
        let sectors = (f.capacity() / es) as u64;
        let mut scratch = Vec::new();
        scratch.try_reserve_exact(es as usize).map_err(|_| BlkError::NoSpace)?;
        scratch.resize(es as usize, 0);
        let mut ec = Vec::new();
        ec.try_reserve_exact(sectors as usize).map_err(|_| BlkError::NoSpace)?;
        ec.resize(sectors as usize, 0);
        Ok(NorBlk { f, es, sectors, wp: write_protected, ec, scratch, erases: 0, programs: 0 })
    }
    pub fn set_wp(&mut self, wp: bool) {
        self.wp = wp;
    }
    pub fn flash(&mut self) -> &mut F {
        &mut self.f
    }
    pub fn erase_count(&self, sector: u64) -> u32 {
        self.ec.get(sector as usize).copied().unwrap_or(0)
    }
}

impl<F: NorFlash> BlockDev for NorBlk<F> {
    fn info(&self) -> BlkInfo {
        BlkInfo { sector_size: self.es, sectors: self.sectors, erase_size: self.es, write_protected: self.wp, kind: BlkKind::Nor }
    }
    fn read(&mut self, sector: u64, buf: &mut [u8]) -> BlkResult<()> {
        check_req(&self.info(), sector, buf.len())?;
        self.f.read((sector * self.es as u64) as u32, buf).map_err(map_err)
    }
    fn write(&mut self, sector: u64, buf: &[u8]) -> BlkResult<()> {
        if self.wp {
            return Err(BlkError::WriteProtected);
        }
        let n = check_req(&self.info(), sector, buf.len())?;
        let es = self.es as usize;
        for i in 0..n as usize {
            let s = sector + i as u64;
            let addr = (s * self.es as u64) as u32;
            let new = &buf[i * es..(i + 1) * es];
            self.f.read(addr, &mut self.scratch).map_err(map_err)?;
            if self.scratch.iter().zip(new).all(|(&o, &n)| o & n == n) {
                // only 1 -> 0 transitions needed: program in place, no erase, no wear
                if self.scratch.as_slice() == new {
                    continue;
                }
            } else {
                self.f.erase(addr, self.es).map_err(map_err)?;
                self.ec[s as usize] = self.ec[s as usize].saturating_add(1);
                self.erases += 1;
            }
            self.f.program(addr, new).map_err(map_err)?;
            self.programs += 1;
        }
        Ok(())
    }
    fn erase(&mut self, sector: u64, count: u64) -> BlkResult<()> {
        if self.wp {
            return Err(BlkError::WriteProtected);
        }
        let end = sector.checked_add(count).ok_or(BlkError::OutOfRange)?;
        if end > self.sectors {
            return Err(BlkError::OutOfRange);
        }
        if count == 0 {
            return Ok(());
        }
        self.f.erase((sector * self.es as u64) as u32, (count * self.es as u64) as u32).map_err(map_err)?;
        for s in sector..end {
            self.ec[s as usize] = self.ec[s as usize].saturating_add(1);
        }
        self.erases += count;
        Ok(())
    }
    fn wear(&self) -> Option<Wear> {
        let max = self.ec.iter().copied().max().unwrap_or(0);
        let min = self.ec.iter().copied().min().unwrap_or(0);
        Some(Wear { total_erases: self.ec.iter().map(|&x| x as u64).sum(), max_erases: max, min_erases: min, units: self.ec.len() as u32 })
    }
}

/// Partition table + OTA layout of a flash.
pub struct NorSystem<F: NorFlash> {
    pub flash: SharedNor<F>,
    pub table: Table,
    pub layout: Option<Layout>,
}

impl<F: NorFlash> NorSystem<F> {
    /// Read and validate the table at 0x8000.  `rollback`: ESP app-rollback semantics for OTA.
    pub fn open(flash: F, rollback: bool) -> Result<Self, PartError> {
        let flash = SharedNor::new(flash);
        let table = flash.with(|f| {
            let t = Table::read(f, ParseOpts::default())?;
            t.validate(f.capacity())?;
            Ok::<_, PartError>(t)
        })?;
        let layout = Layout::from_table(&table, rollback).ok();
        Ok(NorSystem { flash, table, layout })
    }
    /// A raw bounds-checked window on a partition (offsets relative to it).  `write` is refused for read-only entries.
    pub fn region(&self, name: &str, write: bool) -> Result<Region<SharedNor<F>>, PartError> {
        let (i, _) = self.table.find_name(name).ok_or(PartError::NotFound)?;
        self.table.open(self.flash.clone(), i, write)
    }
    /// Partition `name` as a block device (sector = erase unit).  Application slots are exposed read-only unless `write`.
    pub fn block_dev(&self, name: &str, write: bool) -> Result<NorBlk<Region<SharedNor<F>>>, PartError> {
        let r = self.region(name, write)?;
        NorBlk::new(r, !write).map_err(|_| PartError::Io(Error::Unaligned))
    }
    pub fn ota(&self, running: SlotKind) -> Option<OtaService<F>> {
        self.layout.map(|layout| OtaService { flash: self.flash.clone(), layout, writer: None, running })
    }
}

/// Root-only OTA update service (the kernel checks the credential before calling).  One update at a time.
pub struct OtaService<F: NorFlash> {
    flash: SharedNor<F>,
    pub layout: Layout,
    writer: Option<OtaWriter>,
    pub running: SlotKind,
}

impl<F: NorFlash> OtaService<F> {
    /// Start writing an image of `len` bytes to the slot that is not running.
    pub fn begin(&mut self, len: u32) -> Result<u8, Error> {
        if self.writer.is_some() {
            return Err(Error::Busy);
        }
        let idx = self.layout.next_update_slot(self.running).ok_or(Error::NotFound)?;
        self.writer = Some(OtaWriter::begin(&self.layout, idx, len, Some(self.running))?);
        Ok(idx)
    }
    pub fn write(&mut self, data: &[u8]) -> Result<(), Error> {
        let w = self.writer.as_mut().ok_or(Error::InvalidArg)?;
        let mut f = self.flash.clone();
        w.write(&mut f, data)
    }
    pub fn written(&self) -> u32 {
        self.writer.as_ref().map_or(0, |w| w.written())
    }
    /// Complete the image, run the verifier and, if it accepts, make the slot the next boot target.
    pub fn finish(&mut self, verifier: &mut dyn Verifier) -> Result<u8, Error> {
        let w = self.writer.take().ok_or(Error::InvalidArg)?;
        let idx = w.finish()?;
        let mut f = self.flash.clone();
        let v = ota::verify_slot(&mut f, &self.layout, idx, verifier)?;
        ota::set_boot(&mut f, &self.layout, &v)?;
        Ok(idx)
    }
    pub fn abort(&mut self) {
        self.writer = None;
    }
    /// What the bootloader (or this kernel after a reset) would run.
    pub fn select_boot(&self, verifier: &mut dyn Verifier) -> Result<Boot, Error> {
        let mut f = self.flash.clone();
        ota::select_boot(&mut f, &self.layout, verifier)
    }
    pub fn mark_valid(&self, boot: &Boot) -> Result<(), Error> {
        let mut f = self.flash.clone();
        ota::mark_valid(&mut f, &self.layout, boot)
    }
}

/// Presents any [`BlockDev`] (SD, eMMC, RAM disk) as a [`NorFlash`] so that PFS can run on it: program = read-modify-write with
/// AND (bits only go 1 -> 0, like NOR, so PFS' torn-record logic applies unchanged), erase = write 0xFF over the erase unit.
/// `erase_size` is a multiple of the device sector (4096 by default).  Writes go to the device immediately, in ascending address
/// order, one device sector at a time, so a power cut tears at most one sector (SD cards do not promise even that: documented).
pub struct BlkNor<D: BlockDev> {
    d: D,
    ss: usize,
    es: u32,
    cap: u32,
    tmp: Vec<u8>,
}

impl<D: BlockDev> BlkNor<D> {
    pub fn new(d: D, erase_size: u32) -> BlkResult<Self> {
        let i = d.info();
        let ss = i.sector_size as usize;
        if ss == 0 || erase_size as usize % ss != 0 || erase_size == 0 {
            return Err(BlkError::Unaligned);
        }
        let bytes = (i.sectors * ss as u64).min(u32::MAX as u64) as u32;
        let cap = bytes - bytes % erase_size;
        let mut tmp = Vec::new();
        tmp.try_reserve_exact(ss).map_err(|_| BlkError::NoSpace)?;
        tmp.resize(ss, 0);
        Ok(BlkNor { d, ss, es: erase_size, cap, tmp })
    }
    pub fn into_inner(self) -> D {
        self.d
    }
    pub fn dev(&mut self) -> &mut D {
        &mut self.d
    }
    fn blk_err(e: BlkError) -> Error {
        match e {
            BlkError::WriteProtected => Error::WriteProtected,
            BlkError::Timeout => Error::Timeout,
            BlkError::NoMedia => Error::NoDevice,
            BlkError::OutOfRange => Error::OutOfBounds,
            BlkError::Unaligned => Error::Unaligned,
            BlkError::Corrupt | BlkError::Crc => Error::Corrupt,
            _ => Error::Bus,
        }
    }
}

impl<D: BlockDev> NorFlash for BlkNor<D> {
    fn capacity(&self) -> u32 {
        self.cap
    }
    fn erase_size(&self) -> u32 {
        self.es
    }
    fn read(&mut self, addr: u32, buf: &mut [u8]) -> nor_core::Result<()> {
        nor_core::check_range(addr, buf.len(), self.cap)?;
        let mut done = 0;
        while done < buf.len() {
            let a = addr as usize + done;
            let (s, o) = (a / self.ss, a % self.ss);
            let n = (self.ss - o).min(buf.len() - done);
            self.d.read(s as u64, &mut self.tmp).map_err(Self::blk_err)?;
            buf[done..done + n].copy_from_slice(&self.tmp[o..o + n]);
            done += n;
        }
        Ok(())
    }
    fn program(&mut self, addr: u32, data: &[u8]) -> nor_core::Result<()> {
        nor_core::check_range(addr, data.len(), self.cap)?;
        let mut done = 0;
        while done < data.len() {
            let a = addr as usize + done;
            let (s, o) = (a / self.ss, a % self.ss);
            let n = (self.ss - o).min(data.len() - done);
            self.d.read(s as u64, &mut self.tmp).map_err(Self::blk_err)?;
            for k in 0..n {
                self.tmp[o + k] &= data[done + k];
            }
            self.d.write(s as u64, &self.tmp).map_err(Self::blk_err)?;
            done += n;
        }
        Ok(())
    }
    fn erase(&mut self, addr: u32, len: u32) -> nor_core::Result<()> {
        if addr % self.es != 0 || len % self.es != 0 {
            return Err(Error::Unaligned);
        }
        nor_core::check_range(addr, len as usize, self.cap)?;
        self.tmp.fill(0xFF);
        let (s0, n) = (addr as usize / self.ss, len as usize / self.ss);
        for i in 0..n {
            self.d.write((s0 + i) as u64, &self.tmp).map_err(Self::blk_err)?;
        }
        Ok(())
    }
}

/// A `NorFlash` behind a box (the kernel mounts file systems on "some flash" without being generic over it).
pub struct DynNor(pub alloc::boxed::Box<dyn NorFlash>);
impl NorFlash for DynNor {
    fn capacity(&self) -> u32 {
        self.0.capacity()
    }
    fn erase_size(&self) -> u32 {
        self.0.erase_size()
    }
    fn write_size(&self) -> u32 {
        self.0.write_size()
    }
    fn read(&mut self, a: u32, b: &mut [u8]) -> nor_core::Result<()> {
        self.0.read(a, b)
    }
    fn program(&mut self, a: u32, d: &[u8]) -> nor_core::Result<()> {
        self.0.program(a, d)
    }
    fn erase(&mut self, a: u32, l: u32) -> nor_core::Result<()> {
        self.0.erase(a, l)
    }
}
