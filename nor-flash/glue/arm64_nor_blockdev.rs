// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Kernel glue for the aarch64 port: expose a NOR flash (anything implementing `nor_core::NorFlash`, e.g.
//! `spi_nor::SpiNor<MyBus>`) to the existing driver layer.  NOT wired into the kernel tree: copy it to
//! `pomelo/arm64/src/drivers/nor.rs`, add `pub mod nor;` to `drivers/mod.rs`, add `nor-core` (and `spi-nor`) as path
//! dependencies of the kernel crate and call [`register`] from the SPI controller probe.
//!
//! Two views, with different trust levels:
//!
//! * [`NorBlock`] - a READ-ONLY [`BlockDev`] (`mtdblockN`).  `writable()` is false, `write` returns EROFS.  It therefore
//!   gets no raw-write path in `fs/dev.rs` (that path additionally requires the name to start with `mmcblk`).  Mount
//!   a read-only filesystem (squashfs/romfs/pomelofs-ro) from it, or let `scan_mbr` look for partitions.
//! * [`NorMtd`] - raw erase/program/read for `/dev/mtdN`.  Every entry point calls [`require_rawio`] first, which maps
//!   the kernel's existing "root only" rule (`drivers::is_root()`, euid 0) - the Pomelo equivalent of Linux
//!   CAP_SYS_RAWIO.  The kernel has no capability bits today; when it grows them, change `require_rawio` only.
//!   Reading raw flash is gated too: the array can hold keys, Wi-Fi credentials and the NVS contents.
//!
//! Locking: the flash sits behind the kernel `Spinlock`, which masks IRQs.  A 4 KB read at 40 MHz is about 1 ms, an
//! erase wait up to hundreds of ms (`SpiNor` polls with `delay_us`).  Fine for bring-up; once the kernel has a
//! sleeping mutex, use it for `NorMtd` (erase/program) so interrupts are not masked for that long.

use crate::drivers::{is_root, BlockDev};
use crate::errno::{Errno, EINVAL, EIO, EPERM, EROFS};
use crate::sync::Spinlock;
use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use nor_core::{Error, NorFlash};

pub const SECTOR: u64 = 512;

/// Map flash errors to errno values.  Unknown/bus level errors are EIO.
pub fn errno_of(e: Error) -> Errno {
    match e {
        Error::OutOfBounds | Error::Unaligned | Error::InvalidArg => EINVAL,
        Error::WriteProtected => EROFS,
        _ => EIO,
    }
}

/// The kernel's rule for raw device access: root only.  See the module comment.
pub fn require_rawio() -> Result<(), Errno> {
    if is_root() { Ok(()) } else { Err(EPERM) }
}

type Dev = Box<dyn NorFlash + Send>;

pub struct NorBlock {
    dev: Arc<Spinlock<Dev>>,
    sectors: u64,
}

impl NorBlock {
    pub fn new(dev: Arc<Spinlock<Dev>>) -> NorBlock {
        let sectors = dev.lock().capacity() as u64 / SECTOR;
        NorBlock { dev, sectors }
    }
}

impl BlockDev for NorBlock {
    fn capacity_sectors(&self) -> u64 {
        self.sectors
    }

    fn read(&self, sector: u64, segs: &[(u64, usize)]) -> Result<(), Errno> {
        let mut pos = sector.checked_mul(SECTOR).ok_or(EINVAL)?;
        let mut dev = self.dev.lock();
        for &(pa, len) in segs {
            if len as u64 % SECTOR != 0 {
                return Err(EINVAL);
            }
            let end = pos.checked_add(len as u64).ok_or(EINVAL)?;
            if end > self.sectors * SECTOR {
                return Err(EINVAL);
            }
            // SAFETY: `pa` is a physical frame range handed out by the block layer for this request (the same
            // contract as the SD/eMMC drivers); the direct map makes it addressable.
            let dst = unsafe { core::slice::from_raw_parts_mut(crate::mm::paging::phys_to_virt(pa) as *mut u8, len) };
            dev.read(pos as u32, dst).map_err(errno_of)?;
            pos = end;
        }
        Ok(())
    }

    fn write(&self, _sector: u64, _segs: &[(u64, usize)]) -> Result<(), Errno> {
        Err(EROFS)
    }

    fn writable(&self) -> bool {
        false
    }

    fn raw_unaligned(&self) -> bool {
        false
    }
}

/// Geometry as reported to user space (`MEMGETINFO`-like).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MtdInfo {
    pub size: u32,
    pub erasesize: u32,
    pub writesize: u32,
}

/// Raw MTD access.  Obtain one with [`NorMtd::open`] from the `open()` of `/dev/mtdN`.
pub struct NorMtd {
    dev: Arc<Spinlock<Dev>>,
    write: bool,
}

impl NorMtd {
    /// `write = true` for O_WRONLY/O_RDWR opens.  Both need root.
    pub fn open(dev: &Arc<Spinlock<Dev>>, write: bool) -> Result<NorMtd, Errno> {
        require_rawio()?;
        Ok(NorMtd { dev: dev.clone(), write })
    }

    pub fn info(&self) -> MtdInfo {
        let d = self.dev.lock();
        MtdInfo { size: d.capacity(), erasesize: d.erase_size(), writesize: d.write_size() }
    }

    // The checks are repeated on every call (not only in `open`): a descriptor can outlive a setuid()/capability drop.
    pub fn read(&self, off: u32, buf: &mut [u8]) -> Result<(), Errno> {
        require_rawio()?;
        self.dev.lock().read(off, buf).map_err(errno_of)
    }

    pub fn write(&self, off: u32, data: &[u8]) -> Result<(), Errno> {
        require_rawio()?;
        if !self.write {
            return Err(EPERM);
        }
        self.dev.lock().program(off, data).map_err(errno_of)
    }

    /// `off` and `len` must be multiples of the erase size (EINVAL otherwise, from the driver).
    pub fn erase(&self, off: u32, len: u32) -> Result<(), Errno> {
        require_rawio()?;
        if !self.write {
            return Err(EPERM);
        }
        self.dev.lock().erase(off, len).map_err(errno_of)
    }
}

/// Register the read-only block view as `name` (e.g. "mtdblock0").  Keep the returned handle for the raw node.
pub fn register(name: &str, flash: impl NorFlash + Send + 'static) -> Arc<Spinlock<Dev>> {
    let dev: Arc<Spinlock<Dev>> = Arc::new(Spinlock::new(Box::new(flash)));
    crate::drivers::register_disk(String::from(name), Arc::new(NorBlock::new(dev.clone())));
    dev
}
