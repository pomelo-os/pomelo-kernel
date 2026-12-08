// SPDX-License-Identifier: GPL-2.0-only
//! eMMC user area as a block device over `emmc_proto::Host` (which already has `write_data`).  The protocol crate does the
//! bring-up, partition switching and bounds checks; this adapter adds retries and the `BlockDev` shape.  Tested against
//! `emmc_proto::mock` only.
use crate::blk::{BlkError, BlkInfo, BlkKind, BlkResult, BlockDev, check_req};
use emmc_proto::cmd::EraseKind;
use emmc_proto::init::Partition;
use emmc_proto::{Card, Error, Host, InitConfig, InitError, SECTOR, io};

pub const ATTEMPTS: u32 = 3;

pub fn map_err(e: Error) -> BlkError {
    match e {
        Error::Timeout => BlkError::Timeout,
        Error::Io => BlkError::Io,
        Error::Unsupported => BlkError::Unsupported,
        Error::NoCard => BlkError::NoMedia,
        Error::Invalid => BlkError::Corrupt,
        Error::OutOfRange => BlkError::OutOfRange,
    }
}

pub struct EmmcBlk<H: Host> {
    h: H,
    pub card: Card,
    pub retries: u32,
    pub failed: u32,
    wp: bool,
}

impl<H: Host> EmmcBlk<H> {
    pub fn init(mut h: H, cfg: &InitConfig) -> Result<Self, InitError> {
        let card = emmc_proto::init(&mut h, cfg)?;
        Ok(EmmcBlk { h, card, retries: 0, failed: 0, wp: false })
    }
    pub fn host(&mut self) -> &mut H {
        &mut self.h
    }
    pub fn set_wp(&mut self, wp: bool) {
        self.wp = wp;
    }
    fn attempt<T>(&mut self, mut f: impl FnMut(&mut H, &mut Card) -> Result<T, Error>) -> BlkResult<T> {
        let mut n = 0;
        loop {
            match f(&mut self.h, &mut self.card) {
                Ok(v) => return Ok(v),
                Err(e) => {
                    n += 1;
                    if n >= ATTEMPTS || !matches!(e, Error::Timeout | Error::Io) {
                        self.failed += 1;
                        return Err(map_err(e));
                    }
                    self.retries += 1;
                    self.h.delay_us(100);
                }
            }
        }
    }
}

impl<H: Host> BlockDev for EmmcBlk<H> {
    fn info(&self) -> BlkInfo {
        BlkInfo { sector_size: SECTOR as u32, sectors: self.card.user_sectors, erase_size: 0, write_protected: self.wp, kind: BlkKind::Emmc }
    }
    fn read(&mut self, sector: u64, buf: &mut [u8]) -> BlkResult<()> {
        check_req(&self.info(), sector, buf.len())?;
        self.attempt(|h, c| io::read(h, c, Partition::User, sector, buf))
    }
    fn write(&mut self, sector: u64, buf: &[u8]) -> BlkResult<()> {
        if self.wp {
            return Err(BlkError::WriteProtected);
        }
        check_req(&self.info(), sector, buf.len())?;
        self.attempt(|h, c| io::write(h, c, Partition::User, sector, buf))
    }
    fn erase(&mut self, sector: u64, count: u64) -> BlkResult<()> {
        if self.wp {
            return Err(BlkError::WriteProtected);
        }
        self.attempt(|h, c| io::erase(h, c, EraseKind::Trim, sector, count))
    }
    fn flush(&mut self) -> BlkResult<()> {
        self.attempt(|h, c| io::flush_cache(h, c))
    }
}
