// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Block I/O, partition access switching, erase / trim / discard and cache flush on an initialised [`Card`].
use crate::cmd::{self, EraseKind};
use crate::ext_csd;
use crate::init::{Card, Partition};
use crate::{Error, Host, RespKind, SECTOR};

/// Most blocks in one data command (CMD23 count is 16 bit).
pub const MAX_BLOCKS: usize = 1024;

/// Route data commands to `p` (a CMD6 write of PARTITION_ACCESS, then the CMD13 poll).  No-op if already there.
pub fn select_partition(h: &mut dyn Host, card: &mut Card, p: Partition) -> Result<(), Error> {
    if card.access == p {
        return Ok(());
    }
    let ext = card.ext.ok_or(Error::Unsupported)?;
    if card.partition_sectors(p) == 0 {
        return Err(Error::Unsupported);
    }
    let cfg = partition_config_value(ext.partition_config, p);
    cmd::switch(h, card.rca, ext_csd::PARTITION_CONFIG, cfg, card.budget_ms(), true)?;
    card.access = p;
    if let Some(e) = card.ext.as_mut() {
        e.partition_config = cfg;
    }
    Ok(())
}

/// PARTITION_CONFIG with the access bits replaced (BOOT_PARTITION_ENABLE and BOOT_ACK bits are kept).
pub fn partition_config_value(cur: u8, p: Partition) -> u8 {
    cur & !7 | p.access_bits()
}

fn chunk_args(card: &Card, p: Partition, sector: u64, len: usize) -> Result<usize, Error> {
    if len % SECTOR != 0 {
        return Err(Error::Invalid);
    }
    let n = (len / SECTOR) as u64;
    let end = sector.checked_add(n).ok_or(Error::OutOfRange)?;
    if end > card.partition_sectors(p) {
        return Err(Error::OutOfRange);
    }
    Ok(n as usize)
}

/// Read `buf.len() / 512` sectors from partition `p` at `sector`.  Out-of-range requests fail before any command.
pub fn read(h: &mut dyn Host, card: &mut Card, p: Partition, sector: u64, buf: &mut [u8]) -> Result<(), Error> {
    let total = chunk_args(card, p, sector, buf.len())?;
    if total == 0 {
        return Ok(());
    }
    select_partition(h, card, p)?;
    let mut done = 0usize;
    while done < total {
        let n = (total - done).min(MAX_BLOCKS);
        let arg = cmd::addr_arg(card.sector_mode, sector + done as u64)?;
        let slice = &mut buf[done * SECTOR..(done + n) * SECTOR];
        if n > 1 && card.use_cmd23 {
            let r = h.cmd(cmd::SET_BLOCK_COUNT, cmd::set_block_count_arg(n as u32), RespKind::R1)?;
            cmd::r1_check(r[0])?;
        }
        let r = h.read_data(if n == 1 { cmd::READ_SINGLE } else { cmd::READ_MULTIPLE }, arg, slice)?;
        cmd::r1_check(r[0])?;
        done += n;
    }
    Ok(())
}

/// Write; after each command the card must be back in transfer state (programming finished) without error.
pub fn write(h: &mut dyn Host, card: &mut Card, p: Partition, sector: u64, buf: &[u8]) -> Result<(), Error> {
    let total = chunk_args(card, p, sector, buf.len())?;
    if total == 0 {
        return Ok(());
    }
    select_partition(h, card, p)?;
    let mut done = 0usize;
    while done < total {
        let n = (total - done).min(MAX_BLOCKS);
        let arg = cmd::addr_arg(card.sector_mode, sector + done as u64)?;
        if n > 1 && card.use_cmd23 {
            let r = h.cmd(cmd::SET_BLOCK_COUNT, cmd::set_block_count_arg(n as u32), RespKind::R1)?;
            cmd::r1_check(r[0])?;
        }
        let r = h.write_data(if n == 1 { cmd::WRITE_SINGLE } else { cmd::WRITE_MULTIPLE }, arg, &buf[done * SECTOR..(done + n) * SECTOR])?;
        cmd::r1_check(r[0])?;
        cmd::poll_ready(h, card.rca, card.budget_ms().max(2000))?;
        done += n;
    }
    Ok(())
}

/// Erase / trim / discard `count` sectors from `start` of the user area (CMD35, CMD36, CMD38).  Whole-erase-group
/// alignment is enforced for [`EraseKind::Erase`] and secure erase; trim and discard work on 512-byte units.
pub fn erase(h: &mut dyn Host, card: &mut Card, kind: EraseKind, start: u64, count: u64) -> Result<(), Error> {
    let ext = card.ext.ok_or(Error::Unsupported)?;
    let ok = match kind {
        EraseKind::Erase => true,
        EraseKind::Trim => ext.trim_supported(),
        EraseKind::Discard => ext.discard_supported(),
        EraseKind::SecureErase => ext.secure_erase_supported(),
    };
    if !ok {
        return Err(Error::Unsupported);
    }
    if count == 0 {
        return Ok(());
    }
    let end = start.checked_add(count).ok_or(Error::OutOfRange)?;
    if end > card.user_sectors {
        return Err(Error::OutOfRange);
    }
    if matches!(kind, EraseKind::Erase | EraseKind::SecureErase) {
        let g = ext.erase_group_sectors();
        if g == 0 || start % g != 0 || count % g != 0 {
            return Err(Error::Invalid);
        }
    }
    select_partition(h, card, Partition::User)?;
    let first = cmd::addr_arg(card.sector_mode, start)?;
    let last = cmd::addr_arg(card.sector_mode, end - 1)?;
    cmd::r1_check(h.cmd(cmd::ERASE_GROUP_START, first, RespKind::R1)?[0])?;
    cmd::r1_check(h.cmd(cmd::ERASE_GROUP_END, last, RespKind::R1)?[0])?;
    cmd::r1_check(h.cmd(cmd::ERASE, cmd::erase_arg(kind), RespKind::R1b)?[0])?;
    cmd::poll_ready(h, card.rca, 10_000)
}

/// Flush the volatile cache (no-op when the cache is off or absent).
pub fn flush_cache(h: &mut dyn Host, card: &mut Card) -> Result<(), Error> {
    if !card.cache_on {
        return Ok(());
    }
    cmd::switch(h, card.rca, ext_csd::FLUSH_CACHE, 1, 10_000, true)
}
