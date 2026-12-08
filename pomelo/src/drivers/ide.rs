// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Legacy PCI IDE controllers (PIIX3/PIIX4/ICH IDE function, class 01:01), PIO only.
//!
//! VirtualBox attaches a disk to the PIIX3 IDE controller when the user picks "IDE" (and several
//! older appliances do), QEMU's `-machine pc` does the same.  The driver is small on purpose: the
//! channels are driven in polled PIO mode (no bus mastering, no interrupts: nIEN is set), LBA48
//! when the drive has it, else LBA28.  ATAPI optical drives (CD/DVD, 2048-byte blocks) are read-only block devices
//! through the PACKET command (READ(10), polled PIO); SATA signatures are ignored.  Both
//! channels are used in compatibility mode (ports 0x1F0/0x3F6, 0x170/0x376) or native mode (BARs).
//!
//! Like every driver here it distrusts the device: each wait has a TSC time-out, sizes come from
//! IDENTIFY and are range-checked.

use super::block::{self, BlockDevice, SECTOR_SIZE};
use super::pci;
use super::Deadline;
use crate::errno::*;
use crate::sync::Spinlock;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::arch::asm;
use core::sync::atomic::{AtomicU64, Ordering};

const ST_ERR: u8 = 0x01;
const ST_DRQ: u8 = 0x08;
const ST_DF: u8 = 0x20;
const ST_BSY: u8 = 0x80;

/// Most sectors per command (the 8-bit count of LBA28 tops at 256, keep it simple).
const CHUNK: usize = 128;
const WAIT_MS: u64 = 5000;

#[inline]
unsafe fn inb(p: u16) -> u8 {
    let v: u8;
    unsafe { asm!("in al, dx", in("dx") p, out("al") v, options(nomem, nostack, preserves_flags)) };
    v
}
#[inline]
unsafe fn outb(p: u16, v: u8) {
    unsafe { asm!("out dx, al", in("dx") p, in("al") v, options(nomem, nostack, preserves_flags)) };
}
#[inline]
unsafe fn inw(p: u16) -> u16 {
    let v: u16;
    unsafe { asm!("in ax, dx", in("dx") p, out("ax") v, options(nomem, nostack, preserves_flags)) };
    v
}
/// `words` 16-bit reads from the data port in one `rep insw` (a single VM exit under KVM instead of one per word).
#[inline]
unsafe fn insw(p: u16, buf: *mut u8, words: usize) {
    unsafe { asm!("rep insw", in("dx") p, inout("rdi") buf => _, inout("rcx") words => _, options(nostack, preserves_flags)) };
}
#[inline]
unsafe fn outw(p: u16, v: u16) {
    unsafe { asm!("out dx, ax", in("dx") p, in("ax") v, options(nomem, nostack, preserves_flags)) };
}

/// One IDE channel; its two drives share the registers, so one lock covers both.
struct Channel {
    io: u16,
    ctl: u16,
    lock: Spinlock<()>,
}

impl Channel {
    fn status(&self) -> u8 {
        // Safety: the channel's own I/O ports.
        unsafe { inb(self.io + 7) }
    }
    fn alt_status(&self) -> u8 {
        unsafe { inb(self.ctl) }
    }
    /// ~400 ns: four reads of the alternate status register.
    fn delay400(&self) {
        for _ in 0..4 {
            self.alt_status();
        }
    }
    /// Wait for BSY to clear; returns the last status.
    fn wait_not_busy(&self, ms: u64) -> Result<u8, Errno> {
        let mut dl = Deadline::after_ms(ms);
        loop {
            let s = self.alt_status();
            if s & ST_BSY == 0 {
                return Ok(s);
            }
            if dl.expired() {
                return Err(ETIMEDOUT);
            }
        }
    }
    /// Wait for DRQ (data ready), error out on ERR/DF.
    fn wait_drq(&self) -> Result<(), Errno> {
        let mut dl = Deadline::after_ms(WAIT_MS);
        loop {
            let s = self.alt_status();
            if s & ST_BSY == 0 {
                if s & (ST_ERR | ST_DF) != 0 {
                    return Err(EIO);
                }
                if s & ST_DRQ != 0 {
                    return Ok(());
                }
            }
            if dl.expired() {
                return Err(ETIMEDOUT);
            }
        }
    }
    fn select(&self, dev: u8, lba_top: u8) {
        // Safety: channel ports.
        unsafe { outb(self.io + 6, 0xe0 | (dev << 4) | (lba_top & 0x0f)) };
        self.delay400();
    }
}

/// ATAPI logical block size of CD/DVD media.
const ATAPI_BLOCK: usize = 2048;
/// Blocks per READ(10) (32 KiB; the PIO byte count register is 16 bits).
const ATAPI_CHUNK: usize = 16;

impl Channel {
    /// Send a 12-byte SCSI command with the PACKET command and read the data-in phase into `out`
    /// (polled PIO); returns the number of bytes received.  The channel lock is held by the caller.
    fn packet(&self, dev: u8, cdb: &[u8; 12], out: &mut [u8], ms: u64) -> Result<usize, Errno> {
        self.wait_not_busy(ms)?;
        // Safety: channel ports.
        unsafe { outb(self.io + 6, 0xa0 | (dev << 4)) };
        self.delay400();
        self.wait_not_busy(ms)?;
        let lim = out.len().clamp(2, 0xfffe);
        unsafe {
            outb(self.io + 1, 0);
            outb(self.io + 2, 0);
            outb(self.io + 3, 0);
            outb(self.io + 4, lim as u8);
            outb(self.io + 5, (lim >> 8) as u8);
            outb(self.io + 7, 0xa0);
        }
        self.delay400();
        // The drive asks for the command block: DRQ with "command" interrupt reason.
        let mut dl = Deadline::after_ms(ms);
        loop {
            let s = self.alt_status();
            if s & ST_BSY == 0 {
                if s & (ST_ERR | ST_DF) != 0 {
                    return Err(EIO);
                }
                if s & ST_DRQ != 0 {
                    break;
                }
            }
            if dl.expired() {
                return Err(ETIMEDOUT);
            }
        }
        for w in 0..6 {
            let v = cdb[w * 2] as u16 | (cdb[w * 2 + 1] as u16) << 8;
            unsafe { outw(self.io, v) };
        }
        self.delay400();
        let mut got = 0usize;
        for _ in 0..4096 {
            let s = self.wait_not_busy(ms)?;
            if s & (ST_ERR | ST_DF) != 0 {
                return Err(EIO);
            }
            if s & ST_DRQ == 0 {
                return Ok(got); // command complete
            }
            let n = unsafe { inb(self.io + 4) as usize | (inb(self.io + 5) as usize) << 8 };
            if n == 0 {
                return Err(EIO);
            }
            let words = n.div_ceil(2);
            let room = out.len() - got;
            let take = (words * 2).min(room);
            // whole words straight into the buffer, the rest (an odd tail or more than we asked for) is read and dropped
            let direct = take / 2;
            if direct > 0 {
                unsafe { insw(self.io, out.as_mut_ptr().add(got), direct) };
            }
            for _ in direct..words {
                let v = unsafe { inw(self.io) };
                if got + direct * 2 < out.len() {
                    out[got + direct * 2] = v as u8;
                }
            }
            got += take.min(n);
            self.delay400();
        }
        Err(EIO)
    }
}

struct Disk {
    ch: Arc<Channel>,
    /// Optical drive: 2048-byte blocks, read-only.
    atapi: bool,
    dev: u8,
    name: String,
    sectors: u64,
    lba48: bool,
    requests: AtomicU64,
}

impl Disk {
    fn setup(&self, lba: u64, count: usize, write: bool) -> Result<(), Errno> {
        let ch = &*self.ch;
        ch.wait_not_busy(WAIT_MS)?;
        // Safety: channel ports; the lock is held by the caller.
        unsafe {
            if self.lba48 {
                ch.select(self.dev, 0);
                outb(ch.io + 2, (count >> 8) as u8);
                outb(ch.io + 3, (lba >> 24) as u8);
                outb(ch.io + 4, (lba >> 32) as u8);
                outb(ch.io + 5, (lba >> 40) as u8);
                outb(ch.io + 2, count as u8);
                outb(ch.io + 3, lba as u8);
                outb(ch.io + 4, (lba >> 8) as u8);
                outb(ch.io + 5, (lba >> 16) as u8);
                outb(ch.io + 7, if write { 0x34 } else { 0x24 });
            } else {
                ch.select(self.dev, (lba >> 24) as u8);
                outb(ch.io + 2, count as u8);
                outb(ch.io + 3, lba as u8);
                outb(ch.io + 4, (lba >> 8) as u8);
                outb(ch.io + 5, (lba >> 16) as u8);
                outb(ch.io + 7, if write { 0x30 } else { 0x20 });
            }
        }
        ch.delay400();
        Ok(())
    }

    /// Read `count` whole sectors starting at `lba` (the lock is held).
    fn read_sectors(&self, lba: u64, out: &mut [u8]) -> Result<(), Errno> {
        let count = out.len() / SECTOR_SIZE;
        self.setup(lba, count, false)?;
        for s in 0..count {
            self.ch.wait_drq()?;
            for w in 0..SECTOR_SIZE / 2 {
                // Safety: the data port of the channel.
                let v = unsafe { inw(self.ch.io) };
                out[s * SECTOR_SIZE + w * 2] = v as u8;
                out[s * SECTOR_SIZE + w * 2 + 1] = (v >> 8) as u8;
            }
        }
        self.ch.delay400();
        let st = self.ch.wait_not_busy(WAIT_MS)?;
        if st & (ST_ERR | ST_DF) != 0 {
            return Err(EIO);
        }
        self.requests.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn write_sectors(&self, lba: u64, data: &[u8]) -> Result<(), Errno> {
        let count = data.len() / SECTOR_SIZE;
        self.setup(lba, count, true)?;
        for s in 0..count {
            self.ch.wait_drq()?;
            for w in 0..SECTOR_SIZE / 2 {
                let v = data[s * SECTOR_SIZE + w * 2] as u16 | (data[s * SECTOR_SIZE + w * 2 + 1] as u16) << 8;
                // Safety: the data port of the channel.
                unsafe { outw(self.ch.io, v) };
            }
        }
        self.ch.delay400();
        let st = self.ch.wait_not_busy(WAIT_MS)?;
        if st & (ST_ERR | ST_DF) != 0 {
            return Err(EIO);
        }
        self.requests.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Read bytes from an optical drive (the lock is held).
    fn read_atapi(&self, offset: u64, buf: &mut [u8]) -> Result<(), Errno> {
        let mut done = 0usize;
        let mut tmp = vec![0u8; ATAPI_CHUNK * ATAPI_BLOCK];
        while done < buf.len() {
            let pos = offset + done as u64;
            let lba = pos / ATAPI_BLOCK as u64;
            let skip = (pos % ATAPI_BLOCK as u64) as usize;
            let want = (buf.len() - done + skip).div_ceil(ATAPI_BLOCK).min(ATAPI_CHUNK);
            let lba32 = u32::try_from(lba).map_err(|_| EINVAL)?;
            let mut p = [0u8; 12];
            p[0] = 0x28; // READ (10)
            p[2..6].copy_from_slice(&lba32.to_be_bytes());
            p[7..9].copy_from_slice(&(want as u16).to_be_bytes());
            let len = want * ATAPI_BLOCK;
            let mut tries = 0;
            loop {
                match self.ch.packet(self.dev, &p, &mut tmp[..len], WAIT_MS) {
                    Ok(n) if n == len => break,
                    Ok(_) => return Err(EIO),
                    Err(e) => {
                        tries += 1;
                        if tries >= 3 {
                            return Err(e);
                        }
                    }
                }
            }
            let n = (len - skip).min(buf.len() - done);
            buf[done..done + n].copy_from_slice(&tmp[skip..skip + n]);
            done += n;
        }
        self.requests.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn range(&self, offset: u64, len: usize) -> Result<(), Errno> {
        let end = offset.checked_add(len as u64).ok_or(EINVAL)?;
        if end > self.sectors * SECTOR_SIZE as u64 {
            return Err(EINVAL);
        }
        Ok(())
    }
}

impl BlockDevice for Disk {
    fn name(&self) -> &str {
        &self.name
    }
    fn capacity_sectors(&self) -> u64 {
        self.sectors
    }
    fn read_only(&self) -> bool {
        self.atapi
    }

    fn read(&self, offset: u64, buf: &mut [u8]) -> Result<(), Errno> {
        self.range(offset, buf.len())?;
        let _g = self.ch.lock.lock();
        if self.atapi {
            return self.read_atapi(offset, buf);
        }
        let mut done = 0usize;
        let mut tmp = vec![0u8; CHUNK * SECTOR_SIZE];
        while done < buf.len() {
            let pos = offset + done as u64;
            let lba = pos / SECTOR_SIZE as u64;
            let skip = (pos % SECTOR_SIZE as u64) as usize;
            let want = (buf.len() - done + skip).div_ceil(SECTOR_SIZE).min(CHUNK);
            self.read_sectors(lba, &mut tmp[..want * SECTOR_SIZE])?;
            let n = (want * SECTOR_SIZE - skip).min(buf.len() - done);
            buf[done..done + n].copy_from_slice(&tmp[skip..skip + n]);
            done += n;
        }
        Ok(())
    }

    fn write(&self, offset: u64, buf: &[u8]) -> Result<(), Errno> {
        if self.atapi {
            return Err(EROFS);
        }
        self.range(offset, buf.len())?;
        let _g = self.ch.lock.lock();
        let mut done = 0usize;
        let mut tmp = vec![0u8; CHUNK * SECTOR_SIZE];
        while done < buf.len() {
            let pos = offset + done as u64;
            let lba = pos / SECTOR_SIZE as u64;
            let skip = (pos % SECTOR_SIZE as u64) as usize;
            let want = (buf.len() - done + skip).div_ceil(SECTOR_SIZE).min(CHUNK);
            let n = (want * SECTOR_SIZE - skip).min(buf.len() - done);
            let whole = skip == 0 && n == want * SECTOR_SIZE;
            if !whole {
                // Read-modify-write for the partial first/last sector.
                self.read_sectors(lba, &mut tmp[..want * SECTOR_SIZE])?;
            }
            tmp[skip..skip + n].copy_from_slice(&buf[done..done + n]);
            self.write_sectors(lba, &tmp[..want * SECTOR_SIZE])?;
            done += n;
        }
        Ok(())
    }

    fn flush(&self) -> Result<(), Errno> {
        if self.atapi {
            return Ok(());
        }
        let _g = self.ch.lock.lock();
        let ch = &*self.ch;
        ch.wait_not_busy(WAIT_MS)?;
        // Safety: channel ports.
        unsafe {
            ch.select(self.dev, 0);
            outb(ch.io + 7, if self.lba48 { 0xea } else { 0xe7 });
        }
        ch.delay400();
        let st = ch.wait_not_busy(WAIT_MS)?;
        if st & (ST_ERR | ST_DF) != 0 {
            return Err(EIO);
        }
        Ok(())
    }

    fn requests(&self) -> u64 {
        self.requests.load(Ordering::Relaxed)
    }
}

enum Found {
    Disk(u64, bool),
    /// An optical drive with a medium: (blocks of 2048 bytes, model).
    Optical(u64, String),
}

/// Probe an ATAPI drive (IDENTIFY PACKET DEVICE, wait for a medium, READ CAPACITY).  Bounded: an empty drive is
/// given up on at once ("medium not present"), a drive that is still spinning up for at most about a second.
fn probe_atapi(ch: &Channel, dev: u8) -> Option<(u64, String)> {
    ch.select(dev, 0);
    unsafe { outb(ch.io + 7, 0xa1) };
    ch.delay400();
    ch.wait_not_busy(1000).ok()?;
    ch.wait_drq().ok()?;
    let mut id = [0u16; 256];
    for w in id.iter_mut() {
        *w = unsafe { inw(ch.io) };
    }
    if id[0] >> 14 != 2 || (id[0] >> 8) & 0x1f != 5 {
        println!("ide: ATAPI device that is not an optical drive, skipped");
        return None;
    }
    let mut model = String::new();
    for w in &id[27..47] {
        for b in [(*w >> 8) as u8, *w as u8] {
            model.push(if (0x20..0x7f).contains(&b) { b as char } else { ' ' });
        }
    }
    let model = String::from(model.trim());
    let mut ready = false;
    for attempt in 0..10 {
        if attempt > 0 {
            let mut dl = Deadline::after_ms(100);
            while !dl.expired() {
                core::hint::spin_loop();
            }
        }
        let mut none = [0u8; 0];
        if ch.packet(dev, &[0; 12], &mut none, 1000).is_ok() {
            ready = true;
            break;
        }
        // REQUEST SENSE: "medium not present" will not change by waiting.
        let mut sense = [0u8; 18];
        let mut p = [0u8; 12];
        p[0] = 0x03;
        p[4] = 18;
        if ch.packet(dev, &p, &mut sense, 1000).is_ok() && sense[2] & 0x0f == 2 && sense[12] == 0x3a {
            break;
        }
    }
    if !ready {
        println!("ide: optical drive {} without a readable medium, skipped", model);
        return None;
    }
    let mut cap = [0u8; 8];
    let mut p = [0u8; 12];
    p[0] = 0x25; // READ CAPACITY (10)
    if ch.packet(dev, &p, &mut cap, 1000).ok()? != 8 {
        return None;
    }
    let last = u32::from_be_bytes([cap[0], cap[1], cap[2], cap[3]]) as u64;
    let block = u32::from_be_bytes([cap[4], cap[5], cap[6], cap[7]]) as usize;
    if block != ATAPI_BLOCK {
        println!("ide: optical medium with a block size other than 2048, skipped");
        return None;
    }
    Some((last + 1, model))
}

/// IDENTIFY DEVICE: a usable ATA disk or optical drive.
fn identify(ch: &Channel, dev: u8) -> Option<Found> {
    ch.select(dev, 0);
    // Safety: channel ports.
    unsafe {
        outb(ch.io + 2, 0);
        outb(ch.io + 3, 0);
        outb(ch.io + 4, 0);
        outb(ch.io + 5, 0);
    }
    let st = ch.status();
    if st == 0xff || st == 0x7f {
        return None; // floating bus: nothing attached
    }
    unsafe { outb(ch.io + 7, 0xec) };
    ch.delay400();
    if ch.status() == 0 {
        return None;
    }
    ch.wait_not_busy(1000).ok()?;
    // ATAPI / SATA bridges answer with a signature in LBA mid/high and abort IDENTIFY.
    let (mid, high) = unsafe { (inb(ch.io + 4), inb(ch.io + 5)) };
    if (mid, high) == (0x14, 0xeb) {
        let (blocks, model) = probe_atapi(ch, dev)?;
        return Some(Found::Optical(blocks, model));
    }
    if (mid, high) == (0x69, 0x96) || (mid, high) == (0x3c, 0xc3) {
        return None;
    }
    if (mid, high) != (0, 0) {
        return None;
    }
    ch.wait_drq().ok()?;
    let mut id = [0u16; 256];
    for w in id.iter_mut() {
        // Safety: data port.
        *w = unsafe { inw(ch.io) };
    }
    if id[0] & 0x8000 != 0 {
        return None; // not an ATA device
    }
    let lba28 = (id[60] as u64) | (id[61] as u64) << 16;
    let lba48 = id[83] & (1 << 10) != 0;
    let big = (id[100] as u64) | (id[101] as u64) << 16 | (id[102] as u64) << 32 | (id[103] as u64) << 48;
    let sectors = if lba48 && big != 0 { big } else { lba28 };
    // Logical sector size other than 512 is not handled (word 106 bit 12).
    if id[106] & 0xc000 == 0x4000 && id[106] & (1 << 12) != 0 && ((id[117] as u32) | (id[118] as u32) << 16) != 256 {
        return None;
    }
    if sectors == 0 || (id[49] & (1 << 9)) == 0 && !lba48 {
        return None; // CHS-only drives are ancient and not supported
    }
    Some(Found::Disk(sectors.min(1 << 48), lba48 && big != 0))
}

pub fn init() {
    let mut number = 0usize;
    let ctrls: Vec<pci::Device> = pci::devices().into_iter().filter(|d| d.class == 0x01 && d.subclass == 0x01).collect();
    for d in ctrls {
        d.enable(false, true, false);
        for chan in 0..2u32 {
            let native = d.prog_if & (1 << (chan * 2)) != 0;
            let (io, ctl) = if native {
                match (d.bar(chan as u8 * 2), d.bar(chan as u8 * 2 + 1)) {
                    (Some(pci::Bar::Io { port: a, .. }), Some(pci::Bar::Io { port: b, .. })) => (a as u16, b as u16 + 2),
                    _ => continue,
                }
            } else if chan == 0 {
                (0x1f0, 0x3f6)
            } else {
                (0x170, 0x376)
            };
            let ch = Arc::new(Channel { io, ctl, lock: Spinlock::new(()) });
            // Safety: channel ports; nIEN keeps the drive from raising IRQ 14/15 (we poll).
            unsafe { outb(ctl, 0x02) };
            for dev in 0..2u8 {
                let Some(found) = identify(&ch, dev) else { continue };
                let name = alloc::format!("sataide{}", number);
                number += 1;
                let (sectors, lba48, atapi) = match found {
                    Found::Disk(sectors, lba48) => {
                        println!(
                            "ide {:02x}:{:02x}.{}: channel {} drive {}: {} sectors ({} MiB), {}",
                            d.bus,
                            d.dev,
                            d.func,
                            chan,
                            dev,
                            sectors,
                            sectors / 2048,
                            if lba48 { "LBA48" } else { "LBA28" }
                        );
                        (sectors, lba48, false)
                    }
                    Found::Optical(blocks, model) => {
                        let sectors = blocks * (ATAPI_BLOCK / SECTOR_SIZE) as u64;
                        println!(
                            "ide {:02x}:{:02x}.{}: channel {} drive {}: optical drive {}, {} blocks of 2048 bytes ({} MiB), read-only",
                            d.bus,
                            d.dev,
                            d.func,
                            chan,
                            dev,
                            model,
                            blocks,
                            sectors / 2048
                        );
                        (sectors, false, true)
                    }
                };
                block::register(Arc::new(Disk { ch: ch.clone(), atapi, dev, name, sectors, lba48, requests: AtomicU64::new(0) }));
            }
        }
    }
    if number > 0 {
        println!("ide: {} disk{} (PIO)", number, if number == 1 { "" } else { "s" });
    }
}
