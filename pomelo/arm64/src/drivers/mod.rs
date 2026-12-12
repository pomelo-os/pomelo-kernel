// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Drivers of the aarch64 port: virtio-mmio transport and the block device on top of it.

pub mod gps;
pub mod emmc;
pub mod gpu;
pub mod gpu_selftest;
pub mod input;
pub mod ir;
pub mod ir_gpio;
pub mod mmc;
pub mod nic;
pub mod sdhci;
#[allow(dead_code)] // SDIO layer: reached only through wlan::attach, which the SD host driver will call
pub mod sdio;
pub mod sdhost;
pub mod snd;
pub mod usb;
pub mod vcfb;
pub mod virtio;
pub mod virtio_net;
pub mod wlan;

use crate::platform::Platform;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

/// Kept for callers that want "is this task privileged": delegates to the capability model (CAP_SYS_ADMIN in the effective
/// set, which root has unless it dropped it).  The device nodes themselves check a specific capability with
/// `crate::cred::require_for` (SysRawio for raw I/O and input, NetAdmin for WiFi and Bluetooth control).
#[allow(dead_code)]
pub fn is_root() -> bool {
    crate::cred::capable(crate::cred::Cap::SysAdmin)
}

/// A disk: sector reads and writes through physical frame addresses.
pub trait BlockDev: Send + Sync {
    fn capacity_sectors(&self) -> u64;
    /// Read sectors starting at `sector` into the buffers `segs` (physical address, length; lengths are
    /// multiples of 512), in order.
    fn read(&self, sector: u64, segs: &[(u64, usize)]) -> Result<(), crate::errno::Errno>;
    fn write(&self, sector: u64, segs: &[(u64, usize)]) -> Result<(), crate::errno::Errno>;
    /// True for real writable storage (an SD / eMMC card): only those accept raw writes through `/dev/<disk>`
    /// (and only from root).  RAM- or initramfs-backed devices and read-only media keep the default `false`.
    fn writable(&self) -> bool {
        false
    }
    /// Raw writes through `/dev/<disk>` may start and end at any byte (read-modify-write of the edge sectors).  `false`:
    /// whole sectors only, an unaligned or out-of-range write is refused (eMMC).
    fn raw_unaligned(&self) -> bool {
        true
    }
}

static DISKS: crate::sync::Spinlock<Vec<(String, Arc<dyn BlockDev>)>> = crate::sync::Spinlock::new(Vec::new());

pub fn disks() -> Vec<(String, Arc<dyn BlockDev>)> {
    DISKS.lock().clone()
}

pub fn disk(index: usize) -> Option<Arc<dyn BlockDev>> {
    DISKS.lock().get(index).map(|d| d.1.clone())
}

/// Read `buf.len()` bytes at byte offset `off` (any alignment) through a bounce frame.
pub fn read_bytes(dev: &Arc<dyn BlockDev>, off: u64, buf: &mut [u8]) -> Result<(), crate::errno::Errno> {
    use crate::mm::{paging::phys_to_virt, phys};
    let bounce = phys::alloc_frame().ok_or(crate::errno::ENOMEM)?;
    let mut done = 0usize;
    let mut res = Ok(());
    while done < buf.len() {
        let pos = off + done as u64;
        let sec = pos / 512;
        let nsec = (((pos % 512) as usize + buf.len() - done).div_ceil(512)).min(8);
        if let Err(e) = dev.read(sec, &[(bounce, nsec * 512)]) {
            res = Err(e);
            break;
        }
        let start = (pos % 512) as usize;
        let n = (nsec * 512 - start).min(buf.len() - done);
        unsafe { core::ptr::copy_nonoverlapping((phys_to_virt(bounce) as *const u8).add(start), buf.as_mut_ptr().add(done), n) };
        done += n;
    }
    phys::free_frame(bounce);
    res
}

/// Write `buf` at byte offset `off`; both must be multiples of 512.
pub fn write_bytes(dev: &Arc<dyn BlockDev>, off: u64, buf: &[u8]) -> Result<(), crate::errno::Errno> {
    use crate::mm::{paging::phys_to_virt, phys};
    if off % 512 != 0 || buf.len() % 512 != 0 {
        return Err(crate::errno::EINVAL);
    }
    let bounce = phys::alloc_frame().ok_or(crate::errno::ENOMEM)?;
    let mut done = 0usize;
    let mut res = Ok(());
    while done < buf.len() {
        let n = (buf.len() - done).min(4096);
        unsafe { core::ptr::copy_nonoverlapping(buf.as_ptr().add(done), phys_to_virt(bounce) as *mut u8, n) };
        if let Err(e) = dev.write((off + done as u64) / 512, &[(bounce, n)]) {
            res = Err(e);
            break;
        }
        done += n;
    }
    phys::free_frame(bounce);
    res
}

/// Write `buf` at byte offset `off` (any alignment): the partial sectors at both ends are read, patched and written back.
pub fn write_bytes_any(dev: &Arc<dyn BlockDev>, off: u64, buf: &[u8]) -> Result<(), crate::errno::Errno> {
    let mut done = 0usize;
    while done < buf.len() {
        let pos = off + done as u64;
        let start = pos & !511;
        let n = (buf.len() - done).min(64 * 1024 - (pos - start) as usize);
        let end = (pos + n as u64 + 511) & !511;
        let mut tmp = alloc::vec![0u8; (end - start) as usize];
        if pos != start {
            read_bytes(dev, start, &mut tmp[..512])?;
        }
        if pos + n as u64 != end && (end - start > 512 || pos == start) {
            let last = tmp.len() - 512;
            read_bytes(dev, end - 512, &mut tmp[last..])?;
        }
        let h = (pos - start) as usize;
        tmp[h..h + n].copy_from_slice(&buf[done..done + n]);
        write_bytes(dev, start, &tmp)?;
        done += n;
    }
    Ok(())
}

/// Find the devices of the machine.  QEMU `virt` puts 32 virtio-mmio transports at 0x0a00_0000 + n * 0x200.
pub fn probe(p: &Platform) -> Option<String> {
    crate::i2c::probe(p);
    crate::touch::probe(p);
    // The virtio-mmio window of QEMU `virt` is a fixed address: on a board whose tree has no such transports (the
    // Raspberry Pi) touching it would be a bus error.
    let (found, gpu, inp) = if p.virtio_mmio { (virtio::probe_block(), gpu::probe(), input::probe()) } else { (0, false, 0) };
    if p.virtio_mmio {
        virtio_net::probe();
    }
    snd::probe(p.virtio_mmio);
    gps::probe(p);
    usb::probe(p);
    ir::probe(p);
    crate::bluetooth::probe(p);
    wlan::probe(p); // WiFi: only the wifi.mock= test backend until the SD host driver hands over a Broadcom SDIO card
    let sd = sdhci::probe(p);
    emmc::probe_mock(); // test only: `emmc.mock=1`
    scan_gpt();
    scan_mbr();
    if found == 0 && !gpu && inp == 0 && sd == 0 {
        None
    } else {
        Some(alloc::format!("{found} virtio block device(s), {sd} SD/eMMC card(s), {} display, {inp} input device(s)", gpu as u32))
    }
}

pub fn register_disk(name: String, d: Arc<dyn BlockDev>) {
    DISKS.lock().push((name, d));
}

/// Primary partitions of an MBR partition table on every whole disk (the Raspberry Pi layout: FAT boot partition,
/// then the data partition), registered as `<disk>p1`..`p4`.  A protective MBR (type 0xee) is the GPT scan's business.
fn scan_mbr() {
    for (name, d) in disks() {
        let mut sec = [0u8; 512];
        if d.capacity_sectors() < 2 || read_bytes(&d, 0, &mut sec).is_err() || sec[510] != 0x55 || sec[511] != 0xaa {
            continue;
        }
        let mut has_gpt = false;
        for i in 0..4 {
            has_gpt |= sec[446 + i * 16 + 4] == 0xee;
        }
        if has_gpt {
            continue;
        }
        for i in 0..4usize {
            let e = &sec[446 + i * 16..446 + (i + 1) * 16];
            let (typ, first, len) = (e[4], u32::from_le_bytes(e[8..12].try_into().unwrap()) as u64, u32::from_le_bytes(e[12..16].try_into().unwrap()) as u64);
            if typ == 0 || len == 0 || first + len > d.capacity_sectors() {
                continue;
            }
            let pname = alloc::format!("{}p{}", name, i + 1);
            crate::println!("mbr: {} = sectors {}..{} ({} MiB, type {:#04x})", pname, first, first + len - 1, len >> 11, typ);
            register_disk(String::from(pname.as_str()), Arc::new(Partition { parent: d.clone(), start: first, len }));
        }
    }
}

/// A GPT partition of a whole disk: the same device shifted by `start` sectors.
struct Partition {
    parent: Arc<dyn BlockDev>,
    start: u64,
    len: u64,
}

impl BlockDev for Partition {
    fn capacity_sectors(&self) -> u64 {
        self.len
    }
    fn read(&self, sector: u64, segs: &[(u64, usize)]) -> Result<(), crate::errno::Errno> {
        self.parent.read(self.start + sector, segs)
    }
    fn write(&self, sector: u64, segs: &[(u64, usize)]) -> Result<(), crate::errno::Errno> {
        self.parent.write(self.start + sector, segs)
    }
    fn writable(&self) -> bool {
        self.parent.writable()
    }
    fn raw_unaligned(&self) -> bool {
        self.parent.raw_unaligned()
    }
}

/// Look for a GUID partition table on every whole disk and register each partition as `vdaN` (after all whole disks,
/// so the indexes, and with them `/dev/vda` and `/dev/vdb`, do not move).  Read-only parsing, no CRC check.
fn scan_gpt() {
    let whole = disks();
    for (name, d) in whole {
        let mut hdr = [0u8; 92];
        if read_bytes(&d, 512, &mut hdr).is_err() || &hdr[..8] != b"EFI PART" {
            continue;
        }
        let le32 = |b: &[u8], o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
        let le64 = |b: &[u8], o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap());
        let (lba, n, sz) = (le64(&hdr, 72), le32(&hdr, 80) as u64, le32(&hdr, 84) as u64);
        if sz < 128 || sz > 512 || n > 128 {
            continue;
        }
        for i in 0..n {
            let mut e = [0u8; 128];
            if read_bytes(&d, lba * 512 + i * sz, &mut e).is_err() {
                break;
            }
            if e[..16].iter().all(|&b| b == 0) {
                continue;
            }
            let (first, last) = (le64(&e, 32), le64(&e, 40));
            if last < first || last >= d.capacity_sectors() {
                continue;
            }
            let pname = alloc::format!("{}{}", name, i + 1);
            crate::println!("gpt: {} = sectors {}..{} ({} MiB)", pname, first, last, (last - first + 1) >> 11);
            register_disk(String::from(pname.as_str()), Arc::new(Partition { parent: d.clone(), start: first, len: last - first + 1 }));
        }
    }
}
