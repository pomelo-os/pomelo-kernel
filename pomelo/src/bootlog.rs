// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Persistent boot log on the ESP of the boot stick (docs/REALHW.md).
//!
//! A PC without a serial port gives no trace of a failed boot.  The UEFI loader creates `\POMELO.LOG` on the ESP it was
//! started from, 512 KiB, zero filled, and writes its own log into the first 32 KiB (`uefi/src/main.rs`; the log of the
//! previous boot is kept as `\PREV.LOG`).  This module finds that file's clusters through the FAT (read only), and then
//! overwrites the file's own sectors in place: it never changes the directory or the FAT, so no allocation can go wrong
//! and a crash cannot corrupt the file system.
//!
//!   0 ..  32 KiB   loader region (written by the loader)
//!  32 .. 448 KiB   kernel log, appended every 2 s from an idle CPU (the `console` ring, from stream position 0)
//! 448 .. 512 KiB   "last words": written on panic (message, hardware report, the end of the log) and at shutdown
//!
//! Not used with `blk.ro=1`, `pomelo.nolog=1`, when the loader could not create the file (read-only medium, optical
//! drive), or after a BIOS boot.

use crate::drivers::block::{self, BlockDevice};
use crate::sync::Spinlock;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

pub const FILE_SIZE: u64 = 512 * 1024;
pub const STREAM_START: u64 = 32 * 1024;
pub const TAIL_START: u64 = 448 * 1024;
const TAIL_MAX: usize = (FILE_SIZE - TAIL_START) as usize;
const SECTOR: u64 = 512;
const TRIES: u32 = 40;

struct Esp {
    dev: Arc<dyn BlockDevice>,
    /// (byte offset on the partition, length) of the file, in file order.
    extents: Vec<(u64, u64)>,
    /// Byte offset of the file's 32-byte directory entry and its contents at lookup time: re-checked before every write, so a
    /// file system driver that deleted/re-created `\POMELO.LOG` (clusters now owned by something else) is never overwritten.
    entry_off: u64,
    entry: [u8; 32],
    /// Set once the entry changed or an I/O check failed: no further write, ever.
    poisoned: core::sync::atomic::AtomicBool,
}

struct Log {
    esp: Option<Esp>,
    tries: u32,
    /// Stream position of the first byte not yet in the file; `shadow` is the incomplete last sector (flushed % 512 bytes).
    flushed: usize,
    shadow: Vec<u8>,
    reported_late: bool,
}

static LOG: Spinlock<Log> = Spinlock::new(Log { esp: None, tries: 0, flushed: 0, shadow: Vec::new(), reported_late: false });
static DISABLED: AtomicBool = AtomicBool::new(true);
static LAST: AtomicU64 = AtomicU64::new(0);
static REPORT: Spinlock<String> = Spinlock::new(String::new());
/// `pomelo.panictest=SECS`: panic once at that uptime (test of the panic dump into the log file).
static PANIC_TEST: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
static PANICKED: AtomicBool = AtomicBool::new(false);

/// Called once from `main` with the command line; enables the log on UEFI boots.
pub fn init(cmdline_nolog: bool, panic_test_secs: u32) {
    PANIC_TEST.store(panic_test_secs, Ordering::Relaxed);
    let uefi = crate::arch::uefi::info().is_some() && !crate::arch::uefi::is_bios();
    if cmdline_nolog || !uefi {
        return;
    }
    DISABLED.store(false, Ordering::Relaxed);
}

fn le16(b: &[u8], o: usize) -> u64 {
    u16::from_le_bytes([b[o], b[o + 1]]) as u64
}
fn le32(b: &[u8], o: usize) -> u64 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]) as u64
}

/// Find `POMELO.LOG` in the root directory of the boot partition and map its clusters.
fn locate() -> Result<Esp, &'static str> {
    if block::read_only_all() {
        return Err("blk.ro=1");
    }
    let (start, sectors, uuid) = crate::arch::uefi::boot_partition().ok_or("no boot partition in the hand-off block")?;
    let idx = crate::drivers::part::find_by_range(start, sectors, uuid.as_deref())
        .or_else(|| crate::drivers::part::find_by_range(start, sectors, None))
        .ok_or("boot partition not (yet) visible as a block device")?;
    let dev = block::devices().get(idx).cloned().ok_or("boot partition device vanished")?;
    if dev.read_only() {
        return Err("boot partition is read-only");
    }
    let mut bs = [0u8; 512];
    dev.read(0, &mut bs).map_err(|_| "cannot read the boot sector")?;
    if bs[510] != 0x55 || bs[511] != 0xaa {
        return Err("no FAT boot sector");
    }
    let bps = le16(&bs, 11);
    let spc = bs[13] as u64;
    let reserved = le16(&bs, 14);
    let nfats = bs[16] as u64;
    let root_entries = le16(&bs, 17);
    let tot = if le16(&bs, 19) != 0 { le16(&bs, 19) } else { le32(&bs, 32) };
    let fatsz = if le16(&bs, 22) != 0 { le16(&bs, 22) } else { le32(&bs, 36) };
    if bps != 512 || spc == 0 || !spc.is_power_of_two() || nfats == 0 || fatsz == 0 || tot == 0 {
        return Err("unsupported FAT geometry (only 512-byte sectors)");
    }
    let root_sectors = (root_entries * 32).div_ceil(bps);
    let data_start = reserved + nfats * fatsz + root_sectors;
    let clusters = (tot.saturating_sub(data_start)) / spc;
    let fat32 = clusters >= 65525;
    if clusters < 4085 {
        return Err("FAT12 not supported");
    }
    let cluster_bytes = spc * bps;
    let fat_off = reserved * bps;
    if data_start >= tot {
        return Err("inconsistent FAT geometry");
    }
    // Every cluster number taken from the (untrusted) FAT or directory must lie in 2 .. clusters+2, and every byte offset we
    // derive from it inside the volume; the partition device clamps to the partition anyway, this keeps us inside the FAT volume.
    let max_cluster = clusters + 2;
    let cluster_off = |c: u64| (data_start + (c - 2) * spc) * bps;
    let fat_entry = |c: u64| -> Result<u64, &'static str> {
        let mut b = [0u8; 4];
        let w = if fat32 { 4 } else { 2 };
        if c >= max_cluster || (c + 1) * w as u64 > fatsz * bps {
            return Err("FAT cluster number out of range");
        }
        dev.read(fat_off + c * w as u64, &mut b[..w]).map_err(|_| "FAT read failed")?;
        Ok(if fat32 { le32(&b, 0) & 0x0fff_ffff } else { le16(&b, 0) })
    };
    let eoc = if fat32 { 0x0fff_fff8 } else { 0xfff8 };
    // directory bytes: FAT32 root is a cluster chain, FAT12/16 root a fixed area
    let mut dir: Vec<u8> = Vec::new();
    let mut dir_clusters: Vec<u64> = Vec::new();
    if fat32 {
        let mut c = le32(&bs, 44);
        for _ in 0..64 {
            if c < 2 || c >= eoc {
                break;
            }
            if c >= max_cluster {
                return Err("root directory cluster out of range");
            }
            dir_clusters.push(cluster_off(c));
            let mut buf = alloc::vec![0u8; cluster_bytes as usize];
            dev.read(cluster_off(c), &mut buf).map_err(|_| "root directory read failed")?;
            dir.extend_from_slice(&buf);
            c = fat_entry(c)?;
        }
    } else {
        dir.resize((root_sectors * bps) as usize, 0);
        dev.read((reserved + nfats * fatsz) * bps, &mut dir).map_err(|_| "root directory read failed")?;
    }
    let mut found = None;
    let mut entry_idx = 0usize;
    for (idx, e) in dir.chunks_exact(32).enumerate() {
        if e[0] == 0 {
            break;
        }
        if &e[..11] == b"POMELO  LOG" && e[11] & 0x18 == 0 && e[0] != 0xe5 {
            let first = le16(e, 26) | (le16(e, 20) << 16);
            found = Some((first, le32(e, 28)));
            entry_idx = idx * 32;
            break;
        }
    }
    let (first, size) = found.ok_or("\\POMELO.LOG not found on the ESP (the loader could not create it)")?;
    if size != FILE_SIZE {
        return Err("\\POMELO.LOG has an unexpected size");
    }
    let entry_off = if fat32 {
        dir_clusters[entry_idx / cluster_bytes as usize] + (entry_idx as u64 % cluster_bytes)
    } else {
        (reserved + nfats * fatsz) * bps + entry_idx as u64
    };
    let mut entry = [0u8; 32];
    entry.copy_from_slice(&dir[entry_idx..entry_idx + 32]);
    let mut extents: Vec<(u64, u64)> = Vec::new();
    let mut c = first;
    let mut left = FILE_SIZE;
    while left > 0 {
        if c < 2 || c >= eoc {
            return Err("\\POMELO.LOG cluster chain is shorter than its size");
        }
        if c >= max_cluster {
            return Err("\\POMELO.LOG cluster out of range");
        }
        let off = cluster_off(c);
        let take = left.min(cluster_bytes);
        match extents.last_mut() {
            Some(l) if l.0 + l.1 == off => l.1 += take,
            _ => extents.push((off, take)),
        }
        left -= take;
        if left > 0 {
            c = fat_entry(c)?;
        }
    }
    Ok(Esp { dev, extents, entry_off, entry, poisoned: AtomicBool::new(false) })
}

/// Name, attributes, first cluster and size of two directory entries equal (time stamps may legitimately change).
fn same_file(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a[..12] == b[..12] && a[20..22] == b[20..22] && a[26..32] == b[26..32]
}

impl Esp {
    /// Write `data` (sector-aligned offset and length) inside the file.
    fn write(&self, mut off: u64, mut data: &[u8]) -> bool {
        if off % SECTOR != 0 || data.len() as u64 % SECTOR != 0 || off.checked_add(data.len() as u64).is_none_or(|e| e > FILE_SIZE) {
            return false;
        }
        if self.poisoned.load(Ordering::Relaxed) {
            return false;
        }
        // The directory entry must still be the one we mapped (file deleted / re-created / truncated by a mounted FAT driver).
        let mut now = [0u8; 32];
        if self.dev.read(self.entry_off, &mut now).is_err() || !same_file(&now, &self.entry) {
            self.poisoned.store(true, Ordering::Relaxed);
            return false;
        }
        let mut base = 0u64;
        for &(disk, len) in &self.extents {
            if data.is_empty() {
                break;
            }
            if off >= base + len {
                base += len;
                continue;
            }
            let at = off - base;
            let n = ((len - at) as usize).min(data.len());
            if self.dev.write(disk + at, &data[..n]).is_err() {
                return false;
            }
            data = &data[n..];
            off += n as u64;
            base += len;
        }
        data.is_empty()
    }
}

/// Append new log bytes to the stream region.  Returns whether anything was written.
fn flush_locked(l: &mut Log) -> bool {
    let cap = (TAIL_START - STREAM_START) as usize;
    if l.flushed >= cap {
        return false;
    }
    let (bytes, start, end) = crate::console::kmsg_since(l.flushed, 48 * 1024);
    if bytes.is_empty() || start >= cap {
        return false;
    }
    let Some(esp) = l.esp.as_ref() else { return false };
    let take = bytes.len().min(cap - start);
    let lead = start % SECTOR as usize;
    let mut buf: Vec<u8> = Vec::with_capacity(lead + take + 512);
    if start == l.flushed && l.shadow.len() == lead {
        buf.extend_from_slice(&l.shadow);
    } else {
        buf.resize(lead, 0);
    }
    buf.extend_from_slice(&bytes[..take]);
    let used = buf.len();
    buf.resize(used.div_ceil(SECTOR as usize) * SECTOR as usize, 0);
    if !esp.write(STREAM_START + (start - lead) as u64, &buf) {
        return false;
    }
    let tail_len = used % SECTOR as usize;
    l.shadow = buf[used - tail_len..used].to_vec();
    l.flushed = if take == bytes.len() { end } else { start + take };
    true
}

fn now() -> u64 {
    crate::arch::pic::ticks()
}

/// Is there work for an idle CPU (`task::idle_loop`)?
pub fn work_wanted() -> bool {
    if DISABLED.load(Ordering::Relaxed) || now().wrapping_sub(LAST.load(Ordering::Relaxed)) < 2 * crate::arch::pic::HZ {
        return false;
    }
    let t = PANIC_TEST.load(Ordering::Relaxed);
    if t != 0 && now() > t as u64 * crate::arch::pic::HZ {
        return true;
    }
    match LOG.try_lock() {
        Some(l) => (l.esp.is_none() && l.tries < TRIES) || (l.esp.is_some() && crate::console::kmsg_head() != l.flushed),
        None => false,
    }
}

/// Idle-time step: locate the file (retried while the stick's partitions may still be appearing), then flush.
pub fn work() {
    LAST.store(now(), Ordering::Relaxed);
    let t = PANIC_TEST.load(Ordering::Relaxed);
    if t != 0 && now() > t as u64 * crate::arch::pic::HZ {
        panic!("pomelo.panictest={t}: deliberate panic to test the panic dump");
    }
    let Some(mut l) = LOG.try_lock() else { return };
    if l.esp.is_none() {
        if l.tries >= TRIES {
            return;
        }
        l.tries += 1;
        match locate() {
            Ok(e) => {
                l.esp = Some(e);
                drop(l);
                crate::println!("bootlog: writing the log to \\POMELO.LOG on the boot stick's ESP (previous boot: \\PREV.LOG)");
                return;
            }
            Err(why) => {
                if l.tries == TRIES {
                    drop(l);
                    crate::println!("bootlog: not available: {why}");
                }
                return;
            }
        }
    }
    flush_locked(&mut l);
    let late = !l.reported_late && now() > 12 * crate::arch::pic::HZ;
    if late {
        l.reported_late = true;
    }
    drop(l);
    if late {
        // USB devices and disks that appeared after the boot-time report
        crate::println!("hwreport (12 s after boot):\n{}", report(true));
    }
}

fn write_tail(l: &Log, text: &[u8]) {
    let Some(esp) = l.esp.as_ref() else { return };
    let n = text.len().min(TAIL_MAX);
    let mut buf: Vec<u8> = Vec::with_capacity(n + 512);
    buf.extend_from_slice(&text[..n]);
    buf.resize(n.div_ceil(512) * 512, 0);
    esp.write(TAIL_START, &buf);
}

/// Shutdown: flush everything and mark the end of a clean run.
pub fn shutdown() {
    if DISABLED.load(Ordering::Relaxed) {
        return;
    }
    let mut l = LOG.lock();
    if l.esp.is_none() {
        return;
    }
    while flush_locked(&mut l) {}
    let mut t = String::new();
    let _ = writeln!(t, "clean shutdown, uptime {} ticks ({} Hz)", now(), crate::arch::pic::HZ);
    write_tail(&l, t.as_bytes());
    // The log is final: release the block device and the cached extents so the heap ends empty and the disk is not "in use".
    DISABLED.store(true, Ordering::Relaxed);
    l.esp = None;
    l.shadow = Vec::new();
}

/// Give back the cached boot report (kept only for the panic dump); the last step of shutdown, so the heap ends empty.
pub fn release_report() {
    if let Some(mut r) = REPORT.try_lock() {
        *r = String::new();
    }
}

static mut PBUF: [u8; TAIL_MAX] = [0; TAIL_MAX];

struct Cursor<'a> {
    buf: &'a mut [u8],
    len: usize,
}
impl Write for Cursor<'_> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let n = s.len().min(self.buf.len() - self.len);
        self.buf[self.len..self.len + n].copy_from_slice(&s.as_bytes()[..n]);
        self.len += n;
        Ok(())
    }
}

/// Panic path: write the message, the hardware report and the end of the log into the "last words" region.  Called after the
/// screen output; takes no blocking lock (a hung driver can still stop it, the screen already shows the panic).
pub fn panic_dump(msg: core::fmt::Arguments) {
    if DISABLED.load(Ordering::Relaxed) || PANICKED.swap(true, Ordering::Relaxed) {
        return;
    }
    let Some(mut l) = LOG.try_lock() else { return };
    if l.esp.is_none() {
        return;
    }
    // Everything the stream region has not got yet first (the panic text is in the ring already).
    flush_locked(&mut l);
    // SAFETY: only the one CPU that claimed the panic gets here (PANICKED), nothing else uses PBUF.
    let buf: &mut [u8] = unsafe { &mut *core::ptr::addr_of_mut!(PBUF) };
    let mut head_len;
    {
        let mut c = Cursor { buf: &mut buf[..16 * 1024], len: 0 };
        let _ = writeln!(c, "*** KERNEL PANIC *** cpu {} uptime {} ticks ({} Hz)", crate::arch::gdt::cpu_id(), now(), crate::arch::pic::HZ);
        let _ = writeln!(c, "{msg}");
        if let Some(r) = REPORT.try_lock() {
            let _ = writeln!(c, "--- hardware report (at boot) ---");
            let _ = c.write_str(&r);
        }
        let _ = writeln!(c, "--- end of the log ---");
        head_len = c.len;
    }
    let t = crate::console::kmsg_tail(&mut buf[16 * 1024..]);
    buf.copy_within(16 * 1024..16 * 1024 + t, head_len);
    head_len += t;
    write_tail(&l, &buf[..head_len]);
}

// ---------------------------------------------------------------------------
// hwreport
// ---------------------------------------------------------------------------

/// What this machine looks like to the kernel: CPU, ACPI, firmware, PCI, disks, USB.  `late`: only the parts that change
/// after boot (USB, disks).
pub fn report(late: bool) -> String {
    let mut s = String::new();
    if !late {
        let m = crate::arch::cpuinfo::machine();
        let ci = m.cpuinfo(crate::arch::cpuinfo::tsc_khz(), false);
        let first = ci.split("\n\n").next().unwrap_or("");
        let _ = writeln!(s, "[cpu] logical {} online / {} present, x2apic {}, tsc {} kHz", crate::arch::smp::online(), crate::arch::smp::present(), if crate::arch::apic::x2apic() { "on" } else { "off" }, crate::arch::cpuinfo::tsc_khz());
        for line in first.lines() {
            let _ = writeln!(s, "  {line}");
        }
        let _ = writeln!(s, "[firmware]");
        for line in crate::arch::uefi::describe().lines() {
            let _ = writeln!(s, "  {line}");
        }
        let _ = writeln!(s, "[acpi] {}", crate::acpi::table_summary());
        let _ = writeln!(s, "[pci]");
        for d in crate::drivers::pci::devices() {
            let _ = writeln!(s, "  {:02x}:{:02x}.{} {:04x}:{:04x} class {:02x}{:02x}{:02x}", d.bus, d.dev, d.func, d.vendor, d.device, d.class, d.subclass, d.prog_if);
        }
        let _ = writeln!(s, "[iommu]");
        for line in crate::drivers::iommu::proc_text().lines().take(12) {
            let _ = writeln!(s, "  {line}");
        }
    }
    let _ = writeln!(s, "[block]");
    for (i, d) in block::devices().iter().enumerate() {
        let _ = writeln!(s, "  {i}: {} {} MiB{}", d.name(), d.capacity_sectors() / 2048, if d.read_only() { " ro" } else { "" });
    }
    for line in crate::drivers::part::proc_partitions().lines() {
        let _ = writeln!(s, "  {line}");
    }
    let _ = writeln!(s, "[nvme]");
    for line in crate::drivers::nvme::proc_text().lines().take(16) {
        let _ = writeln!(s, "  {line}");
    }
    let _ = writeln!(s, "[usb] {} controller(s)", crate::drivers::usb::controller_count());
    for c in 0..crate::drivers::usb::controller_count() {
        for d in crate::drivers::usb::slot_list(c) {
            let _ = writeln!(s, "  xhci{c} slot {} port {} speed {} {:04x}:{:04x} class {:02x} \"{}\" \"{}\"", d.id, d.port, d.speed, d.info.vid, d.info.pid, d.info.class, d.info.manufacturer, d.info.product);
        }
    }
    s
}

/// Boot-time hardware report: to the screen and the log (and thereby to `\POMELO.LOG`), cached for the panic dump.
pub fn hwreport() {
    let r = report(false);
    crate::println!("=== hwreport ===\n{r}=== end hwreport ===");
    let mut c = REPORT.lock();
    c.clear();
    let n = r.len().min(14 * 1024);
    let mut end = n;
    while !r.is_char_boundary(end) {
        end -= 1;
    }
    c.push_str(&r[..end]);
}
