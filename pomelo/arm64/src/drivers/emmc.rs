// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! eMMC on top of the SDHCI host layer: the kernel side of the `emmc-proto` crate (all card-protocol logic lives there).
//!
//! * [`attach`] (hook in `sdhci.rs`): for a card `mmc::init` identified as eMMC, run the `emmc_proto` bring-up through the
//!   host (CMD0 again, CID, RCA, CSD, EXT_CSD, bus width, timing by the host's own capability bits) and register the user
//!   area as `mmcblkN`, the two boot partitions as `mmcblkNboot0/1` (read-only unless `force_ro` is cleared through
//!   `/proc/emmc`), with PARTITION_CONFIG access switching per I/O.  If the crate's bring-up fails, the plain card of
//!   `mmc.rs` is registered as before.
//! * [`probe_mock`] (`emmc.mock=1` on the kernel command line, TEST ONLY): the same code against a RAM-backed model of an
//!   eMMC (`emmc_proto::mock`), because QEMU has no eMMC device.  It proves the protocol logic and the plumbing (block
//!   layer, partitions, /proc, ext2 on top), NOT a real eMMC device or a real controller.
//!
//! Not verified on any real eMMC or controller (none was available).  Limits of the real-host path: the SDHCI layer has no
//! DDR52 / HS400 timing and no CMD23 (it stops multi-block transfers with auto-CMD12), so the host reports neither to the
//! crate; HS200 only if the board and controller allow it (`mmc::Config::allow_hs200`), 8-bit only if the board / controller
//! report it.  The sdhci data path moves 512-byte blocks by PIO and reads EXT_CSD only as single blocks.

use super::mmc::{self, Error as MErr, Resp as MResp, RespKind as MKind, Timing as MTiming};
use super::sdhci::Xfer;
use super::BlockDev;
use crate::errno::*;
use crate::mm::paging::phys_to_virt;
use crate::sync::Spinlock;
use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write;
use core::sync::atomic::{AtomicBool, Ordering};
use emmc_proto as ep;
use ep::init::Partition;

/// What the real-controller path needs: commands and single-block reads (`mmc::Host`), bulk transfers (`Xfer`).
pub trait EmmcHost: mmc::Host + Xfer {}
impl<T: mmc::Host + Xfer> EmmcHost for T {}

/// Forward `mmc::Host` through the box so `mmc::init` can run again if the crate's bring-up failed.
impl mmc::Host for Box<dyn EmmcHost> {
    fn cmd(&mut self, index: u8, arg: u32, kind: MKind) -> Result<MResp, MErr> {
        (**self).cmd(index, arg, kind)
    }
    fn read_block(&mut self, index: u8, arg: u32, buf: &mut [u8]) -> Result<(), MErr> {
        (**self).read_block(index, arg, buf)
    }
    fn set_clock(&mut self, hz: u32) -> Result<(), MErr> {
        (**self).set_clock(hz)
    }
    fn set_bus_width(&mut self, width: u8) -> Result<(), MErr> {
        (**self).set_bus_width(width)
    }
    fn set_timing(&mut self, t: MTiming) -> Result<(), MErr> {
        (**self).set_timing(t)
    }
    fn tune(&mut self) -> Result<(), MErr> {
        (**self).tune()
    }
    fn delay_us(&mut self, us: u32) {
        (**self).delay_us(us)
    }
}

fn merr(e: MErr) -> ep::Error {
    match e {
        MErr::Timeout => ep::Error::Timeout,
        MErr::Io => ep::Error::Io,
        MErr::Unsupported => ep::Error::Unsupported,
        MErr::NoCard => ep::Error::NoCard,
    }
}

fn errno(e: ep::Error) -> Errno {
    match e {
        ep::Error::Timeout => ETIMEDOUT,
        ep::Error::Io => EIO,
        ep::Error::Unsupported => EOPNOTSUPP,
        ep::Error::NoCard => ENODEV,
        ep::Error::Invalid | ep::Error::OutOfRange => EINVAL,
    }
}

/// `emmc_proto::Host` over an `mmc::Host` (the real controllers' command layer).
struct Adapt<'a> {
    h: &'a mut dyn EmmcHost,
    caps: ep::HostCaps,
}

impl ep::Host for Adapt<'_> {
    fn caps(&self) -> ep::HostCaps {
        self.caps
    }
    fn cmd(&mut self, index: u8, arg: u32, kind: ep::RespKind) -> Result<ep::Resp, ep::Error> {
        let k = match kind {
            ep::RespKind::None => MKind::None,
            ep::RespKind::R1 => MKind::R1,
            ep::RespKind::R1b => MKind::R1b,
            ep::RespKind::R2 => MKind::R2,
            ep::RespKind::R3 => MKind::R3,
        };
        self.h.cmd(index, arg, k).map_err(merr)
    }
    fn read_data(&mut self, index: u8, arg: u32, buf: &mut [u8]) -> Result<ep::Resp, ep::Error> {
        // Only the single-block EXT_CSD style read exists in `mmc::Host`; bulk reads go through `Xfer` (see `Dev::io`).
        self.h.read_block(index, arg, buf).map_err(merr)?;
        Ok([0; 4])
    }
    fn write_data(&mut self, _index: u8, _arg: u32, _buf: &[u8]) -> Result<ep::Resp, ep::Error> {
        Err(ep::Error::Unsupported)
    }
    fn set_clock(&mut self, hz: u32) -> Result<(), ep::Error> {
        self.h.set_clock(hz).map_err(merr)
    }
    fn set_bus_width(&mut self, w: u8) -> Result<(), ep::Error> {
        self.h.set_bus_width(w).map_err(merr)
    }
    fn set_timing(&mut self, t: ep::Timing) -> Result<(), ep::Error> {
        match t {
            ep::Timing::Legacy => self.h.set_timing(MTiming::Legacy).map_err(merr),
            ep::Timing::HighSpeed => self.h.set_timing(MTiming::HighSpeed).map_err(merr),
            ep::Timing::Hs200 => self.h.set_timing(MTiming::Hs200).map_err(merr),
            ep::Timing::Ddr52 | ep::Timing::Hs400 => Err(ep::Error::Unsupported),
        }
    }
    fn tune(&mut self) -> Result<(), ep::Error> {
        self.h.tune().map_err(merr)
    }
    fn delay_us(&mut self, us: u32) {
        self.h.delay_us(us)
    }
}

enum Backend {
    Real(Box<dyn EmmcHost>, ep::HostCaps),
    Mock(Box<ep::mock::MockHost>),
}

struct Dev {
    backend: Backend,
    card: ep::Card,
}

/// Longest transfer per call into the controller (the SDHCI PIO path takes up to 64 blocks).
const REAL_CHUNK: usize = 64;

impl Dev {
    fn io(&mut self, write: bool, part: Partition, sector: u64, segs: &[(u64, usize)]) -> Result<(), Errno> {
        let mut sec = sector;
        for &(pa, len) in segs {
            if len % 512 != 0 {
                return Err(EINVAL);
            }
            let n = (len / 512) as u64;
            let end = sec.checked_add(n).ok_or(EINVAL)?;
            if end > self.card.partition_sectors(part) {
                return Err(EINVAL);
            }
            match &mut self.backend {
                Backend::Mock(h) => {
                    // SAFETY: `pa` is a frame (or run of frames) the block layer owns for the duration of the call,
                    // mapped in the direct map, `len` bytes long.
                    let buf = unsafe { core::slice::from_raw_parts_mut(phys_to_virt(pa) as *mut u8, len) };
                    let r = if write { ep::io::write(&mut **h, &mut self.card, part, sec, buf) } else { ep::io::read(&mut **h, &mut self.card, part, sec, buf) };
                    r.map_err(errno)?;
                }
                Backend::Real(h, caps) => {
                    ep::io::select_partition(&mut Adapt { h: &mut **h, caps: *caps }, &mut self.card, part).map_err(errno)?;
                    let mut done = 0u64;
                    while done < n {
                        let c = ((n - done) as usize).min(REAL_CHUNK) as u32;
                        h.transfer(write, sec + done, c, pa + done * 512)?;
                        done += c as u64;
                    }
                }
            }
            sec = end;
        }
        Ok(())
    }

    fn adapt<R>(&mut self, f: impl FnOnce(&mut dyn ep::Host, &mut ep::Card) -> R) -> R {
        match &mut self.backend {
            Backend::Mock(h) => f(&mut **h, &mut self.card),
            Backend::Real(h, caps) => f(&mut Adapt { h: &mut **h, caps: *caps }, &mut self.card),
        }
    }
}

/// Shared description of one eMMC: what /proc/emmc prints and controls.
struct Info {
    name: String,
    dev: Arc<Spinlock<Dev>>,
    /// force_ro of boot0 / boot1 (default: read-only).
    boot_ro: [Arc<AtomicBool>; 2],
    mock: bool,
}

static DEVS: Spinlock<Vec<Arc<Info>>> = Spinlock::new(Vec::new());

struct Part {
    dev: Arc<Spinlock<Dev>>,
    which: Partition,
    sectors: u64,
    ro: Option<Arc<AtomicBool>>,
}

impl BlockDev for Part {
    fn capacity_sectors(&self) -> u64 {
        self.sectors
    }
    fn read(&self, sector: u64, segs: &[(u64, usize)]) -> Result<(), Errno> {
        self.dev.lock().io(false, self.which, sector, segs)
    }
    fn write(&self, sector: u64, segs: &[(u64, usize)]) -> Result<(), Errno> {
        if self.ro.as_ref().is_some_and(|r| r.load(Ordering::Relaxed)) {
            return Err(EROFS);
        }
        self.dev.lock().io(true, self.which, sector, segs)
    }
    fn writable(&self) -> bool {
        true // the boot partitions refuse writes themselves while their force_ro flag is set
    }
    fn raw_unaligned(&self) -> bool {
        false
    }
}

fn register(name: &str, tag: &str, base: &str, dev: Dev, mock: bool) {
    let c = &dev.card;
    let e = c.ext;
    let boot = e.map_or(0, |e| e.boot_sectors());
    crate::println!(
        "{}: {} {}: eMMC {} ({}) EXT_CSD rev {}, {} MiB, {}-bit{}, {:?} {} MHz, boot {} KiB x2, cache {}{}",
        tag,
        name,
        base,
        c.cid.product_name(),
        c.cid.manufacturer(),
        e.map_or(0, |e| e.rev),
        c.user_sectors >> 11,
        c.bus_width,
        if c.ddr { " DDR" } else { "" },
        c.timing,
        c.clock / 1_000_000,
        boot / 2,
        if c.cache_on { "on" } else { "off" },
        if mock { " [MOCK: RAM-backed protocol model, test only]" } else { "" }
    );
    let user = c.user_sectors;
    let dev = Arc::new(Spinlock::new(dev));
    let boot_ro = [Arc::new(AtomicBool::new(true)), Arc::new(AtomicBool::new(true))];
    super::register_disk(String::from(name), Arc::new(Part { dev: dev.clone(), which: Partition::User, sectors: user, ro: None }));
    if boot > 0 {
        for (i, which) in [Partition::Boot1, Partition::Boot2].into_iter().enumerate() {
            super::register_disk(alloc::format!("{name}boot{i}"), Arc::new(Part { dev: dev.clone(), which, sectors: boot, ro: Some(boot_ro[i].clone()) }));
        }
    }
    DEVS.lock().push(Arc::new(Info { name: String::from(name), dev, boot_ro, mock }));
}

/// Hook of `sdhci::probe_one` for a card that `mmc::init` identified as eMMC.  Takes the controller over; always registers
/// the disk (through the crate's bring-up, else the plain `mmc.rs` card).
pub fn attach(name: &str, base: u64, plain: &mmc::Card, cfg: &mmc::Config, mut host: Box<dyn EmmcHost>) {
    let caps = ep::HostCaps {
        max_bus_width: cfg.max_bus_width.clamp(1, 8),
        hs: cfg.allow_hs,
        ddr52: false,
        hs200: cfg.allow_hs200,
        hs400: false,
        max_clock: cfg.max_clock,
        cmd23: false,
    };
    let r = ep::init(&mut Adapt { h: &mut *host, caps }, &ep::InitConfig { enable_cache: false, ..ep::InitConfig::default() });
    match r {
        Ok(card) => {
            let base = alloc::format!("at {base:#x}");
            register(name, "emmc", &base, Dev { backend: Backend::Real(host, caps), card }, false);
        }
        Err(e) => {
            crate::println!("emmc: {name} at {base:#x}: emmc-proto bring-up failed at {:?}: {:?}; using the plain mmc.rs card", e.stage, e.error);
            // The failed attempt may have reset the card: bring it up the old way again.
            match mmc::init(&mut host, cfg) {
                Ok(c) => super::sdhci::register_card(name, "sdhci", base, &c, " (emmc-proto fallback)", host),
                Err(e2) => crate::println!("emmc: {name}: no usable card ({e2:?})"),
            }
            let _ = plain;
        }
    }
}

// ---- the test-only mock -------------------------------------------------------------------------------------------

fn karg(cmdline: &str, key: &str) -> Option<String> {
    cmdline.split_whitespace().find_map(|w| w.strip_prefix(key)?.strip_prefix('=')).map(String::from)
}

/// `emmc.mock=1` (test only; off by default): a RAM-backed eMMC model behind the same protocol code.
/// Options: `emmc.mock_mib=N` (user area, default 8), `emmc.mock_seed=vda` (copy that disk into the user area first, so
/// a file system image can be mounted from it), `emmc.mock_fault=hs200|tune|8bit` (card rejects HS200 / tuning fails /
/// data line 4..7 open) to exercise the fallback paths, `emmc.mock_width=1|4|8` (host bus width limit).
pub fn probe_mock() {
    let cl = crate::platform::CMDLINE.lock().clone();
    if karg(&cl, "emmc.mock").as_deref() != Some("1") {
        return;
    }
    let mib: u64 = karg(&cl, "emmc.mock_mib").and_then(|s| s.parse().ok()).unwrap_or(8).clamp(1, 64);
    let mut mc = ep::mock::MockConfig::emmc51(mib << 11);
    mc.boot_mult = 8; // 1 MiB boot partitions
    mc.rpmb_mult = 1;
    mc.pnm = *b"POMMOC";
    let fault = karg(&cl, "emmc.mock_fault");
    mc.reject_hs200 = fault.as_deref() == Some("hs200");
    mc.broken_8bit = fault.as_deref() == Some("8bit");
    let mut caps = ep::mock::MockHost::full_caps();
    if let Some(w) = karg(&cl, "emmc.mock_width").and_then(|s| s.parse::<u8>().ok()) {
        caps.max_bus_width = w.clamp(1, 8);
    }
    let mut h = ep::mock::MockHost::new(ep::mock::MockCard::new(mc), caps);
    h.tune_fails = fault.as_deref() == Some("tune");
    // Seed the user area from another disk (zero sectors are skipped: the model is sparse).
    if let Some(src) = karg(&cl, "emmc.mock_seed") {
        if let Some((_, d)) = super::disks().into_iter().find(|(n, _)| *n == src) {
            let n = d.capacity_sectors().min(mib << 11);
            let mut sec = [0u8; 512];
            for s in 0..n {
                if super::read_bytes(&d, s * 512, &mut sec).is_ok() && sec.iter().any(|&b| b != 0) {
                    h.card.set_sector(0, s, &sec);
                }
            }
            crate::println!("emmc: mock user area seeded from {src} ({n} sectors)");
        }
    }
    match ep::init(&mut h, &ep::InitConfig::default()) {
        Ok(card) => {
            let n = super::disks().iter().filter(|(n, _)| n.starts_with("mmcblk") && !n.contains("boot") && !n.contains('p')).count();
            register(&alloc::format!("mmcblk{n}"), "emmc", "(mock)", Dev { backend: Backend::Mock(Box::new(h)), card }, true);
        }
        Err(e) => crate::println!("emmc: mock bring-up failed at {:?}: {:?}", e.stage, e.error),
    }
}

// ---- /proc/emmc ---------------------------------------------------------------------------------------------------

fn life(v: u8) -> String {
    match ep::ExtCsd::life_time_percent_used(v) {
        Some(100) if v == 11 => String::from("exceeded"),
        Some(p) => alloc::format!("{}-{}% used", p - 10, p),
        None => String::from("not reported"),
    }
}

/// Text of /proc/emmc.
pub fn proc_read() -> String {
    let mut s = String::new();
    let devs = DEVS.lock().clone();
    if devs.is_empty() {
        s.push_str("no eMMC\n");
    }
    for i in &devs {
        let d = i.dev.lock();
        let c = &d.card;
        let (year, month) = c.cid.date(c.ext.map_or(0, |e| e.rev));
        let _ = writeln!(s, "{}:", i.name);
        let _ = writeln!(s, "  manufacturer: {} (mid {:#04x}, oid {:#04x})", c.cid.manufacturer(), c.cid.mid, c.cid.oid);
        let _ = writeln!(s, "  product: {} rev {}.{} serial {:#010x} date {}-{:02}", c.cid.product_name(), c.cid.prv >> 4, c.cid.prv & 15, c.cid.psn, year, month);
        let _ = writeln!(s, "  capacity: {} sectors ({} MiB), {} addressing", c.user_sectors, c.user_sectors >> 11, if c.sector_mode { "sector" } else { "byte" });
        let _ = writeln!(s, "  bus_width: {}{}", c.bus_width, if c.ddr { " (DDR)" } else { "" });
        let _ = writeln!(s, "  timing: {:?}", c.timing);
        let _ = writeln!(s, "  clock_hz: {}", c.clock);
        if let Some(e) = &c.ext {
            let _ = writeln!(s, "  ext_csd_rev: {}", e.rev);
            let _ = writeln!(s, "  boot_size_kib: {}", e.boot_bytes() >> 10);
            let _ = writeln!(s, "  rpmb_size_kib: {}", e.rpmb_bytes() >> 10);
            let _ = writeln!(s, "  life_time_est_a: {}", life(e.life_time_est_a));
            let _ = writeln!(s, "  life_time_est_b: {}", life(e.life_time_est_b));
            let _ = writeln!(s, "  pre_eol: {}", e.pre_eol_name());
            let _ = writeln!(s, "  cache_kib: {} ({})", e.cache_size_kib, if c.cache_on { "on" } else { "off" });
            let _ = writeln!(s, "  erase_group_sectors: {}  trim: {}  discard: {}", e.erase_group_sectors(), e.trim_supported() as u8, e.discard_supported() as u8);
            let _ = writeln!(s, "  partition_config: {:#04x}", e.partition_config);
        }
        let _ = writeln!(s, "  cmd23: {}", c.use_cmd23 as u8);
        let _ = writeln!(s, "  boot0_force_ro: {}", i.boot_ro[0].load(Ordering::Relaxed) as u8);
        let _ = writeln!(s, "  boot1_force_ro: {}", i.boot_ro[1].load(Ordering::Relaxed) as u8);
        let _ = writeln!(s, "  attempts: {}", c.attempts);
        if i.mock {
            let _ = writeln!(s, "  MOCK: RAM-backed protocol model, test only, not a real device");
        }
    }
    s
}

/// Writes to /proc/emmc: `force_ro <mmcblkNbootM> 0|1`, `trim <mmcblkN> <sector> <count>`, `flush <mmcblkN>`.
pub fn proc_write(b: &[u8]) -> Result<(), Errno> {
    // force_ro 0 unlocks the boot partitions for writing, trim erases data: root only (the node is 0600 as well)
    crate::cred::require_for(crate::cred::Cap::SysRawio, "emmc-ctl")?;
    let text = core::str::from_utf8(b).map_err(|_| EINVAL)?;
    let mut w = text.split_whitespace();
    let verb = w.next().ok_or(EINVAL)?;
    let target = w.next().ok_or(EINVAL)?;
    let devs = DEVS.lock().clone();
    match verb {
        "force_ro" => {
            let v = match w.next() {
                Some("0") => false,
                Some("1") => true,
                _ => return Err(EINVAL),
            };
            for i in &devs {
                for b in 0..2 {
                    if target == alloc::format!("{}boot{}", i.name, b) {
                        i.boot_ro[b].store(v, Ordering::Relaxed);
                        return Ok(());
                    }
                }
            }
            Err(ENODEV)
        }
        "trim" | "flush" => {
            let i = devs.iter().find(|i| i.name == target).ok_or(ENODEV)?;
            if verb == "flush" {
                return i.dev.lock().adapt(|h, c| ep::io::flush_cache(h, c)).map_err(errno);
            }
            let s: u64 = w.next().and_then(|x| x.parse().ok()).ok_or(EINVAL)?;
            let n: u64 = w.next().and_then(|x| x.parse().ok()).ok_or(EINVAL)?;
            i.dev.lock().adapt(|h, c| ep::io::erase(h, c, ep::cmd::EraseKind::Trim, s, n)).map_err(errno)
        }
        _ => Err(EINVAL),
    }
}
