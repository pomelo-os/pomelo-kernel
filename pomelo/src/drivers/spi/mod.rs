// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! SPI core: controller and device registry, a `spi_sync`-style message API, and `/dev/spidevB.C`
//! (dev.rs).  Controllers: a software loopback (`loopback.rs`, for tests) and a polled Synopsys
//! DesignWare SSI (`dw.rs`); firmware-described devices (`SpiSerialBusV2`) come from `acpi.rs`.
//!
//! NOT implemented on purpose: SPI flash / PCH SPI controller (Intel "SPI" BIOS flash, SPI NOR)
//! access.  Writing a firmware flash can brick a machine, so there is no driver that touches
//! those controllers and nothing here may be pointed at them.
//!
//! UNTESTED ON REAL HARDWARE: the DesignWare driver is verified only on a software register model.
//! References: include/linux/spi/spi.h, drivers/spi/spi.c, spi-dw-core.c, spidev.c.

pub mod acpi;
pub mod dev;
pub mod dw;
pub mod loopback;
pub mod selftest;

use crate::drivers::devreg::{self, DeviceInfo};
use crate::errno::*;
use crate::sync::Spinlock;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

pub const MODE_CPHA: u32 = 0x01;
pub const MODE_CPOL: u32 = 0x02;
pub const MODE_CS_HIGH: u32 = 0x04;
pub const MODE_LSB_FIRST: u32 = 0x08;
pub const MODE_3WIRE: u32 = 0x10;
pub const MODE_LOOP: u32 = 0x20;
pub const MODE_NO_CS: u32 = 0x40;

/// Most transfers per message, bytes per transfer and bytes per message.
pub const MAX_XFERS: usize = 128;
pub const MAX_XFER: usize = 65536;
/// Total delay one message may spend (microseconds): the caller spins.
const MAX_DELAY_US: u32 = 100_000;

/// What a device asks of the controller.
#[derive(Clone, Copy, Debug)]
pub struct Cfg {
    pub mode: u32,
    pub bits: u8,
    pub speed_hz: u32,
}

/// One transfer.  `tx` is sent (zeros when `None`), `rx` is filled when present; both are `len` bytes.
#[derive(Clone, Debug, Default)]
pub struct Xfer {
    pub tx: Option<Vec<u8>>,
    pub rx: Option<Vec<u8>>,
    pub len: usize,
    /// 0 = the device's default.
    pub speed_hz: u32,
    pub bits: u8,
    pub delay_us: u16,
    pub cs_change: bool,
    /// Speed the controller really used (diagnostics).
    pub effective_speed: u32,
}

impl Xfer {
    pub fn both(d: &[u8]) -> Xfer {
        Xfer { tx: Some(d.to_vec()), rx: Some(alloc::vec![0; d.len()]), len: d.len(), ..Default::default() }
    }
    pub fn write(d: &[u8]) -> Xfer {
        Xfer { tx: Some(d.to_vec()), len: d.len(), ..Default::default() }
    }
    pub fn read(n: usize) -> Xfer {
        Xfer { rx: Some(alloc::vec![0; n]), len: n, ..Default::default() }
    }
    pub fn tx_at(&self, i: usize) -> u8 {
        self.tx.as_ref().and_then(|t| t.get(i)).copied().unwrap_or(0)
    }
    pub fn put_rx(&mut self, i: usize, v: u8) {
        if let Some(r) = self.rx.as_mut() {
            if let Some(b) = r.get_mut(i) {
                *b = v;
            }
        }
    }
}

pub trait Controller: Send + Sync {
    fn name(&self) -> String;
    fn num_cs(&self) -> u16;
    fn max_speed_hz(&self) -> u32;
    fn min_speed_hz(&self) -> u32 {
        0
    }
    fn bits_range(&self) -> (u8, u8) {
        (4, 16)
    }
    /// `MODE_*` bits the controller can do.
    fn mode_bits(&self) -> u32 {
        MODE_CPOL | MODE_CPHA | MODE_CS_HIGH
    }
    fn parent_path(&self) -> String {
        String::from("/devices/platform")
    }
    fn set_cs(&self, cs: u16, active: bool, cfg: &Cfg);
    /// One transfer with chip select asserted.  `x.len` is a multiple of the word size.
    fn transfer(&self, cs: u16, cfg: &Cfg, x: &mut Xfer) -> Result<(), Errno>;
}

#[derive(Clone)]
pub struct SpiDevice {
    pub cs: u16,
    pub name: String,
    pub cfg: Cfg,
    /// A kernel driver owns it (no spidev node).
    pub bound: bool,
    /// Bus number << 8 | chip select, as in `/dev/spidevB.C`.
    pub minor: u16,
}

pub struct Bus {
    pub nr: u32,
    pub ctlr: Arc<dyn Controller>,
    xfer: Spinlock<()>,
    devs: Spinlock<Vec<SpiDevice>>,
}

static BUSES: Spinlock<Vec<Arc<Bus>>> = Spinlock::new(Vec::new());
static NEXT: AtomicU32 = AtomicU32::new(0);

pub fn buses() -> Vec<Arc<Bus>> {
    BUSES.lock().clone()
}

pub fn bus(nr: u32) -> Option<Arc<Bus>> {
    BUSES.lock().iter().find(|b| b.nr == nr).cloned()
}

pub fn add_controller(ctl: Arc<dyn Controller>) -> Arc<Bus> {
    let nr = NEXT.fetch_add(1, Ordering::Relaxed);
    let b = Arc::new(Bus { nr, ctlr: ctl, xfer: Spinlock::new(()), devs: Spinlock::new(Vec::new()) });
    BUSES.lock().push(b.clone());
    println!("spi: master spi{}: {} ({} chip selects, max {} Hz)", nr, b.ctlr.name(), b.ctlr.num_cs(), b.ctlr.max_speed_hz());
    devreg::register(DeviceInfo::new(&alloc::format!("{}/spi_master/spi{}", b.ctlr.parent_path(), nr), "spi_master").attr("name", b.ctlr.name()));
    b
}

pub fn shutdown() {
    *BUSES.lock() = Vec::new();
    acpi::shutdown();
    selftest::shutdown();
}

pub fn boot_args(cmdline: &str) {
    for w in cmdline.split_ascii_whitespace() {
        if let Some(v) = w.strip_prefix("spi.dw_clock=") {
            acpi::set_clock(v);
        }
        if let Some(v) = w.strip_prefix("spi.selftest=") {
            selftest::request(v);
        }
    }
}

pub fn selftest_args() {
    selftest::run_requested();
}

fn words(bits: u8) -> usize {
    match bits {
        0..=8 => 1,
        9..=16 => 2,
        _ => 4,
    }
}

impl Bus {
    /// Record a device; clients without a kernel driver (`bound` false) get `/dev/spidevB.C`.
    pub fn add_device(&self, cs: u16, name: &str, cfg: Cfg, bound: bool) -> Result<(), Errno> {
        let c = &self.ctlr;
        let (lo, hi) = c.bits_range();
        if cs >= c.num_cs() || cfg.mode & !(c.mode_bits() | MODE_LSB_FIRST | MODE_NO_CS) != 0 || cfg.bits < lo || cfg.bits > hi {
            return Err(EINVAL);
        }
        let minor = ((self.nr as u16) << 8) | cs;
        let d = SpiDevice { cs, name: name.into(), cfg, bound, minor };
        {
            let mut v = self.devs.lock();
            if v.iter().any(|x| x.cs == cs) {
                return Err(EBUSY);
            }
            v.push(d);
        }
        let path = alloc::format!("{}/spi_master/spi{}/spi{}.{}", c.parent_path(), self.nr, self.nr, cs);
        devreg::register(DeviceInfo::new(&path, "spi").attr("modalias", name).env("MODALIAS", alloc::format!("spi:{name}")));
        if !bound {
            let node = alloc::format!("spidev{}.{}", self.nr, cs);
            devreg::register(DeviceInfo::new(&alloc::format!("{path}/spidev/{node}"), "spidev").node(&node, 153, (self.nr << 4) | cs as u32, false, 0o600, 0));
            if let Err(e) = crate::fs::ramfs::add_spidev_node(self.nr, cs as u32, minor as u32) {
                println!("spi: cannot create /dev/{node} (errno {})", e.0);
            }
        }
        Ok(())
    }

    pub fn devices(&self) -> Vec<SpiDevice> {
        self.devs.lock().clone()
    }

    pub fn device_by_minor(minor: u32) -> Option<(Arc<Bus>, SpiDevice)> {
        let b = bus(minor >> 8)?;
        let d = b.devs.lock().iter().find(|d| d.cs as u32 == minor & 0xff).cloned()?;
        Some((b, d))
    }

    /// Write `w`, then read `n` bytes, in one message.
    pub fn write_then_read(&self, cs: u16, cfg: &Cfg, w: &[u8], n: usize) -> Result<Vec<u8>, Errno> {
        let mut x = [Xfer::write(w), Xfer::read(n)];
        self.sync(cs, cfg, &mut x)?;
        Ok(x[1].rx.take().unwrap_or_default())
    }

    /// `spi_sync`: validate everything, then run the transfers with the chip select asserted.  A
    /// transfer with `cs_change` releases (and re-asserts) the chip select after it; on the last
    /// one it leaves the chip selected.  An error always releases it.
    pub fn sync(&self, cs: u16, base: &Cfg, xfers: &mut [Xfer]) -> Result<(), Errno> {
        let c = &self.ctlr;
        if xfers.is_empty() || xfers.len() > MAX_XFERS || cs >= c.num_cs() {
            return Err(EINVAL);
        }
        if base.mode & !(c.mode_bits() | MODE_LSB_FIRST | MODE_NO_CS) != 0 || base.mode & MODE_LSB_FIRST != 0 && c.mode_bits() & MODE_LSB_FIRST == 0 {
            return Err(EINVAL);
        }
        let (bmin, bmax) = c.bits_range();
        let (mut total, mut delay) = (0usize, 0u32);
        let mut cfgs = Vec::with_capacity(xfers.len());
        for x in xfers.iter() {
            let bits = if x.bits != 0 { x.bits } else if base.bits != 0 { base.bits } else { 8 };
            let speed = if x.speed_hz == 0 { base.speed_hz } else { x.speed_hz };
            let sized = x.tx.as_ref().is_none_or(|t| t.len() == x.len) && x.rx.as_ref().is_none_or(|r| r.len() == x.len);
            if bits < bmin || bits > bmax || x.len > MAX_XFER || !sized || x.len % words(bits) != 0 {
                return Err(EINVAL);
            }
            total += x.len;
            delay += x.delay_us as u32;
            if total > MAX_XFER || delay > MAX_DELAY_US {
                return Err(EINVAL);
            }
            let speed = if speed == 0 || speed > c.max_speed_hz() { c.max_speed_hz() } else { speed };
            if speed < c.min_speed_hz() {
                return Err(EINVAL);
            }
            cfgs.push(Cfg { mode: base.mode, bits, speed_hz: speed });
        }
        let _g = self.xfer.lock();
        let first = cfgs[0];
        let mut asserted = false;
        let mut res = Ok(());
        let n = xfers.len();
        for (i, x) in xfers.iter_mut().enumerate() {
            if !asserted && base.mode & MODE_NO_CS == 0 {
                c.set_cs(cs, true, &first);
                asserted = true;
            }
            if x.len > 0 {
                if let Err(e) = c.transfer(cs, &cfgs[i], x) {
                    res = Err(e);
                    break;
                }
            }
            if x.delay_us > 0 {
                spin_us(x.delay_us as u64);
            }
            if x.cs_change && i + 1 < n && asserted {
                c.set_cs(cs, false, &first);
                asserted = false;
            }
        }
        let keep = res.is_ok() && xfers[n - 1].cs_change;
        if asserted && !keep {
            c.set_cs(cs, false, &first);
        }
        res
    }
}

/// Busy wait: transfers run with interrupts off, there is nothing to sleep on.
pub fn spin_us(us: u64) {
    let hz = crate::drivers::tsc_hz();
    let start = crate::arch::cpu::rdtsc();
    let cycles = (hz as u128 * us as u128 / 1_000_000) as u64;
    while crate::arch::cpu::rdtsc().wrapping_sub(start) < cycles {
        core::hint::spin_loop();
    }
}
