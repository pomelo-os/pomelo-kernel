// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! I2C subsystem: numbered adapters (i2c-0..N) around the `i2c-core` controller state machines (BCM2835/BCM2711 BSC and
//! Synopsys DesignWare), the interrupt hook of the BSC, GPIO muxing / bus recovery for the Pi's i2c1 pins, statistics for
//! `/proc/i2c`, and a registry of the client nodes the device tree names.  The user-space face is `i2cdev.rs` (/dev/i2c-N).
//!
//! Boot cost: `probe` only reads the platform description and registers adapters in the PENDING state; the controller is
//! mapped and programmed on its first transfer, which happens in the touch thread / a user process, after init started.
//! NOT verified on real hardware: QEMU `virt` has no BSC or DesignWare block; the register sequences are exercised only against
//! the mock register files in the `i2c-core` host tests.

use crate::errno::*;
use crate::platform::Platform;
use crate::sched::WaitQueue;
use crate::sync::Spinlock;
use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use i2c_core::{Env, I2cBus, I2cError, Msg, Pins, Regs, bsc, bus_speed, dw};

/// Failure of a kernel-side transfer: the bus said no, or the caller was interrupted waiting for the bus.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum XErr {
    Bus(I2cError),
    Intr,
}

impl XErr {
    pub fn errno(self) -> Errno {
        match self {
            XErr::Bus(e) => Errno(e.errno()),
            XErr::Intr => EINTR,
        }
    }
}

// ---- register access, time, interrupts ----------------------------------------------------------------------------

struct Mmio(u64);

impl Regs for Mmio {
    fn rd(&mut self, off: u32) -> u32 {
        // SAFETY: `self.0` is the base of a device mapping made by `ioremap` of the controller's register block, `off` is a
        // register offset of that block (all callers use the constants of the controller modules); aligned 32-bit access.
        unsafe { core::ptr::read_volatile((self.0 + off as u64) as *const u32) }
    }
    fn wr(&mut self, off: u32, val: u32) {
        // SAFETY: as in `rd`.
        unsafe { core::ptr::write_volatile((self.0 + off as u64) as *mut u32, val) }
    }
}

static IRQ_WQ: WaitQueue = WaitQueue::new();
static IRQ_FIRED: AtomicBool = AtomicBool::new(false);
static IRQS: Spinlock<Vec<(u32, u64)>> = Spinlock::new(Vec::new());
pub static IRQ_COUNT: AtomicU64 = AtomicU64::new(0);

struct KEnv {
    irq: bool,
}

impl Env for KEnv {
    fn now_us(&mut self) -> u64 {
        crate::sched::now_ns() / 1000
    }
    fn wait(&mut self, max_us: u32) {
        if self.irq {
            let deadline = crate::timer::now() + crate::timer::frequency() / 1_000_000 * max_us as u64;
            let _ = IRQ_WQ.wait_until(Some(deadline), || if IRQ_FIRED.swap(false, Ordering::AcqRel) { Some(()) } else { None });
        } else {
            crate::sched::yield_now();
        }
    }
}

/// GIC dispatch: is `id` the interrupt of a BSC we enabled?
pub fn is_irq(id: u32) -> bool {
    IRQS.lock().iter().any(|e| e.0 == id)
}

/// BSC interrupt: mask its sources (the state machine re-arms them when it waits again) and wake the waiter.
pub fn irq(id: u32) {
    for &(i, base) in IRQS.lock().iter() {
        if i == id {
            let mut m = Mmio(base);
            let c = m.rd(bsc::C);
            m.wr(bsc::C, c & !(bsc::C_INTR | bsc::C_INTT | bsc::C_INTD));
        }
    }
    IRQ_COUNT.fetch_add(1, Ordering::Relaxed);
    IRQ_FIRED.store(true, Ordering::Release);
    IRQ_WQ.wake_all();
}

// ---- GPIO mux and bus recovery of the Pi's i2c1 (GPIO2 = SDA, GPIO3 = SCL) -------------------------------------------

const GPFSEL0: u32 = 0x00;
const GPCLR0: u32 = 0x28;
const GPLEV0: u32 = 0x34;

fn spin_us(us: u32) {
    let end = crate::timer::now() + crate::timer::frequency() / 1_000_000 * us as u64;
    while crate::timer::now() < end {
        core::hint::spin_loop();
    }
}

struct GpioPins {
    g: Mmio,
}

impl GpioPins {
    fn fsel(&mut self, pin: u32, mode: u32) {
        let (o, sh) = (GPFSEL0 + (pin / 10) * 4, (pin % 10) * 3);
        let v = self.g.rd(o);
        self.g.wr(o, (v & !(7 << sh)) | (mode << sh));
    }
    fn mux_i2c(&mut self) {
        self.fsel(2, 4); // ALT0
        self.fsel(3, 4);
    }
}

impl Pins for GpioPins {
    fn set_scl(&mut self, high: bool) {
        if high {
            self.fsel(3, 0); // input: the pull-up lifts the line (open drain emulation)
        } else {
            self.g.wr(GPCLR0, 1 << 3);
            self.fsel(3, 1);
        }
    }
    fn set_sda(&mut self, high: bool) {
        if high {
            self.fsel(2, 0);
        } else {
            self.g.wr(GPCLR0, 1 << 2);
            self.fsel(2, 1);
        }
    }
    fn sda(&mut self) -> bool {
        self.g.rd(GPLEV0) & (1 << 2) != 0
    }
    fn delay_us(&mut self, us: u32) {
        spin_us(us);
    }
}

/// BSC plus (on the Pi's i2c1) the GPIO block for bus recovery.
struct KBsc {
    inner: bsc::Bsc<Mmio, KEnv>,
    gpio: Option<u64>,
}

impl I2cBus for KBsc {
    fn transfer(&mut self, msgs: &mut [Msg]) -> Result<(), I2cError> {
        self.inner.transfer(msgs)
    }
    fn recover(&mut self) -> Result<(), I2cError> {
        let Some(g) = self.gpio else { return Err(I2cError::Invalid) };
        let mut p = GpioPins { g: Mmio(g) };
        let half = (500_000 / self.inner.speed_hz()).max(2); // half a period, microseconds
        let r = i2c_core::recover_bus(&mut p, half);
        p.mux_i2c();
        r
    }
    fn speed_hz(&self) -> u32 {
        self.inner.speed_hz()
    }
    fn functionality(&self) -> u32 {
        self.inner.functionality()
    }
    fn name(&self) -> &str {
        self.inner.name()
    }
}

// ---- adapters -------------------------------------------------------------------------------------------------------

#[derive(Clone, Copy)]
enum Pending {
    Bsc { start: u64, len: u64, speed: u32, irq: u32 },
    Dw { start: u64, len: u64, speed: u32 },
}

struct Slot {
    bus: Option<Box<dyn I2cBus>>,
    taken: bool,
    pending: Option<Pending>,
    failed: bool,
}

pub struct Stats {
    pub transfers: AtomicU64,
    /// by class: AddrNack, DataNack, ArbLost, Timeout, Bus, Invalid
    pub errs: [AtomicU64; 6],
    pub retries: AtomicU64,
    pub total_us: AtomicU64,
    pub last_us: AtomicU64,
    pub recoveries: AtomicU64,
    pub last_err: Spinlock<Option<String>>,
}

impl Default for Stats {
    fn default() -> Self {
        Stats {
            transfers: AtomicU64::new(0),
            errs: [const { AtomicU64::new(0) }; 6],
            retries: AtomicU64::new(0),
            total_us: AtomicU64::new(0),
            last_us: AtomicU64::new(0),
            recoveries: AtomicU64::new(0),
            last_err: Spinlock::new(None),
        }
    }
}

pub struct Adapter {
    pub id: usize,
    pub name: String,
    pub speed: AtomicU32,
    pub func: AtomicU32,
    /// "irq", "poll" or "mock"
    pub mode: Spinlock<&'static str>,
    slot: Spinlock<Slot>,
    wq: WaitQueue,
    pub st: Stats,
    /// (address, driver) that own a client address: I2C_SLAVE on it fails with EBUSY.
    pub claims: Spinlock<Vec<(u16, &'static str)>>,
}

static ADAPTERS: Spinlock<Vec<Arc<Adapter>>> = Spinlock::new(Vec::new());
/// Client nodes of the device tree: (adapter id, address, kind 1 Goodix / 2 FocalTech).
pub static CLIENTS: Spinlock<Vec<(usize, u16, u8)>> = Spinlock::new(Vec::new());
static NOIRQ: AtomicBool = AtomicBool::new(false);
static CLK_OVERRIDE: AtomicU32 = AtomicU32::new(0);

pub fn get(id: usize) -> Option<Arc<Adapter>> {
    ADAPTERS.lock().iter().find(|a| a.id == id).cloned()
}

pub fn list() -> Vec<Arc<Adapter>> {
    ADAPTERS.lock().clone()
}

fn add(name: String, slot: Slot, speed: u32, func: u32, mode: &'static str) -> Arc<Adapter> {
    let mut l = ADAPTERS.lock();
    let id = l.len();
    let a = Arc::new(Adapter {
        id,
        name,
        speed: AtomicU32::new(speed),
        func: AtomicU32::new(func),
        mode: Spinlock::new(mode),
        slot: Spinlock::new(slot),
        wq: WaitQueue::new(),
        st: Stats::default(),
        claims: Spinlock::new(Vec::new()),
    });
    l.push(a.clone());
    a
}

/// Register an already built bus (the mock; a future platform driver).
pub fn register_bus(name: &str, bus: Box<dyn I2cBus>, mode: &'static str) -> Arc<Adapter> {
    let (s, f) = (bus.speed_hz(), bus.functionality());
    add(String::from(name), Slot { bus: Some(bus), taken: false, pending: None, failed: false }, s, f, mode)
}

/// Boot time: only reads the platform and the command line.  No register is touched.
pub fn probe(p: &Platform) {
    let t0 = crate::timer::now();
    {
        let c = crate::platform::CMDLINE.lock();
        for w in c.split_ascii_whitespace() {
            if w == "i2c.noirq" || w == "i2c.noirq=1" {
                NOIRQ.store(true, Ordering::Relaxed);
            } else if let Some(v) = w.strip_prefix("i2c.clk=") {
                CLK_OVERRIDE.store(v.parse().unwrap_or(0), Ordering::Relaxed);
            }
        }
    }
    for c in &p.i2c[..p.ni2c] {
        let speed = bus_speed(c.clock_hz);
        let (pending, func, kind) = if c.designware {
            (Pending::Dw { start: c.region.start, len: c.region.len, speed }, i2c_core::func::I2C | i2c_core::func::TEN_BIT_ADDR, "designware-i2c")
        } else {
            (Pending::Bsc { start: c.region.start, len: c.region.len, speed, irq: if NOIRQ.load(Ordering::Relaxed) { 0 } else { c.irq } }, i2c_core::func::I2C, "bcm2835-i2c")
        };
        let a = add(alloc::format!("{kind}@{:#x}", c.region.start), Slot { bus: None, taken: false, pending: Some(pending), failed: false }, speed, func, "pending");
        let _ = a;
    }
    {
        let mut cl = CLIENTS.lock();
        for c in &p.i2c_clients[..p.ni2c_clients] {
            cl.push((c.ctl as usize, c.addr, c.kind));
        }
    }
    let us = (crate::timer::now() - t0) * 1_000_000 / crate::timer::frequency().max(1);
    if p.ni2c > 0 {
        crate::println!("i2c: [{} ms] {} adapter(s), {} client node(s) from the device tree, registered in {} us (controllers are initialised on first use)", crate::sched::now_ns() / 1_000_000, p.ni2c, p.ni2c_clients, us);
    }
}

fn build(p: Pending) -> Result<(Box<dyn I2cBus>, &'static str), Errno> {
    use crate::mm::paging::ioremap;
    match p {
        Pending::Bsc { start, len, speed, irq } => {
            let base = ioremap(start, len.max(0x100)).map_err(|_| ENOMEM)?;
            // the Pi's i2c1 (…804000) shares GPIO2/3 with the pin controller 0x604000 below it
            let gpio = if start & 0xff_ffff == 0x80_4000 { ioremap(start - 0x60_4000, 0x100).ok() } else { None };
            if let Some(g) = gpio {
                GpioPins { g: Mmio(g) }.mux_i2c();
            }
            let irq_on = irq != 0 && crate::gic::enable_spi(irq);
            if irq_on {
                let mut l = IRQS.lock();
                if !l.iter().any(|e| e.1 == base) {
                    l.push((irq, base));
                }
            }
            let clk = match CLK_OVERRIDE.load(Ordering::Relaxed) {
                0 => 150_000_000,
                v => v,
            };
            let inner = bsc::Bsc::new(Mmio(base), KEnv { irq: irq_on }, clk, speed);
            Ok((Box::new(KBsc { inner, gpio }), if irq_on { "irq" } else { "poll" }))
        }
        Pending::Dw { start, len, speed } => {
            let base = ioremap(start, len.max(0x100)).map_err(|_| ENOMEM)?;
            let clk = match CLK_OVERRIDE.load(Ordering::Relaxed) {
                0 => 100_000_000,
                v => v,
            };
            Ok((Box::new(dw::DesignWare::new(Mmio(base), KEnv { irq: false }, clk, speed)), "poll"))
        }
    }
}

impl Adapter {
    /// Run `f` with exclusive use of the bus (waits for another user; builds the controller on first use).
    fn with_bus<R>(&self, f: impl FnOnce(&mut dyn I2cBus) -> R) -> Result<R, XErr> {
        let got = self.wq.wait_until(None, || {
            let mut s = self.slot.lock();
            if s.taken {
                None
            } else {
                s.taken = true;
                Some((s.bus.take(), s.pending, s.failed))
            }
        });
        let Ok((bus, pending, failed)) = got else { return Err(XErr::Intr) };
        let mut bus = match (bus, pending) {
            (Some(b), _) => Some(b),
            (None, Some(p)) if !failed => match build(p) {
                Ok((b, mode)) => {
                    *self.mode.lock() = mode;
                    self.speed.store(b.speed_hz(), Ordering::Relaxed);
                    self.func.store(b.functionality(), Ordering::Relaxed);
                    crate::println!("i2c-{}: {} initialised ({} mode, {} Hz) [{} ms]", self.id, self.name, mode, b.speed_hz(), crate::sched::now_ns() / 1_000_000);
                    Some(b)
                }
                Err(e) => {
                    crate::println!("i2c-{}: cannot map controller: errno {}", self.id, e.0);
                    self.slot.lock().failed = true;
                    None
                }
            },
            _ => None,
        };
        let r = match bus.as_mut() {
            Some(b) => Ok(f(b.as_mut())),
            None => Err(XErr::Bus(I2cError::Bus)),
        };
        {
            let mut s = self.slot.lock();
            s.bus = bus;
            s.taken = false;
        }
        self.wq.wake_all();
        r
    }

    /// One transaction with up to `retries` retries of transient failures; statistics are kept.
    pub fn transfer(&self, msgs: &mut [Msg], retries: u32) -> Result<(), XErr> {
        let t0 = crate::sched::now_ns();
        let mut attempt = 0;
        let r = loop {
            let r = self.with_bus(|b| b.transfer(msgs))?;
            match r {
                Err(e) if e.transient() && attempt < retries => {
                    attempt += 1;
                    self.st.retries.fetch_add(1, Ordering::Relaxed);
                    // a stuck line: try the 9-clock recovery before the retry
                    if e == I2cError::Bus && self.with_bus(|b| b.recover()).is_ok_and(|x| x.is_ok()) {
                        self.st.recoveries.fetch_add(1, Ordering::Relaxed);
                    }
                }
                other => break other,
            }
        };
        let us = (crate::sched::now_ns() - t0) / 1000;
        self.st.transfers.fetch_add(1, Ordering::Relaxed);
        self.st.total_us.fetch_add(us, Ordering::Relaxed);
        self.st.last_us.store(us, Ordering::Relaxed);
        if let Err(e) = r {
            let k = match e {
                I2cError::AddrNack => 0,
                I2cError::DataNack => 1,
                I2cError::ArbLost => 2,
                I2cError::Timeout => 3,
                I2cError::Bus => 4,
                I2cError::Invalid => 5,
            };
            self.st.errs[k].fetch_add(1, Ordering::Relaxed);
            *self.st.last_err.lock() = Some(alloc::format!("{:?}", e));
        }
        r.map_err(XErr::Bus)
    }

    /// SMBus transaction emulated on plain I2C transfers (statistics are kept per underlying transfer).
    pub fn smbus(&self, addr: u16, ten: bool, rw: u8, cmd: u8, size: u32, data: &mut [u8; 34]) -> Result<(), XErr> {
        struct Via<'a>(&'a Adapter);
        impl I2cBus for Via<'_> {
            fn transfer(&mut self, msgs: &mut [Msg]) -> Result<(), I2cError> {
                match self.0.transfer(msgs, 0) {
                    Ok(()) => Ok(()),
                    Err(XErr::Bus(e)) => Err(e),
                    Err(XErr::Intr) => Err(I2cError::Bus),
                }
            }
            fn speed_hz(&self) -> u32 {
                self.0.speed.load(Ordering::Relaxed)
            }
            fn name(&self) -> &str {
                "smbus"
            }
        }
        i2c_core::smbus::smbus_xfer(&mut Via(self), addr, ten, rw, cmd, size, data).map_err(XErr::Bus)
    }

    pub fn claim(&self, addr: u16, who: &'static str) {
        self.claims.lock().push((addr, who));
    }

    pub fn claimed(&self, addr: u16) -> Option<&'static str> {
        self.claims.lock().iter().find(|c| c.0 == addr).map(|c| c.1)
    }
}

/// `/proc/i2c`
pub fn proc_text() -> String {
    use core::fmt::Write;
    let mut s = String::new();
    let l = list();
    let _ = writeln!(s, "adapters: {}", l.len());
    let _ = writeln!(s, "irq_count: {}", IRQ_COUNT.load(Ordering::Relaxed));
    for a in l {
        let n = a.st.transfers.load(Ordering::Relaxed);
        let tot = a.st.total_us.load(Ordering::Relaxed);
        let e: Vec<u64> = a.st.errs.iter().map(|x| x.load(Ordering::Relaxed)).collect();
        let _ = writeln!(s, "i2c-{}: {} speed {} Hz mode {} func {:#x}", a.id, a.name, a.speed.load(Ordering::Relaxed), *a.mode.lock(), a.func.load(Ordering::Relaxed));
        let _ = writeln!(
            s,
            "  transfers {} avg_us {} last_us {} retries {} recoveries {} errors: addr_nack {} data_nack {} arb_lost {} timeout {} bus {} invalid {} last_error {}",
            n,
            if n > 0 { tot / n } else { 0 },
            a.st.last_us.load(Ordering::Relaxed),
            a.st.retries.load(Ordering::Relaxed),
            a.st.recoveries.load(Ordering::Relaxed),
            e[0],
            e[1],
            e[2],
            e[3],
            e[4],
            e[5],
            a.st.last_err.lock().as_deref().unwrap_or("none")
        );
        for (b, addr, kind) in CLIENTS.lock().iter() {
            if *b == a.id {
                let _ = writeln!(s, "  device {:#04x} {} (device tree)", addr, if *kind == 1 { "goodix,gt911" } else { "focaltech ft5x06" });
            }
        }
        for (addr, who) in a.claims.lock().iter() {
            let _ = writeln!(s, "  device {:#04x} driver {}", addr, who);
        }
    }
    s
}
