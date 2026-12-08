// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! `spi.selftest=1|acpi`: the core on the software controller and the DesignWare driver on a
//! register model.  `acpi` also registers the software controller as ACPI device `\_SB.SPI0`
//! (tools/acpi/i2cgpio.asl) and enumerates its clients, for /dev/spidev tests in user space.

use super::*;
use super::dw::{self, DwSpi, Ip};
use crate::drivers::gpio::Regs;
use alloc::collections::VecDeque;

static REQUEST: Spinlock<Option<String>> = Spinlock::new(None);
static KEEP: Spinlock<Option<Arc<Bus>>> = Spinlock::new(None);

pub fn request(v: &str) {
    if v != "0" {
        *REQUEST.lock() = Some(v.into());
    }
}

pub fn shutdown() {
    *KEEP.lock() = None;
}

struct Check {
    ok: u32,
    bad: u32,
}

impl Check {
    fn ck(&mut self, name: &str, cond: bool) {
        if cond {
            self.ok += 1;
        } else {
            self.bad += 1;
            println!("spi-selftest: FAIL {name}");
        }
    }
}

// ---------------------------------------------------------------------------------------------
// DesignWare SSI register model
// ---------------------------------------------------------------------------------------------

struct M {
    cr0: u32,
    en: u32,
    ser: u32,
    baud: u32,
    txftlr: u32,
    txf: VecDeque<u32>,
    rxf: VecDeque<u32>,
    risr: u32,
    /// Rules the driver broke (writes at the wrong time, odd divider, ...).
    violations: u32,
    /// What the hardware was configured with when words were shifted: (cr0, baud, ser).
    shifted: Vec<(u32, u32, u32)>,
}

struct DwModel {
    m: Spinlock<M>,
    depth: u32,
    ncs: u32,
    ip: Ip,
    dfs32: bool,
    stuck: bool,
    absent: bool,
}

impl DwModel {
    fn new(ip: Ip, dfs32: bool) -> DwModel {
        DwModel {
            m: Spinlock::new(M { cr0: 0, en: 0, ser: 0, baud: 0, txftlr: 0, txf: VecDeque::new(), rxf: VecDeque::new(), risr: 0, violations: 0, shifted: Vec::new() }),
            depth: 16,
            ncs: 4,
            ip,
            dfs32,
            stuck: false,
            absent: false,
        }
    }

    fn dfs_mask(&self) -> u32 {
        match (self.ip, self.dfs32) {
            (Ip::Pssi, false) => 0xf,
            (Ip::Pssi, true) => 0x1f << 16,
            (Ip::Hssi, _) => 0x1f,
        }
    }

    /// Shift every queued word: the "slave" answers with the complement (or the word itself in loop mode).
    fn shift(&self, m: &mut M) {
        if m.en == 0 || m.ser == 0 || self.stuck {
            return;
        }
        let (srl, off) = match self.ip {
            Ip::Pssi => (1 << 11, if self.dfs32 { 16 } else { 0 }),
            Ip::Hssi => (1 << 13, 0),
        };
        let bits = ((m.cr0 >> off) & 0x1f) + 1;
        let mask = if bits >= 32 { !0 } else { (1u32 << bits) - 1 };
        while let Some(w) = m.txf.pop_front() {
            m.shifted.push((m.cr0, m.baud, m.ser));
            let r = if m.cr0 & srl != 0 { w & mask } else { !w & mask };
            if m.rxf.len() as u32 >= self.depth {
                m.risr |= dw::INT_RXOI;
            } else {
                m.rxf.push_back(r);
            }
        }
    }
}

impl Regs for DwModel {
    fn read(&self, off: u32) -> u32 {
        if self.absent {
            return !0;
        }
        let mut m = self.m.lock();
        match off {
            dw::CTRLR0 => m.cr0,
            dw::SSIENR => m.en,
            dw::SER => m.ser,
            dw::BAUDR => m.baud,
            dw::TXFTLR => m.txftlr,
            dw::IMR => 0,
            dw::TXFLR => m.txf.len() as u32,
            dw::RXFLR => {
                self.shift(&mut m);
                m.rxf.len() as u32
            }
            dw::SR => {
                self.shift(&mut m);
                (!m.txf.is_empty()) as u32 | 2 | 4 | ((!m.rxf.is_empty()) as u32) << 3
            }
            dw::RISR => m.risr,
            dw::ICR => {
                m.risr = 0;
                0
            }
            dw::VERSION => 0x3230_302a,
            dw::DR => match m.rxf.pop_front() {
                Some(w) => w,
                None => {
                    m.risr |= dw::INT_RXUI;
                    0
                }
            },
            _ => 0,
        }
    }
    fn write(&self, off: u32, v: u32) {
        let mut m = self.m.lock();
        match off {
            dw::CTRLR0 => {
                if m.en != 0 {
                    m.violations += 1; // only writable while the block is disabled
                } else {
                    m.cr0 = v & (self.dfs_mask() | (0xff << 4) | (1 << 11) | (1 << 13) | (1 << 31));
                    if self.ip == Ip::Pssi {
                        m.cr0 &= !(1 << 13);
                    }
                }
            }
            dw::SSIENR => {
                if v & 1 == 0 {
                    m.txf.clear();
                    m.rxf.clear();
                }
                m.en = v & 1;
            }
            dw::SER => m.ser = v & ((1 << self.ncs) - 1),
            dw::BAUDR => {
                if m.en != 0 || v & 1 != 0 || v == 0 {
                    m.violations += 1;
                }
                m.baud = v & 0xfffe;
            }
            dw::TXFTLR => m.txftlr = v & (self.depth - 1),
            dw::DR => {
                if m.en != 0 && !self.stuck {
                    if m.txf.len() as u32 >= self.depth {
                        m.risr |= dw::INT_TXOI;
                    } else {
                        m.txf.push_back(v);
                    }
                }
            }
            _ => {}
        }
    }
}

fn test_dw(c: &mut Check, ip: Ip, dfs32: bool, name: &str) {
    let model = Arc::new(DwModel::new(ip, dfs32));
    let ctlr = match DwSpi::new(model.clone(), ip, 100_000_000, "/devices/platform") {
        Ok(d) => Arc::new(d),
        Err(e) => {
            c.ck(&alloc::format!("{name}: probe (errno {})", e.0), false);
            return;
        }
    };
    c.ck(&alloc::format!("{name}: chip selects and FIFO depth detected"), ctlr.num_cs() == 4 && ctlr.fifo_len() == 16);
    c.ck(&alloc::format!("{name}: version text"), ctlr.version_text() == "2.00");
    let want_max = if ip == Ip::Hssi || dfs32 { 32 } else { 16 };
    c.ck(&alloc::format!("{name}: bits per word range"), ctlr.bits_range() == (4, want_max));
    let bus = Arc::new(Bus { nr: 99, ctlr: ctlr.clone(), xfer: Spinlock::new(()), devs: Spinlock::new(Vec::new()) });
    let cfg = Cfg { mode: MODE_CPOL | MODE_CPHA, bits: 8, speed_hz: 10_000_000 };
    // 64 bytes: four FIFO loads; the model answers with the complement.
    let data: Vec<u8> = (0..64u32).map(|i| (i * 7 + 3) as u8).collect();
    let mut x = [Xfer::both(&data)];
    let r = bus.sync(2, &cfg, &mut x);
    c.ck(&alloc::format!("{name}: 64 byte transfer through a 16 entry FIFO"), r.is_ok() && x[0].rx.as_ref().is_some_and(|rx| rx.iter().zip(&data).all(|(a, b)| *a == !*b)));
    {
        let m = model.m.lock();
        let (cr0, baud, ser) = *m.shifted.last().unwrap_or(&(0, 0, 0));
        let (cpha, cpol, mst) = if ip == Ip::Pssi { (1 << 6, 1 << 7, 0) } else { (1 << 8, 1 << 9, 1 << 31) };
        c.ck(&alloc::format!("{name}: CPOL/CPHA/MST in CTRLR0 and 8 bit frames"), cr0 & (cpha | cpol | mst) == cpha | cpol | mst && (cr0 >> if dfs32 && ip == Ip::Pssi { 16 } else { 0 }) & 0x1f == 7);
        c.ck(&alloc::format!("{name}: divider is even and gives at most 10 MHz"), baud == 10 && ser == 4);
        c.ck(&alloc::format!("{name}: chip select released afterwards"), m.ser == 0);
        c.ck(&alloc::format!("{name}: the driver never broke a register rule or overflowed the RX FIFO"), m.violations == 0 && m.risr == 0);
    }
    c.ck(&alloc::format!("{name}: effective speed reported"), x[0].effective_speed == 10_000_000);
    // 16 bit words, loop mode (the model returns the words unchanged).
    let cfg16 = Cfg { mode: MODE_LOOP, bits: 16, speed_hz: 1_000_000 };
    let mut x = [Xfer::both(&[0x34, 0x12, 0x78, 0x56, 0xff, 0xff])];
    let r = bus.sync(0, &cfg16, &mut x);
    c.ck(&alloc::format!("{name}: 16 bit words in shift-register loop mode"), r.is_ok() && x[0].rx.as_deref() == Some(&[0x34, 0x12, 0x78, 0x56, 0xff, 0xff][..]));
    let mut x = [Xfer::both(&[1, 2, 3])];
    c.ck(&alloc::format!("{name}: odd length for 16 bit words is refused"), bus.sync(0, &cfg16, &mut x) == Err(EINVAL));
    if want_max == 32 {
        let cfg32 = Cfg { mode: MODE_LOOP, bits: 32, speed_hz: 1_000_000 };
        let mut x = [Xfer::both(&[1, 2, 3, 4, 5, 6, 7, 8])];
        c.ck(&alloc::format!("{name}: 32 bit words"), bus.sync(0, &cfg32, &mut x).is_ok() && x[0].rx.as_deref() == Some(&[1, 2, 3, 4, 5, 6, 7, 8][..]));
    } else {
        let cfg32 = Cfg { mode: 0, bits: 32, speed_hz: 1_000_000 };
        c.ck(&alloc::format!("{name}: 32 bit words refused without DFS32"), bus.sync(0, &cfg32, &mut [Xfer::both(&[1, 2, 3, 4])]) == Err(EINVAL));
    }
    c.ck(&alloc::format!("{name}: write-only and read-only transfers"), bus.sync(1, &cfg, &mut [Xfer::write(&[1, 2, 3]), Xfer::read(5)]).is_ok());
    c.ck(&alloc::format!("{name}: speed below the divider range refused"), bus.sync(1, &Cfg { speed_hz: 100, ..cfg }, &mut [Xfer::read(1)]) == Err(EINVAL));
    // Broken hardware never hangs the caller.
    let mut stuck = DwModel::new(ip, dfs32);
    stuck.stuck = false;
    let stuck = Arc::new(stuck);
    if let Ok(d) = DwSpi::new(stuck.clone(), ip, 100_000_000, "/") {
        // Probed fine; now the FIFOs stop responding.
        let stuck2 = Arc::new(DwModel { stuck: true, ..DwModel::new(ip, dfs32) });
        let _ = d;
        let d2 = DwSpi::new(stuck2.clone(), ip, 100_000_000, "/");
        c.ck(&alloc::format!("{name}: a block that answers probe but never shifts"), d2.is_ok());
        if let Ok(d2) = d2 {
            let b = Bus { nr: 98, ctlr: Arc::new(d2), xfer: Spinlock::new(()), devs: Spinlock::new(Vec::new()) };
            c.ck(&alloc::format!("{name}: stuck transfer times out instead of hanging"), b.sync(0, &cfg, &mut [Xfer::both(&[1, 2, 3, 4])]) == Err(ETIMEDOUT));
            c.ck(&alloc::format!("{name}: chip select released after the error"), stuck2.m.lock().ser == 0);
        }
    }
    let absent = Arc::new(DwModel { absent: true, ..DwModel::new(ip, dfs32) });
    c.ck(&alloc::format!("{name}: absent block (all ones) is not probed"), DwSpi::new(absent, ip, 100_000_000, "/").is_err());
    let dead = Arc::new(DwModel { depth: 1, ..DwModel::new(ip, dfs32) });
    c.ck(&alloc::format!("{name}: block without a FIFO is not probed"), DwSpi::new(dead, ip, 100_000_000, "/").is_err());
}

// ---------------------------------------------------------------------------------------------
// Core on the software controller
// ---------------------------------------------------------------------------------------------

fn test_core(c: &mut Check, lb: &Arc<loopback::Loopback>, bus: &Arc<Bus>) {
    let _ = lb;
    let m0 = Cfg { mode: 0, bits: 8, speed_hz: 1_000_000 };
    let m3 = Cfg { mode: 3, bits: 8, speed_hz: 1_000_000 };
    let mut x = [Xfer::both(&[1, 2, 3, 0xaa])];
    c.ck("echo device returns what was sent", bus.sync(0, &m0, &mut x).is_ok() && x[0].rx.as_deref() == Some(&[1, 2, 3, 0xaa][..]));
    c.ck("mode 3 memory: read ID", bus.write_then_read(1, &m3, &[0x9f], 3).ok().as_deref() == Some(&[0x4d, 0x4c, 0x01][..]));
    c.ck("memory ignores the wrong mode (mode reaches the controller)", bus.write_then_read(1, &m0, &[0x9f], 3).ok().as_deref() == Some(&[0xff, 0xff, 0xff][..]));
    c.ck("memory write", bus.sync(1, &m3, &mut [Xfer::write(&[0x02, 0x10, 0xaa, 0xbb])]).is_ok());
    c.ck("memory read back", bus.write_then_read(1, &m3, &[0x03, 0x10], 2).ok().as_deref() == Some(&[0xaa, 0xbb][..]));
    let mut cc = Xfer::write(&[0x03, 0x10]);
    cc.cs_change = true;
    let mut x = [cc, Xfer::read(2)];
    c.ck("cs_change between transfers re-selects the chip (the command is lost)", bus.sync(1, &m3, &mut x).is_ok() && x[1].rx.as_deref() == Some(&[0xff, 0xff][..]));
    // Validation.
    c.ck("empty message refused", bus.sync(0, &m0, &mut []) == Err(EINVAL));
    c.ck("chip select beyond the controller refused", bus.sync(5, &m0, &mut [Xfer::read(1)]) == Err(EINVAL));
    c.ck("unsupported mode bits refused", bus.sync(0, &Cfg { mode: MODE_3WIRE, ..m0 }, &mut [Xfer::read(1)]) == Err(EINVAL));
    c.ck("bits per word 3 and 33 refused", bus.sync(0, &Cfg { bits: 3, ..m0 }, &mut [Xfer::read(1)]) == Err(EINVAL) && bus.sync(0, &Cfg { bits: 33, ..m0 }, &mut [Xfer::read(1)]) == Err(EINVAL));
    let mut bad = Xfer::both(&[1, 2, 3]);
    bad.len = 4;
    c.ck("buffer shorter than len refused", bus.sync(0, &m0, &mut [bad]) == Err(EINVAL));
    c.ck("16 bit words need an even length", bus.sync(0, &Cfg { bits: 16, ..m0 }, &mut [Xfer::both(&[1, 2, 3])]) == Err(EINVAL));
    c.ck("speed below the minimum refused", bus.sync(0, &Cfg { speed_hz: 500, ..m0 }, &mut [Xfer::read(1)]) == Err(EINVAL));
    let mut fast = [Xfer::read(1)];
    fast[0].speed_hz = 400_000_000;
    c.ck("speed above the maximum is clamped", bus.sync(0, &m0, &mut fast).is_ok() && fast[0].effective_speed == loopback::MAX_HZ);
    let mut big = Xfer::read(1);
    big.len = MAX_XFER + 1;
    big.rx = Some(alloc::vec![0; MAX_XFER + 1]);
    c.ck("transfer over the size limit refused", bus.sync(0, &m0, &mut [big]) == Err(EINVAL));
    c.ck("too many transfers refused", bus.sync(0, &m0, &mut (0..MAX_XFERS + 1).map(|_| Xfer::read(1)).collect::<Vec<_>>()) == Err(EINVAL));
    let mut d = Xfer::read(1);
    d.delay_us = 60_000;
    c.ck("message delays are bounded", bus.sync(0, &m0, &mut [d.clone(), d]) == Err(EINVAL));
    let mut x = [Xfer::both(&[0xff, 0xff])];
    x[0].bits = 12;
    c.ck("12 bit words keep 12 bits", bus.sync(0, &m0, &mut x).is_ok() && x[0].rx.as_deref() == Some(&[0xff, 0x0f][..]));
    let n0 = lb.selects.load(Ordering::Relaxed);
    let _ = bus.sync(0, &Cfg { mode: MODE_NO_CS, ..m0 }, &mut [Xfer::read(1)]);
    c.ck("MODE_NO_CS does not select the chip", lb.selects.load(Ordering::Relaxed) == n0);
    c.ck("devices: duplicate chip select refused, bad mode refused", {
        let d1 = bus.add_device(0, "dup", m0, false);
        let d2 = bus.add_device(1, "bad", Cfg { mode: MODE_3WIRE, ..m0 }, false);
        d1.is_err() && d2.is_err()
    });
}

pub fn run_requested() {
    let Some(arg) = REQUEST.lock().take() else { return };
    let mut c = Check { ok: 0, bad: 0 };
    test_dw(&mut c, Ip::Pssi, false, "dw-pssi");
    test_dw(&mut c, Ip::Pssi, true, "dw-pssi32");
    test_dw(&mut c, Ip::Hssi, true, "dw-hssi");
    let lb = loopback::Loopback::new();
    let bus = add_controller(lb.clone());
    if arg == "acpi" {
        c.ck("ACPI device \\_SB.SPI0 exists (inject tools/acpi/i2cgpio.aml)", acpi::note_path(bus.nr, "\\_SB.SPI0"));
        acpi::enumerate_clients();
        c.ck("SPI clients bound from ACPI", bus.devices().len() == 2 && bus.devices().iter().any(|d| d.cs == 1 && d.cfg.mode == 3 && d.cfg.speed_hz == 2_000_000));
    } else {
        let _ = bus.add_device(0, "echo", Cfg { mode: 0, bits: 8, speed_hz: 1_000_000 }, false);
        let _ = bus.add_device(1, "mem", Cfg { mode: 3, bits: 8, speed_hz: 2_000_000 }, false);
    }
    test_core(&mut c, &lb, &bus);
    *KEEP.lock() = Some(bus);
    println!("spi-selftest: {} checks passed, {} failed", c.ok, c.bad);
    println!("spi-selftest: {}", if c.bad == 0 { "PASSED" } else { "FAILED" });
}
