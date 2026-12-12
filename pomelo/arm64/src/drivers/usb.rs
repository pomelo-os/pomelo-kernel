// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! USB host for the Raspberry Pi 1-3: the Synopsys DesignWare USB 2.0 OTG core (`brcm,bcm2708-usb`, bus address 0x7e980000) in host
//! mode, internal-DMA, polled, one channel.  Just enough USB to type on a keyboard: root port, a USB 2.0 hub (the LAN9514 on a Pi 3 sits
//! between the core and every USB socket; low/full-speed devices behind it need split transactions), control transfers, and a HID boot
//! keyboard whose reports are turned into characters for the console (`console::push_rx`).
//!
//! Written from the DesignWare databook register layout and the public U-Boot / Linux dwc2 drivers' behaviour; tested on QEMU `raspi3b` only
//! (its dwc2 model has no hub with split transactions) - on a board this is unproven.  Everything is bounded by timeouts: a missing or
//! misbehaving controller costs the kernel thread some time and a log line, never the boot.  The log is deliberately chatty (one line per
//! stage) so that a photograph of the HDMI screen says where it stopped.

use crate::platform::{Platform, Soc};
use crate::sync::Spinlock;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{AtomicU64, Ordering};

static CFG: Spinlock<Option<(u64, u64)>> = Spinlock::new(None);
static BASE: AtomicU64 = AtomicU64::new(0);

pub fn probe(p: &Platform) {
    if let (Some(r), Soc::Bcm283x) = (p.usb, p.soc) {
        *CFG.lock() = Some((r.start, r.len));
    }
}

/// After init is spawned: the kernel thread that brings the controller up and then polls the keyboard.
pub fn start() {
    if CFG.lock().is_some() && crate::task::spawn_kthread(usb_thread).is_err() {
        crate::println!("usb: cannot start the kernel thread");
    }
}

// ---- registers -------------------------------------------------------------------------------------------------

const GAHBCFG: u64 = 0x008;
const GUSBCFG: u64 = 0x00c;
const GRSTCTL: u64 = 0x010;
const GINTSTS: u64 = 0x014;
const GINTMSK: u64 = 0x018;
const GRXFSIZ: u64 = 0x024;
const GNPTXFSIZ: u64 = 0x028;
const GSNPSID: u64 = 0x040;
const GHWCFG2: u64 = 0x048;
const HPTXFSIZ: u64 = 0x100;
const HCFG: u64 = 0x400;
const HFIR: u64 = 0x404;
const HFNUM: u64 = 0x408;
const HAINTMSK: u64 = 0x418;
const HPRT: u64 = 0x440;
const HC: u64 = 0x500; // channel 0: HCCHAR +0, HCSPLT +4, HCINT +8, HCINTMSK +0xc, HCTSIZ +0x10, HCDMA +0x14
const HCCHAR: u64 = HC;
const HCSPLT: u64 = HC + 0x04;
const HCINT: u64 = HC + 0x08;
const HCINTMSK: u64 = HC + 0x0c;
const HCTSIZ: u64 = HC + 0x10;
const HCDMA: u64 = HC + 0x14;

const INT_XFERCOMP: u32 = 1 << 0;
const INT_HALTED: u32 = 1 << 1;
const INT_AHBERR: u32 = 1 << 2;
const INT_STALL: u32 = 1 << 3;
const INT_NAK: u32 = 1 << 4;
const INT_ACK: u32 = 1 << 5;
const INT_NYET: u32 = 1 << 6;
const INT_XACTERR: u32 = 1 << 7;
const INT_BBLERR: u32 = 1 << 8;
const INT_FRMOVRUN: u32 = 1 << 9;
const INT_DATATGLERR: u32 = 1 << 10;

fn rd(off: u64) -> u32 {
    unsafe { read_volatile((BASE.load(Ordering::Relaxed) + off) as *const u32) }
}

fn wr(off: u64, v: u32) {
    unsafe { write_volatile((BASE.load(Ordering::Relaxed) + off) as *mut u32, v) }
}

fn udelay(us: u64) {
    let end = crate::timer::now() + crate::timer::frequency() / 1_000_000 * us;
    while crate::timer::now() < end {
        core::hint::spin_loop();
    }
}

fn msleep(ms: u64) {
    let _ = crate::sched::sleep_until(crate::timer::deadline_ms(ms));
}

/// Poll `f` every 100 us for up to `ms` milliseconds.
fn wait_for(ms: u64, f: impl Fn() -> bool) -> bool {
    let end = crate::timer::deadline_ms(ms);
    loop {
        if f() {
            return true;
        }
        if crate::timer::now() >= end {
            return false;
        }
        if ms >= 50 {
            msleep(2); // long waits give the CPU back (a kernel thread that spins for seconds trips the tick-stall watchdog)
        } else {
            udelay(100);
        }
    }
}

// ---- DMA buffer ------------------------------------------------------------------------------------------------

const SETUP_OFF: usize = 0;
const DATA_OFF: usize = 64;
const DMA_LEN: usize = 1024;

#[repr(C, align(64))]
struct Dma(UnsafeCell<[u8; DMA_LEN]>);
// Safety: only the USB kernel thread touches it.
unsafe impl Sync for Dma {}
static DMA: Dma = Dma(UnsafeCell::new([0; DMA_LEN]));

fn dma_ptr(off: usize) -> *mut u8 {
    unsafe { (DMA.0.get() as *mut u8).add(off) }
}

/// The address the controller's DMA engine uses: the ARM physical address seen through the uncached bus alias 0xC0000000.
fn dma_bus(off: usize) -> u32 {
    (crate::mm::paging::kernel_virt_to_phys(dma_ptr(off) as u64) as u32) | 0xc000_0000
}

fn clean_inv(off: usize, len: usize) {
    let mut a = dma_ptr(off) as usize & !63;
    let end = dma_ptr(off) as usize + len;
    while a < end {
        unsafe { core::arch::asm!("dc civac, {0}", in(reg) a, options(nostack)) };
        a += 64;
    }
    unsafe { core::arch::asm!("dsb sy", options(nostack)) };
}

// ---- one packet on the channel -----------------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct Dev {
    addr: u8,
    /// 0 = high, 1 = full, 2 = low speed.
    speed: u8,
    mps0: u16,
    /// The hub address and port this device hangs on when a split transaction is needed (device slower than the hub's high speed), else 0.
    hub: u8,
    port: u8,
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Res {
    Done(usize),
    Nak,
    Stall,
    Err(&'static str),
}

const T_CONTROL: u32 = 0;
const T_INTERRUPT: u32 = 3;
const PID_DATA0: u32 = 0;
const PID_DATA1: u32 = 2;
const PID_SETUP: u32 = 3;

static LAST_HCINT: AtomicU64 = AtomicU64::new(0);

/// Halt the channel (after a timeout) and wait for it.
fn halt_channel() {
    let c = rd(HCCHAR);
    if c & (1 << 31) != 0 {
        wr(HCCHAR, c | (1 << 30) | (1 << 31));
        wait_for(10, || rd(HCINT) & INT_HALTED != 0);
    }
}

/// One packet (at most `mps` bytes) of one transaction, including the start/complete split pair when the device is behind a high-speed hub.
/// `off` is the DMA buffer offset; for IN the packet lands there.
fn packet(dev: &Dev, ep: u8, dir_in: bool, eptype: u32, pid: u32, off: usize, len: usize, mps: u16) -> Res {
    let split = dev.hub != 0 && dev.speed != 0;
    let mps = mps.max(8) as usize;
    let mut restarts = 0;
    let mut cs_tries = 0;
    let mut complete_phase = false;
    clean_inv(off, len.max(mps).min(DMA_LEN - off));
    loop {
        wr(HCINT, 0xffff_ffff);
        wr(HCINTMSK, 0x7ff);
        let xfer = if dir_in { mps } else { len };
        let pktcnt = if xfer == 0 { 1 } else { xfer.div_ceil(mps) };
        wr(HCTSIZ, xfer as u32 | (pktcnt as u32) << 19 | pid << 29);
        wr(HCDMA, dma_bus(off));
        let hcsplt = if split { (dev.port as u32) | (dev.hub as u32) << 7 | 3 << 14 | (complete_phase as u32) << 16 | 1 << 31 } else { 0 };
        wr(HCSPLT, hcsplt);
        let odd = if eptype == T_INTERRUPT && rd(HFNUM) & 1 == 0 { 1u32 << 29 } else { 0 };
        let ch = mps as u32 | (ep as u32) << 11 | (dir_in as u32) << 15 | ((dev.speed == 2) as u32) << 17 | eptype << 18 | 1 << 20 | (dev.addr as u32) << 22 | odd;
        wr(HCCHAR, ch | 1 << 31);
        if !wait_for(60, || rd(HCINT) & INT_HALTED != 0) {
            LAST_HCINT.store(rd(HCINT) as u64, Ordering::Relaxed);
            halt_channel();
            return Res::Err("channel did not halt");
        }
        let h = rd(HCINT);
        LAST_HCINT.store(h as u64, Ordering::Relaxed);
        if h & INT_AHBERR != 0 {
            return Res::Err("AHB error");
        }
        if h & INT_STALL != 0 {
            return Res::Stall;
        }
        if h & (INT_XACTERR | INT_BBLERR | INT_FRMOVRUN | INT_DATATGLERR) != 0 {
            restarts += 1;
            if restarts > 6 {
                return Res::Err("transaction error");
            }
            complete_phase = false;
            udelay(300);
            continue;
        }
        if split && !complete_phase {
            if h & INT_ACK != 0 {
                complete_phase = true;
                continue;
            }
            // NAK or NYET on the start split: the hub could not take it yet.
            restarts += 1;
            if restarts > 30 {
                return if h & INT_NAK != 0 { Res::Nak } else { Res::Err("start split refused") };
            }
            udelay(150);
            continue;
        }
        if split && complete_phase && h & INT_XFERCOMP == 0 {
            if h & INT_NYET != 0 {
                cs_tries += 1;
                if cs_tries > 40 {
                    complete_phase = false;
                    cs_tries = 0;
                    restarts += 1;
                    if restarts > 6 {
                        return Res::Err("complete split never finished");
                    }
                }
                udelay(125);
                continue;
            }
            if h & INT_NAK != 0 {
                return Res::Nak;
            }
            restarts += 1;
            if restarts > 6 {
                return Res::Err("complete split failed");
            }
            complete_phase = false;
            continue;
        }
        if h & INT_XFERCOMP != 0 {
            let left = (rd(HCTSIZ) & 0x7ffff) as usize;
            if dir_in {
                clean_inv(off, mps.min(DMA_LEN - off));
                return Res::Done(xfer.saturating_sub(left));
            }
            return Res::Done(len);
        }
        if !dir_in && !split && h & INT_NYET != 0 {
            return Res::Done(len); // high-speed OUT: the device took the data and wants a PING next time
        }
        if h & INT_NAK != 0 {
            return Res::Nak;
        }
        restarts += 1;
        if restarts > 6 {
            return Res::Err("no completion");
        }
        udelay(200);
    }
}

// ---- control transfers --------------------------------------------------------------------------------------------

fn retry_nak(f: impl Fn() -> Res) -> Res {
    let end = crate::timer::deadline_ms(400);
    loop {
        match f() {
            Res::Nak => {
                if crate::timer::now() >= end {
                    return Res::Err("NAK for 400 ms");
                }
                udelay(500);
            }
            r => return r,
        }
    }
}

/// A control transfer with a device-to-host or no data stage; the data lands at `DATA_OFF`.  Returns the byte count.
fn control(d: &Dev, req: [u8; 8]) -> Result<usize, &'static str> {
    unsafe { core::ptr::copy_nonoverlapping(req.as_ptr(), dma_ptr(SETUP_OFF), 8) };
    let wlen = (u16::from_le_bytes([req[6], req[7]]) as usize).min(255);
    let dir_in = req[0] & 0x80 != 0;
    let mps = d.mps0;
    match retry_nak(|| packet(d, 0, false, T_CONTROL, PID_SETUP, SETUP_OFF, 8, mps)) {
        Res::Done(_) => {}
        Res::Stall => return Err("setup stalled"),
        Res::Err(e) => return Err(e),
        Res::Nak => return Err("setup NAK"),
    }
    let mut got = 0;
    if wlen > 0 && dir_in {
        let mut pid = PID_DATA1;
        while got < wlen {
            match retry_nak(|| packet(d, 0, true, T_CONTROL, pid, DATA_OFF + got, mps as usize, mps)) {
                Res::Done(n) => {
                    let n = n.min(wlen - got);
                    got += n;
                    pid = if pid == PID_DATA1 { PID_DATA0 } else { PID_DATA1 };
                    if n < mps as usize {
                        break;
                    }
                }
                Res::Stall => return Err("data stage stalled"),
                Res::Err(e) => return Err(e),
                Res::Nak => return Err("data NAK"),
            }
        }
    }
    let status_in = !(wlen > 0 && dir_in);
    match retry_nak(|| packet(d, 0, status_in, T_CONTROL, PID_DATA1, DATA_OFF, 0, mps)) {
        Res::Done(_) => Ok(got),
        Res::Stall => Err("status stalled"),
        Res::Err(e) => Err(e),
        Res::Nak => Err("status NAK"),
    }
}

fn data(i: usize) -> u8 {
    unsafe { read_volatile(dma_ptr(DATA_OFF + i)) }
}

// ---- core bring-up -----------------------------------------------------------------------------------------------

fn hprt_safe() -> u32 {
    rd(HPRT) & !0x2e // the write-1-to-clear bits (port enable, connect detect, enable change, over-current change) must not be written back as 1
}

fn core_up() -> Result<u8, &'static str> {
    wr(GAHBCFG, 0);
    if !wait_for(100, || rd(GRSTCTL) & (1 << 31) != 0) {
        return Err("AHB master not idle");
    }
    wr(GRSTCTL, 1);
    if !wait_for(100, || rd(GRSTCTL) & 1 == 0) {
        return Err("core reset did not finish");
    }
    wait_for(100, || rd(GRSTCTL) & (1 << 31) != 0);
    msleep(20);
    // UTMI+ 8-bit PHY, high speed, no SRP/HNP, force host mode
    let u = rd(GUSBCFG);
    // (USB turnaround time 9 for an 8-bit UTMI+ interface, as the Linux driver programs it)
    wr(GUSBCFG, (u & !((1 << 6) | (1 << 4) | (1 << 3) | (1 << 8) | (1 << 9) | (1 << 17) | (1 << 30) | (0xf << 10))) | 1 << 29 | 9 << 10);
    msleep(60);
    wr(GAHBCFG, 1 << 5 | 3 << 1); // DMA, INCR4 bursts, interrupts masked
    wr(GINTMSK, 0);
    wr(GINTSTS, 0xffff_ffff);
    wr(GRXFSIZ, 774);
    wr(GNPTXFSIZ, 256 << 16 | 774);
    wr(HPTXFSIZ, 512 << 16 | 1030);
    wr(GRSTCTL, 0x10 << 6 | 1 << 5);
    wait_for(100, || rd(GRSTCTL) & (1 << 5) == 0);
    wr(GRSTCTL, 1 << 4);
    wait_for(100, || rd(GRSTCTL) & (1 << 4) == 0);
    wr(HCFG, rd(HCFG) & !0b111); // PHY clock 30/60 MHz, high-speed capable
    wr(HAINTMSK, 0xffff);
    if rd(HPRT) & (1 << 12) == 0 {
        wr(HPRT, hprt_safe() | 1 << 12);
    }
    // The LAN9514 behind the root port needs time after power-on; reset it too early and the high-speed handshake fails, the link comes up
    // at full speed and nothing works (seen on a Pi 3 B).  So: let it settle, and power-cycle the port when the link is not high speed.
    msleep(500);
    let mut speed = 3u8;
    for attempt in 0..4 {
        if !wait_for(2500, || rd(HPRT) & 1 != 0) {
            return Err("nothing connected to the root port");
        }
        msleep(100);
        wr(HPRT, hprt_safe() | 1 << 8);
        msleep(60);
        wr(HPRT, hprt_safe() & !(1 << 8));
        msleep(30);
        if wait_for(200, || rd(HPRT) & (1 << 2) != 0) {
            speed = ((rd(HPRT) >> 17) & 3) as u8;
            if speed == 0 {
                break;
            }
        }
        if attempt < 3 {
            crate::println!("usb: root port came up {} (attempt {}), power-cycling it", if speed == 3 { "disabled" } else { SPEED[speed as usize % 3] }, attempt + 1);
            wr(HPRT, hprt_safe() & !(1 << 12));
            msleep(700);
            wr(HPRT, hprt_safe() | 1 << 12);
            msleep(300);
        }
    }
    if speed == 3 {
        return Err("root port did not enable after reset");
    }
    wr(HFIR, if speed == 0 { 7500 } else { 60000 });
    Ok(speed)
}

// ---- enumeration -------------------------------------------------------------------------------------------------

struct HubState {
    dev: Dev,
    n: u8,
    /// Bit p: something was enumerated on port p.
    present: u8,
    last: [u16; 8],
}

struct Ctx {
    next: u8,
    kbds: Vec<Kbd>,
    hubs: Vec<HubState>,
}

struct Kbd {
    parent: u8,
    port: u8,
    dev: Dev,
    ep: u8,
    mps: u16,
    toggle: bool,
    prev: [u8; 8],
    held: u8,
    held_since: u64,
    last_repeat: u64,
    errors: u32,
}

const SPEED: [&str; 3] = ["high", "full", "low"];

fn enumerate(speed: u8, hub: u8, hub_speed: u8, port: u8, cx: &mut Ctx, depth: u32) {
    let parent = hub;
    // Split transactions only where a slow device hangs below a HIGH-speed hub; a full-speed hub (QEMU's root hub) talks to it directly.
    let hub = if hub != 0 && hub_speed == 0 && speed != 0 { hub } else { 0 };
    let mut d = Dev { addr: 0, speed, mps0: if speed == 0 { 64 } else { 8 }, hub, port };
    match control(&d, [0x80, 6, 0, 1, 0, 0, 8, 0]) {
        Ok(n) if n >= 8 => {
            let m = data(7) as u16;
            if matches!(m, 8 | 16 | 32 | 64) {
                d.mps0 = m;
            }
        }
        Ok(n) => {
            crate::println!("usb: port {}: short device descriptor ({} bytes)", port, n);
            return;
        }
        Err(e) => {
            crate::println!("usb: port {} ({} speed): first GET_DESCRIPTOR failed: {} (hcint {:#x})", port, SPEED[speed as usize % 3], e, LAST_HCINT.load(Ordering::Relaxed));
            return;
        }
    }
    let addr = cx.next;
    cx.next = cx.next.wrapping_add(1).max(1);
    if let Err(e) = control(&d, [0x00, 5, addr, 0, 0, 0, 0, 0]) {
        crate::println!("usb: port {}: SET_ADDRESS failed: {}", port, e);
        return;
    }
    d.addr = addr;
    msleep(10);
    let (mut class, mut vid, mut pid) = (0u8, 0u16, 0u16);
    match control(&d, [0x80, 6, 0, 1, 0, 0, 18, 0]) {
        Ok(n) if n >= 18 => {
            class = data(4);
            vid = u16::from_le_bytes([data(8), data(9)]);
            pid = u16::from_le_bytes([data(10), data(11)]);
        }
        Ok(n) => crate::println!("usb: address {}: short device descriptor ({} bytes)", addr, n),
        Err(e) => {
            crate::println!("usb: address {}: GET_DESCRIPTOR failed: {}", addr, e);
            return;
        }
    }
    crate::println!("usb: address {} on port {}: {:04x}:{:04x} class {} {} speed, ep0 {} bytes{}", addr, port, vid, pid, class, SPEED[speed as usize % 3], d.mps0, if d.hub != 0 && speed != 0 { ", via split" } else { "" });
    if class == 9 {
        if depth < 2 {
            hub_ports(&d, cx, depth);
        }
        return;
    }
    // configuration: look for a boot keyboard
    let total = match control(&d, [0x80, 6, 0, 2, 0, 0, 9, 0]) {
        Ok(n) if n >= 9 => (u16::from_le_bytes([data(2), data(3)]) as usize).min(255),
        _ => return,
    };
    let cfg_value = data(5);
    let n = match control(&d, [0x80, 6, 0, 2, 0, 0, total as u8, 0]) {
        Ok(n) => n,
        Err(e) => {
            crate::println!("usb: address {}: configuration descriptor failed: {}", addr, e);
            return;
        }
    };
    let mut i = 0;
    let mut iface = None; // interface number of a boot keyboard
    let mut ep = None;
    while i + 2 <= n {
        let len = data(i) as usize;
        if len < 2 {
            break;
        }
        match data(i + 1) {
            4 if i + 8 <= n => {
                iface = (data(i + 5) == 3 && data(i + 6) == 1 && data(i + 7) == 1).then(|| data(i + 2));
            }
            5 if i + 7 <= n && iface.is_some() && ep.is_none() => {
                if data(i + 2) & 0x80 != 0 && data(i + 3) & 3 == 3 {
                    ep = Some((data(i + 2) & 0xf, u16::from_le_bytes([data(i + 4), data(i + 5)]) & 0x7ff));
                }
            }
            _ => {}
        }
        i += len;
    }
    let (Some(iface), Some((epn, mps))) = (iface, ep) else {
        return;
    };
    if let Err(e) = control(&d, [0x00, 9, cfg_value, 0, 0, 0, 0, 0]) {
        crate::println!("usb: address {}: SET_CONFIGURATION failed: {}", addr, e);
        return;
    }
    let _ = control(&d, [0x21, 0x0b, 0, 0, iface, 0, 0, 0]); // SET_PROTOCOL: boot (some keyboards stall this)
    let _ = control(&d, [0x21, 0x0a, 0, 0, iface, 0, 0, 0]); // SET_IDLE: only on change
    crate::println!("usb: address {}: HID boot keyboard, interface {}, interrupt endpoint {} ({} bytes)", addr, iface, epn, mps);
    cx.kbds.push(Kbd { parent, port, dev: d, ep: epn, mps: mps.clamp(8, 64), toggle: false, prev: [0; 8], held: 0, held_since: 0, last_repeat: 0, errors: 0 });
}

fn port_status(hub: &Dev, port: u8) -> Option<(u16, u16)> {
    match control(hub, [0xa3, 0, 0, 0, port, 0, 4, 0]) {
        Ok(n) if n >= 4 => Some((u16::from_le_bytes([data(0), data(1)]), u16::from_le_bytes([data(2), data(3)]))),
        _ => None,
    }
}

fn hub_ports(hub: &Dev, cx: &mut Ctx, depth: u32) {
    if let Err(e) = control(hub, [0x00, 9, 1, 0, 0, 0, 0, 0]) {
        crate::println!("usb: hub {}: SET_CONFIGURATION failed: {}", hub.addr, e);
        return;
    }
    let nports = match control(hub, [0xa0, 6, 0, 0x29, 0, 0, 9, 0]) {
        Ok(n) if n >= 6 => (data(2).min(7), data(5) as u64 * 2),
        _ => {
            crate::println!("usb: hub {}: no hub descriptor", hub.addr);
            return;
        }
    };
    crate::println!("usb: hub {}: {} port(s), power-good {} ms", hub.addr, nports.0, nports.1);
    for p in 1..=nports.0 {
        let _ = control(hub, [0x23, 3, 8, 0, p, 0, 0, 0]); // SET_FEATURE PORT_POWER
    }
    msleep(nports.1.max(100) + 400);
    cx.hubs.push(HubState { dev: *hub, n: nports.0, present: 0, last: [0xffff; 8] });
    let idx = cx.hubs.len() - 1;
    for p in 1..=nports.0 {
        check_port(idx, p, cx, depth);
    }
}

/// Look at one hub port: a new connection is reset and enumerated, a removal forgets the keyboard that was there.  Logs when the status word changes.
fn check_port(idx: usize, p: u8, cx: &mut Ctx, depth: u32) {
    let hub = cx.hubs[idx].dev;
    let Some((st, _)) = port_status(&hub, p) else {
        if cx.hubs[idx].last[p as usize] != 0xfffe {
            cx.hubs[idx].last[p as usize] = 0xfffe;
            crate::println!("usb: hub {} port {}: status unreadable", hub.addr, p);
        }
        return;
    };
    if cx.hubs[idx].last[p as usize] != st {
        cx.hubs[idx].last[p as usize] = st;
        crate::println!("usb: hub {} port {}: status {:#06x}{}", hub.addr, p, st, if st & 1 != 0 { " (device connected)" } else { " (empty)" });
    }
    let bit = 1u8 << p;
    if st & 1 != 0 && cx.hubs[idx].present & bit == 0 {
        cx.hubs[idx].present |= bit;
        msleep(100); // debounce
        let _ = control(&hub, [0x23, 3, 4, 0, p, 0, 0, 0]); // SET_FEATURE PORT_RESET
        let mut st2 = 0;
        for _ in 0..50 {
            msleep(10);
            if let Some((s, _)) = port_status(&hub, p) {
                st2 = s;
                if s & (1 << 4) == 0 && s & 2 != 0 {
                    break;
                }
            }
        }
        let _ = control(&hub, [0x23, 1, 20, 0, p, 0, 0, 0]); // CLEAR_FEATURE C_PORT_RESET
        let _ = control(&hub, [0x23, 1, 16, 0, p, 0, 0, 0]); // CLEAR_FEATURE C_PORT_CONNECTION
        if st2 & 2 == 0 {
            crate::println!("usb: hub {} port {}: did not enable after reset (status {:#06x})", hub.addr, p, st2);
            return;
        }
        let speed = if st2 & (1 << 10) != 0 { 0 } else if st2 & (1 << 9) != 0 { 2 } else { 1 };
        msleep(20);
        enumerate(speed, hub.addr, hub.speed, p, cx, depth + 1);
    } else if st & 1 == 0 && cx.hubs[idx].present & bit != 0 {
        cx.hubs[idx].present &= !bit;
        let before = cx.kbds.len();
        cx.kbds.retain(|k| !(k.parent == hub.addr && k.port == p));
        crate::println!("usb: hub {} port {}: unplugged{}", hub.addr, p, if cx.kbds.len() < before { " (keyboard gone)" } else { "" });
    }
}

// ---- the keyboard ------------------------------------------------------------------------------------------------

const SHIFT_NUM: &[u8; 10] = b")!@#$%^&*(";

/// HID usage -> the bytes a terminal would send.  Returns the number of bytes written to `out`.
fn translate(k: u8, mods: u8, caps: bool, out: &mut [u8; 4]) -> usize {
    let shift = mods & 0x22 != 0;
    let ctrl = mods & 0x11 != 0;
    let c = match k {
        4..=29 => {
            let l = b'a' + (k - 4);
            if ctrl {
                l - b'a' + 1
            } else if shift != caps {
                l.to_ascii_uppercase()
            } else {
                l
            }
        }
        30..=38 => if shift { SHIFT_NUM[(k - 29) as usize] } else { b'1' + (k - 30) },
        39 => if shift { b')' } else { b'0' },
        40 | 88 => b'\r',
        41 => 0x1b,
        42 => 0x7f,
        43 => b'\t',
        44 => b' ',
        45 => if shift { b'_' } else { b'-' },
        46 => if shift { b'+' } else { b'=' },
        47 => if shift { b'{' } else { b'[' },
        48 => if shift { b'}' } else { b']' },
        49 => if shift { b'|' } else { b'\\' },
        51 => if shift { b':' } else { b';' },
        52 => if shift { b'"' } else { b'\'' },
        53 => if shift { b'~' } else { b'`' },
        54 => if shift { b'<' } else { b',' },
        55 => if shift { b'>' } else { b'.' },
        56 => if shift { b'?' } else { b'/' },
        76 => {
            out[..4].copy_from_slice(b"\x1b[3~");
            return 4;
        }
        79..=82 => {
            out[..3].copy_from_slice(&[0x1b, b'[', [b'C', b'D', b'B', b'A'][(k - 79) as usize]]);
            return 3;
        }
        74 | 77 => {
            out[..3].copy_from_slice(&[0x1b, b'[', if k == 74 { b'H' } else { b'F' }]);
            return 3;
        }
        _ => return 0,
    };
    out[0] = c;
    1
}

fn emit(k: u8, mods: u8, caps: bool) {
    let mut o = [0u8; 4];
    let n = translate(k, mods, caps, &mut o);
    for b in &o[..n] {
        crate::console::push_rx(*b);
    }
}

static CAPS: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static KEYS: AtomicU64 = AtomicU64::new(0);

fn report(k: &mut Kbd, r: [u8; 8]) {
    let mods = r[0];
    let now = crate::timer::now();
    let f = crate::timer::frequency();
    let mut newest = 0;
    for &key in &r[2..8] {
        if key >= 4 && !k.prev[2..8].contains(&key) {
            if key == 57 {
                CAPS.fetch_xor(true, Ordering::Relaxed);
            } else {
                emit(key, mods, CAPS.load(Ordering::Relaxed));
                KEYS.fetch_add(1, Ordering::Relaxed);
                newest = key;
            }
        }
    }
    if newest != 0 {
        k.held = newest;
        k.held_since = now;
        k.last_repeat = now;
    } else if k.held != 0 {
        if !r[2..8].contains(&k.held) {
            k.held = 0;
        } else if now - k.held_since > f / 2 && now - k.last_repeat > f / 25 {
            emit(k.held, mods, CAPS.load(Ordering::Relaxed));
            k.last_repeat = now;
        }
    }
    k.prev = r;
}

extern "C" fn usb_thread() -> ! {
    run();
    loop {
        let _ = crate::sched::sleep_until(crate::timer::now() + crate::timer::frequency() * 3600);
    }
}

fn run() {
    let Some((start, len)) = *CFG.lock() else { return };
    let t0 = crate::timer::now();
    // The firmware power request is kept: with it the root port came up at high speed on a Pi 3 B twice, without it (and without the settle time
    // in core_up) once at full speed.  It spins for a few hundred ms, which the tick-stall watchdog may log once.
    match crate::drivers::vcfb::power_on(3) {
        Some(st) if st & 1 != 0 => {}
        Some(st) => crate::println!("usb: the firmware answered the power request with state {:#x} (bit 0 = on) - trying anyway", st),
        None => crate::println!("usb: the mailbox did not answer the power request - trying anyway"),
    }
    let Ok(va) = crate::mm::paging::ioremap(start, len.min(0x1000).max(0x1000)) else {
        crate::println!("usb: cannot map the controller at {:#x}", start);
        return;
    };
    BASE.store(va, Ordering::Release);
    let id = rd(GSNPSID);
    if id & 0xffff_f000 != 0x4f54_2000 && id & 0xffff_f000 != 0x4f54_3000 {
        crate::println!("usb: no DesignWare core at {:#x} (id {:#010x})", start, id);
        return;
    }
    let speed = match core_up() {
        Ok(s) => s,
        Err(e) => {
            crate::println!("usb: controller {:#010x} at {:#x}: {} (HPRT {:#x}, GHWCFG2 {:#x})", id, start, e, rd(HPRT), rd(GHWCFG2));
            return;
        }
    };
    crate::println!("usb: DesignWare core {:#010x} at {:#x}, root port {} speed, host mode, DMA", id, start, SPEED[speed as usize % 3]);
    let mut cx = Ctx { next: 1, kbds: Vec::new(), hubs: Vec::new() };
    enumerate(speed, 0, 0, 1, &mut cx, 0);
    crate::println!("usb: enumeration done in {} ms: {} keyboard(s){}", (crate::timer::now() - t0) / (crate::timer::frequency() / 1000).max(1), cx.kbds.len(), if cx.kbds.is_empty() { " - none yet, the ports are looked at again every second" } else { ", typing works" });
    let mut logged = 0;
    let mut next_scan = crate::timer::deadline_ms(1000);
    loop {
        if crate::timer::now() >= next_scan {
            next_scan = crate::timer::deadline_ms(1000);
            for idx in 0..cx.hubs.len() {
                for p in 1..=cx.hubs[idx].n {
                    check_port(idx, p, &mut cx, 1);
                }
            }
        }
        for k in cx.kbds.iter_mut() {
            let (dev, ep, mps) = (k.dev, k.ep, k.mps);
            let pid = if k.toggle { PID_DATA1 } else { PID_DATA0 };
            match packet(&dev, ep, true, T_INTERRUPT, pid, DATA_OFF, 8, mps) {
                Res::Done(n) if n >= 8 => {
                    k.toggle = !k.toggle;
                    k.errors = 0;
                    let mut r = [0u8; 8];
                    for (i, b) in r.iter_mut().enumerate() {
                        *b = data(i);
                    }
                    report(k, r);
                }
                Res::Done(_) | Res::Nak => {
                    k.errors = 0;
                    let p = k.prev;
                    report(k, p);
                }
                Res::Stall => {
                    k.errors += 1;
                    if logged < 5 {
                        logged += 1;
                        crate::println!("usb: keyboard {}: endpoint stalled", dev.addr);
                    }
                }
                Res::Err(e) => {
                    k.errors += 1;
                    if logged < 5 {
                        logged += 1;
                        crate::println!("usb: keyboard {}: poll failed: {} (hcint {:#x})", dev.addr, e, LAST_HCINT.load(Ordering::Relaxed));
                    }
                }
            }
        }
        msleep(8);
    }
}
