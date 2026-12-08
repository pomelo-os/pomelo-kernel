// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! USB: xHCI host controllers, hubs and the device classes built on top.
//!
//! Layout: `xhci` talks to the hardware (rings, slots, enumeration), this file
//! holds the descriptor parser, the list of controllers and the glue to the rest
//! of the kernel; `hid`/`input` (keyboards, mice, evdev), `storage` (bulk-only
//! mass storage as block devices), `serial` (FTDI, CDC-ACM) and `usbfs` (raw
//! access for user-space drivers) are the classes.
//!
//! Concurrency: kernel mode runs with interrupts off on one CPU, so everything
//! USB-related is serialised by `CTRLS`; it is never held across a sleep.  The
//! timer tick calls `poll` to drain events (hot-plug, HID reports, serial input).

pub mod bt;
pub mod bt_l2cap;
pub mod bt_mgmt;
pub mod bt_vendor;
pub mod hci_proto;
pub mod hid;
pub mod l2cap_proto;
pub mod mgmt_proto;
pub mod hub;
pub mod input;
pub mod netdev;
pub mod netproto;
pub mod ohci;
pub mod serial;
pub mod storage;
pub mod uac;
pub mod uac_proto;
pub mod usbfs;
pub mod uvc;
pub mod uvc_proto;
pub mod xhci;

use crate::drivers::pci;
use crate::errno::*;
use crate::sync::Spinlock;
use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::any::Any;
use core::sync::atomic::{AtomicBool, Ordering};
use xhci::{Note, SlotId, Xhci};

// ---------------------------------------------------------------------------
// Descriptors (untrusted input: every length is checked).
// ---------------------------------------------------------------------------

#[derive(Clone, Default, Debug)]
pub struct EpDesc {
    pub addr: u8,
    pub attrs: u8,
    pub mps: u16,
    pub interval: u8,
    pub max_burst: u8,
}

#[derive(Clone, Default, Debug)]
pub struct IfaceInfo {
    pub number: u8,
    pub alt: u8,
    pub class: u8,
    pub subclass: u8,
    pub proto: u8,
    pub eps: Vec<EpDesc>,
    /// Length of the HID report descriptor announced by the HID class descriptor.
    pub hid_report_len: u16,
}

#[derive(Clone, Default, Debug)]
pub struct DevInfo {
    pub dev_desc: [u8; 18],
    pub cfg_raw: Vec<u8>,
    pub vid: u16,
    pub pid: u16,
    pub bcd: u16,
    pub class: u8,
    pub config_value: u8,
    pub interfaces: Vec<IfaceInfo>,
    pub product: String,
    pub manufacturer: String,
    pub serial: String,
}

const MAX_INTERFACES: usize = 32;
const MAX_ENDPOINTS: usize = 64;

impl DevInfo {
    /// Parse the device descriptor and the first configuration.  Malformed
    /// descriptors never panic: the walk stops at the first inconsistent entry.
    pub fn parse(dev: &[u8; 18], cfg: &[u8]) -> Option<DevInfo> {
        if dev[1] != 1 || dev[0] < 18 || cfg.len() < 9 || cfg[1] != 2 {
            return None;
        }
        let mut info = DevInfo {
            dev_desc: *dev,
            cfg_raw: cfg.to_vec(),
            vid: u16::from_le_bytes([dev[8], dev[9]]),
            pid: u16::from_le_bytes([dev[10], dev[11]]),
            bcd: u16::from_le_bytes([dev[12], dev[13]]),
            class: dev[4],
            config_value: cfg[5],
            ..DevInfo::default()
        };
        let mut pos = cfg[0] as usize;
        let mut eps_total = 0;
        while pos + 2 <= cfg.len() {
            let (len, ty) = (cfg[pos] as usize, cfg[pos + 1]);
            if len < 2 || pos + len > cfg.len() {
                break;
            }
            let d = &cfg[pos..pos + len];
            match ty {
                4 if len >= 9 => {
                    if info.interfaces.len() >= MAX_INTERFACES {
                        break;
                    }
                    info.interfaces.push(IfaceInfo { number: d[2], alt: d[3], class: d[5], subclass: d[6], proto: d[7], ..IfaceInfo::default() });
                }
                5 if len >= 7 => {
                    if eps_total >= MAX_ENDPOINTS {
                        break;
                    }
                    if let Some(i) = info.interfaces.last_mut() {
                        let raw = u16::from_le_bytes([d[4], d[5]]);
                        i.eps.push(EpDesc { addr: d[2], attrs: d[3], mps: raw & 0x7ff, interval: d[6], max_burst: ((raw >> 11) & 3) as u8 });
                        eps_total += 1;
                    }
                }
                0x30 if len >= 6 => {
                    // SuperSpeed endpoint companion: belongs to the endpoint just before it.
                    if let Some(e) = info.interfaces.last_mut().and_then(|i| i.eps.last_mut()) {
                        e.max_burst = d[2];
                    }
                }
                0x21 if len >= 9 => {
                    if let Some(i) = info.interfaces.last_mut() {
                        // bNumDescriptors entries of (type, length) follow at offset 6.
                        let n = (d[5] as usize).min((len - 6) / 3);
                        for k in 0..n {
                            if d[6 + 3 * k] == 0x22 {
                                i.hid_report_len = u16::from_le_bytes([d[7 + 3 * k], d[8 + 3 * k]]);
                            }
                        }
                    }
                }
                _ => {}
            }
            pos += len;
        }
        Some(info)
    }
}

// ---------------------------------------------------------------------------
// Class drivers.
// ---------------------------------------------------------------------------

/// A kernel driver bound to (part of) a device.
pub trait Class: Send + Sync {
    /// The device was unplugged or the controller shut down.
    fn removed(&self);
    /// Data arrived on a continuous IN endpoint this class started.
    fn data(&self, _hc: &mut Xhci, _slot: SlotId, _dci: usize, _data: &[u8]) {}
    /// Name for usbfs GETDRIVER (what Linux would show).
    fn driver_name(&self) -> &'static str {
        "usb"
    }
    /// Does `data` do more than copy a report (hub status changes enumerate devices, Bluetooth events send commands)?
    /// Such notifications are left to the USB worker instead of being handled in the timer/interrupt path.
    fn heavy(&self) -> bool {
        false
    }
    fn as_any(&self) -> &dyn Any;
}

pub type Owner = Option<Arc<dyn Class>>;

/// Offer every interface of a freshly configured device to the class drivers.
pub fn bind_drivers(hc: &mut Xhci, id: SlotId) {
    let Some(slot) = hc.slot(id) else { return };
    let (info, generation) = (slot.info.clone(), slot.generation);
    println!(
        "usb {}-{}: {:04x}:{:04x} \"{}\" speed {} ({} interfaces)",
        hc.index + 1,
        id,
        info.vid,
        info.pid,
        info.product,
        slot.speed,
        info.interfaces.len()
    );
    let mut bound: Vec<(u8, Arc<dyn Class>)> = Vec::new();
    for iface in info.interfaces.iter().filter(|i| i.alt == 0) {
        let class = match iface.class {
            9 => hub::bind(hc, id, generation, iface),
            3 => hid::bind(hc, id, generation, &info, iface),
            2 => netdev::bind(hc, id, generation, &info, iface),
            0xe0 => netdev::bind(hc, id, generation, &info, iface).or_else(|| bt::bind(hc, id, generation, &info, iface)),
            0x0e => uvc::bind(hc, id, generation, &info, iface),
            1 => uac::bind(hc, id, generation, &info, iface),
            8 if iface.subclass == 6 && iface.proto == 0x50 => storage::bind(hc, id, generation, &info, iface),
            _ => serial::bind(hc, id, generation, &info, iface),
        };
        if let Some(c) = class {
            bound.push((iface.number, c));
        }
    }
    if let Some(s) = hc.slot_mut(id) {
        s.classes.extend(bound.iter().map(|b| b.1.clone()));
        s.iface_drivers.extend(bound);
    }
    usbfs::device_added(hc.index, id);
}

// ---------------------------------------------------------------------------
// Global state.
// ---------------------------------------------------------------------------

static CTRLS: Spinlock<Vec<Box<Xhci>>> = Spinlock::new(Vec::new());
/// OHCI (USB 1.1) controllers: HID devices on their root ports only.
static OHCIS: Spinlock<Vec<Box<ohci::Ohci>>> = Spinlock::new(Vec::new());
/// `usb.ohci=0` leaves OHCI controllers alone.
static NO_OHCI: AtomicBool = AtomicBool::new(false);
static PRESENT: AtomicBool = AtomicBool::new(false);
/// Bytes typed on USB keyboards, waiting for the console tty.
static CONSOLE_IN: Spinlock<VecDeque<u8>> = Spinlock::new(VecDeque::new());

/// Run `f` on controller `index`.  `None` if it does not exist (any more).
pub fn with_ctrl<R>(index: u8, f: impl FnOnce(&mut Xhci) -> R) -> Option<R> {
    let mut list = lock_ctrls();
    list.get_mut(index as usize).map(|hc| f(hc))
}

/// Take the controller list.  Another CPU (the USB worker, or a system call waiting for a slow device) may hold it for a
/// long time: while waiting, let the CPUs queued for the big kernel lock go first (the holder may be one of them), and
/// never spin on it from interrupt context (callers there use `CTRLS.try_lock`).
fn lock_ctrls() -> crate::sync::SpinGuard<'static, Vec<Box<Xhci>>> {
    if let Some(g) = CTRLS.try_lock() {
        return g;
    }
    let mut d = crate::drivers::Deadline::after_ms(20_000);
    loop {
        crate::mm::tlb::poll();
        if let Some(g) = CTRLS.try_lock() {
            return g;
        }
        if d.expired() {
            return CTRLS.lock(); // reports a deadlock
        }
        core::hint::spin_loop();
    }
}

pub fn console_push(bytes: &[u8]) {
    let mut q = CONSOLE_IN.lock();
    if q.len() < 4096 {
        q.extend(bytes.iter().copied());
    }
}

/// Hand typed bytes to the console line discipline (called by `fs::tty`).
pub fn drain_console(mut sink: impl FnMut(u8)) {
    if !PRESENT.load(Ordering::Relaxed) {
        return;
    }
    let bytes: Vec<u8> = CONSOLE_IN.lock().drain(..).collect();
    // A graphical client (compositor) owns the keyboard: its keys must not also reach the tty.
    if crate::fbcon::graphics() {
        return;
    }
    for b in bytes {
        sink(b);
    }
}

/// `usb.net=ecm`: prefer the CDC-ECM configuration of a device that also offers RNDIS.
static PREFER_ECM: AtomicBool = AtomicBool::new(false);

pub fn set_options(cmdline: &str) {
    let ecm = cmdline.split_ascii_whitespace().any(|w| w == "usb.net=ecm");
    PREFER_ECM.store(ecm, Ordering::Relaxed);
    NO_OHCI.store(cmdline.split_ascii_whitespace().any(|w| w == "usb.ohci=0"), Ordering::Relaxed);
    let stall = cmdline.split_ascii_whitespace().find_map(|w| w.strip_prefix("usb.xhci.stall=")).and_then(|v| v.parse::<u8>().ok()).unwrap_or(0);
    xhci::STALL.store(stall, Ordering::Relaxed);
    xhci::FAILFIRST.store(cmdline.split_ascii_whitespace().any(|w| w == "usb.xhci.failfirst=1"), Ordering::Relaxed);
    let hang = cmdline.split_ascii_whitespace().find_map(|w| w.strip_prefix("usb.xhci.cmdhang=")).and_then(|v| v.parse::<u32>().ok()).unwrap_or(0);
    xhci::CMDHANG.store(hang, Ordering::Relaxed);
    uvc::set_options(cmdline);
}

/// How useful a configuration is to the class drivers (for devices with several).
/// The first configuration wins ties, as it would for a plain `SET_CONFIGURATION 1`.
pub fn config_score(info: &DevInfo) -> u32 {
    let ecm = PREFER_ECM.load(Ordering::Relaxed);
    let mut best = 0;
    for i in info.interfaces.iter().filter(|i| i.alt == 0) {
        let s = match (i.class, i.subclass, i.proto) {
            (2, 6, _) => 10 + ecm as u32,
            (2, 13, _) => 10,
            (2, 2, 0xff) | (0xe0, 1, 3) => 10 + !ecm as u32,
            (9, _, _) | (3, _, _) | (8, 6, 0x50) | (2, 2, _) | (0x0e, 1, _) | (0xe0, 1, 1) | (1, 2, _) => 10,
            _ if info.vid == 0x0403 => 10,
            _ => 0,
        };
        best = best.max(s);
    }
    best
}

pub fn init() {
    let mut list = Vec::new();
    for dev in pci::devices().iter().filter(|d| d.class == 0x0c && d.subclass == 0x03 && d.prog_if == 0x30) {
        let index = list.len() as u8;
        match Xhci::start(index, *dev) {
            Ok(hc) => {
                println!("usb: xhci{} at pci {:02x}:{:02x}.{}: {} slots, {} ports", index, dev.bus, dev.dev, dev.func, hc.slot_count(), hc.max_ports);
                list.push(hc);
            }
            Err(e) => println!("usb: xhci at pci {:02x}:{:02x}.{}: start failed (errno {})", dev.bus, dev.dev, dev.func, e.0),
        }
        if list.len() >= 4 {
            break;
        }
    }
    init_ohci();
    if list.is_empty() {
        return;
    }
    // The class drivers reach controllers through `with_ctrl`, so enumerate with the list in place.
    *CTRLS.lock() = list;
    PRESENT.store(true, Ordering::Relaxed);
    let n = CTRLS.lock().len();
    for i in 0..n {
        with_ctrl(i as u8, |hc| {
            println!("usb: {}: enumerating {} ports", hc.name, hc.max_ports);
            hc.scan_ports();
            dispatch(hc);
        });
    }
}

/// Start the OHCI controllers (HID on root ports).  Bounded: a controller that does not answer is skipped.
fn init_ohci() {
    if NO_OHCI.load(Ordering::Relaxed) {
        return;
    }
    let mut list: Vec<Box<ohci::Ohci>> = Vec::new();
    for dev in pci::devices().iter().filter(|d| d.class == 0x0c && d.subclass == 0x03 && d.prog_if == 0x10) {
        let index = list.len() as u8;
        match ohci::Ohci::start(index, *dev) {
            Ok(mut hc) => {
                println!("usb: ohci{} at pci {:02x}:{:02x}.{}: {} ports", index, dev.bus, dev.dev, dev.func, hc.port_count());
                hc.scan_ports();
                list.push(hc);
            }
            Err(e) => println!("usb: ohci at pci {:02x}:{:02x}.{}: start failed (errno {})", dev.bus, dev.dev, dev.func, e.0),
        }
        if list.len() >= 4 {
            break;
        }
    }
    if !list.is_empty() {
        *OHCIS.lock() = list;
        PRESENT.store(true, Ordering::Relaxed);
    }
}

/// Handle queued notifications of one controller.
pub(super) fn dispatch(hc: &mut Xhci) {
    dispatch_n(hc, usize::MAX)
}

/// Like `dispatch`, but after `max_heavy` root-port or hub-port enumerations stop (what is left stays queued and the
/// worker comes back for it): one big-lock hold covers one device, not the whole bus.
pub(super) fn dispatch_n(hc: &mut Xhci, max_heavy: usize) {
    let mut heavy = 0usize;
    hc.run_retries();
    for id in hc.faulty_slots() {
        println!("{}: slot {} stopped answering; disconnecting it", hc.name, id);
        hc.remove_device(id);
    }
    for _ in 0..1024 {
        hc.process_events();
        let Some(note) = hc.notes.pop_front() else {
            // Nothing from the event ring: next hub port, if any.
            if heavy < max_heavy && let Some((slot, port)) = hc.hub_ports.pop_front() {
                heavy += 1;
                hub::port_event(hc, slot, port);
                continue;
            }
            break;
        };
        match note {
            Note::PortChange(p) => {
                heavy += 1;
                hc.root_port_event(p);
                if heavy >= max_heavy {
                    break;
                }
            }
            Note::Urb { slot, generation, dci, cc, data } => usbfs::urb_done(hc, slot, generation, dci, cc, data),
            Note::In { slot, generation, dci, data } => {
                if hc.slot_gen(slot, generation).is_none() {
                    continue;
                }
                if let Some(owner) = hc.owner_of(slot, dci) {
                    owner.data(hc, slot, dci, &data);
                }
            }
        }
    }
    bt::after_dispatch(hc);
}

/// A device the xHCI controller enumerated, as `drivers::devreg` shows it in /sys.
pub struct SlotSnap {
    pub id: u8,
    pub port: u8,
    pub route: u32,
    pub speed: u8,
    pub parent: Option<u8>,
    pub hub_ports: u8,
    pub info: DevInfo,
}

pub fn controller_count() -> usize {
    lock_ctrls().len()
}

/// Enumerated devices of controller `index`, parents before children.
pub fn slot_list(index: usize) -> Vec<SlotSnap> {
    with_ctrl(index as u8, |hc| {
        let mut v: Vec<(u8, SlotSnap)> = hc
            .slot_ids()
            .into_iter()
            .filter_map(|id| hc.slot(id))
            .map(|s| (s.depth, SlotSnap { id: s.id as u8, port: s.port, route: s.route, speed: s.speed, parent: s.parent.map(|p| p as u8), hub_ports: s.hub_ports, info: s.info.clone() }))
            .collect();
        v.sort_by_key(|(depth, s)| (*depth, s.id));
        v.into_iter().map(|(_, s)| s).collect()
    })
    .unwrap_or_default()
}

// ---------------------------------------------------------------------------
// Interrupt-time polling and the USB worker.
//
// Everything that can wait for hardware (port reset, enumeration, hub walks, retries, class binding with its transfers
// and the partition scan of a new disk) takes milliseconds to seconds on real machines: a stick that is slow to answer,
// internal devices that never do, ports that never finish a reset.  It must not run inside the timer tick or an
// interrupt handler with the big kernel lock held and interrupts off: every other CPU then queues for the lock and the
// watchdog panics (`sync::bkl::watchdog`).  So `poll` (tick / IRQ) only drains the controllers' event rings with a small
// budget and hands report data to the light classes (HID, ...); anything heavy is marked pending and done by `work`,
// which an idle CPU runs from its idle loop and which gives the big lock up whenever another CPU is waiting for it
// (`sync::bkl::step_boundary`: one device per step).
// ---------------------------------------------------------------------------

/// Heavy work is waiting for the worker.
static WORK_PENDING: AtomicBool = AtomicBool::new(false);
/// A worker (or the fallback) is running.
static WORK_RUNNING: AtomicBool = AtomicBool::new(false);
/// Ticks the work has been waiting (no idle CPU came for it).
static WORK_AGE: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
/// Statistics for `/proc/pomelo_bklhold`: worker runs, runs in the tick fallback, longest run (microseconds),
/// light polls that found the controller busy, longest light poll (microseconds).
static ST_RUNS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
static ST_FALLBACK: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
static ST_MAX_RUN_US: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static ST_BUSY: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
static ST_MAX_POLL_US: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

pub fn stats_text() -> String {
    alloc::format!(
        "usb_worker_runs {}\nusb_worker_fallback_runs {}\nusb_worker_max_run_us {}\nusb_poll_controller_busy {}\nusb_poll_max_us {}\n",
        ST_RUNS.load(Ordering::Relaxed),
        ST_FALLBACK.load(Ordering::Relaxed),
        ST_MAX_RUN_US.load(Ordering::Relaxed),
        ST_BUSY.load(Ordering::Relaxed),
        ST_MAX_POLL_US.load(Ordering::Relaxed)
    )
}

fn us_since(t0: u64) -> u64 {
    crate::arch::cpu::rdtsc().wrapping_sub(t0) * 1000 / crate::arch::cpuinfo::tsc_khz().max(1)
}

/// Light handling of one controller's notifications (interrupt context): report data for classes that only copy it,
/// finished asynchronous transfers.  Port changes, hub notifications and retries stay queued for the worker.
fn dispatch_light(hc: &mut Xhci) -> bool {
    hc.process_events_n(256);
    let mut heavy = false;
    let mut keep = VecDeque::new();
    let mut budget = 256;
    while let Some(note) = hc.notes.pop_front() {
        if budget == 0 {
            keep.push_back(note);
            heavy = true;
            continue;
        }
        budget -= 1;
        match note {
            Note::PortChange(p) => {
                // a flapping port must not queue the same event without bound (one pending event per port is enough)
                if !keep.iter().any(|n| matches!(n, Note::PortChange(q) if *q == p)) {
                    keep.push_back(note);
                }
                heavy = true;
            }
            Note::Urb { slot, generation, dci, cc, data } => usbfs::urb_done(hc, slot, generation, dci, cc, data),
            Note::In { slot, generation, dci, data } => {
                if hc.slot_gen(slot, generation).is_none() {
                    continue;
                }
                match hc.owner_of(slot, dci) {
                    Some(owner) if owner.heavy() => {
                        // a babbling device whose driver runs on the worker (hub, Bluetooth...) while the worker is starved:
                        // bound the backlog (the data is dropped, as a real controller overruns)
                        if keep.len() < 4096 {
                            keep.push_back(Note::In { slot, generation, dci, data });
                        }
                        heavy = true;
                    }
                    Some(owner) => owner.data(hc, slot, dci, &data),
                    None => {}
                }
            }
        }
    }
    hc.notes = keep;
    heavy || !hc.hub_ports.is_empty() || hc.retry_due() || bt::wants_flush(hc.index)
}

/// Timer-tick / IRQ entry: bounded work only (see above).
pub fn poll() {
    uvc::tick_virtual();
    uac::tick();
    if !PRESENT.load(Ordering::Relaxed) {
        publish_nodes_light(); // the virtual camera needs no controller
        return;
    }
    let t0 = crate::arch::cpu::rdtsc();
    let mut heavy = false;
    // A worker may be inside a controller operation (holding the list): leave it alone, it drains the rings itself.
    match CTRLS.try_lock() {
        Some(mut list) => {
            for hc in list.iter_mut() {
                heavy |= dispatch_light(hc);
            }
        }
        None => {
            ST_BUSY.fetch_add(1, Ordering::Relaxed);
        }
    }
    if let Some(mut list) = OHCIS.try_lock() {
        for hc in list.iter_mut() {
            hc.poll(false);
            heavy |= hc.needs_work();
        }
    }
    publish_nodes_light();
    heavy |= storage::peek_new();
    if heavy {
        WORK_PENDING.store(true, Ordering::Release);
    }
    let us = us_since(t0);
    if us > ST_MAX_POLL_US.load(Ordering::Relaxed) {
        ST_MAX_POLL_US.store(us, Ordering::Relaxed);
    }
    tick_worker();
}

/// Called from `poll` every tick: get an idle CPU to run the pending heavy work; when none comes for 2 s (every CPU busy
/// with user code), run it here, in the tick, as the old code always did.
fn tick_worker() {
    if !WORK_PENDING.load(Ordering::Acquire) {
        WORK_AGE.store(0, Ordering::Relaxed);
        return;
    }
    if WORK_RUNNING.load(Ordering::Relaxed) {
        return;
    }
    let age = WORK_AGE.fetch_add(1, Ordering::Relaxed) + 1;
    if age % 4 == 1 {
        crate::task::kick_one_idle();
    }
    if age > 2 * crate::arch::pic::HZ as u32 && work_enter() {
        ST_FALLBACK.fetch_add(1, Ordering::Relaxed);
        work();
        work_leave();
    }
}

/// Does CPU `cpu` have USB work to do?  CPU 0 keeps the timer tick, so it only takes the work when it is the only CPU.
pub fn work_wanted(cpu: usize) -> bool {
    WORK_PENDING.load(Ordering::Acquire) && !WORK_RUNNING.load(Ordering::Relaxed) && (cpu != 0 || crate::arch::smp::online() == 1)
}

/// Claim the worker role (one CPU at a time).
pub fn work_enter() -> bool {
    WORK_RUNNING.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_ok()
}

pub fn work_leave() {
    WORK_RUNNING.store(false, Ordering::Release);
}

/// The heavy part: enumeration, hub walks, retries, class binding, new disks.  Holds the big lock only between the waits
/// (one device per step, `sync::bkl::step_boundary` between steps).
pub fn work() {
    WORK_PENDING.store(false, Ordering::Release);
    let t0 = crate::arch::cpu::rdtsc();
    let n = lock_ctrls().len();
    let mut more = false;
    for i in 0..n {
        more |= with_ctrl(i as u8, |hc| {
            if hc.has_port_work() {
                println!("usb: {}: enumeration in progress", hc.name);
            }
            dispatch_n(hc, 1);
            hc.has_port_work() && (!hc.hub_ports.is_empty() || hc.notes.iter().any(|n| matches!(n, Note::PortChange(_))))
        })
        .unwrap_or(false);
    }
    if more {
        WORK_PENDING.store(true, Ordering::Release); // the next step comes after the lock went round
    }
    let mut hcs = OHCIS.lock();
    for hc in hcs.iter_mut() {
        hc.poll(true);
    }
    drop(hcs);
    publish_nodes();
    ST_RUNS.fetch_add(1, Ordering::Relaxed);
    let us = us_since(t0);
    if us > ST_MAX_RUN_US.load(Ordering::Relaxed) {
        ST_MAX_RUN_US.store(us, Ordering::Relaxed);
    }
    if us > 100_000 {
        println!("usb: worker run took {} ms", us / 1000);
    }
}

/// Create /dev entries for devices that appeared since the last call (cheap part: no disk access).
fn publish_nodes_light() {
    let mut nodes = uvc::take_new_nodes();
    if PRESENT.load(Ordering::Relaxed) {
        nodes.extend(input::take_new_nodes());
        nodes.extend(serial::take_new_nodes());
        nodes.extend(usbfs::take_new_nodes());
    }
    if !nodes.is_empty() {
        let _ = crate::fs::ramfs::add_usb_nodes(&nodes);
    }
}

/// Create /dev entries for devices that appeared since the last call, and scan the partitions of new disks.
pub fn publish_nodes() {
    publish_nodes_light();
    if PRESENT.load(Ordering::Relaxed) && storage::take_new() {
        super::part::scan_new(false);
        let _ = crate::fs::ramfs::add_block_aliases(&super::part::aliases());
        let _ = crate::fs::ramfs::add_block_devices(&crate::drivers::block::node_names());
    }
}

pub fn shutdown() {
    PRESENT.store(false, Ordering::Relaxed);
    let mut list = core::mem::take(&mut *CTRLS.lock());
    for hc in list.iter_mut() {
        hc.shutdown();
    }
    drop(list);
    let mut olist = core::mem::take(&mut *OHCIS.lock());
    for hc in olist.iter_mut() {
        hc.shutdown();
    }
    drop(olist);
    *CONSOLE_IN.lock() = VecDeque::new();
    input::reset();
    uvc::reset();
    uac::reset();
    bt::reset();
    serial::reset();
    storage::reset();
    usbfs::reset();
}

// ---------------------------------------------------------------------------
// Device nodes (/dev/input/eventN, /dev/ttyUSBN, /dev/bus/usb/BBB/DDD).
// ---------------------------------------------------------------------------

pub const NODE_INPUT: u32 = 1;
pub const NODE_TTYUSB: u32 = 2;
pub const NODE_TTYACM: u32 = 3;
pub const NODE_USBFS: u32 = 4;
pub const NODE_VIDEO: u32 = 5;

pub fn node_code(kind: u32, a: u32, b: u32) -> u32 {
    kind << 16 | a << 8 | b
}

/// `st_rdev` of a node.
pub fn rdev(code: u32) -> u64 {
    let (kind, a, b) = (code >> 16, (code >> 8) & 0xff, code & 0xff);
    let (major, minor) = match kind {
        NODE_INPUT => (13, 64 + b),
        NODE_TTYUSB => (188, b),
        NODE_TTYACM => (166, b),
        NODE_USBFS => (189, (a.saturating_sub(1)) * 128 + b.saturating_sub(1)),
        NODE_VIDEO => (81, b),
        _ => (0, 0),
    };
    (((major << 8) | (minor & 0xff) | ((minor >> 8) << 20)) as u64)
}

/// Open a node: an object that implements the file operations.
pub fn open_node(code: u32, flags: u32) -> Result<Arc<dyn crate::fs::FileObject>, Errno> {
    let (kind, a, b) = (code >> 16, ((code >> 8) & 0xff) as u8, (code & 0xff) as u8);
    match kind {
        NODE_INPUT => input::open(b as usize),
        NODE_TTYUSB | NODE_TTYACM => serial::open(kind, b as usize, flags),
        NODE_USBFS => usbfs::open(a, b),
        NODE_VIDEO => uvc::open(b as usize, flags),
        _ => Err(ENODEV),
    }
}

/// `usb.selftest=parse`: malformed descriptors must never panic.
pub fn selftest() {
    let mut seed = 0x1234_5678_9abc_def1u64;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    #[rustfmt::skip]
    let dev: [u8; 18] = [18, 1, 0, 2, 0, 0, 0, 64, 0x27, 0x06, 0x01, 0, 0, 1, 1, 2, 3, 1];
    #[rustfmt::skip]
    let cfg: &[u8] = &[
        9, 2, 59, 0, 2, 1, 0, 0xa0, 50,
        9, 4, 0, 0, 1, 3, 1, 1, 0,  9, 0x21, 0x11, 1, 0, 1, 0x22, 63, 0,  7, 5, 0x81, 3, 8, 0, 10,
        9, 4, 1, 0, 2, 8, 6, 0x50, 0,  7, 5, 0x81, 2, 0, 2, 0,  7, 5, 0x02, 2, 0, 2, 0,  6, 0x30, 1, 0, 0, 0,
    ];
    let mut count = 0u32;
    let mut parsed = 0u32;
    // Every truncation of the valid descriptor.
    for n in 0..=cfg.len() {
        count += 1;
        parsed += DevInfo::parse(&dev, &cfg[..n]).is_some() as u32;
    }
    for round in 0..20000u32 {
        let mut c = cfg.to_vec();
        match round % 3 {
            0 => {
                for _ in 0..1 + next() % 6 {
                    let i = (next() as usize) % c.len();
                    c[i] = next() as u8;
                }
            }
            1 => c = (0..(next() % 200)).map(|_| next() as u8).collect(),
            _ => {
                let i = (next() as usize) % c.len();
                c[i] ^= 1 << (next() % 8);
            }
        }
        let mut d = dev;
        if round % 5 == 0 {
            d[(next() as usize) % 18] = next() as u8;
        }
        count += 1;
        if let Some(info) = DevInfo::parse(&d, &c) {
            parsed += 1;
            // Everything that downstream code indexes must be self-consistent.
            for i in &info.interfaces {
                assert!(i.eps.len() <= MAX_ENDPOINTS);
            }
        }
    }
    let (hid_descs, hid_reports) = hid::selftest(4000);
    let decode = hid::selftest_decode();
    println!("usb selftest: hid decode (boot keyboard, boot mouse, absolute tablet): {}", if decode { "ok" } else { "FAILED" });
    println!("usb selftest: {} descriptors ({} accepted), {} hid descriptors, {} hid reports, no panics: ok", count, parsed, hid_descs, hid_reports);
}
