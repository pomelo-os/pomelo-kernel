// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! virtio-input (virtio 1.x section 5.8): keyboards, mice and tablets of a
//! hypervisor as evdev devices.
//!
//! The device describes itself through its configuration space (name, which
//! event types, keys and axes it has); events arrive on the event queue as
//! 8-byte `{type, code, value}` records, which the timer tick drains into the
//! input core ([`super::input`]).  LED changes written by user space go back
//! on the status queue.  Key events of keyboards also reach the text console.

use super::input::{self, AbsInfo, InputHandle, InputInfo, OutputSink};
use super::pci;
use super::virtio::{self, Buf, Dma, VirtioDevice};
use crate::errno::*;
use crate::sync::Spinlock;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

const EVENT_QUEUE: u16 = 0;
const STATUS_QUEUE: u16 = 1;
const QUEUE_SIZE: u16 = 64;
const EVENT_SIZE: usize = 8;

const CFG_ID_NAME: u8 = 0x01;
const CFG_ID_SERIAL: u8 = 0x02;
const CFG_ID_DEVIDS: u8 = 0x03;
const CFG_PROP_BITS: u8 = 0x10;
const CFG_EV_BITS: u8 = 0x11;
const CFG_ABS_INFO: u8 = 0x12;

struct Inner {
    dev: VirtioDevice,
    /// One 8-byte slot per posted receive buffer.
    rx: Dma,
    tx: Dma,
    /// Descriptor token -> receive slot.
    rx_slot: Vec<Option<usize>>,
    dead: bool,
}

struct Pad {
    inner: Spinlock<Inner>,
    handle: Spinlock<Option<InputHandle>>,
    keyboard: bool,
}

static DEVICES: Spinlock<Vec<Arc<Pad>>> = Spinlock::new(Vec::new());

/// Select a configuration item and return its payload (at most `max` bytes).
fn config_item(dev: &VirtioDevice, select: u8, subsel: u8, max: usize) -> Vec<u8> {
    if dev.config_write8(0, select).is_err() || dev.config_write8(1, subsel).is_err() {
        return Vec::new();
    }
    // The size is the device's claim: clamp it to the 128-byte union.
    let size = dev.config_read8(2).unwrap_or(0) as usize;
    let n = size.min(128).min(max);
    (0..n).filter_map(|i| dev.config_read8(8 + i as u64).ok()).collect()
}

fn text(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

fn words64(b: &[u8], out: &mut [u64]) {
    for (i, byte) in b.iter().enumerate() {
        if let Some(w) = out.get_mut(i / 8) {
            *w |= (*byte as u64) << (8 * (i % 8));
        }
    }
}

struct Leds(Arc<Pad>);

impl OutputSink for Leds {
    fn output(&self, typ: u16, code: u16, value: i32) {
        let mut i = self.0.inner.lock();
        if i.dead {
            return;
        }
        let mut ev = [0u8; EVENT_SIZE];
        ev[0..2].copy_from_slice(&typ.to_le_bytes());
        ev[2..4].copy_from_slice(&code.to_le_bytes());
        ev[4..8].copy_from_slice(&value.to_le_bytes());
        i.tx.write(0, &ev);
        let addr = i.tx.phys();
        if let Some(q) = i.dev.queue(STATUS_QUEUE) {
            // A short wait: the device just consumes the record.
            if q.submit_sync(&[Buf::readable(addr, EVENT_SIZE as u32)], 100).is_err() {
                i.dead = true;
            }
        }
    }
}

fn start(pci: pci::Device, number: usize) -> Result<(), Errno> {
    let mut dev = VirtioDevice::probe(pci)?;
    dev.negotiate(0, 0)?;
    dev.setup_queue(EVENT_QUEUE, QUEUE_SIZE)?;
    let status_ok = dev.setup_queue(STATUS_QUEUE, 8).is_ok();
    let qsize = dev.queue(EVENT_QUEUE).map(|q| q.size()).ok_or(ENODEV)? as usize;

    // Describe the device.
    let name = text(&config_item(&dev, CFG_ID_NAME, 0, 128));
    let serial = text(&config_item(&dev, CFG_ID_SERIAL, 0, 128));
    let ids = config_item(&dev, CFG_ID_DEVIDS, 0, 8);
    let mut info = InputInfo::new(if name.is_empty() { "virtio-input" } else { &name }, input::BUS_VIRTUAL);
    info.phys = alloc::format!("virtio{}/input0", number);
    info.uniq = serial;
    info.vendor = 0x0001;
    info.product = 0x0001;
    info.version = 0x0001;
    if ids.len() >= 8 {
        let g = |i: usize| u16::from_le_bytes([ids[i], ids[i + 1]]);
        (info.bustype, info.vendor, info.product, info.version) = (g(0), g(2), g(4), g(6));
    }
    let mut props = [0u64; 1];
    words64(&config_item(&dev, CFG_PROP_BITS, 0, 8), &mut props);
    info.props = props[0] as u32;
    // A type is supported if the device has a bitmap (a non-empty payload) for it.
    for t in 0..0x20u8 {
        if !config_item(&dev, CFG_EV_BITS, t, 128).is_empty() {
            info.ev |= 1 << t;
        }
    }
    info.ev |= 1;
    for t in 1..0x20u8 {
        if info.ev >> t & 1 == 0 {
            continue;
        }
        let bits = config_item(&dev, CFG_EV_BITS, t, 128);
        match t as u16 {
            input::EV_KEY => words64(&bits, &mut info.key),
            input::EV_REL => {
                let mut w = [0u64; 1];
                words64(&bits, &mut w);
                info.rel = w[0] as u32 & 0xffff;
            }
            input::EV_ABS => {
                let mut w = [0u64; 1];
                words64(&bits, &mut w);
                info.abs = w[0];
                for axis in 0..64u8 {
                    if info.abs >> axis & 1 == 0 {
                        continue;
                    }
                    let a = config_item(&dev, CFG_ABS_INFO, axis, 20);
                    if a.len() >= 20 {
                        let g = |i: usize| i32::from_le_bytes(a[4 * i..4 * i + 4].try_into().unwrap());
                        info.abs_info[axis as usize] = AbsInfo { value: 0, minimum: g(0), maximum: g(1), fuzz: g(2), flat: g(3), resolution: g(4) };
                    }
                }
            }
            input::EV_LED => {
                let mut w = [0u64; 1];
                words64(&bits, &mut w);
                info.led = w[0] as u32;
            }
            input::EV_MSC => {
                let mut w = [0u64; 1];
                words64(&bits, &mut w);
                info.msc = w[0] as u32;
            }
            _ => {}
        }
    }
    let keyboard = info.key[0] >> 30 & 1 != 0 && info.key[0] >> 16 & 1 != 0; // KEY_A and KEY_Q

    // Buffers for incoming events.
    let rx = Dma::alloc((qsize * EVENT_SIZE).div_ceil(4096).max(1))?;
    let tx = Dma::alloc(1)?;
    let mut inner = Inner { dev, rx, tx, rx_slot: alloc::vec![None; qsize.max(1)], dead: false };
    for slot in 0..qsize {
        let addr = inner.rx.phys() + (slot * EVENT_SIZE) as u64;
        let Some(q) = inner.dev.queue(EVENT_QUEUE) else { return Err(EIO) };
        let token = q.submit(&[Buf::writable(addr, EVENT_SIZE as u32)])?;
        if let Some(s) = inner.rx_slot.get_mut(token as usize) {
            *s = Some(slot);
        }
    }
    inner.dev.driver_ok();
    if let Some(q) = inner.dev.queue(EVENT_QUEUE) {
        q.notify();
    }
    let pad = Arc::new(Pad { inner: Spinlock::new(inner), handle: Spinlock::new(None), keyboard });
    if status_ok && info.ev >> input::EV_LED & 1 != 0 {
        info.sink = Some(Arc::new(Leds(pad.clone())));
    }
    let handle = input::register_device(info)?;
    *pad.handle.lock() = Some(handle);
    DEVICES.lock().push(pad);
    Ok(())
}

pub fn init() {
    let all = pci::devices();
    let mut n = 0;
    for p in all.iter().filter(|d| virtio::device_type(d) == Some(virtio::TYPE_INPUT)) {
        if let Err(e) = start(*p, n) {
            println!("virtio-input: cannot start the device at {:02x}:{:02x}.{} (errno {})", p.bus, p.dev, p.func, e.0);
        }
        n += 1;
    }
}

/// Drain the event queues (called from the timer tick).
pub fn poll() {
    let Some(devs) = Some(DEVICES.lock().clone()) else { return };
    for pad in devs {
        let mut events: Vec<(u16, u16, i32)> = Vec::new();
        {
            let mut i = pad.inner.lock();
            if i.dead {
                continue;
            }
            for _ in 0..256 {
                let Some(q) = i.dev.queue(EVENT_QUEUE) else { break };
                let used = match q.poll_used() {
                    Ok(Some(u)) => u,
                    Ok(None) => break,
                    Err(_) => {
                        i.dead = true;
                        break;
                    }
                };
                let Some(slot) = i.rx_slot.get_mut(used.token as usize).and_then(|s| s.take()) else {
                    i.dead = true; // a completion for something never posted
                    break;
                };
                if used.len as usize >= EVENT_SIZE {
                    let mut raw = [0u8; EVENT_SIZE];
                    i.rx.read(slot * EVENT_SIZE, &mut raw);
                    events.push((
                        u16::from_le_bytes([raw[0], raw[1]]),
                        u16::from_le_bytes([raw[2], raw[3]]),
                        i32::from_le_bytes(raw[4..8].try_into().unwrap()),
                    ));
                }
                let addr = i.rx.phys() + (slot * EVENT_SIZE) as u64;
                let Some(q) = i.dev.queue(EVENT_QUEUE) else { break };
                match q.submit(&[Buf::writable(addr, EVENT_SIZE as u32)]) {
                    Ok(token) => {
                        if let Some(s) = i.rx_slot.get_mut(token as usize) {
                            *s = Some(slot);
                        }
                    }
                    Err(_) => {
                        i.dead = true;
                        break;
                    }
                }
            }
            if let Some(q) = i.dev.queue(EVENT_QUEUE) {
                q.notify();
            }
        }
        let h = pad.handle.lock();
        let Some(h) = h.as_ref() else { continue };
        for (t, c, v) in events {
            if super::drm::TRACE.load(core::sync::atomic::Ordering::Relaxed) {
                println!("virtio-input: ev {} {} {}", t, c, v);
            }
            if pad.keyboard && t == input::EV_KEY {
                input::console_key(c, v);
            }
            h.report(t, c, v);
        }
    }
}

pub fn shutdown() {
    let all = core::mem::take(&mut *DEVICES.lock());
    for pad in all {
        pad.handle.lock().take();
    }
}
