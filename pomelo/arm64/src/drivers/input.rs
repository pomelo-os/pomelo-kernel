// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! virtio-input (virtio-mmio: `-device virtio-keyboard-device`, `virtio-mouse-device`, `virtio-tablet-device`).  Each device
//! becomes `/dev/input/eventN` in the order found, speaking the Linux evdev byte format (struct input_event, 24 bytes:
//! timeval, type, code, value) with the usual EVIOCG* queries answered from the device's own config space.
//! There is no interrupt: the event queue is drained from the 100 Hz timer tick on CPU 0 (so input latency is up to 10 ms)
//! and from `read`/`poll`.  No LED/status queue, no force feedback.

use super::virtio::{self, Transport, VQueue};
use crate::errno::*;
use crate::mm::{paging, phys};
use crate::sync::Spinlock;
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

const DEV_INPUT: u32 = 18;
const NBUF: usize = 64;
const CFG_ID_NAME: u8 = 0x01;
const CFG_EV_BITS: u8 = 0x11;
const CFG_ABS_INFO: u8 = 0x12;

struct Inner {
    t: Transport,
    q: VQueue,
    bufs: u64,
    ring: VecDeque<[u8; 24]>,
    dropped: u64,
}

pub struct InputDev {
    inner: Spinlock<Inner>,
    pub name: String,
    pub has_abs: bool,
}

/// Set from the kernel command line word `arm64.noinputirq=1` (or `arm64.noinputirq`): no GIC interrupt, the 100 Hz tick drains the queue.
static IRQ_OFF: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static DEVS: Spinlock<Vec<Arc<InputDev>>> = Spinlock::new(Vec::new());

pub fn devices() -> Vec<Arc<InputDev>> {
    DEVS.lock().clone()
}

pub fn get(i: usize) -> Option<Arc<InputDev>> {
    DEVS.lock().get(i).cloned()
}

fn select(t: &Transport, sel: u8, sub: u8) -> usize {
    virtio::cfg_wr8(t, 0, sel);
    virtio::cfg_wr8(t, 1, sub);
    virtio::cfg_rd8(t, 2) as usize
}

fn cfg_bytes(t: &Transport, sel: u8, sub: u8) -> Vec<u8> {
    let n = select(t, sel, sub);
    (0..n).map(|i| virtio::cfg_rd8(t, 8 + i as u64)).collect()
}

impl Inner {
    /// Move completed event buffers into the ring and hand the buffers back to the device.  True if events arrived.
    fn drain(&mut self) -> bool {
        let mut got = false;
        // Acknowledge the device interrupt before looking at the queue (also on the tick/read path: a status left set keeps the line high, so no new edge).
        let st = self.t.rd(0x60);
        if st != 0 {
            self.t.wr(0x64, st);
        }
        while let Some((id, _len)) = self.q.pop_used() {
            let b = (self.bufs + id as u64 * 8) as *const u8;
            let (ty, code, val) = unsafe {
                (u16::from_le_bytes([*b, *b.add(1)]), u16::from_le_bytes([*b.add(2), *b.add(3)]), u32::from_le_bytes([*b.add(4), *b.add(5), *b.add(6), *b.add(7)]))
            };
            let ns = crate::time::realtime_ns();
            let mut e = [0u8; 24];
            e[0..8].copy_from_slice(&(ns / 1_000_000_000).to_le_bytes());
            e[8..16].copy_from_slice(&((ns % 1_000_000_000) / 1000).to_le_bytes());
            e[16..18].copy_from_slice(&ty.to_le_bytes());
            e[18..20].copy_from_slice(&code.to_le_bytes());
            e[20..24].copy_from_slice(&val.to_le_bytes());
            if self.ring.len() >= 4096 {
                self.ring.pop_front();
                self.dropped += 1;
            }
            self.ring.push_back(e);
            got = true;
            self.q.submit(&self.t, id);
        }
        got
    }
}

impl InputDev {
    /// Drain the device; true when new events were queued.
    pub fn pump(&self) -> bool {
        self.inner.lock().drain()
    }

    pub fn has_events(&self) -> bool {
        let mut g = self.inner.lock();
        g.drain();
        !g.ring.is_empty()
    }

    /// Up to `max` whole events (24 bytes each), appended to `out`.
    pub fn take(&self, max: usize, out: &mut Vec<u8>) -> usize {
        let mut g = self.inner.lock();
        g.drain();
        let mut n = 0;
        while n < max {
            match g.ring.pop_front() {
                Some(e) => out.extend_from_slice(&e),
                None => break,
            }
            n += 1;
        }
        n
    }

    /// Config-space queries behind EVIOCGBIT (`ev` = event type, 0 = the types themselves) and EVIOCGABS.
    pub fn ev_bits(&self, ev: u8) -> Vec<u8> {
        let g = self.inner.lock();
        if ev == 0 {
            // virtio has no "which event types" query: a type is supported when its code bitmap is not empty (as Linux's driver does).
            let mut b = alloc::vec![1u8, 0, 0, 0]; // EV_SYN always
            for ty in 1u8..32 {
                if select(&g.t, CFG_EV_BITS, ty) > 0 {
                    b[(ty / 8) as usize] |= 1 << (ty % 8);
                }
            }
            return b;
        }
        cfg_bytes(&g.t, CFG_EV_BITS, ev)
    }
    /// (min, max, fuzz, flat, res) of an absolute axis.
    pub fn abs_info(&self, axis: u8) -> Option<[u32; 5]> {
        let g = self.inner.lock();
        let b = cfg_bytes(&g.t, CFG_ABS_INFO, axis);
        if b.len() < 20 {
            return None;
        }
        let mut r = [0u32; 5];
        for i in 0..5 {
            r[i] = u32::from_le_bytes(b[i * 4..i * 4 + 4].try_into().unwrap());
        }
        Some(r)
    }
}

/// Called from the timer tick on CPU 0: drain every device and wake pollers when something arrived.
pub fn tick() {
    if crate::cpu::cpu_id() != 0 {
        return;
    }
    let devs = DEVS.lock();
    let mut any = false;
    for d in devs.iter() {
        any |= d.pump();
    }
    drop(devs);
    if any {
        crate::fs::notify();
    }
}

/// virtio-mmio interrupt of slot `slot`: acknowledge the device first, then drain (an event that completes after the ack raises a new edge).
pub fn irq(slot: u32) {
    static N: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
    if N.fetch_add(1, core::sync::atomic::Ordering::Relaxed) == 0 {
        crate::println!("virtio-input: first interrupt (slot {})", slot);
    }
    let devs = DEVS.lock();
    let mut any = false;
    for d in devs.iter() {
        let mut g = d.inner.lock();
        if g.t.index != slot {
            continue;
        }
        any |= g.drain();
    }
    drop(devs);
    if any {
        crate::fs::notify();
    }
}

pub fn probe() -> usize {
    let mut n = 0;
    {
        let c = crate::platform::CMDLINE.lock();
        if c.split_ascii_whitespace().any(|w| w == "arm64.noinputirq" || w == "arm64.noinputirq=1") {
            IRQ_OFF.store(true, core::sync::atomic::Ordering::Relaxed);
            crate::println!("virtio-input: arm64.noinputirq: interrupt disabled, tick drain only");
        }
    }
    for t in virtio::probe_mmio() {
        if t.device_id != DEV_INPUT {
            continue;
        }
        let (ti, tv) = (t.index, t.version);
        match setup(t) {
            Ok(d) => {
                let rng = match (d.has_abs, d.abs_info(0), d.abs_info(1)) {
                    (true, Some(x), Some(y)) => alloc::format!(" (absolute, x {}..{}, y {}..{})", x[0], x[1], y[0], y[1]),
                    (true, _, _) => String::from(" (absolute, ranges unreadable)"),
                    _ => String::new(),
                };
                crate::println!("virtio-input: /dev/input/event{} \"{}\" slot {} v{}{}", n, d.name, ti, tv, rng);
                DEVS.lock().push(d);
                if !IRQ_OFF.load(core::sync::atomic::Ordering::Relaxed) && crate::gic::enable_spi(48 + ti) {
                    crate::println!("virtio-input: slot {} irq {} enabled (the 100 Hz tick still drains as a fallback)", ti, 48 + ti);
                }
                n += 1;
            }
            Err(e) => crate::println!("virtio-input: init failed: errno {}", e.0),
        }
    }
    n
}

fn setup(t: Transport) -> Result<Arc<InputDev>, Errno> {
    virtio::init_device(&t, 0)?;
    let name = String::from_utf8_lossy(&cfg_bytes(&t, CFG_ID_NAME, 0)).trim_matches(|c: char| c == '\0' || c == ' ').into();
    let has_abs = !cfg_bytes(&t, CFG_EV_BITS, 3).is_empty();
    let mut q = VQueue::new(&t, 0, NBUF)?;
    let pa = phys::alloc_frame().ok_or(ENOMEM)?;
    for i in 0..NBUF as u16 {
        q.set_desc(i, pa + i as u64 * 8, 8, true, None);
    }
    virtio::driver_ok(&t);
    for i in 0..NBUF as u16 {
        q.submit(&t, i);
    }
    Ok(Arc::new(InputDev { inner: Spinlock::new(Inner { t, q, bufs: paging::phys_to_virt(pa), ring: VecDeque::new(), dropped: 0 }), name, has_abs }))
}
