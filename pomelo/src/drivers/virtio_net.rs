// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! virtio-net (modern transport): a polled Ethernet NIC.
//!
//! Nothing optional is negotiated except the MAC address and link status: no
//! checksum offload, no segmentation offload, no merged receive buffers, no
//! control queue.  Every frame therefore travels with the plain 12-byte
//! `virtio_net_hdr`, and the stack computes all checksums itself.
//!
//! Receive: a fixed pool of buffers is always posted to the device; a frame is
//! copied out and its buffer posted again.  Transmit: frames are copied into a
//! pool of buffers handed to the device; completed ones are reclaimed lazily.

use super::net::{self, MAX_FRAME, Nic, NicStats};
use super::pci;
use super::virtio::{self, Buf, Dma, VirtioDevice};
use crate::errno::*;
use crate::sync::Spinlock;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

const F_MAC: u64 = 1 << 5;
const F_STATUS: u64 = 1 << 16;
const STATUS_LINK_UP: u16 = 1;

const RX_QUEUE: u16 = 0;
const TX_QUEUE: u16 = 1;
const QUEUE_SIZE: u16 = 64;
/// Size of `struct virtio_net_hdr_v1`: with VIRTIO_F_VERSION_1 the header always has 12 bytes
/// (the `num_buffers` field is present even when merged receive buffers are not negotiated).
const HDR: usize = 12;
/// One buffer: header plus the largest frame, rounded up.
const BUF: usize = 2048;
const RX_BUFFERS: usize = 32;
const TX_BUFFERS: usize = 32;

struct Inner {
    dev: VirtioDevice,
    rx: Dma,
    tx: Dma,
    /// token -> receive buffer index (a posted buffer's token is its descriptor head).
    rx_token: Vec<Option<usize>>,
    tx_token: Vec<Option<usize>>,
    tx_free: Vec<usize>,
    stats: NicStats,
    has_status: bool,
    dead: bool,
}

pub struct VirtioNet {
    name: String,
    mac: [u8; 6],
    inner: Spinlock<Inner>,
    bdf: (u8, u8, u8),
}

impl Inner {
    fn post_rx(&mut self, index: usize) -> bool {
        let addr = self.rx.phys() + (index * BUF) as u64;
        let Some(q) = self.dev.queue(RX_QUEUE) else { return false };
        match q.submit(&[Buf::writable(addr, BUF as u32)]) {
            Ok(token) => {
                if let Some(slot) = self.rx_token.get_mut(token as usize) {
                    *slot = Some(index);
                    true
                } else {
                    false
                }
            }
            Err(_) => false,
        }
    }

    /// Take back buffers the device has finished sending.
    fn reclaim_tx(&mut self) {
        loop {
            let Some(q) = self.dev.queue(TX_QUEUE) else { return };
            match q.poll_used() {
                Ok(Some(used)) => {
                    if let Some(slot) = self.tx_token.get_mut(used.token as usize).and_then(|s| s.take()) {
                        self.tx_free.push(slot);
                    }
                }
                Ok(None) => return,
                Err(_) => {
                    self.dead = true;
                    return;
                }
            }
        }
    }
}

impl Nic for VirtioNet {
    fn name(&self) -> &str {
        &self.name
    }

    fn mac(&self) -> [u8; 6] {
        self.mac
    }

    fn link_up(&self) -> bool {
        let i = self.inner.lock();
        if !i.has_status {
            return true;
        }
        i.dev.config_read16(6).map(|s| s & STATUS_LINK_UP != 0).unwrap_or(false)
    }

    fn transmit(&self, frame: &[u8]) -> bool {
        if frame.len() < 14 || frame.len() > MAX_FRAME {
            return false;
        }
        let mut i = self.inner.lock();
        if i.dead {
            return false;
        }
        i.reclaim_tx();
        let Some(slot) = i.tx_free.pop() else {
            i.stats.tx_dropped += 1;
            return false;
        };
        let at = slot * BUF;
        i.tx.write(at, &[0u8; HDR]);
        i.tx.write(at + HDR, frame);
        let addr = i.tx.phys() + at as u64;
        let Some(q) = i.dev.queue(TX_QUEUE) else { return false };
        match q.submit(&[Buf::readable(addr, (HDR + frame.len()) as u32)]) {
            Ok(token) => {
                q.notify();
                if let Some(t) = i.tx_token.get_mut(token as usize) {
                    *t = Some(slot);
                }
                i.stats.tx_frames += 1;
                i.stats.tx_bytes += frame.len() as u64;
                true
            }
            Err(_) => {
                i.tx_free.push(slot);
                i.stats.tx_dropped += 1;
                false
            }
        }
    }

    fn receive(&self, out: &mut Vec<u8>) -> bool {
        out.clear();
        let mut i = self.inner.lock();
        if i.dead {
            return false;
        }
        loop {
            let Some(q) = i.dev.queue(RX_QUEUE) else { return false };
            let used = match q.poll_used() {
                Ok(Some(u)) => u,
                Ok(None) => return false,
                Err(_) => {
                    i.dead = true;
                    return false;
                }
            };
            let Some(index) = i.rx_token.get_mut(used.token as usize).and_then(|s| s.take()) else {
                // A completion for something never posted: the device is misbehaving.
                i.dead = true;
                return false;
            };
            // The length comes from the device: clamp it to the buffer.
            let len = (used.len as usize).min(BUF);
            let ok = len >= HDR + 14 && len - HDR <= MAX_FRAME;
            if ok {
                out.resize(len - HDR, 0);
                i.rx.read(index * BUF + HDR, out);
                i.stats.rx_frames += 1;
                i.stats.rx_bytes += out.len() as u64;
            } else {
                i.stats.rx_dropped += 1;
            }
            if !i.post_rx(index) {
                i.dead = true;
            } else if let Some(q) = i.dev.queue(RX_QUEUE) {
                q.notify();
            }
            if ok {
                return true;
            }
        }
    }

    fn stats(&self) -> NicStats {
        self.inner.lock().stats
    }
}

impl Drop for Inner {
    fn drop(&mut self) {
        let irqs = self.dev.msi_received(0);
        if irqs > 0 {
            println!("virtio-net: {} MSI-X receive interrupts", irqs);
        }
        // Quiesce the device before the buffers it writes to are freed.
        if !self.dev.reset() {
            core::mem::replace(&mut self.rx, Dma::empty()).leak();
            core::mem::replace(&mut self.tx, Dma::empty()).leak();
        }
    }
}

/// MSI-X handler of the receive queue: the same work the timer tick does for the stack
/// (`net::poll`), but at once instead of up to a tick later.  The tick keeps polling as the fallback.
fn rx_irq(_ctx: usize) {
    crate::net::poll();
}

fn start(pci: pci::Device, name: String) -> Result<VirtioNet, Errno> {
    let mut dev = VirtioDevice::probe(pci)?;
    let features = dev.negotiate(F_MAC | F_STATUS, F_MAC)?;
    dev.setup_queue(RX_QUEUE, QUEUE_SIZE)?;
    dev.setup_queue(TX_QUEUE, QUEUE_SIZE)?;
    // Receive completions raise an MSI-X interrupt; transmit stays polled (reclaimed on the next send).
    let msix = dev.enable_msix(&[(RX_QUEUE, rx_irq, 0)]);
    println!("virtio-net: {}", if msix { "MSI-X receive interrupts" } else { "polled (no MSI-X)" });
    let mut mac = [0u8; 6];
    for (n, b) in mac.iter_mut().enumerate() {
        *b = dev.config_read8(n as u64)?;
    }
    let rx = Dma::alloc(RX_BUFFERS * BUF / 4096)?;
    let tx = Dma::alloc(TX_BUFFERS * BUF / 4096)?;
    let mut inner = Inner {
        dev,
        rx,
        tx,
        rx_token: alloc::vec![None; QUEUE_SIZE as usize],
        tx_token: alloc::vec![None; QUEUE_SIZE as usize],
        tx_free: (0..TX_BUFFERS).collect(),
        stats: NicStats::default(),
        has_status: features & F_STATUS != 0,
        dead: false,
    };
    for index in 0..RX_BUFFERS {
        if !inner.post_rx(index) {
            return Err(EIO);
        }
    }
    inner.dev.driver_ok();
    if let Some(q) = inner.dev.queue(RX_QUEUE) {
        q.notify();
    }
    Ok(VirtioNet { name, mac, inner: Spinlock::new(inner), bdf: (pci.bus, pci.dev, pci.func) })
}

/// Interfaces started here, by PCI address (hot-removal).
static NETS: Spinlock<Vec<((u8, u8, u8), Arc<dyn net::Nic>)>> = Spinlock::new(Vec::new());

/// Hot-removal of the PCI function at `bdf`.  The network stack may still hold the interface
/// (it keeps whichever NIC it started with); a stack that does not use it lets it go at once.
pub fn remove(bdf: (u8, u8, u8)) -> bool {
    let mut nets = NETS.lock();
    let Some(i) = nets.iter().position(|n| n.0 == bdf) else { return false };
    let (_, nic) = nets.remove(i);
    drop(nets);
    net::unregister(&nic);
    println!("{}: removed", nic.name());
    true
}

pub fn shutdown() {
    *NETS.lock() = Vec::new();
}

pub fn init() {
    let all = pci::devices();
    for pci in all.iter().filter(|d| virtio::device_type(d) == Some(virtio::TYPE_NET)) {
        let name = net::next_name();
        match start(*pci, name.clone()) {
            Ok(nic) => {
                let m = nic.mac;
                println!("{}: virtio-net, {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}", name, m[0], m[1], m[2], m[3], m[4], m[5]);
                net::set_model(&name, "virtio-net");
                let nic: Arc<dyn net::Nic> = Arc::new(nic);
                NETS.lock().push(((pci.bus, pci.dev, pci.func), nic.clone()));
                net::register(nic);
            }
            Err(e) => println!("{}: cannot start the virtio-net device (errno {})", name, e.0),
        }
    }
}
