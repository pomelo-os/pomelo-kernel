// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! The network interface the netstack (`inet.rs`) talks to: one Ethernet-framed NIC, either the virtio-net device or `wlan0`
//! (`drivers/wlan.rs`, WiFi over SDIO).  A WiFi interface wins when there is one (a Raspberry Pi has no virtio-net; under QEMU `wifi.mock=1`
//! selects the mock WiFi backend).  `inet.rs` only imports this module under the old names (`virtio_net`, `NetDev`).

use super::virtio_net::{self, NetDev};
use super::wlan::{self, WlanOps};
use crate::errno::*;
use crate::sync::Spinlock;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicU64, Ordering};

pub const BUF: usize = virtio_net::BUF;

enum Kind {
    Virtio(Arc<NetDev>),
    Wlan(Arc<dyn WlanOps>),
}

pub struct Nic {
    kind: Kind,
    pub mac: [u8; 6],
    pub rx_pkts: AtomicU64,
    pub rx_bytes: AtomicU64,
    pub tx_pkts: AtomicU64,
    pub tx_bytes: AtomicU64,
    pub rx_drops: AtomicU64,
    pub tx_drops: AtomicU64,
}

static NIC: Spinlock<Option<Arc<Nic>>> = Spinlock::new(None);

/// The interface, once there is one (WiFi first, else virtio-net).
pub fn get() -> Option<Arc<Nic>> {
    let mut g = NIC.lock();
    if g.is_none() {
        let (kind, mac) = if let Some(w) = wlan::get() {
            let m = w.mac();
            (Kind::Wlan(w), m)
        } else if let Some(v) = virtio_net::get() {
            let m = v.mac;
            (Kind::Virtio(v), m)
        } else {
            return None;
        };
        *g = Some(Arc::new(Nic {
            kind,
            mac,
            rx_pkts: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
            tx_pkts: AtomicU64::new(0),
            tx_bytes: AtomicU64::new(0),
            rx_drops: AtomicU64::new(0),
            tx_drops: AtomicU64::new(0),
        }));
    }
    g.clone()
}

impl Nic {
    /// Hand every received frame to `f`.  Returns how many there were.
    pub fn poll(&self, scratch: &mut [u8], mut f: impl FnMut(&[u8])) -> usize {
        match &self.kind {
            Kind::Virtio(d) => d.poll(scratch, |fr| {
                self.rx_pkts.fetch_add(1, Ordering::Relaxed);
                self.rx_bytes.fetch_add(fr.len() as u64, Ordering::Relaxed);
                f(fr)
            }),
            Kind::Wlan(w) => {
                w.poll();
                let mut n = 0;
                while let Some(fr) = w.recv() {
                    if fr.len() > scratch.len() {
                        self.rx_drops.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    scratch[..fr.len()].copy_from_slice(&fr);
                    self.rx_pkts.fetch_add(1, Ordering::Relaxed);
                    self.rx_bytes.fetch_add(fr.len() as u64, Ordering::Relaxed);
                    n += 1;
                    f(&scratch[..fr.len()]);
                }
                n
            }
        }
    }

    /// Queue one Ethernet frame.  A WiFi interface without a link drops it (`ENETDOWN`).
    pub fn send(&self, frame: &[u8]) -> Result<(), Errno> {
        let r = match &self.kind {
            Kind::Virtio(d) => d.send(frame),
            Kind::Wlan(w) => w.send(frame),
        };
        match r {
            Ok(()) => {
                self.tx_pkts.fetch_add(1, Ordering::Relaxed);
                self.tx_bytes.fetch_add(frame.len() as u64, Ordering::Relaxed);
            }
            Err(_) => {
                self.tx_drops.fetch_add(1, Ordering::Relaxed);
            }
        }
        r
    }
}
