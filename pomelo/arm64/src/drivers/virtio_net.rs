// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! virtio-net over virtio-mmio (`-netdev user,id=n0 -device virtio-net-device,netdev=n0`).  One receive queue and one
//! transmit queue of 128 buffers of 2 KiB; the only feature asked for is VIRTIO_NET_F_MAC (no checksum or segmentation
//! offload, no mergeable buffers, no control queue, no multiqueue), so every frame is a plain Ethernet frame of at most
//! 1514 bytes behind a zeroed virtio_net_hdr (10 bytes on legacy transports, 12 on modern ones).  There is no interrupt:
//! the kernel network thread (`inet::thread`) polls the receive queue.  DMA is by physical address; QEMU is cache
//! coherent (real hardware would need cache maintenance, as for the other virtio drivers).

use super::virtio::{self, Transport, VQueue};
use crate::errno::*;
use crate::mm::{paging, phys};
use crate::sync::Spinlock;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

const NBUF: usize = 128;
pub const BUF: usize = 2048;
const F_MAC: u32 = 1 << 5;

struct Bufs {
    pa: Vec<u64>,
}

impl Bufs {
    fn new() -> Result<Bufs, Errno> {
        let mut pa = Vec::with_capacity(NBUF);
        for _ in 0..NBUF / 2 {
            let f = phys::alloc_frame().ok_or(ENOMEM)?;
            pa.push(f);
            pa.push(f + 2048);
        }
        Ok(Bufs { pa })
    }
    fn va(&self, i: usize) -> u64 {
        paging::phys_to_virt(self.pa[i])
    }
}

struct Rx {
    q: VQueue,
    bufs: Bufs,
}

struct Tx {
    q: VQueue,
    bufs: Bufs,
    free: Vec<u16>,
}

pub struct NetDev {
    t: Transport,
    rx: Spinlock<Rx>,
    tx: Spinlock<Tx>,
    pub mac: [u8; 6],
    hdr: usize,
    pub rx_pkts: AtomicU64,
    pub rx_bytes: AtomicU64,
    pub tx_pkts: AtomicU64,
    pub tx_bytes: AtomicU64,
    pub rx_drops: AtomicU64,
    pub tx_drops: AtomicU64,
}

static DEV: Spinlock<Option<Arc<NetDev>>> = Spinlock::new(None);

/// The first virtio-net device, if the machine has one.
pub fn get() -> Option<Arc<NetDev>> {
    DEV.lock().clone()
}

impl NetDev {
    fn new(t: Transport) -> Result<Arc<NetDev>, Errno> {
        let feats = virtio::init_device(&t, F_MAC)?;
        let mut mac = [0u8; 6];
        if feats & F_MAC != 0 {
            for (i, b) in mac.iter_mut().enumerate() {
                *b = virtio::cfg_rd8(&t, i as u64);
            }
        } else {
            crate::rng::fill(&mut mac);
            mac[0] = (mac[0] & 0xfe) | 2; // locally administered unicast
        }
        let hdr = if t.version == 2 { 12 } else { 10 };
        let mut rxq = VQueue::new(&t, 0, NBUF)?;
        let txq = VQueue::new(&t, 1, NBUF)?;
        let rbufs = Bufs::new()?;
        for i in 0..NBUF {
            rxq.set_desc(i as u16, rbufs.pa[i], BUF as u32, true, None);
            rxq.submit(&t, i as u16);
        }
        let tbufs = Bufs::new()?;
        virtio::driver_ok(&t);
        Ok(Arc::new(NetDev {
            t,
            rx: Spinlock::new(Rx { q: rxq, bufs: rbufs }),
            tx: Spinlock::new(Tx { q: txq, bufs: tbufs, free: (0..NBUF as u16).collect() }),
            mac,
            hdr,
            rx_pkts: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
            tx_pkts: AtomicU64::new(0),
            tx_bytes: AtomicU64::new(0),
            rx_drops: AtomicU64::new(0),
            tx_drops: AtomicU64::new(0),
        }))
    }

    /// Hand every received frame to `f` (the buffer goes back to the device first).  Returns how many there were.
    pub fn poll(&self, scratch: &mut [u8], mut f: impl FnMut(&[u8])) -> usize {
        let mut n = 0;
        loop {
            let len = {
                let mut g = self.rx.lock();
                let r = &mut *g;
                let Some((id, len)) = r.q.pop_used() else { break };
                let id = id as usize;
                let len = (len as usize).min(BUF);
                let ok = id < NBUF && len > self.hdr;
                let mut out = 0;
                if ok {
                    out = len - self.hdr;
                    unsafe { core::ptr::copy_nonoverlapping((r.bufs.va(id) + self.hdr as u64) as *const u8, scratch.as_mut_ptr(), out) };
                }
                if id < NBUF {
                    r.q.submit(&self.t, id as u16);
                }
                out
            };
            if len == 0 {
                self.rx_drops.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            self.rx_pkts.fetch_add(1, Ordering::Relaxed);
            self.rx_bytes.fetch_add(len as u64, Ordering::Relaxed);
            n += 1;
            f(&scratch[..len]);
        }
        n
    }

    /// Queue one Ethernet frame (without the virtio header).  Dropped when the queue is full.
    pub fn send(&self, frame: &[u8]) -> Result<(), Errno> {
        if frame.len() > BUF - self.hdr || frame.len() < 14 {
            return Err(EMSGSIZE);
        }
        let mut g = self.tx.lock();
        let tx = &mut *g;
        while let Some((id, _)) = tx.q.pop_used() {
            tx.free.push(id);
        }
        let Some(id) = tx.free.pop() else {
            self.tx_drops.fetch_add(1, Ordering::Relaxed);
            return Err(ENOBUFS);
        };
        let va = tx.bufs.va(id as usize);
        unsafe {
            core::ptr::write_bytes(va as *mut u8, 0, self.hdr);
            core::ptr::copy_nonoverlapping(frame.as_ptr(), (va + self.hdr as u64) as *mut u8, frame.len());
        }
        tx.q.set_desc(id, tx.bufs.pa[id as usize], (self.hdr + frame.len()) as u32, false, None);
        tx.q.submit(&self.t, id);
        self.tx_pkts.fetch_add(1, Ordering::Relaxed);
        self.tx_bytes.fetch_add(frame.len() as u64, Ordering::Relaxed);
        Ok(())
    }
}

/// Bring up the first virtio-net device.  True when one was found.
pub fn probe() -> bool {
    for t in virtio::probe_mmio() {
        if t.device_id != virtio::DEV_NET {
            continue;
        }
        let ver = t.version;
        match NetDev::new(t) {
            Ok(d) => {
                let m = d.mac;
                crate::println!(
                    "virtio-net: eth0 v{} mac {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                    ver, m[0], m[1], m[2], m[3], m[4], m[5]
                );
                *DEV.lock() = Some(d);
                return true;
            }
            Err(e) => crate::println!("virtio-net: init failed: errno {}", e.0),
        }
    }
    false
}
