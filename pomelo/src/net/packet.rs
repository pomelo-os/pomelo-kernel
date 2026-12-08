// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! AF_PACKET sockets: raw Ethernet frames of one interface, filtered by EtherType.
//!
//! What EAPOL (0x888E) users such as wpa_supplicant and hostapd, DHCP clients and ARP tools need.
//! Frames reach a socket from two places: the stack's own NIC (copied in `NetDev::receive`) and
//! every other registered NIC (drained here on the timer tick, only while a packet socket exists).
//! Transmission goes straight to the NIC, bypassing the TCP/IP stack.

use crate::drivers::net::{self, MAX_FRAME};
use crate::fs::{FileObject, POLLIN, POLLOUT};
use crate::sync::Spinlock;
use alloc::collections::VecDeque;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::any::Any;
use core::sync::atomic::{AtomicUsize, Ordering};

pub const ETH_P_ALL: u16 = 3;
pub const MAX_SOCKETS: usize = 64;
const DEFAULT_RCVBUF: usize = 256 * 1024;

pub struct Frame {
    pub data: Vec<u8>,
    pub ifindex: u32,
    /// PACKET_HOST 0, BROADCAST 1, MULTICAST 2, OTHERHOST 3, OUTGOING 4.
    pub pkttype: u8,
}

pub struct PSt {
    /// EtherType in host order; ETH_P_ALL for everything, 0 = nothing until bound.
    pub protocol: u16,
    /// Bound interface, 0 = all.
    pub ifindex: u32,
    pub queue: VecDeque<Frame>,
    pub bytes: usize,
    pub rcvbuf: usize,
    pub dropped: u64,
}

pub struct PacketSock {
    /// SOCK_DGRAM (2) strips the Ethernet header, SOCK_RAW (3) keeps it.
    pub ty: u32,
    pub st: Spinlock<PSt>,
}

static SOCKS: Spinlock<Vec<Weak<PacketSock>>> = Spinlock::new(Vec::new());
static COUNT: AtomicUsize = AtomicUsize::new(0);

pub fn create(ty: u32, protocol: u16) -> Result<Arc<PacketSock>, crate::errno::Errno> {
    let mut v = SOCKS.lock();
    v.retain(|w| w.strong_count() > 0);
    if v.len() >= MAX_SOCKETS {
        return Err(crate::errno::ENOMEM);
    }
    let s = Arc::new(PacketSock { ty, st: Spinlock::new(PSt { protocol, ifindex: 0, queue: VecDeque::new(), bytes: 0, rcvbuf: DEFAULT_RCVBUF, dropped: 0 }) });
    v.push(Arc::downgrade(&s));
    COUNT.store(v.len(), Ordering::Relaxed);
    Ok(s)
}

fn live() -> Vec<Arc<PacketSock>> {
    let mut v = SOCKS.lock();
    v.retain(|w| w.strong_count() > 0);
    COUNT.store(v.len(), Ordering::Relaxed);
    v.iter().filter_map(|w| w.upgrade()).collect()
}

/// Give a received frame to every matching socket.
pub fn deliver(ifindex: u32, mac: [u8; 6], frame: &[u8]) {
    if COUNT.load(Ordering::Relaxed) == 0 || frame.len() < 14 {
        return;
    }
    let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    let pkttype = if frame[..6] == mac {
        0
    } else if frame[..6] == [0xff; 6] {
        1
    } else if frame[0] & 1 != 0 {
        2
    } else {
        3
    };
    let mut any = false;
    for s in live() {
        let mut st = s.st.lock();
        if st.protocol == 0 || (st.protocol != ETH_P_ALL && st.protocol != ethertype) || (st.ifindex != 0 && st.ifindex != ifindex) {
            continue;
        }
        if st.bytes + frame.len() > st.rcvbuf {
            st.dropped += 1;
            continue;
        }
        st.bytes += frame.len();
        st.queue.push_back(Frame { data: frame.to_vec(), ifindex, pkttype });
        any = true;
    }
    if any {
        crate::fs::notify();
    }
}

/// Timer tick / idle loop: drain NICs the TCP/IP stack does not read.
pub fn poll_nics() {
    if COUNT.load(Ordering::Relaxed) == 0 {
        return;
    }
    let stack_nic = crate::net::config().filter(|c| c.has_nic).map(|c| c.name);
    let mut buf = Vec::new();
    for nic in net::devices() {
        if stack_nic.as_deref() == Some(nic.name()) {
            continue;
        }
        let idx = crate::net::ifaces::index_of(nic.name());
        for _ in 0..64 {
            if !nic.receive(&mut buf) {
                break;
            }
            deliver(idx, nic.mac(), &buf);
        }
    }
}

/// Send `frame` out of interface `ifindex`.
pub fn transmit(ifindex: u32, frame: &[u8]) -> Result<(), crate::errno::Errno> {
    use crate::errno::*;
    if frame.len() < 14 || frame.len() > MAX_FRAME {
        return Err(EMSGSIZE);
    }
    let nic = crate::net::ifaces::nic_by_index(ifindex).ok_or(ENODEV)?;
    if !crate::net::ifaces::find_index(ifindex).is_some_and(|i| i.admin_up) {
        return Err(ENETDOWN);
    }
    if nic.transmit(frame) { Ok(()) } else { Err(ENOBUFS) }
}

impl FileObject for PacketSock {
    fn read(&self, out: &mut [u8], nonblock: bool) -> Result<usize, crate::errno::Errno> {
        let f = self.recv(nonblock, false)?;
        let d = self.payload(&f);
        let n = out.len().min(d.len());
        out[..n].copy_from_slice(&d[..n]);
        Ok(n)
    }
    fn poll(&self) -> u32 {
        POLLOUT | if self.st.lock().queue.is_empty() { 0 } else { POLLIN }
    }
    fn label(&self) -> &'static str {
        "socket:[packet]"
    }
    fn mode(&self) -> u32 {
        0o140777
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl PacketSock {
    /// The bytes a reader sees for `f`.
    pub fn payload<'a>(&self, f: &'a Frame) -> &'a [u8] {
        if self.ty == 2 { &f.data[14..] } else { &f.data }
    }

    pub fn recv(&self, nonblock: bool, peek: bool) -> Result<Frame, crate::errno::Errno> {
        use crate::errno::*;
        loop {
            {
                let mut st = self.st.lock();
                if peek {
                    if let Some(f) = st.queue.front() {
                        return Ok(Frame { data: f.data.clone(), ifindex: f.ifindex, pkttype: f.pkttype });
                    }
                } else if let Some(f) = st.queue.pop_front() {
                    st.bytes -= f.data.len();
                    return Ok(f);
                }
            }
            if nonblock {
                return Err(EAGAIN);
            }
            if crate::task::signal::pending() {
                return Err(EINTR);
            }
            // While we wait the idle loop keeps polling the NICs (see net::busy).
            crate::net::wait(Some(crate::arch::pic::ticks() + crate::arch::pic::HZ));
        }
    }
}

pub fn shutdown() {
    *SOCKS.lock() = Vec::new();
    COUNT.store(0, Ordering::Relaxed);
}
