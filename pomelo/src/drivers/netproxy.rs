// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! `/dev/netproxy`: what a user-space Wi-Fi (or other network) driver host needs from the kernel
//! that is not a PCI function.
//!
//! * **Generic netlink families**: the host registers a family (nl80211); the kernel's genl core
//!   (`net::genl`) relays requests to it as records readable from this file and takes its
//!   replies/multicasts from `write`.  The ABI is `user/drvhost/netproxy_abi.h`.
//! * **Network interfaces**: each interface is a pair of shared-memory rings (`HostNic`, the same
//!   rings `/dev/drvhost` offers for wired NICs), so a software radio such as mac80211_hwsim, which has
//!   no PCI function to bind, can still deliver frames.
//!
//! Everything written here is untrusted.  When the file is closed (the host exited or was killed)
//! its families vanish, its requests are failed and its interfaces leave the stack.

use super::devhost::HostNic;
use super::net::{self, Nic};
use crate::errno::*;
use crate::fs::{FileObject, POLL_WQ, POLLIN, POLLOUT, notify};
use crate::net::genl::{self, Relay};
use crate::sync::Spinlock;
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::any::Any;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

pub const NP_GENL_REGISTER: u32 = 0x4e50_0001;
pub const NP_GENL_UNREGISTER: u32 = 0x4e50_0002;
pub const NP_NETDEV_REGISTER: u32 = 0x4e50_0003;
pub const NP_NETDEV_UNREGISTER: u32 = 0x4e50_0004;
pub const NP_STATS: u32 = 0x4e50_0005;

pub const NDF_WIRELESS: u64 = 1;

/// Largest netlink payload in either direction.
pub const MAX_PAYLOAD: usize = 64 * 1024;
const REC_HDR: usize = 32;
const RSP_HDR: usize = 24;
const MAX_QUEUED: usize = 256;
const MAX_QUEUED_BYTES: usize = 2 << 20;
const MAX_NICS: usize = 8;
/// Offset kind for ring mappings: `(1 << 40) | ifindex << 24`.
const OFF_RING: u64 = 1 << 40;

const RSP_REPLY: u32 = 1;
const RSP_MCAST: u32 = 2;
const RSP_UNICAST: u32 = 3;
const RSP_F_FINAL: u32 = 1;

static NEXT_OWNER: AtomicU32 = AtomicU32::new(1);
static HOSTS: Spinlock<Vec<alloc::sync::Weak<Shared>>> = Spinlock::new(Vec::new());

struct Queue {
    recs: VecDeque<Vec<u8>>,
    bytes: usize,
    /// Tick at which the oldest unread record was queued (a host that never reads is hung).
    since: u64,
}

pub struct Shared {
    id: u32,
    q: Spinlock<Queue>,
    closed: AtomicBool,
}

impl Relay for Shared {
    fn push(&self, rec: Vec<u8>) -> bool {
        if self.closed.load(Ordering::Relaxed) {
            return false;
        }
        let mut q = self.q.lock();
        if q.recs.len() >= MAX_QUEUED || q.bytes + rec.len() > MAX_QUEUED_BYTES {
            return false;
        }
        if q.recs.is_empty() {
            q.since = crate::arch::pic::ticks();
        }
        q.bytes += rec.len();
        q.recs.push_back(rec);
        drop(q);
        notify();
        true
    }
    fn owner_id(&self) -> u32 {
        self.id
    }
}

struct NicEntry {
    ifindex: u32,
    nic: Arc<HostNic>,
}

pub struct ProxyFile {
    sh: Arc<Shared>,
    nics: Spinlock<Vec<NicEntry>>,
}

pub fn open() -> Result<Arc<ProxyFile>, Errno> {
    match crate::task::fs_cred() {
        Some(c) if c.euid != 0 => return Err(EACCES),
        _ => {}
    }
    let sh = Arc::new(Shared { id: NEXT_OWNER.fetch_add(1, Ordering::Relaxed), q: Spinlock::new(Queue { recs: VecDeque::new(), bytes: 0, since: 0 }), closed: AtomicBool::new(false) });
    let mut h = HOSTS.lock();
    h.retain(|w| w.strong_count() > 0);
    h.push(Arc::downgrade(&sh));
    Ok(Arc::new(ProxyFile { sh, nics: Spinlock::new(Vec::new()) }))
}

fn le32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}

impl ProxyFile {
    pub fn genl_register(&self, name: &str, version: u32, hdrsize: u32, maxattr: u32, groups: &[String]) -> Result<(u16, Vec<u32>), Errno> {
        genl::register(self.sh.clone(), name, version, hdrsize, maxattr, groups)
    }

    pub fn genl_unregister(&self) {
        genl::unregister_owner(self.sh.id);
    }

    /// Offer an interface.  `template` is `wlan%d`-style; returns (final name, ifindex, mmap offset, ring bytes).
    pub fn netdev_register(&self, template: &str, mac: [u8; 6], flags: u64) -> Result<(String, u32, u64, u64), Errno> {
        if self.sh.closed.load(Ordering::Relaxed) {
            return Err(ENODEV);
        }
        let mut nics = self.nics.lock();
        if nics.len() >= MAX_NICS {
            return Err(ENOSPC);
        }
        let used: Vec<String> = net::devices().iter().map(|n| String::from(n.name())).collect();
        let name = match template.find("%d") {
            Some(at) => {
                let mut n = 0;
                loop {
                    let c = alloc::format!("{}{}{}", &template[..at], n, &template[at + 2..]);
                    if !used.contains(&c) {
                        break c;
                    }
                    n += 1;
                    if n > 99 {
                        return Err(ENOSPC);
                    }
                }
            }
            None => {
                if used.iter().any(|u| u == template) {
                    return Err(EEXIST);
                }
                String::from(template)
            }
        };
        if name.is_empty() || name.len() > 15 || !name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-' || c == b'.') {
            return Err(EINVAL);
        }
        let nic = HostNic::create(name.clone(), mac, flags & NDF_WIRELESS != 0)?;
        nic.set_events(Arc::downgrade(&(self.sh.clone() as Arc<dyn Relay>)));
        let ifindex = crate::syscall::netlink::if_index(&name);
        net::register(nic.clone());
        crate::net::attach_nic(nic.clone());
        println!("netproxy: interface {} ({:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}, ifindex {}{}) offered by a driver host", name, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], ifindex, if flags & NDF_WIRELESS != 0 { ", wireless" } else { "" });
        crate::syscall::netlink::link_changed();
        nics.push(NicEntry { ifindex, nic });
        Ok((name, ifindex, OFF_RING | (ifindex as u64) << 24, HostNic::ring_bytes() as u64))
    }

    pub fn netdev_unregister(&self, ifindex: u32) -> Result<(), Errno> {
        let mut nics = self.nics.lock();
        let i = nics.iter().position(|n| n.ifindex == ifindex).ok_or(ENODEV)?;
        let e = nics.remove(i);
        drop(nics);
        drop_nic(&e.nic);
        Ok(())
    }

    /// What `mmap` at `offset` may map: (physical base, length, keep-alive).
    pub fn mmap_region(&self, offset: u64) -> Result<(u64, u64, Arc<dyn Any + Send + Sync>), Errno> {
        if offset >> 40 != 1 || offset & 0xff_ffff != 0 {
            return Err(EINVAL);
        }
        let ifindex = ((offset >> 24) & 0xffff) as u32;
        let nics = self.nics.lock();
        let e = nics.iter().find(|n| n.ifindex == ifindex).ok_or(ENODEV)?;
        let (pa, len) = e.nic.ring.region();
        Ok((pa, len, e.nic.ring.clone()))
    }

    pub fn stats(&self) -> [u64; 4] {
        let q = self.sh.q.lock();
        [genl::pending_count() as u64, q.recs.len() as u64, q.bytes as u64, self.nics.lock().len() as u64]
    }

    /// Parse and apply the records the host wrote.
    fn apply(&self, mut buf: &[u8]) -> Result<usize, Errno> {
        let total = buf.len();
        while !buf.is_empty() {
            if buf.len() < RSP_HDR {
                return Err(EINVAL);
            }
            let (kind, req_id, group, flags, portid, len) = (le32(buf, 0), le32(buf, 4), le32(buf, 8), le32(buf, 12), le32(buf, 16), le32(buf, 20) as usize);
            if len > MAX_PAYLOAD || RSP_HDR + len > buf.len() {
                return Err(EMSGSIZE);
            }
            let payload = &buf[RSP_HDR..RSP_HDR + len];
            // Every message in the payload must be a well-formed netlink message: the sockets that
            // receive it parse it with the library's trust in the kernel.
            let mut off = 0;
            while off < payload.len() {
                if payload.len() - off < 16 {
                    return Err(EINVAL);
                }
                let l = le32(payload, off) as usize;
                if l < 16 || off + l > payload.len() {
                    return Err(EINVAL);
                }
                off += (l + 3) & !3;
            }
            match kind {
                RSP_REPLY => {
                    genl::reply(self.sh.id, req_id, payload, flags & RSP_F_FINAL != 0);
                }
                RSP_MCAST => {
                    if !genl::multicast(group, payload, portid) {
                        return Err(EINVAL);
                    }
                }
                RSP_UNICAST => crate::syscall::netlink::deliver_unicast(portid, payload),
                _ => return Err(EINVAL),
            }
            buf = &buf[RSP_HDR + len..];
        }
        Ok(total)
    }
}

fn drop_nic(nic: &Arc<HostNic>) {
    nic.kill();
    let n: Arc<dyn Nic> = nic.clone();
    crate::net::detach_nic(&n);
    net::unregister(&n);
    println!("netproxy: interface {} removed", nic.name());
    crate::syscall::netlink::link_changed();
}

impl FileObject for ProxyFile {
    fn read(&self, out: &mut [u8], nonblock: bool) -> Result<usize, Errno> {
        loop {
            {
                let mut q = self.sh.q.lock();
                if let Some(r) = q.recs.front() {
                    if out.len() < r.len() {
                        return Err(EMSGSIZE);
                    }
                    let r = q.recs.pop_front().unwrap();
                    q.bytes -= r.len();
                    q.since = crate::arch::pic::ticks();
                    out[..r.len()].copy_from_slice(&r);
                    return Ok(r.len());
                }
            }
            if self.sh.closed.load(Ordering::Relaxed) {
                return Ok(0);
            }
            if nonblock {
                return Err(EAGAIN);
            }
            if crate::task::signal::pending() {
                return Err(EINTR);
            }
            POLL_WQ.sleep_until(Some(crate::arch::pic::ticks() + crate::arch::pic::HZ));
        }
    }

    fn write(&self, buf: &[u8], _nonblock: bool) -> Result<usize, Errno> {
        if self.sh.closed.load(Ordering::Relaxed) {
            return Err(ENODEV);
        }
        self.apply(buf)
    }

    fn poll(&self) -> u32 {
        let mut ev = POLLOUT;
        if !self.sh.q.lock().recs.is_empty() {
            ev |= POLLIN;
        }
        if self.nics.lock().iter().any(|n| n.nic.pending_tx()) {
            ev |= POLLIN;
        }
        ev
    }

    fn label(&self) -> &'static str {
        "anon_inode:[netproxy]"
    }

    fn on_close(&self) {
        self.sh.closed.store(true, Ordering::Relaxed);
        genl::unregister_owner(self.sh.id);
        let nics: Vec<NicEntry> = core::mem::take(&mut *self.nics.lock());
        for e in nics {
            drop_nic(&e.nic);
        }
        let mut q = self.sh.q.lock();
        q.recs.clear();
        q.bytes = 0;
        drop(q);
        notify();
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// Timer tick / idle loop: time out requests, detect a host that stopped reading, wake pollers
/// when frames wait for a host.
pub fn on_tick() {
    genl::on_tick();
    crate::net::packet::poll_nics();
    let hosts: Vec<Arc<Shared>> = HOSTS.lock().iter().filter_map(|w| w.upgrade()).collect();
    let now = crate::arch::pic::ticks();
    for h in hosts {
        let hung = {
            let q = h.q.lock();
            !q.recs.is_empty() && now.saturating_sub(q.since) > 30 * crate::arch::pic::HZ
        };
        if hung && !h.closed.load(Ordering::Relaxed) {
            // The host holds requests for 30 s without reading: take its families away so users
            // see ENOENT/ENODEV instead of timeouts.
            println!("netproxy: host {} has not read its requests for 30 s, dropping its families", h.id);
            genl::unregister_owner(h.id);
            let mut q = h.q.lock();
            q.recs.clear();
            q.bytes = 0;
        }
    }
}

/// Shutdown: every host must be gone.
pub fn shutdown() {
    let n = HOSTS.lock().iter().filter(|w| w.strong_count() > 0).count();
    if n > 0 {
        println!("netproxy: {} host file(s) still alive at shutdown", n);
    }
    *HOSTS.lock() = Vec::new();
}
