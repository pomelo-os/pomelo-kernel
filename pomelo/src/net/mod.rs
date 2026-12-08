// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! The network stack: smoltcp (IPv4 and IPv6, ARP, neighbour discovery, ICMP, UDP, TCP, DHCP; router advertisements in `v6.rs`) on top of the
//! NIC drivers, plus the pieces that make it a kernel subsystem: one global
//! stack, polling from every place the kernel gets control, and a wait queue
//! that blocked socket calls sleep on.
//!
//! There are no interrupts for network events (kernel mode runs with
//! interrupts disabled), so received frames are picked up by polling: on every
//! timer tick, whenever the CPU would idle while a socket call waits, and at
//! the start and end of every socket call.

pub mod dev;
pub mod genl;
pub mod ifaces;
pub mod packet;
pub mod inet;
pub mod v6;

use crate::arch::pic;
use crate::sync::Spinlock;
use crate::task::WaitQueue;
use crate::drivers::net::Nic;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};
use dev::NetDev;
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::socket::dhcpv4;
use smoltcp::time::Instant;
use smoltcp::wire::{EthernetAddress, HardwareAddress, IpAddress, IpCidr, Ipv4Address, Ipv6Address};
use v6::Addr6;

/// Interface configuration as the rest of the kernel (ioctls, /proc) sees it.
#[derive(Clone, Debug, Default)]
pub struct IfConfig {
    pub name: String,
    pub mac: [u8; 6],
    pub addr: Option<[u8; 4]>,
    pub prefix: u8,
    pub router: Option<[u8; 4]>,
    pub dns: Vec<[u8; 4]>,
    pub link_up: bool,
    pub has_nic: bool,
    /// IPv6 addresses (link-local, autoconfigured, static), not counting ::1.
    pub addrs6: Vec<Addr6>,
    pub router6: Option<[u8; 16]>,
    pub dns6: Vec<[u8; 16]>,
}

pub struct Stack {
    pub iface: Interface,
    pub sockets: SocketSet<'static>,
    pub dev: NetDev,
    dhcp: Option<SocketHandle>,
    pub config: IfConfig,
    /// TCP sockets closed by their owner that still have to finish the shutdown handshake.
    pub zombies: Vec<SocketHandle>,
    /// Something changed during the last poll (wake the sleepers).
    changed: bool,
    /// The NIC was up (administratively and with carrier) at the last poll: a wireless NIC gets its
    /// address by DHCP only after association, so every down->up transition restarts the DHCP client.
    last_up: bool,
    /// Carrier state read from the NIC at timer tick `carrier_tick`: reading it is a register access, which is a VM exit (tens of
    /// microseconds) on emulated hardware, and every socket call and every idle-loop look polled the stack and read it
    /// (docs/BROWSER-SPEED.md).  Once per tick is plenty for link changes.
    carrier: bool,
    carrier_tick: u64,
    next_port: u16,
    /// (is_tcp, port) of every bound socket.
    pub ports: Vec<(bool, u16)>,
    /// Router solicitations still to send, and the tick of the next one.
    rs_left: u8,
    rs_next: u64,
    /// Tick at which the default IPv6 router (from a router advertisement) expires.
    router6_expires: Option<u64>,
    /// Lifetimes of the RDNSS servers in `config.dns6`.
    dns6_expires: Vec<([u8; 16], u64)>,
    /// Some autoconfigured IPv6 state has a lifetime (check the clock in `poll`).
    v6_timed: bool,
    /// Settings made through /proc/net/netctl (the desktop's network settings, `pomelo-netctl`).
    pub ctl: NetCtl,
}

/// What `pomelo-netctl` can change at run time besides the address (docs/NETCTL.md).
#[derive(Clone, Debug, Default)]
pub struct NetCtl {
    /// DNS servers that replace those from DHCP/router advertisements (empty: use what the network handed out).
    pub dns_override: Vec<[u8; 4]>,
    /// DNS search domains (`search` line of resolv.conf), set by the user.
    pub search: Vec<String>,
    /// IPv4 is configured by hand (DHCP is off) rather than by DHCP.
    pub manual: bool,
    /// IPv6 switched off by the user (no link-local address, router advertisements ignored).
    pub v6_off: bool,
    /// The DHCP lease in effect: server, lease length in seconds (0 = unknown), tick it was obtained.
    pub lease_server: Option<[u8; 4]>,
    pub lease_secs: u32,
    pub lease_tick: u64,
}

/// A DHCP client that keeps the server's packet (for the lease length shown in the settings).
fn new_dhcp() -> dhcpv4::Socket<'static> {
    let mut s = dhcpv4::Socket::new();
    let buf: &'static mut [u8] = alloc::boxed::Box::leak(alloc::vec![0u8; DHCP_BUF_LEN].into_boxed_slice());
    // (the socket borrows the buffer for 'static: remember it so that shutdown() can free it again, else the leak check trips)
    DHCP_BUFS.lock().push(buf.as_mut_ptr() as usize);
    s.set_receive_packet_buffer(buf);
    s
}

/// Receive buffers handed to DHCP sockets (leaked on purpose while the stack runs, reclaimed by `shutdown`).
static DHCP_BUFS: Spinlock<Vec<usize>> = Spinlock::new(Vec::new());
const DHCP_BUF_LEN: usize = 600;

static STACK: Spinlock<Option<Stack>> = Spinlock::new(None);
/// Socket calls sleep here; woken whenever polling changed something.
static NET_WQ: WaitQueue = WaitQueue::new();
/// Threads currently waiting for the network: while there are any, the idle loop keeps polling.
static BLOCKED: AtomicUsize = AtomicUsize::new(0);
/// A NIC (which may raise no interrupts) is attached; without one only loopback exists and halting is safe (ai-service finding: a blocked accept() kept every vCPU spinning).
static HAS_NIC: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// 127.0.0.0/8 and ::1 stay when a NIC goes away.
fn is_loopback_cidr(a: &IpCidr) -> bool {
    match a {
        IpCidr::Ipv4(c) => c.address().0[0] == 127,
        IpCidr::Ipv6(c) => c.address().0 == v6::LOOPBACK,
    }
}

fn is_v4_non_loopback(a: &IpCidr) -> bool {
    matches!(a, IpCidr::Ipv4(c) if c.address().0[0] != 127)
}

fn now() -> Instant {
    Instant::from_micros((pic::now_ns() / 1000) as i64)
}

pub fn init() {
    let nic = crate::drivers::net::devices().first().cloned();
    let mac = nic.as_ref().map(|n| n.mac()).unwrap_or([0x02, 0, 0, 0, 0, 1]);
    let mut dev = NetDev::new(nic.clone(), mac);
    let mut config = Config::new(HardwareAddress::Ethernet(EthernetAddress(mac)));
    config.random_seed = crate::rng::next_u64();
    let mut iface = Interface::new(config, &mut dev, now());
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(IpAddress::v4(127, 0, 0, 1), 8));
        let _ = addrs.push(IpCidr::new(IpAddress::v6(0, 0, 0, 0, 0, 0, 0, 1), 128));
    });
    let mut sockets = SocketSet::new(Vec::new());
    let dhcp = nic.as_ref().map(|_| sockets.add(new_dhcp()));
    HAS_NIC.store(nic.is_some(), Ordering::Relaxed);
    let cfg = IfConfig {
        name: nic.as_ref().map(|n| String::from(n.name())).unwrap_or_else(|| String::from("lo")),
        mac,
        link_up: true,
        has_nic: nic.is_some(),
        ..IfConfig::default()
    };
    match &nic {
        Some(n) => println!("net: {} up, asking for an address by DHCP; loopback 127.0.0.1, ::1", n.name()),
        None => println!("net: no network interface; loopback 127.0.0.1, ::1 only"),
    }
    *STACK.lock() = Some(Stack { iface, sockets, dev, dhcp, config: cfg, zombies: Vec::new(), changed: false, last_up: false, carrier: false, carrier_tick: u64::MAX, next_port: 49152, ports: Vec::new(), rs_left: 0, rs_next: 0, router6_expires: None, dns6_expires: Vec::new(), v6_timed: false, ctl: NetCtl::default() });
    if let Some(st) = STACK.lock().as_mut() {
        if nic.is_some() {
            st.start_v6();
        } else {
            st.set_placeholder(true);
        }
    }
}

/// A NIC appeared after boot (a user-space driver host registered one): the
/// stack takes it over and asks for an address by DHCP.
pub fn attach_nic(nic: Arc<dyn Nic>) {
    let _ = with(|st| {
        // A NIC the kernel's own drivers brought up at boot (virtio, e1000, USB CDC...) keeps the
        // stack; the host's interface is then only listed.
        if st.dev.nic.is_some() {
            println!("net: {} registered by a driver host; the stack already uses another interface", nic.name());
            return;
        }
        let mac = nic.mac();
        if let Some(d) = st.dhcp.take() {
            st.sockets.remove(d);
        }
        st.dev.nic = Some(nic.clone());
        st.dev.mac = mac;
        st.dev.local = Vec::new();
        st.clear_v6();
        st.iface.set_hardware_addr(HardwareAddress::Ethernet(EthernetAddress(mac)));
        st.iface.update_ip_addrs(|addrs| addrs.retain(is_loopback_cidr));
        let _ = st.iface.routes_mut().remove_default_ipv4_route();
        st.dhcp = Some(st.sockets.add(new_dhcp()));
        HAS_NIC.store(true, Ordering::Relaxed);
        st.config = IfConfig { name: String::from(nic.name()), mac, link_up: true, has_nic: true, ..IfConfig::default() };
        st.start_v6();
        println!("net: {} up (driver host), asking for an address by DHCP", nic.name());
        st.changed = true;
    });
}

/// The NIC went away (its driver host exited): back to loopback only.
pub fn detach_nic(nic: &Arc<dyn Nic>) {
    let _ = with(|st| {
        if !st.dev.nic.as_ref().is_some_and(|n| Arc::ptr_eq(n, nic)) {
            return;
        }
        if let Some(d) = st.dhcp.take() {
            st.sockets.remove(d);
        }
        st.dev.nic = None;
        st.dev.local = Vec::new();
        st.clear_v6();
        st.iface.update_ip_addrs(|addrs| addrs.retain(is_loopback_cidr));
        st.set_placeholder(true);
        let _ = st.iface.routes_mut().remove_default_ipv4_route();
        st.config = IfConfig { name: String::from("lo"), mac: st.dev.mac, link_up: true, ..IfConfig::default() };
        println!("net: {} gone, loopback only", nic.name());
        st.changed = true;
    });
}

pub fn shutdown() {
    packet::shutdown();
    ifaces::shutdown();
    inet::shutdown();
    *STACK.lock() = None; // the DHCP sockets are gone: nothing borrows their buffers any more
    for p in core::mem::take(&mut *DHCP_BUFS.lock()) {
        // SAFETY: allocated in new_dhcp() as a Box<[u8]> of DHCP_BUF_LEN bytes and leaked there; each pointer is recorded once.
        drop(unsafe { alloc::boxed::Box::from_raw(core::ptr::slice_from_raw_parts_mut(p as *mut u8, DHCP_BUF_LEN)) });
    }
    *DHCP_BUFS.lock() = Vec::new();
    NET_WQ.reset();
}

impl Stack {
    /// Run the stack until it has nothing more to do right now.
    pub fn poll(&mut self) {
        let tick = pic::ticks();
        if tick != self.carrier_tick {
            self.carrier_tick = tick;
            self.carrier = self.dev.nic.as_ref().is_some_and(|n| n.link_up());
        }
        let up = self.carrier && !self.dev.wired_down && self.dev.nic.as_ref().is_some_and(|n| n.admin_up());
        if up && !self.last_up {
            if let Some(h) = self.dhcp {
                self.sockets.get_mut::<dhcpv4::Socket>(h).reset();
            }
            if self.dev.nic.is_some() {
                self.restart_rs();
            }
        }
        self.last_up = up;
        for _ in 0..16 {
            let progressed = self.iface.poll(now(), &mut self.dev, &mut self.sockets);
            self.dhcp_events();
            if !progressed {
                break;
            }
            self.changed = true;
        }
        if !self.dev.ra.is_empty() || self.rs_left > 0 || self.v6_timed {
            self.v6_poll();
        }
        self.reap();
    }

    // --- IPv6 -----------------------------------------------------------------

    /// See `v6::PLACEHOLDER`.
    fn set_placeholder(&mut self, on: bool) {
        let a = Ipv6Address(v6::PLACEHOLDER);
        self.iface.update_ip_addrs(|addrs| {
            addrs.retain(|c| !matches!(c, IpCidr::Ipv6(c) if c.address() == a));
            if on {
                let _ = addrs.push(IpCidr::new(IpAddress::Ipv6(a), 64));
            }
        });
    }

    /// Give the NIC its link-local address and start looking for a router.
    fn start_v6(&mut self) {
        if self.ctl.v6_off {
            return; // switched off by the user: no link-local address, no router solicitation
        }
        self.set_placeholder(false);
        let ll = v6::link_local(self.dev.mac);
        self.add_addr6(ll, 64, 0, None);
        self.restart_rs();
    }

    fn restart_rs(&mut self) {
        if self.ctl.v6_off {
            self.rs_left = 0;
            return;
        }
        self.rs_left = 3;
        self.rs_next = pic::ticks() + 1 + crate::rng::next_u64() % (pic::HZ / 2);
    }

    /// Forget everything IPv6 except ::1 (the NIC changed or went away).
    fn clear_v6(&mut self) {
        self.iface.update_ip_addrs(|addrs| addrs.retain(|a| !matches!(a, IpCidr::Ipv6(c) if c.address().0 != v6::LOOPBACK)));
        self.set_placeholder(true); // no link-local address any more
        let _ = self.iface.routes_mut().remove_default_ipv6_route();
        self.dev.local6.clear();
        self.dev.ra.clear();
        self.config.addrs6.clear();
        self.config.router6 = None;
        self.config.dns6.clear();
        self.dns6_expires.clear();
        self.router6_expires = None;
        self.v6_timed = false;
        self.rs_left = 0;
    }

    /// Add an IPv6 address to the interface; returns false if it is already there (or the table is full).
    pub fn add_addr6(&mut self, addr: [u8; 16], prefix: u8, flags: u8, expires: Option<u64>) -> bool {
        if self.config.addrs6.iter().any(|a| a.addr == addr) {
            if let Some(a) = self.config.addrs6.iter_mut().find(|a| a.addr == addr) {
                if a.expires.is_some() {
                    a.expires = expires; // a refreshed lifetime
                }
            }
            return false;
        }
        let cidr = IpCidr::new(IpAddress::Ipv6(Ipv6Address(addr)), prefix);
        let mut full = false;
        self.iface.update_ip_addrs(|addrs| full = addrs.push(cidr).is_err());
        if full {
            return false;
        }
        self.config.addrs6.push(Addr6 { addr, prefix, scope: v6::scope_of(&addr), flags, expires });
        self.dev.local6.push(addr);
        self.changed = true;
        true
    }

    pub fn del_addr6(&mut self, addr: [u8; 16]) -> bool {
        let Some(i) = self.config.addrs6.iter().position(|a| a.addr == addr) else { return false };
        self.config.addrs6.remove(i);
        self.dev.local6.retain(|a| *a != addr);
        self.iface.update_ip_addrs(|addrs| addrs.retain(|a| !matches!(a, IpCidr::Ipv6(c) if c.address().0 == addr)));
        self.changed = true;
        true
    }

    fn set_router6(&mut self, gw: Option<[u8; 16]>) {
        let _ = self.iface.routes_mut().remove_default_ipv6_route();
        if let Some(g) = gw {
            let _ = self.iface.routes_mut().add_default_ipv6_route(Ipv6Address(g));
        }
        self.config.router6 = gw;
        self.changed = true;
    }

    /// Router advertisements, solicitation retries and lifetimes.
    fn v6_poll(&mut self) {
        let now_t = pic::ticks();
        if self.ctl.v6_off {
            self.dev.ra.clear();
            self.rs_left = 0;
            return;
        }
        while let Some((src, msg)) = self.dev.ra.pop() {
            if let Some(ra) = v6::parse_ra(src, &msg) {
                self.process_ra(ra, now_t);
            }
        }
        if self.rs_left > 0 && now_t >= self.rs_next && self.dev.nic.is_some() && self.carrier {
            let frame = v6::build_rs(self.dev.mac);
            self.dev.send_raw(&frame);
            self.rs_left -= 1;
            self.rs_next = now_t + 4 * pic::HZ;
        }
        if self.v6_timed {
            let expired: Vec<[u8; 16]> = self.config.addrs6.iter().filter(|a| a.expires.is_some_and(|e| now_t >= e)).map(|a| a.addr).collect();
            for a in expired {
                self.del_addr6(a);
            }
            if self.router6_expires.is_some_and(|e| now_t >= e) {
                self.router6_expires = None;
                self.set_router6(None);
                self.restart_rs();
            }
            let dead: Vec<[u8; 16]> = self.dns6_expires.iter().filter(|d| now_t >= d.1).map(|d| d.0).collect();
            for d in dead {
                self.dns6_expires.retain(|e| e.0 != d);
                self.config.dns6.retain(|x| *x != d);
            }
            self.v6_timed = self.router6_expires.is_some() || !self.dns6_expires.is_empty() || self.config.addrs6.iter().any(|a| a.expires.is_some());
        }
    }

    fn process_ra(&mut self, ra: v6::Ra, now_t: u64) {
        let secs = |s: u32| if s == u32::MAX { None } else { Some(now_t + s as u64 * pic::HZ) };
        for p in &ra.prefixes {
            if !p.auto || p.len != 64 || p.prefix[0] == 0xfe && p.prefix[1] & 0xc0 == 0x80 || p.prefix[0] == 0xff || p.valid == 0 {
                continue;
            }
            let addr = v6::slaac(&p.prefix, self.dev.mac);
            let expires = secs(p.valid);
            if self.add_addr6(addr, 64, 0, expires) {
                println!("net: {}: {}/64 (router advertisement)", self.config.name, v6::format(&addr));
            }
            if expires.is_some() {
                self.v6_timed = true;
            }
        }
        if ra.router_lifetime > 0 {
            if self.config.router6 != Some(ra.src) {
                self.set_router6(Some(ra.src));
                println!("net: {}: IPv6 gateway {}", self.config.name, v6::format(&ra.src));
            }
            self.router6_expires = Some(now_t + ra.router_lifetime as u64 * pic::HZ);
            self.v6_timed = true;
            self.rs_left = 0; // found a router: stop soliciting
        } else if self.config.router6 == Some(ra.src) {
            self.router6_expires = None;
            self.set_router6(None);
        }
        for (srv, life) in ra.rdnss {
            self.dns6_expires.retain(|e| e.0 != srv);
            if life == 0 {
                self.config.dns6.retain(|d| *d != srv);
            } else {
                if !self.config.dns6.contains(&srv) && self.config.dns6.len() < 3 {
                    self.config.dns6.push(srv);
                    self.changed = true;
                }
                if self.config.dns6.contains(&srv) && life != u32::MAX {
                    self.dns6_expires.push((srv, now_t + life as u64 * pic::HZ));
                    self.v6_timed = true;
                }
            }
        }
    }

    fn dhcp_events(&mut self) {
        let Some(h) = self.dhcp else { return };
        let Some(event) = self.sockets.get_mut::<dhcpv4::Socket>(h).poll() else { return };
        self.changed = true;
        match event {
            dhcpv4::Event::Configured(c) => {
                let cidr = c.address;
                self.iface.update_ip_addrs(|addrs| {
                    addrs.retain(|a| !is_v4_non_loopback(a));
                    let _ = addrs.push(IpCidr::Ipv4(cidr));
                });
                let _ = self.iface.routes_mut().remove_default_ipv4_route();
                if let Some(r) = c.router {
                    let _ = self.iface.routes_mut().add_default_ipv4_route(r);
                }
                self.ctl.lease_server = Some(c.server.address.0);
                self.ctl.lease_tick = pic::ticks();
                self.ctl.lease_secs = c
                    .packet
                    .as_ref()
                    .and_then(|p| smoltcp::wire::DhcpRepr::parse(p).ok())
                    .and_then(|r| r.lease_duration)
                    .unwrap_or(0);
                self.ctl.manual = false;
                self.dev.local = alloc::vec![cidr.address().0];
                self.config.addr = Some(cidr.address().0);
                self.config.prefix = cidr.prefix_len();
                self.config.router = c.router.map(|r| r.0);
                self.config.dns = c.dns_servers.iter().map(|d| d.0).collect();
                println!(
                    "net: {}: {}/{}{}{}",
                    self.config.name,
                    Ipv4Address(cidr.address().0),
                    cidr.prefix_len(),
                    c.router.map(|r| alloc::format!(", gateway {}", r)).unwrap_or_default(),
                    if self.config.dns.is_empty() { String::new() } else { alloc::format!(", dns {}", Ipv4Address(self.config.dns[0])) }
                );
            }
            dhcpv4::Event::Deconfigured => {
                self.iface.update_ip_addrs(|addrs| addrs.retain(|a| !is_v4_non_loopback(a)));
                let _ = self.iface.routes_mut().remove_default_ipv4_route();
                self.dev.local.clear();
                self.config.addr = None;
                self.config.router = None;
                self.ctl.lease_server = None;
            }
        }
    }

    /// Remove closed sockets whose owner is gone.
    fn reap(&mut self) {
        let mut i = 0;
        while i < self.zombies.len() {
            let h = self.zombies[i];
            let done = {
                let s = self.sockets.get::<smoltcp::socket::tcp::Socket>(h);
                matches!(s.state(), smoltcp::socket::tcp::State::Closed | smoltcp::socket::tcp::State::TimeWait)
            };
            if done {
                self.sockets.remove(h);
                self.zombies.swap_remove(i);
                self.changed = true;
            } else {
                i += 1;
            }
        }
    }

    /// An unused local port in the ephemeral range.
    pub fn ephemeral_port(&mut self, tcp: bool) -> Option<u16> {
        for _ in 0..16384 {
            let p = self.next_port;
            self.next_port = if p == 65535 { 49152 } else { p + 1 };
            if !self.ports.contains(&(tcp, p)) {
                return Some(p);
            }
        }
        None
    }

    pub fn port_in_use(&self, tcp: bool, port: u16) -> bool {
        self.ports.contains(&(tcp, port))
    }

    pub fn claim_port(&mut self, tcp: bool, port: u16) {
        self.ports.push((tcp, port));
    }

    pub fn release_port(&mut self, tcp: bool, port: u16) {
        if let Some(i) = self.ports.iter().position(|p| *p == (tcp, port)) {
            self.ports.swap_remove(i);
        }
    }

    /// Is `a` an address of this machine?
    pub fn is_local(&self, a: IpAddress) -> bool {
        match a {
            IpAddress::Ipv4(a) => a.0[0] == 127 || self.dev.local.contains(&a.0),
            IpAddress::Ipv6(a) => a.0 == v6::LOOPBACK || self.dev.local6.contains(&a.0),
        }
    }
}

/// Run `f` with the stack locked; wakes sleepers if polling changed anything.
/// Returns `None` if the network is not initialised.
pub fn with<R>(f: impl FnOnce(&mut Stack) -> R) -> Option<R> {
    let (r, changed) = {
        let mut g = STACK.lock();
        let st = g.as_mut()?;
        let r = f(st);
        st.poll();
        (r, core::mem::take(&mut st.changed))
    };
    if changed {
        NET_WQ.wake_all();
        // poll/select/epoll sleepers re-evaluate too: a non-blocking connect() completing, data or a FIN arriving from the
        // NIC used to wake only the threads inside a socket call, so poll() on such a socket slept until its timeout.
        crate::fs::notify();
    }
    Some(r)
}

/// The user switched the interface `name` down or up: if it is the one the stack drives, the stack stops using the wire (see `NetDev::wired_down`).
pub fn set_wired_down(name: &str, down: bool) {
    let _ = with(|st| {
        if st.config.has_nic && st.config.name == name {
            st.dev.wired_down = down;
        }
    });
}

/// Poll the stack (timer tick, idle loop).
pub fn poll() {
    let changed = {
        let mut g = STACK.lock();
        let Some(st) = g.as_mut() else { return };
        st.poll();
        core::mem::take(&mut st.changed)
    };
    if changed {
        NET_WQ.wake_all();
        crate::fs::notify(); // see `with`
    }
}

/// Sleep until the network changes (or `deadline`, in ticks, or at most one tick).
pub fn wait(deadline: Option<u64>) {
    let tick = pic::ticks() + 1;
    let until = deadline.map_or(tick, |d| d.min(tick));
    BLOCKED.fetch_add(1, Ordering::Relaxed);
    NET_WQ.sleep_until(Some(until));
    BLOCKED.fetch_sub(1, Ordering::Relaxed);
}

/// Is any thread waiting for the network?  (The idle loop then polls instead of halting.)
pub fn busy() -> bool {
    BLOCKED.load(Ordering::Relaxed) > 0 && HAS_NIC.load(Ordering::Relaxed)
}

pub fn config() -> Option<IfConfig> {
    STACK.lock().as_ref().map(|s| {
        let mut c = s.config.clone();
        c.link_up = s.dev.nic.as_ref().is_none_or(|n| n.link_up());
        c
    })
}

/// (frames, bytes) received and sent by the NIC, for /proc/net/dev.
pub fn nic_stats() -> Option<crate::drivers::net::NicStats> {
    STACK.lock().as_ref().and_then(|s| s.dev.nic.as_ref().map(|n| n.stats()))
}

/// Configure the address by hand (`ifconfig eth0 10.0.0.5 netmask ...`).  A manual
/// configuration replaces DHCP.
pub fn set_static(addr: Option<[u8; 4]>, prefix: Option<u8>) -> Result<(), crate::errno::Errno> {
    with(|st| {
        if !st.config.has_nic {
            return Err(crate::errno::ENODEV);
        }
        if let Some(d) = st.dhcp.take() {
            st.sockets.remove(d);
        }
        let a = addr.or(st.config.addr).unwrap_or([0; 4]);
        let prefix = prefix.unwrap_or(if st.config.prefix == 0 { 24 } else { st.config.prefix });
        if prefix > 32 {
            return Err(crate::errno::EINVAL);
        }
        st.iface.update_ip_addrs(|addrs| {
            addrs.retain(|x| !is_v4_non_loopback(x));
            if a != [0; 4] {
                let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(Ipv4Address(a)), prefix));
            }
        });
        st.dev.local = if a != [0; 4] { alloc::vec![a] } else { Vec::new() };
        st.config.addr = if a != [0; 4] { Some(a) } else { None };
        st.config.prefix = prefix;
        st.ctl.manual = true;
        st.ctl.lease_server = None;
        Ok(())
    })
    .unwrap_or(Err(crate::errno::ENODEV))
}

/// Set (or with `None` remove) the default gateway.
pub fn set_gateway(gw: Option<[u8; 4]>) -> Result<(), crate::errno::Errno> {
    with(|st| {
        let _ = st.iface.routes_mut().remove_default_ipv4_route();
        if let Some(g) = gw {
            st.iface.routes_mut().add_default_ipv4_route(Ipv4Address(g)).map_err(|_| crate::errno::ENOBUFS)?;
        }
        st.config.router = gw;
        Ok(())
    })
    .unwrap_or(Err(crate::errno::ENODEV))
}

/// Contents of /etc/resolv.conf (a link to /proc/net/resolv.conf): the DNS
/// servers the network handed out.
pub fn resolv_conf() -> String {
    let mut text = String::new();
    let (over, search) = STACK.lock().as_ref().map(|s| (s.ctl.dns_override.clone(), s.ctl.search.clone())).unwrap_or_default();
    if !over.is_empty() {
        for d in &over {
            text.push_str(&alloc::format!("nameserver {}\n", Ipv4Address(*d)));
        }
        if !search.is_empty() {
            text.push_str(&alloc::format!("search {}\n", search.join(" ")));
        }
        return text;
    }
    let manual = STACK.lock().as_ref().is_some_and(|s| s.ctl.manual);
    if let Some(c) = config() {
        // A hand-made address replaces everything DHCP handed out, the DNS servers included.
        for d in c.dns.iter().filter(|_| !manual) {
            text.push_str(&alloc::format!("nameserver {}\n", Ipv4Address(*d)));
        }
        for d in &c.dns6 {
            text.push_str(&alloc::format!("nameserver {}\n", v6::format(d)));
        }
    }
    if !search.is_empty() {
        text.push_str(&alloc::format!("search {}\n", search.join(" ")));
    }
    text
}

/// `/proc/net/netctl`, read side: the run-time settings and the DHCP lease as `key=value` lines.
pub fn netctl_status() -> String {
    let mut t = String::new();
    let hz = pic::HZ;
    let now_t = pic::ticks();
    match STACK.lock().as_ref() {
        Some(s) => {
            let c = &s.ctl;
            t.push_str(&alloc::format!("ipv4={}\n", if !s.config.has_nic { "none" } else if c.manual { "static" } else { "dhcp" }));
            t.push_str(&alloc::format!("ipv6={}\n", if c.v6_off { "off" } else { "on" }));
            t.push_str(&alloc::format!("dns={}\n", if c.dns_override.is_empty() { "auto" } else { "static" }));
            t.push_str(&alloc::format!("search={}\n", c.search.join(" ")));
            if let Some(sv) = c.lease_server {
                t.push_str(&alloc::format!("dhcp_server={}\n", Ipv4Address(sv)));
                t.push_str(&alloc::format!("lease_secs={}\n", c.lease_secs));
                t.push_str(&alloc::format!("lease_age={}\n", now_t.saturating_sub(c.lease_tick) / hz));
            }
            let dd: Vec<String> = if c.manual { Vec::new() } else { s.config.dns.iter().map(|d| alloc::format!("{}", Ipv4Address(*d))).collect() };
            t.push_str(&alloc::format!("dhcp_dns={}\n", dd.join(",")));
        }
        None => t.push_str("ipv4=none\n"),
    }
    // Wireless interfaces (the stack's other NICs are listed by netlink; this flag is not visible there).
    let w: Vec<String> = ifaces::list().into_iter().filter(|i| i.wireless).map(|i| i.name).collect();
    t.push_str(&alloc::format!("wifi={}\n", w.join(",")));
    t
}

/// `/proc/net/netctl`, write side (root only; one command per write):
/// `dhcp` (forget the manual address and ask the network again), `dns A B ...` / `dns auto`, `ipv6 on|off`.
pub fn netctl_command(line: &str) -> Result<(), crate::errno::Errno> {
    use crate::errno::{EINVAL, ENODEV};
    let mut w = line.split_ascii_whitespace();
    let cmd = w.next().ok_or(EINVAL)?;
    let args: Vec<&str> = w.collect();
    with(|st| {
        match (cmd, args.as_slice()) {
            ("dhcp", []) => {
                if !st.config.has_nic {
                    return Err(ENODEV);
                }
                st.iface.update_ip_addrs(|addrs| addrs.retain(|a| !is_v4_non_loopback(a)));
                let _ = st.iface.routes_mut().remove_default_ipv4_route();
                st.dev.local.clear();
                st.config.addr = None;
                st.config.router = None;
                st.config.dns.clear();
                st.config.prefix = 0;
                st.ctl.manual = false;
                st.ctl.lease_server = None;
                if let Some(d) = st.dhcp.take() {
                    st.sockets.remove(d);
                }
                st.dhcp = Some(st.sockets.add(new_dhcp()));
                println!("net: {}: DHCP restarted by user request", st.config.name);
                Ok(())
            }
            ("dns", ["auto"]) => {
                st.ctl.dns_override.clear();
                Ok(())
            }
            ("dns", list) if !list.is_empty() && list.len() <= 3 => {
                let mut v = Vec::new();
                for a in list {
                    let ip: core::net::Ipv4Addr = a.parse().map_err(|_| EINVAL)?;
                    if ip.is_unspecified() || ip.is_broadcast() || ip.is_multicast() {
                        return Err(EINVAL);
                    }
                    v.push(ip.octets());
                }
                st.ctl.dns_override = v;
                Ok(())
            }
            ("search", ["none"]) => {
                st.ctl.search.clear();
                Ok(())
            }
            ("search", list) if !list.is_empty() && list.len() <= 3 => {
                let mut v = Vec::new();
                for d in list {
                    let ok = !d.is_empty() && d.len() <= 63 && !d.starts_with(['-', '.']) && d.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.');
                    if !ok {
                        return Err(EINVAL);
                    }
                    v.push(String::from(*d));
                }
                st.ctl.search = v;
                Ok(())
            }
            ("ipv6", ["off"]) => {
                st.ctl.v6_off = true;
                st.clear_v6();
                Ok(())
            }
            ("ipv6", ["on"]) => {
                if st.ctl.v6_off {
                    st.ctl.v6_off = false;
                    if st.config.has_nic {
                        st.start_v6();
                    }
                }
                Ok(())
            }
            _ => Err(EINVAL),
        }
    })
    .unwrap_or(Err(ENODEV))
}


/// Add (`add`) or remove a static IPv6 address (`ip -6 addr add/del`).
pub fn set_addr6(addr: [u8; 16], prefix: u8, add: bool) -> Result<(), crate::errno::Errno> {
    with(|st| {
        if !st.config.has_nic {
            return Err(crate::errno::ENODEV);
        }
        if add {
            if prefix > 128 || addr == v6::LOOPBACK || addr[0] == 0xff {
                return Err(crate::errno::EINVAL);
            }
            if !st.add_addr6(addr, prefix, v6::FLAG_PERMANENT, None) {
                return Err(if st.config.addrs6.iter().any(|a| a.addr == addr) { crate::errno::EEXIST } else { crate::errno::ENOBUFS });
            }
            Ok(())
        } else if v6::is_link_local(&addr) {
            Err(crate::errno::EPERM) // the stack needs a link-local source address
        } else if st.del_addr6(addr) {
            Ok(())
        } else {
            Err(crate::errno::EADDRNOTAVAIL)
        }
    })
    .unwrap_or(Err(crate::errno::ENODEV))
}

/// Set (or with `None` remove) the default IPv6 gateway.
pub fn set_gateway6(gw: Option<[u8; 16]>) -> Result<(), crate::errno::Errno> {
    with(|st| {
        if !st.config.has_nic {
            return Err(crate::errno::ENODEV);
        }
        st.router6_expires = None;
        st.set_router6(gw);
        Ok(())
    })
    .unwrap_or(Err(crate::errno::ENODEV))
}
