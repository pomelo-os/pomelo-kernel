// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! The machine's network interfaces as user space sees them (netlink, ioctls, AF_PACKET): the
//! loopback plus every registered NIC.  The protocol stack drives only one NIC (the first that
//! came up); the others are still listed, can be brought up/down and used through AF_PACKET.
//!
//! Interface indexes are stable for the lifetime of the kernel: `lo` is 1 and the first NIC seen
//! under a name keeps its index even if its driver host restarts.

use crate::drivers::net::{self, Nic};
use crate::sync::Spinlock;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

pub const IFF_UP: u32 = 1;
pub const IFF_BROADCAST: u32 = 2;
pub const IFF_LOOPBACK: u32 = 8;
pub const IFF_RUNNING: u32 = 0x40;
pub const IFF_MULTICAST: u32 = 0x1000;
pub const IFF_LOWER_UP: u32 = 0x10000;
const MAX_NAMES: usize = 64;

static NAMES: Spinlock<Vec<String>> = Spinlock::new(Vec::new());
/// Administrative state recorded for NICs that cannot be switched (wired drivers: the stack keeps running).
static WIRED_DOWN: Spinlock<Vec<String>> = Spinlock::new(Vec::new());

#[derive(Clone)]
pub struct If {
    pub index: u32,
    pub name: String,
    pub mac: [u8; 6],
    pub mtu: u32,
    /// ARPHRD_ETHER (1) or ARPHRD_LOOPBACK (772).
    pub typ: u16,
    pub flags: u32,
    pub carrier: bool,
    pub admin_up: bool,
    pub addr: Option<([u8; 4], u8)>,
    pub router: Option<[u8; 4]>,
    /// IPv6 addresses (::1 for `lo`) and the default IPv6 router.
    pub addrs6: Vec<crate::net::v6::Addr6>,
    pub router6: Option<[u8; 16]>,
    /// IFLA_OPERSTATE as reported, IFLA_LINKMODE.
    pub oper: u8,
    pub linkmode: u8,
    pub wireless: bool,
    pub loopback: bool,
    /// Is the TCP/IP stack using this NIC?
    pub in_stack: bool,
}

/// Stable index of the interface called `name` (assigned on first use).
pub fn index_of(name: &str) -> u32 {
    if name == "lo" {
        return 1;
    }
    let mut n = NAMES.lock();
    if let Some(i) = n.iter().position(|x| x == name) {
        return i as u32 + 2;
    }
    if n.len() >= MAX_NAMES {
        n.remove(0); // forgotten names lose their index (a very long-running machine with many hot-plugs)
    }
    n.push(String::from(name));
    n.len() as u32 + 1
}

pub fn list() -> Vec<If> {
    let mut v = alloc::vec![If {
        index: 1,
        name: String::from("lo"),
        mac: [0; 6],
        mtu: 65536,
        typ: 772,
        flags: IFF_UP | IFF_LOOPBACK | IFF_RUNNING | IFF_LOWER_UP,
        carrier: true,
        admin_up: true,
        addr: Some(([127, 0, 0, 1], 8)),
        router: None,
        addrs6: alloc::vec![crate::net::v6::Addr6 { addr: crate::net::v6::LOOPBACK, prefix: 128, scope: crate::net::v6::SCOPE_HOST, flags: crate::net::v6::FLAG_PERMANENT, expires: None }],
        router6: None,
        oper: 0,
        linkmode: 0,
        wireless: false,
        loopback: true,
        in_stack: false,
    }];
    let cfg = crate::net::config();
    for nic in net::devices() {
        let name = String::from(nic.name());
        let wired_down = WIRED_DOWN.lock().contains(&name);
        let admin_up = nic.admin_up() && !wired_down;
        let carrier = nic.link_up();
        let in_stack = cfg.as_ref().is_some_and(|c| c.has_nic && c.name == name);
        let (user_oper, linkmode) = nic.oper_state();
        let oper = if !admin_up {
            2 // IF_OPER_DOWN
        } else if !carrier {
            2
        } else if linkmode == 1 && user_oper != 6 {
            5 // IF_OPER_DORMANT: userspace (wpa_supplicant) has not declared the link usable yet
        } else {
            6 // IF_OPER_UP
        };
        let mut flags = IFF_BROADCAST | IFF_MULTICAST;
        if admin_up {
            flags |= IFF_UP;
            if carrier && oper == 6 {
                flags |= IFF_RUNNING | IFF_LOWER_UP;
            } else if carrier {
                flags |= IFF_LOWER_UP;
            }
        }
        let (addr, router) = match (&cfg, in_stack) {
            (Some(c), true) => (c.addr.map(|a| (a, c.prefix)), c.router),
            _ => (None, None),
        };
        let (addrs6, router6) = match (&cfg, in_stack) {
            (Some(c), true) => (c.addrs6.clone(), c.router6),
            _ => (Vec::new(), None),
        };
        v.push(If {
            index: index_of(&name),
            name,
            mac: nic.mac(),
            mtu: 1500,
            typ: 1,
            flags,
            carrier,
            admin_up,
            addr,
            router,
            addrs6,
            router6,
            oper,
            linkmode,
            wireless: nic.is_wireless(),
            loopback: false,
            in_stack,
        });
    }
    v
}

pub fn find_name(name: &str) -> Option<If> {
    list().into_iter().find(|i| i.name == name)
}

pub fn find_index(index: u32) -> Option<If> {
    list().into_iter().find(|i| i.index == index)
}

pub fn nic_by_index(index: u32) -> Option<Arc<dyn Nic>> {
    let name = find_index(index)?.name;
    net::devices().into_iter().find(|n| n.name() == name)
}

/// `ip link set <if> up|down`.  Switchable (wireless) NICs tell their host; wired ones only record it.
pub fn set_admin(index: u32, up: bool) -> Result<(), crate::errno::Errno> {
    if index == 1 {
        return Ok(());
    }
    let nic = nic_by_index(index).ok_or(crate::errno::ENODEV)?;
    if !nic.set_admin_up(up) {
        {
            let mut d = WIRED_DOWN.lock();
            let name = String::from(nic.name());
            d.retain(|n| *n != name);
            if !up {
                d.push(name);
            }
        }
        crate::net::set_wired_down(nic.name(), !up);
    }
    Ok(())
}

pub fn set_oper(index: u32, oper: Option<u8>, linkmode: Option<u8>) -> Result<(), crate::errno::Errno> {
    let nic = nic_by_index(index).ok_or(crate::errno::ENODEV)?;
    let (o, m) = nic.oper_state();
    nic.set_oper_state(oper.unwrap_or(o), linkmode.unwrap_or(m));
    Ok(())
}

/// Shutdown: release the name tables.
pub fn shutdown() {
    *NAMES.lock() = Vec::new();
    *WIRED_DOWN.lock() = Vec::new();
}
