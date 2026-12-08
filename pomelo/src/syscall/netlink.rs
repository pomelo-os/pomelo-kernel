// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! AF_NETLINK: `NETLINK_KOBJECT_UEVENT` (hot-plug events for libudev and friends) and
//! `NETLINK_ROUTE` (link/address/route dumps and basic changes for iproute2, getifaddrs, ...).
//!
//! Uevent sockets: group 1 carries the kernel's events (sender pid 0, uid 0 credentials), group 2
//! is the "udev" group on which a user-space daemon re-broadcasts events (any root process may
//! send to it).  Messages are datagrams; a queue overflow drops the new message and the next
//! receive reports ENOBUFS once, as Linux does.  Everything coming from user space (message
//! headers, attributes) is bounds-checked.

use super::*;
use crate::fs::{File, FileObject, O_NONBLOCK, POLLIN, POLLOUT};
use alloc::collections::VecDeque;
use alloc::sync::Weak;
use crate::sync::Spinlock;
use core::any::Any;
use core::sync::atomic::{AtomicU32, Ordering};

const AF_NETLINK: u64 = 16;
const NETLINK_ROUTE: u32 = 0;
const NETLINK_KOBJECT_UEVENT: u32 = 15;
pub const NETLINK_GENERIC: u32 = 16;
const SOCK_NONBLOCK: u64 = 0o4000;
const SOCK_CLOEXEC: u64 = 0o2000000;
const MSG_PEEK: u64 = 0x2;
const MSG_TRUNC: u64 = 0x20;
const MSG_DONTWAIT: u64 = 0x40;
const MAX_MSG: usize = 64 * 1024;
const MAX_SOCKETS: usize = 256;
const DEFAULT_RCVBUF: usize = 212_992;
const SOL_SOCKET: u64 = 1;
const SOL_NETLINK: u64 = 270;

struct Msg {
    data: Vec<u8>,
    from_pid: u32,
    from_groups: u32,
    /// (pid, uid, gid) of the sender; the kernel is 0/0/0.
    cred: (u32, u32, u32),
}

struct St {
    pid: u32,
    /// Multicast memberships: bit n-1 = group n (generic netlink has up to 64 groups).
    groups: u64,
    rcvbuf: usize,
    passcred: bool,
    queue: VecDeque<Msg>,
    bytes: usize,
    overrun: bool,
}

pub struct NlSock {
    proto: u32,
    ty: u32,
    st: Spinlock<St>,
}

static SOCKS: Spinlock<Vec<Weak<NlSock>>> = Spinlock::new(Vec::new());
static NEXT_PID: AtomicU32 = AtomicU32::new(0x7ff0_0000);

fn live() -> Vec<Arc<NlSock>> {
    let mut v = SOCKS.lock();
    v.retain(|w| w.strong_count() > 0);
    v.iter().filter_map(|w| w.upgrade()).collect()
}

fn pid_in_use(proto: u32, pid: u32) -> bool {
    live().iter().any(|s| s.proto == proto && s.st.lock().pid == pid)
}

fn enqueue(s: &NlSock, m: Msg) {
    let mut st = s.st.lock();
    if st.bytes + m.data.len() > st.rcvbuf {
        st.overrun = true;
    } else {
        st.bytes += m.data.len();
        st.queue.push_back(m);
    }
    drop(st);
    crate::fs::notify();
}

/// Is anybody listening for uevents or route changes?  (The registry polls only then.)
pub fn has_listeners() -> bool {
    live().iter().any(|s| s.st.lock().groups != 0)
}

/// Deliver a kobject-uevent from the kernel (group 1).
pub fn broadcast_kernel(msg: &[u8]) {
    for s in live() {
        if s.proto == NETLINK_KOBJECT_UEVENT && s.st.lock().groups & 1 != 0 {
            enqueue(&s, Msg { data: msg.to_vec(), from_pid: 0, from_groups: 1, cred: (0, 0, 0) });
        }
    }
}

fn broadcast_user(proto: u32, groups: u64, data: &[u8], from: &NlSock, from_pid: u32, cred: (u32, u32, u32)) {
    for s in live() {
        if core::ptr::eq(&*s, from) || s.proto != proto {
            continue;
        }
        if s.st.lock().groups & groups != 0 {
            enqueue(&s, Msg { data: data.to_vec(), from_pid, from_groups: groups as u32, cred });
        }
    }
}

impl FileObject for NlSock {
    fn read(&self, out: &mut [u8], nonblock: bool) -> Result<usize, Errno> {
        let m = self.recv_msg(nonblock, false)?;
        let n = out.len().min(m.data.len());
        out[..n].copy_from_slice(&m.data[..n]);
        Ok(n)
    }
    /// `write(fd, ...)` on a netlink socket (busybox `ip` talks to the kernel that way): the same as
    /// `send` to the kernel (pid 0, no groups).
    fn write(&self, buf: &[u8], _nonblock: bool) -> Result<usize, Errno> {
        if buf.len() > MAX_MSG {
            return Err(EMSGSIZE);
        }
        let p = crate::task::current();
        send(&p, self, buf, (0, 0)).map(|_| buf.len())
    }
    fn poll(&self) -> u32 {
        let st = self.st.lock();
        POLLOUT | if !st.queue.is_empty() || st.overrun { POLLIN } else { 0 }
    }
    fn label(&self) -> &'static str {
        "socket:[netlink]"
    }
    fn mode(&self) -> u32 {
        0o140777
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl NlSock {
    fn recv_msg(&self, nonblock: bool, peek: bool) -> Result<Msg, Errno> {
        loop {
            {
                let mut st = self.st.lock();
                if st.overrun {
                    st.overrun = false;
                    return Err(Errno(105)); // ENOBUFS
                }
                if peek {
                    if let Some(m) = st.queue.front() {
                        return Ok(Msg { data: m.data.clone(), from_pid: m.from_pid, from_groups: m.from_groups, cred: m.cred });
                    }
                } else if let Some(m) = st.queue.pop_front() {
                    st.bytes -= m.data.len();
                    let drained = st.queue.is_empty() && self.proto == NETLINK_GENERIC;
                    let pid = st.pid;
                    drop(st);
                    if drained {
                        crate::net::genl::socket_drained(pid);
                    }
                    return Ok(m);
                }
            }
            if nonblock {
                return Err(EAGAIN);
            }
            if crate::task::signal::pending() {
                return Err(EINTR);
            }
            fs::POLL_WQ.sleep_until(Some(pic::ticks() + pic::HZ as u64));
        }
    }
}

fn sockaddr_nl(pid: u32, groups: u32) -> [u8; 12] {
    let mut sa = [0u8; 12];
    sa[..2].copy_from_slice(&(AF_NETLINK as u16).to_le_bytes());
    sa[4..8].copy_from_slice(&pid.to_le_bytes());
    sa[8..12].copy_from_slice(&groups.to_le_bytes());
    sa
}

fn read_iov(p: &Process, iov: u64, count: u64) -> Result<Vec<(u64, usize)>, Errno> {
    if count > 64 {
        return Err(EMSGSIZE);
    }
    let mut out = Vec::new();
    for i in 0..count {
        let mut raw = [0u8; 16];
        uread(p, iov.checked_add(i * 16).ok_or(EFAULT)?, &mut raw)?;
        out.push((u64::from_le_bytes(raw[..8].try_into().unwrap()), usize::try_from(u64::from_le_bytes(raw[8..].try_into().unwrap())).map_err(|_| EINVAL)?));
    }
    Ok(out)
}

/// `Some(result)` if the call concerns a netlink socket (or creates one).
pub fn intercept(p: &Arc<Process>, tf: &TrapFrame) -> Option<SysResult> {
    let (a0, a1, a2, a3, a4, a5) = (tf.rdi, tf.rsi, tf.rdx, tf.r10, tf.r8, tf.r9);
    if let Some(r) = super::packet::intercept(p, tf) {
        return Some(r);
    }
    if tf.rax == 41 {
        if a0 != AF_NETLINK {
            return None;
        }
        return Some((|| {
            let ty = (a1 & 0xf) as u32;
            if ty != 2 && ty != 3 {
                return Err(Errno(94)); // ESOCKTNOSUPPORT
            }
            let proto = a2 as u32;
            if proto != NETLINK_KOBJECT_UEVENT && proto != NETLINK_ROUTE && proto != NETLINK_GENERIC {
                return Err(EPROTONOSUPPORT);
            }
            if live().len() >= MAX_SOCKETS {
                return Err(ENOMEM);
            }
            let s = Arc::new(NlSock { proto, ty, st: Spinlock::new(St { pid: 0, groups: 0, rcvbuf: DEFAULT_RCVBUF, passcred: false, queue: VecDeque::new(), bytes: 0, overrun: false }) });
            SOCKS.lock().push(Arc::downgrade(&s));
            // Hot-plug since boot must show up as events for this listener, not as its baseline.
            crate::drivers::devreg::refresh(false);
            let f = File::object(s, if a1 & SOCK_NONBLOCK != 0 { O_NONBLOCK } else { 0 });
            p.files.lock().install(f, a1 & SOCK_CLOEXEC != 0, 0)
        })());
    }
    let f = file(p, a0).ok()?;
    let s = f.as_object::<NlSock>()?;
    let nonblock = f.flags() & O_NONBLOCK != 0;
    Some((|| -> SysResult {
        match tf.rax {
            // bind(fd, sockaddr_nl, len)
            49 => {
                if a2 < 12 {
                    return Err(EINVAL);
                }
                let mut sa = [0u8; 12];
                uread(p, a1, &mut sa)?;
                if u16::from_le_bytes([sa[0], sa[1]]) != AF_NETLINK as u16 {
                    return Err(EINVAL);
                }
                let (mut pid, groups) = (u32::from_le_bytes(sa[4..8].try_into().unwrap()), u32::from_le_bytes(sa[8..12].try_into().unwrap()) as u64);
                if s.proto == NETLINK_KOBJECT_UEVENT && groups & !3 != 0 {
                    return Err(EINVAL);
                }
                if s.proto == NETLINK_GENERIC && (0..32).any(|b| groups & (1 << b) != 0 && !crate::net::genl::group_exists(b + 1)) {
                    return Err(EINVAL);
                }
                if pid == 0 {
                    pid = p.pid;
                    while pid_in_use(s.proto, pid) {
                        pid = NEXT_PID.fetch_add(1, Ordering::Relaxed);
                    }
                } else if pid_in_use(s.proto, pid) && s.st.lock().pid != pid {
                    return Err(EADDRINUSE);
                }
                let mut st = s.st.lock();
                st.pid = pid;
                st.groups = groups;
                Ok(0)
            }
            48 => Ok(0),
            // getsockname(fd, addr, &len)
            51 => {
                let want = (uread_u64(p, a2)? & 0xffff_ffff).min(12) as usize;
                let (pid, groups) = {
                    let st = s.st.lock();
                    (st.pid, st.groups)
                };
                uwrite(p, a1, &sockaddr_nl(pid, groups as u32)[..want])?;
                uwrite(p, a2, &12u32.to_le_bytes())?;
                Ok(0)
            }
            // setsockopt(fd, level, name, val, len)
            54 => {
                let mut raw = [0u8; 4];
                if a4 >= 4 {
                    uread(p, a3, &mut raw)?;
                }
                let v = u32::from_le_bytes(raw);
                let mut st = s.st.lock();
                match (a1, a2) {
                    (SOL_SOCKET, 8 | 33) => st.rcvbuf = (v as usize).saturating_mul(2).clamp(4096, 8 << 20), // SO_RCVBUF, SO_RCVBUFFORCE
                    (SOL_SOCKET, 16) => st.passcred = v != 0,
                    (SOL_NETLINK, 1 | 2) if s.proto == NETLINK_GENERIC => {
                        // Only groups that exist (a family host registered them) can be joined.
                        if !(1..=64).contains(&v) {
                            return Err(EINVAL);
                        }
                        if a2 == 1 {
                            if !crate::net::genl::group_exists(v) {
                                return Err(ENOENT);
                            }
                            st.groups |= 1 << (v - 1);
                        } else {
                            st.groups &= !(1 << (v - 1));
                        }
                    }
                    (SOL_NETLINK, 1) if (1..=32).contains(&v) => st.groups |= 1 << (v - 1),
                    (SOL_NETLINK, 2) if (1..=32).contains(&v) => st.groups &= !(1 << (v - 1)),
                    _ => {} // SNDBUF, filters, NETLINK_PKTINFO, CAP_ACK, ...: accepted, no effect
                }
                Ok(0)
            }
            // getsockopt(fd, level, name, val, &len)
            55 => {
                let st = s.st.lock();
                let v: u32 = match (a1, a2) {
                    (SOL_SOCKET, 8) => (st.rcvbuf / 2) as u32,
                    (SOL_SOCKET, 16) => st.passcred as u32,
                    (SOL_SOCKET, 3) => s.ty,
                    (SOL_SOCKET, 38) => s.proto,
                    (SOL_SOCKET, 7) => 212_992,
                    _ => 0,
                };
                drop(st);
                uwrite(p, a3, &v.to_le_bytes())?;
                uwrite(p, a4, &4u32.to_le_bytes())?;
                Ok(0)
            }
            // sendto(fd, buf, len, flags, addr, addrlen)
            44 => {
                let len = (a2 as usize).min(MAX_MSG + 1);
                if len > MAX_MSG {
                    return Err(EMSGSIZE);
                }
                let mut data = kernel_buffer(len)?;
                uread(p, a1, &mut data)?;
                let dst = if a4 != 0 && a5 >= 12 {
                    let mut sa = [0u8; 12];
                    uread(p, a4, &mut sa)?;
                    (u32::from_le_bytes(sa[4..8].try_into().unwrap()), u32::from_le_bytes(sa[8..12].try_into().unwrap()))
                } else {
                    (0, 0)
                };
                send(p, s, &data, dst).map(|_| len as u64)
            }
            // sendmsg(fd, msghdr, flags)
            46 => {
                let mut raw = [0u8; 56];
                uread(p, a1, &mut raw)?;
                let name = u64::from_le_bytes(raw[0..8].try_into().unwrap());
                let name_len = u32::from_le_bytes(raw[8..12].try_into().unwrap());
                let iov = read_iov(p, u64::from_le_bytes(raw[16..24].try_into().unwrap()), u64::from_le_bytes(raw[24..32].try_into().unwrap()))?;
                let mut data: Vec<u8> = Vec::new();
                for (base, len) in iov {
                    if data.len() + len > MAX_MSG {
                        return Err(EMSGSIZE);
                    }
                    let at = data.len();
                    data.resize(at + len, 0);
                    uread(p, base, &mut data[at..])?;
                }
                let dst = if name != 0 && name_len >= 12 {
                    let mut sa = [0u8; 12];
                    uread(p, name, &mut sa)?;
                    (u32::from_le_bytes(sa[4..8].try_into().unwrap()), u32::from_le_bytes(sa[8..12].try_into().unwrap()))
                } else {
                    (0, 0)
                };
                let n = data.len();
                send(p, s, &data, dst).map(|_| n as u64)
            }
            // recvfrom(fd, buf, len, flags, addr, addrlen)
            45 => {
                let m = s.recv_msg(nonblock || a3 & MSG_DONTWAIT != 0, a3 & MSG_PEEK != 0)?;
                let n = (a2 as usize).min(m.data.len());
                uwrite(p, a1, &m.data[..n])?;
                if a4 != 0 && a5 != 0 {
                    let want = (uread_u64(p, a5)? & 0xffff_ffff).min(12) as usize;
                    uwrite(p, a4, &sockaddr_nl(m.from_pid, m.from_groups)[..want])?;
                    uwrite(p, a5, &12u32.to_le_bytes())?;
                }
                Ok(if a3 & MSG_TRUNC != 0 { m.data.len() } else { n } as u64)
            }
            // recvmsg(fd, msghdr, flags)
            47 => {
                let mut raw = [0u8; 56];
                uread(p, a1, &mut raw)?;
                let name = u64::from_le_bytes(raw[0..8].try_into().unwrap());
                let name_len = u32::from_le_bytes(raw[8..12].try_into().unwrap());
                let iov = read_iov(p, u64::from_le_bytes(raw[16..24].try_into().unwrap()), u64::from_le_bytes(raw[24..32].try_into().unwrap()))?;
                let control = u64::from_le_bytes(raw[32..40].try_into().unwrap());
                let control_len = u64::from_le_bytes(raw[40..48].try_into().unwrap()) as usize;
                let m = s.recv_msg(nonblock || a2 & MSG_DONTWAIT != 0, a2 & MSG_PEEK != 0)?;
                let mut copied = 0usize;
                for (base, len) in iov {
                    let n = len.min(m.data.len() - copied);
                    if n == 0 {
                        break;
                    }
                    uwrite(p, base, &m.data[copied..copied + n])?;
                    copied += n;
                }
                let mut out_flags = 0u32;
                if copied < m.data.len() {
                    out_flags |= MSG_TRUNC as u32;
                }
                if name != 0 {
                    let sa = sockaddr_nl(m.from_pid, m.from_groups);
                    uwrite(p, name, &sa[..(name_len as usize).min(12)])?;
                    uwrite(p, a1 + 8, &12u32.to_le_bytes())?;
                }
                let mut ctl: Vec<u8> = Vec::new();
                if s.st.lock().passcred {
                    // struct cmsghdr { len: u64, level: i32, type: i32 } + struct ucred { pid, uid, gid }
                    if control_len >= 28 {
                        ctl.extend_from_slice(&28u64.to_le_bytes());
                        ctl.extend_from_slice(&1u32.to_le_bytes()); // SOL_SOCKET
                        ctl.extend_from_slice(&2u32.to_le_bytes()); // SCM_CREDENTIALS
                        ctl.extend_from_slice(&m.cred.0.to_le_bytes());
                        ctl.extend_from_slice(&m.cred.1.to_le_bytes());
                        ctl.extend_from_slice(&m.cred.2.to_le_bytes());
                        ctl.resize(32, 0);
                        ctl.truncate(control_len.min(32));
                        if control_len < 32 {
                            ctl.resize(28, 0);
                        }
                    } else {
                        out_flags |= 8; // MSG_CTRUNC
                    }
                }
                if !ctl.is_empty() {
                    uwrite(p, control, &ctl)?;
                }
                uwrite(p, a1 + 40, &(ctl.len() as u64).to_le_bytes())?;
                uwrite(p, a1 + 48, &out_flags.to_le_bytes())?;
                Ok(if a2 & MSG_TRUNC != 0 { m.data.len() } else { copied } as u64)
            }
            _ => Err(ENOSYS),
        }
    })())
    .filter(|r| !matches!(r, Err(e) if *e == ENOSYS && !matches!(tf.rax, 41 | 44..=49 | 51 | 54 | 55)))
}

fn send(p: &Arc<Process>, s: &NlSock, data: &[u8], dst: (u32, u32)) -> Result<(), Errno> {
    let (dst_pid, dst_groups) = dst;
    let cred = {
        let c = p.cred.lock();
        (p.pid, c.euid, c.egid)
    };
    let (my_pid, passcred_irrelevant) = {
        let st = s.st.lock();
        (st.pid, st.passcred)
    };
    let _ = passcred_irrelevant;
    let my_pid = if my_pid == 0 { p.pid } else { my_pid };
    match s.proto {
        NETLINK_KOBJECT_UEVENT => {
            if cred.1 != 0 {
                return Err(EPERM);
            }
            if dst_groups & 3 != 0 {
                broadcast_user(NETLINK_KOBJECT_UEVENT, dst_groups as u64, data, s, my_pid, cred);
            }
            if dst_pid != 0 {
                for t in live() {
                    if t.proto == NETLINK_KOBJECT_UEVENT && t.st.lock().pid == dst_pid && !core::ptr::eq(&*t, s) {
                        enqueue(&t, Msg { data: data.to_vec(), from_pid: my_pid, from_groups: 0, cred });
                    }
                }
            }
            Ok(())
        }
        NETLINK_GENERIC => {
            // Linux autobinds a socket on its first send.
            if s.st.lock().pid == 0 {
                let mut pid = p.pid;
                while pid_in_use(s.proto, pid) {
                    pid = NEXT_PID.fetch_add(1, Ordering::Relaxed);
                }
                s.st.lock().pid = pid;
            }
            let pid = s.st.lock().pid;
            crate::net::genl::handle(pid, cred, data);
            Ok(())
        }
        _ => route::handle(p, s, data, my_pid),
    }
}

/// Queue `data` on the generic-netlink socket bound to `portid` (replies of the genl layer).
pub fn deliver_unicast(portid: u32, data: &[u8]) {
    for t in live() {
        if t.proto == NETLINK_GENERIC && t.st.lock().pid == portid {
            enqueue(&t, Msg { data: data.to_vec(), from_pid: 0, from_groups: 0, cred: (0, 0, 0) });
        }
    }
}

/// Multicast `data` to the generic-netlink sockets that joined `group` (except the one bound to `except`).
pub fn deliver_group(group: u32, data: &[u8], except: u32) {
    if !(1..=64).contains(&group) {
        return;
    }
    for t in live() {
        let (member, pid) = {
            let st = t.st.lock();
            (st.groups & (1u64 << (group - 1)) != 0, st.pid)
        };
        if t.proto == NETLINK_GENERIC && member && (except == 0 || pid != except) {
            enqueue(&t, Msg { data: data.to_vec(), from_pid: 0, from_groups: if group <= 32 { 1 << (group - 1) } else { 0 }, cred: (0, 0, 0) });
        }
    }
}

/// A family went away: nobody is a member of its groups any more.
pub fn drop_group(groups: &[u32]) {
    for t in live() {
        if t.proto == NETLINK_GENERIC {
            let mut st = t.st.lock();
            for g in groups.iter().filter(|g| (1..=64).contains(*g)) {
                st.groups &= !(1u64 << (g - 1));
            }
        }
    }
}

pub fn generic_portid_alive(portid: u32) -> bool {
    live().iter().any(|t| t.proto == NETLINK_GENERIC && t.st.lock().pid == portid)
}

mod route {
    use super::*;
    use crate::net;

    const RTM_NEWLINK: u16 = 16;
    const RTM_DELLINK: u16 = 17;
    const RTM_SETLINK: u16 = 19;
    const RTM_GETLINK: u16 = 18;
    const RTM_NEWADDR: u16 = 20;
    const RTM_DELADDR: u16 = 21;
    const RTM_GETADDR: u16 = 22;
    const RTM_NEWROUTE: u16 = 24;
    const RTM_DELROUTE: u16 = 25;
    const RTM_GETROUTE: u16 = 26;
    const NLM_F_DUMP: u16 = 0x300;
    const NLM_F_MULTI: u16 = 2;
    const NLM_F_ACK: u16 = 4;
    const NLMSG_ERROR: u16 = 2;
    const NLMSG_DONE: u16 = 3;
    const IFF_UP: u32 = 1;

    use crate::net::ifaces::{self, If};

    fn ifaces() -> Vec<If> {
        ifaces::list()
    }

    fn put_attr(b: &mut Vec<u8>, typ: u16, data: &[u8]) {
        b.extend_from_slice(&((4 + data.len()) as u16).to_le_bytes());
        b.extend_from_slice(&typ.to_le_bytes());
        b.extend_from_slice(data);
        while b.len() % 4 != 0 {
            b.push(0);
        }
    }

    fn header(b: &mut Vec<u8>, start: usize, typ: u16, flags: u16, seq: u32, pid: u32) {
        let len = (b.len() - start) as u32;
        b[start..start + 4].copy_from_slice(&len.to_le_bytes());
        b[start + 4..start + 6].copy_from_slice(&typ.to_le_bytes());
        b[start + 6..start + 8].copy_from_slice(&flags.to_le_bytes());
        b[start + 8..start + 12].copy_from_slice(&seq.to_le_bytes());
        b[start + 12..start + 16].copy_from_slice(&pid.to_le_bytes());
    }

    fn link_msg(b: &mut Vec<u8>, i: &If, typ: u16, flags: u16, seq: u32, pid: u32) {
        let start = b.len();
        b.extend_from_slice(&[0u8; 16]);
        b.extend_from_slice(&[0, 0]); // ifi_family AF_UNSPEC, pad
        b.extend_from_slice(&i.typ.to_le_bytes());
        b.extend_from_slice(&(i.index as i32).to_le_bytes());
        b.extend_from_slice(&i.flags.to_le_bytes());
        b.extend_from_slice(&0xffff_ffffu32.to_le_bytes()); // ifi_change
        let mut name = i.name.clone().into_bytes();
        name.push(0);
        put_attr(b, 3, &name); // IFLA_IFNAME
        put_attr(b, 4, &i.mtu.to_le_bytes()); // IFLA_MTU
        put_attr(b, 13, &(if i.index == 1 { 1000u32 } else { 1000 }).to_le_bytes()); // IFLA_TXQLEN
        put_attr(b, 6, if i.index == 1 { b"noqueue\0" } else { b"fq_codel\0" }); // IFLA_QDISC
        put_attr(b, 16, &[i.oper]); // IFLA_OPERSTATE
        put_attr(b, 17, &[i.linkmode]); // IFLA_LINKMODE
        put_attr(b, 27, &0u32.to_le_bytes()); // IFLA_GROUP
        put_attr(b, 31, &1u32.to_le_bytes()); // IFLA_NUM_TX_QUEUES
        put_attr(b, 32, &1u32.to_le_bytes()); // IFLA_NUM_RX_QUEUES
        put_attr(b, 33, &[i.carrier as u8]); // IFLA_CARRIER
        put_attr(b, 1, &i.mac); // IFLA_ADDRESS
        put_attr(b, 2, &if i.index == 1 { [0u8; 6] } else { [0xff; 6] }); // IFLA_BROADCAST
        header(b, start, typ, flags, seq, pid);
    }

    fn addr_msg(b: &mut Vec<u8>, i: &If, typ: u16, flags: u16, seq: u32, pid: u32) {
        let Some((a, prefix)) = i.addr else { return };
        let start = b.len();
        b.extend_from_slice(&[0u8; 16]);
        b.extend_from_slice(&[2, prefix, 0x80, if i.index == 1 { 254 } else { 0 }]); // family, prefixlen, flags PERMANENT, scope host/universe
        b.extend_from_slice(&i.index.to_le_bytes());
        put_attr(b, 1, &a); // IFA_ADDRESS
        put_attr(b, 2, &a); // IFA_LOCAL
        let mut label = i.name.clone().into_bytes();
        label.push(0);
        put_attr(b, 3, &label);
        if i.index != 1 && prefix < 31 {
            let mask: u32 = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix as u32) };
            put_attr(b, 4, &(u32::from_be_bytes(a) | !mask).to_be_bytes()); // IFA_BROADCAST
        }
        header(b, start, typ, flags, seq, pid);
    }

    /// RTM_NEWADDR for an IPv6 address.
    fn addr6_msg(b: &mut Vec<u8>, i: &If, a: &crate::net::v6::Addr6, typ: u16, flags: u16, seq: u32, pid: u32) {
        let start = b.len();
        b.extend_from_slice(&[0u8; 16]);
        b.extend_from_slice(&[10, a.prefix, a.flags, match a.scope { 0x10 => 254, 0x20 => 253, _ => 0 }]);
        b.extend_from_slice(&i.index.to_le_bytes());
        put_attr(b, 1, &a.addr); // IFA_ADDRESS
        let left = match a.expires {
            Some(e) => (e.saturating_sub(crate::arch::pic::ticks()) / crate::arch::pic::HZ).min(0xffff_fffe) as u32,
            None => u32::MAX,
        };
        let mut ci = [0u8; 16];
        ci[..4].copy_from_slice(&left.to_le_bytes()); // preferred
        ci[4..8].copy_from_slice(&left.to_le_bytes()); // valid
        put_attr(b, 6, &ci); // IFA_CACHEINFO
        put_attr(b, 8, &(a.flags as u32).to_le_bytes()); // IFA_FLAGS
        header(b, start, typ, flags, seq, pid);
    }

    /// RTM_NEWROUTE for an IPv6 route: the prefix of `a` on `i`, or (a == None) the default route via the router.
    fn route6_msg(b: &mut Vec<u8>, i: &If, a: Option<&crate::net::v6::Addr6>, typ: u16, flags: u16, seq: u32, pid: u32) {
        let start = b.len();
        b.extend_from_slice(&[0u8; 16]);
        let (dst_len, protocol) = match a {
            Some(a) => (a.prefix, 2u8),
            None => (0u8, 9u8), // RTPROT_RA
        };
        b.extend_from_slice(&[10, dst_len, 0, 0, 254, protocol, 0, 1]);
        b.extend_from_slice(&0u32.to_le_bytes());
        if let Some(a) = a {
            let mut d = a.addr;
            for (n, byte) in d.iter_mut().enumerate() {
                let bits = (a.prefix as usize).saturating_sub(n * 8).min(8);
                *byte &= if bits == 0 { 0 } else { 0xffu8 << (8 - bits) };
            }
            put_attr(b, 1, &d); // RTA_DST
        }
        put_attr(b, 15, &254u32.to_le_bytes()); // RTA_TABLE
        put_attr(b, 4, &i.index.to_le_bytes()); // RTA_OIF
        if a.is_none() {
            put_attr(b, 5, &i.router6.unwrap_or([0; 16])); // RTA_GATEWAY
        }
        put_attr(b, 6, &(if i.index == 1 { 0u32 } else { 256u32 }).to_le_bytes()); // RTA_PRIORITY
        header(b, start, typ, flags, seq, pid);
    }

    fn route_msg(b: &mut Vec<u8>, i: &If, default: bool, typ: u16, flags: u16, seq: u32, pid: u32) {
        let Some((a, prefix)) = i.addr else { return };
        let start = b.len();
        b.extend_from_slice(&[0u8; 16]);
        let (dst_len, protocol, scope) = if default { (0u8, 3u8, 0u8) } else { (prefix, 2u8, 253u8) };
        b.extend_from_slice(&[2, dst_len, 0, 0, 254, protocol, scope, 1]); // family, dst_len, src_len, tos, table main, protocol, scope, unicast
        b.extend_from_slice(&0u32.to_le_bytes()); // rtm_flags
        if !default {
            let mask: u32 = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix as u32) };
            put_attr(b, 1, &(u32::from_be_bytes(a) & mask).to_be_bytes()); // RTA_DST
        }
        put_attr(b, 15, &254u32.to_le_bytes()); // RTA_TABLE
        put_attr(b, 4, &i.index.to_le_bytes()); // RTA_OIF
        if default {
            put_attr(b, 5, &i.router.unwrap_or([0; 4])); // RTA_GATEWAY
        } else {
            put_attr(b, 7, &a); // RTA_PREFSRC
        }
        header(b, start, typ, flags, seq, pid);
    }

    fn reply(s: &NlSock, data: Vec<u8>) {
        // Datagrams are bounded: split between messages at about 16 KiB.
        let mut at = 0;
        while at < data.len() {
            let mut end = at;
            while end < data.len() {
                let len = u32::from_le_bytes(data[end..end + 4].try_into().unwrap()) as usize;
                if len < 16 || end + len > data.len() || (end > at && end + len - at > 16384) {
                    break;
                }
                end += len;
            }
            if end == at {
                end = data.len();
            }
            let pid = s.st.lock().pid;
            enqueue(s, Msg { data: data[at..end].to_vec(), from_pid: 0, from_groups: 0, cred: (0, 0, 0) });
            let _ = pid;
            at = end;
        }
    }

    fn error(b: &mut Vec<u8>, req: &[u8], err: i32, seq: u32, pid: u32) {
        let start = b.len();
        b.extend_from_slice(&[0u8; 16]);
        b.extend_from_slice(&(-err).to_le_bytes());
        b.extend_from_slice(&req[..req.len().min(16)]);
        header(b, start, NLMSG_ERROR, 0, seq, pid);
    }

    fn attrs(mut body: &[u8]) -> Vec<(u16, &[u8])> {
        let mut v = Vec::new();
        while body.len() >= 4 && v.len() < 64 {
            let len = u16::from_le_bytes([body[0], body[1]]) as usize;
            let typ = u16::from_le_bytes([body[2], body[3]]) & 0x3fff;
            if len < 4 || len > body.len() {
                break;
            }
            v.push((typ, &body[4..len]));
            body = &body[((len + 3) & !3).min(body.len())..];
        }
        v
    }

    pub fn handle(p: &Arc<Process>, s: &NlSock, data: &[u8], my_pid: u32) -> Result<(), Errno> {
        let root = p.cred.lock().euid == 0;
        let mut out: Vec<u8> = Vec::new();
        let mut off = 0;
        while off + 16 <= data.len() {
            let len = u32::from_le_bytes(data[off..off + 4].try_into().unwrap()) as usize;
            if len < 16 || off + len > data.len() {
                break;
            }
            let typ = u16::from_le_bytes([data[off + 4], data[off + 5]]);
            let flags = u16::from_le_bytes([data[off + 6], data[off + 7]]);
            let seq = u32::from_le_bytes(data[off + 8..off + 12].try_into().unwrap());
            let req = &data[off..off + len];
            let body = &req[16..];
            let dump = flags & NLM_F_DUMP == NLM_F_DUMP;
            let ifs = ifaces();
            let mut err: Option<i32> = None;
            match typ {
                RTM_GETLINK | RTM_GETADDR | RTM_GETROUTE => {
                    let want: Option<u32> = if typ == RTM_GETLINK && !dump && body.len() >= 16 {
                        let idx = i32::from_le_bytes(body[4..8].try_into().unwrap()) as u32;
                        let by_name = attrs(&body[16..]).into_iter().find(|(t, _)| *t == 3).and_then(|(_, v)| {
                            let n = core::str::from_utf8(v).ok()?.trim_end_matches('\0');
                            ifs.iter().find(|i| i.name == n).map(|i| i.index)
                        });
                        Some(if idx != 0 { idx } else { by_name.unwrap_or(0) })
                    } else {
                        None
                    };
                    if let Some(w) = want {
                        match ifs.iter().find(|i| i.index == w) {
                            Some(i) => link_msg(&mut out, i, RTM_NEWLINK, 0, seq, my_pid),
                            None => err = Some(19), // ENODEV
                        }
                    } else {
                        let m = if dump { NLM_F_MULTI } else { 0 };
                        let fam = body.first().copied().unwrap_or(0);
                        let (w4, w6) = (fam != 10, fam != 2);
                        for i in &ifs {
                            match typ {
                                RTM_GETLINK => link_msg(&mut out, i, RTM_NEWLINK, m, seq, my_pid),
                                RTM_GETADDR => {
                                    if w4 {
                                        addr_msg(&mut out, i, RTM_NEWADDR, m, seq, my_pid);
                                    }
                                    if w6 {
                                        for a in &i.addrs6 {
                                            addr6_msg(&mut out, i, a, RTM_NEWADDR, m, seq, my_pid);
                                        }
                                    }
                                }
                                _ => {
                                    if i.index != 1 && w4 {
                                        if i.router.is_some() {
                                            route_msg(&mut out, i, true, RTM_NEWROUTE, m, seq, my_pid);
                                        }
                                        route_msg(&mut out, i, false, RTM_NEWROUTE, m, seq, my_pid);
                                    }
                                    if w6 {
                                        for a in i.addrs6.iter().filter(|a| a.scope != crate::net::v6::SCOPE_HOST || i.index == 1) {
                                            route6_msg(&mut out, i, Some(a), RTM_NEWROUTE, m, seq, my_pid);
                                        }
                                        if i.router6.is_some() {
                                            route6_msg(&mut out, i, None, RTM_NEWROUTE, m, seq, my_pid);
                                        }
                                    }
                                }
                            }
                        }
                        if dump {
                            let start = out.len();
                            out.extend_from_slice(&[0u8; 16]);
                            out.extend_from_slice(&0i32.to_le_bytes());
                            header(&mut out, start, NLMSG_DONE, NLM_F_MULTI, seq, my_pid);
                        }
                    }
                }
                RTM_NEWLINK | RTM_SETLINK | RTM_NEWADDR | RTM_DELADDR | RTM_NEWROUTE | RTM_DELROUTE if !root => err = Some(1), // EPERM
                RTM_NEWLINK | RTM_SETLINK => {
                    if body.len() >= 16 {
                        let mut idx = i32::from_le_bytes(body[4..8].try_into().unwrap()) as u32;
                        let fl = u32::from_le_bytes(body[8..12].try_into().unwrap());
                        let change = u32::from_le_bytes(body[12..16].try_into().unwrap());
                        let a = attrs(&body[16..]);
                        if idx == 0 {
                            // by name
                            idx = a.iter().find(|(t, _)| *t == 3).and_then(|(_, v)| {
                                let n = core::str::from_utf8(v).ok()?.trim_end_matches('\0');
                                ifs.iter().find(|i| i.name == n).map(|i| i.index)
                            }).unwrap_or(0);
                        }
                        if idx == 0 || !ifs.iter().any(|i| i.index == idx) {
                            err = Some(19); // ENODEV
                        } else if idx == 1 {
                            // the loopback is always up
                        } else {
                            let oper = a.iter().find(|(t, v)| *t == 16 && v.len() == 1).map(|(_, v)| v[0]);
                            let mode = a.iter().find(|(t, v)| *t == 17 && v.len() == 1).map(|(_, v)| v[0]);
                            if mode.is_some_and(|m| m > 1) || oper.is_some_and(|o| o > 6) {
                                err = Some(22);
                            } else {
                                if change & IFF_UP != 0 {
                                    err = ifaces::set_admin(idx, fl & IFF_UP != 0).err().map(|e| e.0 as i32);
                                }
                                if err.is_none() && (oper.is_some() || mode.is_some()) {
                                    err = ifaces::set_oper(idx, oper, mode).err().map(|e| e.0 as i32);
                                }
                            }
                        }
                    } else {
                        err = Some(22);
                    }
                }
                RTM_NEWADDR | RTM_DELADDR if body.first() == Some(&10) && body.len() >= 8 => {
                    let prefix = body[1];
                    let idx = u32::from_le_bytes(body[4..8].try_into().unwrap());
                    let a = attrs(&body[8..]).into_iter().find(|(t, v)| (*t == 2 || *t == 1) && v.len() == 16).map(|(_, v)| <[u8; 16]>::try_from(v).unwrap());
                    let stack_if = ifs.iter().find(|i| i.in_stack);
                    if stack_if.map(|i| i.index) != Some(idx) {
                        err = Some(if idx == 1 { 1 } else { 19 });
                    } else {
                        match a {
                            Some(a) => err = net::set_addr6(a, prefix, typ == RTM_NEWADDR).err().map(|e| e.0 as i32),
                            None => err = Some(22),
                        }
                    }
                }
                RTM_NEWROUTE | RTM_DELROUTE if body.first() == Some(&10) && body.len() >= 12 => {
                    if body[1] != 0 {
                        err = Some(95); // only the default route can be changed
                    } else {
                        let gw = attrs(&body[12..]).into_iter().find(|(t, v)| *t == 5 && v.len() == 16).map(|(_, v)| <[u8; 16]>::try_from(v).unwrap());
                        err = if typ == RTM_NEWROUTE {
                            match gw { Some(g) => net::set_gateway6(Some(g)), None => Err(crate::errno::EINVAL) }
                        } else {
                            net::set_gateway6(None)
                        }
                        .err()
                        .map(|e| e.0 as i32);
                    }
                }
                RTM_NEWADDR | RTM_DELADDR => {
                    if body.len() < 8 || body[0] != 2 {
                        err = Some(if body.first() == Some(&2) { 22 } else { 97 });
                    } else {
                        let prefix = body[1];
                        let idx = u32::from_le_bytes(body[4..8].try_into().unwrap());
                        let a = attrs(&body[8..]).into_iter().find(|(t, v)| (*t == 2 || *t == 1) && v.len() == 4).map(|(_, v)| [v[0], v[1], v[2], v[3]]);
                        // The stack configures one NIC: the one it uses.
                        let stack_if = ifs.iter().find(|i| i.in_stack);
                        if stack_if.map(|i| i.index) != Some(idx) {
                            err = Some(if idx == 1 { 1 } else { 19 });
                        } else if typ == RTM_NEWADDR {
                            match a {
                                Some(a) if prefix <= 32 => err = net::set_static(Some(a), Some(prefix)).err().map(|e| e.0 as i32),
                                _ => err = Some(22),
                            }
                        } else if stack_if.and_then(|i| i.addr).map(|x| x.0) == a {
                            err = net::set_static(None, None).err().map(|e| e.0 as i32);
                        } else {
                            err = Some(99); // EADDRNOTAVAIL
                        }
                    }
                }
                RTM_NEWROUTE | RTM_DELROUTE => {
                    if body.len() < 12 || body[0] != 2 {
                        err = Some(22);
                    } else if body[1] != 0 {
                        err = Some(95); // only the default route can be changed
                    } else {
                        let gw = attrs(&body[12..]).into_iter().find(|(t, v)| *t == 5 && v.len() == 4).map(|(_, v)| [v[0], v[1], v[2], v[3]]);
                        err = if typ == RTM_NEWROUTE { net::set_gateway(gw) } else { net::set_gateway(None) }.err().map(|e| e.0 as i32);
                    }
                }
                1..=3 => {} // NOOP, ERROR, DONE from the peer: nothing to do
                _ => err = Some(95), // EOPNOTSUPP
            }
            if let Some(e) = err {
                error(&mut out, req, e, seq, my_pid);
            } else if flags & NLM_F_ACK != 0 && !(typ >= RTM_GETLINK && out.len() > 0 && dump) && !matches!(typ, RTM_GETLINK | RTM_GETADDR | RTM_GETROUTE) {
                error(&mut out, req, 0, seq, my_pid);
            }
            off += (len + 3) & !3;
        }
        if !out.is_empty() {
            reply(s, out);
        }
        Ok(())
    }

    type LinkState = (u32, String, u32, u8, u8);

    pub fn reset() {
        *LAST.lock() = None;
    }

    /// Last link/address/route state seen by `notify`, to turn changes into multicast messages.
    static LAST: Spinlock<Option<(Vec<LinkState>, Option<([u8; 4], u8)>, Option<[u8; 4]>, Vec<([u8; 16], u8)>, Option<[u8; 16]>)>> = Spinlock::new(None);

    /// Timer tick (via `devreg::on_tick`): multicast RTM_NEWLINK/DELLINK/NEWADDR/NEWROUTE when something changed.
    pub fn notify() {
        let subs: Vec<Arc<NlSock>> = live().into_iter().filter(|s| s.proto == NETLINK_ROUTE && s.st.lock().groups != 0).collect();
        if subs.is_empty() {
            return;
        }
        let ifs = ifaces();
        let links: Vec<LinkState> = ifs.iter().map(|i| (i.index, i.name.clone(), i.flags, i.oper, i.linkmode)).collect();
        let (addr, router) = ifs.iter().find(|i| i.in_stack).map(|i| (i.addr, i.router)).unwrap_or((None, None));
        let (a6, router6): (Vec<([u8; 16], u8)>, Option<[u8; 16]>) = ifs.iter().find(|i| i.in_stack).map(|i| (i.addrs6.iter().map(|a| (a.addr, a.prefix)).collect(), i.router6)).unwrap_or((Vec::new(), None));
        let mut last = LAST.lock();
        let Some(prev) = last.clone() else {
            *last = Some((links, addr, router, a6, router6));
            return;
        };
        if prev.0 == links && prev.1 == addr && prev.2 == router && prev.3 == a6 && prev.4 == router6 {
            return;
        }
        *last = Some((links.clone(), addr, router, a6.clone(), router6));
        drop(last);
        let send_group = |group: u32, m: Vec<u8>| {
            for s in &subs {
                if s.st.lock().groups & group as u64 != 0 {
                    enqueue(s, Msg { data: m.clone(), from_pid: 0, from_groups: group, cred: (0, 0, 0) });
                }
            }
        };
        // Interfaces that vanished (a driver host exited): RTM_DELLINK with the data we remember.
        for old in prev.0.iter().filter(|o| !links.iter().any(|n| n.0 == o.0)) {
            let gone = If { index: old.0, name: old.1.clone(), mac: [0; 6], mtu: 1500, typ: 1, flags: old.2 & !(IFF_UP | 0x10040), carrier: false, admin_up: false, addr: None, router: None, addrs6: Vec::new(), router6: None, oper: 2, linkmode: old.4, wireless: false, loopback: false, in_stack: false };
            let mut m = Vec::new();
            link_msg(&mut m, &gone, RTM_DELLINK, 0, 0, 0);
            send_group(1, m);
        }
        for i in ifs.iter().filter(|i| !prev.0.iter().any(|o| o.0 == i.index && o.1 == i.name && o.2 == i.flags && o.3 == i.oper && o.4 == i.linkmode)) {
            let mut m = Vec::new();
            link_msg(&mut m, i, RTM_NEWLINK, 0, 0, 0);
            send_group(1, m);
        }
        let Some(n) = ifs.iter().find(|i| i.in_stack) else { return };
        if prev.1 != addr {
            if let Some(old) = prev.1 {
                let mut m = Vec::new();
                addr_msg(&mut m, &If { addr: Some(old), ..n.clone() }, RTM_DELADDR, 0, 0, 0);
                send_group(0x10, m);
            }
            let mut m = Vec::new();
            addr_msg(&mut m, n, RTM_NEWADDR, 0, 0, 0);
            send_group(0x10, m);
        }
        // IPv6 addresses (RTNLGRP_IPV6_IFADDR = bit 8) and the default router (RTNLGRP_IPV6_ROUTE = bit 10).
        for old in prev.3.iter().filter(|o| !a6.contains(o)) {
            let mut m = Vec::new();
            let a = crate::net::v6::Addr6 { addr: old.0, prefix: old.1, scope: crate::net::v6::scope_of(&old.0), flags: crate::net::v6::FLAG_PERMANENT, expires: None };
            addr6_msg(&mut m, n, &a, RTM_DELADDR, 0, 0, 0);
            send_group(0x100, m);
        }
        for a in n.addrs6.iter().filter(|a| !prev.3.contains(&(a.addr, a.prefix))) {
            let mut m = Vec::new();
            addr6_msg(&mut m, n, a, RTM_NEWADDR, 0, 0, 0);
            send_group(0x100, m);
        }
        if prev.4 != router6 && router6.is_some() {
            let mut m = Vec::new();
            route6_msg(&mut m, n, None, RTM_NEWROUTE, 0, 0, 0);
            send_group(0x400, m);
        }
        if prev.2 != router && router.is_some() {
            let mut m = Vec::new();
            route_msg(&mut m, n, true, RTM_NEWROUTE, 0, 0, 0);
            send_group(0x40, m);
        }
    }
}

/// Stable interface index of `name` (see `net::ifaces`).
pub fn if_index(name: &str) -> u32 {
    crate::net::ifaces::index_of(name)
}

/// A driver host added or removed an interface.  The route notifier compares snapshots on every
/// timer tick, so nothing needs to be pushed here.
pub fn link_changed() {}

/// ioctl on a socket that is not an inet socket (SIOCGIFINDEX etc. on AF_PACKET / AF_NETLINK).
pub fn packet_ioctl(p: &Process, f: &Arc<File>, request: u64, arg: u64) -> Option<SysResult> {
    if f.as_object::<NlSock>().is_some() || f.as_object::<crate::net::packet::PacketSock>().is_some() {
        if (0x8900..=0x8950).contains(&request) {
            return Some(super::inet::ifioctl(p, request, arg));
        }
    }
    None
}

/// Shutdown: forget the socket table (the sockets themselves die with their file tables).
pub fn shutdown() {
    crate::net::genl::shutdown();
    route::reset();
    *SOCKS.lock() = Vec::new();
}

/// Timer-tick work of the netlink layer.
pub fn on_tick() {
    route::notify();
}
