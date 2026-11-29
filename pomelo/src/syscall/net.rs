// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Socket system calls: AF_UNIX here; AF_INET sockets are handled by `inet.rs`.

use super::*;
use crate::fs::socket::{Addr, SOCK_DGRAM, SOCK_SEQPACKET, SOCK_STREAM, Socket};
use crate::net::inet::InetSocket;
use super::inet;

const AF_UNIX: u64 = 1;
const SOCK_NONBLOCK: u64 = 0o4000;
const SOCK_CLOEXEC: u64 = 0o2000000;
const SOL_SOCKET: u64 = 1;
const SCM_RIGHTS: u32 = 1;
const SCM_CREDENTIALS: u32 = 2;
const MSG_PEEK: u64 = 0x2;
const MSG_CTRUNC: u32 = 0x8;
const MSG_TRUNC: u64 = 0x20;
const MSG_DONTWAIT: u64 = 0x40;
const MSG_WAITALL: u64 = 0x100;
const MSG_NOSIGNAL: u64 = 0x4000;
const MSG_CMSG_CLOEXEC: u64 = 0x4000_0000;
/// Most descriptors one message may carry (as on Linux).
const SCM_MAX_FD: usize = 253;
const SUN_PATH_MAX: usize = 108;
const MSGHDR_SIZE: usize = 56;
const MAX_CONTROL: usize = 4096;

use crate::drivers::usb::bt_l2cap::{self, L2capSocket};

/// Bluetooth sockets that carry packets through plain read/write (HCI and L2CAP).
fn is_bt(f: &File) -> bool {
    f.as_object::<crate::drivers::usb::bt::HciSocket>().is_some() || f.as_object::<L2capSocket>().is_some()
}

fn socket_of(f: &File) -> Result<&Socket, Errno> {
    f.as_object::<Socket>().ok_or(ENOTSOCK)
}

fn nonblocking(f: &File, flags: u64) -> bool {
    f.flags() & O_NONBLOCK != 0 || flags & MSG_DONTWAIT != 0
}

/// Read a `sockaddr_un` and return the name bytes.
fn read_addr(p: &Process, addr: u64, len: u64) -> Result<Addr, Errno> {
    let len = len as usize;
    if !(2..=2 + SUN_PATH_MAX).contains(&len) {
        return Err(EINVAL);
    }
    let mut raw = [0u8; 2 + SUN_PATH_MAX];
    uread(p, addr, &mut raw[..len])?;
    if u16::from_le_bytes([raw[0], raw[1]]) as u64 != AF_UNIX {
        return Err(EAFNOSUPPORT);
    }
    let name = &raw[2..len];
    // A path name ends at its first NUL; an abstract name (leading NUL) is taken whole.
    let name = if name.first() == Some(&0) { name } else { &name[..name.iter().position(|&b| b == 0).unwrap_or(name.len())] };
    Ok(name.to_vec())
}

/// Write a `sockaddr_un` to (`addr`, `*len_ptr`), truncating to the caller's buffer.
fn write_addr(p: &Process, addr: u64, len_ptr: u64, name: &[u8]) -> Result<(), Errno> {
    if addr == 0 || len_ptr == 0 {
        return Ok(());
    }
    let mut raw = [0u8; 4];
    uread(p, len_ptr, &mut raw)?;
    let space = u32::from_le_bytes(raw) as usize;
    let mut out = Vec::with_capacity(2 + name.len() + 1);
    out.extend_from_slice(&(AF_UNIX as u16).to_le_bytes());
    out.extend_from_slice(name);
    if !name.is_empty() && name[0] != 0 {
        out.push(0);
    }
    uwrite(p, addr, &out[..out.len().min(space)])?;
    uwrite(p, len_ptr, &(out.len() as u32).to_le_bytes())
}

fn new_socket_file(p: &Process, sock: Arc<Socket>, type_flags: u64) -> Result<u64, Errno> {
    let flags = if type_flags & SOCK_NONBLOCK != 0 { O_NONBLOCK } else { 0 };
    p.files.lock().install(File::object(sock, flags), type_flags & SOCK_CLOEXEC != 0, 0)
}

fn sock_type(type_flags: u64) -> Result<u32, Errno> {
    match (type_flags & !(SOCK_NONBLOCK | SOCK_CLOEXEC)) as u32 {
        t @ (SOCK_STREAM | SOCK_DGRAM | SOCK_SEQPACKET) => Ok(t),
        _ => Err(EINVAL),
    }
}

pub fn sys_socket(p: &Process, family: u64, type_flags: u64, protocol: u64) -> SysResult {
    if family == inet::AF_INET || family == inet::AF_INET6 {
        return inet::sys_socket(p, family, type_flags, protocol);
    }
    if family == crate::drivers::usb::bt::AF_BLUETOOTH {
        return crate::drivers::usb::bt::sys_socket(p, type_flags, protocol);
    }
    if family != AF_UNIX {
        return Err(EAFNOSUPPORT);
    }
    if protocol != 0 && protocol != AF_UNIX {
        return Err(EPROTONOSUPPORT);
    }
    new_socket_file(p, Socket::new(sock_type(type_flags)?, p.pid), type_flags)
}

pub fn sys_socketpair(p: &Process, family: u64, type_flags: u64, _protocol: u64, out: u64) -> SysResult {
    if family != AF_UNIX {
        return Err(EAFNOSUPPORT);
    }
    let (a, b) = Socket::pair(sock_type(type_flags)?, p.pid);
    let fd_a = new_socket_file(p, a, type_flags)?;
    let fd_b = match new_socket_file(p, b, type_flags) {
        Ok(fd) => fd,
        Err(e) => {
            let closed = p.files.lock().close(fd_a);
            drop(closed);
            return Err(e);
        }
    };
    let mut raw = [0u8; 8];
    raw[..4].copy_from_slice(&(fd_a as u32).to_le_bytes());
    raw[4..].copy_from_slice(&(fd_b as u32).to_le_bytes());
    if let Err(e) = uwrite(p, out, &raw) {
        let a = p.files.lock().close(fd_a);
        let b = p.files.lock().close(fd_b);
        drop((a, b));
        return Err(e);
    }
    Ok(0)
}

pub fn sys_bind(p: &Process, fd: u64, addr: u64, len: u64) -> SysResult {
    let f = file(p, fd)?;
    if let Some(s) = f.as_object::<InetSocket>() {
        return inet::sys_bind(p, s, addr, len);
    }
    if let Some(s) = f.as_object::<crate::drivers::usb::bt::HciSocket>() {
        return crate::drivers::usb::bt::sys_bind(p, s, addr, len);
    }
    if let Some(s) = f.as_object::<L2capSocket>() {
        return bt_l2cap::sys_bind(p, s, addr, len);
    }
    let name = read_addr(p, addr, len)?;
    let cwd = p.cwd.lock().clone();
    socket_of(&f)?.bind(&name, &cwd, 0o777 & !p.umask.load(Ordering::Relaxed)).map(|_| 0)
}

pub fn sys_listen(p: &Process, fd: u64, backlog: u64) -> SysResult {
    let f = file(p, fd)?;
    if let Some(s) = f.as_object::<InetSocket>() {
        return s.listen(backlog as usize).map(|_| 0);
    }
    if let Some(s) = f.as_object::<L2capSocket>() {
        return bt_l2cap::sys_listen(s, backlog);
    }
    socket_of(&f)?.listen(backlog as usize).map(|_| 0)
}

pub fn sys_connect(p: &Process, fd: u64, addr: u64, len: u64) -> SysResult {
    let f = file(p, fd)?;
    if let Some(s) = f.as_object::<InetSocket>() {
        return inet::sys_connect(p, &f, s, addr, len);
    }
    if let Some(s) = f.as_object::<L2capSocket>() {
        let me = s.me_arc().ok_or(EBADF)?;
        return bt_l2cap::sys_connect(&f, &me, p, addr, len);
    }
    let name = read_addr(p, addr, len)?;
    let cwd = p.cwd.lock().clone();
    socket_of(&f)?.connect(&name, &cwd, p.pid, f.flags() & O_NONBLOCK != 0).map(|_| 0)
}

pub fn sys_accept(p: &Process, fd: u64, addr: u64, len_ptr: u64, flags: u64) -> SysResult {
    if flags & !(SOCK_NONBLOCK | SOCK_CLOEXEC) != 0 {
        return Err(EINVAL);
    }
    let f = file(p, fd)?;
    if let Some(s) = f.as_object::<InetSocket>() {
        return inet::sys_accept(p, &f, s, addr, len_ptr, flags);
    }
    if let Some(s) = f.as_object::<L2capSocket>() {
        return bt_l2cap::sys_accept(p, &f, s, addr, len_ptr, flags);
    }
    let conn = socket_of(&f)?.accept(f.flags() & O_NONBLOCK != 0)?;
    let peer = conn.remote_addr().unwrap_or_default();
    let new_fd = new_socket_file(p, conn, flags)?;
    if let Err(e) = write_addr(p, addr, len_ptr, &peer) {
        let closed = p.files.lock().close(new_fd);
        drop(closed);
        return Err(e);
    }
    Ok(new_fd)
}

pub fn sys_shutdown(p: &Process, fd: u64, how: u64) -> SysResult {
    let (read, write) = match how {
        0 => (true, false),
        1 => (false, true),
        2 => (true, true),
        _ => return Err(EINVAL),
    };
    let f = file(p, fd)?;
    if let Some(s) = f.as_object::<InetSocket>() {
        return s.shutdown(read, write).map(|_| 0);
    }
    if let Some(s) = f.as_object::<L2capSocket>() {
        return bt_l2cap::sys_shutdown(s);
    }
    socket_of(&f)?.shutdown(read, write).map(|_| 0)
}

pub fn sys_getsockname(p: &Process, fd: u64, addr: u64, len_ptr: u64, peer: bool) -> SysResult {
    let f = file(p, fd)?;
    if let Some(s) = f.as_object::<InetSocket>() {
        return inet::sys_getsockname(p, s, addr, len_ptr, peer);
    }
    if let Some(s) = f.as_object::<L2capSocket>() {
        return bt_l2cap::sys_getsockname(p, s, addr, len_ptr, peer);
    }
    let sock = socket_of(&f)?;
    let name = if peer { sock.remote_addr()? } else { sock.local_addr() };
    write_addr(p, addr, len_ptr, &name).map(|_| 0)
}

pub fn sys_setsockopt(p: &Process, fd: u64, level: u64, name: u64, value: u64, len: u64) -> SysResult {
    const SO_PASSCRED: u64 = 16;
    let f = file(p, fd)?;
    if let Some(s) = f.as_object::<InetSocket>() {
        return inet::sys_setsockopt(p, s, level, name, value, len);
    }
    if let Some(s) = f.as_object::<crate::drivers::usb::bt::HciSocket>() {
        return crate::drivers::usb::bt::sys_setsockopt(p, s, level, name, value, len);
    }
    if let Some(s) = f.as_object::<L2capSocket>() {
        return bt_l2cap::sys_setsockopt(p, s, level, name, value, len);
    }
    let sock = socket_of(&f)?;
    if level != SOL_SOCKET {
        return Err(ENOPROTOOPT);
    }
    let mut raw = [0u8; 4];
    if len >= 4 {
        uread(p, value, &mut raw)?;
    }
    match name {
        SO_PASSCRED => sock.set_passcred(u32::from_le_bytes(raw) != 0),
        // SO_REUSEADDR, SO_KEEPALIVE, SO_SNDBUF, SO_RCVBUF, SO_SNDBUFFORCE, SO_RCVBUFFORCE,
        // SO_LINGER, SO_RCVTIMEO/SNDTIMEO: accepted, no effect.
        2 | 9 | 7 | 8 | 32 | 33 | 13 | 20 | 21 => {}
        _ => return Err(ENOPROTOOPT),
    }
    Ok(0)
}

pub fn sys_getsockopt(p: &Process, fd: u64, level: u64, name: u64, value: u64, len_ptr: u64) -> SysResult {
    const SO_TYPE: u64 = 3;
    const SO_ERROR: u64 = 4;
    const SO_SNDBUF: u64 = 7;
    const SO_RCVBUF: u64 = 8;
    const SO_PASSCRED: u64 = 16;
    const SO_PEERCRED: u64 = 17;
    const SO_ACCEPTCONN: u64 = 30;
    const SO_PROTOCOL: u64 = 38;
    const SO_DOMAIN: u64 = 39;
    let f = file(p, fd)?;
    if let Some(s) = f.as_object::<InetSocket>() {
        return inet::sys_getsockopt(p, s, level, name, value, len_ptr);
    }
    if let Some(s) = f.as_object::<crate::drivers::usb::bt::HciSocket>() {
        return crate::drivers::usb::bt::sys_getsockopt(p, s, level, name, value, len_ptr);
    }
    if let Some(s) = f.as_object::<L2capSocket>() {
        return bt_l2cap::sys_getsockopt(p, s, level, name, value, len_ptr);
    }
    let sock = socket_of(&f)?;
    if level != SOL_SOCKET {
        return Err(ENOPROTOOPT);
    }
    let mut out = [0u8; 12];
    let used = match name {
        SO_PEERCRED => {
            // struct ucred { pid, uid, gid }: the peer's current credentials (D-Bus' EXTERNAL
            // authentication compares the uid; a peer that already exited is reported as "nobody")
            let pid = sock.peer_pid()?;
            let (uid, gid) = crate::task::find_process(pid).map_or((65534, 65534), |q| {
                let c = q.cred.lock();
                (c.euid, c.egid)
            });
            out[..4].copy_from_slice(&pid.to_le_bytes());
            out[4..8].copy_from_slice(&uid.to_le_bytes());
            out[8..12].copy_from_slice(&gid.to_le_bytes());
            12
        }
        _ => {
            let v: u32 = match name {
                SO_TYPE => sock.kind,
                SO_ERROR | SO_PROTOCOL => 0,
                SO_SNDBUF | SO_RCVBUF => crate::fs::socket::BUFFER_SIZE as u32,
                SO_PASSCRED => sock.passcred() as u32,
                SO_ACCEPTCONN => sock.is_listening() as u32,
                SO_DOMAIN => AF_UNIX as u32,
                _ => return Err(ENOPROTOOPT),
            };
            out[..4].copy_from_slice(&v.to_le_bytes());
            4
        }
    };
    let mut raw = [0u8; 4];
    uread(p, len_ptr, &mut raw)?;
    let n = (u32::from_le_bytes(raw) as usize).min(used);
    uwrite(p, value, &out[..n])?;
    uwrite(p, len_ptr, &(n as u32).to_le_bytes()).map(|_| 0)
}

/// Common tail of every send call.
fn do_send(
    p: &Arc<Process>,
    f: &File,
    data: &[u8],
    fds: Vec<Arc<File>>,
    to: Option<Addr>,
    flags: u64,
) -> SysResult {
    let sock = socket_of(f)?;
    let cwd = p.cwd.lock().clone();
    let result = sock.send(data, fds, to.as_deref().map(|a| (a, cwd.as_str())), p.pid, nonblocking(f, flags));
    if result == Err(EPIPE) && flags & MSG_NOSIGNAL == 0 {
        signal::send(p, signal::SIGPIPE);
    }
    result.map(|n| n as u64)
}

pub fn sys_sendto(p: &Arc<Process>, fd: u64, buf: u64, len: u64, flags: u64, addr: u64, addr_len: u64) -> SysResult {
    let f = file(p, fd)?;
    if let Some(s) = f.as_object::<InetSocket>() {
        return inet::sys_sendto(p, &f, s, buf, len, flags, addr, addr_len);
    }
    if is_bt(&f) {
        let mut data = kernel_buffer((len as usize).min(MAX_IO))?;
        uread(p, buf, &mut data)?;
        return f.write(&data).map(|n| n as u64);
    }
    let to = if addr != 0 { Some(read_addr(p, addr, addr_len)?) } else { None };
    let mut data = kernel_buffer((len as usize).min(MAX_IO))?;
    uread(p, buf, &mut data)?;
    do_send(p, &f, &data, Vec::new(), to, flags)
}

pub fn sys_recvfrom(p: &Process, fd: u64, buf: u64, len: u64, flags: u64, addr: u64, len_ptr: u64) -> SysResult {
    let f = file(p, fd)?;
    if let Some(s) = f.as_object::<InetSocket>() {
        return inet::sys_recvfrom(p, &f, s, buf, len, flags, addr, len_ptr);
    }
    if is_bt(&f) {
        let mut data = kernel_buffer((len as usize).min(MAX_IO))?;
        let n = f.read(&mut data)?;
        uwrite(p, buf, &data[..n])?;
        if addr != 0 && len_ptr != 0 {
            let _ = uwrite(p, len_ptr, &0u32.to_le_bytes()); // connected sockets: no source address
        }
        return Ok(n as u64);
    }
    let sock = socket_of(&f)?;
    let mut data = kernel_buffer((len as usize).min(MAX_IO))?;
    let mut total = 0usize;
    let mut last;
    loop {
        last = sock.recv(&mut data[total..], flags & MSG_PEEK != 0, nonblocking(&f, flags) && total == 0)?;
        total += last.len;
        // MSG_WAITALL: keep reading a stream until the buffer is full or it ends.
        let more = flags & MSG_WAITALL != 0 && flags & MSG_PEEK == 0 && sock.kind == SOCK_STREAM;
        if !more || last.len == 0 || total == data.len() {
            break;
        }
    }
    uwrite(p, buf, &data[..total])?;
    write_addr(p, addr, len_ptr, &last.from)?;
    Ok(if flags & MSG_TRUNC != 0 && sock.kind != SOCK_STREAM { last.full_len } else { total } as u64)
}

struct MsgHdr {
    name: u64,
    name_len: u32,
    iov: u64,
    iov_len: u64,
    control: u64,
    control_len: u64,
}

fn read_msghdr(p: &Process, addr: u64) -> Result<MsgHdr, Errno> {
    let mut raw = [0u8; MSGHDR_SIZE];
    uread(p, addr, &mut raw)?;
    let q = |o: usize| u64::from_le_bytes(raw[o..o + 8].try_into().unwrap());
    let hdr = MsgHdr {
        name: q(0),
        name_len: u32::from_le_bytes(raw[8..12].try_into().unwrap()),
        iov: q(16),
        iov_len: q(24),
        control: q(32),
        control_len: q(40),
    };
    if hdr.iov_len > 1024 {
        return Err(EMSGSIZE);
    }
    Ok(hdr)
}

/// The (base, len) pairs of an iovec array.
fn read_iovecs(p: &Process, iov: u64, count: u64) -> Result<Vec<(u64, usize)>, Errno> {
    let mut out = Vec::new();
    for i in 0..count {
        let mut raw = [0u8; 16];
        uread(p, iov.checked_add(i * 16).ok_or(EFAULT)?, &mut raw)?;
        let base = u64::from_le_bytes(raw[..8].try_into().unwrap());
        let len = u64::from_le_bytes(raw[8..].try_into().unwrap());
        out.push((base, usize::try_from(len).map_err(|_| EINVAL)?));
    }
    Ok(out)
}

pub fn sys_sendmsg(p: &Arc<Process>, fd: u64, msg: u64, flags: u64) -> SysResult {
    let f = file(p, fd)?;
    if let Some(s) = f.as_object::<InetSocket>() {
        return inet::sys_sendmsg(p, &f, s, msg, flags);
    }
    if is_bt(&f) {
        let hdr = read_msghdr(p, msg)?;
        let iovecs = read_iovecs(p, hdr.iov, hdr.iov_len)?;
        let total: usize = iovecs.iter().try_fold(0usize, |acc, (_, len)| acc.checked_add(*len)).ok_or(EINVAL)?;
        let mut data = kernel_buffer(total.min(MAX_IO))?;
        let mut filled = 0;
        for (base, len) in iovecs {
            let n = len.min(data.len() - filled);
            uread(p, base, &mut data[filled..filled + n])?;
            filled += n;
        }
        return f.write(&data).map(|n| n as u64);
    }
    let hdr = read_msghdr(p, msg)?;
    let to = if hdr.name != 0 { Some(read_addr(p, hdr.name, hdr.name_len as u64)?) } else { None };

    // Gather the data.
    let iovecs = read_iovecs(p, hdr.iov, hdr.iov_len)?;
    let total: usize = iovecs.iter().try_fold(0usize, |acc, (_, len)| acc.checked_add(*len)).ok_or(EINVAL)?;
    let mut data = kernel_buffer(total.min(MAX_IO))?;
    let mut filled = 0;
    for (base, len) in iovecs {
        let n = len.min(data.len() - filled);
        uread(p, base, &mut data[filled..filled + n])?;
        filled += n;
    }

    // Parse ancillary data: only SCM_RIGHTS carries anything we act on.
    let mut fds: Vec<Arc<File>> = Vec::new();
    if hdr.control != 0 && hdr.control_len >= 16 {
        if hdr.control_len as usize > MAX_CONTROL {
            return Err(ENOBUFS);
        }
        let mut control = kernel_buffer(hdr.control_len as usize)?;
        uread(p, hdr.control, &mut control)?;
        let mut off = 0usize;
        while off + 16 <= control.len() {
            let len = u64::from_le_bytes(control[off..off + 8].try_into().unwrap()) as usize;
            let level = u32::from_le_bytes(control[off + 8..off + 12].try_into().unwrap());
            let kind = u32::from_le_bytes(control[off + 12..off + 16].try_into().unwrap());
            if len < 16 || off.checked_add(len).is_none_or(|end| end > control.len()) {
                return Err(EINVAL);
            }
            if level as u64 == SOL_SOCKET && kind == SCM_RIGHTS {
                let payload = &control[off + 16..off + len];
                if payload.len() % 4 != 0 || fds.len() + payload.len() / 4 > SCM_MAX_FD {
                    return Err(EINVAL);
                }
                let table = p.files.lock();
                for raw in payload.chunks_exact(4) {
                    fds.push(table.get(i32::from_le_bytes(raw.try_into().unwrap()) as u64)?);
                }
            } else if !(level as u64 == SOL_SOCKET && kind == SCM_CREDENTIALS) {
                return Err(EINVAL);
            }
            off += (len + 7) & !7;
        }
    }
    do_send(p, &f, &data, fds, to, flags)
}

pub fn sys_recvmsg(p: &Process, fd: u64, msg: u64, flags: u64) -> SysResult {
    let f = file(p, fd)?;
    if let Some(s) = f.as_object::<InetSocket>() {
        return inet::sys_recvmsg(p, &f, s, msg, flags);
    }
    if is_bt(&f) {
        let hdr = read_msghdr(p, msg)?;
        let iovecs = read_iovecs(p, hdr.iov, hdr.iov_len)?;
        let capacity: usize = iovecs.iter().try_fold(0usize, |acc, (_, len)| acc.checked_add(*len)).ok_or(EINVAL)?;
        let mut data = kernel_buffer(capacity.min(MAX_IO))?;
        let n = f.read(&mut data)?;
        let mut copied = 0;
        for (base, len) in iovecs {
            let k = len.min(n - copied);
            if k == 0 {
                break;
            }
            uwrite(p, base, &data[copied..copied + k])?;
            copied += k;
        }
        // msg_namelen, msg_controllen and msg_flags: nothing to report for a connected packet socket
        uwrite(p, msg + 8, &0u32.to_le_bytes())?;
        uwrite(p, msg + 40, &0u64.to_le_bytes())?;
        uwrite(p, msg + 48, &0u32.to_le_bytes())?;
        return Ok(n as u64);
    }
    let sock = socket_of(&f)?;
    let hdr = read_msghdr(p, msg)?;
    let iovecs = read_iovecs(p, hdr.iov, hdr.iov_len)?;
    let capacity: usize = iovecs.iter().try_fold(0usize, |acc, (_, len)| acc.checked_add(*len)).ok_or(EINVAL)?;
    let mut data = kernel_buffer(capacity.min(MAX_IO))?;
    let got = sock.recv(&mut data, flags & MSG_PEEK != 0, nonblocking(&f, flags))?;

    // Scatter the data.
    let mut copied = 0;
    for (base, len) in iovecs {
        let n = len.min(got.len - copied);
        if n == 0 {
            break;
        }
        uwrite(p, base, &data[copied..copied + n])?;
        copied += n;
    }

    // Build ancillary data in the caller's control buffer.
    let mut out_flags = 0u32;
    if sock.kind != SOCK_STREAM && got.full_len > got.len {
        out_flags |= MSG_TRUNC as u32;
    }
    let space = (hdr.control_len as usize).min(MAX_CONTROL);
    let mut control: Vec<u8> = Vec::new();
    let push_cmsg = |control: &mut Vec<u8>, kind: u32, payload: &[u8]| {
        let len = 16 + payload.len();
        control.extend_from_slice(&(len as u64).to_le_bytes());
        control.extend_from_slice(&(SOL_SOCKET as u32).to_le_bytes());
        control.extend_from_slice(&kind.to_le_bytes());
        control.extend_from_slice(payload);
        control.resize((control.len() + 7) & !7, 0);
    };
    if sock.passcred() && got.len > 0 {
        if space >= 16 + 12 {
            let mut cred = [0u8; 12];
            cred[..4].copy_from_slice(&got.sender_pid.to_le_bytes());
            let (uid, gid) = crate::task::find_process(got.sender_pid).map_or((65534, 65534), |q| {
                let c = q.cred.lock();
                (c.euid, c.egid)
            });
            cred[4..8].copy_from_slice(&uid.to_le_bytes());
            cred[8..12].copy_from_slice(&gid.to_le_bytes());
            push_cmsg(&mut control, SCM_CREDENTIALS, &cred);
        } else {
            out_flags |= MSG_CTRUNC;
        }
    }
    if !got.fds.is_empty() {
        // As many descriptors as fit; the rest are closed and MSG_CTRUNC is reported.
        let room = space.saturating_sub(control.len());
        let fit = (room.saturating_sub(16) / 4).min(got.fds.len());
        if fit < got.fds.len() {
            out_flags |= MSG_CTRUNC;
        }
        if fit > 0 {
            let cloexec = flags & MSG_CMSG_CLOEXEC != 0;
            let mut payload = Vec::with_capacity(fit * 4);
            let mut table = p.files.lock();
            for passed in got.fds.iter().take(fit) {
                match table.install(passed.clone(), cloexec, 0) {
                    Ok(new_fd) => payload.extend_from_slice(&(new_fd as u32).to_le_bytes()),
                    Err(_) => {
                        out_flags |= MSG_CTRUNC;
                        break;
                    }
                }
            }
            drop(table);
            if !payload.is_empty() {
                push_cmsg(&mut control, SCM_RIGHTS, &payload);
            }
        }
    }
    drop(got.fds);
    let control_len = control.len().min(space);
    if control_len > 0 {
        uwrite(p, hdr.control, &control[..control_len])?;
    }

    // Report name, control length and flags back through the msghdr.
    if hdr.name != 0 {
        let mut name = Vec::new();
        name.extend_from_slice(&(AF_UNIX as u16).to_le_bytes());
        name.extend_from_slice(&got.from);
        let n = name.len().min(hdr.name_len as usize);
        uwrite(p, hdr.name, &name[..n])?;
        let reported = if got.from.is_empty() { 0 } else { name.len() as u32 };
        uwrite(p, msg + 8, &reported.to_le_bytes())?;
    }
    uwrite(p, msg + 40, &(control_len as u64).to_le_bytes())?;
    uwrite(p, msg + 48, &out_flags.to_le_bytes())?;
    Ok(if flags & MSG_TRUNC != 0 && sock.kind != SOCK_STREAM { got.full_len } else { copied } as u64)
}

/// `struct mmsghdr`: a `msghdr` (56 bytes) followed by the `u32 msg_len` the call fills in; 64 bytes with padding.
const MMSGHDR_SIZE: u64 = 64;
const MSG_DONTWAIT_: u64 = 0x40;
const MSG_WAITFORONE: u64 = 0x10000;

/// sendmmsg(2): `sendmsg` for up to `vlen` messages; returns how many were sent.  An error is returned only if the first one fails
/// (glibc's resolver sends the A and AAAA queries with one sendmmsg call).
pub fn sys_sendmmsg(p: &Arc<Process>, fd: u64, msgvec: u64, vlen: u64, flags: u64) -> SysResult {
    let vlen = vlen.min(1024);
    let mut done = 0u64;
    while done < vlen {
        let at = msgvec.checked_add(done * MMSGHDR_SIZE).ok_or(EFAULT)?;
        match sys_sendmsg(p, fd, at, flags & !MSG_WAITFORONE) {
            Ok(n) => uwrite(p, at + 56, &(n as u32).to_le_bytes())?,
            Err(e) => return if done == 0 { Err(e) } else { Ok(done) },
        }
        done += 1;
    }
    Ok(done)
}

/// recvmmsg(2): `recvmsg` for up to `vlen` messages.  The first call may block; with MSG_WAITFORONE the rest never do, and an error
/// after at least one message just ends the loop.  The timeout argument is accepted but not enforced.
pub fn sys_recvmmsg(p: &Process, fd: u64, msgvec: u64, vlen: u64, flags: u64, _timeout: u64) -> SysResult {
    let vlen = vlen.min(1024);
    let mut done = 0u64;
    while done < vlen {
        let at = msgvec.checked_add(done * MMSGHDR_SIZE).ok_or(EFAULT)?;
        let mut fl = flags & !MSG_WAITFORONE;
        if done > 0 && flags & MSG_WAITFORONE != 0 {
            fl |= MSG_DONTWAIT_;
        }
        match sys_recvmsg(p, fd, at, fl) {
            Ok(n) => uwrite(p, at + 56, &(n as u32).to_le_bytes())?,
            Err(e) => return if done == 0 { Err(e) } else { Ok(done) },
        }
        done += 1;
    }
    Ok(done)
}
