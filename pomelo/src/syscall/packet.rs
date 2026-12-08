// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Socket system calls for AF_PACKET (see `net::packet`).

use super::*;
use crate::net::ifaces;
use crate::net::packet::{self, Frame, PacketSock};

const AF_PACKET: u64 = 17;
const SOCK_NONBLOCK: u64 = 0o4000;
const SOCK_CLOEXEC: u64 = 0o2000000;
const MSG_PEEK: u64 = 0x2;
const MSG_TRUNC: u64 = 0x20;
const MSG_DONTWAIT: u64 = 0x40;
const SOL_SOCKET: u64 = 1;
const SO_BINDTODEVICE: u64 = 25;
const SLL_LEN: usize = 20;

fn sockaddr_ll(protocol: u16, ifindex: u32, mac: [u8; 6], pkttype: u8) -> [u8; SLL_LEN] {
    let mut sa = [0u8; SLL_LEN];
    sa[0..2].copy_from_slice(&(AF_PACKET as u16).to_le_bytes());
    sa[2..4].copy_from_slice(&protocol.to_be_bytes());
    sa[4..8].copy_from_slice(&ifindex.to_le_bytes());
    sa[8..10].copy_from_slice(&1u16.to_le_bytes()); // ARPHRD_ETHER
    sa[10] = pkttype;
    sa[11] = 6;
    sa[12..18].copy_from_slice(&mac);
    sa
}

fn iov_gather(p: &Process, iov: u64, count: u64, max: usize) -> Result<Vec<u8>, Errno> {
    if count > 64 {
        return Err(EMSGSIZE);
    }
    let mut data = Vec::new();
    for i in 0..count {
        let mut raw = [0u8; 16];
        uread(p, iov + i * 16, &mut raw)?;
        let (base, len) = (u64::from_le_bytes(raw[..8].try_into().unwrap()), u64::from_le_bytes(raw[8..].try_into().unwrap()) as usize);
        if data.len() + len > max {
            return Err(EMSGSIZE);
        }
        let at = data.len();
        data.resize(at + len, 0);
        uread(p, base, &mut data[at..])?;
    }
    Ok(data)
}

/// Build and send what a socket writes: `dst` = (ifindex, protocol, dest MAC) from the sockaddr_ll.
fn send(s: &PacketSock, data: &[u8], dst: Option<(u32, u16, [u8; 6])>) -> Result<(), Errno> {
    let (bound_if, bound_proto) = {
        let st = s.st.lock();
        (st.ifindex, st.protocol)
    };
    let ifindex = match dst {
        Some((i, ..)) if i != 0 => i,
        _ => bound_if,
    };
    if ifindex == 0 {
        return Err(ENODEV);
    }
    if s.ty == 3 {
        return packet::transmit(ifindex, data);
    }
    let (_, proto, mac) = dst.ok_or(EDESTADDRREQ)?;
    let proto = if proto != 0 { proto } else { bound_proto };
    let me = ifaces::find_index(ifindex).ok_or(ENODEV)?.mac;
    let mut f = Vec::with_capacity(14 + data.len());
    f.extend_from_slice(&mac);
    f.extend_from_slice(&me);
    f.extend_from_slice(&proto.to_be_bytes());
    f.extend_from_slice(data);
    packet::transmit(ifindex, &f)
}

fn read_sll(p: &Process, addr: u64, len: u64) -> Result<Option<(u32, u16, [u8; 6])>, Errno> {
    if addr == 0 {
        return Ok(None);
    }
    if len < 12 {
        return Err(EINVAL);
    }
    let mut sa = [0u8; SLL_LEN];
    uread(p, addr, &mut sa[..(len as usize).min(SLL_LEN)])?;
    if u16::from_le_bytes([sa[0], sa[1]]) != AF_PACKET as u16 {
        return Err(EINVAL);
    }
    let mut mac = [0u8; 6];
    mac.copy_from_slice(&sa[12..18]);
    Ok(Some((u32::from_le_bytes(sa[4..8].try_into().unwrap()), u16::from_be_bytes([sa[2], sa[3]]), mac))).map(|r| r.map(|(i, pr, m)| (i, pr, m)))
}

fn frame_addr(s: &PacketSock, f: &Frame) -> [u8; SLL_LEN] {
    let ethertype = u16::from_be_bytes([f.data[12], f.data[13]]);
    let mut mac = [0u8; 6];
    mac.copy_from_slice(&f.data[6..12]);
    let _ = s;
    sockaddr_ll(ethertype, f.ifindex, mac, f.pkttype)
}

/// `Some(result)` if the call concerns an AF_PACKET socket (or creates one).
pub fn intercept(p: &Arc<Process>, tf: &TrapFrame) -> Option<SysResult> {
    let (a0, a1, a2, a3, a4, a5) = (tf.rdi, tf.rsi, tf.rdx, tf.r10, tf.r8, tf.r9);
    if tf.rax == 41 {
        if a0 != AF_PACKET {
            return None;
        }
        return Some((|| {
            let ty = (a1 & 0xf) as u32;
            if ty != 2 && ty != 3 {
                return Err(ESOCKTNOSUPPORT);
            }
            if task::fs_cred().is_some_and(|c| c.euid != 0) {
                return Err(EPERM); // CAP_NET_RAW
            }
            let s = packet::create(ty, (a2 as u16).swap_bytes())?;
            p.files.lock().install(File::object(s, if a1 & SOCK_NONBLOCK != 0 { O_NONBLOCK } else { 0 }), a1 & SOCK_CLOEXEC != 0, 0)
        })());
    }
    if !matches!(tf.rax, 44..=49 | 51 | 54 | 55) {
        return None;
    }
    let f = file(p, a0).ok()?;
    let s = f.as_object::<PacketSock>()?;
    let nonblock = f.flags() & O_NONBLOCK != 0;
    Some((|| -> SysResult {
        match tf.rax {
            // bind(fd, sockaddr_ll, len)
            49 => {
                let sa = read_sll(p, a1, a2)?.ok_or(EINVAL)?;
                if sa.0 != 0 && ifaces::find_index(sa.0).is_none() {
                    return Err(ENODEV);
                }
                let mut st = s.st.lock();
                st.ifindex = sa.0;
                if sa.1 != 0 {
                    st.protocol = sa.1;
                }
                Ok(0)
            }
            48 => Ok(0),
            // getsockname
            51 => {
                let (proto, ifx) = {
                    let st = s.st.lock();
                    (st.protocol, st.ifindex)
                };
                let mac = ifaces::find_index(ifx).map(|i| i.mac).unwrap_or([0; 6]);
                let want = (uread_u64(p, a2)? & 0xffff_ffff).min(SLL_LEN as u64) as usize;
                uwrite(p, a1, &sockaddr_ll(proto, ifx, mac, 0)[..want])?;
                uwrite(p, a2, &(SLL_LEN as u32).to_le_bytes())?;
                Ok(0)
            }
            54 => {
                let mut raw = [0u8; 16];
                let n = (a4 as usize).min(16);
                if n > 0 {
                    uread(p, a3, &mut raw[..n])?;
                }
                match (a1, a2) {
                    (SOL_SOCKET, 8 | 33) => s.st.lock().rcvbuf = (u32::from_le_bytes(raw[..4].try_into().unwrap()) as usize).saturating_mul(2).clamp(4096, 8 << 20),
                    (SOL_SOCKET, SO_BINDTODEVICE) => {
                        let end = raw.iter().position(|&b| b == 0).unwrap_or(16);
                        if end == 0 {
                            s.st.lock().ifindex = 0;
                        } else {
                            let name = core::str::from_utf8(&raw[..end]).map_err(|_| ENODEV)?;
                            s.st.lock().ifindex = ifaces::find_name(name).ok_or(ENODEV)?.index;
                        }
                    }
                    _ => {} // BPF filters, memberships, PACKET_AUXDATA...: accepted without effect
                }
                Ok(0)
            }
            55 => {
                let v: u32 = match (a1, a2) {
                    (SOL_SOCKET, 3) => s.ty,
                    (SOL_SOCKET, 8) => (s.st.lock().rcvbuf / 2) as u32,
                    _ => 0,
                };
                uwrite(p, a3, &v.to_le_bytes())?;
                uwrite(p, a4, &4u32.to_le_bytes())?;
                Ok(0)
            }
            // sendto(fd, buf, len, flags, addr, addrlen)
            44 => {
                let len = a2 as usize;
                if len > crate::drivers::net::MAX_FRAME + 4 {
                    return Err(EMSGSIZE);
                }
                let dst = read_sll(p, a4, a5)?;
                let mut data = kernel_buffer(len)?;
                uread(p, a1, &mut data)?;
                send(s, &data, dst).map(|_| len as u64)
            }
            // sendmsg(fd, msghdr, flags)
            46 => {
                let mut raw = [0u8; 56];
                uread(p, a1, &mut raw)?;
                let name = u64::from_le_bytes(raw[0..8].try_into().unwrap());
                let name_len = u32::from_le_bytes(raw[8..12].try_into().unwrap());
                let dst = read_sll(p, name, name_len as u64)?;
                let data = iov_gather(p, u64::from_le_bytes(raw[16..24].try_into().unwrap()), u64::from_le_bytes(raw[24..32].try_into().unwrap()), crate::drivers::net::MAX_FRAME + 4)?;
                let n = data.len();
                send(s, &data, dst).map(|_| n as u64)
            }
            // recvfrom(fd, buf, len, flags, addr, addrlen)
            45 => {
                let fr = s.recv(nonblock || a3 & MSG_DONTWAIT != 0, a3 & MSG_PEEK != 0)?;
                let d = s.payload(&fr);
                let n = (a2 as usize).min(d.len());
                uwrite(p, a1, &d[..n])?;
                if a4 != 0 && a5 != 0 {
                    let want = (uread_u64(p, a5)? & 0xffff_ffff).min(SLL_LEN as u64) as usize;
                    uwrite(p, a4, &frame_addr(s, &fr)[..want])?;
                    uwrite(p, a5, &(SLL_LEN as u32).to_le_bytes())?;
                }
                Ok(if a3 & MSG_TRUNC != 0 { d.len() } else { n } as u64)
            }
            // recvmsg(fd, msghdr, flags)
            47 => {
                let mut raw = [0u8; 56];
                uread(p, a1, &mut raw)?;
                let name = u64::from_le_bytes(raw[0..8].try_into().unwrap());
                let name_len = u32::from_le_bytes(raw[8..12].try_into().unwrap());
                let iov = u64::from_le_bytes(raw[16..24].try_into().unwrap());
                let cnt = u64::from_le_bytes(raw[24..32].try_into().unwrap());
                if cnt > 64 {
                    return Err(EMSGSIZE);
                }
                let fr = s.recv(nonblock || a2 & MSG_DONTWAIT != 0, a2 & MSG_PEEK != 0)?;
                let d = s.payload(&fr);
                let mut copied = 0;
                for i in 0..cnt {
                    let mut e = [0u8; 16];
                    uread(p, iov + i * 16, &mut e)?;
                    let (base, len) = (u64::from_le_bytes(e[..8].try_into().unwrap()), u64::from_le_bytes(e[8..].try_into().unwrap()) as usize);
                    let n = len.min(d.len() - copied);
                    if n == 0 {
                        break;
                    }
                    uwrite(p, base, &d[copied..copied + n])?;
                    copied += n;
                }
                if name != 0 {
                    uwrite(p, name, &frame_addr(s, &fr)[..(name_len as usize).min(SLL_LEN)])?;
                    uwrite(p, a1 + 8, &(SLL_LEN as u32).to_le_bytes())?;
                }
                uwrite(p, a1 + 40, &0u64.to_le_bytes())?;
                uwrite(p, a1 + 48, &(if copied < d.len() { MSG_TRUNC as u32 } else { 0 }).to_le_bytes())?;
                Ok(if a2 & MSG_TRUNC != 0 { d.len() } else { copied } as u64)
            }
            _ => Err(ENOSYS),
        }
    })())
}
