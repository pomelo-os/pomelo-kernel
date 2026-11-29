// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Generic netlink (NETLINK_GENERIC): the family registry, the built-in `nlctrl` family and the
//! relay to user-space "family hosts".
//!
//! The kernel does not implement nl80211 (or any other family but `nlctrl`).  A driver-host process
//! registers a family through `/dev/netproxy` (see `drivers::netproxy`); requests that user space
//! sends to that family are queued for the host as records, and the host answers with replies,
//! multicasts and unicasts that this module delivers to the netlink sockets.
//!
//! Safety properties (the host is untrusted and may hang or die):
//! * every request is tracked until the host marks it FINAL; after `REQ_TIMEOUT_TICKS` without any
//!   answer the requester gets `NLMSG_ERROR(-ETIMEDOUT)`;
//! * when the host closes the device, its families disappear (a DELFAMILY notification goes out)
//!   and every request still open is answered with `-ENODEV`;
//! * a multi-part (dump) reply is demand driven like in Linux: the host sends one chunk, the kernel
//!   asks for the next one (CONTINUE) only when the requester's receive queue is empty, so a slow
//!   reader never overflows its buffer and the host keeps the dump state, bounded by its own limits;
//! * a requester that vanishes in the middle of a dump gets an ABORT record sent to the host.

use crate::sync::Spinlock;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

pub const GENL_ID_CTRL: u16 = 0x10;
const GENL_START_ID: u16 = 0x11;
const CTRL_GROUP_NOTIFY: u32 = 1;
/// Highest multicast group id (the socket keeps its memberships in a 64-bit mask).
pub const MAX_GROUP: u32 = 64;
pub const MAX_FAMILIES: usize = 32;
pub const MAX_GROUPS_PER_FAMILY: usize = 16;
/// A request the host has not answered at all within this many ticks fails with ETIMEDOUT.
pub const REQ_TIMEOUT_TICKS: u64 = 10 * crate::arch::pic::HZ;
/// Open requests across all hosts.
const MAX_PENDING: usize = 1024;

const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLM_F_REQUEST: u16 = 1;
const NLM_F_MULTI: u16 = 2;
const NLM_F_ACK: u16 = 4;
const NLM_F_DUMP: u16 = 0x300;

const CTRL_CMD_NEWFAMILY: u8 = 1;
const CTRL_CMD_DELFAMILY: u8 = 2;
const CTRL_CMD_GETFAMILY: u8 = 3;
const CTRL_ATTR_FAMILY_ID: u16 = 1;
const CTRL_ATTR_FAMILY_NAME: u16 = 2;
const CTRL_ATTR_VERSION: u16 = 3;
const CTRL_ATTR_HDRSIZE: u16 = 4;
const CTRL_ATTR_MAXATTR: u16 = 5;
const CTRL_ATTR_MCAST_GROUPS: u16 = 7;
const CTRL_ATTR_MCAST_GRP_NAME: u16 = 1;
const CTRL_ATTR_MCAST_GRP_ID: u16 = 2;

/// Record kinds the kernel hands to a family host (see `netproxy_abi.h`).
pub const REC_REQUEST: u32 = 1;
pub const REC_CONTINUE: u32 = 2;
pub const REC_ABORT: u32 = 3;

/// What the registry needs from the process that owns a family.
pub trait Relay: Send + Sync {
    /// Queue a record for the host; false if its queue is full or it is gone.
    fn push(&self, rec: Vec<u8>) -> bool;
    fn owner_id(&self) -> u32;
}

struct Family {
    id: u16,
    name: String,
    version: u32,
    hdrsize: u32,
    maxattr: u32,
    groups: Vec<(String, u32)>,
    /// `None` for the built-in nlctrl.
    owner: Option<Arc<dyn Relay>>,
}

struct Pending {
    req_id: u32,
    owner: Arc<dyn Relay>,
    portid: u32,
    seq: u32,
    /// Copy of the request header, for the error message.
    hdr: [u8; 16],
    deadline: u64,
    /// The host answered with a non-final chunk and waits to be asked for the next one.
    parked: bool,
}

struct Genl {
    families: Vec<Family>,
    next_family: u16,
    next_group: u32,
    pending: Vec<Pending>,
}

static GENL: Spinlock<Genl> = Spinlock::new(Genl { families: Vec::new(), next_family: GENL_START_ID, next_group: CTRL_GROUP_NOTIFY + 1, pending: Vec::new() });
static NEXT_REQ: AtomicU32 = AtomicU32::new(1);

// --- message building -------------------------------------------------------------------------

fn put_attr(b: &mut Vec<u8>, typ: u16, data: &[u8]) {
    b.extend_from_slice(&((4 + data.len()) as u16).to_le_bytes());
    b.extend_from_slice(&typ.to_le_bytes());
    b.extend_from_slice(data);
    while b.len() % 4 != 0 {
        b.push(0);
    }
}

fn nl_header(b: &mut [u8], typ: u16, flags: u16, seq: u32, portid: u32) {
    let len = b.len() as u32;
    b[0..4].copy_from_slice(&len.to_le_bytes());
    b[4..6].copy_from_slice(&typ.to_le_bytes());
    b[6..8].copy_from_slice(&flags.to_le_bytes());
    b[8..12].copy_from_slice(&seq.to_le_bytes());
    b[12..16].copy_from_slice(&portid.to_le_bytes());
}

fn cstr(s: &str) -> Vec<u8> {
    let mut v = s.as_bytes().to_vec();
    v.push(0);
    v
}

fn family_msg(f: &Family, cmd: u8, flags: u16, seq: u32, portid: u32) -> Vec<u8> {
    let mut b = alloc::vec![0u8; 16];
    b.extend_from_slice(&[cmd, 2, 0, 0]); // genlmsghdr: nlctrl is version 2
    put_attr(&mut b, CTRL_ATTR_FAMILY_NAME, &cstr(&f.name));
    put_attr(&mut b, CTRL_ATTR_FAMILY_ID, &f.id.to_le_bytes());
    put_attr(&mut b, CTRL_ATTR_VERSION, &f.version.to_le_bytes());
    put_attr(&mut b, CTRL_ATTR_HDRSIZE, &f.hdrsize.to_le_bytes());
    put_attr(&mut b, CTRL_ATTR_MAXATTR, &f.maxattr.to_le_bytes());
    if !f.groups.is_empty() {
        let mut all = Vec::new();
        for (i, (name, id)) in f.groups.iter().enumerate() {
            let mut one = Vec::new();
            put_attr(&mut one, CTRL_ATTR_MCAST_GRP_NAME, &cstr(name));
            put_attr(&mut one, CTRL_ATTR_MCAST_GRP_ID, &id.to_le_bytes());
            put_attr(&mut all, (i + 1) as u16, &one);
        }
        put_attr(&mut b, CTRL_ATTR_MCAST_GROUPS | 0x8000, &all); // NLA_F_NESTED
    }
    nl_header(&mut b, GENL_ID_CTRL, flags, seq, portid);
    b
}

fn error_msg(hdr: &[u8], err: i32, seq: u32, portid: u32) -> Vec<u8> {
    let mut b = alloc::vec![0u8; 16];
    b.extend_from_slice(&(-err).to_le_bytes());
    b.extend_from_slice(&hdr[..hdr.len().min(16)]);
    nl_header(&mut b, NLMSG_ERROR, 0, seq, portid);
    b
}

fn done_msg(seq: u32, portid: u32) -> Vec<u8> {
    let mut b = alloc::vec![0u8; 16];
    b.extend_from_slice(&0i32.to_le_bytes());
    nl_header(&mut b, NLMSG_DONE, NLM_F_MULTI, seq, portid);
    b
}

fn rd32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}

fn attrs(mut body: &[u8]) -> Vec<(u16, &[u8])> {
    let mut v = Vec::new();
    while body.len() >= 4 && v.len() < 32 {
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

// --- registry ---------------------------------------------------------------------------------

/// Register a family for `owner`.  Returns the family id and the ids of its multicast groups.
pub fn register(owner: Arc<dyn Relay>, name: &str, version: u32, hdrsize: u32, maxattr: u32, groups: &[String]) -> Result<(u16, Vec<u32>), crate::errno::Errno> {
    use crate::errno::*;
    if name.is_empty() || name.len() > 23 || groups.len() > MAX_GROUPS_PER_FAMILY || hdrsize > 256 || maxattr > 1024 {
        return Err(EINVAL);
    }
    let mut g = GENL.lock();
    if g.families.iter().any(|f| f.name == name) {
        return Err(EEXIST);
    }
    if g.families.len() >= MAX_FAMILIES || g.next_group + groups.len() as u32 > MAX_GROUP + 1 || g.next_family >= 0x3ff {
        return Err(ENOSPC);
    }
    let id = g.next_family;
    g.next_family += 1;
    let mut gl = Vec::new();
    for n in groups {
        let gid = g.next_group;
        g.next_group += 1;
        gl.push((n.clone(), gid));
    }
    let ids = gl.iter().map(|x| x.1).collect();
    let f = Family { id, name: String::from(name), version, hdrsize, maxattr, groups: gl, owner: Some(owner) };
    let note = family_msg(&f, CTRL_CMD_NEWFAMILY, 0, 0, 0);
    g.families.push(f);
    drop(g);
    crate::syscall::netlink::deliver_group(CTRL_GROUP_NOTIFY, &note, 0);
    println!("genl: family {} registered, id {}", name, id);
    Ok((id, ids))
}

/// The host of `owner_id` is gone (or unregisters everything): drop its families, fail its requests.
pub fn unregister_owner(owner_id: u32) {
    let (gone, failed) = {
        let mut g = GENL.lock();
        let mut gone = Vec::new();
        let mut i = 0;
        while i < g.families.len() {
            if g.families[i].owner.as_ref().is_some_and(|o| o.owner_id() == owner_id) {
                gone.push(g.families.remove(i));
            } else {
                i += 1;
            }
        }
        let mut failed = Vec::new();
        let mut i = 0;
        while i < g.pending.len() {
            if g.pending[i].owner.owner_id() == owner_id {
                failed.push(g.pending.remove(i));
            } else {
                i += 1;
            }
        }
        (gone, failed)
    };
    for p in failed {
        crate::syscall::netlink::deliver_unicast(p.portid, &error_msg(&p.hdr, 19, p.seq, p.portid));
    }
    for f in gone {
        println!("genl: family {} unregistered", f.name);
        crate::syscall::netlink::deliver_group(CTRL_GROUP_NOTIFY, &family_msg(&f, CTRL_CMD_DELFAMILY, 0, 0, 0), 0);
        crate::syscall::netlink::drop_group(&f.groups.iter().map(|x| x.1).collect::<Vec<_>>());
    }
}

/// Does multicast group `id` exist (a socket may join it)?
pub fn group_exists(id: u32) -> bool {
    id == CTRL_GROUP_NOTIFY || GENL.lock().families.iter().any(|f| f.groups.iter().any(|g| g.1 == id))
}

/// Deliver one NETLINK_GENERIC message the user sent.  `cred` = (pid, uid, gid) of the sender.
/// Replies (and errors) are queued on the sender's socket by this call.
pub fn handle(portid: u32, cred: (u32, u32, u32), data: &[u8]) {
    let mut off = 0;
    while off + 16 <= data.len() {
        let len = rd32(data, off) as usize;
        if len < 16 || off + len > data.len() {
            break;
        }
        let req = &data[off..off + len];
        off += (len + 3) & !3;
        let typ = u16::from_le_bytes([req[4], req[5]]);
        let flags = u16::from_le_bytes([req[6], req[7]]);
        let seq = rd32(req, 8);
        if typ < 0x10 || flags & NLM_F_REQUEST == 0 {
            continue; // control messages and replies from the peer are not for us (as in Linux)
        }
        if typ == GENL_ID_CTRL {
            ctrl(portid, req, typ, flags, seq);
            continue;
        }
        // A family host's request.
        let (owner, fam) = {
            let g = GENL.lock();
            match g.families.iter().find(|f| f.id == typ) {
                Some(f) => (f.owner.clone(), f.id),
                None => (None, 0),
            }
        };
        let Some(owner) = owner else {
            crate::syscall::netlink::deliver_unicast(portid, &error_msg(&req[..16], 2, seq, portid)); // ENOENT
            continue;
        };
        if req.len() < 20 {
            crate::syscall::netlink::deliver_unicast(portid, &error_msg(&req[..16], 22, seq, portid));
            continue;
        }
        let req_id = NEXT_REQ.fetch_add(1, Ordering::Relaxed);
        let mut rec = Vec::with_capacity(32 + req.len());
        for w in [REC_REQUEST, req_id, fam as u32, portid, cred.1, cred.2, cred.0, req.len() as u32] {
            rec.extend_from_slice(&w.to_le_bytes());
        }
        rec.extend_from_slice(req);
        let mut hdr = [0u8; 16];
        hdr.copy_from_slice(&req[..16]);
        {
            let mut g = GENL.lock();
            if g.pending.len() >= MAX_PENDING {
                drop(g);
                crate::syscall::netlink::deliver_unicast(portid, &error_msg(&hdr, 16, seq, portid)); // EBUSY
                continue;
            }
            g.pending.push(Pending { req_id, owner: owner.clone(), portid, seq, hdr, deadline: crate::arch::pic::ticks() + REQ_TIMEOUT_TICKS, parked: false });
        }
        if !owner.push(rec) {
            let mut g = GENL.lock();
            g.pending.retain(|p| p.req_id != req_id);
            drop(g);
            crate::syscall::netlink::deliver_unicast(portid, &error_msg(&hdr, 16, seq, portid));
        }
    }
}

fn ctrl(portid: u32, req: &[u8], _typ: u16, flags: u16, seq: u32) {
    use crate::syscall::netlink::deliver_unicast;
    let cmd = if req.len() >= 17 { req[16] } else { 0 };
    let mut out: Vec<Vec<u8>> = Vec::new();
    let mut err: Option<i32> = None;
    match cmd {
        CTRL_CMD_GETFAMILY => {
            let g = GENL.lock();
            let mut all: Vec<Family> = Vec::new();
            let _ = &mut all;
            let ctrl_f = Family { id: GENL_ID_CTRL, name: String::from("nlctrl"), version: 2, hdrsize: 0, maxattr: 10, groups: alloc::vec![(String::from("notify"), CTRL_GROUP_NOTIFY)], owner: None };
            if flags & NLM_F_DUMP == NLM_F_DUMP {
                out.push(family_msg(&ctrl_f, CTRL_CMD_NEWFAMILY, NLM_F_MULTI, seq, portid));
                for f in &g.families {
                    out.push(family_msg(f, CTRL_CMD_NEWFAMILY, NLM_F_MULTI, seq, portid));
                }
                out.push(done_msg(seq, portid));
            } else {
                let a = if req.len() > 20 { attrs(&req[20..]) } else { Vec::new() };
                let by_id = a.iter().find(|(t, v)| *t == CTRL_ATTR_FAMILY_ID && v.len() == 2).map(|(_, v)| u16::from_le_bytes([v[0], v[1]]));
                let by_name = a.iter().find(|(t, _)| *t == CTRL_ATTR_FAMILY_NAME).map(|(_, v)| core::str::from_utf8(v).unwrap_or("").trim_end_matches('\0'));
                let found = if let Some(id) = by_id {
                    if id == GENL_ID_CTRL { Some(&ctrl_f) } else { g.families.iter().find(|f| f.id == id) }
                } else if let Some(n) = by_name {
                    if n == "nlctrl" { Some(&ctrl_f) } else { g.families.iter().find(|f| f.name == n) }
                } else {
                    err = Some(22);
                    None
                };
                match found {
                    Some(f) => out.push(family_msg(f, CTRL_CMD_NEWFAMILY, 0, seq, portid)),
                    None if err.is_none() => err = Some(2), // ENOENT, what libnl's resolver expects
                    None => {}
                }
            }
        }
        _ => err = Some(95), // EOPNOTSUPP (GETPOLICY and friends are not offered)
    }
    if let Some(e) = err {
        out.push(error_msg(&req[..16], e, seq, portid));
    } else if flags & NLM_F_ACK != 0 && flags & NLM_F_DUMP != NLM_F_DUMP {
        out.push(error_msg(&req[..16], 0, seq, portid));
    }
    for m in out {
        deliver_unicast(portid, &m);
    }
}

// --- answers from the host --------------------------------------------------------------------

/// A reply for request `req_id`; `fin` ends the request, otherwise it is parked until the
/// requester has read the chunk.  Returns false if the request is unknown (already timed out).
pub fn reply(owner_id: u32, req_id: u32, payload: &[u8], fin: bool) -> bool {
    let portid = {
        let mut g = GENL.lock();
        let Some(i) = g.pending.iter().position(|p| p.req_id == req_id && p.owner.owner_id() == owner_id) else { return false };
        let portid = g.pending[i].portid;
        if fin {
            g.pending.remove(i);
        } else {
            g.pending[i].parked = true;
            g.pending[i].deadline = u64::MAX;
        }
        portid
    };
    if !payload.is_empty() {
        crate::syscall::netlink::deliver_unicast(portid, payload);
    }
    true
}

/// A multicast message from the host.
pub fn multicast(group: u32, payload: &[u8], except_portid: u32) -> bool {
    if !group_exists(group) || group == CTRL_GROUP_NOTIFY {
        return false;
    }
    crate::syscall::netlink::deliver_group(group, payload, except_portid);
    true
}

/// A socket's receive queue became empty: ask the hosts for the next chunk of its dumps.
pub fn socket_drained(portid: u32) {
    let mut to_ask: Vec<(Arc<dyn Relay>, u32)> = Vec::new();
    {
        let mut g = GENL.lock();
        for p in g.pending.iter_mut().filter(|p| p.portid == portid && p.parked) {
            p.parked = false;
            p.deadline = crate::arch::pic::ticks() + REQ_TIMEOUT_TICKS;
            to_ask.push((p.owner.clone(), p.req_id));
        }
    }
    for (o, id) in to_ask {
        let mut rec = Vec::new();
        for w in [REC_CONTINUE, id, 0, portid, 0, 0, 0, 0] {
            rec.extend_from_slice(&(w as u32).to_le_bytes());
        }
        o.push(rec);
    }
}

/// Timer tick: time out silent hosts, abort dumps whose requester closed its socket.
pub fn on_tick() {
    let now = crate::arch::pic::ticks();
    let mut expired: Vec<Pending> = Vec::new();
    let mut aborted: Vec<(Arc<dyn Relay>, u32, u32)> = Vec::new();
    {
        let mut g = GENL.lock();
        if g.pending.is_empty() {
            return;
        }
        let mut i = 0;
        while i < g.pending.len() {
            let alive = crate::syscall::netlink::generic_portid_alive(g.pending[i].portid);
            if !alive {
                let p = g.pending.remove(i);
                aborted.push((p.owner, p.req_id, p.portid));
            } else if g.pending[i].deadline <= now {
                expired.push(g.pending.remove(i));
            } else {
                i += 1;
            }
        }
    }
    for p in expired {
        println!("genl: request {} to a family host timed out", p.req_id);
        crate::syscall::netlink::deliver_unicast(p.portid, &error_msg(&p.hdr, 110, p.seq, p.portid));
    }
    for (o, id, portid) in aborted {
        let mut rec = Vec::new();
        for w in [REC_ABORT, id, 0, portid, 0, 0, 0, 0] {
            rec.extend_from_slice(&w.to_le_bytes());
        }
        o.push(rec);
    }
}

/// Number of open requests (diagnostics, tests).
pub fn pending_count() -> usize {
    GENL.lock().pending.len()
}

/// Shutdown: forget everything.
pub fn shutdown() {
    let mut g = GENL.lock();
    g.families = Vec::new();
    g.pending = Vec::new();
    g.next_family = GENL_START_ID;
    g.next_group = CTRL_GROUP_NOTIFY + 1;
}
