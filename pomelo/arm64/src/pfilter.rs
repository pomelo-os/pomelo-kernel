// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! A small stateful IPv4 packet filter for the aarch64 netstack: the INPUT and OUTPUT hooks of the wire path (inet.rs `ip_rx`
//! / `ip_output`) walk an iptables-style ruleset.  NEWLY WRITTEN for the arm64 kernel: the x86 kernel of this tree has no packet
//! filter at all (the 0.42 desktop's pomelo-firewall is a front end for the host's iptables; the x86 image ships none).
//!
//! The ruleset is loaded and read through `/proc/net/pfilter` (a text format written by the `iptables-restore` / `iptables`
//! tools of tools/arm64-wl/iptables.c, which speak iptables' own save format with the user space):
//!   write (whole ruleset in ONE write(2), replaces the old one):  `chain NAME POLICY|-` and
//!       `rule CHAIN key=val ... ;; <original iptables text>` lines.  keys: p=tcp|udp|icmp|N|all  s= d= (a.b.c.d[/len], leading `!` negates)
//!       sp= dp= (lo[:hi], `!` negates) i= o= (interface name, `+` suffix = prefix match) st= (NEW,ESTABLISHED,RELATED,INVALID) j= (ACCEPT, DROP,
//!       REJECT, RETURN, LOG, or the name of a user chain) c=pkts:bytes (initial counters)
//!   read: the same lines plus counters.
//! Semantics: built-in chains INPUT and OUTPUT (FORWARD is accepted and never used: no routing), default policy ACCEPT, user chains with
//! jump/RETURN (depth 8), REJECT = DROP (no ICMP/RST is generated), LOG counts and continues.  "State" is a small connection tracker: a packet
//! is ESTABLISHED when its 5-tuple (either direction) was accepted before (TCP 10 min, other 30 s idle), otherwise NEW (a TCP packet that is not a
//! SYN and has no entry is INVALID).  Loopback traffic between local sockets never reaches the wire path and is not filtered.
use crate::errno::*;
use crate::sync::Spinlock;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Dir {
    In,
    Out,
}

#[derive(Clone)]
enum Target {
    Accept,
    Drop,
    Return,
    Log,
    Jump(String),
}

struct Rule {
    proto: u8, // 0 = any
    src: Option<(u32, u32, bool)>,
    dst: Option<(u32, u32, bool)>,
    sport: Option<(Vec<(u16, u16)>, bool)>,
    dport: Option<(Vec<(u16, u16)>, bool)>,
    icmp_type: Option<u8>,
    iif: Option<(String, bool)>, // (name, prefix match)
    oif: Option<(String, bool)>,
    state: u8, // bit 0 NEW, 1 ESTABLISHED, 2 RELATED, 3 INVALID; 0 = any
    target: Target,
    text: String,
    pkts: AtomicU64,
    bytes: AtomicU64,
}

struct Chain {
    policy: Option<bool>, // built-in chains: Some(accept)
    rules: Vec<Rule>,
}

struct Table {
    chains: BTreeMap<String, Chain>,
    order: Vec<String>,
}

static ENABLED: AtomicBool = AtomicBool::new(false);
static TABLE: Spinlock<Option<Table>> = Spinlock::new(None);
static POLICY_PKTS: [AtomicU64; 2] = [AtomicU64::new(0), AtomicU64::new(0)];
static POLICY_BYTES: [AtomicU64; 2] = [AtomicU64::new(0), AtomicU64::new(0)];
static DROPPED: AtomicU64 = AtomicU64::new(0);

type Tuple = (u8, u32, u16, u32, u16);
static CONNTRACK: Spinlock<BTreeMap<Tuple, u64>> = Spinlock::new(BTreeMap::new());

fn norm(p: u8, a: u32, ap: u16, b: u32, bp: u16) -> Tuple {
    if (a, ap) <= (b, bp) { (p, a, ap, b, bp) } else { (p, b, bp, a, ap) }
}

fn parse_cidr(s: &str) -> Result<(u32, u32), Errno> {
    let (a, l) = match s.split_once('/') {
        Some((a, l)) => (a, l),
        None => (s, "32"),
    };
    let ip: core::net::Ipv4Addr = a.parse().map_err(|_| EINVAL)?;
    let n: u32 = if l.contains('.') {
        u32::from(l.parse::<core::net::Ipv4Addr>().map_err(|_| EINVAL)?).leading_ones()
    } else {
        l.parse().map_err(|_| EINVAL)?
    };
    if n > 32 {
        return Err(EINVAL);
    }
    let mask = if n == 0 { 0 } else { u32::MAX << (32 - n) };
    Ok((u32::from(ip) & mask, mask))
}

fn parse_ports(s: &str) -> Result<Vec<(u16, u16)>, Errno> {
    let mut v = Vec::new();
    for part in s.split(',') {
        v.push(match part.split_once(':') {
            Some((a, b)) => (if a.is_empty() { 0 } else { a.parse().map_err(|_| EINVAL)? }, if b.is_empty() { 65535 } else { b.parse().map_err(|_| EINVAL)? }),
            None => {
                let p: u16 = part.parse().map_err(|_| EINVAL)?;
                (p, p)
            }
        });
    }
    if v.is_empty() || v.len() > 15 {
        return Err(EINVAL);
    }
    Ok(v)
}

fn parse_rule(kv: &str, text: &str) -> Result<Rule, Errno> {
    let mut r = Rule {
        proto: 0,
        src: None,
        dst: None,
        sport: None,
        dport: None,
        icmp_type: None,
        iif: None,
        oif: None,
        state: 0,
        target: Target::Accept,
        text: String::from(text),
        pkts: AtomicU64::new(0),
        bytes: AtomicU64::new(0),
    };
    let mut have_target = false;
    for tok in kv.split_ascii_whitespace() {
        let (k, v) = tok.split_once('=').ok_or(EINVAL)?;
        let (neg, v) = match v.strip_prefix('!') {
            Some(x) => (true, x),
            None => (false, v),
        };
        match k {
            "p" => {
                r.proto = match v {
                    "all" | "0" => 0,
                    "tcp" => 6,
                    "udp" => 17,
                    "icmp" => 1,
                    n => n.parse().map_err(|_| EINVAL)?,
                }
            }
            "s" => {
                let (a, m) = parse_cidr(v)?;
                r.src = Some((a, m, neg));
            }
            "d" => {
                let (a, m) = parse_cidr(v)?;
                r.dst = Some((a, m, neg));
            }
            "sp" => r.sport = Some((parse_ports(v)?, neg)),
            "dp" => r.dport = Some((parse_ports(v)?, neg)),
            "it" => r.icmp_type = Some(v.parse().map_err(|_| EINVAL)?),
            "i" | "o" => {
                let (n, pre) = match v.strip_suffix('+') {
                    Some(n) => (n, true),
                    None => (v, false),
                };
                let e = Some((String::from(n), pre));
                if k == "i" { r.iif = e } else { r.oif = e }
            }
            "st" => {
                for s in v.split(',') {
                    r.state |= match s {
                        "NEW" => 1,
                        "ESTABLISHED" => 2,
                        "RELATED" => 4,
                        "INVALID" => 8,
                        "UNTRACKED" => 0,
                        _ => return Err(EINVAL),
                    };
                }
            }
            "j" => {
                have_target = true;
                r.target = match v {
                    "ACCEPT" => Target::Accept,
                    "DROP" | "REJECT" => Target::Drop,
                    "RETURN" => Target::Return,
                    "LOG" | "NFLOG" => Target::Log,
                    n => Target::Jump(String::from(n)),
                };
            }
            "c" => {
                let (a, b) = v.split_once(':').ok_or(EINVAL)?;
                r.pkts.store(a.parse().map_err(|_| EINVAL)?, Ordering::Relaxed);
                r.bytes.store(b.parse().map_err(|_| EINVAL)?, Ordering::Relaxed);
            }
            _ => return Err(EINVAL),
        }
    }
    if !have_target {
        r.target = Target::Log; // a rule without a target only counts
    }
    Ok(r)
}

/// `/proc/net/pfilter` write side: the new ruleset replaces the old one all at once (or `flush` / `disable`).
pub fn load(text: &str) -> Result<(), Errno> {
    crate::cred::require_for(crate::cred::Cap::NetAdmin, "pfilter")?;
    let mut t = Table { chains: BTreeMap::new(), order: Vec::new() };
    let mut nrules = 0;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut w = line.splitn(2, ' ');
        match (w.next(), w.next()) {
            (Some("flush"), _) => {}
            (Some("chain"), Some(rest)) => {
                let mut p = rest.split_ascii_whitespace();
                let name = p.next().ok_or(EINVAL)?;
                let pol = match p.next() {
                    Some("ACCEPT") => Some(true),
                    Some("DROP") | Some("REJECT") => Some(false),
                    _ => None,
                };
                if name.len() > 30 || t.chains.contains_key(name) {
                    return Err(EINVAL);
                }
                t.order.push(String::from(name));
                t.chains.insert(String::from(name), Chain { policy: pol, rules: Vec::new() });
            }
            (Some("rule"), Some(rest)) => {
                let (chain, rest) = rest.split_once(' ').ok_or(EINVAL)?;
                let (kv, orig) = match rest.split_once(" ;; ") {
                    Some((a, b)) => (a, b),
                    None => (rest, ""),
                };
                nrules += 1;
                if nrules > 4096 {
                    return Err(ENOSPC);
                }
                let r = parse_rule(kv, orig)?;
                t.chains.get_mut(chain).ok_or(EINVAL)?.rules.push(r);
            }
            _ => return Err(EINVAL),
        }
    }
    // jumps must name an existing chain
    for c in t.chains.values() {
        for r in &c.rules {
            if let Target::Jump(n) = &r.target {
                if !t.chains.contains_key(n) {
                    return Err(EINVAL);
                }
            }
        }
    }
    let active = t.chains.values().any(|c| !c.rules.is_empty() || c.policy == Some(false));
    *TABLE.lock() = Some(t);
    ENABLED.store(active, Ordering::Release);
    crate::println!("pfilter: ruleset loaded ({} rules, filter {})", nrules, if active { "on" } else { "off" });
    Ok(())
}

/// `/proc/net/pfilter` read side.
pub fn dump() -> String {
    use alloc::fmt::Write;
    let mut s = String::new();
    let g = TABLE.lock();
    let Some(t) = g.as_ref() else {
        let _ = writeln!(s, "chain INPUT ACCEPT\nchain FORWARD ACCEPT\nchain OUTPUT ACCEPT");
        return s;
    };
    for n in &t.order {
        let c = &t.chains[n];
        let pol = match c.policy {
            Some(true) => "ACCEPT",
            Some(false) => "DROP",
            None => "-",
        };
        let (pk, by) = match n.as_str() {
            "INPUT" => (POLICY_PKTS[0].load(Ordering::Relaxed), POLICY_BYTES[0].load(Ordering::Relaxed)),
            "OUTPUT" => (POLICY_PKTS[1].load(Ordering::Relaxed), POLICY_BYTES[1].load(Ordering::Relaxed)),
            _ => (0, 0),
        };
        let _ = writeln!(s, "chain {} {} {} {}", n, pol, pk, by);
    }
    for n in &t.order {
        for r in &t.chains[n].rules {
            let _ = writeln!(s, "rule {} c={}:{} ;; {}", n, r.pkts.load(Ordering::Relaxed), r.bytes.load(Ordering::Relaxed), r.text);
        }
    }
    let _ = writeln!(s, "# dropped {}", DROPPED.load(Ordering::Relaxed));
    s
}

struct Pkt<'a> {
    proto: u8,
    src: u32,
    dst: u32,
    sport: u16,
    dport: u16,
    state: u8,
    icmp_type: u8,
    len: u64,
    iif: &'a str,
    oif: &'a str,
}

fn matches(r: &Rule, p: &Pkt) -> bool {
    if r.proto != 0 && r.proto != p.proto {
        return false;
    }
    if let Some((a, m, neg)) = r.src {
        if ((p.src & m) == a) == neg {
            return false;
        }
    }
    if let Some((a, m, neg)) = r.dst {
        if ((p.dst & m) == a) == neg {
            return false;
        }
    }
    if let Some((l, neg)) = &r.sport {
        if l.iter().any(|&(lo, hi)| p.sport >= lo && p.sport <= hi) == *neg {
            return false;
        }
    }
    if let Some((l, neg)) = &r.dport {
        if l.iter().any(|&(lo, hi)| p.dport >= lo && p.dport <= hi) == *neg {
            return false;
        }
    }
    if let Some(t) = r.icmp_type {
        if p.proto != 1 || p.icmp_type != t {
            return false;
        }
    }
    for (rule_if, name) in [(&r.iif, p.iif), (&r.oif, p.oif)] {
        if let Some((n, pre)) = rule_if {
            let hit = if *pre { name.starts_with(n.as_str()) } else { name == n };
            if !hit {
                return false;
            }
        }
    }
    if r.state != 0 && r.state & p.state == 0 {
        return false;
    }
    true
}

/// Walk chain `name`: Some(true) accept, Some(false) drop, None = fell off the end / RETURN.
fn walk(t: &Table, name: &str, p: &Pkt, depth: u32) -> Option<bool> {
    let c = t.chains.get(name)?;
    for r in &c.rules {
        if !matches(r, p) {
            continue;
        }
        r.pkts.fetch_add(1, Ordering::Relaxed);
        r.bytes.fetch_add(p.len, Ordering::Relaxed);
        match &r.target {
            Target::Accept => return Some(true),
            Target::Drop => return Some(false),
            Target::Return => return None,
            Target::Log => {}
            Target::Jump(n) => {
                if depth < 8 {
                    if let Some(v) = walk(t, n, p, depth + 1) {
                        return Some(v);
                    }
                }
            }
        }
    }
    None
}

/// The hook: `ip` is the IPv4 packet (header + payload).  true = let it pass.
pub fn check(dir: Dir, ip: &[u8]) -> bool {
    if !ENABLED.load(Ordering::Acquire) || ip.len() < 20 {
        return true;
    }
    let ihl = (ip[0] & 15) as usize * 4;
    let proto = ip[9];
    let src = u32::from_be_bytes([ip[12], ip[13], ip[14], ip[15]]);
    let dst = u32::from_be_bytes([ip[16], ip[17], ip[18], ip[19]]);
    let body = if ihl <= ip.len() { &ip[ihl..] } else { &[][..] };
    let (sport, dport) = if (proto == 6 || proto == 17) && body.len() >= 4 {
        (u16::from_be_bytes([body[0], body[1]]), u16::from_be_bytes([body[2], body[3]]))
    } else if proto == 1 && body.len() >= 6 {
        (0, 0)
    } else {
        (0, 0)
    };
    // ICMP echo ident plays the port role for the tracker
    let (tsp, tdp) = if proto == 1 && body.len() >= 6 { let id = u16::from_be_bytes([body[4], body[5]]); (id, id) } else { (sport, dport) };
    let (a, ap, b, bp) = (src, tsp, dst, tdp);
    let key = norm(proto, a, ap, b, bp);
    let now = crate::inet::now_ms();
    let known = {
        let c = CONNTRACK.lock();
        c.get(&key).is_some_and(|&exp| exp > now)
    };
    let syn = proto == 6 && body.len() >= 14 && body[13] & 0x12 == 0x02;
    let state = if known {
        2
    } else if proto == 6 && !syn {
        8
    } else {
        1
    };
    let (iif, oif) = if dir == Dir::In { ("eth0", "") } else { ("", "eth0") };
    let lo = (src >> 24) == 127 || (dst >> 24) == 127;
    let (iif, oif) = if lo { (if dir == Dir::In { "lo" } else { "" }, if dir == Dir::Out { "lo" } else { "" }) } else { (iif, oif) };
    let icmp_type = if proto == 1 && !body.is_empty() { body[0] } else { 255 };
    let pkt = Pkt { proto, src, dst, sport, dport, state, icmp_type, len: ip.len() as u64, iif, oif };
    let verdict = {
        let g = TABLE.lock();
        let Some(t) = g.as_ref() else { return true };
        let chain = if dir == Dir::In { "INPUT" } else { "OUTPUT" };
        match walk(t, chain, &pkt, 0) {
            Some(v) => v,
            None => {
                let i = (dir == Dir::Out) as usize;
                POLICY_PKTS[i].fetch_add(1, Ordering::Relaxed);
                POLICY_BYTES[i].fetch_add(ip.len() as u64, Ordering::Relaxed);
                t.chains.get(chain).and_then(|c| c.policy).unwrap_or(true)
            }
        }
    };
    if verdict {
        let mut c = CONNTRACK.lock();
        if c.len() >= 2048 {
            c.retain(|_, e| *e > now);
        }
        if c.len() < 4096 {
            c.insert(key, now + if proto == 6 { 600_000 } else { 30_000 });
        }
    } else {
        DROPPED.fetch_add(1, Ordering::Relaxed);
    }
    verdict
}
