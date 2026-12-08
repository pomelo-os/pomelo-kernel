// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! TCP over the wire (client and server) for the sockets of `netstack.rs`.  A wire connection is a `Sock` whose
//! `Inner.tcb` holds the state; the table `CONNS` maps the 4-tuple to the socket so that received segments find it.
//! Received data waits in `Tcb.rx` (at most 64 KiB, which is also the advertised window: no window scaling), data to
//! send in `Tcb.sendq` (256 KiB) until it is acknowledged.
//!
//! Implemented: three-way handshake both ways (SYN queue = the connection table, accept queue = the listener's
//! backlog, a connection reaches it when the handshake is complete), MSS option, cumulative ACKs, out-of-order
//! reassembly (32 segments), retransmission timer with RFC 6298 style RTT estimation and exponential backoff,
//! slow start + congestion avoidance, fast retransmit after three duplicate ACKs, zero-window probing, FIN handshake
//! in all states, TIME_WAIT (10 s), RST generation and handling, SO_ERROR.
//!
//! Not implemented: window scaling, SACK, timestamps, Nagle and delayed ACKs (every data segment is acknowledged at
//! once), fast recovery inflation, urgent data, keepalive, simultaneous close subtleties beyond the state table,
//! path MTU discovery (MSS is 1460 or what the peer announces).

use crate::errno::*;
use crate::fs::{POLLERR, POLLHUP, POLLIN, POLLOUT, POLLRDHUP};
use crate::inet::{self, csum_add, csum_fold, now_ms, pseudo};
use crate::netdef::{self, C};
use crate::netstack::{self, Addr, Sock, St};
use core::sync::atomic::{AtomicUsize, Ordering};
use crate::sync::Spinlock;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;

const FIN: u8 = 1;
const SYN: u8 = 2;
const RST: u8 = 4;
const PSH: u8 = 8;
const ACK: u8 = 16;

pub const RXCAP: usize = 65535;
pub const SNDCAP: usize = 262_144;
const MSS: u32 = 1460;
const TIME_WAIT_MS: u64 = 10_000;
const ORPHAN_MS: u64 = 60_000;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum S {
    SynSent,
    SynRcvd,
    Estab,
    FinWait1,
    FinWait2,
    CloseWait,
    Closing,
    LastAck,
    TimeWait,
    Closed,
}

pub struct Tcb {
    pub state: S,
    lip: u32,
    rip: u32,
    lport: u16,
    rport: u16,
    iss: u32,
    snd_una: u32,
    snd_nxt: u32,
    /// Highest sequence number ever sent (snd_nxt is rewound by a retransmission timeout).
    snd_max: u32,
    /// Sequence number after our FIN, once it was sent.
    fin_end: Option<u32>,
    snd_wnd: u32,
    irs: u32,
    rcv_nxt: u32,
    mss: u32,
    cwnd: u32,
    ssthresh: u32,
    sendq: VecDeque<u8>,
    fin_want: bool,
    fin_sent: bool,
    pub rx: VecDeque<u8>,
    ooo: BTreeMap<u32, Vec<u8>>,
    pub fin_rcvd: bool,
    srtt: i64,
    rttvar: i64,
    rto: u64,
    rtt_seq: Option<(u32, u64)>,
    rtx_at: Option<u64>,
    retries: u32,
    dupacks: u32,
    until: u64,
    orphan_at: Option<u64>,
    pub err: Option<Errno>,
    /// Listener this half-open connection counts against (taken when it is established or dies).
    parent: Option<Weak<Sock>>,
    last_adv: u16,
    /// Time of the last acceptable segment from the peer, unanswered keepalive probes and the time of the last one.
    last_rx: u64,
    ka_probes: u32,
    ka_at: u64,
}

struct Seg<'a> {
    seq: u32,
    ack: u32,
    flags: u8,
    wnd: u16,
    mss: Option<u32>,
    data: &'a [u8],
}

#[derive(Default)]
struct Eff {
    established: bool,
    closed: bool,
}

type Key = (u32, u16, u32, u16);
static CONNS: Spinlock<BTreeMap<Key, Arc<Sock>>> = Spinlock::new(BTreeMap::new());
/// Connections in SynRcvd that were created from a SYN (and count against a listener's SYN queue).
static LAST_SCAN: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static HALF_OPEN: AtomicUsize = AtomicUsize::new(0);

pub fn half_open() -> usize {
    HALF_OPEN.load(Ordering::Relaxed)
}

fn lt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}
fn le(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) <= 0
}

fn random32() -> u32 {
    let mut b = [0u8; 4];
    crate::rng::fill(&mut b);
    u32::from_le_bytes(b)
}

impl Tcb {
    fn new(state: S, lip: u32, lport: u16, rip: u32, rport: u16) -> Tcb {
        let iss = random32();
        Tcb {
            state,
            lip,
            rip,
            lport,
            rport,
            iss,
            snd_una: iss,
            snd_nxt: iss,
            snd_max: iss,
            fin_end: None,
            snd_wnd: 0,
            irs: 0,
            rcv_nxt: 0,
            mss: MSS,
            cwnd: 4 * MSS,
            ssthresh: 1 << 30,
            sendq: VecDeque::new(),
            fin_want: false,
            fin_sent: false,
            rx: VecDeque::new(),
            ooo: BTreeMap::new(),
            fin_rcvd: false,
            srtt: 0,
            rttvar: 0,
            rto: 1000,
            rtt_seq: None,
            rtx_at: None,
            retries: 0,
            dupacks: 0,
            until: 0,
            orphan_at: None,
            err: None,
            parent: None,
            last_adv: 0,
            last_rx: now_ms(),
            ka_probes: 0,
            ka_at: 0,
        }
    }

    fn key(&self) -> Key {
        (self.lip, self.lport, self.rip, self.rport)
    }

    fn adv(&self) -> u16 {
        (RXCAP - self.rx.len().min(RXCAP)) as u16
    }

    /// A segment of this connection as an IPv4 packet.
    fn packet(&mut self, seq: u32, flags: u8, data: &[u8]) -> Vec<u8> {
        let syn = flags & SYN != 0;
        let hl = if syn { 24 } else { 20 };
        let mut h = Vec::with_capacity(hl + data.len());
        h.extend_from_slice(&self.lport.to_be_bytes());
        h.extend_from_slice(&self.rport.to_be_bytes());
        h.extend_from_slice(&seq.to_be_bytes());
        h.extend_from_slice(&(if flags & ACK != 0 { self.rcv_nxt } else { 0 }).to_be_bytes());
        h.push(((hl / 4) as u8) << 4);
        h.push(flags);
        let w = self.adv();
        self.last_adv = w;
        h.extend_from_slice(&w.to_be_bytes());
        h.extend_from_slice(&[0, 0, 0, 0]);
        if syn {
            h.extend_from_slice(&[2, 4]);
            h.extend_from_slice(&(MSS as u16).to_be_bytes());
        }
        h.extend_from_slice(data);
        let c = csum_fold(csum_add(pseudo(self.lip, self.rip, 6, h.len()), &h));
        h[16..18].copy_from_slice(&c.to_be_bytes());
        inet::ip_packet(6, self.lip, self.rip, &h, true)
    }

    fn ack_pkt(&mut self) -> Vec<u8> {
        let s = self.snd_nxt;
        self.packet(s, ACK, &[])
    }

    fn syn_pkt(&mut self) -> Vec<u8> {
        let flags = if self.state == S::SynRcvd { SYN | ACK } else { SYN };
        let iss = self.iss;
        self.packet(iss, flags, &[])
    }

    fn abort(&mut self, out: &mut Vec<Vec<u8>>) {
        let s = self.snd_nxt;
        out.push(self.packet(s, RST | ACK, &[]));
        self.state = S::Closed;
        self.rtx_at = None;
    }

    /// A challenge ACK (RFC 5961), globally rate limited.
    fn challenge(&mut self, now: u64, out: &mut Vec<Vec<u8>>) {
        if netdef::challenge_allow(now) {
            out.push(self.ack_pkt());
        }
    }

    fn arm(&mut self, now: u64) {
        self.rtx_at = Some(now + self.rto);
    }

    fn bump_max(&mut self) {
        if lt(self.snd_max, self.snd_nxt) {
            self.snd_max = self.snd_nxt;
        }
    }

    fn inflight_data(&self) -> u32 {
        self.snd_nxt.wrapping_sub(self.snd_una).saturating_sub(self.fin_sent as u32)
    }

    /// Send whatever the congestion and receive windows allow, then the FIN if it is due.
    fn output(&mut self, out: &mut Vec<Vec<u8>>) {
        if !matches!(self.state, S::Estab | S::CloseWait | S::FinWait1 | S::LastAck | S::Closing) {
            return;
        }
        let now = now_ms();
        loop {
            let infl = self.inflight_data();
            let unsent = (self.sendq.len() as u32).saturating_sub(infl);
            let total = self.snd_nxt.wrapping_sub(self.snd_una);
            let wnd = self.cwnd.min(self.snd_wnd);
            let avail = wnd.saturating_sub(total);
            if unsent > 0 && avail > 0 && !self.fin_sent {
                let n = unsent.min(avail).min(self.mss);
                let mut buf = Vec::with_capacity(n as usize);
                let (a, b) = self.sendq.as_slices();
                let start = infl as usize;
                let end = start + n as usize;
                if start < a.len() {
                    buf.extend_from_slice(&a[start..end.min(a.len())]);
                }
                if end > a.len() {
                    buf.extend_from_slice(&b[start.saturating_sub(a.len())..end - a.len()]);
                }
                let seq = self.snd_nxt;
                let push = if n == unsent { PSH } else { 0 };
                let p = self.packet(seq, ACK | push, &buf);
                out.push(p);
                self.snd_nxt = self.snd_nxt.wrapping_add(n);
                self.bump_max();
                if self.rtt_seq.is_none() {
                    self.rtt_seq = Some((self.snd_nxt, now));
                }
                if self.rtx_at.is_none() {
                    self.arm(now);
                }
                continue;
            }
            if unsent == 0 && self.fin_want && !self.fin_sent {
                let seq = self.snd_nxt;
                let p = self.packet(seq, FIN | ACK, &[]);
                out.push(p);
                self.snd_nxt = self.snd_nxt.wrapping_add(1);
                self.bump_max();
                self.fin_end = Some(self.snd_nxt);
                self.fin_sent = true;
                match self.state {
                    S::Estab => self.state = S::FinWait1,
                    S::CloseWait => self.state = S::LastAck,
                    _ => {}
                }
                if self.rtx_at.is_none() {
                    self.arm(now);
                }
            }
            break;
        }
        let unsent = (self.sendq.len() as u32).saturating_sub(self.inflight_data());
        if self.rtx_at.is_none() && (self.snd_una != self.snd_nxt || unsent > 0) {
            self.arm(now);
        }
    }

    fn retransmit_one(&mut self, out: &mut Vec<Vec<u8>>) {
        let infl = self.inflight_data() as usize;
        let n = infl.min(self.mss as usize).min(self.sendq.len());
        let seq = self.snd_una;
        if n > 0 {
            let buf: Vec<u8> = self.sendq.iter().take(n).copied().collect();
            out.push(self.packet(seq, ACK, &buf));
        } else if self.fin_sent {
            let s = self.snd_nxt.wrapping_sub(1);
            out.push(self.packet(s, FIN | ACK, &[]));
        }
    }

    fn rtt_sample(&mut self, ms: u64) {
        let r = ms as i64;
        if self.srtt == 0 {
            self.srtt = r;
            self.rttvar = r / 2;
        } else {
            self.rttvar = (3 * self.rttvar + (self.srtt - r).abs()) / 4;
            self.srtt = (7 * self.srtt + r) / 8;
        }
        self.rto = ((self.srtt + 4 * self.rttvar).max(200) as u64).min(60_000);
    }

    fn process_ack(&mut self, sg: &Seg, now: u64, out: &mut Vec<Vec<u8>>) {
        let ack = sg.ack;
        if lt(self.snd_max, ack) {
            // acknowledges data we never sent: challenge ACK (rate limited, RFC 5961 5.2)
            self.challenge(now, out);
            return;
        }
        if lt(self.snd_una, ack) {
            let acked = ack.wrapping_sub(self.snd_una);
            let fin_acked = self.fin_end == Some(ack);
            if lt(self.snd_nxt, ack) {
                // after a timeout the peer may acknowledge data it had already received out of order
                self.snd_nxt = ack;
                self.fin_sent = fin_acked;
            }
            let mut dbytes = acked as usize;
            if fin_acked {
                dbytes -= 1;
            }
            let dbytes = dbytes.min(self.sendq.len());
            self.sendq.drain(..dbytes);
            self.snd_una = ack;
            if let Some((s, t0)) = self.rtt_seq {
                if le(s, ack) {
                    self.rtt_sample(now.saturating_sub(t0).max(1));
                    self.rtt_seq = None;
                }
            }
            if self.cwnd < self.ssthresh {
                self.cwnd = self.cwnd.saturating_add(acked.min(self.mss));
            } else {
                self.cwnd = self.cwnd.saturating_add((self.mss * self.mss / self.cwnd).max(1));
            }
            self.cwnd = self.cwnd.min(1 << 22);
            self.dupacks = 0;
            self.retries = 0;
            self.rtx_at = if self.snd_una == self.snd_nxt { None } else { Some(now + self.rto) };
            if fin_acked {
                match self.state {
                    S::FinWait1 => self.state = S::FinWait2,
                    S::Closing => {
                        self.state = S::TimeWait;
                        self.until = now + TIME_WAIT_MS;
                    }
                    S::LastAck => self.state = S::Closed,
                    _ => {}
                }
            }
            self.snd_wnd = sg.wnd as u32;
        } else if ack == self.snd_una {
            if self.snd_nxt != self.snd_una && sg.data.is_empty() && sg.flags & FIN == 0 && sg.wnd as u32 <= self.snd_wnd {
                self.dupacks += 1;
                if self.dupacks == 3 {
                    let infl = self.snd_nxt.wrapping_sub(self.snd_una);
                    self.ssthresh = (infl / 2).max(2 * self.mss);
                    self.cwnd = self.ssthresh;
                    self.rtt_seq = None;
                    self.retransmit_one(out);
                }
            }
            self.snd_wnd = sg.wnd as u32;
        }
        self.output(out);
    }

    fn input(&mut self, sg: &Seg, user_closed: bool, out: &mut Vec<Vec<u8>>) -> Eff {
        let mut eff = Eff::default();
        let now = now_ms();
        match self.state {
            S::Closed => return eff,
            S::SynSent => {
                if sg.flags & ACK != 0 && sg.ack != self.iss.wrapping_add(1) {
                    if sg.flags & RST == 0 {
                        out.push(rst_for(self.lip, self.lport, self.rip, self.rport, sg));
                    }
                    return eff;
                }
                if sg.flags & RST != 0 {
                    if sg.flags & ACK != 0 {
                        self.err = Some(ECONNREFUSED);
                        self.state = S::Closed;
                        eff.closed = true;
                    }
                    return eff;
                }
                if sg.flags & SYN != 0 {
                    self.irs = sg.seq;
                    self.rcv_nxt = sg.seq.wrapping_add(1);
                    self.snd_wnd = sg.wnd as u32;
                    self.mss = MSS.min(sg.mss.unwrap_or(536).max(88));
                    self.cwnd = 4 * self.mss;
                    if sg.flags & ACK != 0 {
                        self.snd_una = sg.ack;
                        self.state = S::Estab;
                        self.rtx_at = None;
                        self.retries = 0;
                        if let Some((_, t0)) = self.rtt_seq.take() {
                            self.rtt_sample(now.saturating_sub(t0).max(1));
                        }
                        out.push(self.ack_pkt());
                        eff.established = true;
                    } else {
                        self.state = S::SynRcvd;
                        out.push(self.syn_pkt());
                    }
                }
                return eff;
            }
            _ => {}
        }
        if sg.flags & RST != 0 {
            // RFC 5961 4.2: only an RST with exactly the expected sequence number resets; one elsewhere in the window gets a
            // (rate limited) challenge ACK, one outside is ignored.  A blind attacker has to guess 32 bits, not 16.
            let w = self.adv().max(1) as u32;
            if sg.seq == self.rcv_nxt {
                self.err = Some(if self.state == S::SynRcvd { ECONNREFUSED } else { ECONNRESET });
                self.state = S::Closed;
                self.fin_rcvd = true;
                eff.closed = true;
            } else {
                netdef::inc(C::RstInvalidSeq);
                if sg.seq.wrapping_sub(self.rcv_nxt) < w {
                    self.challenge(now, out);
                }
            }
            return eff;
        }
        if sg.flags & SYN != 0 {
            if self.state == S::SynRcvd && sg.seq == self.irs {
                out.push(self.syn_pkt());
            } else {
                // RFC 5961 4.2: a SYN in a synchronized state is answered by a rate limited challenge ACK, never a reset
                self.challenge(now, out);
            }
            return eff;
        }
        if sg.flags & ACK == 0 {
            return eff;
        }
        {
            // liveness for keepalive: only segments that could belong to this connection (sequence and ack within 64 KiB of
            // what we expect) count, so blind packets cannot keep a dead connection alive
            let sw = sg.seq.wrapping_sub(self.rcv_nxt.wrapping_sub(65535));
            let aw = sg.ack.wrapping_sub(self.snd_una.wrapping_sub(65535));
            if sw < 131_071 && aw <= self.snd_max.wrapping_sub(self.snd_una).wrapping_add(65535) {
                self.last_rx = now;
                self.ka_probes = 0;
            }
        }
        if self.state == S::SynRcvd {
            if sg.ack == self.iss.wrapping_add(1) {
                self.snd_una = sg.ack;
                self.snd_wnd = sg.wnd as u32;
                self.state = S::Estab;
                self.rtx_at = None;
                self.retries = 0;
                eff.established = true;
            } else {
                out.push(rst_for(self.lip, self.lport, self.rip, self.rport, sg));
                return eff;
            }
        }
        self.process_ack(sg, now, out);
        if self.state == S::Closed {
            eff.closed = true;
            return eff;
        }
        // ---- data and FIN
        let fin = sg.flags & FIN != 0;
        let fin_seq = sg.seq.wrapping_add(sg.data.len() as u32);
        let ack_needed = !sg.data.is_empty() || fin;
        let mut seq = sg.seq;
        let mut data = sg.data;
        if lt(seq, self.rcv_nxt) {
            let skip = self.rcv_nxt.wrapping_sub(seq) as usize;
            if skip >= data.len() {
                data = &[];
            } else {
                data = &data[skip..];
            }
            seq = self.rcv_nxt;
        }
        if user_closed && !data.is_empty() && !matches!(self.state, S::TimeWait) {
            // data for a socket nobody reads any more
            self.abort(out);
            eff.closed = true;
            return eff;
        }
        if matches!(self.state, S::TimeWait | S::Closing | S::LastAck) {
            data = &[];
        }
        if seq == self.rcv_nxt {
            let space = RXCAP.saturating_sub(self.rx.len());
            let take = data.len().min(space);
            self.rx.extend(&data[..take]);
            self.rcv_nxt = self.rcv_nxt.wrapping_add(take as u32);
            if take == data.len() {
                while let Some((&k, _)) = self.ooo.iter().next() {
                    if lt(self.rcv_nxt, k) {
                        break;
                    }
                    let v = self.ooo.remove(&k).unwrap();
                    let skip = self.rcv_nxt.wrapping_sub(k) as usize;
                    if skip < v.len() {
                        self.rx.extend(&v[skip..]);
                        self.rcv_nxt = self.rcv_nxt.wrapping_add((v.len() - skip) as u32);
                    }
                }
                if fin && fin_seq == self.rcv_nxt && !self.fin_rcvd {
                    self.rcv_nxt = self.rcv_nxt.wrapping_add(1);
                    self.fin_rcvd = true;
                    match self.state {
                        S::Estab => self.state = S::CloseWait,
                        S::FinWait1 => {
                            self.state = S::Closing;
                        }
                        S::FinWait2 => {
                            self.state = S::TimeWait;
                            self.until = now + TIME_WAIT_MS;
                        }
                        _ => {}
                    }
                }
            }
        } else if lt(self.rcv_nxt, seq) && !data.is_empty() && self.ooo.len() < 32 && seq.wrapping_sub(self.rcv_nxt) < RXCAP as u32 {
            self.ooo.insert(seq, data.to_vec());
        }
        if ack_needed {
            out.push(self.ack_pkt());
        }
        eff
    }

    fn on_timer(&mut self, now: u64, out: &mut Vec<Vec<u8>>) {
        match self.state {
            S::Closed => return,
            S::TimeWait => {
                if now >= self.until {
                    self.state = S::Closed;
                }
                return;
            }
            _ => {}
        }
        if let Some(at) = self.orphan_at {
            if now >= at && matches!(self.state, S::FinWait1 | S::FinWait2 | S::Closing | S::LastAck) {
                self.state = S::Closed;
                return;
            }
        }
        if self.rtx_at.is_none() && matches!(self.state, S::Estab | S::CloseWait) {
            // idle connection: keepalive probes, then ETIMEDOUT (half-dead peers do not hold the slot for ever)
            let act = netlimit::keepalive::decide(
                now.saturating_sub(self.last_rx),
                self.ka_probes,
                now.saturating_sub(self.ka_at),
                netdef::KA_IDLE_MS.load(Ordering::Relaxed),
                netdef::KA_INTERVAL_MS.load(Ordering::Relaxed),
                netdef::KA_PROBES.load(Ordering::Relaxed) as u32,
            );
            match act {
                netlimit::keepalive::Action::Nothing => {}
                netlimit::keepalive::Action::Probe => {
                    self.ka_probes += 1;
                    self.ka_at = now;
                    let s = self.snd_nxt.wrapping_sub(1);
                    out.push(self.packet(s, ACK, &[]));
                    netdef::inc(C::KeepaliveProbes);
                }
                netlimit::keepalive::Action::Dead => {
                    netdef::inc(C::KeepaliveTimeouts);
                    self.err = Some(ETIMEDOUT);
                    self.state = S::Closed;
                    self.fin_rcvd = true;
                    return;
                }
            }
        }
        let Some(at) = self.rtx_at else { return };
        if now < at {
            return;
        }
        let probe = self.snd_una == self.snd_nxt && !self.sendq.is_empty() && !matches!(self.state, S::SynSent | S::SynRcvd);
        if !probe {
            self.retries += 1;
            let limit = match self.state {
                S::SynSent => 6,
                S::SynRcvd => 4, // SYN-ACK retries: 1+2+4+8+16 s, a flood of half-open entries ages out in ~31 s
                _ => 10,
            };
            if self.retries > limit {
                self.err = Some(ETIMEDOUT);
                self.state = S::Closed;
                self.fin_rcvd = true;
                return;
            }
            self.rto = (self.rto * 2).min(60_000);
        }
        match self.state {
            S::SynSent | S::SynRcvd => {
                out.push(self.syn_pkt());
                self.arm(now);
            }
            _ => {
                if self.snd_una == self.snd_nxt {
                    if probe {
                        out.push(self.ack_pkt());
                        self.arm(now);
                    } else {
                        self.rtx_at = None;
                    }
                } else {
                    let infl = self.snd_nxt.wrapping_sub(self.snd_una);
                    self.ssthresh = (infl / 2).max(2 * self.mss);
                    self.cwnd = self.mss;
                    self.snd_nxt = self.snd_una;
                    self.fin_sent = false;
                    self.dupacks = 0;
                    self.rtt_seq = None;
                    self.rtx_at = None;
                    self.output(out);
                    if self.rtx_at.is_none() {
                        self.arm(now);
                    }
                }
            }
        }
    }
}

/// RST in answer to a segment that belongs to no connection (RFC 793 reset generation).
fn rst_for(lip: u32, lport: u16, rip: u32, rport: u16, sg: &Seg) -> Vec<u8> {
    let (seq, ack, flags) = if sg.flags & ACK != 0 {
        (sg.ack, 0, RST)
    } else {
        let len = sg.data.len() as u32 + (sg.flags & SYN != 0) as u32 + (sg.flags & FIN != 0) as u32;
        (0, sg.seq.wrapping_add(len), RST | ACK)
    };
    let mut h = Vec::with_capacity(20);
    h.extend_from_slice(&lport.to_be_bytes());
    h.extend_from_slice(&rport.to_be_bytes());
    h.extend_from_slice(&seq.to_be_bytes());
    h.extend_from_slice(&ack.to_be_bytes());
    h.push(5 << 4);
    h.push(flags);
    h.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0]);
    let c = csum_fold(csum_add(pseudo(lip, rip, 6, 20), &h));
    h[16..18].copy_from_slice(&c.to_be_bytes());
    inet::ip_packet(6, lip, rip, &h, true)
}

fn send_all(out: Vec<Vec<u8>>) {
    for p in out {
        inet::ip_output(p);
    }
}

// ---- receive ----------------------------------------------------------------------------------------------------

/// A TCP segment addressed to us (checksum not yet verified).
pub fn rx(src: u32, dst: u32, b: &[u8]) {
    if b.len() < 20 {
        return;
    }
    let off = (b[12] >> 4) as usize * 4;
    if off < 20 || off > b.len() || csum_fold(csum_add(pseudo(src, dst, 6, b.len()), b)) != 0 {
        return;
    }
    let mut mss = None;
    let mut o = 20;
    while o < off {
        match b[o] {
            0 => break,
            1 => o += 1,
            k => {
                if o + 1 >= off || b[o + 1] < 2 {
                    break;
                }
                let l = b[o + 1] as usize;
                if k == 2 && l == 4 && o + 4 <= off {
                    mss = Some(u16::from_be_bytes([b[o + 2], b[o + 3]]) as u32);
                }
                o += l;
            }
        }
    }
    let sg = Seg {
        seq: u32::from_be_bytes([b[4], b[5], b[6], b[7]]),
        ack: u32::from_be_bytes([b[8], b[9], b[10], b[11]]),
        flags: b[13],
        wnd: u16::from_be_bytes([b[14], b[15]]),
        mss,
        data: &b[off..],
    };
    let (sport, dport) = (u16::from_be_bytes([b[0], b[1]]), u16::from_be_bytes([b[2], b[3]]));
    let conn = CONNS.lock().get(&(dst, dport, src, sport)).cloned();
    if let Some(s) = conn {
        deliver(&s, &sg);
        return;
    }
    if sg.flags & RST != 0 || sport == 0 || dport == 0 {
        return;
    }
    if sg.flags & (SYN | ACK | RST | FIN) == SYN {
        passive_open(src, sport, dst, dport, &sg);
        return;
    }
    if sg.flags & (SYN | ACK | RST | FIN) == ACK && netdef::cookies_active(now_ms()) && cookie_ack(src, sport, dst, dport, &sg) {
        return;
    }
    // no connection: a rate limited RST (global and per source), nothing is remembered
    stray(src, sport, dst, dport, &sg);
}

/// RST for a segment that belongs to nothing, if the limiters allow.
fn stray(src: u32, sport: u16, dst: u32, dport: u16, sg: &Seg) {
    if netdef::rst_allow(src, now_ms()) {
        inet::ip_output(rst_for(dst, dport, src, sport, sg));
    }
}

/// The stateless SYN-ACK of a SYN cookie.
fn cookie_synack(lip: u32, lport: u16, rip: u32, rport: u16, seq: u32, ack: u32) -> Vec<u8> {
    let mut h = Vec::with_capacity(24);
    h.extend_from_slice(&lport.to_be_bytes());
    h.extend_from_slice(&rport.to_be_bytes());
    h.extend_from_slice(&seq.to_be_bytes());
    h.extend_from_slice(&ack.to_be_bytes());
    h.push(6 << 4);
    h.push(SYN | ACK);
    h.extend_from_slice(&(RXCAP as u16).to_be_bytes());
    h.extend_from_slice(&[0, 0, 0, 0]);
    h.extend_from_slice(&[2, 4]);
    h.extend_from_slice(&(MSS as u16).to_be_bytes());
    let c = csum_fold(csum_add(pseudo(lip, rip, 6, h.len()), &h));
    h[16..18].copy_from_slice(&c.to_be_bytes());
    inet::ip_packet(6, lip, rip, &h, true)
}

/// A bare ACK for a port with no connection: the last packet of a SYN-cookie handshake?  Returns true if it was consumed.
fn cookie_ack(src: u32, sport: u16, dst: u32, dport: u16, sg: &Seg) -> bool {
    let Some(l) = netstack::lookup_listener(dport) else { return false };
    let now = now_ms();
    let tup = netlimit::cookie::Tuple { src, dst, sport, dport };
    let Some(mss) = netdef::cookie_check(now, &tup, sg.seq.wrapping_sub(1), sg.ack.wrapping_sub(1)) else {
        return false;
    };
    let key = (dst, dport, src, sport);
    if CONNS.lock().len() >= netdef::MAX_CONNS {
        netdef::inc(C::ConnLimit);
        return true;
    }
    let child = netstack::new_wire_sock(Addr::Inet(dst, dport), Addr::Inet(src, sport));
    let mut t = Tcb::new(S::Estab, dst, dport, src, sport);
    t.iss = sg.ack.wrapping_sub(1);
    t.snd_una = sg.ack;
    t.snd_nxt = sg.ack;
    t.snd_max = sg.ack;
    t.irs = sg.seq.wrapping_sub(1);
    t.rcv_nxt = sg.seq;
    t.snd_wnd = sg.wnd as u32;
    t.mss = MSS.min(mss as u32);
    t.cwnd = 4 * t.mss;
    child.inner.lock().tcb = Some(alloc::boxed::Box::new(t));
    {
        let mut li = l.inner.lock();
        if li.st != St::Listening || li.closed || li.backlog.len() >= li.backlog_max.max(1) {
            netdef::inc(C::AcceptOverflow);
            return true;
        }
        let mut c = CONNS.lock();
        if c.contains_key(&key) {
            return true;
        }
        c.insert(key, child.clone());
        li.backlog.push_back(child.clone());
    }
    netstack::wake(&l);
    deliver(&child, sg);
    true
}

/// The connection left SynRcvd (established or dead): it no longer counts against its listener's SYN queue.
fn half_open_done(parent: Option<Weak<Sock>>) -> Option<Arc<Sock>> {
    let p = parent?;
    HALF_OPEN.fetch_sub(1, Ordering::Relaxed);
    let l = p.upgrade()?;
    {
        let mut li = l.inner.lock();
        li.syn_q = li.syn_q.saturating_sub(1);
    }
    Some(l)
}

fn deliver(s: &Arc<Sock>, sg: &Seg) {
    let mut out = Vec::new();
    let (eff, parent, key) = {
        let mut i = s.inner.lock();
        let closed = i.closed;
        let Some(t) = i.tcb.as_mut() else { return };
        let eff = t.input(sg, closed, &mut out);
        let parent = if eff.established || t.state == S::Closed { t.parent.take() } else { None };
        let key = if t.state == S::Closed { Some(t.key()) } else { None };
        (eff, parent, key)
    };
    send_all(out);
    if let Some(k) = key {
        CONNS.lock().remove(&k);
    }
    let parent = half_open_done(parent);
    if eff.established {
        if let Some(l) = parent {
            let ok = {
                let mut li = l.inner.lock();
                if li.st == St::Listening && !li.closed {
                    li.backlog.push_back(s.clone());
                    true
                } else {
                    false
                }
            };
            if ok {
                netstack::wake(&l);
            } else {
                // listener gone: reset the connection
                close(s);
            }
        }
    }
    netstack::wake(s);
}

fn passive_open(src: u32, sport: u16, dst: u32, dport: u16, sg: &Seg) {
    netdef::inc(C::SynRx);
    let Some(l) = netstack::lookup_listener(dport) else {
        stray(src, sport, dst, dport, sg);
        return;
    };
    // Check the caps and reserve the half-open slot in ONE critical section: a check followed by a later
    // increment let two SYNs handled at the same time on different CPUs both pass and exceed the cap.
    let reserved = {
        let mut li = l.inner.lock();
        if li.st != St::Listening || li.closed {
            return;
        }
        if li.backlog.len() >= li.backlog_max.max(1) {
            netdef::inc(C::ListenOverflow);
            return; // accept queue full: drop the SYN, the peer retries
        }
        let cap = li.backlog_max.clamp(netdef::SYN_Q_MIN, netdef::SYN_Q_MAX);
        if li.syn_q < cap && HALF_OPEN.fetch_add(1, Ordering::Relaxed) < netdef::MAX_HALF_OPEN {
            li.syn_q += 1;
            true
        } else {
            if li.syn_q < cap {
                HALF_OPEN.fetch_sub(1, Ordering::Relaxed); // the global cap was the one that failed
            }
            false
        }
    };
    if reserved && CONNS.lock().len() >= netdef::MAX_CONNS {
        release_half_open(&l);
        netdef::inc(C::ConnLimit);
        return;
    }
    if !reserved {
        // SYN queue full: answer statelessly with a SYN cookie (nothing is stored; the final ACK recreates the connection)
        netdef::inc(C::SynQueueOverflow);
        let mss = sg.mss.unwrap_or(536).min(MSS) as u16;
        let tup = netlimit::cookie::Tuple { src, dst, sport, dport };
        let cookie = netdef::cookie_make(now_ms(), &tup, sg.seq, mss);
        inet::ip_output(cookie_synack(dst, dport, src, sport, cookie, sg.seq.wrapping_add(1)));
        return;
    }
    let child = netstack::new_wire_sock(Addr::Inet(dst, dport), Addr::Inet(src, sport));
    let mut t = Tcb::new(S::SynRcvd, dst, dport, src, sport);
    t.irs = sg.seq;
    t.rcv_nxt = sg.seq.wrapping_add(1);
    t.snd_wnd = sg.wnd as u32;
    t.mss = MSS.min(sg.mss.unwrap_or(536).max(88));
    t.cwnd = 4 * t.mss;
    t.snd_nxt = t.iss.wrapping_add(1);
    t.snd_max = t.snd_nxt;
    t.parent = Some(Arc::downgrade(&l));
    let p = t.syn_pkt();
    t.arm(now_ms());
    let key = t.key();
    child.inner.lock().tcb = Some(alloc::boxed::Box::new(t));
    {
        let mut c = CONNS.lock();
        if c.contains_key(&key) {
            drop(c);
            release_half_open(&l); // a retransmitted SYN of a connection we already have is handled by deliver()
            return;
        }
        c.insert(key, child);
    }
    inet::ip_output(p);
}

/// Give back a half-open slot reserved in `passive_open` that was not used.
fn release_half_open(l: &Arc<netstack::Sock>) {
    let mut li = l.inner.lock();
    li.syn_q = li.syn_q.saturating_sub(1);
    HALF_OPEN.fetch_sub(1, Ordering::Relaxed);
}

/// Retransmission and TIME_WAIT timers of every connection (called by the network thread).
pub fn timers() {
    let now = now_ms();
    let list: Vec<Arc<Sock>> = {
        let c = CONNS.lock();
        if c.is_empty() {
            return;
        }
        // with many connections the full scan runs every 4 ms instead of every call (bounds the cost of a connection flood)
        if c.len() > 256 && now < LAST_SCAN.load(Ordering::Relaxed) + 4 {
            return;
        }
        LAST_SCAN.store(now, Ordering::Relaxed);
        c.values().cloned().collect()
    };
    for s in list {
        let mut out = Vec::new();
        let (changed, key, parent) = {
            let mut i = s.inner.lock();
            let Some(t) = i.tcb.as_mut() else { continue };
            let before = (t.state, t.err.is_some());
            t.on_timer(now, &mut out);
            let dead = t.state == S::Closed;
            (before != (t.state, t.err.is_some()) || !out.is_empty(), if dead { Some(t.key()) } else { None }, if dead { t.parent.take() } else { None })
        };
        send_all(out);
        if let Some(k) = key {
            CONNS.lock().remove(&k);
        }
        half_open_done(parent);
        if changed {
            netstack::wake(&s);
        }
    }
}

// ---- the socket side --------------------------------------------------------------------------------------------

fn flush(s: &Arc<Sock>) {
    let mut out = Vec::new();
    {
        let mut i = s.inner.lock();
        if let Some(t) = i.tcb.as_mut() {
            t.output(&mut out);
        }
    }
    send_all(out);
}

pub fn connect(s: &Arc<Sock>, nb: bool, ip: u32, port: u16) -> Result<(), Errno> {
    let mut out = Vec::new();
    {
        let mut i = s.inner.lock();
        if let Some(t) = i.tcb.as_ref() {
            match t.state {
                S::SynSent | S::SynRcvd if !nb => {}
                S::SynSent | S::SynRcvd => return Err(Errno(114)), // EALREADY
                S::Closed => {}
                _ => return Err(EISCONN),
            }
        }
        if i.tcb.as_ref().is_none_or(|t| t.state == S::Closed) {
            if i.st == St::Listening {
                return Err(EINVAL);
            }
            if !inet::usable() {
                return Err(ENETUNREACH);
            }
            if CONNS.lock().len() >= netdef::MAX_CONNS {
                netdef::inc(C::ConnLimit);
                return Err(ENOBUFS);
            }
            let lip = inet::local_ip();
            let lport = match i.local {
                Some(Addr::Inet(_, p)) => p,
                _ => {
                    let c = CONNS.lock();
                    let mut p;
                    let mut n = 0;
                    loop {
                        p = netstack::next_port();
                        n += 1;
                        if !c.keys().any(|k| k.1 == p) || n > 16000 {
                            break;
                        }
                    }
                    p
                }
            };
            let mut t = Tcb::new(S::SynSent, lip, lport, ip, port);
            t.snd_nxt = t.iss.wrapping_add(1);
            t.snd_max = t.snd_nxt;
            let p = t.syn_pkt();
            t.arm(now_ms());
            t.rtt_seq = Some((t.snd_nxt, now_ms()));
            out.push(p);
            let key = t.key();
            i.tcb = Some(alloc::boxed::Box::new(t));
            i.st = St::Connected;
            i.local = Some(Addr::Inet(lip, lport));
            i.peer_addr = Some(Addr::Inet(ip, port));
            drop(i);
            s.set_wire();
            CONNS.lock().insert(key, s.clone());
        }
    }
    send_all(out);
    if nb {
        return Err(EINPROGRESS);
    }
    let r = s.wq.wait_until(None, || {
        let mut i = s.inner.lock();
        let Some(t) = i.tcb.as_mut() else { return Some(Err(ECONNREFUSED)) };
        match t.state {
            S::SynSent | S::SynRcvd => None,
            S::Closed => Some(Err(t.err.take().unwrap_or(ECONNREFUSED))),
            _ => Some(Ok(())),
        }
    });
    match r {
        Ok(v) => v,
        Err(e) => Err(netstack::wait_err(e)),
    }
}

pub fn send(s: &Arc<Sock>, nb: bool, data: &[u8], flags: u64) -> Result<usize, Errno> {
    let deadline = netstack::timeout_deadline(s, netstack::SO_SNDTIMEO);
    let nb = nb || flags & netstack::MSG_DONTWAIT != 0;
    let mut done = 0;
    while done < data.len() {
        let r = s.wq.wait_until(deadline, || {
            let mut i = s.inner.lock();
            let closed = i.closed || i.wr_shut;
            let Some(t) = i.tcb.as_mut() else { return Some(Err(ENOTCONN)) };
            if let Some(e) = t.err.take() {
                return Some(Err(e));
            }
            match t.state {
                S::Estab | S::CloseWait => {}
                S::SynSent | S::SynRcvd => return Some(Err(ENOTCONN)),
                _ => return Some(Err(EPIPE)),
            }
            if t.fin_want || closed {
                return Some(Err(EPIPE));
            }
            let space = SNDCAP - t.sendq.len().min(SNDCAP);
            if space > 0 {
                let n = space.min(data.len() - done);
                t.sendq.extend(&data[done..done + n]);
                return Some(Ok(n));
            }
            if nb { Some(Err(EAGAIN)) } else { None }
        });
        match r {
            Ok(Ok(n)) => {
                done += n;
                flush(s);
            }
            Ok(Err(e)) => {
                if e == EPIPE {
                    netstack::sigpipe(flags);
                }
                return if done > 0 { Ok(done) } else { Err(e) };
            }
            Err(e) => return if done > 0 { Ok(done) } else { Err(netstack::wait_err(e)) },
        }
    }
    Ok(done)
}

pub fn recv(s: &Arc<Sock>, nb: bool, out: &mut [u8], flags: u64) -> Result<usize, Errno> {
    let deadline = netstack::timeout_deadline(s, netstack::SO_RCVTIMEO);
    let nb = nb || flags & netstack::MSG_DONTWAIT != 0;
    let peek = flags & netstack::MSG_PEEK != 0;
    let mut got = 0;
    while got < out.len() {
        let r = s.wq.wait_until(deadline, || {
            let mut i = s.inner.lock();
            let shut = i.rd_shut || i.closed;
            let Some(t) = i.tcb.as_mut() else { return Some(Err(ENOTCONN)) };
            if matches!(t.state, S::SynSent | S::SynRcvd) {
                return Some(Err(ENOTCONN));
            }
            if !t.rx.is_empty() {
                let n = (out.len() - got).min(t.rx.len());
                if peek {
                    for (k, c) in t.rx.iter().take(n).enumerate() {
                        out[got + k] = *c;
                    }
                } else {
                    for (k, c) in t.rx.drain(..n).enumerate() {
                        out[got + k] = c;
                    }
                }
                return Some(Ok(n));
            }
            if let Some(e) = t.err.take() {
                return Some(Err(e));
            }
            if t.fin_rcvd || t.state == S::Closed || shut {
                return Some(Ok(0));
            }
            if nb { Some(Err(EAGAIN)) } else { None }
        });
        match r {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                got += n;
                if !peek {
                    window_update(s);
                }
                if peek || flags & netstack::MSG_WAITALL == 0 {
                    break;
                }
            }
            Ok(Err(e)) => return if got > 0 { Ok(got) } else { Err(e) },
            Err(e) => return if got > 0 { Ok(got) } else { Err(netstack::wait_err(e)) },
        }
    }
    Ok(got)
}

/// Tell the peer when reading opened the receive window noticeably.
fn window_update(s: &Arc<Sock>) {
    let mut out = Vec::new();
    {
        let mut i = s.inner.lock();
        let Some(t) = i.tcb.as_mut() else { return };
        if matches!(t.state, S::Estab | S::FinWait1 | S::FinWait2) && t.adv() as u32 >= t.last_adv as u32 + (t.mss).min(RXCAP as u32 / 2) {
            out.push(t.ack_pkt());
        }
    }
    send_all(out);
}

pub fn poll(s: &Sock) -> u32 {
    let i = s.inner.lock();
    let Some(t) = i.tcb.as_ref() else { return POLLOUT | POLLHUP };
    let mut ev = 0;
    match t.state {
        S::SynSent | S::SynRcvd => return 0,
        S::Closed => {
            ev |= POLLIN | POLLOUT | POLLHUP;
            if t.err.is_some() {
                ev |= POLLERR;
            }
            return ev;
        }
        _ => {}
    }
    if !t.rx.is_empty() || t.fin_rcvd || i.rd_shut {
        ev |= POLLIN;
    }
    if t.fin_rcvd {
        ev |= POLLRDHUP;
    }
    if t.fin_rcvd && t.fin_sent {
        ev |= POLLHUP;
    }
    if t.err.is_some() {
        ev |= POLLERR;
    }
    if t.fin_want || i.wr_shut || t.sendq.len() < SNDCAP - 4096 {
        ev |= POLLOUT;
    }
    ev
}

/// SO_ERROR: the pending error, cleared by reading it.
pub fn take_error(s: &Sock) -> u32 {
    let mut i = s.inner.lock();
    i.tcb.as_mut().and_then(|t| t.err.take()).map_or(0, |e| e.0 as u32)
}

/// Bytes waiting in the receive queue (FIONREAD).
pub fn rx_len(s: &Sock) -> usize {
    s.inner.lock().tcb.as_ref().map_or(0, |t| t.rx.len())
}

/// shutdown(SHUT_WR): send FIN after the queued data.
pub fn shutdown_write(s: &Arc<Sock>) {
    {
        let mut i = s.inner.lock();
        if let Some(t) = i.tcb.as_mut() {
            if matches!(t.state, S::Estab | S::CloseWait) {
                t.fin_want = true;
            }
        }
    }
    flush(s);
}

/// The descriptor was closed: finish the connection in the background (FIN after the queued data, or RST when
/// unread data is lost or the handshake was not complete).
pub fn close(s: &Arc<Sock>) {
    let mut out = Vec::new();
    let mut remove = None;
    let mut gone_parent = None;
    {
        let mut i = s.inner.lock();
        let Some(t) = i.tcb.as_mut() else { return };
        let now = now_ms();
        match t.state {
            S::SynSent => {
                t.state = S::Closed;
                remove = Some(t.key());
            }
            S::SynRcvd => {
                t.abort(&mut out);
                remove = Some(t.key());
                gone_parent = t.parent.take();
            }
            S::Estab | S::CloseWait => {
                if !t.rx.is_empty() {
                    t.abort(&mut out);
                    remove = Some(t.key());
                } else {
                    t.fin_want = true;
                    t.orphan_at = Some(now + ORPHAN_MS);
                    t.output(&mut out);
                }
            }
            S::Closed => remove = Some(t.key()),
            _ => {
                if !t.rx.is_empty() {
                    t.abort(&mut out);
                    remove = Some(t.key());
                } else {
                    t.orphan_at = Some(now + ORPHAN_MS);
                }
            }
        }
    }
    send_all(out);
    if let Some(k) = remove {
        CONNS.lock().remove(&k);
    }
    half_open_done(gone_parent);
}

pub fn conn_count() -> usize {
    CONNS.lock().len()
}

/// For /proc/net/tcp: (local, remote, state number, tx queue, rx queue).
pub fn table() -> Vec<(u32, u16, u32, u16, u8, usize, usize)> {
    let list: Vec<Arc<Sock>> = CONNS.lock().values().cloned().collect();
    list.iter()
        .filter_map(|s| {
            let i = s.inner.lock();
            let t = i.tcb.as_ref()?;
            let st = match t.state {
                S::Estab => 1,
                S::SynSent => 2,
                S::SynRcvd => 3,
                S::FinWait1 => 4,
                S::FinWait2 => 5,
                S::TimeWait => 6,
                S::Closed => 7,
                S::CloseWait => 8,
                S::LastAck => 9,
                S::Closing => 11,
            };
            Some((t.lip, t.lport, t.rip, t.rport, st, t.sendq.len(), t.rx.len()))
        })
        .collect()
}
