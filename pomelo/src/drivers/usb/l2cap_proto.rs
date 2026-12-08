// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 The Pomelo OS authors
//! L2CAP (Bluetooth Core spec, Vol 3 Part A) as pure code: ACL fragmentation and reassembly,
//! the signalling PDUs, and the connection / configuration state machine of dynamic channels in
//! basic mode (no retransmission, flow control or streaming mode, no LE credit-based channels).
//!
//! No kernel types: `tools/usbproto` compiles this very file for host-side tests.  Everything a
//! peer sends is untrusted: PDU lengths, channel ids and option lengths are checked, a corrupt
//! frame is dropped, state per link is bounded.

use alloc::vec::Vec;

pub const CID_SIGNALLING: u16 = 0x0001;
pub const CID_CONNLESS: u16 = 0x0002;
pub const CID_ATT: u16 = 0x0004;
pub const CID_LE_SIGNALLING: u16 = 0x0005;
pub const CID_SMP: u16 = 0x0006;
pub const CID_DYN_START: u16 = 0x0040;
pub const MAX_CHANNELS: usize = 16;
/// Largest L2CAP payload accepted from a peer (default MTU is 672; Linux allows 65535).
pub const MAX_PDU: usize = 8192;
pub const DEFAULT_MTU: u16 = 672;
pub const MIN_MTU: u16 = 48;

// signalling codes
pub const SIG_COMMAND_REJECT: u8 = 0x01;
pub const SIG_CONN_REQ: u8 = 0x02;
pub const SIG_CONN_RSP: u8 = 0x03;
pub const SIG_CONF_REQ: u8 = 0x04;
pub const SIG_CONF_RSP: u8 = 0x05;
pub const SIG_DISC_REQ: u8 = 0x06;
pub const SIG_DISC_RSP: u8 = 0x07;
pub const SIG_ECHO_REQ: u8 = 0x08;
pub const SIG_ECHO_RSP: u8 = 0x09;
pub const SIG_INFO_REQ: u8 = 0x0a;
pub const SIG_INFO_RSP: u8 = 0x0b;

// connection response results
pub const CR_SUCCESS: u16 = 0;
pub const CR_PENDING: u16 = 1;
pub const CR_BAD_PSM: u16 = 2;
pub const CR_SEC_BLOCK: u16 = 3;
pub const CR_NO_MEM: u16 = 4;

// ---------------------------------------------------------------------------
// ACL framing.
// ---------------------------------------------------------------------------

/// A basic L2CAP frame: length(2) cid(2) payload.
pub fn frame(cid: u16, payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(4 + payload.len());
    v.extend_from_slice(&(payload.len() as u16).to_le_bytes());
    v.extend_from_slice(&cid.to_le_bytes());
    v.extend_from_slice(payload);
    v
}

/// Split an L2CAP frame into HCI ACL packets for connection `handle` (`acl_mtu` bytes of data per
/// packet): the first packet starts a frame (PB 00: start, not flushable), the others continue (PB 01).
pub fn acl_packets(handle: u16, frame: &[u8], acl_mtu: usize) -> Vec<Vec<u8>> {
    let mtu = acl_mtu.max(27);
    let mut out = Vec::new();
    for (i, chunk) in frame.chunks(mtu).enumerate() {
        let flags: u16 = if i == 0 { 0x0000 } else { 0x1000 };
        let mut p = Vec::with_capacity(4 + chunk.len());
        p.extend_from_slice(&((handle & 0x0fff) | flags).to_le_bytes());
        p.extend_from_slice(&(chunk.len() as u16).to_le_bytes());
        p.extend_from_slice(chunk);
        out.push(p);
    }
    out
}

/// Reassembles the L2CAP frames of one ACL connection from its ACL packets.
#[derive(Default)]
pub struct Assembler {
    buf: Vec<u8>,
    want: usize,
    pub dropped: u32,
}

impl Assembler {
    /// Feed one HCI ACL packet (handle+flags, length, data); returns the complete frames
    /// (cid, payload).  Continuations without a start and oversized frames are dropped.
    pub fn feed(&mut self, acl: &[u8]) -> Vec<(u16, Vec<u8>)> {
        let mut out = Vec::new();
        if acl.len() < 4 {
            return out;
        }
        let (hf, len) = (u16::from_le_bytes([acl[0], acl[1]]), u16::from_le_bytes([acl[2], acl[3]]) as usize);
        if acl.len() != 4 + len {
            self.dropped += 1;
            return out;
        }
        let data = &acl[4..];
        match (hf >> 12) & 3 {
            0 | 2 => {
                // a start: whatever was pending is lost
                if !self.buf.is_empty() {
                    self.dropped += 1;
                }
                self.buf.clear();
                self.buf.extend_from_slice(data);
                self.want = 0;
            }
            1 => {
                if self.buf.is_empty() {
                    self.dropped += 1; // continuation without a start
                    return out;
                }
                if self.buf.len() + data.len() > 4 + MAX_PDU + 64 {
                    self.buf.clear();
                    self.dropped += 1;
                    return out;
                }
                self.buf.extend_from_slice(data);
            }
            _ => {
                self.dropped += 1;
                return out;
            }
        }
        if self.buf.len() >= 4 {
            self.want = 4 + u16::from_le_bytes([self.buf[0], self.buf[1]]) as usize;
            if self.want > 4 + MAX_PDU {
                self.buf.clear();
                self.want = 0;
                self.dropped += 1;
                return out;
            }
            if self.buf.len() >= self.want {
                if self.buf.len() > self.want {
                    self.dropped += 1; // trailing garbage after the frame
                }
                let cid = u16::from_le_bytes([self.buf[2], self.buf[3]]);
                out.push((cid, self.buf[4..self.want].to_vec()));
                self.buf.clear();
                self.want = 0;
            }
        }
        out
    }
}

// ---------------------------------------------------------------------------
// Signalling PDUs.
// ---------------------------------------------------------------------------

/// Split a signalling payload into commands: (code, ident, data).  Stops at the first
/// command whose length does not fit.
pub fn parse_signals(payload: &[u8]) -> Vec<(u8, u8, &[u8])> {
    let mut out = Vec::new();
    let mut at = 0;
    while at + 4 <= payload.len() {
        let (code, ident, len) = (payload[at], payload[at + 1], u16::from_le_bytes([payload[at + 2], payload[at + 3]]) as usize);
        if at + 4 + len > payload.len() {
            break;
        }
        out.push((code, ident, &payload[at + 4..at + 4 + len]));
        at += 4 + len;
    }
    out
}

pub fn signal(code: u8, ident: u8, data: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(4 + data.len());
    v.push(code);
    v.push(ident);
    v.extend_from_slice(&(data.len() as u16).to_le_bytes());
    v.extend_from_slice(data);
    v
}

/// Configuration options: (MTU if present, unknown mandatory option seen, number of options).
/// Option layout: type(1, bit 7 = hint) length(1) value.
pub fn parse_options(mut o: &[u8]) -> Option<(Option<u16>, bool, usize)> {
    let (mut mtu, mut unknown, mut n) = (None, false, 0);
    while !o.is_empty() {
        if o.len() < 2 || o.len() < 2 + o[1] as usize {
            return None;
        }
        let (ty, len) = (o[0], o[1] as usize);
        match ty & 0x7f {
            1 if len == 2 => mtu = Some(u16::from_le_bytes([o[2], o[3]])),
            1 => return None,
            2..=5 => {} // flush timeout, QoS, retransmission/flow control, FCS: accepted, basic mode is used regardless
            _ => {
                if ty & 0x80 == 0 {
                    unknown = true;
                }
            }
        }
        n += 1;
        if n > 16 {
            return None;
        }
        o = &o[2 + len..];
    }
    Some((mtu, unknown, n))
}

pub fn mtu_option(mtu: u16) -> [u8; 4] {
    let m = mtu.to_le_bytes();
    [1, 2, m[0], m[1]]
}

// ---------------------------------------------------------------------------
// Dynamic channels.
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum State {
    /// We sent a Connection Request and wait for the response.
    WaitConnectRsp,
    /// Both sides exchange Configuration Requests.
    Config,
    Open,
    /// We sent a Disconnection Request.
    WaitDisconnectRsp,
}

#[derive(Clone, Debug)]
pub struct Chan {
    pub scid: u16,
    pub dcid: u16,
    pub psm: u16,
    pub state: State,
    /// MTU we accept (announced in our Configuration Request) and the peer's (what we may send).
    pub imtu: u16,
    pub omtu: u16,
    pub sent_conf_req: bool,
    pub got_conf_req: bool,
    pub got_conf_rsp: bool,
    pub incoming: bool,
    ident: u8,
}

/// What the link engine wants done.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Out {
    /// Send an L2CAP frame on `cid`.
    Frame(u16, Vec<u8>),
    /// Channel `scid` finished configuration: it is open (outgoing: connect() completed; incoming: accept() may return it).
    Opened(u16),
    /// A channel was refused (result code) or went away.
    Refused(u16, u16),
    /// The peer wants a channel to `psm`; it is already registered as `scid` (open after configuration).
    Incoming(u16, u16),
    /// The peer closed the channel.
    Closed(u16),
    /// Payload for a channel.
    Data(u16, Vec<u8>),
}

#[derive(Default)]
pub struct Link {
    pub chans: Vec<Chan>,
    next_ident: u8,
    next_scid: u16,
    /// Link-level echo requests answered / information requests answered (counters for tests).
    pub echoes: u32,
}

impl Link {
    pub fn new() -> Link {
        Link { chans: Vec::new(), next_ident: 1, next_scid: CID_DYN_START, echoes: 0 }
    }

    fn ident(&mut self) -> u8 {
        let i = self.next_ident;
        self.next_ident = if self.next_ident == 255 { 1 } else { self.next_ident + 1 };
        i
    }

    fn alloc_scid(&mut self) -> Option<u16> {
        for _ in 0..0x100 {
            let c = self.next_scid;
            self.next_scid = if self.next_scid >= CID_DYN_START + 0xff { CID_DYN_START } else { self.next_scid + 1 };
            if !self.chans.iter().any(|ch| ch.scid == c) {
                return Some(c);
            }
        }
        None
    }

    pub fn chan(&self, scid: u16) -> Option<&Chan> {
        self.chans.iter().find(|c| c.scid == scid)
    }

    fn chan_mut(&mut self, scid: u16) -> Option<&mut Chan> {
        self.chans.iter_mut().find(|c| c.scid == scid)
    }

    /// Start an outgoing channel to `psm`.  Returns (our channel id, output) or None when out of channels.
    pub fn connect(&mut self, psm: u16, imtu: u16) -> Option<(u16, Vec<Out>)> {
        if self.chans.len() >= MAX_CHANNELS {
            return None;
        }
        let scid = self.alloc_scid()?;
        let ident = self.ident();
        self.chans.push(Chan { scid, dcid: 0, psm, state: State::WaitConnectRsp, imtu: imtu.max(MIN_MTU), omtu: DEFAULT_MTU, sent_conf_req: false, got_conf_req: false, got_conf_rsp: false, incoming: false, ident });
        let mut d = Vec::new();
        d.extend_from_slice(&psm.to_le_bytes());
        d.extend_from_slice(&scid.to_le_bytes());
        Some((scid, alloc::vec![Out::Frame(CID_SIGNALLING, signal(SIG_CONN_REQ, ident, &d))]))
    }

    /// Ask the peer to close channel `scid`.
    pub fn disconnect(&mut self, scid: u16) -> Vec<Out> {
        let ident = self.ident();
        let Some(c) = self.chan_mut(scid) else { return Vec::new() };
        if c.state == State::WaitConnectRsp || c.dcid == 0 {
            self.chans.retain(|c| c.scid != scid);
            return Vec::new();
        }
        c.state = State::WaitDisconnectRsp;
        let mut d = Vec::new();
        d.extend_from_slice(&c.dcid.to_le_bytes());
        d.extend_from_slice(&c.scid.to_le_bytes());
        alloc::vec![Out::Frame(CID_SIGNALLING, signal(SIG_DISC_REQ, ident, &d))]
    }

    /// Frame for sending `data` on an open channel (checks the peer's MTU).
    pub fn send(&self, scid: u16, data: &[u8]) -> Option<Out> {
        let c = self.chan(scid)?;
        (c.state == State::Open && data.len() <= c.omtu as usize).then(|| Out::Frame(c.dcid, data.to_vec()))
    }

    fn conf_req(&mut self, scid: u16) -> Vec<Out> {
        let ident = self.ident();
        let Some(c) = self.chan_mut(scid) else { return Vec::new() };
        c.sent_conf_req = true;
        let mut d = Vec::new();
        d.extend_from_slice(&c.dcid.to_le_bytes());
        d.extend_from_slice(&0u16.to_le_bytes()); // flags: no continuation
        d.extend_from_slice(&mtu_option(c.imtu));
        alloc::vec![Out::Frame(CID_SIGNALLING, signal(SIG_CONF_REQ, ident, &d))]
    }

    fn check_open(&mut self, scid: u16, out: &mut Vec<Out>) {
        let Some(c) = self.chan_mut(scid) else { return };
        if c.state == State::Config && c.got_conf_req && c.got_conf_rsp {
            c.state = State::Open;
            out.push(Out::Opened(scid));
        }
    }

    /// Handle one frame received on `cid`.  `accept(psm)` says whether a socket listens on a PSM.
    pub fn on_frame(&mut self, cid: u16, payload: &[u8], accept: &dyn Fn(u16) -> bool) -> Vec<Out> {
        let mut out = Vec::new();
        if cid == CID_SIGNALLING {
            for (code, ident, d) in parse_signals(payload) {
                self.on_signal(code, ident, d, accept, &mut out);
            }
        } else if cid >= CID_DYN_START {
            if let Some(c) = self.chans.iter().find(|c| c.dcid_local() == cid) {
                if c.state == State::Open && payload.len() <= c.imtu as usize {
                    out.push(Out::Data(c.scid, payload.to_vec()));
                }
            }
        }
        out
    }

    fn reject(&self, ident: u8, reason: u16, data: &[u8], out: &mut Vec<Out>) {
        let mut d = reason.to_le_bytes().to_vec();
        d.extend_from_slice(data);
        out.push(Out::Frame(CID_SIGNALLING, signal(SIG_COMMAND_REJECT, ident, &d)));
    }

    fn on_signal(&mut self, code: u8, ident: u8, d: &[u8], accept: &dyn Fn(u16) -> bool, out: &mut Vec<Out>) {
        match code {
            SIG_ECHO_REQ => {
                self.echoes += 1;
                out.push(Out::Frame(CID_SIGNALLING, signal(SIG_ECHO_RSP, ident, &d[..d.len().min(64)])));
            }
            SIG_INFO_REQ if d.len() == 2 => {
                let ty = u16::from_le_bytes([d[0], d[1]]);
                let mut r = ty.to_le_bytes().to_vec();
                match ty {
                    2 => {
                        // extended features: none (basic mode only)
                        r.extend_from_slice(&0u16.to_le_bytes());
                        r.extend_from_slice(&[0, 0, 0, 0]);
                    }
                    3 => {
                        // fixed channels supported: signalling (bit 1) and connectionless (bit 2)
                        r.extend_from_slice(&0u16.to_le_bytes());
                        r.extend_from_slice(&[0x06, 0, 0, 0, 0, 0, 0, 0]);
                    }
                    _ => r.extend_from_slice(&1u16.to_le_bytes()), // not supported
                }
                out.push(Out::Frame(CID_SIGNALLING, signal(SIG_INFO_RSP, ident, &r)));
            }
            SIG_CONN_REQ if d.len() == 4 => {
                let (psm, dcid) = (u16::from_le_bytes([d[0], d[1]]), u16::from_le_bytes([d[2], d[3]]));
                let rsp = |result: u16, scid: u16, out: &mut Vec<Out>| {
                    let mut r = Vec::new();
                    r.extend_from_slice(&scid.to_le_bytes());
                    r.extend_from_slice(&dcid.to_le_bytes());
                    r.extend_from_slice(&result.to_le_bytes());
                    r.extend_from_slice(&0u16.to_le_bytes());
                    out.push(Out::Frame(CID_SIGNALLING, signal(SIG_CONN_RSP, ident, &r)));
                };
                if dcid < CID_DYN_START || self.chans.iter().any(|c| c.dcid == dcid) {
                    // an invalid or duplicate source channel id
                    rsp(CR_NO_MEM, 0, out);
                } else if !accept(psm) {
                    rsp(CR_BAD_PSM, 0, out);
                } else if self.chans.len() >= MAX_CHANNELS {
                    rsp(CR_NO_MEM, 0, out);
                } else if let Some(scid) = self.alloc_scid() {
                    self.chans.push(Chan { scid, dcid, psm, state: State::Config, imtu: DEFAULT_MTU, omtu: DEFAULT_MTU, sent_conf_req: false, got_conf_req: false, got_conf_rsp: false, incoming: true, ident });
                    rsp(CR_SUCCESS, scid, out);
                    out.push(Out::Incoming(scid, psm));
                    let r = self.conf_req(scid);
                    out.extend(r);
                } else {
                    rsp(CR_NO_MEM, 0, out);
                }
            }
            SIG_CONN_RSP if d.len() == 8 => {
                let (dcid, scid, result) = (u16::from_le_bytes([d[0], d[1]]), u16::from_le_bytes([d[2], d[3]]), u16::from_le_bytes([d[4], d[5]]));
                let Some(c) = self.chan_mut(scid) else { return };
                if c.state != State::WaitConnectRsp || c.ident != ident {
                    return;
                }
                match result {
                    CR_SUCCESS if dcid >= CID_DYN_START => {
                        c.dcid = dcid;
                        c.state = State::Config;
                        let r = self.conf_req(scid);
                        out.extend(r);
                    }
                    CR_PENDING => {} // wait for the final answer
                    r => {
                        self.chans.retain(|c| c.scid != scid);
                        out.push(Out::Refused(scid, if r == CR_SUCCESS { CR_NO_MEM } else { r }));
                    }
                }
            }
            SIG_CONF_REQ if d.len() >= 4 => {
                let dcid = u16::from_le_bytes([d[0], d[1]]);
                let Some(parsed) = parse_options(&d[4..]) else {
                    self.reject(ident, 0, &[], out);
                    return;
                };
                let Some(c) = self.chan_mut(dcid) else {
                    self.reject(ident, 2, &[(dcid & 0xff) as u8, (dcid >> 8) as u8, 0, 0], out);
                    return;
                };
                if c.state != State::Config {
                    self.reject(ident, 0, &[], out);
                    return;
                }
                let (mtu, unknown, _) = parsed;
                let scid_remote = c.dcid;
                let mut r = Vec::new();
                r.extend_from_slice(&scid_remote.to_le_bytes());
                r.extend_from_slice(&0u16.to_le_bytes());
                if unknown {
                    r.extend_from_slice(&3u16.to_le_bytes()); // unknown options
                } else if mtu.is_some_and(|m| m < MIN_MTU) {
                    r.extend_from_slice(&1u16.to_le_bytes()); // unacceptable parameters: counter-propose the minimum
                    r.extend_from_slice(&mtu_option(DEFAULT_MTU));
                } else {
                    if let Some(m) = mtu {
                        c.omtu = m;
                    }
                    c.got_conf_req = true;
                    r.extend_from_slice(&0u16.to_le_bytes());
                }
                out.push(Out::Frame(CID_SIGNALLING, signal(SIG_CONF_RSP, ident, &r)));
                // The channel id in our response is the peer's: but we find ours by dcid above.
                let scid = dcid;
                if !self.chan(scid).is_some_and(|c| c.sent_conf_req) {
                    let r = self.conf_req(scid);
                    out.extend(r);
                }
                self.check_open(scid, out);
            }
            SIG_CONF_RSP if d.len() >= 6 => {
                let (scid, result) = (u16::from_le_bytes([d[0], d[1]]), u16::from_le_bytes([d[4], d[5]]));
                let Some(c) = self.chan_mut(scid) else { return };
                if c.state != State::Config {
                    return;
                }
                if result == 0 {
                    c.got_conf_rsp = true;
                    self.check_open(scid, out);
                } else {
                    // the peer refuses our parameters: give up on the channel
                    let ident = self.ident();
                    let c = self.chans.iter().find(|c| c.scid == scid).cloned();
                    self.chans.retain(|c| c.scid != scid);
                    out.push(Out::Refused(scid, CR_NO_MEM));
                    if let Some(c) = c {
                        let mut r = Vec::new();
                        r.extend_from_slice(&c.dcid.to_le_bytes());
                        r.extend_from_slice(&c.scid.to_le_bytes());
                        out.push(Out::Frame(CID_SIGNALLING, signal(SIG_DISC_REQ, ident, &r)));
                    }
                }
            }
            SIG_DISC_REQ if d.len() == 4 => {
                let (dcid, scid) = (u16::from_le_bytes([d[0], d[1]]), u16::from_le_bytes([d[2], d[3]]));
                // the peer names OUR channel id first (dcid) and its own second
                match self.chans.iter().find(|c| c.scid == dcid && c.dcid == scid) {
                    Some(c) => {
                        let id = c.scid;
                        self.chans.retain(|c| c.scid != id);
                        out.push(Out::Closed(id));
                        let mut r = Vec::new();
                        r.extend_from_slice(&dcid.to_le_bytes());
                        r.extend_from_slice(&scid.to_le_bytes());
                        out.push(Out::Frame(CID_SIGNALLING, signal(SIG_DISC_RSP, ident, &r)));
                    }
                    None => self.reject(ident, 2, &d[..4], out),
                }
            }
            SIG_DISC_RSP if d.len() == 4 => {
                let (dcid, scid) = (u16::from_le_bytes([d[0], d[1]]), u16::from_le_bytes([d[2], d[3]]));
                if let Some(c) = self.chans.iter().find(|c| c.scid == scid && c.dcid == dcid && c.state == State::WaitDisconnectRsp) {
                    let id = c.scid;
                    self.chans.retain(|c| c.scid != id);
                    out.push(Out::Closed(id));
                }
            }
            SIG_COMMAND_REJECT | SIG_ECHO_RSP | SIG_INFO_RSP => {}
            _ => self.reject(ident, 0, &[], out),
        }
    }
}

impl Chan {
    /// The channel id the peer sends to us on (our source channel id).
    fn dcid_local(&self) -> u16 {
        self.scid
    }
}
