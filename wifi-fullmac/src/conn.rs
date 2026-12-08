// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Connection state machine: idle -> scanning -> joining -> connected / failed, with timeouts.  Pure: it consumes firmware events and clock
//! ticks and says what happened; the driver does the I/O.
use crate::event::*;

pub const SCAN_TIMEOUT_MS: u64 = 12_000;
pub const JOIN_TIMEOUT_MS: u64 = 15_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailReason {
    /// The firmware reported the join failed (E_SET_SSID status).
    JoinFailed(u32),
    /// Authentication / key handshake failed (wrong passphrase shows up as a deauth during the handshake).
    AuthFailed(u32),
    Timeout,
    ScanTimeout,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Idle,
    Scanning,
    Joining,
    Connected,
    Failed(FailReason),
}

impl State {
    pub fn name(&self) -> &'static str {
        match self {
            State::Idle => "idle",
            State::Scanning => "scanning",
            State::Joining => "joining",
            State::Connected => "connected",
            State::Failed(_) => "failed",
        }
    }
}

/// What a step of the machine produced.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    None,
    ScanDone,
    Connected,
    Failed(FailReason),
    /// An established link was lost (state is now Idle).
    Lost,
}

#[derive(Debug)]
pub struct Conn {
    pub state: State,
    deadline: u64,
    secured: bool,
    ssid_ok: bool,
    link: bool,
    keyed: bool,
    /// State the machine returns to when a scan ends (a scan can run while connected).
    resume: State,
}

impl Default for Conn {
    fn default() -> Self {
        Conn::new()
    }
}

impl Conn {
    pub const fn new() -> Conn {
        Conn { state: State::Idle, deadline: 0, secured: false, ssid_ok: false, link: false, keyed: false, resume: State::Idle }
    }

    pub fn start_scan(&mut self, now: u64) {
        if self.state == State::Scanning {
            return;
        }
        self.resume = if self.state == State::Connected { State::Connected } else { State::Idle };
        self.state = State::Scanning;
        self.deadline = now.saturating_add(SCAN_TIMEOUT_MS);
    }

    /// The driver sent the join: wait for the events.  `secured`: a key handshake (E_PSK_SUP) must also complete.
    pub fn start_join(&mut self, now: u64, secured: bool) {
        self.state = State::Joining;
        self.secured = secured;
        self.ssid_ok = false;
        self.link = false;
        self.keyed = false;
        self.deadline = now.saturating_add(JOIN_TIMEOUT_MS);
    }

    pub fn disconnect(&mut self) {
        self.state = State::Idle;
        self.link = false;
        self.keyed = false;
        self.ssid_ok = false;
    }

    /// The last escan finished (status SUCCESS) or the driver gave up.
    pub fn scan_done(&mut self) -> Outcome {
        if self.state != State::Scanning {
            return Outcome::None;
        }
        self.state = self.resume;
        Outcome::ScanDone
    }

    pub fn tick(&mut self, now: u64) -> Outcome {
        match self.state {
            State::Scanning if now >= self.deadline => {
                self.state = State::Failed(FailReason::ScanTimeout);
                Outcome::Failed(FailReason::ScanTimeout)
            }
            State::Joining if now >= self.deadline => {
                self.state = State::Failed(FailReason::Timeout);
                Outcome::Failed(FailReason::Timeout)
            }
            _ => Outcome::None,
        }
    }

    fn check_joined(&mut self) -> Outcome {
        if self.state == State::Joining && self.ssid_ok && self.link && (!self.secured || self.keyed) {
            self.state = State::Connected;
            return Outcome::Connected;
        }
        Outcome::None
    }

    pub fn on_event(&mut self, e: &Event<'_>) -> Outcome {
        match (self.state, e.typ) {
            (State::Joining, E_SET_SSID) => {
                if e.status == STATUS_SUCCESS {
                    self.ssid_ok = true;
                    self.check_joined()
                } else {
                    self.state = State::Failed(FailReason::JoinFailed(e.status));
                    Outcome::Failed(FailReason::JoinFailed(e.status))
                }
            }
            (State::Joining, E_LINK) => {
                self.link = e.flags & LINK_UP != 0;
                self.check_joined()
            }
            (State::Joining, E_PSK_SUP) => {
                if e.status == SUP_KEYED {
                    self.keyed = true;
                    self.check_joined()
                } else {
                    self.state = State::Failed(FailReason::AuthFailed(e.status));
                    Outcome::Failed(FailReason::AuthFailed(e.status))
                }
            }
            (State::Joining, E_AUTH) if e.status != STATUS_SUCCESS => {
                self.state = State::Failed(FailReason::AuthFailed(e.status));
                Outcome::Failed(FailReason::AuthFailed(e.status))
            }
            (State::Joining, E_DEAUTH | E_DEAUTH_IND | E_DISASSOC | E_DISASSOC_IND) => {
                self.state = State::Failed(FailReason::AuthFailed(e.reason));
                Outcome::Failed(FailReason::AuthFailed(e.reason))
            }
            (State::Connected, E_DEAUTH | E_DEAUTH_IND | E_DISASSOC | E_DISASSOC_IND) => {
                self.state = State::Idle;
                Outcome::Lost
            }
            (State::Connected, E_LINK) if e.flags & LINK_UP == 0 => {
                self.state = State::Idle;
                Outcome::Lost
            }
            _ => Outcome::None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(typ: u32, status: u32, flags: u16) -> alloc::vec::Vec<u8> {
        build(typ, status, 0, flags, [0; 6], &[])
    }
    fn feed(c: &mut Conn, typ: u32, status: u32, flags: u16) -> Outcome {
        let f = ev(typ, status, flags);
        c.on_event(&parse(&f).unwrap())
    }

    #[test]
    fn scan_then_join_psk() {
        let mut c = Conn::new();
        c.start_scan(1000);
        assert_eq!(c.state, State::Scanning);
        assert_eq!(c.scan_done(), Outcome::ScanDone);
        assert_eq!(c.state, State::Idle);
        c.start_join(2000, true);
        assert_eq!(feed(&mut c, E_SET_SSID, 0, 0), Outcome::None);
        assert_eq!(feed(&mut c, E_LINK, 0, LINK_UP), Outcome::None, "still waiting for the 4-way handshake");
        assert_eq!(feed(&mut c, E_PSK_SUP, SUP_KEYED, 0), Outcome::Connected);
        assert_eq!(c.state, State::Connected);
        assert_eq!(feed(&mut c, E_LINK, 0, 0), Outcome::Lost);
        assert_eq!(c.state, State::Idle);
    }

    #[test]
    fn open_join_needs_no_handshake_any_order() {
        let mut c = Conn::new();
        c.start_join(0, false);
        assert_eq!(feed(&mut c, E_LINK, 0, LINK_UP), Outcome::None);
        assert_eq!(feed(&mut c, E_SET_SSID, 0, 0), Outcome::Connected);
    }

    #[test]
    fn failures() {
        let mut c = Conn::new();
        c.start_join(0, true);
        assert_eq!(feed(&mut c, E_SET_SSID, STATUS_NO_NETWORKS, 0), Outcome::Failed(FailReason::JoinFailed(3)));
        c.start_join(0, true);
        assert!(matches!(feed(&mut c, E_DEAUTH_IND, 0, 0), Outcome::Failed(FailReason::AuthFailed(_))));
        c.start_join(0, true);
        assert_eq!(feed(&mut c, E_PSK_SUP, 8, 0), Outcome::Failed(FailReason::AuthFailed(8)));
        assert_eq!(c.state.name(), "failed");
    }

    #[test]
    fn timeouts() {
        let mut c = Conn::new();
        c.start_scan(100);
        assert_eq!(c.tick(100 + SCAN_TIMEOUT_MS - 1), Outcome::None);
        assert_eq!(c.tick(100 + SCAN_TIMEOUT_MS), Outcome::Failed(FailReason::ScanTimeout));
        c.start_join(0, false);
        assert_eq!(c.tick(JOIN_TIMEOUT_MS), Outcome::Failed(FailReason::Timeout));
        assert_eq!(c.tick(u64::MAX), Outcome::None, "failed state does not fire again");
    }

    #[test]
    fn scan_while_connected_returns_to_connected() {
        let mut c = Conn::new();
        c.start_join(0, false);
        feed(&mut c, E_SET_SSID, 0, 0);
        feed(&mut c, E_LINK, 0, LINK_UP);
        assert_eq!(c.state, State::Connected);
        c.start_scan(10);
        assert_eq!(c.scan_done(), Outcome::ScanDone);
        assert_eq!(c.state, State::Connected);
    }

    #[test]
    fn stray_events_are_ignored() {
        let mut c = Conn::new();
        assert_eq!(feed(&mut c, E_LINK, 0, LINK_UP), Outcome::None);
        assert_eq!(c.state, State::Idle);
        assert_eq!(c.scan_done(), Outcome::None);
    }
}
