// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Neighbour-cache update policy.
//!
//! * An entry is only ever **created** from traffic we asked for (a reply to a request we sent) or from a request that
//!   is addressed to us (the peer will talk to us next).  Unsolicited replies and gratuitous ARPs never create entries.
//! * An entry is **confirmed** only by a solicited reply.  A different MAC for an IP whose entry was confirmed less than
//!   `lock_ms` ago is refused when it arrives unsolicited (this is the poisoning defence); a solicited reply always wins
//!   (we asked, and an on-link attacker that can answer first cannot be told from the owner by ARP alone: documented limit).
//! * A `protected` entry (the default gateway) can only be changed by a solicited reply.
//! * Multicast / broadcast / all-zero hardware addresses are never learned.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// An ARP reply for an address we sent a request for a moment ago.
    SolicitedReply,
    /// A request whose target is one of our addresses.
    RequestToUs,
    /// Anything else carrying a sender mapping: gratuitous ARP, replies we did not ask for, requests for other hosts.
    Unsolicited,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    pub mac: [u8; 6],
    /// Time of the last solicited confirmation (0 = never).
    pub confirmed: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    /// Store this mapping; `confirmed` is the new confirmation time to record.
    Store { confirmed: u64 },
    /// Same mapping seen again: extend its lifetime, keep the confirmation time.
    Refresh,
    Reject,
}

pub fn valid_mac(m: &[u8; 6]) -> bool {
    m[0] & 1 == 0 && *m != [0; 6]
}

pub fn decide(existing: Option<&Entry>, mac: &[u8; 6], ev: Event, now: u64, protected: bool, lock_ms: u64) -> Decision {
    if !valid_mac(mac) {
        return Decision::Reject;
    }
    match (ev, existing) {
        (Event::SolicitedReply, _) => Decision::Store { confirmed: now },
        (_, None) => {
            if ev == Event::RequestToUs {
                Decision::Store { confirmed: 0 }
            } else {
                Decision::Reject
            }
        }
        (_, Some(e)) if e.mac == *mac => Decision::Refresh,
        (_, Some(e)) => {
            if protected || (e.confirmed != 0 && now.saturating_sub(e.confirmed) < lock_ms) {
                Decision::Reject
            } else if ev == Event::RequestToUs {
                Decision::Store { confirmed: 0 }
            } else {
                Decision::Reject
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const A: [u8; 6] = [0x52, 0x54, 0, 1, 2, 3];
    const B: [u8; 6] = [0x52, 0x54, 0, 9, 9, 9];
    const LOCK: u64 = 30_000;

    #[test]
    fn unsolicited_never_creates() {
        assert_eq!(decide(None, &A, Event::Unsolicited, 1, false, LOCK), Decision::Reject);
        assert_eq!(decide(None, &A, Event::RequestToUs, 1, false, LOCK), Decision::Store { confirmed: 0 });
        assert_eq!(decide(None, &A, Event::SolicitedReply, 5, false, LOCK), Decision::Store { confirmed: 5 });
    }

    #[test]
    fn poisoning_of_confirmed_entry_is_refused() {
        let e = Entry { mac: A, confirmed: 1000 };
        for ev in [Event::Unsolicited, Event::RequestToUs] {
            assert_eq!(decide(Some(&e), &B, ev, 1000 + LOCK - 1, false, LOCK), Decision::Reject);
        }
        // after the lock window a request from the new owner may replace it, an unsolicited reply still may not
        assert_eq!(decide(Some(&e), &B, Event::RequestToUs, 1000 + LOCK, false, LOCK), Decision::Store { confirmed: 0 });
        assert_eq!(decide(Some(&e), &B, Event::Unsolicited, 1000 + LOCK, false, LOCK), Decision::Reject);
        // a solicited reply always wins
        assert_eq!(decide(Some(&e), &B, Event::SolicitedReply, 1001, false, LOCK), Decision::Store { confirmed: 1001 });
        // same mac: refresh only
        assert_eq!(decide(Some(&e), &A, Event::Unsolicited, 5, false, LOCK), Decision::Refresh);
    }

    #[test]
    fn protected_gateway() {
        let e = Entry { mac: A, confirmed: 0 };
        assert_eq!(decide(Some(&e), &B, Event::RequestToUs, 10_000_000, true, LOCK), Decision::Reject);
        assert_eq!(decide(Some(&e), &B, Event::SolicitedReply, 10_000_000, true, LOCK), Decision::Store { confirmed: 10_000_000 });
    }

    #[test]
    fn bad_macs() {
        for m in [[0u8; 6], [0xff; 6], [1, 0, 0x5e, 0, 0, 1]] {
            assert_eq!(decide(None, &m, Event::SolicitedReply, 1, false, LOCK), Decision::Reject);
        }
    }
}
