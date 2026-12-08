// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! TCP SYN cookies.  The initial sequence number of the SYN-ACK encodes (Linux layout):
//!
//! ```text
//! cookie = H1(tuple, isn) + client_isn + (slot << 24) + ((H2(tuple, isn, slot) + mss_index) & 0xffffff)
//! ```
//!
//! `H1`/`H2` are SipHash-2-4 under a secret key, `slot` is an 8-bit counter of 64 s time slots.  The final ACK carries
//! `cookie + 1` in its acknowledgement field and `client_isn + 1` as its sequence number, which is all the validator
//! needs: no state is kept between SYN and ACK.  A cookie is valid for the slot it was made in and the two following
//! ones (64..192 s).  A blind forger succeeds with probability about `3/256 * 4/2^24` (about 3e-10) per guess and
//! needs to know the source address it forges (the SYN-ACK goes there).
//!
//! What a cookie cannot carry: window scale, SACK, timestamps (the option state of the SYN).  The caller must therefore
//! only fall back to cookies when its half-open table is full.

use crate::siphash::siphash24;

/// MSS values a cookie can carry; the largest one not above the client's MSS is used.
pub const MSS_TABLE: [u16; 4] = [536, 1024, 1220, 1460];
pub const SLOT_MS: u64 = 64_000;
/// A cookie made in slot `t` is accepted in slots `t ..= t + MAX_AGE`.
pub const MAX_AGE: u8 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tuple {
    pub src: u32,
    pub dst: u32,
    pub sport: u16,
    pub dport: u16,
}

#[derive(Clone, Copy)]
pub struct Cookies {
    k0: u64,
    k1: u64,
}

fn slot(now_ms: u64) -> u8 {
    (now_ms / SLOT_MS) as u8
}

impl Cookies {
    pub const fn new(k0: u64, k1: u64) -> Cookies {
        Cookies { k0, k1 }
    }

    fn h(&self, which: u8, t: &Tuple, isn: u32, slot: u8) -> u32 {
        let mut b = [0u8; 17];
        b[0..4].copy_from_slice(&t.src.to_be_bytes());
        b[4..8].copy_from_slice(&t.dst.to_be_bytes());
        b[8..10].copy_from_slice(&t.sport.to_be_bytes());
        b[10..12].copy_from_slice(&t.dport.to_be_bytes());
        b[12..16].copy_from_slice(&isn.to_be_bytes());
        b[16] = slot;
        // H1 and H2 are separated by a key tweak; both cover the whole tuple and the client's ISN (so a cookie cannot be
        // reused with a neighbouring sequence number, a weakness of the classic layout); H2 also covers the slot.
        let (a, c) = if which == 0 { (self.k0, self.k1) } else { (self.k0 ^ 0x5555_5555_5555_5555, self.k1.rotate_left(17)) };
        if which == 0 {
            b[16] = 0;
        }
        siphash24(a, c, &b) as u32
    }

    /// The SYN-ACK sequence number for a SYN of `t` with sequence number `isn` announcing `mss`.
    pub fn encode(&self, now_ms: u64, t: &Tuple, isn: u32, mss: u16) -> u32 {
        let s = slot(now_ms);
        let idx = MSS_TABLE.iter().rposition(|&m| m <= mss).unwrap_or(0) as u32;
        let h1 = self.h(0, t, isn, 0);
        let h2 = self.h(1, t, isn, s);
        h1.wrapping_add(isn).wrapping_add((s as u32) << 24).wrapping_add(h2.wrapping_add(idx) & 0x00ff_ffff)
    }

    /// Check the cookie `cookie` (= ack - 1 of the final ACK) for a client whose SYN had sequence number `isn`
    /// (= seq - 1 of the final ACK).  Returns the MSS the cookie stands for.
    pub fn validate(&self, now_ms: u64, t: &Tuple, isn: u32, cookie: u32) -> Option<u16> {
        let h1 = self.h(0, t, isn, 0);
        let diff = cookie.wrapping_sub(h1).wrapping_sub(isn);
        let s = (diff >> 24) as u8;
        if slot(now_ms).wrapping_sub(s) > MAX_AGE {
            return None;
        }
        let h2 = self.h(1, t, isn, s);
        let idx = (diff.wrapping_sub(h2) & 0x00ff_ffff) as usize;
        MSS_TABLE.get(idx).copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: Tuple = Tuple { src: 0xc000_0201, dst: 0x0a00_020f, sport: 40000, dport: 80 };

    #[test]
    fn roundtrip_all_mss() {
        let c = Cookies::new(0x1234_5678_9abc_def0, 0x0fed_cba9_8765_4321);
        for (mss, want) in [(100u16, 536u16), (536, 536), (900, 536), (1024, 1024), (1300, 1220), (1460, 1460), (9000, 1460)] {
            let ck = c.encode(1_000_000, &T, 0xdead_beef, mss);
            assert_eq!(c.validate(1_000_000, &T, 0xdead_beef, ck), Some(want), "mss {mss}");
        }
    }

    #[test]
    fn any_field_change_rejects() {
        let c = Cookies::new(1, 2);
        let ck = c.encode(5_000_000, &T, 777, 1460);
        assert!(c.validate(5_000_000, &T, 777, ck).is_some());
        for t in [
            Tuple { src: T.src ^ 1, ..T },
            Tuple { dst: T.dst ^ 1, ..T },
            Tuple { sport: T.sport ^ 1, ..T },
            Tuple { dport: T.dport ^ 1, ..T },
        ] {
            assert_eq!(c.validate(5_000_000, &t, 777, ck), None);
        }
        assert_eq!(c.validate(5_000_000, &T, 778, ck), None);
        assert_eq!(c.validate(5_000_000, &T, 777, ck ^ 1), None);
        assert_eq!(c.validate(5_000_000, &T, 777, ck.wrapping_add(1)), None);
        // a different key
        assert_eq!(Cookies::new(1, 3).validate(5_000_000, &T, 777, ck), None);
    }

    #[test]
    fn expiry() {
        let c = Cookies::new(9, 9);
        let t0 = 10 * SLOT_MS + 5;
        let ck = c.encode(t0, &T, 1, 1460);
        assert!(c.validate(t0, &T, 1, ck).is_some());
        assert!(c.validate(t0 + SLOT_MS, &T, 1, ck).is_some());
        assert!(c.validate(t0 + 2 * SLOT_MS, &T, 1, ck).is_some());
        assert!(c.validate(t0 + 3 * SLOT_MS, &T, 1, ck).is_none());
        assert!(c.validate(t0 + 100 * SLOT_MS, &T, 1, ck).is_none());
        // a cookie from the "future" (clock stepped back) is refused too
        assert!(c.validate(t0 - 2 * SLOT_MS, &T, 1, ck).is_none());
        // slot counter wrap (256 slots)
        let t1 = 255 * SLOT_MS + 1;
        let ck = c.encode(t1, &T, 1, 536);
        assert_eq!(c.validate(t1 + 2 * SLOT_MS, &T, 1, ck), Some(536));
    }

    #[test]
    fn forgery_by_random_guessing_fails() {
        let c = Cookies::new(0xabcdef, 0x123456);
        // xorshift guesses: with p ~ 3e-10 per try, 2 million tries must all fail
        let mut x = 0x2545_f491_4f6c_dd1du64;
        let mut hits = 0;
        for _ in 0..2_000_000 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            if c.validate(777_000, &T, x as u32 ^ 5, (x >> 32) as u32).is_some() {
                hits += 1;
            }
        }
        assert_eq!(hits, 0);
    }

    #[test]
    fn replayed_cookie_for_other_isn_fails_and_cookies_differ_per_slot() {
        let c = Cookies::new(3, 4);
        let a = c.encode(0, &T, 10, 1460);
        let b = c.encode(SLOT_MS, &T, 10, 1460);
        assert_ne!(a, b);
        // cookie made for isn 10 does not validate for isn 11 (an attacker cannot reuse a cookie with another sequence number)
        assert_eq!(c.validate(0, &T, 11, a), None);
    }

    #[test]
    fn low_bits_look_uniform() {
        // 1 << 16 different source ports must produce well-spread cookies (no obvious structure)
        let c = Cookies::new(11, 22);
        let mut seen = alloc::collections::BTreeSet::new();
        for p in 0..65535u16 {
            seen.insert(c.encode(0, &Tuple { sport: p, ..T }, 5, 1460));
        }
        assert!(seen.len() > 65000);
    }
}
