// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Token buckets.  Time is a caller-supplied millisecond counter (monotonic; a step backwards is treated as no time passing).

/// `rate` tokens per second, at most `burst` stored.  Starts full.
#[derive(Clone, Copy, Debug)]
pub struct TokenBucket {
    rate: u32,
    burst: u32,
    milli: u64,
    last: u64,
    started: bool,
}

impl TokenBucket {
    pub const fn new(rate: u32, burst: u32) -> TokenBucket {
        TokenBucket { rate, burst, milli: burst as u64 * 1000, last: 0, started: false }
    }

    /// Take one token if there is one.
    pub fn allow(&mut self, now_ms: u64) -> bool {
        if !self.started {
            self.started = true;
            self.last = now_ms;
        }
        let dt = now_ms.saturating_sub(self.last);
        self.last = self.last.max(now_ms);
        let cap = self.burst as u64 * 1000;
        self.milli = (self.milli.saturating_add(dt.saturating_mul(self.rate as u64))).min(cap);
        if self.milli >= 1000 {
            self.milli -= 1000;
            true
        } else {
            false
        }
    }

    pub fn tokens(&self) -> u32 {
        (self.milli / 1000) as u32
    }
}

#[derive(Clone, Copy)]
struct Slot {
    key: u32,
    milli: u32,
    last: u32,
    used: bool,
}

/// Per-source limiter: `N` slots addressed by a salted hash of the key (no allocation, O(1), memory fixed at N * 16 bytes).
/// A key that finds its slot taken by another key evicts it (the new key starts with a full burst; the caller is expected
/// to AND this with a global bucket, which bounds the total anyway).
pub struct SrcLimiter<const N: usize> {
    slots: [Slot; N],
    rate: u32,
    burst: u32,
    salt: u32,
}

impl<const N: usize> SrcLimiter<N> {
    pub const fn new(rate: u32, burst: u32, salt: u32) -> Self {
        SrcLimiter { slots: [Slot { key: 0, milli: 0, last: 0, used: false }; N], rate, burst, salt }
    }

    pub fn set_salt(&mut self, salt: u32) {
        self.salt = salt;
    }

    fn idx(&self, key: u32) -> usize {
        let mut h = (key ^ self.salt).wrapping_mul(0x9e37_79b1);
        h ^= h >> 15;
        h = h.wrapping_mul(0x85eb_ca6b);
        h ^= h >> 13;
        (h as usize) % N
    }

    pub fn allow(&mut self, key: u32, now_ms: u64) -> bool {
        let i = self.idx(key);
        let now = now_ms as u32;
        let cap = self.burst.saturating_mul(1000);
        let s = &mut self.slots[i];
        if !s.used || s.key != key {
            *s = Slot { key, milli: cap, last: now, used: true };
        }
        let mut dt = now.wrapping_sub(s.last);
        if dt > (1 << 31) {
            dt = 0; // the clock went backwards: no refill, keep the old stamp
        } else {
            s.last = now;
        }
        s.milli = (s.milli as u64 + dt as u64 * self.rate as u64).min(cap as u64) as u32;
        if s.milli >= 1000 {
            s.milli -= 1000;
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn burst_then_refill() {
        let mut b = TokenBucket::new(10, 5);
        for _ in 0..5 {
            assert!(b.allow(1000));
        }
        assert!(!b.allow(1000));
        assert!(!b.allow(1050)); // 0.5 token
        assert!(b.allow(1100)); // 1 token
        assert!(!b.allow(1100));
        // long idle: capped at burst
        for _ in 0..5 {
            assert!(b.allow(100_000));
        }
        assert!(!b.allow(100_000));
    }

    #[test]
    fn rate_is_enforced_over_time() {
        let mut b = TokenBucket::new(100, 10);
        let mut ok = 0;
        for ms in 0..10_000u64 {
            for _ in 0..5 {
                if b.allow(ms) {
                    ok += 1;
                }
            }
        }
        // 10 s * 100/s + burst 10
        assert!((1000..=1010).contains(&ok), "{ok}");
    }

    #[test]
    fn time_going_backwards_does_not_refill() {
        let mut b = TokenBucket::new(1, 1);
        assert!(b.allow(10_000));
        assert!(!b.allow(5_000));
        assert!(!b.allow(10_500));
        assert!(b.allow(11_000));
    }

    #[test]
    fn zero_rate_never_refills() {
        let mut b = TokenBucket::new(0, 2);
        assert!(b.allow(0));
        assert!(b.allow(1));
        assert!(!b.allow(10_000_000));
    }

    #[test]
    fn src_limiter_isolates_sources_and_refills() {
        let mut l: SrcLimiter<64> = SrcLimiter::new(2, 3, 12345);
        for _ in 0..3 {
            assert!(l.allow(0x0a00_0001, 0));
        }
        assert!(!l.allow(0x0a00_0001, 0));
        // a different source (unless it collides) has its own budget
        let other = (1..200u32).map(|i| 0x0a00_0100 + i).find(|&k| l.idx(k) != l.idx(0x0a00_0001)).unwrap();
        assert!(l.allow(other, 0));
        assert!(!l.allow(0x0a00_0001, 400));
        assert!(l.allow(0x0a00_0001, 500));
    }

    #[test]
    fn src_limiter_memory_is_fixed() {
        // a million distinct sources cannot grow it; the struct is an array
        let mut l: SrcLimiter<16> = SrcLimiter::new(1, 1, 7);
        let mut allowed = 0u32;
        for k in 0..1_000_000u32 {
            if l.allow(k, 0) {
                allowed += 1;
            }
        }
        assert_eq!(allowed, 1_000_000); // each fresh key gets its burst: documented, the global bucket is the second layer
        assert!(core::mem::size_of::<SrcLimiter<16>>() <= 16 * 16 + 32);
    }

    #[test]
    fn src_limiter_clock_wrap() {
        let mut l: SrcLimiter<4> = SrcLimiter::new(1, 1, 0);
        let t = u32::MAX as u64 - 100;
        assert!(l.allow(5, t));
        assert!(!l.allow(5, t));
        assert!(l.allow(5, t + 1100)); // crosses the u32 wrap
    }
}
