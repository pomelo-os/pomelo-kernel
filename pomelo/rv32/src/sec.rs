// SPDX-License-Identifier: GPL-2.0-only
//! Security basics: audit ring, RNG interface, resource limits (credentials are cred-core).
use crate::sync::Spinlock;

// ---------------- audit ring ----------------
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Ev {
    None = 0,
    Spawn,
    Exit,
    Fault,
    BadPtr,
    Denied,
    Limit,
    StackSmash,
    WxRefused,
    PmpFull,
    SetUid,
}
#[derive(Clone, Copy)]
pub struct Rec {
    pub seq: u32,
    pub tick: u32,
    pub ev: Ev,
    pub pid: u32,
    pub a: u32,
    pub b: u32,
}
const RING: usize = 128;
struct Ring {
    recs: [Rec; RING],
    seq: u32,
    /// Rate limit: identical consecutive (event, pid) records beyond 3 are counted but not stored (a fuzzing task must not
    /// evict the evidence of earlier events).
    last: (Ev, u32),
    burst: u32,
}
static AUDIT: Spinlock<Ring> = Spinlock::new(Ring { recs: [Rec { seq: 0, tick: 0, ev: Ev::None, pid: 0, a: 0, b: 0 }; RING], seq: 0, last: (Ev::None, 0), burst: 0 });
static COUNTS: Spinlock<[u32; 11]> = Spinlock::new([0; 11]);

pub fn audit(ev: Ev, pid: u32, a: u32, b: u32) {
    let tick = crate::sched::ticks() as u32;
    let mut r = AUDIT.lock();
    if r.last == (ev, pid) {
        r.burst += 1;
    } else {
        r.last = (ev, pid);
        r.burst = 0;
    }
    if r.burst >= 3 {
        COUNTS.lock()[ev as usize] += 1;
        return;
    }
    let seq = r.seq;
    r.recs[seq as usize % RING] = Rec { seq, tick, ev, pid, a, b };
    r.seq = seq.wrapping_add(1);
    COUNTS.lock()[ev as usize] += 1;
}
pub fn audit_count(ev: Ev) -> u32 {
    COUNTS.lock()[ev as usize]
}
/// Render the ring (newest first, so a short buffer keeps the most recent events) as text into `out`; returns bytes written.
pub fn audit_text(out: &mut [u8]) -> usize {
    use core::fmt::Write;
    struct W<'a>(&'a mut [u8], usize);
    impl Write for W<'_> {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            let n = s.len().min(self.0.len() - self.1);
            self.0[self.1..self.1 + n].copy_from_slice(&s.as_bytes()[..n]);
            self.1 += n;
            Ok(())
        }
    }
    let r = AUDIT.lock();
    let mut w = W(out, 0);
    let first = r.seq.saturating_sub(RING as u32);
    for s in (first..r.seq).rev() {
        let x = r.recs[s as usize % RING];
        let _ = writeln!(w, "{} t{} {:?} pid={} {:#x} {:#x}", x.seq, x.tick, x.ev, x.pid, x.a, x.b);
    }
    w.1
}

// ---------------- RNG ----------------
// Interface: `rng::fill(&mut [u8])`.  Source order: chip hardware RNG (ESP32: RNG register) mixed with timer jitter.
// QEMU virt has no entropy source in our map, so under QEMU this is a seeded PRNG (xoshiro128++ over mtime/cycle/instret): good for
// canaries and tests, NOT cryptographic.  `entropy_hw` tells which kind of seed was used.
pub mod rng {
    use super::*;
    struct St {
        s: [u32; 4],
        hw: bool,
    }
    static ST: Spinlock<St> = Spinlock::new(St { s: [0x9e37_79b9, 0x243f_6a88, 0xb7e1_5162, 0x1234_5678], hw: false });
    fn next(s: &mut [u32; 4]) -> u32 {
        let r = s[0].wrapping_add(s[3]).rotate_left(7).wrapping_add(s[0]);
        let t = s[1] << 9;
        s[2] ^= s[0];
        s[3] ^= s[1];
        s[1] ^= s[2];
        s[0] ^= s[3];
        s[2] ^= t;
        s[3] = s[3].rotate_left(11);
        r
    }
    /// Stir in whatever entropy is at hand (timer, cycle counters, hardware RNG): called at boot and on every tick.
    pub fn mix() {
        let t = crate::chip::timer_now();
        let hw = crate::chip::hw_random();
        let mut g = ST.lock();
        g.s[0] ^= t as u32;
        g.s[1] = g.s[1].rotate_left(5) ^ (t >> 32) as u32 ^ crate::chip::cycles();
        g.s[2] ^= crate::chip::instret().rotate_left(13);
        if let Some(h) = hw {
            g.s[3] ^= h;
            g.hw = true;
        }
        if g.s == [0; 4] {
            g.s[0] = 1;
        }
        for _ in 0..2 {
            next(&mut g.s);
        }
    }
    pub fn entropy_hw() -> bool {
        ST.lock().hw
    }
    pub fn u32() -> u32 {
        next(&mut ST.lock().s)
    }
    pub fn fill(buf: &mut [u8]) {
        let mut g = ST.lock();
        for c in buf.chunks_mut(4) {
            let v = next(&mut g.s).to_le_bytes();
            c.copy_from_slice(&v[..c.len()]);
        }
    }
}

// ---------------- limits ----------------
pub const MAX_TASKS_PER_UID: usize = 8; // non-root (no CAP_SYS_RESOURCE)
pub const MAX_OPEN_FILES: usize = crate::task::NFD;
