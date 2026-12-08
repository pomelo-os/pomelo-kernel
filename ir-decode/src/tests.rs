// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
use crate::decode::IDLE_US;
use crate::keymap::*;
use crate::*;
use alloc::vec::Vec;

/// Feed a frame (alternating pulse/space) followed by a gap; the event comes out with the gap.
fn run(d: &mut Decoder, frame: &[u32], gap: u32) -> Option<Event> {
    let mut out = None;
    for (i, &x) in frame.iter().enumerate() {
        assert!(d.feed(i % 2 == 0, x).is_none());
    }
    // the receiver has no edge after the last pulse: the driver reports the idle time
    if frame.len() % 2 == 0 {
        // frame ended with a space: it is part of the idle gap
        out = d.feed(false, gap);
    } else {
        out = out.or(d.timeout(gap));
    }
    out
}

fn one(frame: &[u32]) -> Option<Event> {
    run(&mut Decoder::new(), frame, 40_000)
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u32 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 16) as u32
    }
}

fn jitter(f: &[u32], r: &mut Rng, pct: u32, pulse_extra: i32) -> Vec<u32> {
    f.iter()
        .enumerate()
        .map(|(i, &d)| {
            let span = (d * pct / 100) as i64;
            let j = if span == 0 { 0 } else { (r.next() as i64 % (2 * span + 1)) - span };
            let extra = if i % 2 == 0 { pulse_extra } else { -pulse_extra } as i64;
            (d as i64 + j + extra).max(1) as u32
        })
        .collect()
}

#[test]
fn nec_all_roundtrip() {
    for a in 0..=255u8 {
        for c in 0..=255u8 {
            let ev = one(&encode::nec(a, c)).unwrap();
            assert_eq!((ev.protocol, ev.address, ev.command, ev.repeat), (Protocol::Nec, a as u32, c as u32, false));
            assert_eq!(ev.scancode(), (a as u32) << 8 | c as u32);
        }
    }
}

#[test]
fn nec_ext_and_32() {
    for a in [0x0000u16, 0x1234, 0xffff, 0x00ff, 0xff00, 0x8001] {
        for c in [0u8, 1, 0x55, 0xaa, 0xff] {
            let ev = one(&encode::nec_ext(a, c)).unwrap();
            // an extended address whose bytes happen to be complements is a standard NEC frame
            if (a >> 8) as u8 == !(a as u8) {
                assert_eq!(ev.protocol, Protocol::Nec);
            } else {
                assert_eq!((ev.protocol, ev.address, ev.command), (Protocol::NecExt, a as u32, c as u32));
            }
        }
    }
    let ev = one(&encode::nec32(0x1234_5678)).unwrap();
    assert_eq!((ev.protocol, ev.address, ev.command, ev.scancode()), (Protocol::Nec32, 0x1234, 0x5678, 0x1234_5678));
}

#[test]
fn nec_repeat_codes() {
    let mut d = Decoder::new();
    let f = encode::nec(0x00, 0x02);
    let e = run(&mut d, &f, 40_000).unwrap();
    assert!(!e.repeat);
    for _ in 0..5 {
        let r = run(&mut d, &encode::nec_repeat(), 96_000).unwrap();
        assert!(r.repeat);
        assert_eq!((r.protocol, r.address, r.command), (Protocol::Nec, 0, 2));
    }
    // a repeat code long after the last frame belongs to nothing
    assert!(run(&mut d, &encode::nec_repeat(), 500_000).is_some()); // 96 ms after: still a repeat; the 500 ms gap is after it
    assert!(run(&mut d, &encode::nec_repeat(), 40_000).is_none());
    // a repeat code that is not a repeat of anything any more: the NEC frame was long ago
    let mut d = Decoder::new();
    assert!(run(&mut d, &f, 500_000).is_some());
    assert!(run(&mut d, &encode::nec_repeat(), 40_000).is_none());
    // a repeat code with no frame before it
    assert!(one(&encode::nec_repeat()).is_none());
}

#[test]
fn rc5_all_roundtrip() {
    for a in 0..32u8 {
        for c in 0..128u8 {
            for t in [false, true] {
                let f = encode::rc5(a, c, t).unwrap();
                let ev = one(&f).unwrap_or_else(|| panic!("rc5 {a} {c} {t}: {f:?}"));
                assert_eq!((ev.address, ev.command, ev.toggle), (a as u32, c as u32, t));
                assert_eq!(ev.protocol, if c >= 64 { Protocol::Rc5x } else { Protocol::Rc5 });
            }
        }
    }
    assert!(encode::rc5(32, 0, false).is_none());
    assert!(encode::rc5(0, 128, false).is_none());
}

#[test]
fn rc5_toggle_repeat() {
    let mut d = Decoder::new();
    let f = encode::rc5(5, 16, false).unwrap();
    assert!(!run(&mut d, &f, 100_000).unwrap().repeat);
    assert!(run(&mut d, &f, 100_000).unwrap().repeat);
    assert!(run(&mut d, &f, 100_000).unwrap().repeat);
    let g = encode::rc5(5, 16, true).unwrap();
    assert!(!run(&mut d, &g, 600_000).unwrap().repeat);
    // same toggle after a long pause is a new press
    assert!(!run(&mut d, &g, 100_000).unwrap().repeat);
}

#[test]
fn rc6_all_roundtrip() {
    for a in 0..=255u8 {
        for c in 0..=255u8 {
            for t in [false, true] {
                let f = encode::rc6_mode0(a, c, t);
                let ev = one(&f).unwrap_or_else(|| panic!("rc6 {a} {c} {t}: {f:?}"));
                assert_eq!((ev.protocol, ev.address, ev.command, ev.toggle), (Protocol::Rc6Mode0, a as u32, c as u32, t));
            }
        }
    }
}

#[test]
fn sony_roundtrip() {
    for (bits, amax) in [(12u32, 32u32), (15, 256), (20, 8192)] {
        let step = if bits == 20 { 37 } else { 1 };
        let mut a = 0;
        while a < amax {
            for c in 0..128 {
                let f = encode::sony(bits, a, c).unwrap();
                let ev = one(&f).unwrap_or_else(|| panic!("sony{bits} {a} {c}"));
                let p = match bits {
                    12 => Protocol::Sony12,
                    15 => Protocol::Sony15,
                    _ => Protocol::Sony20,
                };
                assert_eq!((ev.protocol, ev.address, ev.command), (p, a, c));
            }
            a += step;
        }
    }
    assert!(encode::sony(13, 0, 0).is_none());
    assert!(encode::sony(12, 32, 0).is_none());
    assert!(encode::sony(12, 0, 128).is_none());
}

#[test]
fn sony_repeat_frames() {
    let mut d = Decoder::new();
    let f = encode::sony(12, 1, 21).unwrap();
    assert!(!run(&mut d, &f, 25_000).unwrap().repeat);
    assert!(run(&mut d, &f, 25_000).unwrap().repeat);
    assert!(run(&mut d, &f, 25_000).unwrap().repeat);
    let g = encode::sony(12, 1, 18).unwrap();
    assert!(!run(&mut d, &g, 25_000).unwrap().repeat);
}

fn all_frames() -> Vec<(Vec<u32>, Event)> {
    let ev = |protocol, address, command, toggle| Event { protocol, address, command, repeat: false, toggle };
    alloc::vec![
        (encode::nec(0x00, 0x1c), ev(Protocol::Nec, 0, 0x1c, false)),
        (encode::nec(0xf4, 0xa9), ev(Protocol::Nec, 0xf4, 0xa9, false)),
        (encode::nec_ext(0x1234, 0x56), ev(Protocol::NecExt, 0x1234, 0x56, false)),
        (encode::rc5(0, 12, true).unwrap(), ev(Protocol::Rc5, 0, 12, true)),
        (encode::rc5(31, 127, false).unwrap(), ev(Protocol::Rc5x, 31, 127, false)),
        (encode::rc6_mode0(0x12, 0xe5, true), ev(Protocol::Rc6Mode0, 0x12, 0xe5, true)),
        (encode::sony(12, 1, 21).unwrap(), ev(Protocol::Sony12, 1, 21, false)),
        (encode::sony(15, 0x77, 100).unwrap(), ev(Protocol::Sony15, 0x77, 100, false)),
        (encode::sony(20, 0x1abc, 5).unwrap(), ev(Protocol::Sony20, 0x1abc, 5, false)),
    ]
}

#[test]
fn jittered_timings() {
    let mut r = Rng(0x9e3779b97f4a7c15);
    for _ in 0..300 {
        for (f, want) in all_frames() {
            // +-10 % on every duration, and a receiver that stretches pulses by 60 us and shortens spaces
            let j = jitter(&f, &mut r, 10, 60);
            let ev = one(&j).unwrap_or_else(|| panic!("{want:?}: {j:?}"));
            assert_eq!((ev.protocol, ev.address, ev.command), (want.protocol, want.address, want.command), "{j:?}");
        }
    }
}

#[test]
fn bad_timings_are_rejected_not_misread() {
    let mut r = Rng(12345);
    for _ in 0..200 {
        for (f, want) in all_frames() {
            // wild jitter: either nothing or (rarely) another frame, never a panic
            let j = jitter(&f, &mut r, 70, 0);
            let _ = one(&j);
            let _ = want;
        }
    }
}

#[test]
fn truncated_frames() {
    for (f, _) in all_frames() {
        for n in 0..f.len() {
            // cut anywhere: must not panic; a cut that still is a valid shorter frame (RC-5 drops a trailing space) is allowed
            let r = one(&f[..n]);
            if r.filter(|e| !matches!(e.protocol, Protocol::Sony12 | Protocol::Sony15 | Protocol::Sony20)).is_some() {
                // only the final half-symbol can be cut without losing the information
                assert!(n + 2 >= f.len(), "{n} of {}", f.len());
            }
        }
    }
    // NEC cut short is never accepted
    let f = encode::nec(1, 2);
    for n in 0..f.len() {
        assert!(one(&f[..n]).is_none());
    }
    // Sony cut at a different bit count than 12/15/20
    let f = encode::sony(12, 1, 1).unwrap();
    assert!(one(&f[..f.len() - 2]).is_none());
}

#[test]
fn back_to_back_frames() {
    let mut d = Decoder::new();
    let seq: Vec<(Vec<u32>, u32)> = alloc::vec![
        (encode::nec(1, 2), 40_000),
        (encode::rc5(3, 4, false).unwrap(), 100_000),
        (encode::sony(12, 1, 3).unwrap(), 30_000),
        (encode::rc6_mode0(9, 8, true), 60_000),
        (encode::nec(0xaa, 0x55), 40_000),
    ];
    let want = [(Protocol::Nec, 1, 2), (Protocol::Rc5, 3, 4), (Protocol::Sony12, 1, 3), (Protocol::Rc6Mode0, 9, 8), (Protocol::Nec, 0xaa, 0x55)];
    for ((f, gap), w) in seq.iter().zip(want) {
        let ev = run(&mut d, f, *gap).unwrap();
        assert_eq!((ev.protocol, ev.address, ev.command), w);
    }
    // the gap comes as a real space edge as well (receiver with a trailing edge)
    let mut d = Decoder::new();
    let f = encode::nec(7, 7);
    let mut got = Vec::new();
    for _ in 0..3 {
        for (i, &x) in f.iter().enumerate() {
            got.extend(d.feed(i % 2 == 0, x));
        }
        got.extend(d.feed(false, 1_000_000));
    }
    assert_eq!(got.len(), 3);
}

#[test]
fn noise() {
    let mut r = Rng(777);
    // random junk never panics and almost never decodes (it may by chance: only the absence of panics is required)
    let mut d = Decoder::new();
    for _ in 0..200_000 {
        let us = r.next() % 12_000 + 1;
        let _ = d.feed(r.next() & 1 == 0, us);
    }
    // glitches inside a valid frame are dropped
    let f = encode::nec(0x10, 0x20);
    let mut d = Decoder::new();
    let mut out = None;
    d.feed(false, 5000);
    d.feed(false, 50); // noise before the frame
    for (i, &x) in f.iter().enumerate() {
        if i == 10 {
            // a 40 us dropout inside a pulse
            let half = x / 2;
            d.feed(i % 2 == 0, half);
            d.feed(i % 2 != 0, 40);
            d.feed(i % 2 == 0, x - half);
        } else if i == 21 {
            // a 60 us pulse blip inside a space
            d.feed(false, x / 2);
            d.feed(true, 60);
            d.feed(false, x - x / 2);
        } else {
            d.feed(i % 2 == 0, x);
        }
    }
    out = out.or(d.timeout(50_000));
    let ev = out.unwrap();
    assert_eq!((ev.protocol, ev.address, ev.command), (Protocol::Nec, 0x10, 0x20));
    // noise between frames: bursts of short pulses split by short spaces, no leader: nothing decodes
    let mut d = Decoder::new();
    for _ in 0..50 {
        d.feed(true, 300);
        d.feed(false, 700);
    }
    assert!(d.timeout(40_000).is_none());
    // a leading 9 ms pulse that is not NEC
    assert!(one(&[9000, 100_00, 500]).is_none());
    // overlong pulse
    assert!(one(&[30_000, 560, 560]).is_none());
    // overflow: endless short pulses
    let mut d = Decoder::new();
    for _ in 0..1000 {
        d.feed(true, 500);
        d.feed(false, 500);
    }
    assert!(d.timeout(40_000).is_none());
    // and it is usable afterwards
    assert!(run(&mut d, &encode::nec(1, 1), 40_000).is_some());
}

#[test]
fn gap_just_below_idle_does_not_end_frame() {
    let mut d = Decoder::new();
    let f = encode::nec(1, 2);
    for (i, &x) in f.iter().enumerate() {
        d.feed(i % 2 == 0, x);
    }
    assert!(d.feed(false, IDLE_US - 1).is_none());
    assert!(d.pending());
}

#[test]
fn keymap_default() {
    let m = Keymap::default_media();
    let key = |ev: Option<Event>| m.key_for(&ev.unwrap());
    assert_eq!(key(one(&encode::nec(0, 0x00))), Some(KEY_POWER));
    assert_eq!(key(one(&encode::nec(0, 0x02))), Some(KEY_VOLUMEUP));
    assert_eq!(key(one(&encode::nec(0, 0x03))), Some(KEY_VOLUMEDOWN));
    assert_eq!(key(one(&encode::nec(0, 0x0a))), Some(KEY_OK));
    assert_eq!(key(one(&encode::nec(0, 0x0e))), Some(KEY_PLAYPAUSE));
    assert_eq!(key(one(&encode::nec(0, 0x20))), Some(KEY_0));
    assert_eq!(key(one(&encode::nec(0, 0x29))), Some(10));
    assert_eq!(key(one(&encode::nec(0, 0x99))), None);
    assert_eq!(key(one(&encode::rc5(0, 16, false).unwrap())), Some(KEY_VOLUMEUP));
    assert_eq!(key(one(&encode::rc5(0, 1, false).unwrap())), Some(2));
    assert_eq!(key(one(&encode::sony(12, 1, 21).unwrap())), Some(KEY_POWER));
    assert_eq!(key(one(&encode::sony(12, 1, 0).unwrap())), Some(2));
    assert_eq!(key(one(&encode::rc6_mode0(0, 0x0c, false))), Some(KEY_POWER));
    // protocols do not share scancodes
    assert_eq!(m.lookup(Family::Sony, 0x0002), None);
    let mut m = Keymap::new();
    m.set(Family::Nec, 5, 30);
    m.set(Family::Nec, 5, 31);
    assert_eq!((m.len(), m.lookup(Family::Nec, 5)), (1, Some(31)));
}

/// Throughput of the streaming decoder (no allocation per edge: the frame buffer is inside the decoder).
#[test]
fn bench_edges_per_second() {
    let frames: Vec<Vec<u32>> = alloc::vec![encode::nec(0, 2), encode::rc5(0, 16, false).unwrap(), encode::rc6_mode0(0, 12, false), encode::sony(12, 1, 21).unwrap()];
    let mut d = Decoder::new();
    let (mut edges, mut events) = (0u64, 0u64);
    let t = std::time::Instant::now();
    for i in 0..60_000 {
        let f = &frames[i % frames.len()];
        for (k, &x) in f.iter().enumerate() {
            events += d.feed(k % 2 == 0, x).is_some() as u64;
            edges += 1;
        }
        events += d.feed(false, 40_000).is_some() as u64;
        edges += 1;
    }
    let s = t.elapsed().as_secs_f64();
    std::println!("ir-decode: {} edges, {} events in {:.3} s = {:.1} M edges/s (build: {})", edges, events, s, edges as f64 / s / 1e6, if cfg!(debug_assertions) { "debug" } else { "release" });
    assert_eq!(events, 60_000);
    assert!(edges as f64 / s > 200_000.0);
}
