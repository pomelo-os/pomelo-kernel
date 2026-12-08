// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! The streaming decoder: fed one pulse or space duration at a time, it collects a frame until a long space (or `timeout`)
//! ends it, then decodes the frame as NEC, Sony, RC-6 mode 0 or RC-5.  Everything it is given is untrusted: any
//! out-of-range duration just makes the frame fail to decode.

use crate::encode::{RC5_UNIT, RC6_UNIT};
use crate::{Event, Protocol};

/// A space at least this long ends a frame (the longest space inside a frame is the 4500 us of the NEC leader).
pub const IDLE_US: u32 = 8000;
/// Pulses and spaces shorter than this are noise: dropped, their time folded into the neighbour.
pub const GLITCH_US: u32 = 120;
/// A pulse longer than this is no remote control.
const MAX_PULSE_US: u32 = 20_000;
const MAX_FRAME: usize = 140;
/// A repeat (NEC repeat code, same toggle, same Sony frame) is accepted when the last frame ended less than this ago.
const REPEAT_WINDOW_US: u64 = 250_000;
const SONY_WINDOW_US: u64 = 150_000;

/// `d` is within the tolerance (25 %, at least 200 us) of `nominal`.
fn near(d: u32, nominal: u32) -> bool {
    d.abs_diff(nominal) <= (nominal / 4).max(200)
}

/// Number of `unit` half-bits a duration spans (1..=max), if it is close enough to a whole number of them.
fn units(d: u32, unit: u32, max: u32) -> Option<u32> {
    let n = (d + unit / 2) / unit;
    (n >= 1 && n <= max && d.abs_diff(n * unit) <= unit * 9 / 20).then_some(n)
}

struct Last {
    ev: Event,
    /// Streaming clock (sum of all durations fed) when that frame ended.
    at: u64,
}

pub struct Decoder {
    buf: [u32; MAX_FRAME],
    len: usize,
    overflow: bool,
    now: u64,
    last: Option<Last>,
}

impl Default for Decoder {
    fn default() -> Self {
        Self::new()
    }
}

impl Decoder {
    pub const fn new() -> Self {
        Decoder { buf: [0; MAX_FRAME], len: 0, overflow: false, now: 0, last: None }
    }

    /// Forget the frame in progress and the repeat state.
    pub fn reset(&mut self) {
        self.len = 0;
        self.overflow = false;
        self.last = None;
    }

    /// Feed one duration: `pulse` = carrier present.  Returns the event when this duration ended a frame that decoded.
    pub fn feed(&mut self, pulse: bool, us: u32) -> Option<Event> {
        let before = self.now;
        self.now = self.now.saturating_add(us as u64);
        if !pulse && us >= IDLE_US {
            let r = if self.len > 0 && !self.overflow { self.decode(before) } else { None };
            self.len = 0;
            self.overflow = false;
            return r;
        }
        if us < GLITCH_US {
            if self.len > 0 {
                self.buf[self.len - 1] = self.buf[self.len - 1].saturating_add(us);
            }
            return None;
        }
        if self.len == 0 && !pulse {
            return None; // the silence before a frame
        }
        if pulse && us > MAX_PULSE_US {
            self.overflow = true;
        }
        if pulse == (self.len % 2 == 0) {
            if self.len < MAX_FRAME {
                self.buf[self.len] = us;
                self.len += 1;
            } else {
                self.overflow = true;
            }
        } else {
            // same polarity as the last element (a glitch in between was dropped): one long element
            self.buf[self.len - 1] = self.buf[self.len - 1].saturating_add(us);
        }
        None
    }

    /// No edge for `idle_us` microseconds: the receiver is quiet, so a frame in progress is complete.
    pub fn timeout(&mut self, idle_us: u32) -> Option<Event> {
        self.feed(false, idle_us.max(IDLE_US))
    }

    /// Is a frame being collected?
    pub fn pending(&self) -> bool {
        self.len > 0
    }

    fn decode(&mut self, at: u64) -> Option<Event> {
        let b = &self.buf[..self.len];
        if b.len() < 3 {
            return None;
        }
        let ev = if near(b[0], 9000) {
            if b.len() == 3 && near(b[1], 2250) && near(b[2], 560) {
                // NEC repeat code: the last NEC frame again
                return match &self.last {
                    Some(l) if matches!(l.ev.protocol, Protocol::Nec | Protocol::NecExt | Protocol::Nec32) && at.saturating_sub(l.at) < REPEAT_WINDOW_US => {
                        let ev = Event { repeat: true, ..l.ev };
                        self.last = Some(Last { ev, at });
                        Some(ev)
                    }
                    _ => None,
                };
            }
            decode_nec(b)
        } else {
            // the leaders of Sony and RC-6 can look like a long first half-bit of RC-5: try each, RC-5 last
            let sony = if near(b[0], 2400) && near(b[1], 600) { decode_sony(b) } else { None };
            let rc6 = if sony.is_none() && near(b[0], 2666) && near(b[1], 889) { decode_rc6(b) } else { None };
            sony.or(rc6).or_else(|| decode_rc5(b))
        }?;
        let mut ev = ev;
        if let Some(l) = &self.last {
            let gap = at.saturating_sub(l.at);
            ev.repeat = match ev.protocol {
                Protocol::Rc5 | Protocol::Rc5x | Protocol::Rc6Mode0 => l.ev.protocol == ev.protocol && l.ev.address == ev.address && l.ev.command == ev.command && l.ev.toggle == ev.toggle && gap < REPEAT_WINDOW_US,
                Protocol::Sony12 | Protocol::Sony15 | Protocol::Sony20 => l.ev == Event { repeat: l.ev.repeat, ..ev } && gap < SONY_WINDOW_US,
                _ => false,
            };
        }
        self.last = Some(Last { ev, at });
        Some(ev)
    }
}

fn decode_nec(b: &[u32]) -> Option<Event> {
    if b.len() != 67 || !near(b[1], 4500) || !near(b[66], 560) {
        return None;
    }
    let mut bytes = [0u8; 4];
    for i in 0..32 {
        if !near(b[2 + 2 * i], 560) {
            return None;
        }
        let s = b[3 + 2 * i];
        let bit = if near(s, 560) {
            0
        } else if near(s, 1680) {
            1
        } else {
            return None;
        };
        bytes[i / 8] |= bit << (i % 8);
    }
    let (protocol, address, command) = if bytes[3] == !bytes[2] {
        if bytes[1] == !bytes[0] {
            (Protocol::Nec, bytes[0] as u32, bytes[2] as u32)
        } else {
            (Protocol::NecExt, (bytes[0] as u32) << 8 | bytes[1] as u32, bytes[2] as u32)
        }
    } else {
        (Protocol::Nec32, (bytes[0] as u32) << 8 | bytes[1] as u32, (bytes[2] as u32) << 8 | bytes[3] as u32)
    };
    Some(Event { protocol, address, command, repeat: false, toggle: false })
}

fn decode_sony(b: &[u32]) -> Option<Event> {
    if b.len() % 2 == 0 {
        return None;
    }
    let n = (b.len() - 1) / 2;
    let protocol = match n {
        12 => Protocol::Sony12,
        15 => Protocol::Sony15,
        20 => Protocol::Sony20,
        _ => return None,
    };
    let mut word = 0u32;
    for i in 0..n {
        let p = b[2 + 2 * i];
        if near(p, 1200) && !near(p, 600) {
            word |= 1 << i;
        } else if !near(p, 600) {
            return None;
        }
        if i + 1 < n && !near(b[3 + 2 * i], 600) {
            return None;
        }
    }
    Some(Event { protocol, address: word >> 7, command: word & 0x7f, repeat: false, toggle: false })
}

/// Half-bit levels of a frame (RC-5: 28, RC-6: 44), kept on the stack.
struct Levels {
    a: [bool; 48],
    n: usize,
}

impl Levels {
    fn push(&mut self, level: bool) -> Option<()> {
        *self.a.get_mut(self.n)? = level;
        self.n += 1;
        Some(())
    }
}

/// Expand elements \`b\` (first one a pulse when \`first_pulse\`) into half-bit levels of \`unit\` us each.
fn expand(b: &[u32], first_pulse: bool, unit: u32, max: u32, out: &mut Levels) -> Option<()> {
    for (i, &d) in b.iter().enumerate() {
        let n = units(d, unit, max)?;
        let level = (i % 2 == 0) == first_pulse;
        for _ in 0..n {
            out.push(level)?;
        }
    }
    Some(())
}

fn decode_rc5(b: &[u32]) -> Option<Event> {
    let mut lv = Levels { a: [false; 48], n: 0 };
    lv.push(false)?; // the first half of the start bit is silence
    expand(b, true, RC5_UNIT, 2, &mut lv)?;
    if lv.n == 27 {
        lv.push(false)?; // a last bit of 0 ends in a space that is just the start of the idle time
    }
    if lv.n != 28 {
        return None;
    }
    let mut bits = 0u32;
    for p in lv.a[..28].chunks(2) {
        bits <<= 1;
        match (p[0], p[1]) {
            (false, true) => bits |= 1,
            (true, false) => {}
            _ => return None,
        }
    }
    if bits >> 13 & 1 == 0 {
        return None;
    }
    let field = bits >> 12 & 1;
    let toggle = bits >> 11 & 1 != 0;
    let address = bits >> 6 & 0x1f;
    let command = (bits & 0x3f) | if field == 0 { 0x40 } else { 0 };
    Some(Event { protocol: if field == 0 { Protocol::Rc5x } else { Protocol::Rc5 }, address, command, repeat: false, toggle })
}

fn decode_rc6(b: &[u32]) -> Option<Event> {
    let mut lv = Levels { a: [false; 48], n: 0 };
    expand(&b[2..], true, RC6_UNIT, 4, &mut lv)?;
    if lv.n == 43 {
        lv.push(false)?;
    }
    if lv.n != 44 {
        return None;
    }
    let lv = &lv.a;
    // start bit (1) and mode (0): pulse-space for 1, space-pulse for 0
    let pair = |i: usize| -> Option<bool> {
        match (lv[i], lv[i + 1]) {
            (true, false) => Some(true),
            (false, true) => Some(false),
            _ => None,
        }
    };
    if pair(0)? != true || pair(2)? || pair(4)? || pair(6)? {
        return None;
    }
    // toggle: double width halves
    if lv[8] != lv[9] || lv[10] != lv[11] || lv[8] == lv[10] {
        return None;
    }
    let toggle = lv[8];
    let mut v = 0u32;
    for k in 0..16 {
        v = v << 1 | pair(12 + 2 * k)? as u32;
    }
    Some(Event { protocol: Protocol::Rc6Mode0, address: v >> 8, command: v & 0xff, repeat: false, toggle })
}
