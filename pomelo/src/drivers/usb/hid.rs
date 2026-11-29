// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! USB HID: report-descriptor parser, keyboards, mice and tablets.
//!
//! Every HID input interface becomes an evdev device (see `input`); key presses
//! are additionally translated to terminal bytes for the console, exactly like
//! the PS/2 keyboard.  Devices without a usable report descriptor fall back to
//! the boot protocol.  Descriptor and reports are untrusted: all field
//! positions are bounds-checked against the report actually received.

use super::input::{self, InputDev, EV_ABS, EV_KEY, EV_REL};
use super::xhci::Xhci;
use super::{Class, DevInfo, IfaceInfo, SlotId};
use crate::sync::Spinlock;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::any::Any;

const MAX_FIELDS: usize = 128;
const MAX_USAGES: usize = 256;

#[derive(Clone, Debug)]
struct Field {
    id: u8,
    /// Bit offset inside the report (after the report-id byte).
    off: u32,
    size: u32,
    count: u32,
    variable: bool,
    relative: bool,
    constant: bool,
    page: u16,
    usages: Vec<u16>,
    lmin: i32,
    lmax: i32,
}

#[rustfmt::skip]
const BOOT_KEYBOARD: &[u8] = &[
    0x05,0x01,0x09,0x06,0xA1,0x01,0x05,0x07,0x19,0xE0,0x29,0xE7,0x15,0x00,0x25,0x01,0x75,0x01,0x95,0x08,0x81,0x02,
    0x95,0x01,0x75,0x08,0x81,0x01,0x95,0x06,0x75,0x08,0x15,0x00,0x25,0x65,0x05,0x07,0x19,0x00,0x29,0x65,0x81,0x00,0xC0,
];
#[rustfmt::skip]
const BOOT_MOUSE: &[u8] = &[
    0x05,0x01,0x09,0x02,0xA1,0x01,0x09,0x01,0xA1,0x00,0x05,0x09,0x19,0x01,0x29,0x03,0x15,0x00,0x25,0x01,0x95,0x03,0x75,0x01,
    0x81,0x02,0x95,0x01,0x75,0x05,0x81,0x01,0x05,0x01,0x09,0x30,0x09,0x31,0x15,0x81,0x25,0x7F,0x75,0x08,0x95,0x02,0x81,0x06,0xC0,0xC0,
];

fn sign_extend(v: u32, bits: u32) -> i32 {
    if bits == 0 || bits >= 32 {
        return v as i32;
    }
    ((v << (32 - bits)) as i32) >> (32 - bits)
}

/// Parse the input items of a report descriptor.  Returns the fields and whether report ids are used.
fn parse_descriptor(d: &[u8]) -> (Vec<Field>, bool) {
    let mut fields = Vec::new();
    let (mut page, mut lmin, mut lmax, mut size, mut count, mut rid) = (0u16, 0i32, 0i32, 0u32, 0u32, 0u8);
    let mut usages: Vec<u16> = Vec::new();
    let (mut umin, mut umax) = (None, None);
    let mut offsets: Vec<(u8, u32)> = Vec::new();
    let mut has_ids = false;
    let mut pos = 0;
    while pos < d.len() {
        let b = d[pos];
        if b == 0xfe {
            pos += 3 + d.get(pos + 1).copied().unwrap_or(0) as usize;
            continue;
        }
        let len = match b & 3 {
            3 => 4,
            n => n as usize,
        };
        if pos + 1 + len > d.len() {
            break;
        }
        let mut raw = 0u32;
        for i in 0..len {
            raw |= (d[pos + 1 + i] as u32) << (8 * i);
        }
        let signed = sign_extend(raw, 8 * len as u32);
        let (ty, tag) = ((b >> 2) & 3, b >> 4);
        pos += 1 + len;
        match (ty, tag) {
            (1, 0) => page = raw as u16,
            (1, 1) => lmin = signed,
            (1, 2) => lmax = signed,
            (1, 7) => size = raw,
            (1, 8) => {
                rid = raw as u8;
                has_ids = true;
            }
            (1, 9) => count = raw,
            (2, 0) => {
                if usages.len() < MAX_USAGES {
                    usages.push(raw as u16)
                }
            }
            (2, 1) => umin = Some(raw as u16),
            (2, 2) => umax = Some(raw as u16),
            (0, 8) => {
                // Input item.
                let slot = match offsets.iter_mut().find(|o| o.0 == rid) {
                    Some(o) => o,
                    None => {
                        offsets.push((rid, 0));
                        offsets.last_mut().unwrap()
                    }
                };
                let total = size.saturating_mul(count);
                let off = slot.1;
                slot.1 = slot.1.saturating_add(total);
                if let (Some(lo), Some(hi)) = (umin, umax) {
                    if usages.is_empty() && hi >= lo {
                        usages.extend((lo..=hi).take(MAX_USAGES));
                    }
                }
                if raw & 1 == 0 && size > 0 && size <= 32 && count > 0 && count <= 4096 && total <= 1 << 15 && fields.len() < MAX_FIELDS {
                    fields.push(Field {
                        id: rid,
                        off,
                        size,
                        count,
                        variable: raw & 2 != 0,
                        relative: raw & 4 != 0,
                        constant: false,
                        page,
                        usages: usages.clone(),
                        lmin,
                        lmax,
                    });
                }
            }
            _ => {}
        }
        if ty == 0 {
            // Local items do not survive a main item.
            usages.clear();
            umin = None;
            umax = None;
        }
    }
    let _ = fields.iter().map(|f| f.constant).count();
    (fields, has_ids)
}

/// HID usage (keyboard page) -> Linux KEY_* code (the table of the Linux HID core).
pub(crate) fn usage_to_key(u: u16) -> u16 {
    #[rustfmt::skip]
    const LETTERS: [u16; 26] = [30, 48, 46, 32, 18, 33, 34, 35, 23, 36, 37, 38, 50, 49, 24, 25, 16, 19, 31, 20, 22, 47, 17, 45, 21, 44];
    match u {
        4..=29 => LETTERS[(u - 4) as usize],
        30..=38 => u - 28,
        39 => 11,
        40 => 28,
        41 => 1,
        42 => 14,
        43 => 15,
        44 => 57,
        45 => 12,
        46 => 13,
        47 => 26,
        48 => 27,
        49 | 50 => 43,
        51 => 39,
        52 => 40,
        53 => 41,
        54 => 51,
        55 => 52,
        56 => 53,
        57 => 58,
        58..=67 => u + 1,
        68 => 87,
        69 => 88,
        70 => 99,
        71 => 70,
        72 => 119,
        73 => 110,
        74 => 102,
        75 => 104,
        76 => 111,
        77 => 107,
        78 => 109,
        79 => 106,
        80 => 105,
        81 => 108,
        82 => 103,
        83 => 69,
        84 => 98,
        85 => 55,
        86 => 74,
        87 => 78,
        88 => 96,
        89..=91 => u - 89 + 79,
        92..=94 => u - 92 + 75,
        95..=97 => u - 95 + 71,
        98 => 82,
        99 => 83,
        100 => 86,
        101 => 127,
        102 => 116,
        103 => 117,
        224 => 29,
        225 => 42,
        226 => 56,
        227 => 125,
        228 => 97,
        229 => 54,
        230 => 100,
        231 => 126,
        _ => 0,
    }
}

const BTN_MOUSE: u16 = 0x110;

struct State {
    /// Currently pressed Linux key codes of the keyboard page (bitmap).
    pressed: [u8; 32],
    array_keys: Vec<u16>,
    buttons: u32,
    abs_last: [Option<i32>; 4],
    caps: bool,
}

pub struct Hid {
    dev: Arc<InputDev>,
    fields: Vec<Field>,
    has_ids: bool,
    state: Spinlock<State>,
    keyboard: bool,
}

fn field_value(payload: &[u8], bit: u32, size: u32) -> Option<u32> {
    let end = bit.checked_add(size)?;
    if end as usize > payload.len() * 8 {
        return None;
    }
    let mut v = 0u64;
    for i in 0..size {
        let b = bit + i;
        if payload[(b / 8) as usize] >> (b % 8) & 1 != 0 {
            v |= 1 << i;
        }
    }
    Some(v as u32)
}

pub fn bind(hc: &mut Xhci, id: SlotId, _gen: u32, info: &DevInfo, iface: &IfaceInfo) -> Option<Arc<dyn Class>> {
    let phys = alloc::format!("usb-xhci{}-{}/input{}", hc.index, id, iface.number);
    let (hid, ep) = build(info, iface, phys, &mut |rt, req, val, idx, buf| hc.control(id, rt, req, val, idx, buf).ok())?;
    let hid: Arc<dyn Class> = hid;
    hc.start_continuous(id, ep, hid.clone()).ok()?;
    Some(hid)
}

/// Host-controller independent part of binding an interface: fetch and parse the report descriptor (`ctl` performs a
/// control request on endpoint 0: request type, request, value, index, buffer; returns the byte count), register the
/// evdev device and return the decoder with the interrupt IN endpoint address it must be fed from.
pub fn build(info: &DevInfo, iface: &IfaceInfo, phys: alloc::string::String, ctl: &mut dyn FnMut(u8, u8, u16, u16, &mut [u8]) -> Option<usize>) -> Option<(Arc<Hid>, u8)> {
    let ep = iface.eps.iter().find(|e| e.attrs & 3 == 3 && e.addr & 0x80 != 0)?;
    let mut desc = alloc::vec![0u8; (iface.hid_report_len as usize).clamp(0, 4096)];
    let got = if desc.is_empty() { 0 } else { ctl(0x81, 6, 0x2200, iface.number as u16, &mut desc).unwrap_or(0) };
    desc.truncate(got);
    let (mut fields, mut has_ids) = parse_descriptor(&desc);
    if fields.is_empty() && iface.subclass == 1 && (iface.proto == 1 || iface.proto == 2) {
        // Boot protocol with the standard report layout.
        let _ = ctl(0x21, 0x0b, 0, iface.number as u16, &mut []);
        (fields, has_ids) = parse_descriptor(if iface.proto == 1 { BOOT_KEYBOARD } else { BOOT_MOUSE });
    }
    if fields.is_empty() {
        return None;
    }
    let _ = ctl(0x21, 0x0a, 0, iface.number as u16, &mut []); // SET_IDLE(0): report changes only

    let name = {
        let mut n = alloc::string::String::new();
        if !info.manufacturer.is_empty() {
            n.push_str(&info.manufacturer);
            n.push(' ');
        }
        n.push_str(if info.product.is_empty() { "USB HID" } else { &info.product });
        n
    };
    let mut dev = InputDev::new(&name, info.vid, info.pid, info.bcd, phys);
    let mut keyboard = false;
    for f in fields.iter().filter(|f| !f.constant) {
        for (i, &u) in f.usages.iter().enumerate().take(f.count as usize) {
            match (f.page, u) {
                (7, _) if u >= 4 || f.variable => {
                    let k = usage_to_key(u);
                    if k != 0 {
                        dev.add_key(k);
                        keyboard = true;
                    }
                }
                (9, n) if (1..=16).contains(&n) => dev.add_key(BTN_MOUSE + n - 1),
                // Digitizer tip switch (touch tablets such as VirtualBox's multi-touch one): the first contact acts as the left button.
                (13, 0x42) => dev.add_key(BTN_MOUSE),
                (1, 0x30) | (1, 0x31) => {
                    let code = (u - 0x30) as u16;
                    if f.relative {
                        dev.add_rel(code);
                    } else {
                        dev.add_abs(code, f.lmin, f.lmax);
                    }
                    dev.pointer = true;
                }
                (1, 0x38) => {
                    if f.relative {
                        dev.add_rel(8)
                    }
                }
                (12, 0x238) => dev.add_rel(6),
                _ => {}
            }
            let _ = i;
        }
        // Array fields (keyboard keys) list their range, not per-slot usages.
        if f.page == 7 && !f.variable {
            for u in 4..=0x73u16.min(0xe7) {
                if f.usages.contains(&u) || f.usages.is_empty() {
                    let k = usage_to_key(u);
                    if k != 0 {
                        dev.add_key(k);
                        keyboard = true;
                    }
                }
            }
        }
    }
    if dev.ev_bits & ((1 << EV_KEY) | (1 << EV_REL) | (1 << EV_ABS)) == 0 {
        return None;
    }
    let (dev, index) = dev.register();
    println!("usb: input device \"{}\" -> /dev/input/event{}{}", dev.name, index, if keyboard { " (keyboard, console)" } else { "" });
    let hid = Arc::new(Hid {
        dev,
        fields,
        has_ids,
        state: Spinlock::new(State { pressed: [0; 32], array_keys: Vec::new(), buttons: 0, abs_last: [None; 4], caps: false }),
        keyboard,
    });
    Some((hid, ep.addr))
}

impl Class for Hid {
    fn removed(&self) {
        self.dev.remove();
    }

    fn data(&self, _hc: &mut Xhci, _slot: SlotId, _dci: usize, data: &[u8]) {
        self.report(data);
    }

    fn driver_name(&self) -> &'static str {
        "usbhid"
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl Hid {
    /// One key changed state: event plus bookkeeping (and the console byte on a press).
    fn key_change(&self, st: &mut State, k: u16, down: bool, any: &mut bool) {
        let (byte, bit) = (k as usize / 8, 1u8 << (k % 8));
        if k >= 256 || (st.pressed[byte] & bit != 0) == down {
            return;
        }
        if down {
            st.pressed[byte] |= bit;
        } else {
            st.pressed[byte] &= !bit;
        }
        self.dev.event(EV_KEY, k, down as i32);
        *any = true;
        if down && self.keyboard {
            if k == 1 {
                crate::splash::key_esc();
            }
            let snapshot = st.pressed;
            console_key(k, &snapshot, &mut st.caps);
        }
    }

    pub fn report(&self, data: &[u8]) {
        let (rid, payload) = if self.has_ids {
            match data.split_first() {
                Some((&r, rest)) => (r, rest),
                None => return,
            }
        } else {
            (0, data)
        };
        let mut st = self.state.lock();
        let mut any = false;
        // Keys held according to array fields in this report, in report order.
        let mut array_now: Vec<u16> = Vec::new();
        let mut saw_array = false;
        for f in self.fields.iter().filter(|f| f.id == rid) {
            for i in 0..f.count {
                let Some(raw) = field_value(payload, f.off + i * f.size, f.size) else { break };
                let usage = if f.variable { f.usages.get(i as usize).or(f.usages.last()).copied() } else { None };
                match (f.page, f.variable) {
                    (7, true) => {
                        if let Some(u) = usage {
                            let k = usage_to_key(u);
                            if k != 0 {
                                self.key_change(&mut st, k, raw != 0, &mut any);
                            }
                        }
                    }
                    (7, false) => {
                        saw_array = true;
                        // Array: the value is the usage itself; 1..3 are rollover errors.
                        let u = raw as u16;
                        if u >= 4 && (f.usages.is_empty() || f.usages.contains(&u)) {
                            let k = usage_to_key(u);
                            if k != 0 && !array_now.contains(&k) && array_now.len() < 32 {
                                array_now.push(k);
                            }
                        }
                    }
                    (9, true) | (13, true) => {
                        let usage = if f.page == 13 { usage.filter(|&u| u == 0x42).map(|_| 1) } else { usage };
                        if let Some(n) = usage.filter(|n| (1..=16).contains(n)) {
                            let bit = 1u32 << (n - 1);
                            let down = raw != 0;
                            if (st.buttons & bit != 0) != down {
                                st.buttons = if down { st.buttons | bit } else { st.buttons & !bit };
                                self.dev.event(EV_KEY, BTN_MOUSE + n - 1, down as i32);
                                any = true;
                            }
                        }
                    }
                    (1, true) | (12, true) => {
                        let Some(u) = usage else { continue };
                        let v = if f.lmin < 0 { sign_extend(raw, f.size) } else { raw as i32 };
                        match (f.page, u, f.relative) {
                            (1, 0x30 | 0x31, true) | (1, 0x38, true) | (12, 0x238, true) => {
                                if v != 0 {
                                    let code = match u {
                                        0x30 => 0,
                                        0x31 => 1,
                                        0x38 => 8,
                                        _ => 6,
                                    };
                                    self.dev.event(EV_REL, code, v);
                                    any = true;
                                }
                            }
                            (1, 0x30 | 0x31, false) => {
                                let ax = (u - 0x30) as usize;
                                if st.abs_last[ax] != Some(v) {
                                    st.abs_last[ax] = Some(v);
                                    self.dev.event(EV_ABS, ax as u16, v);
                                    any = true;
                                }
                            }
                            _ => {}
                        }
                    }
                    _ => {}
                }
            }
        }
        if saw_array {
            // Releases first, then presses (the order of the Linux HID core).
            let old = core::mem::take(&mut st.array_keys);
            for &k in old.iter().filter(|k| !array_now.contains(k)) {
                self.key_change(&mut st, k, false, &mut any);
            }
            for &k in array_now.iter().filter(|k| !old.contains(k)) {
                self.key_change(&mut st, k, true, &mut any);
            }
            st.array_keys = array_now;
        }
        drop(st);
        if any {
            self.dev.sync();
        }
    }
}

/// Translate a pressed Linux key code into terminal bytes for the console.
fn console_key(k: u16, down: &[u8; 32], caps: &mut bool) {
    let is = |c: usize| down[c / 8] >> (c % 8) & 1 != 0;
    let (shift, ctrl, alt) = (is(42) || is(54), is(29) || is(97), is(56) || is(100));
    #[rustfmt::skip]
    const PLAIN: &[(u16, u8, u8)] = &[
        (2, b'1', b'!'), (3, b'2', b'@'), (4, b'3', b'#'), (5, b'4', b'$'), (6, b'5', b'%'), (7, b'6', b'^'),
        (8, b'7', b'&'), (9, b'8', b'*'), (10, b'9', b'('), (11, b'0', b')'), (12, b'-', b'_'), (13, b'=', b'+'),
        (14, 0x7f, 0x7f), (15, b'\t', b'\t'), (26, b'[', b'{'), (27, b']', b'}'), (28, b'\r', b'\r'),
        (39, b';', b':'), (40, b'\'', b'"'), (41, b'`', b'~'), (43, b'\\', b'|'), (51, b',', b'<'), (52, b'.', b'>'),
        (53, b'/', b'?'), (57, b' ', b' '), (1, 27, 27), (86, b'\\', b'|'),
        (98, b'/', b'/'), (55, b'*', b'*'), (74, b'-', b'-'), (78, b'+', b'+'), (96, b'\r', b'\r'),
        (79, b'1', b'1'), (80, b'2', b'2'), (81, b'3', b'3'), (75, b'4', b'4'), (76, b'5', b'5'), (77, b'6', b'6'),
        (71, b'7', b'7'), (72, b'8', b'8'), (73, b'9', b'9'), (82, b'0', b'0'), (83, b'.', b'.'),
    ];
    const LETTER_KEYS: &[(u16, u8)] = &[
        (30, b'a'), (48, b'b'), (46, b'c'), (32, b'd'), (18, b'e'), (33, b'f'), (34, b'g'), (35, b'h'), (23, b'i'), (36, b'j'),
        (37, b'k'), (38, b'l'), (50, b'm'), (49, b'n'), (24, b'o'), (25, b'p'), (16, b'q'), (19, b'r'), (31, b's'), (20, b't'),
        (22, b'u'), (47, b'v'), (17, b'w'), (45, b'x'), (21, b'y'), (44, b'z'),
    ];
    if k == 58 {
        *caps = !*caps;
        return;
    }
    let seq: Option<&[u8]> = match k {
        103 => Some(b"\x1b[A"),
        108 => Some(b"\x1b[B"),
        106 => Some(b"\x1b[C"),
        105 => Some(b"\x1b[D"),
        102 => Some(b"\x1b[H"),
        107 => Some(b"\x1b[F"),
        111 => Some(b"\x1b[3~"),
        110 => Some(b"\x1b[2~"),
        104 => Some(b"\x1b[5~"),
        109 => Some(b"\x1b[6~"),
        _ => None,
    };
    if let Some(s) = seq {
        super::console_push(s);
        return;
    }
    let mut ch = if let Some(&(_, c)) = LETTER_KEYS.iter().find(|e| e.0 == k) {
        if shift != *caps { c.to_ascii_uppercase() } else { c }
    } else if let Some(&(_, a, b)) = PLAIN.iter().find(|e| e.0 == k) {
        if shift { b } else { a }
    } else {
        return;
    };
    if ctrl {
        match ch.to_ascii_uppercase() {
            c @ b'@'..=b'_' => ch = c - b'@',
            b' ' => ch = 0,
            _ => {}
        }
    }
    if alt {
        super::console_push(&[0x1b, ch]);
    } else {
        super::console_push(&[ch]);
    }
}

#[allow(dead_code)]
fn _link(_: &input::AbsInfo) {}

/// Self-test: feed truncated, bit-flipped and random report descriptors to the parser
/// and random reports to the decoder; the point is that nothing panics.
pub fn selftest(rounds: u32) -> (u32, u32) {
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let (mut descs, mut reports) = (0, 0);
    for round in 0..rounds {
        let base: &[u8] = if round % 2 == 0 { BOOT_KEYBOARD } else { BOOT_MOUSE };
        let mut d = base.to_vec();
        match next() % 4 {
            0 => d.truncate((next() as usize) % (d.len() + 1)),
            1 => {
                for _ in 0..1 + next() % 4 {
                    let i = (next() as usize) % d.len();
                    d[i] ^= 1 << (next() % 8);
                }
            }
            2 => d = (0..(next() % 300)).map(|_| next() as u8).collect(),
            _ => {
                let i = (next() as usize) % d.len();
                d[i] = 0xff; // long-item / maximum-size prefixes
            }
        }
        let (fields, has_ids) = parse_descriptor(&d);
        descs += 1;
        let hid = Hid {
            dev: Arc::new(InputDev::new("selftest", 0, 0, 0, alloc::string::String::new())),
            fields,
            has_ids,
            state: Spinlock::new(State { pressed: [0; 32], array_keys: Vec::new(), buttons: 0, abs_last: [None; 4], caps: false }),
            keyboard: false,
        };
        for _ in 0..8 {
            let len = (next() % 70) as usize;
            let rep: Vec<u8> = (0..len).map(|_| next() as u8).collect();
            hid.report(&rep);
            reports += 1;
        }
    }
    (descs, reports)
}

/// Standard absolute pointer ("USB tablet": QEMU usb-tablet, VirtualBox USB Tablet): 3 buttons, X/Y 0..32767, wheel.
#[rustfmt::skip]
const TABLET: &[u8] = &[
    0x05, 0x01, 0x09, 0x02, 0xa1, 0x01, 0x09, 0x01, 0xa1, 0x00, 0x05, 0x09, 0x19, 0x01, 0x29, 0x03, 0x15, 0x00, 0x25, 0x01,
    0x95, 0x03, 0x75, 0x01, 0x81, 0x02, 0x95, 0x01, 0x75, 0x05, 0x81, 0x01, 0x05, 0x01, 0x09, 0x30, 0x09, 0x31, 0x15, 0x00,
    0x26, 0xff, 0x7f, 0x35, 0x00, 0x46, 0xff, 0x7f, 0x75, 0x10, 0x95, 0x02, 0x81, 0x02, 0x05, 0x01, 0x09, 0x38, 0x15, 0x81,
    0x25, 0x7f, 0x35, 0x00, 0x45, 0x00, 0x75, 0x08, 0x95, 0x01, 0x81, 0x06, 0xc0, 0xc0,
];

/// `usb.selftest=parse`, second part: known reports must decode to the expected state (boot keyboard, boot mouse,
/// absolute tablet).  Returns false and logs the first mismatch.
pub fn selftest_decode() -> bool {
    fn mk(desc: &[u8], keyboard: bool) -> Hid {
        let (fields, has_ids) = parse_descriptor(desc);
        Hid {
            dev: Arc::new(InputDev::new("selftest", 0, 0, 0, alloc::string::String::new())),
            fields,
            has_ids,
            state: Spinlock::new(State { pressed: [0; 32], array_keys: Vec::new(), buttons: 0, abs_last: [None; 4], caps: false }),
            keyboard,
        }
    }
    let mut ok = true;
    // Boot keyboard: left shift + 's' (HID 0x16 = KEY_S 31), then release.
    let k = mk(BOOT_KEYBOARD, false);
    k.report(&[0x02, 0, 0x16, 0, 0, 0, 0, 0]);
    {
        let st = k.state.lock();
        let down = |c: usize| st.pressed[c / 8] >> (c % 8) & 1 != 0;
        if !(down(31) && down(42)) {
            println!("usb selftest: boot keyboard report not decoded");
            ok = false;
        }
    }
    k.report(&[0, 0, 0, 0, 0, 0, 0, 0]);
    if k.state.lock().pressed.iter().any(|&b| b != 0) {
        println!("usb selftest: boot keyboard release not decoded");
        ok = false;
    }
    // Boot mouse: left+right button down.
    let m = mk(BOOT_MOUSE, false);
    m.report(&[0x03, 5, 0xfd]);
    if m.state.lock().buttons != 3 {
        println!("usb selftest: boot mouse buttons not decoded");
        ok = false;
    }
    // Tablet: left button, X = 0x4000, Y = 32767.
    let t = mk(TABLET, false);
    if t.fields.iter().filter(|f| f.page == 1 && !f.relative && (f.lmax == 0x7fff)).count() == 0 {
        println!("usb selftest: tablet descriptor has no 0..32767 absolute field");
        ok = false;
    }
    t.report(&[1, 0x00, 0x40, 0xff, 0x7f, 0]);
    let st = t.state.lock();
    if st.buttons != 1 || st.abs_last[0] != Some(0x4000) || st.abs_last[1] != Some(0x7fff) {
        println!("usb selftest: tablet report not decoded (buttons {} abs {:?})", st.buttons, st.abs_last);
        ok = false;
    }
    ok
}
