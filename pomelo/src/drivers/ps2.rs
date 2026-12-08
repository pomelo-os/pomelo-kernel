// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! PS/2 keyboard and mouse (i8042 controller): evdev devices plus the text console.
//!
//! The controller is serviced from IRQ1/IRQ12 (when routed) and from the timer
//! tick.  Scan codes (set 1 as the controller translates them, or raw set 2
//! with `i8042.direct`) become Linux `KEY_*` codes through the tables atkbd
//! uses (data taken from drivers/input/keyboard/atkbd.c, GPL-2.0); those feed
//! `/dev/input/eventN` and, unless a graphical client owns the display, the
//! tty as the bytes a terminal would receive.  The mouse (aux port) is probed
//! for the IntelliMouse (wheel) and Explorer (5 button) protocols and reports
//! relative events.  Every byte comes from hardware or a hypervisor and is
//! treated as hostile: decoders are bounded and resynchronise on garbage.

use super::input::{self, InputHandle, InputInfo, OutputSink};
use crate::arch::cpu::{inb, outb};
use crate::arch::pic;
use crate::sync::Spinlock;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};

const DATA: u16 = 0x60;
const STATUS: u16 = 0x64;
const STATUS_OUTPUT_FULL: u8 = 0x01;
const STATUS_INPUT_FULL: u8 = 0x02;
const STATUS_AUX_DATA: u8 = 0x20;
/// Parity or timeout error flagged by the controller: the byte is garbage.
const STATUS_ERROR: u8 = 0xc0;
const BUS_I8042: u16 = 0x11;

const CTR_KBD_IRQ: u8 = 0x01;
const CTR_AUX_IRQ: u8 = 0x02;
const CTR_KBD_OFF: u8 = 0x10;
const CTR_AUX_OFF: u8 = 0x20;
const CTR_XLATE: u8 = 0x40;

const MOD_SHIFT: u8 = 1;
const MOD_CTRL: u8 = 2;
const MOD_ALT: u8 = 4;

static MODIFIERS: AtomicU8 = AtomicU8::new(0);
static CAPS_LOCK: AtomicBool = AtomicBool::new(false);
/// The previous byte was the 0xE0 prefix of an extended key.
static EXTENDED: AtomicBool = AtomicBool::new(false);

#[rustfmt::skip]
static PLAIN: [u8; 58] = [
    0, 27, b'1', b'2', b'3', b'4', b'5', b'6', b'7', b'8', b'9', b'0', b'-', b'=', 0x7f, b'\t',
    b'q', b'w', b'e', b'r', b't', b'y', b'u', b'i', b'o', b'p', b'[', b']', b'\r', 0,
    b'a', b's', b'd', b'f', b'g', b'h', b'j', b'k', b'l', b';', b'\'', b'`', 0, b'\\',
    b'z', b'x', b'c', b'v', b'b', b'n', b'm', b',', b'.', b'/', 0, b'*', 0, b' ',
];

#[rustfmt::skip]
static SHIFTED: [u8; 58] = [
    0, 27, b'!', b'@', b'#', b'$', b'%', b'^', b'&', b'*', b'(', b')', b'_', b'+', 0x7f, b'\t',
    b'Q', b'W', b'E', b'R', b'T', b'Y', b'U', b'I', b'O', b'P', b'{', b'}', b'\r', 0,
    b'A', b'S', b'D', b'F', b'G', b'H', b'J', b'K', b'L', b':', b'"', b'~', 0, b'|',
    b'Z', b'X', b'C', b'V', b'B', b'N', b'M', b'<', b'>', b'?', 0, b'*', 0, b' ',
];


// ---------------------------------------------------------------------------
// Scan code tables (atkbd.c): set 2 -> KEY_*, and the 8042's set 1 -> set 2 inverse.
// ---------------------------------------------------------------------------

/// Set 2 scan code (+0x80 when E0-prefixed) to evdev key code; 0 = none.
#[rustfmt::skip]
static SET2_KEY: [u8; 256] = [
      0, 67, 65, 63, 61, 59, 60, 88,183, 68, 66, 64, 62, 15, 41,117,
    184, 56, 42, 93, 29, 16,  2,  0,185,  0, 44, 31, 30, 17,  3,  0,
    186, 46, 45, 32, 18,  5,  4, 95,187, 57, 47, 33, 20, 19,  6,183,
    188, 49, 48, 35, 34, 21,  7,184,189,  0, 50, 36, 22,  8,  9,185,
    190, 51, 37, 23, 24, 11, 10,  0,191, 52, 53, 38, 39, 25, 12,  0,
    192, 89, 40,  0, 26, 13,  0,193, 58, 54, 28, 27,  0, 43,  0,194,
      0, 86, 91, 90, 92,  0, 14, 94,  0, 79,124, 75, 71,121,  0,  0,
     82, 83, 80, 76, 77, 72,  1, 69, 87, 78, 81, 74, 55, 73, 70, 99,
      0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
    217,100,  0,  0, 97,165,  0,  0,156,  0,  0,  0,  0,  0,  0,125,
    173,114,  0,113,  0,  0,  0,126,128,  0,  0,140,  0,  0,  0,127,
    159,  0,115,  0,164,  0,  0,116,158,  0,172,166,  0,  0,  0,142,
    157,  0,  0,  0,  0,  0,  0,  0,155,  0, 98,  0,  0,163,  0,  0,
    226,  0,  0,  0,  0,  0,  0,  0,  0,  0, 96,  0,  0,  0,143,  0,
      0,  0,  0,  0,  0,  0,  0,  0,  0,107,  0,105,102,  0,  0,112,
    110,111,108,112,106,103,  0,119,  0,118,109,  0, 99,104,119,  0,
];

/// What the 8042 turned a set 2 code into (set 1 make code) -> the set 2 code.
#[rustfmt::skip]
static UNXLATE: [u8; 128] = [
      0,118, 22, 30, 38, 37, 46, 54, 61, 62, 70, 69, 78, 85,102, 13,
     21, 29, 36, 45, 44, 53, 60, 67, 68, 77, 84, 91, 90, 20, 28, 27,
     35, 43, 52, 51, 59, 66, 75, 76, 82, 14, 18, 93, 26, 34, 33, 42,
     50, 49, 58, 65, 73, 74, 89,124, 17, 41, 88,  5,  6,  4, 12,  3,
     11,  2, 10,  1,  9,119,126,108,117,125,123,107,115,116,121,105,
    114,122,112,113,127, 96, 97,120,  7, 15, 23, 31, 39, 47, 55, 63,
     71, 79, 86, 94,  8, 16, 24, 32, 40, 48, 56, 64, 72, 80, 87,111,
     19, 25, 57, 81, 83, 92, 95, 98, 99,100,101,103,104,106,109,110,
];

const KEY_PAUSE: u16 = 119;
const KEY_CAPSLOCK: u16 = 58;
const BTN_LEFT: u16 = 0x110;
const BTN_RIGHT: u16 = 0x111;
const BTN_MIDDLE: u16 = 0x112;
const BTN_SIDE: u16 = 0x113;
const BTN_EXTRA: u16 = 0x114;
const REL_X: u16 = 0;
const REL_Y: u16 = 1;
const REL_WHEEL: u16 = 8;

// ---------------------------------------------------------------------------
// Controller access (all bounded: a dead or absent controller must not hang boot).
// ---------------------------------------------------------------------------

fn deadline(ms: u64) -> u64 {
    pic::now_ns().saturating_add(ms * 1_000_000)
}

fn wait_input_clear() -> bool {
    let end = deadline(50);
    loop {
        // SAFETY: reading the i8042 status port has no side effects.
        if unsafe { inb(STATUS) } & STATUS_INPUT_FULL == 0 {
            return true;
        }
        if pic::now_ns() > end {
            return false;
        }
    }
}

fn send_cmd(c: u8) -> bool {
    if !wait_input_clear() {
        return false;
    }
    // SAFETY: i8042 command port; callers only send documented controller commands.
    unsafe { outb(STATUS, c) };
    true
}

fn send_data(d: u8) -> bool {
    if !wait_input_clear() {
        return false;
    }
    // SAFETY: i8042 data port (device byte or command argument).
    unsafe { outb(DATA, d) };
    true
}

/// Next byte from either port within `ms` milliseconds.
fn read_byte(ms: u64) -> Option<u8> {
    let end = deadline(ms);
    loop {
        // SAFETY: status and data reads of the i8042; data is consumed on purpose.
        unsafe {
            if inb(STATUS) & STATUS_OUTPUT_FULL != 0 {
                return Some(inb(DATA));
            }
        }
        if pic::now_ns() > end {
            return None;
        }
    }
}

fn flush() {
    for _ in 0..64 {
        // SAFETY: as in `read_byte`.
        unsafe {
            if inb(STATUS) & STATUS_OUTPUT_FULL == 0 {
                return;
            }
            inb(DATA);
        }
    }
}

fn read_config() -> Option<u8> {
    flush();
    if !send_cmd(0x20) {
        return None;
    }
    read_byte(100)
}

fn write_config(v: u8) -> bool {
    send_cmd(0x60) && send_data(v)
}

/// Send `b` to the keyboard or (via 0xD4) the mouse and wait for its ACK; retries on 0xFE.
fn device_write(aux: bool, b: u8) -> bool {
    for _ in 0..3 {
        if aux && !send_cmd(0xd4) {
            return false;
        }
        if !send_data(b) {
            return false;
        }
        loop {
            match read_byte(150) {
                Some(0xfa) => return true,
                Some(0xfe) => break, // resend request
                Some(_) => continue, // stale or unrelated byte
                None => return false,
            }
        }
    }
    false
}

// ---------------------------------------------------------------------------
// Driver state.
// ---------------------------------------------------------------------------

static PRESENT: AtomicBool = AtomicBool::new(false);
static AUX: AtomicBool = AtomicBool::new(false);
static DIRECT: AtomicBool = AtomicBool::new(false);
static NO_AUX: AtomicBool = AtomicBool::new(false);
/// `i8042.off`: leave the controller alone (no PS/2 devices, e.g. for USB tests that count event nodes).
static OFF: AtomicBool = AtomicBool::new(false);
static SELFTEST: AtomicBool = AtomicBool::new(false);
/// LED mask the keyboard should show (PS/2 bit layout: 1 scroll, 2 num, 4 caps).
static LED_WANT: AtomicU8 = AtomicU8::new(0);

/// Parse `i8042.direct` (controller does not translate: raw set 2) and `i8042.noaux`.
pub fn set_options(cmdline: &str) {
    for w in cmdline.split_ascii_whitespace() {
        match w {
            "i8042.off" => OFF.store(true, Ordering::Relaxed),
            "ps2.selftest" => SELFTEST.store(true, Ordering::Relaxed),
            "i8042.direct" => DIRECT.store(true, Ordering::Relaxed),
            "i8042.noaux" => NO_AUX.store(true, Ordering::Relaxed),
            "i8042.stormtest" => crate::arch::apic::STORM_TEST.store(true, Ordering::Relaxed),
            _ => {}
        }
    }
}

/// An aux port with a mouse behind it was found.
pub fn has_aux() -> bool {
    AUX.load(Ordering::Relaxed)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Led {
    Idle,
    /// 0xED sent at this time (ns), waiting for the ACK to send the mask.
    Cmd(u64),
    /// Mask sent, waiting for the final ACK.
    Mask(u64),
}

struct Kbd {
    direct: bool,
    ext: bool,
    /// Set 2 break prefix (0xF0) seen.
    brk: bool,
    /// Bytes left of a Pause (E1) sequence to swallow.
    skip: u8,
    pause_first: bool,
    pause_press: bool,
    down: [u64; 4],
    led: Led,
    led_cur: u8,
}

impl Kbd {
    fn key(&mut self, code: u16, release: bool, out: &mut Vec<(u16, i32)>) {
        if code == 0 || code > 255 {
            return;
        }
        let (w, b) = (code as usize / 64, code % 64);
        let was = self.down[w] >> b & 1 != 0;
        if release {
            if was {
                self.down[w] &= !(1 << b);
                out.push((code, 0));
            }
        } else {
            self.down[w] |= 1 << b;
            // A make code for a key that is down is the keyboard's typematic repeat.
            out.push((code, if was { 2 } else { 1 }));
        }
    }

    fn byte(&mut self, b: u8, out: &mut Vec<(u16, i32)>) {
        // Pause: E1 1D 45 E1 9D C5 (set 1) or E1 14 77 E1 F0 14 F0 77 (set 2); only the
        // make part is a key press, the second half is swallowed.
        if self.skip > 0 {
            self.skip -= 1;
            if self.pause_first {
                self.pause_first = false;
                if self.direct && b == 0xf0 {
                    self.pause_press = false;
                    self.skip = 3;
                } else if !self.direct && b & 0x80 != 0 {
                    self.pause_press = false;
                }
            }
            if self.skip == 0 && self.pause_press {
                self.key(KEY_PAUSE, false, out);
                self.key(KEY_PAUSE, true, out);
            }
            return;
        }
        match b {
            0xfa => {
                self.led_ack();
                return;
            }
            0xfe => {
                self.led = Led::Idle; // NAK: give up on this LED update, retried on the next tick
                return;
            }
            0xe0 => {
                self.ext = true;
                return;
            }
            0xe1 => {
                self.skip = 2;
                self.pause_first = true;
                self.pause_press = true;
                return;
            }
            _ => {}
        }
        let ext = core::mem::replace(&mut self.ext, false);
        if self.direct {
            match b {
                0xf0 => {
                    self.brk = true;
                    self.ext = ext; // E0 F0 xx: the prefix still applies
                    return;
                }
                0x00 | 0xaa | 0xfc | 0xfd | 0xff => {
                    self.brk = false;
                    return; // overrun, BAT, error: no key
                }
                _ => {}
            }
            let release = core::mem::replace(&mut self.brk, false);
            let code = match b {
                0x83 if !ext => 65, // F7 is out of the table's range
                0x84 if !ext => 99, // Alt+SysRq
                0..=0x7f => SET2_KEY[b as usize | if ext { 0x80 } else { 0 }] as u16,
                _ => 0,
            };
            self.key(code, release, out);
        } else {
            if matches!(b, 0x00 | 0xff) {
                return; // overrun
            }
            let release = b & 0x80 != 0;
            let sc2 = UNXLATE[(b & 0x7f) as usize] as usize;
            let code = SET2_KEY[sc2 | if ext { 0x80 } else { 0 }] as u16;
            self.key(code, release, out);
        }
    }

    fn led_ack(&mut self) {
        let now = pic::now_ns();
        match self.led {
            Led::Cmd(_) => {
                if wait_input_clear() {
                    // SAFETY: argument byte of the "set LEDs" keyboard command.
                    unsafe { outb(DATA, self.led_cur) };
                    self.led = Led::Mask(now);
                } else {
                    self.led = Led::Idle;
                }
            }
            Led::Mask(_) => self.led = Led::Idle,
            Led::Idle => {}
        }
    }

    /// Start or time out an LED update; never blocks (the ACKs arrive through `byte`).
    fn led_step(&mut self) {
        let now = pic::now_ns();
        match self.led {
            Led::Cmd(t) | Led::Mask(t) if now.saturating_sub(t) > 200_000_000 => self.led = Led::Idle,
            Led::Idle => {
                let want = LED_WANT.load(Ordering::Relaxed);
                // SAFETY: status read, then the keyboard command 0xED when the input buffer is free.
                if want != self.led_cur && unsafe { inb(STATUS) } & STATUS_INPUT_FULL == 0 {
                    self.led_cur = want;
                    unsafe { outb(DATA, 0xed) };
                    self.led = Led::Cmd(now);
                }
            }
            _ => {}
        }
    }
}

struct Mouse {
    /// 0 plain, 3 IntelliMouse (wheel), 4 Explorer (wheel + 2 buttons).
    id: u8,
    buf: [u8; 4],
    len: usize,
    last_ns: u64,
}

struct Packet {
    buttons: u8,
    dx: i32,
    dy: i32,
    wheel: i32,
}

impl Mouse {
    fn size(&self) -> usize {
        if self.id == 0 { 3 } else { 4 }
    }

    fn byte(&mut self, b: u8, now: u64, out: &mut Vec<Packet>) {
        // A packet that stalls for half a second is stale: start over.
        if self.len > 0 && now.saturating_sub(self.last_ns) > 500_000_000 {
            self.len = 0;
        }
        // The first byte always has bit 3 set; anything else is out of sync.  ACKs/NAKs and the
        // reset report (0xAA 0x00) of a hot-plugged mouse are dropped the same way.
        if self.len == 0 && (b & 0x08 == 0 || matches!(b, 0xfa | 0xfe | 0xaa)) {
            return;
        }
        self.last_ns = now;
        self.buf[self.len] = b;
        self.len += 1;
        if self.len < self.size() {
            return;
        }
        self.len = 0;
        let p = self.buf;
        let dx = p[1] as i32 - ((p[0] as i32) << 4 & 0x100);
        let dy = -(p[2] as i32 - ((p[0] as i32) << 3 & 0x100));
        let (mut buttons, mut wheel) = (p[0] & 7, 0);
        match self.id {
            3 => wheel = -(p[3] as i8 as i32),
            4 => {
                wheel = (p[3] & 8) as i32 - (p[3] & 7) as i32;
                buttons |= (p[3] >> 4 & 3) << 3;
            }
            _ => {}
        }
        // Overflowed deltas carry no usable magnitude.
        let ovf = p[0] & 0xc0 != 0;
        out.push(Packet { buttons, dx: if ovf { 0 } else { dx }, dy: if ovf { 0 } else { dy }, wheel });
    }
}

struct Hw {
    kbd: Kbd,
    mouse: Option<Mouse>,
}

static HW: Spinlock<Hw> = Spinlock::new(Hw {
    kbd: Kbd { direct: false, ext: false, brk: false, skip: 0, pause_first: false, pause_press: false, down: [0; 4], led: Led::Idle, led_cur: 0 },
    mouse: None,
});

struct Devs {
    kbd: Option<InputHandle>,
    mouse: Option<InputHandle>,
}

static DEVS: Spinlock<Devs> = Spinlock::new(Devs { kbd: None, mouse: None });

struct Leds;

impl OutputSink for Leds {
    fn output(&self, typ: u16, code: u16, value: i32) {
        if typ != input::EV_LED {
            return;
        }
        let bit = match code {
            0 => 2, // LED_NUML
            1 => 4, // LED_CAPSL
            2 => 1, // LED_SCROLLL
            _ => return,
        };
        if value != 0 {
            LED_WANT.fetch_or(bit, Ordering::Relaxed);
        } else {
            LED_WANT.fetch_and(!bit, Ordering::Relaxed);
        }
    }
}

// ---------------------------------------------------------------------------
// Initialisation.
// ---------------------------------------------------------------------------

/// Probe the controller, set up keyboard and mouse and register them as evdev devices.
pub fn init() -> bool {
    if SELFTEST.load(Ordering::Relaxed) {
        selftest();
    }
    if OFF.load(Ordering::Relaxed) {
        return false;
    }
    // SAFETY: status read; a floating bus reads 0xff, i.e. no controller.
    if unsafe { inb(STATUS) } == 0xff {
        return false;
    }
    let mut direct = DIRECT.load(Ordering::Relaxed);
    flush();
    // Quiet both ports while we configure; failures below are not fatal, the controller is
    // used as the firmware left it.
    send_cmd(0xad);
    send_cmd(0xa7);
    flush();
    let saved = read_config();
    // Self-test: the answer is logged, a failing controller is still tried (many emulations
    // answer oddly).  The test may reset the configuration byte, which we rewrite below.
    if send_cmd(0xaa) {
        match read_byte(500) {
            Some(0x55) => {}
            r => println!("i8042: self-test returned {:?}, continuing", r),
        }
    }
    let mut ctr = saved.unwrap_or(CTR_XLATE);
    ctr &= !(CTR_KBD_IRQ | CTR_AUX_IRQ | CTR_KBD_OFF | CTR_AUX_OFF | CTR_XLATE);
    if !direct {
        ctr |= CTR_XLATE;
    }
    if !write_config(ctr) {
        println!("i8042: cannot write the configuration byte");
    } else if !direct && read_config().is_some_and(|c| c & CTR_XLATE == 0) {
        // Some emulations ignore the translation bit: the keyboard then sends raw set 2, decode it as such.
        println!("i8042: controller does not translate, decoding raw set 2");
        direct = true;
        DIRECT.store(true, Ordering::Relaxed);
    }
    send_cmd(0xae);
    flush();
    PRESENT.store(true, Ordering::Relaxed);

    // Keyboard: scanning off, scan code set 2, scanning on.  No ACK = nothing there.
    let kbd_ok = device_write(false, 0xf5) && device_write(false, 0xf0) && device_write(false, 0x02) && device_write(false, 0xf4);
    {
        let mut hw = HW.lock();
        hw.kbd.direct = direct;
    }
    if kbd_ok {
        let mut info = InputInfo::new("AT Translated Set 2 keyboard", BUS_I8042);
        if direct {
            info.name = "AT Raw Set 2 keyboard".into();
        }
        info.phys = "isa0060/serio0/input0".into();
        (info.vendor, info.product, info.version) = (1, 1, 0xab41);
        for &c in SET2_KEY.iter() {
            if c != 0 {
                info.set_key(c as u16);
            }
        }
        info.ev |= 1 << input::EV_LED | 1 << input::EV_REP;
        info.led = 0x7; // num, caps, scroll
        info.sink = Some(Arc::new(Leds));
        match input::register_device(info) {
            Ok(h) => DEVS.lock().kbd = Some(h),
            Err(e) => println!("i8042: cannot register the keyboard (errno {})", e.0),
        }
    } else {
        println!("i8042: no keyboard answered");
    }

    if !NO_AUX.load(Ordering::Relaxed) {
        init_mouse(ctr);
    }
    // One line for bug reports from real hypervisors (a PS/2 keyboard that registers but delivers nothing).
    println!("i8042: config byte {:#04x}, keyboard {}, scan code translation {}", read_config().unwrap_or(0xff), if kbd_ok { "answered" } else { "silent" }, if direct { "off (raw set 2)" } else { "on" });
    true
}

/// Enable the aux port and detect the mouse protocol; registers the device on success.
fn init_mouse(ctr: u8) {
    send_cmd(0xa8);
    flush();
    // Reset: ACK, then 0xAA (self-test passed) and the device id.  No ACK = no mouse.
    let reset = device_write(true, 0xff);
    let ok = reset && read_byte(1000) == Some(0xaa) && read_byte(200).is_some();
    if !ok || !device_write(true, 0xf6) {
        send_cmd(0xa7);
        write_config(ctr | CTR_AUX_OFF);
        return;
    }
    let probe = |rates: [u8; 3]| -> Option<u8> {
        for r in rates {
            if !(device_write(true, 0xf3) && device_write(true, r)) {
                return None;
            }
        }
        if !device_write(true, 0xf2) {
            return None;
        }
        read_byte(100)
    };
    let mut id = 0u8;
    if probe([200, 100, 80]) == Some(3) {
        id = 3;
        if probe([200, 200, 80]) == Some(4) {
            id = 4;
        }
    }
    // 100 samples/s, 8 counts/mm, 1:1 scaling, then streaming on.
    let configured = device_write(true, 0xf3) && device_write(true, 100) && device_write(true, 0xe8) && device_write(true, 3) && device_write(true, 0xe6);
    if !configured || !device_write(true, 0xf4) {
        println!("i8042: mouse did not accept its configuration");
    }
    let name = match id {
        3 => "ImPS/2 Generic Wheel Mouse",
        4 => "ImExPS/2 Generic Explorer Mouse",
        _ => "PS/2 Generic Mouse",
    };
    let mut info = InputInfo::new(name, BUS_I8042);
    info.phys = "isa0060/serio1/input0".into();
    (info.vendor, info.product, info.version) = (2, match id { 3 => 4, 4 => 5, _ => 1 }, 0);
    info.set_key(BTN_LEFT);
    info.set_key(BTN_RIGHT);
    info.set_key(BTN_MIDDLE);
    info.set_rel(REL_X);
    info.set_rel(REL_Y);
    if id != 0 {
        info.set_rel(REL_WHEEL);
    }
    if id == 4 {
        info.set_key(BTN_SIDE);
        info.set_key(BTN_EXTRA);
    }
    match input::register_device(info) {
        Ok(h) => {
            DEVS.lock().mouse = Some(h);
            HW.lock().mouse = Some(Mouse { id, buf: [0; 4], len: 0, last_ns: 0 });
            AUX.store(true, Ordering::Relaxed);
        }
        Err(e) => {
            println!("i8042: cannot register the mouse (errno {})", e.0);
            send_cmd(0xa7);
        }
    }
}

fn update_config(set: u8) {
    if !PRESENT.load(Ordering::Relaxed) {
        return;
    }
    let _hw = HW.lock();
    // A default that is safe if the read fails: translation as chosen, clocks running.
    let ctr = read_config().unwrap_or(if DIRECT.load(Ordering::Relaxed) { 0 } else { CTR_XLATE });
    write_config((ctr | set) & !(CTR_KBD_OFF | if has_aux() { CTR_AUX_OFF } else { 0 }));
}

/// Let the keyboard raise ISA IRQ 1.
pub fn enable_interrupt() {
    update_config(CTR_KBD_IRQ);
}

/// Let the mouse raise ISA IRQ 12 (call only after routing it).
pub fn enable_aux_interrupt() {
    if has_aux() {
        update_config(CTR_AUX_IRQ);
    }
}

/// `ps2.selftest`: hostile byte streams must neither panic nor wedge the decoders, and a valid sequence
/// after the garbage must decode again (keyboard prefixes are one byte long, the mouse resyncs on the
/// 500 ms packet timeout and on the "bit 3 set" rule).
fn selftest() {
    let mut x: u32 = 0x1234_5678;
    let mut rnd = || {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        x as u8
    };
    let mut ok = true;
    for direct in [false, true] {
        let mut k = Kbd { direct, ext: false, brk: false, skip: 0, pause_first: false, pause_press: false, down: [0; 4], led: Led::Idle, led_cur: 0 };
        let mut out = Vec::new();
        for _ in 0..200_000 {
            let b = rnd();
            k.byte(b, &mut out);
            out.clear();
        }
        // drain any half sequence (Pause swallows up to 5 bytes), release everything, then a known key
        for _ in 0..8 {
            k.byte(0x00, &mut out);
        }
        out.clear();
        for &(b, c) in if direct { &[(0x1c_u8, 30_u16)][..] } else { &[(0x1e_u8, 30_u16)][..] } {
            k.down = [0; 4];
            k.byte(b, &mut out);
            ok &= out.contains(&(c, 1));
        }
        out.clear();
    }
    for id in [0u8, 3, 4] {
        let mut m = Mouse { id, buf: [0; 4], len: 0, last_ns: 0 };
        let mut pk = Vec::new();
        let mut now = 1_000u64;
        for _ in 0..200_000 {
            m.byte(rnd(), now, &mut pk);
            pk.clear();
            now += 1_000_000;
        }
        now += 2_000_000_000; // stale partial packet is dropped
        pk.clear();
        let mut v = [0x08u8 | 1, 5, 3, 0];
        v[3] = 0;
        for &b in v.iter().take(m.size()) {
            m.byte(b, now, &mut pk);
        }
        ok &= pk.len() == 1 && pk[0].dx == 5 && pk[0].dy == -3 && pk[0].buttons & 1 == 1;
    }
    println!("ps2: selftest {}", if ok { "passed" } else { "FAILED" });
}

/// Release the evdev registrations (shutdown leak check).
pub fn shutdown() {
    let mut d = DEVS.lock();
    d.kbd = None;
    d.mouse = None;
}

// ---------------------------------------------------------------------------
// Runtime.
// ---------------------------------------------------------------------------

/// Interrupts that found nothing to read (output buffer empty or the status port reading 0xff) in the current window.
static EMPTY_IRQS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
static EMPTY_SINCE: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// Storm detected: the IRQ lines are masked and the timer tick polls the controller.
static STORMED: AtomicBool = AtomicBool::new(false);
const STORM_LIMIT: u32 = 200;
const STORM_WINDOW_NS: u64 = 100_000_000;

/// Test hook `i8042.stormtest`: QEMU's I/O APIC ignores line polarity, so a stuck line cannot be made by programming the
/// pin.  Instead every tick raises IRQ 1's vector at the local APIC several times, as a line that never deasserts would.
pub fn storm_kick() {
    if !crate::arch::apic::STORM_TEST.load(Ordering::Relaxed) || STORMED.load(Ordering::Relaxed) || !crate::arch::apic::active() {
        return;
    }
    let me = crate::arch::apic::local_id();
    crate::arch::apic::send_ipi(me, crate::arch::apic::ICR_FIXED | (crate::arch::apic::ISA_BASE + 1) as u32);
}

pub fn storm_polling() -> bool {
    STORMED.load(Ordering::Relaxed)
}

/// First thing an i8042 interrupt handler (IRQ 1 / 12) does: an interrupt that finds the output buffer empty is not ours or
/// the line is stuck (level-triggered override whose source is not deasserted by reading the data port, an embedded
/// controller that emulates the i8042 badly).  Too many of them in a short window: mask the I/O APIC pin and rely on the
/// timer tick, which polls the controller anyway (`fs::tty::poll_input`).  Cheap: one status read.
pub fn irq_check(irq: u8) {
    // SAFETY: status read.
    let status = unsafe { inb(STATUS) };
    let empty = status == 0xff || status & STATUS_OUTPUT_FULL == 0;
    if !empty {
        EMPTY_IRQS.store(0, Ordering::Relaxed);
        storm_kick();
        return;
    }
    let now = pic::now_ns();
    if now.saturating_sub(EMPTY_SINCE.load(Ordering::Relaxed)) > STORM_WINDOW_NS {
        EMPTY_SINCE.store(now, Ordering::Relaxed);
        EMPTY_IRQS.store(0, Ordering::Relaxed);
    }
    if EMPTY_IRQS.fetch_add(1, Ordering::Relaxed) + 1 >= STORM_LIMIT && !STORMED.swap(true, Ordering::Relaxed) {
        crate::arch::apic::mask_isa(1);
        crate::arch::apic::mask_isa(12);
        println!("i8042: irq{irq} storm, polling");
    }
    storm_kick(); // test hook: the "line" stays asserted
}

/// Drain the controller: evdev events for graphical clients, characters for the console.
pub fn service() {
    if !PRESENT.load(Ordering::Relaxed) {
        return;
    }
    let mut keys: Vec<(u16, i32)> = Vec::new();
    let mut pkts: Vec<Packet> = Vec::new();
    {
        let mut hw = HW.lock();
        let now = pic::now_ns();
        // Bounded per call: a stuck-high status line must not wedge the timer tick.
        for _ in 0..64 {
            // SAFETY: status/data reads of the i8042; each data read consumes one device byte.
            let (status, byte) = unsafe {
                let s = inb(STATUS);
                // 0xff: nothing answers on the port (floating bus / dead emulation): no byte to take.
                if s & STATUS_OUTPUT_FULL == 0 || s == 0xff {
                    break;
                }
                (s, inb(DATA))
            };
            if status & STATUS_ERROR != 0 {
                continue;
            }
            if status & STATUS_AUX_DATA != 0 {
                if let Some(m) = hw.mouse.as_mut() {
                    m.byte(byte, now, &mut pkts);
                }
            } else {
                hw.kbd.byte(byte, &mut keys);
            }
        }
        hw.kbd.led_step();
    }
    if keys.is_empty() && pkts.is_empty() {
        return;
    }
    let devs = DEVS.lock();
    for (code, value) in keys {
        console_key(code, value);
        if let Some(h) = devs.kbd.as_ref() {
            h.report(input::EV_KEY, code, value);
            h.sync();
        }
    }
    if let Some(h) = devs.mouse.as_ref() {
        for p in pkts {
            for (bit, code) in [(0, BTN_LEFT), (1, BTN_RIGHT), (2, BTN_MIDDLE), (3, BTN_SIDE), (4, BTN_EXTRA)] {
                h.report(input::EV_KEY, code, (p.buttons >> bit & 1) as i32);
            }
            h.report(input::EV_REL, REL_X, p.dx);
            h.report(input::EV_REL, REL_Y, p.dy);
            h.report(input::EV_REL, REL_WHEEL, p.wheel);
            h.sync();
        }
    }
}

/// Text console input for one key event.  Releases always run through the decoder (so a modifier
/// let go while a graphical client owned the keys cannot stay stuck); presses only when the
/// console owns the display.
fn console_key(code: u16, value: i32) {
    let (ext, make): (bool, u8) = match code {
        1..=0x58 => (false, code as u8),
        96 => (true, 0x1c),
        97 => (true, 0x1d),
        98 => (true, 0x35),
        100 => (true, 0x38),
        102 => (true, 0x47),
        103 => (true, 0x48),
        104 => (true, 0x49),
        105 => (true, 0x4b),
        106 => (true, 0x4d),
        107 => (true, 0x4f),
        108 => (true, 0x50),
        109 => (true, 0x51),
        111 => (true, 0x53),
        _ => return,
    };
    let release = value == 0;
    if code == 1 && !release {
        crate::splash::key_esc();
    }
    let graphics = crate::fbcon::graphics();
    if graphics && !release {
        return;
    }
    if code == KEY_CAPSLOCK && !release && !graphics {
        LED_WANT.fetch_xor(4, Ordering::Relaxed);
    }
    let mut out: Vec<u8> = Vec::new();
    if ext {
        key(0xe0, &mut |b| out.extend_from_slice(b));
    }
    key(make | if release { 0x80 } else { 0 }, &mut |b| out.extend_from_slice(b));
    if !out.is_empty() && !graphics {
        crate::fs::tty::feed_input(&out);
    }
}

/// Run a set-1 scan code through the key tables (for keyboards that are not on the i8042).
pub fn feed_scancode(code: u8, sink: &mut impl FnMut(&[u8])) {
    key(code, sink);
}

fn key(code: u8, sink: &mut impl FnMut(&[u8])) {
    if code == 0xe0 {
        EXTENDED.store(true, Ordering::Relaxed);
        return;
    }
    let extended = EXTENDED.swap(false, Ordering::Relaxed);
    let released = code & 0x80 != 0;
    let make = code & 0x7f;
    let modifier = match make {
        0x2a | 0x36 if !extended => MOD_SHIFT,
        0x1d => MOD_CTRL,
        0x38 => MOD_ALT,
        _ => 0,
    };
    if modifier != 0 {
        if released {
            MODIFIERS.fetch_and(!modifier, Ordering::Relaxed);
        } else {
            MODIFIERS.fetch_or(modifier, Ordering::Relaxed);
        }
        return;
    }
    if released {
        return;
    }
    if make == 0x3a {
        CAPS_LOCK.fetch_xor(true, Ordering::Relaxed);
        return;
    }
    let mods = MODIFIERS.load(Ordering::Relaxed);
    if extended {
        // Cursor block: the sequences a VT100-style terminal sends.
        let seq: &[u8] = match make {
            0x48 => b"\x1b[A",
            0x50 => b"\x1b[B",
            0x4d => b"\x1b[C",
            0x4b => b"\x1b[D",
            0x47 => b"\x1b[H",
            0x4f => b"\x1b[F",
            0x53 => b"\x1b[3~",
            0x49 => b"\x1b[5~",
            0x51 => b"\x1b[6~",
            0x1c => b"\r",
            0x35 => b"/",
            _ => return,
        };
        sink(seq);
        return;
    }
    let Some(&plain) = PLAIN.get(make as usize) else { return };
    if plain == 0 {
        return;
    }
    let mut ch = if mods & MOD_SHIFT != 0 { SHIFTED[make as usize] } else { plain };
    if CAPS_LOCK.load(Ordering::Relaxed) && ch.is_ascii_alphabetic() {
        ch ^= 0x20;
    }
    if mods & MOD_CTRL != 0 {
        // Ctrl maps @A-Z[\]^_ (and their lower-case forms) to 0..31.
        match ch.to_ascii_uppercase() {
            c @ b'@'..=b'_' => ch = c - b'@',
            b' ' => ch = 0,
            _ => {}
        }
    }
    if mods & MOD_ALT != 0 {
        sink(&[0x1b, ch]);
    } else {
        sink(&[ch]);
    }
}

/// System resume: the controller was reset by S3.  Configure it again (translation, interrupts as before) and
/// restart the keyboard; a mouse is switched back to streaming in its default protocol (best effort).
pub fn pm_resume() {
    if !PRESENT.load(Ordering::Relaxed) {
        return;
    }
    let _hw = HW.lock();
    flush();
    send_cmd(0xad);
    send_cmd(0xa7);
    flush();
    let mut ctr = read_config().unwrap_or(0);
    ctr &= !(CTR_KBD_OFF | CTR_AUX_OFF | CTR_XLATE);
    if !DIRECT.load(Ordering::Relaxed) {
        ctr |= CTR_XLATE;
    }
    ctr |= CTR_KBD_IRQ | if has_aux() { CTR_AUX_IRQ } else { 0 };
    write_config(ctr);
    send_cmd(0xae);
    flush();
    device_write(false, 0xf5);
    device_write(false, 0xf0);
    device_write(false, 0x02);
    device_write(false, 0xf4);
    if has_aux() {
        send_cmd(0xa8);
        device_write(true, 0xf4);
    }
    flush();
}
