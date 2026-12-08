// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! HID over I2C (Microsoft's "HIDI2C" protocol, Linux i2c-hid): laptop touchpads, touchscreens,
//! keyboards and mice on an I2C bus.
//!
//! The device is described by (bus, address, HID descriptor register).  ACPI will supply those
//! from `_DSM` once the AML interpreter exists; until then `register_platform` takes them from
//! code and the kernel command line (`i2c_hid=<adapter>,<addr>,<hidreg>`, numbers may be 0x..).
//!
//! No interrupt line is used: input reports are READ BY POLLING at the timer tick, but only while
//! somebody has the evdev node open (keyboards are always polled so that they can type into the
//! console).  A device that returns a stale report when read without an interrupt would repeat
//! it; that is checked in the model only (UNTESTED on real hardware).
//!
//! Reports are untrusted: lengths are bounded by the descriptor and by `wMaxInputLength`, and
//! field extraction is bounds-checked against the bytes received.

use super::hidparse::{self as hp, Descriptor, Field};
use super::*;
use crate::drivers::input::{self, AbsInfo, InputHandle, InputInfo, BUS_VIRTUAL, EV_ABS, EV_KEY, EV_REL, SYN_REPORT};

const HID_DESC_LEN: usize = 30;
const MAX_REPORT_DESC: usize = 16384;
const MAX_INPUT_LEN: usize = 16384;
/// Contacts tracked at once.
const MAX_CONTACTS: usize = 10;

const BTN_LEFT: u16 = 0x110;
const BTN_RIGHT: u16 = 0x111;
const BTN_MIDDLE: u16 = 0x112;
const BTN_TOUCH: u16 = 0x14a;
const BTN_TOOL_FINGER: u16 = 0x145;
const BTN_TOOL_QUINTTAP: u16 = 0x148;
const BTN_TOOL_DOUBLETAP: u16 = 0x14d;
const BTN_TOOL_TRIPLETAP: u16 = 0x14e;
const BTN_TOOL_QUADTAP: u16 = 0x14f;
const ABS_X: u16 = 0;
const ABS_Y: u16 = 1;
const ABS_PRESSURE: u16 = 0x18;
const ABS_MT_SLOT: u16 = 0x2f;
const ABS_MT_TOUCH_MAJOR: u16 = 0x30;
const ABS_MT_TOUCH_MINOR: u16 = 0x31;
const ABS_MT_POSITION_X: u16 = 0x35;
const ABS_MT_POSITION_Y: u16 = 0x36;
const ABS_MT_TRACKING_ID: u16 = 0x39;
const ABS_MT_PRESSURE: u16 = 0x3a;
const REL_X: u16 = 0;
const REL_Y: u16 = 1;
const REL_HWHEEL: u16 = 6;
const REL_WHEEL: u16 = 8;
const INPUT_PROP_POINTER: u32 = 1 << 0;
const INPUT_PROP_DIRECT: u32 = 1 << 1;
const INPUT_PROP_BUTTONPAD: u32 = 1 << 2;

// HID usages (page << 16 | id).
const U_TOUCHPAD: u32 = 0x000d_0005;
const U_TOUCHSCREEN: u32 = 0x000d_0004;
const U_FINGER: u32 = 0x000d_0022;
const U_TIP: u32 = 0x000d_0042;
const U_CONFIDENCE: u32 = 0x000d_0047;
const U_CONTACT_ID: u32 = 0x000d_0051;
const U_CONTACT_COUNT: u32 = 0x000d_0054;
const U_PRESSURE: u32 = 0x000d_0030;
const U_WIDTH: u32 = 0x000d_0048;
const U_HEIGHT: u32 = 0x000d_0049;
const U_X: u32 = 0x0001_0030;
const U_Y: u32 = 0x0001_0031;
const U_WHEEL: u32 = 0x0001_0038;
const U_AC_PAN: u32 = 0x000c_0238;
const U_MOUSE: u32 = 0x0001_0002;
const U_KEYBOARD: u32 = 0x0001_0006;
const U_BUTTON1: u32 = 0x0009_0001;

/// The 30-byte HID descriptor of the device (not the report descriptor).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HidDescriptor {
    pub report_desc_len: u16,
    pub report_desc_reg: u16,
    pub input_reg: u16,
    pub max_input_len: u16,
    pub output_reg: u16,
    pub max_output_len: u16,
    pub command_reg: u16,
    pub data_reg: u16,
    pub vendor: u16,
    pub product: u16,
    pub version: u16,
}

impl HidDescriptor {
    pub fn parse(b: &[u8]) -> Result<HidDescriptor, Errno> {
        if b.len() < HID_DESC_LEN {
            return Err(EINVAL);
        }
        let w = |i: usize| u16::from_le_bytes([b[i], b[i + 1]]);
        // wHIDDescLength must say 30 and bcdVersion 0x0100.
        if w(0) as usize != HID_DESC_LEN || w(2) != 0x0100 {
            return Err(EINVAL);
        }
        let d = HidDescriptor {
            report_desc_len: w(4),
            report_desc_reg: w(6),
            input_reg: w(8),
            max_input_len: w(10),
            output_reg: w(12),
            max_output_len: w(14),
            command_reg: w(16),
            data_reg: w(18),
            vendor: w(20),
            product: w(22),
            version: w(24),
        };
        if d.report_desc_len == 0 || d.report_desc_len as usize > MAX_REPORT_DESC || (d.max_input_len as usize) < 2 || d.max_input_len as usize > MAX_INPUT_LEN {
            return Err(EINVAL);
        }
        Ok(d)
    }
}

/// How a device is described by the platform.
#[derive(Clone, Debug)]
pub struct Platform {
    pub adapter: u32,
    pub addr: u16,
    pub hid_reg: u16,
    /// ACPI path of the device (diagnostics), empty for the command line.
    pub path: String,
    /// Attention line from `_CRS`: (GPIO controller path, pin, active low).
    pub attn: Option<(String, u16, bool)>,
}

static PENDING: Spinlock<Vec<Platform>> = Spinlock::new(Vec::new());
static DEVICES: Spinlock<Vec<Arc<HidDev>>> = Spinlock::new(Vec::new());

/// Describe a device (from ACPI later, from the command line or a self-test now).  It is bound
/// as soon as its adapter exists.
pub fn register_platform(p: Platform) {
    PENDING.lock().push(p.clone());
    if let Some(bus) = super::bus(p.adapter) {
        try_bind(&bus, &p);
    }
}

fn parse_num(s: &str) -> Option<u32> {
    let s = s.trim();
    match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Some(h) => u32::from_str_radix(h, 16).ok(),
        None => s.parse().ok(),
    }
}

/// `i2c_hid=<adapter>,<addr>,<hidreg>`
pub fn add_override(v: &str) {
    let mut it = v.split(',');
    let (Some(a), Some(b), Some(c)) = (it.next().and_then(parse_num), it.next().and_then(parse_num), it.next().and_then(parse_num)) else {
        println!("i2c-hid: cannot parse i2c_hid={} (want <adapter>,<addr>,<hidreg>)", v);
        return;
    };
    if b > 0x7f || c > 0xffff {
        println!("i2c-hid: i2c_hid={}: address or register out of range", v);
        return;
    }
    // Keep it until the adapter shows up (the controllers start after the command line is read).
    PENDING.lock().push(Platform { adapter: a, addr: b as u16, hid_reg: c as u16, path: String::new(), attn: None });
}

pub fn adapter_added(bus: &Arc<Bus>) {
    let todo: Vec<Platform> = PENDING.lock().iter().filter(|p| p.adapter == bus.nr).cloned().collect();
    for p in todo {
        try_bind(bus, &p);
    }
}

fn try_bind(bus: &Arc<Bus>, p: &Platform) {
    if DEVICES.lock().iter().any(|d| d.bus.nr == bus.nr && d.addr == p.addr) {
        return;
    }
    match HidDev::bind(bus.clone(), p.addr, p.hid_reg) {
        Ok(mut d) => {
            if let Some((src, pin, low)) = &p.attn {
                // The pin tells idle from busy; without it the device is simply polled.
                match crate::drivers::gpio::acpi::attn_request(src, *pin, *low, "i2c-hid") {
                    Some(a) => {
                        println!("i2c-hid: {}-{:04x}: attention line pin {} of {} ({}), polling only when it is active", bus.nr, p.addr, pin, src, if *low { "active low" } else { "active high" });
                        if let Some(dm) = Arc::get_mut(&mut d) {
                            dm.attn = Some(a);
                        }
                    }
                    None => println!("i2c-hid: {}-{:04x}: attention pin {} of {} is not available, polling every tick", bus.nr, p.addr, pin, src),
                }
            }
            DEVICES.lock().push(d);
        }
        Err(e) => println!("i2c-hid: {}-{:04x} (hid descriptor register {:#x}): {} (errno {})", bus.nr, p.addr, p.hid_reg, "no HID device", e.0),
    }
}

pub fn shutdown() {
    *DEVICES.lock() = Vec::new();
    *PENDING.lock() = Vec::new();
}

pub fn on_tick() {
    // Collect first: a poll takes the bus lock and may take a while.
    let devs: Vec<Arc<HidDev>> = DEVICES.lock().clone();
    for d in devs {
        d.poll();
    }
}

/// Kinds of decoder a report descriptor can have.
pub(crate) enum Decoder {
    Multitouch(Mt),
    Mouse(Mouse),
    Keyboard(Keyboard),
}

/// Ticks (10 ms) between reads while the attention pin stays inactive.
const SAFETY_POLL: u32 = 50;

pub struct HidDev {
    bus: Arc<Bus>,
    addr: u16,
    desc: HidDescriptor,
    report: Descriptor,
    handle: InputHandle,
    decoder: Spinlock<Decoder>,
    always_poll: bool,
    /// The device's interrupt line, if the GPIO layer has it.
    attn: Option<Arc<crate::drivers::gpio::acpi::Attn>>,
    /// Ticks since the last read (safety poll while the pin is quiet).
    idle: core::sync::atomic::AtomicU32,
    /// Reports and bad reports seen (diagnostics).
    stats: Spinlock<(u64, u64)>,
}

impl HidDev {
    fn read_reg(bus: &Bus, addr: u16, reg: u16, len: usize) -> Result<Vec<u8>, Errno> {
        let mut m = [Msg::write(addr, &reg.to_le_bytes()), Msg::read(addr, len)];
        let n = bus.transfer(&mut m, 2)?;
        if n != 2 {
            return Err(EREMOTEIO);
        }
        let [_, r] = m;
        Ok(r.buf)
    }

    fn command(bus: &Bus, addr: u16, desc: &HidDescriptor, power_state_or_zero: u8, opcode: u8) -> Result<(), Errno> {
        let r = desc.command_reg.to_le_bytes();
        let mut m = [Msg::write(addr, &[r[0], r[1], power_state_or_zero, opcode])];
        bus.transfer(&mut m, 2).map(|_| ())
    }

    fn bind(bus: Arc<Bus>, addr: u16, hid_reg: u16) -> Result<Arc<HidDev>, Errno> {
        let raw = Self::read_reg(&bus, addr, hid_reg, HID_DESC_LEN)?;
        let desc = HidDescriptor::parse(&raw)?;
        // Power on, then reset; the device answers the reset with an empty input report.
        Self::command(&bus, addr, &desc, 0, 0x08)?;
        spin_ms(1);
        Self::command(&bus, addr, &desc, 0, 0x01)?;
        let mut got_reset = false;
        let mut d = crate::drivers::Deadline::after_ms(500);
        while !d.expired() {
            let mut m = [Msg::read(addr, 2)];
            if bus.transfer(&mut m, 0).is_ok() && m[0].buf == [0, 0] {
                got_reset = true;
                break;
            }
            spin_ms(2);
        }
        if !got_reset {
            println!("i2c-hid: {}-{:04x}: no reset acknowledgement (continuing)", bus.nr, addr);
        }
        let rd = Self::read_reg(&bus, addr, desc.report_desc_reg, desc.report_desc_len as usize)?;
        let report = hp::parse(&rd).ok_or(EINVAL)?;
        let (info, decoder, always) = classify(&report, &desc, addr, bus.nr)?;
        let handle = input::register_device(info)?;
        bus.add_client(addr, "hid-over-i2c", true);
        println!(
            "i2c-hid: {}-{:04x}: {:04x}:{:04x} v{:04x}, report descriptor {} bytes, {} fields, input report {} bytes, bound as event{}",
            bus.nr,
            addr,
            desc.vendor,
            desc.product,
            desc.version,
            rd.len(),
            report.fields.len(),
            desc.max_input_len,
            handle.index()
        );
        Ok(Arc::new(HidDev { bus, addr, desc, report, handle, decoder: Spinlock::new(decoder), always_poll: always, attn: None, idle: core::sync::atomic::AtomicU32::new(0), stats: Spinlock::new((0, 0)) }))
    }

    fn poll(&self) {
        if !self.always_poll && !self.handle.has_clients() {
            return;
        }
        if let Some(a) = &self.attn {
            // Idle pin: skip the bus, but look anyway every SAFETY_POLL ticks in case the pin
            // description is wrong (wrong polarity, missed edge).
            let ev = a.take_event();
            let n = self.idle.fetch_add(1, core::sync::atomic::Ordering::Relaxed) + 1;
            if !ev && !a.active() && n < SAFETY_POLL {
                return;
            }
            self.idle.store(0, core::sync::atomic::Ordering::Relaxed);
        }
        let mut m = [Msg::read(self.addr, self.desc.max_input_len as usize)];
        if self.bus.transfer(&mut m, 0).is_err() {
            return;
        }
        let buf = &m[0].buf;
        let len = u16::from_le_bytes([buf[0], buf[1]]) as usize;
        if len == 0 {
            return; // no report pending (or a reset acknowledgement)
        }
        let mut st = self.stats.lock();
        if len < 2 || len > buf.len() {
            st.1 += 1;
            return;
        }
        st.0 += 1;
        drop(st);
        let payload = &buf[2..len];
        if payload.is_empty() {
            return;
        }
        self.process(payload);
    }

    /// Decode one input report (starting with the report id when the descriptor has ids).
    pub fn process(&self, report: &[u8]) {
        let (id, data) = if self.report.has_ids {
            let id = report[0];
            (id, &report[1..])
        } else {
            (0, report)
        };
        let want = self.report.bits(hp::INPUT, id).div_ceil(8) as usize;
        if want == 0 || data.len() < want {
            self.stats.lock().1 += 1; // not a report of this descriptor, or too short for one
            return;
        }
        let h = &self.handle;
        match &mut *self.decoder.lock() {
            Decoder::Multitouch(mt) => mt.report(&self.report, id, data, h),
            Decoder::Mouse(m) => m.report(&self.report, id, data, h),
            Decoder::Keyboard(k) => k.report(&self.report, id, data, h),
        }
    }
}

/// Short busy wait: the driver runs with interrupts off, so there is nothing to sleep on.
fn spin_ms(ms: u64) {
    let mut d = crate::drivers::Deadline::after_ms(ms);
    while !d.expired() {
        core::hint::spin_loop();
    }
}

// ---------------------------------------------------------------------------
// Classification: which evdev device does this descriptor make?
// ---------------------------------------------------------------------------

fn units_per_mm(f: &Field) -> i32 {
    // Unit 0x11 = centimetres, 0x13 = inches (HID unit nibbles: system, length exponent).
    let range = (f.lmax as i64 - f.lmin as i64).max(0);
    let phys = (f.pmax as i64 - f.pmin as i64).max(0);
    if range == 0 || phys == 0 || !(-8..=7).contains(&f.unit_exp) {
        return 0;
    }
    let mut p10 = 1i64;
    for _ in 0..f.unit_exp.unsigned_abs() {
        p10 *= 10;
    }
    // mm = phys * 10^exp * (10 for cm | 25.4 for inch)
    let (num, den) = match f.unit & 0xff {
        0x11 => (10i64, 1i64),
        0x13 => (254, 10),
        _ => return 0,
    };
    let (mm_num, mm_den) = if f.unit_exp >= 0 { (phys * p10 * num, den) } else { (phys * num, den * p10) };
    if mm_num == 0 {
        return 0;
    }
    (range * mm_den / mm_num).clamp(0, i32::MAX as i64) as i32
}

pub(crate) fn classify(rep: &Descriptor, desc: &HidDescriptor, addr: u16, bus: u32) -> Result<(InputInfo, Decoder, bool), Errno> {
    let apps: Vec<u32> = rep.collections.iter().enumerate().filter(|(_, c)| c.parent.is_none()).map(|(_, c)| c.usage).collect();
    let phys = alloc::format!("i2c-{}-{:04x}", bus, addr);
    let ids = |mut i: InputInfo| {
        i.vendor = desc.vendor;
        i.product = desc.product;
        i.version = desc.version;
        i.phys = phys.clone();
        i
    };
    if apps.contains(&U_TOUCHPAD) || apps.contains(&U_TOUCHSCREEN) {
        let screen = !apps.contains(&U_TOUCHPAD);
        let (mt, mut info) = Mt::new(rep, if screen { U_TOUCHSCREEN } else { U_TOUCHPAD }, desc, screen)?;
        info = ids(info);
        return Ok((info, Decoder::Multitouch(mt), false));
    }
    if apps.contains(&U_MOUSE) {
        let (m, info) = Mouse::new(rep, desc)?;
        return Ok((ids(info), Decoder::Mouse(m), false));
    }
    if apps.contains(&U_KEYBOARD) {
        let (k, info) = Keyboard::new(rep, desc)?;
        return Ok((ids(info), Decoder::Keyboard(k), true));
    }
    Err(ENODEV)
}

fn value_of(f: &Field, data: &[u8], i: u32) -> Option<i32> {
    let raw = hp::get_bits(data, f.bit_off + i * f.size, f.size)?;
    Some(if f.signed() { hp::sign_extend(raw, f.size) } else { raw as i32 })
}

fn name_of(desc: &HidDescriptor, what: &str) -> alloc::string::String {
    alloc::format!("I2C HID {:04X}:{:04X} {}", desc.vendor, desc.product, what)
}

// ---------------------------------------------------------------------------
// Multitouch (hid-multitouch.c, protocol B)
// ---------------------------------------------------------------------------

/// Fields of one finger collection.
#[derive(Clone, Default)]
struct FingerFields {
    id: u8,
    tip: Option<Field>,
    confidence: Option<Field>,
    cid: Option<Field>,
    x: Option<Field>,
    y: Option<Field>,
    pressure: Option<Field>,
    width: Option<Field>,
    height: Option<Field>,
}

#[derive(Clone, Copy, Default, Debug, PartialEq)]
struct Contact {
    id: i32,
    x: i32,
    y: i32,
    pressure: i32,
    w: i32,
    h: i32,
}

#[derive(Clone, Copy)]
struct Slot {
    /// Contact id currently in the slot, and the tracking id it was given.
    contact: Option<i32>,
    tid: i32,
}

pub struct Mt {
    fingers: Vec<FingerFields>,
    count: Option<Field>,
    button: Option<Field>,
    has_pressure: bool,
    has_size: bool,
    slots: [Slot; MAX_CONTACTS],
    next_tracking: i32,
    /// Contacts gathered for the frame being assembled and how many the device announced.
    frame: Vec<Contact>,
    expected: usize,
    button_down: bool,
}

impl Mt {
    fn new(rep: &Descriptor, app_usage: u32, desc: &HidDescriptor, screen: bool) -> Result<(Mt, InputInfo), Errno> {
        let mut fingers: Vec<FingerFields> = Vec::new();
        let mut cols: Vec<usize> = Vec::new();
        let (mut count, mut button) = (None, None);
        // Split variable fields into one entry per usage (tip and confidence share a 2-bit field).
        let singles: Vec<Field> = rep
            .fields_of(hp::INPUT)
            .flat_map(|f| {
                if f.variable() && f.count > 1 && f.count <= 64 {
                    (0..f.count).map(|i| Field { bit_off: f.bit_off + i * f.size, count: 1, usages: alloc::vec![f.usage(i)], ..f.clone() }).collect::<Vec<_>>()
                } else {
                    alloc::vec![f.clone()]
                }
            })
            .collect();
        for f in singles.iter() {
            if f.collection == usize::MAX || rep.collections[rep.application(f.collection)].usage != app_usage {
                continue;
            }
            let u = f.usage(0);
            let cu = rep.collections[f.collection].usage;
            if cu == U_FINGER {
                let idx = match cols.iter().position(|&c| c == f.collection) {
                    Some(i) => i,
                    None => {
                        if cols.len() >= MAX_CONTACTS {
                            continue;
                        }
                        cols.push(f.collection);
                        fingers.push(FingerFields { id: f.report_id, ..Default::default() });
                        cols.len() - 1
                    }
                };
                if f.count != 1 {
                    continue;
                }
                let ff = &mut fingers[idx];
                let slot = match u {
                    U_TIP => &mut ff.tip,
                    U_CONFIDENCE => &mut ff.confidence,
                    U_CONTACT_ID => &mut ff.cid,
                    U_X => &mut ff.x,
                    U_Y => &mut ff.y,
                    U_PRESSURE => &mut ff.pressure,
                    U_WIDTH => &mut ff.width,
                    U_HEIGHT => &mut ff.height,
                    _ => continue,
                };
                *slot = Some(f.clone());
            } else if u == U_CONTACT_COUNT && f.count == 1 {
                count = Some(f.clone());
            } else if u == U_BUTTON1 && f.count >= 1 {
                button = Some(f.clone());
            }
        }
        // A finger needs a position; the tip switch is what says it touches.
        fingers.retain(|f| f.x.is_some() && f.y.is_some() && f.tip.is_some());
        let first = fingers.first().ok_or(ENODEV)?;
        let (fx, fy) = (first.x.clone().unwrap(), first.y.clone().unwrap());
        let has_pressure = first.pressure.is_some();
        let has_size = first.width.is_some() && first.height.is_some();
        let slots = fingers.len().max(5).min(MAX_CONTACTS);
        let mut info = InputInfo::new(&name_of(desc, if screen { "Touchscreen" } else { "Touchpad" }), input::BUS_USB);
        info.bustype = 0x18; // BUS_I2C
        info.props = if screen { INPUT_PROP_DIRECT } else { INPUT_PROP_POINTER };
        if !screen && button.is_some() {
            info.props |= INPUT_PROP_BUTTONPAD;
        }
        let ax = |f: &Field| AbsInfo { value: 0, minimum: f.lmin, maximum: f.lmax, fuzz: 0, flat: 0, resolution: units_per_mm(f) };
        info.set_abs(ABS_MT_SLOT, AbsInfo { value: 0, minimum: 0, maximum: slots as i32 - 1, ..Default::default() });
        info.set_abs(ABS_MT_TRACKING_ID, AbsInfo { value: 0, minimum: 0, maximum: 65535, ..Default::default() });
        info.set_abs(ABS_MT_POSITION_X, ax(&fx));
        info.set_abs(ABS_MT_POSITION_Y, ax(&fy));
        info.set_abs(ABS_X, ax(&fx));
        info.set_abs(ABS_Y, ax(&fy));
        if has_pressure {
            let p = first.pressure.as_ref().unwrap();
            let a = AbsInfo { value: 0, minimum: p.lmin, maximum: p.lmax, ..Default::default() };
            info.set_abs(ABS_MT_PRESSURE, a);
            info.set_abs(ABS_PRESSURE, a);
        }
        if has_size {
            info.set_abs(ABS_MT_TOUCH_MAJOR, AbsInfo { value: 0, minimum: 0, maximum: first.width.as_ref().unwrap().lmax.max(1), ..Default::default() });
            info.set_abs(ABS_MT_TOUCH_MINOR, AbsInfo { value: 0, minimum: 0, maximum: first.height.as_ref().unwrap().lmax.max(1), ..Default::default() });
        }
        info.set_key(BTN_TOUCH);
        for t in [BTN_TOOL_FINGER, BTN_TOOL_DOUBLETAP, BTN_TOOL_TRIPLETAP, BTN_TOOL_QUADTAP, BTN_TOOL_QUINTTAP] {
            info.set_key(t);
        }
        if button.is_some() {
            info.set_key(BTN_LEFT);
        }
        let mt = Mt {
            fingers,
            count,
            button,
            has_pressure,
            has_size,
            slots: [Slot { contact: None, tid: 0 }; MAX_CONTACTS],
            next_tracking: 0,
            frame: Vec::new(),
            expected: 0,
            button_down: false,
        };
        Ok((mt, info))
    }

    fn report(&mut self, rep: &Descriptor, id: u8, data: &[u8], h: &InputHandle) {
        let _ = rep;
        let relevant = self.fingers.iter().any(|f| f.id == id) || self.count.as_ref().is_some_and(|c| c.report_id == id);
        if !relevant {
            // A report that carries no contacts (e.g. buttons only).
            if let Some(b) = &self.button {
                if b.report_id == id {
                    let down = value_of(b, data, 0).unwrap_or(0) != 0;
                    if down != self.button_down {
                        self.button_down = down;
                        h.report(EV_KEY, BTN_LEFT, down as i32);
                        h.report(input::EV_SYN, SYN_REPORT, 0);
                    }
                }
            }
            return;
        }
        // Contact count: first report of a frame carries it; continuation reports carry 0.
        let mut announced = None;
        if let Some(c) = &self.count {
            if c.report_id == id {
                announced = value_of(c, data, 0).map(|v| v.max(0) as usize);
            }
        }
        if let Some(n) = announced {
            if n > 0 {
                self.frame.clear();
                self.expected = n.min(MAX_CONTACTS);
            } else if self.frame.is_empty() {
                self.expected = 0; // nobody touches
            }
        } else if self.count.is_none() {
            self.frame.clear();
            self.expected = usize::MAX; // every report is a frame
        }
        for f in self.fingers.iter().filter(|f| f.id == id) {
            let get = |fld: &Option<Field>| fld.as_ref().and_then(|x| value_of(x, data, 0));
            let (Some(tip), Some(x), Some(y)) = (get(&f.tip), get(&f.x), get(&f.y)) else { continue };
            // Not touching: padding or a finger that just lifted (it is dropped at the frame's end).
            if tip == 0 {
                continue;
            }
            // A palm (no confidence) is not a finger.
            if get(&f.confidence) == Some(0) {
                continue;
            }
            let cid = get(&f.cid).unwrap_or(self.frame.len() as i32);
            if self.frame.len() >= MAX_CONTACTS || self.frame.iter().any(|c| c.id == cid) {
                continue;
            }
            self.frame.push(Contact { id: cid, x, y, pressure: get(&f.pressure).unwrap_or(0), w: get(&f.width).unwrap_or(0), h: get(&f.height).unwrap_or(0) });
        }
        if let Some(b) = &self.button {
            if b.report_id == id {
                self.button_down = value_of(b, data, 0).unwrap_or(0) != 0;
            }
        }
        if self.expected == usize::MAX || self.frame.len() >= self.expected {
            self.complete(h);
        }
    }

    /// The frame is whole: assign slots, emit changes, then the single-touch emulation.
    fn complete(&mut self, h: &InputHandle) {
        let contacts = core::mem::take(&mut self.frame);
        self.expected = 0;
        // Slots whose contact is gone are released.
        let mut released: Vec<usize> = Vec::new();
        for (i, s) in self.slots.iter_mut().enumerate() {
            if let Some(c) = s.contact {
                if !contacts.iter().any(|x| x.id == c) {
                    s.contact = None;
                    released.push(i);
                }
            }
        }
        // New contacts take the lowest free slot.
        let mut assigned: Vec<(usize, Contact, bool)> = Vec::new();
        for c in &contacts {
            let (slot, new) = match self.slots.iter().position(|s| s.contact == Some(c.id)) {
                Some(i) => (i, false),
                None => match self.slots.iter().position(|s| s.contact.is_none()) {
                    Some(i) => {
                        self.slots[i].contact = Some(c.id);
                        self.slots[i].tid = self.next_tracking;
                        self.next_tracking = (self.next_tracking + 1) & 0xffff;
                        (i, true)
                    }
                    None => continue,
                },
            };
            assigned.push((slot, *c, new));
        }
        // Events in slot order, as input_mt_sync_frame leaves them.
        let mut order: Vec<(usize, Option<(Contact, bool)>)> = released.iter().map(|&i| (i, None)).collect();
        order.extend(assigned.iter().map(|&(s, c, n)| (s, Some((c, n)))));
        order.sort_by_key(|o| o.0);
        for (slot, what) in &order {
            h.report(EV_ABS, ABS_MT_SLOT, *slot as i32);
            match what {
                None => h.report(EV_ABS, ABS_MT_TRACKING_ID, -1),
                Some((c, new)) => {
                    if *new {
                        h.report(EV_ABS, ABS_MT_TRACKING_ID, self.slots[*slot].tid);
                    }
                    h.report(EV_ABS, ABS_MT_POSITION_X, c.x);
                    h.report(EV_ABS, ABS_MT_POSITION_Y, c.y);
                    if self.has_pressure {
                        h.report(EV_ABS, ABS_MT_PRESSURE, c.pressure);
                    }
                    if self.has_size {
                        h.report(EV_ABS, ABS_MT_TOUCH_MAJOR, c.w);
                        h.report(EV_ABS, ABS_MT_TOUCH_MINOR, c.h);
                    }
                }
            }
        }
        // Pointer emulation (input_mt_report_pointer_emulation): touch, finger count, then the
        // position of the oldest contact.
        let n = assigned.len();
        h.report(EV_KEY, BTN_TOUCH, (n > 0) as i32);
        for (k, code) in [BTN_TOOL_FINGER, BTN_TOOL_DOUBLETAP, BTN_TOOL_TRIPLETAP, BTN_TOOL_QUADTAP, BTN_TOOL_QUINTTAP].into_iter().enumerate() {
            h.report(EV_KEY, code, (n == k + 1) as i32);
        }
        if let Some(&(_, c, _)) = assigned.iter().min_by_key(|a| self.slots[a.0].tid) {
            h.report(EV_ABS, ABS_X, c.x);
            h.report(EV_ABS, ABS_Y, c.y);
            if self.has_pressure {
                h.report(EV_ABS, ABS_PRESSURE, c.pressure);
            }
        }
        if self.button.is_some() {
            h.report(EV_KEY, BTN_LEFT, self.button_down as i32);
        }
        h.report(input::EV_SYN, SYN_REPORT, 0);
    }
}

// ---------------------------------------------------------------------------
// Mouse and keyboard
// ---------------------------------------------------------------------------

pub struct Mouse {
    buttons: Vec<Field>,
    rel: Vec<(Field, u16)>,
}

impl Mouse {
    fn new(rep: &Descriptor, desc: &HidDescriptor) -> Result<(Mouse, InputInfo), Errno> {
        let mut m = Mouse { buttons: Vec::new(), rel: Vec::new() };
        let mut info = InputInfo::new(&name_of(desc, "Mouse"), 0x18);
        info.props = INPUT_PROP_POINTER;
        for f in rep.fields_of(hp::INPUT) {
            let u = f.usage(0);
            if u >> 16 == hp::PAGE_BUTTON as u32 {
                m.buttons.push(f.clone());
            } else if f.variable() && matches!(u, U_X | U_Y | U_WHEEL | U_AC_PAN) {
                let code = match u {
                    U_X => REL_X,
                    U_Y => REL_Y,
                    U_WHEEL => REL_WHEEL,
                    _ => REL_HWHEEL,
                };
                info.set_rel(code);
                m.rel.push((f.clone(), code));
            }
        }
        if m.rel.is_empty() {
            return Err(ENODEV);
        }
        for b in [BTN_LEFT, BTN_RIGHT, BTN_MIDDLE] {
            info.set_key(b);
        }
        Ok((m, info))
    }

    fn report(&mut self, _rep: &Descriptor, id: u8, data: &[u8], h: &InputHandle) {
        for f in self.buttons.iter().filter(|f| f.report_id == id) {
            for i in 0..f.count.min(8) {
                if let Some(v) = value_of(f, data, i) {
                    let code = match (f.usage(i) & 0xffff) as u16 {
                        1 => BTN_LEFT,
                        2 => BTN_RIGHT,
                        3 => BTN_MIDDLE,
                        _ => continue,
                    };
                    h.report(EV_KEY, code, (v != 0) as i32);
                }
            }
        }
        for (f, code) in self.rel.iter().filter(|(f, _)| f.report_id == id) {
            if let Some(v) = value_of(f, data, 0) {
                h.report(EV_REL, *code, v);
            }
        }
        h.report(input::EV_SYN, SYN_REPORT, 0);
    }
}

pub struct Keyboard {
    fields: Vec<Field>,
    down: [u64; 4],
}

impl Keyboard {
    fn new(rep: &Descriptor, desc: &HidDescriptor) -> Result<(Keyboard, InputInfo), Errno> {
        let mut info = InputInfo::new(&name_of(desc, "Keyboard"), 0x18);
        let fields: Vec<Field> = rep.fields_of(hp::INPUT).filter(|f| f.usage(0) >> 16 == hp::PAGE_KEYBOARD as u32).cloned().collect();
        if fields.is_empty() {
            return Err(ENODEV);
        }
        for code in 1..256u16 {
            info.set_key(code);
        }
        Ok((Keyboard { fields, down: [0; 4] }, info))
    }

    fn report(&mut self, _rep: &Descriptor, id: u8, data: &[u8], h: &InputHandle) {
        let mut now = [0u64; 4];
        for f in self.fields.iter().filter(|f| f.report_id == id) {
            for i in 0..f.count.min(256) {
                let Some(v) = value_of(f, data, i) else { break };
                let usage = if f.variable() {
                    if v == 0 {
                        continue;
                    }
                    f.usage(i)
                } else {
                    // Array: the value is the usage; 0 = nothing, 1 = rollover error.
                    if v <= 1 {
                        continue;
                    }
                    (hp::PAGE_KEYBOARD as u32) << 16 | v as u32
                };
                let key = super::super::usb::hid::usage_to_key((usage & 0xffff) as u16);
                if key != 0 && key < 256 {
                    now[key as usize / 64] |= 1 << (key % 64);
                }
            }
        }
        let mut any = false;
        for key in 1..256usize {
            let (was, is) = (self.down[key / 64] >> (key % 64) & 1 != 0, now[key / 64] >> (key % 64) & 1 != 0);
            if was != is {
                h.report(EV_KEY, key as u16, is as i32);
                input::console_key(key as u16, is as i32);
                any = true;
            }
        }
        self.down = now;
        if any {
            h.report(input::EV_SYN, SYN_REPORT, 0);
        }
    }
}

// The pieces the self-test needs.
pub(crate) fn bind_for_test(bus: Arc<Bus>, addr: u16, hid_reg: u16) -> Result<Arc<HidDev>, Errno> {
    let d = HidDev::bind(bus, addr, hid_reg)?;
    DEVICES.lock().push(d.clone());
    Ok(d)
}

impl HidDev {
    pub(crate) fn stats(&self) -> (u64, u64) {
        *self.stats.lock()
    }
    pub(crate) fn event_index(&self) -> u32 {
        self.handle.index()
    }
    pub(crate) fn descriptor(&self) -> &Descriptor {
        &self.report
    }
}

pub(crate) fn classify_for_test(rep: &Descriptor, desc: &HidDescriptor) -> Result<(InputInfo, Decoder, bool), Errno> {
    classify(rep, desc, 0x7f, 99)
}

pub(crate) fn decode_for_test(dec: &mut Decoder, rep: &Descriptor, id: u8, data: &[u8], h: &InputHandle) {
    match dec {
        Decoder::Multitouch(m) => m.report(rep, id, data, h),
        Decoder::Mouse(m) => m.report(rep, id, data, h),
        Decoder::Keyboard(k) => k.report(rep, id, data, h),
    }
}
