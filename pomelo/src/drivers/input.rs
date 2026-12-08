// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! The input core and evdev: `/dev/input/eventN`.
//!
//! A driver describes a device ([`InputInfo`]), registers it with
//! [`register_device`] and feeds it with [`InputHandle::report`]; every open
//! `/dev/input/eventN` is an [`EvdevFile`] that receives the events in the
//! standard `struct input_event` format (24 bytes on x86-64) and answers the
//! `EVIOC*` ioctls libevdev/libinput use.
//!
//! Events are collected until `SYN_REPORT` and delivered to the clients as one
//! packet, so a reader never sees half a packet.  Like the Linux input core,
//! the layer drops events that do not change anything (a key that is already
//! down, a zero relative movement, an unchanged absolute value).

use super::drm::ioctl::Ctx;
use crate::arch::pic;
use crate::errno::*;
use crate::fs::{self, File, FileObject, POLLERR, POLLHUP, POLLIN, POLLOUT};
use crate::sync::Spinlock;
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::any::Any;
use core::sync::atomic::{AtomicU64, Ordering};

pub const EV_SYN: u16 = 0x00;
pub const EV_KEY: u16 = 0x01;
pub const EV_REL: u16 = 0x02;
pub const EV_ABS: u16 = 0x03;
pub const EV_MSC: u16 = 0x04;
pub const EV_SW: u16 = 0x05;
pub const EV_LED: u16 = 0x11;
pub const EV_SND: u16 = 0x12;
pub const EV_REP: u16 = 0x14;
pub const EV_FF: u16 = 0x15;
pub const SYN_REPORT: u16 = 0;
pub const SYN_DROPPED: u16 = 3;
pub const KEY_MAX: usize = 0x2ff;
pub const REL_MAX: usize = 0x0f;
pub const ABS_MAX: usize = 0x3f;
pub const BUS_VIRTUAL: u16 = 0x06;
pub const BUS_USB: u16 = 0x03;

/// Largest number of devices (the minor numbers `/dev/input/event0..`).
const MAX_DEVICES: usize = 32;
/// Events one client can have queued before it is told it lost some.
const CLIENT_QUEUE: usize = 1024;
/// Multitouch slots tracked per device (more are refused by the drivers).
pub const MT_SLOTS: usize = 16;
pub const ABS_MT_SLOT: u16 = 0x2f;
pub const ABS_MT_TRACKING_ID: u16 = 0x39;
const ABS_MT_LAST: u16 = 0x3d;
/// Largest packet kept while waiting for `SYN_REPORT`.
const MAX_PACKET: usize = 256;

/// `struct input_absinfo`.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct AbsInfo {
    pub value: i32,
    pub minimum: i32,
    pub maximum: i32,
    pub fuzz: i32,
    pub flat: i32,
    pub resolution: i32,
}

/// Receives output events (LEDs, sounds) that user space writes to the device.
pub trait OutputSink: Send + Sync {
    fn output(&self, typ: u16, code: u16, value: i32);
}

/// What a device can do, as `EVIOCGBIT` and friends report it.
pub struct InputInfo {
    pub name: String,
    pub phys: String,
    pub uniq: String,
    pub bustype: u16,
    pub vendor: u16,
    pub product: u16,
    pub version: u16,
    /// Bit n set: `INPUT_PROP_n`.
    pub props: u32,
    /// Bit n set: event type n is supported.
    pub ev: u32,
    /// Bit n set: key/button code n.
    pub key: [u64; 12],
    pub rel: u32,
    pub abs: u64,
    pub abs_info: [AbsInfo; 64],
    pub led: u32,
    pub msc: u32,
    pub sw: u32,
    pub snd: u32,
    pub sink: Option<Arc<dyn OutputSink>>,
}

impl InputInfo {
    pub fn new(name: &str, bustype: u16) -> InputInfo {
        InputInfo {
            name: name.into(),
            phys: String::new(),
            uniq: String::new(),
            bustype,
            vendor: 0,
            product: 0,
            version: 0,
            props: 0,
            ev: 1 << EV_SYN,
            key: [0; 12],
            rel: 0,
            abs: 0,
            abs_info: [AbsInfo::default(); 64],
            led: 0,
            msc: 0,
            sw: 0,
            snd: 0,
            sink: None,
        }
    }

    pub fn set_key(&mut self, code: u16) {
        self.ev |= 1 << EV_KEY;
        if let Some(w) = self.key.get_mut(code as usize / 64) {
            *w |= 1 << (code % 64);
        }
    }

    pub fn set_rel(&mut self, code: u16) {
        self.ev |= 1 << EV_REL;
        if code <= REL_MAX as u16 {
            self.rel |= 1 << code;
        }
    }

    pub fn set_abs(&mut self, code: u16, info: AbsInfo) {
        self.ev |= 1 << EV_ABS;
        if code <= ABS_MAX as u16 {
            self.abs |= 1 << code;
            self.abs_info[code as usize] = info;
        }
    }
}

#[derive(Clone, Copy)]
struct Ev {
    mono_ns: u64,
    typ: u16,
    code: u16,
    value: i32,
}

struct DevState {
    pending: Vec<(u16, u16, i32)>,
    keys: [u64; 12],
    leds: u32,
    abs: [i32; 64],
    /// Last value of each multitouch axis (ABS_MT_TOUCH_MAJOR..ABS_MT_TOOL_Y) per slot, so that
    /// a repeated value in another slot is not mistaken for "no change".
    mt: [[i32; 14]; MT_SLOTS],
    abs_info: [AbsInfo; 64],
    rep: [u32; 2],
    clients: Vec<Weak<EvdevFile>>,
    /// Id of the client that holds `EVIOCGRAB`.
    grab: Option<u64>,
    alive: bool,
}

pub struct InputDev {
    pub index: u32,
    info: InputInfo,
    st: Spinlock<DevState>,
}

/// Event numbers in use by ANY evdev provider (this module and `usb::input`), so
/// `/dev/input/eventN` names are unique across virtio-input, USB HID and others.
static NUMBERS: Spinlock<u64> = Spinlock::new(0);

/// Claim the lowest free event number.
pub fn claim_number() -> Option<u32> {
    let mut used = NUMBERS.lock();
    let n = (!*used).trailing_zeros();
    if n as usize >= MAX_DEVICES {
        return None;
    }
    *used |= 1 << n;
    Some(n)
}

pub fn release_number(n: u32) {
    if n < 64 {
        *NUMBERS.lock() &= !(1u64 << n);
    }
}

static DEVICES: Spinlock<Vec<Option<Arc<InputDev>>>> = Spinlock::new(Vec::new());
static NEXT_CLIENT: AtomicU64 = AtomicU64::new(1);

/// A registered device; dropping it unregisters the device.
pub struct InputHandle {
    dev: Arc<InputDev>,
}

/// Add a device and create its `/dev/input/eventN` node.
pub fn register_device(info: InputInfo) -> Result<InputHandle, Errno> {
    let mut table = DEVICES.lock();
    let index = claim_number().ok_or(ENOSPC)? as usize;
    while table.len() <= index {
        table.push(None);
    }
    let st = DevState {
        pending: Vec::new(),
        keys: [0; 12],
        leds: 0,
        abs: core::array::from_fn(|i| info.abs_info[i].value),
        mt: [[0; 14]; MT_SLOTS].map(|mut slot| {
            slot[(ABS_MT_TRACKING_ID - 0x30) as usize] = -1;
            slot
        }),
        abs_info: info.abs_info,
        rep: [250, 33],
        clients: Vec::new(),
        grab: None,
        alive: true,
    };
    let dev = Arc::new(InputDev { index: index as u32, info, st: Spinlock::new(st) });
    table[index] = Some(dev.clone());
    drop(table);
    if let Err(e) = fs::ramfs::add_input_node(index as u32) {
        println!("input: cannot create /dev/input/event{} (errno {})", index, e.0);
    }
    println!("input: event{}: \"{}\" [{:04x}:{:04x}]", index, dev.info.name, dev.info.vendor, dev.info.product);
    Ok(InputHandle { dev })
}

impl InputHandle {
    pub fn index(&self) -> u32 {
        self.dev.index
    }

    /// Report one event; `EV_SYN`/`SYN_REPORT` ends the packet.
    pub fn report(&self, typ: u16, code: u16, value: i32) {
        self.dev.report(typ, code, value);
    }

    pub fn sync(&self) {
        self.dev.report(EV_SYN, SYN_REPORT, 0);
    }

    /// Is anybody reading this device?  Polling drivers skip the hardware while nobody listens.
    pub fn has_clients(&self) -> bool {
        self.dev.st.lock().clients.iter().any(|c| c.strong_count() > 0)
    }
}

impl Drop for InputHandle {
    fn drop(&mut self) {
        self.dev.st.lock().alive = false;
        let mut t = DEVICES.lock();
        if let Some(slot) = t.get_mut(self.dev.index as usize) {
            *slot = None;
        }
        release_number(self.dev.index);
        drop(t);
        fs::notify();
    }
}

/// What /sys and uevents need to know about every registered device (see `drivers::devreg`).
pub fn snapshots() -> Vec<super::devreg::InputSnap> {
    DEVICES
        .lock()
        .iter()
        .flatten()
        .map(|d| {
            let i = &d.info;
            super::devreg::InputSnap {
                index: d.index,
                name: i.name.clone(),
                phys: i.phys.clone(),
                uniq: i.uniq.clone(),
                bustype: i.bustype,
                vendor: i.vendor,
                product: i.product,
                version: i.version,
                props: i.props,
                ev: i.ev,
                key: i.key,
                rel: i.rel,
                abs: i.abs,
                led: i.led,
                msc: i.msc,
                sw: i.sw,
                snd: i.snd,
            }
        })
        .collect()
}

/// Unregister everything (shutdown).
pub fn shutdown() {
    let all = core::mem::take(&mut *DEVICES.lock());
    for d in all.into_iter().flatten() {
        d.st.lock().alive = false;
    }
}

/// Timer tick: drivers that poll their hardware do it here.
pub fn on_tick() {
    super::virtio_input::poll();
}

fn bit(words: &[u64], n: usize) -> bool {
    words.get(n / 64).is_some_and(|w| w >> (n % 64) & 1 != 0)
}

impl InputDev {
    fn report(&self, typ: u16, code: u16, value: i32) {
        if typ == EV_KEY && value == 1 {
            crate::pm::key_pressed();
        }
        let mut st = self.st.lock();
        if !st.alive {
            return;
        }
        match typ {
            EV_SYN => {
                if code != SYN_REPORT {
                    return;
                }
                if st.pending.is_empty() {
                    return; // an empty packet carries no information
                }
                let now = pic::now_ns();
                let mut packet: Vec<Ev> = st.pending.drain(..).map(|(t, c, v)| Ev { mono_ns: now, typ: t, code: c, value: v }).collect();
                packet.push(Ev { mono_ns: now, typ: EV_SYN, code: SYN_REPORT, value: 0 });
                self.deliver(&mut st, &packet);
                drop(st);
                fs::notify();
            }
            EV_KEY => {
                if code as usize > KEY_MAX || !bit(&self.info.key, code as usize) {
                    return;
                }
                let down = bit(&st.keys, code as usize);
                match value {
                    0 | 1 if (value == 1) == down => return, // no change
                    2 if !down => return,                    // repeat of a key that is up
                    0 | 1 | 2 => {}
                    _ => return,
                }
                if value == 1 {
                    st.keys[code as usize / 64] |= 1 << (code % 64);
                } else if value == 0 {
                    st.keys[code as usize / 64] &= !(1 << (code % 64));
                }
                st.push(EV_KEY, code, value);
            }
            EV_REL => {
                if code as usize > REL_MAX || self.info.rel >> code & 1 == 0 || value == 0 {
                    return;
                }
                st.push(EV_REL, code, value);
            }
            EV_ABS => {
                if code as usize > ABS_MAX || self.info.abs >> code & 1 == 0 {
                    return;
                }
                if code > ABS_MT_SLOT && code <= ABS_MT_LAST {
                    // Per-slot axes are compared with that slot's previous value.
                    let slot = st.abs[ABS_MT_SLOT as usize];
                    let Some(cur) = (slot >= 0).then(|| st.mt.get_mut(slot as usize)).flatten() else { return };
                    let old = &mut cur[(code - 0x30) as usize];
                    if *old == value {
                        return;
                    }
                    *old = value;
                    st.push(EV_ABS, code, value);
                    return;
                }
                if st.abs[code as usize] == value {
                    return;
                }
                if code == ABS_MT_SLOT && !(0..MT_SLOTS as i32).contains(&value) {
                    return;
                }
                st.abs[code as usize] = value;
                st.abs_info[code as usize].value = value;
                st.push(EV_ABS, code, value);
            }
            EV_MSC | EV_SW | EV_LED | EV_SND => {
                if self.info.ev >> typ & 1 == 0 {
                    return;
                }
                st.push(typ, code, value);
            }
            _ => {}
        }
    }

    /// Queue `packet` at every client (only the grabbing one if there is one).
    fn deliver(&self, st: &mut DevState, packet: &[Ev]) {
        st.clients.retain(|c| c.strong_count() > 0);
        let grab = st.grab;
        for c in st.clients.iter().filter_map(|c| c.upgrade()) {
            if grab.is_some_and(|g| g != c.id) {
                continue;
            }
            let mut q = c.q.lock();
            if q.ev.len() + packet.len() > CLIENT_QUEUE {
                // Too slow: start over and say so (the client re-reads the state).
                q.ev.clear();
                q.ev.push_back(Ev { mono_ns: packet[0].mono_ns, typ: EV_SYN, code: SYN_DROPPED, value: 0 });
            }
            q.ev.extend(packet.iter().copied());
        }
    }
}

impl DevState {
    fn push(&mut self, typ: u16, code: u16, value: i32) {
        if self.pending.len() < MAX_PACKET {
            self.pending.push((typ, code, value));
        }
    }
}

// ---------------------------------------------------------------------------
// Open files.
// ---------------------------------------------------------------------------

struct Client {
    ev: VecDeque<Ev>,
    /// `CLOCK_*` timestamps use (REALTIME 0, MONOTONIC 1, BOOTTIME 7).
    clock: u32,
    revoked: bool,
}

pub struct EvdevFile {
    dev: Arc<InputDev>,
    id: u64,
    q: Spinlock<Client>,
}

pub fn open(node: u8, flags: u32, path: String) -> Result<Arc<File>, Errno> {
    let dev = DEVICES.lock().get(node as usize).cloned().flatten().ok_or(ENODEV)?;
    let f = Arc::new(EvdevFile {
        dev: dev.clone(),
        id: NEXT_CLIENT.fetch_add(1, Ordering::Relaxed),
        q: Spinlock::new(Client { ev: VecDeque::new(), clock: 0, revoked: false }),
    });
    dev.st.lock().clients.push(Arc::downgrade(&f));
    Ok(File::object_at(f, flags, path))
}

const EVENT_SIZE: usize = 24;

impl FileObject for EvdevFile {
    fn read(&self, out: &mut [u8], nonblock: bool) -> Result<usize, Errno> {
        if out.len() < EVENT_SIZE {
            return Err(EINVAL);
        }
        loop {
            {
                let mut q = self.q.lock();
                if q.revoked || !self.dev.st.lock().alive {
                    return Err(ENODEV);
                }
                let mut n = 0;
                let epoch_ns = pic::boot_epoch().saturating_mul(1_000_000_000);
                while n + EVENT_SIZE <= out.len() {
                    let Some(e) = q.ev.pop_front() else { break };
                    let ns = if q.clock == 0 { e.mono_ns.saturating_add(epoch_ns) } else { e.mono_ns };
                    out[n..n + 8].copy_from_slice(&((ns / 1_000_000_000) as i64).to_le_bytes());
                    out[n + 8..n + 16].copy_from_slice(&((ns % 1_000_000_000 / 1000) as i64).to_le_bytes());
                    out[n + 16..n + 18].copy_from_slice(&e.typ.to_le_bytes());
                    out[n + 18..n + 20].copy_from_slice(&e.code.to_le_bytes());
                    out[n + 20..n + 24].copy_from_slice(&e.value.to_le_bytes());
                    n += EVENT_SIZE;
                }
                if n > 0 {
                    return Ok(n);
                }
            }
            if nonblock {
                return Err(EAGAIN);
            }
            if crate::task::signal::pending() {
                return Err(EINTR);
            }
            // Woken by fs::notify() on SYN_REPORT; the short deadline also covers a wake-up that lands between
            // the queue check above and going to sleep (events arrive from the timer tick).
            fs::POLL_WQ.sleep_until(Some(pic::ticks() + 2));
        }
    }

    /// Output events: LEDs and sounds go to the device, the rest is ignored.
    fn write(&self, buf: &[u8], _nonblock: bool) -> Result<usize, Errno> {
        if self.q.lock().revoked {
            return Err(ENODEV);
        }
        let mut n = 0;
        while n + EVENT_SIZE <= buf.len() {
            let e = &buf[n..n + EVENT_SIZE];
            let typ = u16::from_le_bytes([e[16], e[17]]);
            let code = u16::from_le_bytes([e[18], e[19]]);
            let value = i32::from_le_bytes(e[20..24].try_into().unwrap());
            if matches!(typ, EV_LED | EV_SND) && self.dev.info.ev >> typ & 1 != 0 {
                if typ == EV_LED && code < 32 {
                    let mut st = self.dev.st.lock();
                    if value != 0 { st.leds |= 1 << code } else { st.leds &= !(1 << code) }
                }
                if let Some(s) = &self.dev.info.sink {
                    s.output(typ, code, value);
                }
            }
            n += EVENT_SIZE;
        }
        Ok(n)
    }

    fn poll(&self) -> u32 {
        let q = self.q.lock();
        let mut m = POLLOUT;
        if !q.ev.is_empty() {
            m |= POLLIN;
        }
        if q.revoked || !self.dev.st.lock().alive {
            m |= POLLERR | POLLHUP | POLLIN;
        }
        m
    }

    fn label(&self) -> &'static str {
        "/dev/input/event"
    }

    /// FIONREAD: bytes of queued events.
    fn readable_bytes(&self) -> Option<usize> {
        Some(self.q.lock().ev.len() * EVENT_SIZE)
    }

    // fstat reports the device number too (libinput maps the fd back to its udev device).
    fn rdev(&self) -> u64 {
        (13 << 8) | (64 + self.dev.index as u64)
    }

    fn mode(&self) -> u32 {
        0o20660
    }

    fn on_close(&self) {
        let mut st = self.dev.st.lock();
        if st.grab == Some(self.id) {
            st.grab = None;
        }
        let me = self.id;
        st.clients.retain(|c| c.upgrade().is_some_and(|c| c.id != me));
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

// ---------------------------------------------------------------------------
// ioctl.
// ---------------------------------------------------------------------------

/// Copy `bits` (little-endian words) to the user buffer, in whole long words
/// like Linux; returns the byte count.
fn put_bits(ctx: &dyn Ctx, arg: u64, len: usize, bits: &[u64]) -> Result<u64, Errno> {
    let mut raw = Vec::with_capacity(bits.len() * 8);
    bits.iter().for_each(|w| raw.extend_from_slice(&w.to_le_bytes()));
    let n = raw.len().min(len);
    if n > 0 {
        ctx.write(arg, &raw[..n])?;
    }
    Ok(n as u64)
}

fn put_str(ctx: &dyn Ctx, arg: u64, len: usize, s: &str) -> Result<u64, Errno> {
    if s.is_empty() {
        return Err(ENOENT);
    }
    let mut raw: Vec<u8> = s.as_bytes().to_vec();
    raw.push(0);
    let n = raw.len().min(len);
    if n > 0 {
        // The string is cut to fit but stays terminated.
        raw[n - 1] = 0;
        ctx.write(arg, &raw[..n])?;
    }
    Ok(n as u64)
}

pub fn ioctl(f: &EvdevFile, _flags: u32, ctx: &dyn Ctx, req: u32, arg: u64) -> Result<u64, Errno> {
    let dir = req >> 30;
    let size = (req >> 16 & 0x3fff) as usize;
    let nr = (req & 0xff) as usize;
    if req == 0x541b {
        // FIONREAD: bytes of queued events
        let n = (f.q.lock().ev.len() * EVENT_SIZE) as i32;
        return ctx.write(arg, &n.to_le_bytes()).map(|_| 0);
    }
    if (req >> 8) & 0xff != b'E' as u32 {
        return Err(ENOTTY);
    }
    let dev = &f.dev;
    // These two take the value itself, not a pointer.
    if req == 0x4004_4590 {
        // EVIOCGRAB
        let mut st = dev.st.lock();
        return if arg != 0 {
            match st.grab {
                Some(g) if g != f.id => Err(EBUSY),
                _ => {
                    st.grab = Some(f.id);
                    Ok(0)
                }
            }
        } else if st.grab == Some(f.id) {
            st.grab = None;
            Ok(0)
        } else {
            Err(EINVAL)
        };
    }
    if req == 0x4004_4591 {
        // EVIOCREVOKE
        if arg != 0 {
            return Err(EINVAL);
        }
        f.q.lock().revoked = true;
        let mut st = dev.st.lock();
        if st.grab == Some(f.id) {
            st.grab = None;
        }
        return Ok(0);
    }
    if f.q.lock().revoked {
        return Err(ENODEV);
    }
    let st = dev.st.lock();
    match (dir, nr) {
        (2, 0x01) => {
            drop(st);
            ctx.write(arg, &0x0001_0001u32.to_le_bytes()).map(|_| 0)
        }
        (2, 0x02) => {
            let i = &dev.info;
            let mut b = [0u8; 8];
            for (k, v) in [i.bustype, i.vendor, i.product, i.version].iter().enumerate() {
                b[2 * k..2 * k + 2].copy_from_slice(&v.to_le_bytes());
            }
            drop(st);
            ctx.write(arg, &b).map(|_| 0)
        }
        (2, 0x03) => {
            let mut b = [0u8; 8];
            b[..4].copy_from_slice(&st.rep[0].to_le_bytes());
            b[4..].copy_from_slice(&st.rep[1].to_le_bytes());
            drop(st);
            ctx.write(arg, &b).map(|_| 0)
        }
        (1, 0x03) => {
            drop(st);
            let mut b = [0u8; 8];
            ctx.read(arg, &mut b)?;
            let (d, p) = (u32::from_le_bytes(b[..4].try_into().unwrap()), u32::from_le_bytes(b[4..].try_into().unwrap()));
            dev.st.lock().rep = [d, p];
            Ok(0)
        }
        (2, 0x06) => {
            drop(st);
            put_str(ctx, arg, size, &dev.info.name)
        }
        (2, 0x07) => {
            drop(st);
            put_str(ctx, arg, size, &dev.info.phys)
        }
        (2, 0x08) => {
            drop(st);
            put_str(ctx, arg, size, &dev.info.uniq)
        }
        (2, 0x09) => {
            drop(st);
            put_bits(ctx, arg, size, &[dev.info.props as u64])
        }
        (2, 0x18) => {
            let keys = st.keys;
            drop(st);
            put_bits(ctx, arg, size, &keys)
        }
        (2, 0x19) => {
            let leds = st.leds as u64;
            drop(st);
            put_bits(ctx, arg, size, &[leds])
        }
        (2, 0x1a | 0x1b) => {
            drop(st);
            put_bits(ctx, arg, size, &[0])
        }
        (2, 0x20..=0x3f) => {
            drop(st);
            let i = &dev.info;
            match nr - 0x20 {
                0 => put_bits(ctx, arg, size, &[i.ev as u64]),
                t if t == EV_KEY as usize => put_bits(ctx, arg, size, &i.key),
                t if t == EV_REL as usize => put_bits(ctx, arg, size, &[i.rel as u64]),
                t if t == EV_ABS as usize => put_bits(ctx, arg, size, &[i.abs]),
                t if t == EV_MSC as usize => put_bits(ctx, arg, size, &[i.msc as u64]),
                t if t == EV_SW as usize => put_bits(ctx, arg, size, &[i.sw as u64]),
                t if t == EV_LED as usize => put_bits(ctx, arg, size, &[i.led as u64]),
                t if t == EV_SND as usize => put_bits(ctx, arg, size, &[i.snd as u64]),
                t if t == EV_FF as usize || t == EV_REP as usize => put_bits(ctx, arg, size, &[0]),
                _ => Err(EINVAL),
            }
        }
        (2, 0x40..=0x7f) => {
            let axis = nr - 0x40;
            if dev.info.abs >> axis & 1 == 0 {
                return Err(EINVAL);
            }
            let a = st.abs_info[axis];
            drop(st);
            let mut b = Vec::with_capacity(24);
            for v in [a.value, a.minimum, a.maximum, a.fuzz, a.flat, a.resolution] {
                b.extend_from_slice(&v.to_le_bytes());
            }
            let n = size.min(24);
            ctx.write(arg, &b[..n]).map(|_| 0)
        }
        (1, 0xc0..=0xff) => {
            let axis = nr - 0xc0;
            if dev.info.abs >> axis & 1 == 0 {
                return Err(EINVAL);
            }
            drop(st);
            let mut b = [0u8; 24];
            ctx.read(arg, &mut b[..size.min(24)])?;
            let v = |i: usize| i32::from_le_bytes(b[4 * i..4 * i + 4].try_into().unwrap());
            let mut st = dev.st.lock();
            // The value itself is owned by the device; the rest can be changed.
            let keep = st.abs_info[axis].value;
            st.abs_info[axis] = AbsInfo { value: keep, minimum: v(1), maximum: v(2), fuzz: v(3), flat: v(4), resolution: v(5) };
            Ok(0)
        }
        (1, 0xa0) => {
            drop(st);
            let mut b = [0u8; 4];
            ctx.read(arg, &mut b)?;
            let clk = i32::from_le_bytes(b);
            if !matches!(clk, 0 | 1 | 7) {
                return Err(EINVAL);
            }
            f.q.lock().clock = clk as u32;
            Ok(0)
        }
        (2, 0x84) => {
            drop(st);
            ctx.write(arg, &0i32.to_le_bytes()).map(|_| 0)
        }
        (2 | 3, 0x92) | (1 | 3, 0x93) => Err(EOPNOTSUPP),
        (1, 0x80 | 0x81) => Err(EOPNOTSUPP), // force feedback
        _ => Err(EINVAL),
    }
}

const EBUSY: Errno = Errno(16);

// ---------------------------------------------------------------------------
// Keyboard to console.
// ---------------------------------------------------------------------------

/// Feed a key event of an evdev keyboard to the text console (the tty), like
/// the PS/2 driver does, unless a graphical program owns the display.
pub fn console_key(code: u16, value: i32) {
    if code == 1 && value == 1 {
        crate::splash::key_esc();
    }
    if value == 2 || crate::fbcon::graphics() {
        return;
    }
    // Evdev codes up to 0x58 equal set-1 make codes; the extended keys are listed here.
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
    let sc = make | if value == 0 { 0x80 } else { 0 };
    let mut out = Vec::new();
    if ext {
        super::ps2::feed_scancode(0xe0, &mut |b| out.extend_from_slice(b));
    }
    super::ps2::feed_scancode(sc, &mut |b| out.extend_from_slice(b));
    if !out.is_empty() {
        fs::tty::feed_input(&out);
    }
}
