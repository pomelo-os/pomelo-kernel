// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! `/dev/gpiochipN`: the GPIO character device ABI (include/uapi/linux/gpio.h), root only.
//!
//! Version 2 (line requests with per-line attributes, edge events with sequence numbers) and the
//! version 1 calls libgpiod 1.x still uses (line handles, line events).  Requesting a line
//! returns a descriptor that owns the lines until it is closed.  Everything from user space is
//! validated first; hostile counts, offsets and flag combinations get EINVAL, never a panic.
//!
//! Not implemented: line info watches (EOPNOTSUPP), the hardware timestamp clock, and software
//! debounce (the period is accepted and ignored).

use super::*;
use crate::fs::{self, FileObject, POLLERR, POLLIN, POLLOUT};
use crate::syscall::{uread, uwrite};
use crate::task::Process;
use alloc::collections::VecDeque;
use alloc::sync::Weak;

const fn ioc(dir: u32, nr: u32, size: u32) -> u32 {
    dir << 30 | size << 16 | 0xB4 << 8 | nr
}
const R: u32 = 2;
const W: u32 = 1;
const RW: u32 = 3;
const CHIPINFO: u32 = ioc(R, 1, 68);
const LINEINFO: u32 = ioc(RW, 2, 72);
const LINEHANDLE: u32 = ioc(RW, 3, 364);
const LINEEVENT: u32 = ioc(RW, 4, 48);
const V2_LINEINFO: u32 = ioc(RW, 5, 256);
const V2_LINEINFO_WATCH: u32 = ioc(RW, 6, 256);
const V2_GET_LINE: u32 = ioc(RW, 7, 592);
const H_GET_VALUES: u32 = ioc(RW, 8, 64);
const H_SET_VALUES: u32 = ioc(RW, 9, 64);
const H_SET_CONFIG: u32 = ioc(RW, 0xA, 84);
const LINEINFO_WATCH: u32 = ioc(RW, 0xB, 72);
const LINEINFO_UNWATCH: u32 = ioc(RW, 0xC, 4);
const V2_SET_CONFIG: u32 = ioc(RW, 0xD, 272);
const V2_GET_VALUES: u32 = ioc(RW, 0xE, 16);
const V2_SET_VALUES: u32 = ioc(RW, 0xF, 16);
#[allow(dead_code)]
const _UNUSED: u32 = W;

pub const F_USED: u64 = 1 << 0;
pub const F_ACTIVE_LOW: u64 = 1 << 1;
pub const F_INPUT: u64 = 1 << 2;
pub const F_OUTPUT: u64 = 1 << 3;
pub const F_RISING: u64 = 1 << 4;
pub const F_FALLING: u64 = 1 << 5;
pub const F_OPEN_DRAIN: u64 = 1 << 6;
pub const F_OPEN_SOURCE: u64 = 1 << 7;
pub const F_PULL_UP: u64 = 1 << 8;
pub const F_PULL_DOWN: u64 = 1 << 9;
pub const F_BIAS_OFF: u64 = 1 << 10;
const F_CLOCK_RT: u64 = 1 << 11;
const F_CLOCK_HTE: u64 = 1 << 12;
/// What a request may set (USED is output only).
const F_SETTABLE: u64 = F_ACTIVE_LOW | F_INPUT | F_OUTPUT | F_RISING | F_FALLING | F_OPEN_DRAIN | F_OPEN_SOURCE | F_PULL_UP | F_PULL_DOWN | F_BIAS_OFF | F_CLOCK_RT | F_CLOCK_HTE;
const F_BIAS: u64 = F_PULL_UP | F_PULL_DOWN | F_BIAS_OFF;
const F_EDGE: u64 = F_RISING | F_FALLING;

const MAX_LINES: usize = 64;
const MAX_ATTRS: usize = 10;

fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}
fn u64_at(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}
fn put32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_le_bytes());
}
fn put64(b: &mut [u8], o: usize, v: u64) {
    b[o..o + 8].copy_from_slice(&v.to_le_bytes());
}
fn put_name(b: &mut [u8], o: usize, s: &str) {
    for (i, c) in s.bytes().take(31).enumerate() {
        b[o + i] = c;
    }
}
fn get_name(b: &[u8]) -> String {
    let e = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..e]).chars().filter(|c| !c.is_control()).take(31).collect()
}

/// Linux's `gpio_v2_line_flags_validate`.
fn validate(f: u64) -> Result<(), Errno> {
    if f & !F_SETTABLE != 0 {
        return Err(EINVAL);
    }
    if f & F_INPUT != 0 && f & F_OUTPUT != 0 {
        return Err(EINVAL);
    }
    if f & F_EDGE != 0 && f & F_INPUT == 0 {
        return Err(EINVAL);
    }
    if f & F_CLOCK_RT != 0 && f & F_CLOCK_HTE != 0 {
        return Err(EINVAL);
    }
    if f & F_CLOCK_HTE != 0 {
        return Err(EOPNOTSUPP);
    }
    if f & (F_OPEN_DRAIN | F_OPEN_SOURCE) != 0 && f & F_OUTPUT == 0 {
        return Err(EINVAL);
    }
    if f & F_OPEN_DRAIN != 0 && f & F_OPEN_SOURCE != 0 {
        return Err(EINVAL);
    }
    if (f & F_BIAS).count_ones() > 1 {
        return Err(EINVAL);
    }
    if f & F_BIAS != 0 && f & (F_INPUT | F_OUTPUT) == 0 {
        return Err(EINVAL);
    }
    if f & F_BIAS != 0 && f & F_OUTPUT != 0 && f & (F_OPEN_DRAIN | F_OPEN_SOURCE) == 0 {
        return Err(EINVAL);
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq)]
enum Abi {
    V1Handle,
    V1Event,
    V2,
}

struct Ev {
    ts: u64,
    id: u32,
    off: u32,
    seqno: u32,
    line_seqno: u32,
}

struct Queue {
    ev: VecDeque<Ev>,
    cap: usize,
    seqno: u32,
    line_seqno: Vec<u32>,
}

struct LineReq {
    e: Arc<Entry>,
    offsets: Vec<u32>,
    abi: Abi,
    /// Per requested line: the v2 flags in force.
    flags: Spinlock<Vec<u64>>,
    q: Spinlock<Queue>,
}

static LIVE: Spinlock<Vec<Weak<LineReq>>> = Spinlock::new(Vec::new());

pub fn shutdown() {
    *LIVE.lock() = Vec::new();
}

struct Sink(Weak<LineReq>);

impl IrqSink for Sink {
    fn fire(&self, off: u32, rising: bool, ts: u64) {
        let Some(r) = self.0.upgrade() else { return };
        let Some(i) = r.offsets.iter().position(|&o| o == off) else { return };
        let f = r.flags.lock()[i];
        // Events are logical: an active-low line rises when the pin falls.
        let lrising = rising != (f & F_ACTIVE_LOW != 0);
        if !(lrising && f & F_RISING != 0 || !lrising && f & F_FALLING != 0) {
            return;
        }
        let mut q = r.q.lock();
        if q.ev.len() >= q.cap {
            return; // the buffer is full: Linux drops the newest too
        }
        q.seqno = q.seqno.wrapping_add(1);
        q.line_seqno[i] = q.line_seqno[i].wrapping_add(1);
        let e = Ev { ts, id: if lrising { 1 } else { 2 }, off, seqno: q.seqno, line_seqno: q.line_seqno[i] };
        q.ev.push_back(e);
        drop(q);
        fs::notify();
    }
}

impl Drop for LineReq {
    fn drop(&mut self) {
        for &o in &self.offsets {
            self.e.free(o);
        }
    }
}

impl LineReq {
    /// Program the hardware for the flags of line `i` and (for outputs) the logical value.
    fn apply_line(self: &Arc<Self>, i: usize, f: u64, val: bool) -> Result<(), Errno> {
        let (e, off) = (&self.e, self.offsets[i]);
        let phys = val != (f & F_ACTIVE_LOW != 0);
        if f & F_INPUT != 0 {
            e.chip.dir_in(off)?;
        } else if f & F_OUTPUT != 0 {
            self.drive(f, off, phys)?;
        }
        let bias = if f & F_PULL_UP != 0 {
            Bias::PullUp
        } else if f & F_PULL_DOWN != 0 {
            Bias::PullDown
        } else if f & F_BIAS_OFF != 0 {
            Bias::Disabled
        } else {
            Bias::AsIs
        };
        if bias != Bias::AsIs {
            e.chip.set_bias(off, bias)?;
        }
        if f & F_EDGE != 0 {
            let sink: Arc<dyn IrqSink> = Arc::new(Sink(Arc::downgrade(self)));
            e.set_irq(off, Trig::Both, sink)?;
        } else {
            e.clear_irq(off);
        }
        let kind = if f & (F_INPUT | F_OUTPUT) == 0 && e.chip.is_out(off).unwrap_or(false) { F_OUTPUT } else if f & (F_INPUT | F_OUTPUT) == 0 { F_INPUT } else { 0 };
        e.set_flags(off, f | kind | F_USED);
        Ok(())
    }

    /// Write a physical output level, honouring open drain / open source.
    fn drive(&self, f: u64, off: u32, phys: bool) -> Result<(), Errno> {
        let c = &self.e.chip;
        if f & F_OPEN_DRAIN != 0 {
            if phys { c.dir_in(off) } else { c.dir_out(off, false) }
        } else if f & F_OPEN_SOURCE != 0 {
            if phys { c.dir_out(off, true) } else { c.dir_in(off) }
        } else {
            c.dir_out(off, phys)
        }
    }

    fn get_values(&self, mask: u64) -> Result<u64, Errno> {
        let f = self.flags.lock().clone();
        let mut bits = 0u64;
        for (i, &off) in self.offsets.iter().enumerate() {
            if mask >> i & 1 != 0 {
                let v = self.e.chip.get(off)? != (f[i] & F_ACTIVE_LOW != 0);
                bits |= (v as u64) << i;
            }
        }
        Ok(bits)
    }

    fn set_values(&self, mask: u64, bits: u64) -> Result<(), Errno> {
        let f = self.flags.lock().clone();
        let mut any = false;
        for (i, &off) in self.offsets.iter().enumerate() {
            if mask >> i & 1 != 0 && f[i] & F_OUTPUT != 0 {
                any = true;
                let phys = (bits >> i & 1 != 0) != (f[i] & F_ACTIVE_LOW != 0);
                self.drive(f[i], off, phys)?;
            }
        }
        if mask != 0 && !any {
            return Err(EPERM);
        }
        Ok(())
    }
}

/// Decode a `gpio_v2_line_config` into per-line flags and output values.
fn parse_config(c: &[u8], n: usize, outvals: &mut [bool]) -> Result<Vec<u64>, Errno> {
    let base = u64_at(c, 0);
    let na = u32_at(c, 8) as usize;
    if na > MAX_ATTRS || c[12..32].iter().any(|&x| x != 0) {
        return Err(EINVAL);
    }
    let mut flags = alloc::vec![base; n];
    let all = if n >= 64 { !0u64 } else { (1u64 << n) - 1 };
    for a in 0..na {
        let o = 32 + a * 24;
        let (id, pad, val, mask) = (u32_at(c, o), u32_at(c, o + 4), u64_at(c, o + 8), u64_at(c, o + 16));
        if pad != 0 || mask == 0 || mask & !all != 0 {
            return Err(EINVAL);
        }
        for i in 0..n {
            if mask >> i & 1 == 0 {
                continue;
            }
            match id {
                1 => flags[i] = val,
                2 => outvals[i] = val >> i & 1 != 0,
                3 => {} // debounce period: accepted, not applied
                _ => return Err(EINVAL),
            }
        }
    }
    for &f in &flags {
        validate(f)?;
    }
    Ok(flags)
}

pub const RDEV_MAJOR: u64 = CDEV_MAJOR as u64;

pub struct ChipFile {
    e: Arc<Entry>,
}

pub fn open(nr: u8, flags: u32, path: String) -> Result<Arc<fs::File>, Errno> {
    if crate::task::current().cred.lock().euid != 0 {
        return Err(EACCES);
    }
    let e = chip(nr as u32).ok_or(ENXIO)?;
    Ok(fs::File::object_at(Arc::new(ChipFile { e }), flags, path))
}

impl ChipFile {
    fn lineinfo(&self, off: u32, v2: bool) -> Result<Vec<u8>, Errno> {
        let li = self.e.info(off)?;
        let mut f = li.flags & !F_USED;
        if f & (F_INPUT | F_OUTPUT) == 0 {
            f |= if li.out { F_OUTPUT } else { F_INPUT };
        }
        let used = li.used;
        if v2 {
            let mut b = alloc::vec![0u8; 256];
            put_name(&mut b, 0, &li.name);
            put_name(&mut b, 32, &li.consumer);
            put32(&mut b, 64, off);
            put64(&mut b, 72, f | if used { F_USED } else { 0 });
            Ok(b)
        } else {
            let mut b = alloc::vec![0u8; 72];
            put32(&mut b, 0, off);
            let mut v1 = 0u32;
            if used {
                v1 |= 1;
            }
            if f & F_OUTPUT != 0 {
                v1 |= 2;
            }
            for (v2f, v1f) in [(F_ACTIVE_LOW, 4), (F_OPEN_DRAIN, 8), (F_OPEN_SOURCE, 16), (F_PULL_UP, 32), (F_PULL_DOWN, 64), (F_BIAS_OFF, 128)] {
                if f & v2f != 0 {
                    v1 |= v1f;
                }
            }
            put32(&mut b, 4, v1);
            put_name(&mut b, 8, &li.name);
            put_name(&mut b, 40, &li.consumer);
            Ok(b)
        }
    }

    /// Take the lines, build the request object and hand back its descriptor.
    fn make(&self, p: &Process, offsets: Vec<u32>, consumer: &str, abi: Abi, flags: Vec<u64>, outvals: &[bool], cap: usize) -> Result<i32, Errno> {
        let n = offsets.len();
        let mut taken = 0;
        let mut res = Ok(());
        for &o in &offsets {
            match self.e.request(o, if consumer.is_empty() { "?" } else { consumer }) {
                Ok(()) => taken += 1,
                Err(e) => {
                    res = Err(e);
                    break;
                }
            }
        }
        if let Err(e) = res {
            for &o in &offsets[..taken] {
                self.e.free(o);
            }
            return Err(e);
        }
        // From here the request owns the lines: its Drop releases them on any failure.
        let req = Arc::new(LineReq { e: self.e.clone(), offsets, abi, flags: Spinlock::new(flags.clone()), q: Spinlock::new(Queue { ev: VecDeque::new(), cap, seqno: 0, line_seqno: alloc::vec![0; n] }) });
        for i in 0..n {
            req.apply_line(i, flags[i], outvals[i])?;
        }
        {
            let mut l = LIVE.lock();
            l.retain(|w| w.strong_count() > 0);
            l.push(Arc::downgrade(&req));
        }
        let file = fs::File::object_at(req, 0, String::from("anon_inode:gpio-line"));
        let fd = p.files.lock().install(file, true, 0)?;
        i32::try_from(fd).map_err(|_| EMFILE)
    }

    fn get_line_v2(&self, p: &Process, arg: u64) -> Result<u64, Errno> {
        let mut b = alloc::vec![0u8; 592];
        uread(p, arg, &mut b)?;
        let n = u32_at(&b, 560) as usize;
        if n == 0 || n > MAX_LINES || b[568..588].iter().any(|&x| x != 0) {
            return Err(EINVAL);
        }
        let offsets: Vec<u32> = (0..n).map(|i| u32_at(&b, i * 4)).collect();
        if offsets.iter().any(|&o| o >= self.e.ngpio) {
            return Err(EINVAL);
        }
        let mut outvals = alloc::vec![false; n];
        let flags = parse_config(&b[288..560], n, &mut outvals)?;
        let cap = match u32_at(&b, 564) as usize {
            0 => 16 * n,
            c => c.min(16 * MAX_LINES),
        };
        let fd = self.make(p, offsets, &get_name(&b[256..288]), Abi::V2, flags, &outvals, cap)?;
        uwrite(p, arg + 588, &fd.to_le_bytes())?;
        Ok(0)
    }

    fn get_handle_v1(&self, p: &Process, arg: u64) -> Result<u64, Errno> {
        let mut b = alloc::vec![0u8; 364];
        uread(p, arg, &mut b)?;
        let n = u32_at(&b, 356) as usize;
        if n == 0 || n > MAX_LINES {
            return Err(EINVAL);
        }
        let offsets: Vec<u32> = (0..n).map(|i| u32_at(&b, i * 4)).collect();
        if offsets.iter().any(|&o| o >= self.e.ngpio) {
            return Err(EINVAL);
        }
        let f = v1_flags(u32_at(&b, 256))?;
        let outvals: Vec<bool> = (0..n).map(|i| b[260 + i] != 0).collect();
        let fd = self.make(p, offsets, &get_name(&b[324..356]), Abi::V1Handle, alloc::vec![f; n], &outvals, 1)?;
        uwrite(p, arg + 360, &fd.to_le_bytes())?;
        Ok(0)
    }

    fn get_event_v1(&self, p: &Process, arg: u64) -> Result<u64, Errno> {
        let mut b = alloc::vec![0u8; 48];
        uread(p, arg, &mut b)?;
        let (off, hf, ef) = (u32_at(&b, 0), u32_at(&b, 4), u32_at(&b, 8));
        if off >= self.e.ngpio || hf & 2 != 0 || ef & !3 != 0 || ef == 0 {
            return Err(EINVAL);
        }
        // Event requests are inputs; the other handle flags carry over (ACTIVE_LOW, bias).
        let mut f = v1_flags(hf | 1)?;
        if ef & 1 != 0 {
            f |= F_RISING;
        }
        if ef & 2 != 0 {
            f |= F_FALLING;
        }
        let fd = self.make(p, alloc::vec![off], &get_name(&b[12..44]), Abi::V1Event, alloc::vec![f], &[false], 16)?;
        uwrite(p, arg + 44, &fd.to_le_bytes())?;
        Ok(0)
    }
}

/// v1 `GPIOHANDLE_REQUEST_*` flags as v2 flags.
fn v1_flags(h: u32) -> Result<u64, Errno> {
    if h & !0xff != 0 {
        return Err(EINVAL);
    }
    let mut f = 0u64;
    for (a, b) in [(1, F_INPUT), (2, F_OUTPUT), (4, F_ACTIVE_LOW), (8, F_OPEN_DRAIN), (16, F_OPEN_SOURCE), (32, F_PULL_UP), (64, F_PULL_DOWN), (128, F_BIAS_OFF)] {
        if h & a != 0 {
            f |= b;
        }
    }
    validate(f)?;
    Ok(f)
}

impl FileObject for ChipFile {
    fn poll(&self) -> u32 {
        POLLIN | POLLOUT
    }
    fn mode(&self) -> u32 {
        0o020600
    }
    fn rdev(&self) -> u64 {
        (RDEV_MAJOR << 8) | self.e.nr as u64
    }
    fn label(&self) -> &'static str {
        "/dev/gpiochip"
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }

    fn ioctl(&self, p: &Process, request: u64, arg: u64) -> Option<Result<u64, Errno>> {
        let r = match request as u32 {
            CHIPINFO => {
                let mut b = [0u8; 68];
                put_name(&mut b, 0, &alloc::format!("gpiochip{}", self.e.nr));
                put_name(&mut b, 32, &self.e.chip.label());
                put32(&mut b, 64, self.e.ngpio);
                uwrite(p, arg, &b).map(|_| 0)
            }
            V2_LINEINFO | LINEINFO => {
                let v2 = request as u32 == V2_LINEINFO;
                let mut b = alloc::vec![0u8; if v2 { 256 } else { 72 }];
                (|| {
                    uread(p, arg, &mut b)?;
                    let off = if v2 { u32_at(&b, 64) } else { u32_at(&b, 0) };
                    let out = self.lineinfo(off, v2)?;
                    uwrite(p, arg, &out).map(|_| 0)
                })()
            }
            V2_LINEINFO_WATCH | LINEINFO_WATCH => Err(EOPNOTSUPP),
            LINEINFO_UNWATCH => Err(EBUSY),
            V2_GET_LINE => self.get_line_v2(p, arg),
            LINEHANDLE => self.get_handle_v1(p, arg),
            LINEEVENT => self.get_event_v1(p, arg),
            _ => return None,
        };
        Some(r)
    }
}

impl FileObject for LineReq {
    fn read(&self, out: &mut [u8], nonblock: bool) -> Result<usize, Errno> {
        if self.abi == Abi::V1Handle {
            return Err(EINVAL);
        }
        let sz = if self.abi == Abi::V2 { 48 } else { 16 };
        if out.len() < sz {
            return Err(EINVAL);
        }
        loop {
            {
                let mut q = self.q.lock();
                let mut n = 0;
                while n + sz <= out.len() {
                    let Some(e) = q.ev.pop_front() else { break };
                    out[n..n + sz].fill(0);
                    put64(&mut out[n..], 0, e.ts);
                    put32(&mut out[n..], 8, e.id);
                    if sz == 48 {
                        put32(&mut out[n..], 12, e.off);
                        put32(&mut out[n..], 16, e.seqno);
                        put32(&mut out[n..], 20, e.line_seqno);
                    }
                    n += sz;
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
            // Events come from the timer tick; the short deadline covers a wake-up that lands
            // between the check above and going to sleep.
            fs::POLL_WQ.sleep_until(Some(crate::arch::pic::ticks() + 2));
        }
    }

    fn poll(&self) -> u32 {
        let mut m = POLLOUT;
        if !self.q.lock().ev.is_empty() {
            m |= POLLIN;
        }
        if self.abi == Abi::V1Handle {
            m &= !POLLIN;
        }
        m & !POLLERR
    }
    fn mode(&self) -> u32 {
        0o600
    }
    fn label(&self) -> &'static str {
        "anon_inode:gpio-line"
    }
    fn readable_bytes(&self) -> Option<usize> {
        let sz = if self.abi == Abi::V2 { 48 } else { 16 };
        Some(self.q.lock().ev.len() * sz)
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }

    fn ioctl(&self, p: &Process, request: u64, arg: u64) -> Option<Result<u64, Errno>> {
        // Not `Arc<Self>` here: reconfiguration goes through a fresh handle to the same state.
        let r = match request as u32 {
            V2_GET_VALUES | V2_SET_VALUES if self.abi == Abi::V2 => {
                let mut b = [0u8; 16];
                (|| {
                    uread(p, arg, &mut b)?;
                    let (bits, mask) = (u64_at(&b, 0), u64_at(&b, 8));
                    if request as u32 == V2_GET_VALUES {
                        if mask == 0 {
                            return Err(EINVAL);
                        }
                        let v = self.get_values(mask)?;
                        uwrite(p, arg, &v.to_le_bytes()).map(|_| 0)
                    } else {
                        self.set_values(mask, bits).map(|_| 0)
                    }
                })()
            }
            H_GET_VALUES | H_SET_VALUES if self.abi != Abi::V2 => {
                let mut b = [0u8; 64];
                (|| {
                    uread(p, arg, &mut b)?;
                    let n = self.offsets.len();
                    if request as u32 == H_GET_VALUES {
                        let v = self.get_values(if n >= 64 { !0 } else { (1 << n) - 1 })?;
                        for i in 0..n {
                            b[i] = (v >> i & 1) as u8;
                        }
                        uwrite(p, arg, &b).map(|_| 0)
                    } else {
                        let bits = (0..n).fold(0u64, |a, i| a | ((b[i] != 0) as u64) << i);
                        self.set_values(if n >= 64 { !0 } else { (1 << n) - 1 }, bits).map(|_| 0)
                    }
                })()
            }
            V2_SET_CONFIG if self.abi == Abi::V2 => (|| {
                let mut b = alloc::vec![0u8; 272];
                uread(p, arg, &mut b)?;
                let n = self.offsets.len();
                let mut outvals = alloc::vec![false; n];
                let flags = parse_config(&b, n, &mut outvals)?;
                self.reconfigure(flags, &outvals).map(|_| 0)
            })(),
            H_SET_CONFIG if self.abi == Abi::V1Handle => (|| {
                let mut b = [0u8; 84];
                uread(p, arg, &mut b)?;
                let n = self.offsets.len();
                let f = v1_flags(u32_at(&b, 0))?;
                let outvals: Vec<bool> = (0..n).map(|i| b[4 + i] != 0).collect();
                self.reconfigure(alloc::vec![f; n], &outvals).map(|_| 0)
            })(),
            _ => return None,
        };
        Some(r)
    }
}

impl LineReq {
    fn reconfigure(&self, flags: Vec<u64>, outvals: &[bool]) -> Result<(), Errno> {
        // `apply_line` needs an `Arc` for the event sink; recover one from the live list.
        let me = LIVE.lock().iter().filter_map(|w| w.upgrade()).find(|r| core::ptr::eq(&**r, self)).ok_or(EBADF)?;
        // The new flags first: the event sink reads them as soon as the edge is armed.
        *self.flags.lock() = flags.clone();
        for i in 0..self.offsets.len() {
            // Without INPUT/OUTPUT in the new flags the direction stays as it is.
            me.apply_line(i, flags[i], outvals[i])?;
        }
        Ok(())
    }
}
