// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! `/dev/uinput`: user space creates an evdev device and feeds it (the Linux uinput interface, minimal).
//!
//! Supported: `UI_SET_{EV,KEY,REL,ABS,PROP}BIT`, `UI_DEV_SETUP`, `UI_ABS_SETUP`, `UI_DEV_CREATE` / `UI_DEV_DESTROY`,
//! `UI_GET_VERSION`, `UI_GET_SYSNAME`, the legacy `struct uinput_user_dev` write, and `write(struct input_event)` after
//! creation, which is reported to the new `/dev/input/eventN` (a `SYN_REPORT` ends the packet).  Force feedback
//! upload / erase is not implemented.  The device goes away when the file is closed or `UI_DEV_DESTROY` is called.
//! Used by the game controller tests (docs/GAMES-INPUT.md) and by anything that wants a virtual device.

use super::drm::ioctl::Ctx;
use super::input::{self, AbsInfo, InputHandle, InputInfo, ABS_MAX, BUS_VIRTUAL, EV_ABS, EV_SYN};
use crate::errno::*;
use crate::fs::{FileObject, POLLOUT};
use crate::sync::Spinlock;
use alloc::string::String;
use alloc::vec::Vec;
use core::any::Any;

pub const RDEV: u64 = (10 << 8) | 223;
const EVENT_SIZE: usize = 24;
const UI_MAX_NAME: usize = 80;
const USER_DEV_SIZE: usize = UI_MAX_NAME + 8 + 4 + 4 * 64 * 4;

struct State {
    info: Option<InputInfo>,
    handle: Option<InputHandle>,
    legacy: Vec<u8>,
}

pub struct UinputFile {
    st: Spinlock<State>,
}

pub fn open(flags: u32, path: String) -> Result<alloc::sync::Arc<crate::fs::File>, Errno> {
    let f = UinputFile { st: Spinlock::new(State { info: Some(InputInfo::new("uinput", BUS_VIRTUAL)), handle: None, legacy: Vec::new() }) };
    Ok(crate::fs::File::object_at(alloc::sync::Arc::new(f), flags, path))
}

fn cstr(b: &[u8]) -> String {
    let n = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..n]).into_owned()
}

fn i32_at(b: &[u8], o: usize) -> i32 {
    i32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}

fn u16_at(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes(b[o..o + 2].try_into().unwrap())
}

impl UinputFile {
    fn create(&self) -> Result<u64, Errno> {
        let mut st = self.st.lock();
        if st.handle.is_some() {
            return Err(EINVAL);
        }
        let info = st.info.take().ok_or(EINVAL)?;
        if info.ev & (1 << EV_SYN) == 0 || info.name.is_empty() {
            st.info = Some(info);
            return Err(EINVAL);
        }
        let h = input::register_device(info)?;
        st.handle = Some(h);
        Ok(0)
    }

    fn with_info<R>(&self, f: impl FnOnce(&mut InputInfo) -> R) -> Result<R, Errno> {
        let mut st = self.st.lock();
        if st.handle.is_some() {
            return Err(EINVAL);
        }
        match st.info.as_mut() {
            Some(i) => Ok(f(i)),
            None => Err(EINVAL),
        }
    }
}

impl FileObject for UinputFile {
    fn write(&self, buf: &[u8], _nonblock: bool) -> Result<usize, Errno> {
        let mut st = self.st.lock();
        if st.handle.is_none() {
            // Legacy setup: struct uinput_user_dev before UI_DEV_CREATE.
            st.legacy.extend_from_slice(buf);
            if st.legacy.len() >= USER_DEV_SIZE {
                let b = core::mem::take(&mut st.legacy);
                if let Some(i) = st.info.as_mut() {
                    i.name = cstr(&b[..UI_MAX_NAME]);
                    i.bustype = u16_at(&b, 80);
                    i.vendor = u16_at(&b, 82);
                    i.product = u16_at(&b, 84);
                    i.version = u16_at(&b, 86);
                    let base = 92;
                    for code in 0..64usize {
                        let (max, min, fuzz, flat) = (i32_at(&b, base + code * 4), i32_at(&b, base + 256 + code * 4), i32_at(&b, base + 512 + code * 4), i32_at(&b, base + 768 + code * 4));
                        if i.abs >> code & 1 != 0 {
                            i.abs_info[code] = AbsInfo { value: 0, minimum: min, maximum: max, fuzz, flat, resolution: 0 };
                        }
                    }
                }
            }
            return Ok(buf.len());
        }
        let h = st.handle.as_ref().unwrap();
        let mut n = 0;
        while n + EVENT_SIZE <= buf.len() {
            let e = &buf[n..n + EVENT_SIZE];
            h.report(u16_at(e, 16), u16_at(e, 18), i32_at(e, 20));
            n += EVENT_SIZE;
        }
        if n == 0 {
            return Err(EINVAL);
        }
        Ok(n)
    }

    fn poll(&self) -> u32 {
        POLLOUT
    }

    fn mode(&self) -> u32 {
        0o20660
    }

    fn rdev(&self) -> u64 {
        RDEV
    }

    fn label(&self) -> &'static str {
        "/dev/uinput"
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

pub fn ioctl(f: &UinputFile, ctx: &dyn Ctx, req: u32, arg: u64) -> Result<u64, Errno> {
    let size = (req >> 16 & 0x3fff) as usize;
    match req {
        0x5501 => return f.create(),
        0x5502 => {
            let mut st = f.st.lock();
            st.handle = None; // unregisters
            st.info = Some(InputInfo::new("uinput", BUS_VIRTUAL));
            return Ok(0);
        }
        0x4004_5564 => return f.with_info(|i| i.ev |= 1u32.checked_shl(arg as u32).unwrap_or(0)).and_then(|_| if arg < 32 { Ok(0) } else { Err(EINVAL) }),
        0x4004_5565 => return f.with_info(|i| i.set_key(arg as u16)).map(|_| 0),
        0x4004_5566 => return f.with_info(|i| i.set_rel(arg as u16)).map(|_| 0),
        0x4004_5567 => {
            if arg > ABS_MAX as u64 {
                return Err(EINVAL);
            }
            return f.with_info(|i| {
                i.ev |= 1 << EV_ABS;
                i.abs |= 1 << arg;
            })
            .map(|_| 0);
        }
        0x4004_556e => return f.with_info(|i| i.props |= 1u32.checked_shl(arg as u32).unwrap_or(0)).map(|_| 0),
        0x4004_5568 | 0x4004_5569 | 0x4004_556a | 0x4004_556b | 0x4004_556c | 0x4004_556d => return Ok(0), // MSC, LED, SND, FF, SW bits: accepted
        0x405c_5503 => {
            // UI_DEV_SETUP: struct uinput_setup { input_id (4 x u16), char name[80], u32 ff_effects_max }
            let mut b = [0u8; 92];
            ctx.read(arg, &mut b)?;
            return f
                .with_info(|i| {
                    i.bustype = u16_at(&b, 0);
                    i.vendor = u16_at(&b, 2);
                    i.product = u16_at(&b, 4);
                    i.version = u16_at(&b, 6);
                    i.name = cstr(&b[8..88]);
                })
                .map(|_| 0);
        }
        0x401c_5504 => {
            // UI_ABS_SETUP: struct uinput_abs_setup { u16 code; struct input_absinfo (6 x i32) }
            let mut b = [0u8; 28];
            ctx.read(arg, &mut b)?;
            let code = u16_at(&b, 0);
            if code > ABS_MAX as u16 {
                return Err(EINVAL);
            }
            let ai = AbsInfo { value: i32_at(&b, 4), minimum: i32_at(&b, 8), maximum: i32_at(&b, 12), fuzz: i32_at(&b, 16), flat: i32_at(&b, 20), resolution: i32_at(&b, 24) };
            return f.with_info(|i| i.set_abs(code, ai)).map(|_| 0);
        }
        0x8004_552d => return ctx.write(arg, &5u32.to_le_bytes()).map(|_| 0),
        _ => {}
    }
    // UI_GET_SYSNAME(len)
    if req & 0xc000_ffff == 0x8000_552c {
        let st = f.st.lock();
        let h = st.handle.as_ref().ok_or(ENOENT)?;
        let mut s = alloc::format!("input{}", h.index()).into_bytes();
        s.push(0);
        s.truncate(size.max(1));
        let last = s.len() - 1;
        s[last] = 0;
        drop(st);
        return ctx.write(arg, &s).map(|_| 0);
    }
    Err(ENOTTY)
}
