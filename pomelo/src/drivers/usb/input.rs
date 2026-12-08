// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! USB HID input devices as evdev devices.
//!
//! The class driver (`hid.rs`) describes a device with [`InputDev`] and feeds it with `event()`;
//! the evdev character device itself (`/dev/input/eventN`: per-open queues, the EVIOC* ioctls,
//! grab, LEDs, repeat) is the shared input core in `drivers::input`, so a USB keyboard behaves
//! exactly like virtio-input and PS/2 devices (libinput refused the previous private
//! implementation of the ioctls: EVIOCGRAB/EVIOCREVOKE took a pointer instead of a value).

use crate::drivers::input::{self as core_input, InputHandle, InputInfo};
use crate::errno::*;
use crate::fs::FileObject;
use crate::sync::Spinlock;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

pub const EV_SYN: u16 = 0;
pub const EV_KEY: u16 = 1;
pub const EV_REL: u16 = 2;
pub const EV_ABS: u16 = 3;
pub const EV_MSC: u16 = 4;
pub const MSC_SCAN: u16 = 4;
pub const SYN_REPORT: u16 = 0;

pub use core_input::AbsInfo;

pub struct InputDev {
    pub name: String,
    pub ev_bits: u32,
    /// Pointing device (`INPUT_PROP_POINTER`); set by the class driver before `register`.
    pub pointer: bool,
    info: Spinlock<Option<InputInfo>>,
    handle: Spinlock<Option<InputHandle>>,
}

impl InputDev {
    pub fn new(name: &str, vid: u16, pid: u16, version: u16, phys: String) -> InputDev {
        let mut info = InputInfo::new(name, core_input::BUS_USB);
        info.vendor = vid;
        info.product = pid;
        info.version = version;
        info.phys = phys;
        InputDev { name: String::from(name), ev_bits: 1 << EV_SYN, pointer: false, info: Spinlock::new(Some(info)), handle: Spinlock::new(None) }
    }

    fn with_info(&mut self, f: impl FnOnce(&mut InputInfo)) {
        if let Some(i) = self.info.lock().as_mut() {
            f(i);
        }
    }

    pub fn add_key(&mut self, code: u16) {
        self.ev_bits |= 1 << EV_KEY;
        self.with_info(|i| i.set_key(code));
    }

    pub fn add_rel(&mut self, code: u16) {
        self.ev_bits |= 1 << EV_REL;
        self.with_info(|i| i.set_rel(code));
    }

    pub fn add_abs(&mut self, code: u16, min: i32, max: i32) {
        self.ev_bits |= 1 << EV_ABS;
        self.with_info(|i| i.set_abs(code, AbsInfo { minimum: min, maximum: max, ..AbsInfo::default() }));
    }

    /// Register under the next free `eventN` (number pool and node creation are the core's); returns N.
    pub fn register(self) -> (Arc<InputDev>, usize) {
        let dev = Arc::new(self);
        let info = dev.info.lock().take();
        let Some(mut info) = info else { return (dev, usize::MAX) };
        if dev.pointer {
            info.props |= 1; // INPUT_PROP_POINTER
        }
        match core_input::register_device(info) {
            Ok(h) => {
                let n = h.index() as usize;
                *dev.handle.lock() = Some(h);
                (dev, n)
            }
            Err(_) => (dev, usize::MAX), // out of event numbers: the device stays silent
        }
    }

    /// The device went away: readers get ENODEV / POLLHUP.
    pub fn remove(self: &Arc<Self>) {
        *self.handle.lock() = None;
    }

    /// End the report (`SYN_REPORT`).
    pub fn sync(&self) {
        self.event(EV_SYN, SYN_REPORT, 0);
    }

    /// One event of a report (`EV_*`, code, value); `EV_SYN`/`SYN_REPORT` ends the report.
    pub fn event(&self, ty: u16, code: u16, value: i32) {
        if let Some(h) = self.handle.lock().as_ref() {
            h.report(ty, code, value);
        }
    }
}

/// Nodes are created by the core when a device registers.
pub fn take_new_nodes() -> Vec<(String, u32)> {
    Vec::new()
}

pub fn reset() {}

/// `/dev/input/eventN` is served by `drivers::input` (see `fs::ramfs::add_input_node`).
pub fn open(_index: usize) -> Result<Arc<dyn FileObject>, Errno> {
    Err(ENODEV)
}

pub fn register_device(dev: InputDev) -> (Arc<InputDev>, usize) {
    dev.register()
}

pub fn report(dev: &InputDev, ty: u16, code: u16, value: i32) {
    dev.event(ty, code, value);
}

pub fn unregister_device(dev: &Arc<InputDev>) {
    dev.remove();
}

/// For `drivers::devreg`: the core's snapshots already include every USB input device.
pub fn snapshots() -> Vec<crate::drivers::devreg::InputSnap> {
    Vec::new()
}
