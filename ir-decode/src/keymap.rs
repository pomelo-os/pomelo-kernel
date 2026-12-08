// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Scancode to Linux key code (the KEY_* numbers of <linux/input-event-codes.h>) maps, one entry per (protocol family, scancode).

use crate::{Event, Family};
use alloc::vec::Vec;

pub const KEY_ESC: u16 = 1;
pub const KEY_1: u16 = 2;
pub const KEY_0: u16 = 11;
pub const KEY_BACKSPACE: u16 = 14;
pub const KEY_ENTER: u16 = 28;
pub const KEY_HOME: u16 = 102;
pub const KEY_UP: u16 = 103;
pub const KEY_LEFT: u16 = 105;
pub const KEY_RIGHT: u16 = 106;
pub const KEY_DOWN: u16 = 108;
pub const KEY_MUTE: u16 = 113;
pub const KEY_VOLUMEDOWN: u16 = 114;
pub const KEY_VOLUMEUP: u16 = 115;
pub const KEY_POWER: u16 = 116;
pub const KEY_PAUSE: u16 = 119;
pub const KEY_MENU: u16 = 139;
pub const KEY_BACK: u16 = 158;
pub const KEY_NEXTSONG: u16 = 163;
pub const KEY_PLAYPAUSE: u16 = 164;
pub const KEY_PREVIOUSSONG: u16 = 165;
pub const KEY_STOP: u16 = 128;
pub const KEY_REWIND: u16 = 168;
pub const KEY_EXIT: u16 = 174;
pub const KEY_PLAY: u16 = 207;
pub const KEY_FASTFORWARD: u16 = 208;
pub const KEY_OK: u16 = 0x160;
pub const KEY_INFO: u16 = 0x166;
pub const KEY_CHANNELUP: u16 = 0x192;
pub const KEY_CHANNELDOWN: u16 = 0x193;

#[derive(Clone, Debug, Default)]
pub struct Keymap {
    entries: Vec<(Family, u32, u16)>,
}

impl Keymap {
    pub const fn new() -> Self {
        Keymap { entries: Vec::new() }
    }

    /// Map `scancode` of `family` to `key` (replaces an earlier entry for the same scancode).
    pub fn set(&mut self, family: Family, scancode: u32, key: u16) {
        match self.entries.iter_mut().find(|e| e.0 == family && e.1 == scancode) {
            Some(e) => e.2 = key,
            None => self.entries.push((family, scancode, key)),
        }
    }

    pub fn lookup(&self, family: Family, scancode: u32) -> Option<u16> {
        self.entries.iter().find(|e| e.0 == family && e.1 == scancode).map(|e| e.2)
    }

    pub fn key_for(&self, ev: &Event) -> Option<u16> {
        self.lookup(ev.protocol.family(), ev.scancode())
    }

    /// Every key code that has an entry.
    pub fn keys(&self) -> impl Iterator<Item = u16> + '_ {
        self.entries.iter().map(|e| e.2)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The Pomelo default map: a generic NEC media remote (address 0x00: power, mute, volume, channel, arrows, ok, back, home,
    /// menu, transport keys, digits), plus the common TV layouts of Philips RC-5 (address 0), RC-6 mode 0 (address 0) and
    /// Sony SIRC (address 1) so that a universal remote works as it comes.
    pub fn default_media() -> Self {
        let mut m = Keymap::new();
        let nec: [(u8, u16); 21] = [
            (0x00, KEY_POWER),
            (0x01, KEY_MUTE),
            (0x02, KEY_VOLUMEUP),
            (0x03, KEY_VOLUMEDOWN),
            (0x04, KEY_CHANNELUP),
            (0x05, KEY_CHANNELDOWN),
            (0x06, KEY_UP),
            (0x07, KEY_DOWN),
            (0x08, KEY_LEFT),
            (0x09, KEY_RIGHT),
            (0x0a, KEY_OK),
            (0x0b, KEY_BACK),
            (0x0c, KEY_HOME),
            (0x0d, KEY_MENU),
            (0x0e, KEY_PLAYPAUSE),
            (0x0f, KEY_STOP),
            (0x10, KEY_NEXTSONG),
            (0x11, KEY_PREVIOUSSONG),
            (0x12, KEY_FASTFORWARD),
            (0x13, KEY_REWIND),
            (0x14, KEY_INFO),
        ];
        for (c, k) in nec {
            m.set(Family::Nec, c as u32, k);
        }
        let digit = |d: u32| if d == 0 { KEY_0 } else { KEY_1 + (d as u16 - 1) };
        for d in 0..10u32 {
            m.set(Family::Nec, 0x20 + d, digit(d));
            m.set(Family::Rc5, d, digit(d));
            m.set(Family::Rc6, d, digit(d));
            m.set(Family::Sony, 1 << 8 | if d == 0 { 9 } else { d - 1 }, digit(d));
        }
        for (c, k) in [(12, KEY_POWER), (13, KEY_MUTE), (16, KEY_VOLUMEUP), (17, KEY_VOLUMEDOWN), (32, KEY_CHANNELUP), (33, KEY_CHANNELDOWN)] {
            m.set(Family::Rc5, c, k);
        }
        for (c, k) in [(0x0c, KEY_POWER), (0x0d, KEY_MUTE), (0x10, KEY_VOLUMEUP), (0x11, KEY_VOLUMEDOWN), (0x1e, KEY_CHANNELUP), (0x1f, KEY_CHANNELDOWN)] {
            m.set(Family::Rc6, c, k);
        }
        for (c, k) in [(21, KEY_POWER), (20, KEY_MUTE), (18, KEY_VOLUMEUP), (19, KEY_VOLUMEDOWN), (16, KEY_CHANNELUP), (17, KEY_CHANNELDOWN), (101, KEY_OK)] {
            m.set(Family::Sony, 1 << 8 | c, k);
        }
        m
    }
}
