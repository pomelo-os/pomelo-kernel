// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Slot based multitouch tracker (evdev protocol B): turns successive frames of "fingers currently down" into the event
//! stream a libinput-style stack expects: ABS_MT_SLOT / TRACKING_ID / POSITION_X/Y / TOUCH_MAJOR / PRESSURE, BTN_TOUCH and the
//! legacy ABS_X/ABS_Y of the primary (lowest active slot) finger, closed by SYN_REPORT.  Only changes are emitted.
use alloc::vec::Vec;

pub const EV_SYN: u16 = 0;
pub const EV_KEY: u16 = 1;
pub const EV_ABS: u16 = 3;
pub const SYN_REPORT: u16 = 0;
pub const BTN_TOUCH: u16 = 0x14a;
pub const ABS_X: u16 = 0x00;
pub const ABS_Y: u16 = 0x01;
pub const ABS_MT_SLOT: u16 = 0x2f;
pub const ABS_MT_TOUCH_MAJOR: u16 = 0x30;
pub const ABS_MT_POSITION_X: u16 = 0x35;
pub const ABS_MT_POSITION_Y: u16 = 0x36;
pub const ABS_MT_TRACKING_ID: u16 = 0x39;
pub const ABS_MT_PRESSURE: u16 = 0x3a;
pub const MAX_TRACKING_ID: i32 = 0xffff;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ev {
    pub ty: u16,
    pub code: u16,
    pub value: i32,
}

/// A finger in output coordinates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Finger {
    pub id: u8,
    pub x: i32,
    pub y: i32,
    pub size: u16,
}

#[derive(Clone, Copy)]
struct Slot {
    hw: u8,
    tid: i32,
    x: i32,
    y: i32,
    size: u16,
}

pub struct Tracker {
    slots: Vec<Option<Slot>>,
    cur_slot: i32,
    next_tid: i32,
    touching: bool,
    legacy: Option<(i32, i32)>,
    /// Frames in which a finger was dropped (duplicate id, ghost position, no free slot).
    pub dropped_points: u32,
}

impl Tracker {
    pub fn new(nslots: usize) -> Self {
        Tracker { slots: alloc::vec![None; nslots.clamp(1, 32)], cur_slot: -1, next_tid: 0, touching: false, legacy: None, dropped_points: 0 }
    }

    pub fn nslots(&self) -> usize {
        self.slots.len()
    }

    pub fn active(&self) -> usize {
        self.slots.iter().flatten().count()
    }

    fn select(&mut self, s: usize, out: &mut Vec<Ev>) {
        if self.cur_slot != s as i32 {
            self.cur_slot = s as i32;
            out.push(Ev { ty: EV_ABS, code: ABS_MT_SLOT, value: s as i32 });
        }
    }

    fn alloc_tid(&mut self) -> i32 {
        let t = self.next_tid;
        self.next_tid = if t >= MAX_TRACKING_ID { 0 } else { t + 1 };
        t
    }

    /// Feed one frame.  Appends events (ending in SYN_REPORT) to `out` only if something changed.
    pub fn update(&mut self, frame: &[Finger], out: &mut Vec<Ev>) {
        let start = out.len();
        // sanitize: one finger per id (first wins), no two fingers at the same spot (a ghost), tracked fingers keep their slot
        let mut acc: Vec<Finger> = Vec::new();
        for pass_tracked in [true, false] {
            for f in frame {
                let tracked = self.slots.iter().flatten().any(|s| s.hw == f.id);
                if tracked != pass_tracked {
                    continue;
                }
                if acc.iter().any(|a| a.id == f.id) || acc.iter().any(|a| a.x == f.x && a.y == f.y) {
                    self.dropped_points += 1;
                    continue;
                }
                if !tracked && acc.len() >= self.slots.len() {
                    self.dropped_points += 1; // more fingers than slots
                    continue;
                }
                acc.push(*f);
            }
        }
        // lift fingers that are gone
        for i in 0..self.slots.len() {
            if let Some(s) = self.slots[i] {
                if !acc.iter().any(|f| f.id == s.hw) {
                    self.select(i, out);
                    out.push(Ev { ty: EV_ABS, code: ABS_MT_TRACKING_ID, value: -1 });
                    self.slots[i] = None;
                }
            }
        }
        // new and moving fingers, in slot order
        let mut work: Vec<(usize, Finger, bool)> = Vec::new();
        for f in &acc {
            if let Some(i) = self.slots.iter().position(|s| s.is_some_and(|s| s.hw == f.id)) {
                work.push((i, *f, false));
            }
        }
        for f in &acc {
            if !self.slots.iter().flatten().any(|s| s.hw == f.id) {
                let i = self.slots.iter().position(|s| s.is_none()).unwrap_or(0);
                let tid = self.alloc_tid();
                self.slots[i] = Some(Slot { hw: f.id, tid, x: i32::MIN, y: i32::MIN, size: u16::MAX });
                work.push((i, *f, true));
            }
        }
        work.sort_by_key(|w| w.0);
        for (i, f, new) in work {
            let old = self.slots[i].unwrap_or(Slot { hw: f.id, tid: 0, x: i32::MIN, y: i32::MIN, size: u16::MAX });
            let mut ev: Vec<Ev> = Vec::new();
            if new {
                ev.push(Ev { ty: EV_ABS, code: ABS_MT_TRACKING_ID, value: old.tid });
            }
            if f.x != old.x {
                ev.push(Ev { ty: EV_ABS, code: ABS_MT_POSITION_X, value: f.x });
            }
            if f.y != old.y {
                ev.push(Ev { ty: EV_ABS, code: ABS_MT_POSITION_Y, value: f.y });
            }
            if f.size != old.size {
                ev.push(Ev { ty: EV_ABS, code: ABS_MT_TOUCH_MAJOR, value: f.size as i32 });
                ev.push(Ev { ty: EV_ABS, code: ABS_MT_PRESSURE, value: f.size.min(255) as i32 });
            }
            if !ev.is_empty() {
                self.select(i, out);
                out.extend(ev);
            }
            self.slots[i] = Some(Slot { hw: f.id, tid: old.tid, x: f.x, y: f.y, size: f.size });
        }
        // legacy single-touch emulation from the lowest active slot
        let prim = self.slots.iter().flatten().next().map(|s| (s.x, s.y));
        match (prim, self.touching) {
            (Some(_), false) => {
                self.touching = true;
                out.push(Ev { ty: EV_KEY, code: BTN_TOUCH, value: 1 });
            }
            (None, true) => {
                self.touching = false;
                self.legacy = None;
                out.push(Ev { ty: EV_KEY, code: BTN_TOUCH, value: 0 });
            }
            _ => {}
        }
        if let Some((x, y)) = prim {
            let (lx, ly) = self.legacy.unwrap_or((i32::MIN, i32::MIN));
            if x != lx {
                out.push(Ev { ty: EV_ABS, code: ABS_X, value: x });
            }
            if y != ly {
                out.push(Ev { ty: EV_ABS, code: ABS_Y, value: y });
            }
            self.legacy = Some((x, y));
        }
        if out.len() > start {
            out.push(Ev { ty: EV_SYN, code: SYN_REPORT, value: 0 });
        }
    }

    /// Lift everything (controller lost, device closed).
    pub fn release_all(&mut self, out: &mut Vec<Ev>) {
        self.update(&[], out);
    }
}
