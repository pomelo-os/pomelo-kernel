// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! One touch panel: controller driver + transform + tracker, with the error accounting the kernel thread reports in /proc/touch.
use crate::tracker::{Ev, Finger, Tracker};
use crate::transform::Transform;
use crate::{Controller, Info, Poll, TouchError};
use alloc::string::String;
use alloc::vec::Vec;
use i2c_core::I2cBus;

/// After this many consecutive failed polls all fingers are lifted (a stuck-down touch is worse than a lost one).
pub const LIFT_AFTER_ERRORS: u32 = 5;

#[derive(Clone, Debug, Default)]
pub struct Stats {
    pub polls: u64,
    pub frames: u64,
    pub events: u64,
    pub bus_errors: u64,
    pub bad_frames: u64,
    pub consecutive_errors: u32,
    pub last_error: Option<String>,
}

pub struct Panel {
    pub ctl: alloc::boxed::Box<dyn Controller + Send>,
    pub info: Info,
    pub xf: Transform,
    pub tracker: Tracker,
    pub stats: Stats,
}

/// How busy the panel is: lets the caller pick its poll rate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Activity {
    /// Fingers down or just lifted.
    Active,
    Idle,
}

impl Panel {
    pub fn new(ctl: alloc::boxed::Box<dyn Controller + Send>, info: Info, xf: Transform, nslots: usize) -> Self {
        Panel { ctl, info, xf, tracker: Tracker::new(nslots), stats: Stats::default() }
    }

    /// Poll the controller once; evdev events (with SYN_REPORT) are appended to `out`.
    pub fn poll_once(&mut self, bus: &mut dyn I2cBus, out: &mut Vec<Ev>) -> Activity {
        self.stats.polls += 1;
        let before = out.len();
        match self.ctl.poll(bus) {
            Ok(Poll::NoData) => {
                self.stats.consecutive_errors = 0;
            }
            Ok(Poll::Frame(pts)) => {
                self.stats.consecutive_errors = 0;
                self.stats.frames += 1;
                let fingers: Vec<Finger> = pts
                    .iter()
                    .map(|p| {
                        let (x, y) = self.xf.apply(p.x, p.y);
                        Finger { id: p.id, x, y, size: p.size }
                    })
                    .collect();
                self.tracker.update(&fingers, out);
            }
            Err(e) => {
                self.stats.consecutive_errors += 1;
                match &e {
                    TouchError::Bus(b) => {
                        self.stats.bus_errors += 1;
                        self.stats.last_error = Some(alloc::format!("bus: {:?}", b));
                    }
                    TouchError::BadCount(n) => {
                        self.stats.bad_frames += 1;
                        self.stats.last_error = Some(alloc::format!("garbage touch count {n}"));
                    }
                    TouchError::Protocol(p) => {
                        self.stats.bad_frames += 1;
                        self.stats.last_error = Some(alloc::format!("protocol: {p}"));
                    }
                }
                if self.stats.consecutive_errors == LIFT_AFTER_ERRORS {
                    self.tracker.release_all(out);
                }
            }
        }
        self.stats.events += (out.len() - before) as u64;
        if self.tracker.active() > 0 || out.len() > before { Activity::Active } else { Activity::Idle }
    }
}
