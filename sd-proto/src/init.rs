// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! The SD initialisation sequence over a [`Host`], including the CMD11 voltage switch and the speed-mode selection.

use crate::ocr::{self, IfCond, Ocr};
use crate::recover::{check_status, retry};
use crate::regs::{Cid, Csd, Scr, SdStatus};
use crate::switch::{self, cmd6_arg, SwitchStatus};
use crate::types::{Error, HostCaps, Resp, RespKind, SpeedMode};

/// The controller as the card protocol needs it.  Commands are synchronous; every method must return (time out) in
/// bounded time.
pub trait Host {
    fn caps(&self) -> HostCaps;
    /// A command without data; returns the response (R1 / R1b / R3: word 0).
    fn cmd(&mut self, index: u8, arg: u32, kind: RespKind) -> Result<Resp, Error>;
    /// A command with an R1 answer followed by one data block of `buf.len()` bytes (CMD6 status, SCR, SD status, ...).
    fn read_data(&mut self, index: u8, arg: u32, buf: &mut [u8]) -> Result<(), Error>;
    fn set_clock(&mut self, hz: u32) -> Result<(), Error>;
    /// 1 or 4.
    fn set_bus_width(&mut self, width: u8) -> Result<(), Error>;
    /// Program the controller for a speed mode (high-speed bit, UHS mode select); the clock is set separately.
    fn set_speed_mode(&mut self, mode: SpeedMode) -> Result<(), Error>;
    /// Voltage switch step 1: check that the card pulls DAT[3:0] low, stop the card clock.
    fn vs_begin(&mut self) -> Result<(), Error> {
        Err(Error::Unsupported)
    }
    /// Step 2: switch the signalling regulator to 1.8 V, wait 5 ms, check that it stuck.
    fn vs_set_voltage(&mut self) -> Result<(), Error> {
        Err(Error::Unsupported)
    }
    /// Step 3: restart the clock, wait 1 ms, check that the card releases DAT[3:0] (they are high).
    fn vs_finish(&mut self) -> Result<(), Error> {
        Err(Error::Unsupported)
    }
    /// Sampling-point tuning with CMD19 (SDR50 / SDR104).
    fn tune(&mut self) -> Result<(), Error> {
        Err(Error::Unsupported)
    }
    /// Power the card off and on again at 3.3 V (after a failed voltage switch), 1-bit, default speed, 400 kHz.
    fn power_cycle(&mut self) -> Result<(), Error> {
        Err(Error::Unsupported)
    }
    fn delay_us(&mut self, us: u32);
    /// Timestamp hook: called at the milestones of the sequence ("power", "acmd41", "identified", "scr", "bus", "speed").
    fn trace(&mut self, _stage: &'static str) {}
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InitError {
    pub error: Error,
    pub stage: &'static str,
}

fn at(stage: &'static str) -> impl Fn(Error) -> InitError {
    move |error| InitError { error, stage }
}

/// An initialised card.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Card {
    pub rca: u32,
    pub ocr: Ocr,
    pub cid: Cid,
    pub csd: Csd,
    pub scr: Scr,
    /// None if the card did not deliver its SD status (best effort).
    pub status: Option<SdStatus>,
    /// Block addressing (SDHC / SDXC) as opposed to byte addressing (SDSC).
    pub high_capacity: bool,
    pub sectors: u64,
    pub bus_width: u8,
    pub speed: SpeedMode,
    pub clock: u32,
    /// Signalling at 1.8 V (UHS-I).
    pub signal_1v8: bool,
    /// The card accepted CMD23 (SET_BLOCK_COUNT) before multi-block transfers.
    pub cmd23: bool,
    /// Number of times a faster mode was given up (tuning / read-back failed).
    pub mode_fallbacks: u8,
    /// A voltage switch was tried and failed; the card was power-cycled and runs at 3.3 V.
    pub vs_failed: bool,
}

/// States of the CMD11 voltage-switch sequence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VsState {
    Idle,
    /// CMD11 answered.
    Cmd11Accepted,
    /// Card holds DAT low, clock stopped.
    ClockStopped,
    /// Regulator at 1.8 V.
    Voltage1v8,
    /// Clock running again, DAT lines released: done.
    Done,
    Failed(Error),
}

#[derive(Clone, Copy, Debug)]
pub struct VoltageSwitch {
    pub state: VsState,
}

impl VoltageSwitch {
    pub const fn new() -> VoltageSwitch {
        VoltageSwitch { state: VsState::Idle }
    }
    /// Advance one state.  After `Failed` the card must be power-cycled.
    pub fn step<H: Host>(&mut self, h: &mut H) -> VsState {
        let next = match self.state {
            VsState::Idle => h.cmd(11, 0, RespKind::R1).and_then(|r| check_status(r[0])).map(|_| VsState::Cmd11Accepted),
            VsState::Cmd11Accepted => h.vs_begin().map(|_| VsState::ClockStopped),
            VsState::ClockStopped => h.vs_set_voltage().map(|_| VsState::Voltage1v8),
            VsState::Voltage1v8 => h.vs_finish().map(|_| VsState::Done),
            s @ (VsState::Done | VsState::Failed(_)) => Ok(s),
        };
        self.state = next.unwrap_or_else(VsState::Failed);
        self.state
    }
    pub fn run<H: Host>(&mut self, h: &mut H) -> Result<(), Error> {
        for _ in 0..8 {
            match self.step(h) {
                VsState::Done => return Ok(()),
                VsState::Failed(e) => return Err(e),
                _ => {}
            }
        }
        Err(Error::Io)
    }
}

impl Default for VoltageSwitch {
    fn default() -> Self {
        Self::new()
    }
}

/// ACMD41 polls: the card has one second to power up, we allow two.
const ACMD41_POLLS: u32 = 2000;
/// ... polled every millisecond (a ready card is seen within 1 ms of becoming ready).
const ACMD41_POLL_US: u32 = 1000;
const CMD_RETRIES: u32 = 3;

fn app_cmd<H: Host>(h: &mut H, rca: u32, index: u8, arg: u32, kind: RespKind) -> Result<Resp, Error> {
    let r = h.cmd(55, rca << 16, RespKind::R1)?;
    if rca != 0 {
        check_status(r[0])?;
    }
    h.cmd(index, arg, kind)
}

fn app_read<H: Host>(h: &mut H, rca: u32, index: u8, buf: &mut [u8]) -> Result<(), Error> {
    let r = h.cmd(55, rca << 16, RespKind::R1)?;
    check_status(r[0])?;
    h.read_data(index, 0, buf)
}

/// Identify and set up the SD card behind `h`.  Starts with CMD0 at 400 kHz, 1 bit.  `Err(NoCard)` when nothing
/// answers.  Never loops without bound.
pub fn init<H: Host>(h: &mut H) -> Result<Card, InitError> {
    init_from(h, None)
}

/// Like [`init`] for a caller that already did CMD0 and CMD8 (card-type detection): `v2` is the CMD8 result (a version
/// 2.00 card echoed the pattern).  The sequence continues with ACMD41: one pass, no second reset.
pub fn init_detected<H: Host>(h: &mut H, v2: bool) -> Result<Card, InitError> {
    init_from(h, Some(v2))
}

fn init_from<H: Host>(h: &mut H, pre: Option<bool>) -> Result<Card, InitError> {
    let caps = h.caps();
    match attempt(h, &caps, caps.uhs(), pre) {
        Err((InitError { stage: "voltage switch", .. }, true)) => {
            // The card may be in an undefined state after a failed switch: power cycle, start again at 3.3 V.
            h.power_cycle().map_err(at("power cycle"))?;
            let mut c = attempt(h, &caps, false, None).map_err(|e| e.0)?;
            c.vs_failed = true;
            Ok(c)
        }
        Err((e, _)) => Err(e),
        Ok(c) => Ok(c),
    }
}

/// One pass of the sequence.  The bool of the error says whether it was a failed voltage switch.
fn attempt<H: Host>(h: &mut H, caps: &HostCaps, uhs: bool, pre: Option<bool>) -> Result<Card, (InitError, bool)> {
    let f = |e: InitError| (e, false);
    let v2 = match pre {
        Some(v2) => v2,
        None => {
            h.set_bus_width(1).map_err(at("bus width")).map_err(f)?;
            h.set_speed_mode(SpeedMode::Default).map_err(at("speed mode")).map_err(f)?;
            h.set_clock(400_000).map_err(at("clock")).map_err(f)?;
            // 74 clocks at 400 kHz = 185 us before the first command.
            h.delay_us(300);
            h.cmd(0, 0, RespKind::None).map_err(at("CMD0")).map_err(f)?;
            // Spec: no wait is required after CMD0; 200 us is generous.
            h.delay_us(200);
            h.trace("power");
            // CMD8: one retry on a timeout (a card in the middle of its reset may miss the first one).
            let v2 = match retry(2, |_| match h.cmd(8, ocr::CMD8_ARG, RespKind::R1) {
                Ok(r) => Ok(Some(r[0])),
                Err(Error::Timeout) => Ok(None),
                Err(e) => Err(e),
            }) {
                Ok(r) => ocr::check_if_cond(r),
                Err(e) => return Err(f(InitError { error: e, stage: "CMD8" })),
            };
            if v2 == IfCond::Bad {
                return Err(f(InitError { error: Error::Invalid, stage: "CMD8" }));
            }
            v2 == IfCond::V2
        }
    };
    let want_s18 = v2 && uhs;
    let arg = ocr::acmd41_arg(caps.ocr_window, v2, v2 && caps.xpc, want_s18);
    let mut ocr_v = None;
    for _ in 0..ACMD41_POLLS {
        let r = match app_cmd(h, 0, 41, arg, RespKind::R3) {
            Ok(r) => r,
            // An SD card answers CMD55 even before ACMD41 is done; silence means nothing there (or not an SD card).
            Err(Error::Timeout) => return Err(f(InitError { error: Error::NoCard, stage: "ACMD41" })),
            Err(e) => return Err(f(InitError { error: e, stage: "ACMD41" })),
        };
        if Ocr(r[0]).ready() {
            ocr_v = Some(Ocr(r[0]));
            break;
        }
        h.delay_us(ACMD41_POLL_US);
    }
    h.trace("acmd41");
    let ocr_v = ocr_v.ok_or(f(InitError { error: Error::NoCard, stage: "ACMD41 busy" }))?;
    if ocr_v.window() & caps.ocr_window == 0 {
        return Err(f(InitError { error: Error::Unsupported, stage: "voltage window" }));
    }
    if ocr_v.uc2() {
        // SDUC (> 2 TB) needs 64-bit addressing (CMD22 and the extended address): not implemented.
        return Err(f(InitError { error: Error::Unsupported, stage: "SDUC" }));
    }
    let mut signal_1v8 = false;
    if want_s18 && ocr_v.s18a() {
        let mut vs = VoltageSwitch::new();
        vs.run(h).map_err(|e| (InitError { error: e, stage: "voltage switch" }, true))?;
        signal_1v8 = true;
    }
    // CMD2: CID.
    let cid = retry(CMD_RETRIES, |_| h.cmd(2, 0, RespKind::R2)).map_err(at("CMD2")).map_err(f)?;
    let cid = Cid::parse(&cid);
    // CMD3: relative card address (R6); 0 is not a valid RCA.
    let rca = retry(CMD_RETRIES, |_| {
        let r = h.cmd(3, 0, RespKind::R1)?;
        match r[0] >> 16 {
            0 => Err(Error::Io),
            n => Ok(n),
        }
    })
    .map_err(at("CMD3"))
    .map_err(f)?;
    h.trace("identified");
    let csd_raw = retry(CMD_RETRIES, |_| h.cmd(9, rca << 16, RespKind::R2)).map_err(at("CMD9")).map_err(f)?;
    let csd = Csd::parse(&csd_raw).map_err(at("CSD")).map_err(f)?;
    // Addressing mode (OCR) and capacity layout (CSD) must agree, else every address would be wrong.
    if ocr_v.high_capacity() != (csd.version >= 2) {
        return Err(f(InitError { error: Error::Invalid, stage: "CSD / OCR mismatch" }));
    }
    retry(CMD_RETRIES, |_| h.cmd(7, rca << 16, RespKind::R1b).and_then(|r| check_status(r[0]))).map_err(at("CMD7")).map_err(f)?;
    if !ocr_v.high_capacity() {
        retry(CMD_RETRIES, |_| h.cmd(16, 512, RespKind::R1).and_then(|r| check_status(r[0]))).map_err(at("CMD16")).map_err(f)?;
    }
    let mut scr_raw = [0u8; 8];
    retry(CMD_RETRIES, |_| app_read(h, rca, 51, &mut scr_raw)).map_err(at("ACMD51")).map_err(f)?;
    let scr = Scr::parse(&scr_raw).map_err(at("SCR")).map_err(f)?;
    h.trace("scr");
    let mut card = Card {
        rca,
        ocr: ocr_v,
        cid,
        csd,
        scr,
        status: None,
        high_capacity: ocr_v.high_capacity(),
        sectors: csd.sectors,
        bus_width: 1,
        speed: if signal_1v8 { SpeedMode::Sdr12 } else { SpeedMode::Default },
        clock: 0,
        signal_1v8,
        cmd23: scr.cmd23(),
        mode_fallbacks: 0,
        vs_failed: false,
    };
    card.clock = switch::mode_clock(card.speed, caps, csd.max_clock);
    h.set_clock(card.clock).map_err(at("clock")).map_err(f)?;
    // Bus width.
    if caps.max_bus_width >= 4 && scr.four_bit() {
        let r = app_cmd(h, rca, 6, 2, RespKind::R1).map_err(at("ACMD6")).map_err(f)?;
        check_status(r[0]).map_err(at("ACMD6")).map_err(f)?;
        h.set_bus_width(4).map_err(at("bus width")).map_err(f)?;
        card.bus_width = 4;
    }
    h.trace("bus");
    // Speed mode (CMD6 only if the host could use a faster mode at all).
    if scr.has_cmd6() && csd.has_switch_class() && (caps.high_speed || caps.uhs()) {
        select_mode(h, caps, &mut card).map_err(at("speed mode")).map_err(f)?;
    }
    h.trace("speed");
    Ok(card)
}

/// The 64-byte SD status (ACMD13) of the selected card.
pub fn read_status<H: Host>(h: &mut H, rca: u32) -> Result<SdStatus, Error> {
    let mut buf = [0u8; 64];
    retry(2, |_| app_read(h, rca, 13, &mut buf))?;
    SdStatus::parse(&buf)
}

/// CMD6 in check or switch mode; returns the parsed status block.
fn cmd6<H: Host>(h: &mut H, switch_mode: bool, func: u8) -> Result<SwitchStatus, Error> {
    let mut buf = [0u8; 64];
    retry(2, |_| h.read_data(6, cmd6_arg(switch_mode, func), &mut buf))?;
    SwitchStatus::parse(&buf)
}

/// Query the card, pick the fastest mode and switch to it; on failure fall back step by step.  Errors only if even
/// the slowest mode cannot be restored.
fn select_mode<H: Host>(h: &mut H, caps: &HostCaps, card: &mut Card) -> Result<(), Error> {
    let st = cmd6(h, false, 0xf)?;
    let slow = if card.signal_1v8 { SpeedMode::Sdr12 } else { SpeedMode::Default };
    let mut mode = switch::select_speed(st.access_support, caps, card.signal_1v8);
    while mode != slow {
        if try_mode(h, caps, card, &st, mode).is_ok() {
            return Ok(());
        }
        card.mode_fallbacks += 1;
        // Back to a safe clock and mode before the next CMD6.
        h.set_speed_mode(slow)?;
        h.set_clock(switch::mode_clock(slow, caps, card.csd.max_clock))?;
        mode = switch::fallback(mode, card.signal_1v8).unwrap_or(slow);
    }
    if card.mode_fallbacks > 0 {
        // The card may still be in the failed function: select the default one explicitly.
        let s = cmd6(h, true, 0)?;
        if s.access_selected != 0 || s.access_busy {
            return Err(Error::Io);
        }
    }
    card.speed = slow;
    card.clock = switch::mode_clock(slow, caps, card.csd.max_clock);
    Ok(())
}

fn try_mode<H: Host>(h: &mut H, caps: &HostCaps, card: &mut Card, st: &SwitchStatus, mode: SpeedMode) -> Result<(), Error> {
    let func = mode.function();
    if !st.supports(func) {
        return Err(Error::Unsupported);
    }
    let s = cmd6(h, true, func)?;
    if s.access_selected != func || s.access_busy {
        return Err(Error::Io);
    }
    h.delay_us(20); // the card needs 8 clocks to finish the switch
    h.set_speed_mode(mode)?;
    let hz = switch::mode_clock(mode, caps, card.csd.max_clock);
    h.set_clock(hz)?;
    if mode.needs_tuning() {
        h.tune()?;
    }
    // The card must answer on CMD and DAT at the new speed.
    let r = h.cmd(13, card.rca << 16, RespKind::R1)?;
    check_status(r[0])?;
    card.status = Some(read_status(h, card.rca)?);
    card.speed = mode;
    card.clock = hz;
    Ok(())
}
