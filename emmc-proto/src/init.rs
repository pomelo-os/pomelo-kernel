// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! The bring-up sequence.  A sequential state machine: each [`Stage`] is entered once per attempt, every wait is bounded,
//! and a failure names the stage.  A failed attempt at a fast mode (HS400 / HS200 / DDR52 / HS) restarts from CMD0 with
//! the next slower mode as the limit (what Linux does with its "retry at a lower frequency"), so a card that rejects HS200
//! still comes up, at high speed.
use crate::cmd::{self, bus_width_value, hs_timing_value, switch};
use crate::ext_csd::{self, ExtCsd};
use crate::regs::{Cid, Csd, Ocr};
use crate::{Error, Host, HostCaps, RespKind, Timing, SECTOR};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    Reset,
    Cmd1,
    Cid,
    Rca,
    Csd,
    Select,
    ExtCsd,
    PartitionReset,
    BusWidth,
    Timing,
    Cache,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InitError {
    pub stage: Stage,
    pub error: Error,
}

#[derive(Clone, Copy, Debug)]
pub struct InitConfig {
    pub rca: u16,
    /// Fastest timing mode to try (further limited by card and host capability bits).
    pub max_timing: Timing,
    pub enable_cache: bool,
    /// Poll budget in milliseconds for CMD1 (spec: 1 s).
    pub cmd1_budget_ms: u32,
}

impl Default for InitConfig {
    fn default() -> Self {
        InitConfig { rca: 1, max_timing: Timing::Hs400, enable_cache: true, cmd1_budget_ms: 1000 }
    }
}

/// Which of the card's partitions the access bits of PARTITION_CONFIG select.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Partition {
    User,
    Boot1,
    Boot2,
    Rpmb,
    /// General purpose partition 1..=4 (0..=3 here).
    Gp(u8),
}

impl Partition {
    pub fn access_bits(self) -> u8 {
        match self {
            Partition::User => 0,
            Partition::Boot1 => 1,
            Partition::Boot2 => 2,
            Partition::Rpmb => 3,
            Partition::Gp(i) => 4 + (i & 3),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Card {
    pub rca: u16,
    pub cid: Cid,
    pub csd: Csd,
    /// None: a pre-4.0 card without EXT_CSD.
    pub ext: Option<ExtCsd>,
    pub sector_mode: bool,
    pub user_sectors: u64,
    pub bus_width: u8,
    pub ddr: bool,
    pub timing: Timing,
    pub clock: u32,
    /// Partition the card currently routes data commands to (PARTITION_CONFIG[2:0]).
    pub access: Partition,
    pub cache_on: bool,
    /// Use CMD23 before multi-block transfers (card >= 4.2 and host can).
    pub use_cmd23: bool,
    /// How many attempts the bring-up needed (1 = no fallback).
    pub attempts: u8,
}

impl Card {
    pub fn partition_sectors(&self, p: Partition) -> u64 {
        let Some(e) = &self.ext else { return if p == Partition::User { self.user_sectors } else { 0 } };
        match p {
            Partition::User => self.user_sectors,
            Partition::Boot1 | Partition::Boot2 => e.boot_sectors(),
            Partition::Rpmb => e.rpmb_bytes() / 512,
            Partition::Gp(i) => e.gp_bytes(i as usize) / 512,
        }
    }
    pub fn budget_ms(&self) -> u32 {
        // GENERIC_CMD6_TIME is in 10 ms units; never wait less than half a second.
        (self.ext.map_or(0, |e| e.generic_cmd6_time_10ms as u32) * 10 * 2).max(500)
    }
}

/// The fastest timing the card, the host and the configuration agree on, given the bus width that works.
/// Pure function (unit tested): HS400 needs an 8-bit bus; HS200 / HS400 / DDR52 need 4 bits or more.
pub fn select_timing(e: &ExtCsd, host: &HostCaps, width: u8, limit: Timing) -> Timing {
    let mut best = Timing::Legacy;
    if host.hs && e.card_type & (ext_csd::card_type::HS26 | ext_csd::card_type::HS52) != 0 {
        best = Timing::HighSpeed;
    }
    if host.ddr52 && e.ddr52() && width >= 4 {
        best = Timing::Ddr52;
    }
    if host.hs200 && e.hs200() && width >= 4 {
        best = Timing::Hs200;
    }
    if host.hs400 && e.hs400() && width >= 8 {
        best = Timing::Hs400;
    }
    best.min(limit)
}

/// Next slower mode to retry with after a failure at `t`.
fn slower(t: Timing) -> Option<Timing> {
    match t {
        Timing::Hs400 => Some(Timing::Hs200),
        Timing::Hs200 => Some(Timing::Ddr52),
        Timing::Ddr52 => Some(Timing::HighSpeed),
        Timing::HighSpeed => Some(Timing::Legacy),
        Timing::Legacy => None,
    }
}

fn clock_limit(host: &HostCaps, hz: u32) -> u32 {
    if host.max_clock != 0 { hz.min(host.max_clock) } else { hz }
}

fn mode_clock(t: Timing) -> u32 {
    match t {
        Timing::Legacy => 26_000_000,
        Timing::HighSpeed | Timing::Ddr52 => 52_000_000,
        Timing::Hs200 | Timing::Hs400 => 200_000_000,
    }
}

/// Bring the eMMC behind `h` from power-on (or any state) to data transfer state at the best mode.
pub fn init(h: &mut dyn Host, cfg: &InitConfig) -> Result<Card, InitError> {
    let mut limit = cfg.max_timing;
    let mut attempts = 0u8;
    loop {
        attempts += 1;
        match attempt(h, cfg, limit) {
            Ok(mut c) => {
                c.attempts = attempts;
                return Ok(c);
            }
            // Only the speed-dependent stages are worth a retry at a lower mode.
            Err(e) if matches!(e.stage, Stage::Timing | Stage::BusWidth) && e.error != Error::NoCard => match slower(limit) {
                Some(l) if attempts < 8 => limit = l,
                _ => return Err(e),
            },
            Err(e) => return Err(e),
        }
    }
}

fn at(stage: Stage) -> impl Fn(Error) -> InitError {
    move |error| InitError { stage, error }
}

fn attempt(h: &mut dyn Host, cfg: &InitConfig, limit: Timing) -> Result<Card, InitError> {
    let caps = h.caps();
    let rca = cfg.rca.max(1);
    h.set_bus_width(1).map_err(at(Stage::Reset))?;
    h.set_timing(Timing::Legacy).map_err(at(Stage::Reset))?;
    h.set_clock(400_000).map_err(at(Stage::Reset))?;
    h.delay_us(2000);
    h.cmd(cmd::GO_IDLE, 0, RespKind::None).map_err(at(Stage::Reset))?;
    h.delay_us(2000);

    // CMD1: ask for sector addressing (bit 30) and the 2.7..3.6 V window; poll until the busy bit says power-up is done.
    let mut ocr = None;
    for _ in 0..cfg.cmd1_budget_ms.max(1) {
        let r = h.cmd(cmd::SEND_OP_COND, 0x40ff_8000, RespKind::R3).map_err(at(Stage::Cmd1))?;
        let o = Ocr::parse(r[0]).map_err(at(Stage::Cmd1))?;
        if o.busy_done {
            ocr = Some(o);
            break;
        }
        h.delay_us(1000);
    }
    let ocr = ocr.ok_or(InitError { stage: Stage::Cmd1, error: Error::Timeout })?;
    if ocr.voltage_window & 0x00ff_8000 == 0 {
        return Err(InitError { stage: Stage::Cmd1, error: Error::Unsupported });
    }

    let cid = Cid::parse(&h.cmd(cmd::ALL_SEND_CID, 0, RespKind::R2).map_err(at(Stage::Cid))?);
    let r = h.cmd(cmd::SET_RELATIVE_ADDR, (rca as u32) << 16, RespKind::R1).map_err(at(Stage::Rca))?;
    cmd::r1_check(r[0]).map_err(at(Stage::Rca))?;
    let csd = Csd::parse(&h.cmd(cmd::SEND_CSD, (rca as u32) << 16, RespKind::R2).map_err(at(Stage::Csd))?).map_err(at(Stage::Csd))?;
    let r = h.cmd(cmd::SELECT_CARD, (rca as u32) << 16, RespKind::R1b).map_err(at(Stage::Select))?;
    cmd::r1_check(r[0]).map_err(at(Stage::Select))?;

    let mut card = Card {
        rca,
        cid,
        csd,
        ext: None,
        sector_mode: ocr.sector_mode,
        user_sectors: csd.sectors(),
        bus_width: 1,
        ddr: false,
        timing: Timing::Legacy,
        clock: 400_000,
        access: Partition::User,
        cache_on: false,
        use_cmd23: false,
        attempts: 1,
    };
    if csd.spec_vers < 4 {
        // Pre-4.0: no EXT_CSD, no SWITCH, one bit, up to 20 MHz.
        if ocr.sector_mode {
            return Err(InitError { stage: Stage::Csd, error: Error::Invalid });
        }
        card.clock = clock_limit(&caps, 20_000_000);
        h.set_clock(card.clock).map_err(at(Stage::Timing))?;
        return Ok(card);
    }
    let ext = read_ext_csd(h).map_err(at(Stage::ExtCsd))?;
    if ocr.sector_mode {
        // Sector addressing: the size is SEC_COUNT only (the CSD says 0xfff and nothing more).
        if ext.sec_count == 0 {
            return Err(InitError { stage: Stage::ExtCsd, error: Error::Invalid });
        }
        card.user_sectors = ext.user_sectors();
    } else if csd.needs_ext_csd_capacity() {
        return Err(InitError { stage: Stage::ExtCsd, error: Error::Invalid }); // byte mode cannot address > 2 GiB
    }
    if card.user_sectors == 0 {
        return Err(InitError { stage: Stage::ExtCsd, error: Error::Invalid });
    }
    card.ext = Some(ext);
    card.use_cmd23 = caps.cmd23 && ext.cmd23_supported();
    let budget = card.budget_ms();

    // A boot ROM may have left the partition access bits set: data commands must start at the user area.
    if ext.partition_config & 7 != 0 {
        switch(h, rca, ext_csd::PARTITION_CONFIG, ext.partition_config & !7, budget, true).map_err(at(Stage::PartitionReset))?;
    }

    // ---- bus width: widest that reads EXT_CSD back identically ----
    let mut width = 1u8;
    for w in [8u8, 4] {
        if caps.max_bus_width < w {
            continue;
        }
        let v = bus_width_value(w, false).unwrap_or(0);
        switch(h, rca, ext_csd::BUS_WIDTH, v, budget, true).map_err(at(Stage::BusWidth))?;
        h.set_bus_width(w).map_err(at(Stage::BusWidth))?;
        if same_card(h, &ext) {
            width = w;
            break;
        }
        // The data lines are not all there: back to one bit on both sides.
        h.set_bus_width(1).map_err(at(Stage::BusWidth))?;
        switch(h, rca, ext_csd::BUS_WIDTH, 0, budget, true).map_err(at(Stage::BusWidth))?;
    }
    card.bus_width = width;

    // ---- timing ----
    let want = select_timing(&ext, &caps, width, limit);
    apply_timing(h, &mut card, &ext, &caps, want, budget).map_err(at(Stage::Timing))?;

    // ---- cache ----
    if cfg.enable_cache && ext.cache_supported() {
        switch(h, rca, ext_csd::CACHE_CTRL, 1, budget, true).map_err(at(Stage::Cache))?;
        card.cache_on = true;
    }
    card.ext = Some(read_ext_csd(h).map_err(at(Stage::ExtCsd))?);
    Ok(card)
}

pub fn read_ext_csd(h: &mut dyn Host) -> Result<ExtCsd, Error> {
    let mut b = [0u8; SECTOR];
    let r = h.read_data(cmd::SEND_EXT_CSD, 0, &mut b)?;
    cmd::r1_check(r[0])?;
    ExtCsd::parse(&b)
}

/// EXT_CSD read back at the current width / timing is still the same card (the identity fields did not change).
fn same_card(h: &mut dyn Host, before: &ExtCsd) -> bool {
    match read_ext_csd(h) {
        Ok(a) => a.sec_count == before.sec_count && a.rev == before.rev && a.card_type == before.card_type && a.boot_size_mult == before.boot_size_mult,
        Err(_) => false,
    }
}

fn apply_timing(h: &mut dyn Host, card: &mut Card, ext: &ExtCsd, caps: &HostCaps, want: Timing, budget: u32) -> Result<(), Error> {
    let rca = card.rca;
    let width = card.bus_width;
    match want {
        Timing::Legacy => {
            card.clock = clock_limit(caps, mode_clock(Timing::Legacy));
            h.set_clock(card.clock)?;
        }
        Timing::HighSpeed | Timing::Ddr52 => {
            switch(h, rca, ext_csd::HS_TIMING, 1, budget, true)?;
            h.set_timing(Timing::HighSpeed)?;
            let hz = if ext.hs52() { 52_000_000 } else { 26_000_000 };
            card.clock = clock_limit(caps, hz);
            h.set_clock(card.clock)?;
            if want == Timing::Ddr52 {
                let v = bus_width_value(width, true).ok_or(Error::Unsupported)?;
                switch(h, rca, ext_csd::BUS_WIDTH, v, budget, true)?;
                h.set_timing(Timing::Ddr52)?;
                card.ddr = true;
            }
            card.timing = want;
            if !same_card(h, ext) {
                return Err(Error::Io);
            }
        }
        Timing::Hs200 | Timing::Hs400 => {
            h.set_timing(Timing::Hs200)?;
            // The status of this SWITCH is only readable once the host is tuned: poll afterwards.
            switch(h, rca, ext_csd::HS_TIMING, 2, budget, false)?;
            card.clock = clock_limit(caps, mode_clock(Timing::Hs200));
            h.set_clock(card.clock)?;
            h.tune()?;
            cmd::poll_ready(h, rca, budget)?;
            card.timing = Timing::Hs200;
            if !same_card(h, ext) {
                return Err(Error::Io);
            }
            if want == Timing::Hs400 {
                // JESD84-B51 7.4.x: back to HS, DDR 8-bit, then HS400.
                switch(h, rca, ext_csd::HS_TIMING, 1, budget, true)?;
                h.set_timing(Timing::HighSpeed)?;
                card.clock = clock_limit(caps, 52_000_000);
                h.set_clock(card.clock)?;
                let v = bus_width_value(8, true).ok_or(Error::Unsupported)?;
                switch(h, rca, ext_csd::BUS_WIDTH, v, budget, true)?;
                switch(h, rca, ext_csd::HS_TIMING, hs_timing_value(Timing::Hs400), budget, true)?;
                h.set_timing(Timing::Hs400)?;
                card.clock = clock_limit(caps, mode_clock(Timing::Hs400));
                h.set_clock(card.clock)?;
                card.ddr = true;
                card.timing = Timing::Hs400;
                if !same_card(h, ext) {
                    return Err(Error::Io);
                }
            }
        }
    }
    Ok(())
}
