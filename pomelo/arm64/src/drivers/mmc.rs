// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! SD and eMMC card initialisation, independent of the host controller (JEDEC JESD84 / SD Physical Layer sequence).
//!
//! No dependencies at all (no allocation, no kernel services): the controller drivers (`sdhci.rs`, `sdhost.rs`)
//! implement [`Host`], and the host-side test `arm64/mmctest` (`make test-emmc-model`) includes this very file by
//! path and runs it against a software model of an SD card and of several eMMC devices.
//!
//! Sequence, in the order of Linux `mmc_attach_*` (public specifications, own code):
//!  * CMD0; CMD8: an answer with the check pattern = SD card (version 2).  Else CMD55: an answer = SD card (version
//!    1), none = not an SD card: CMD0 again and the eMMC path.  (An eMMC in the idle state ignores CMD8 and CMD55.)
//!  * SD: the whole sequence (ACMD41, CMD11 voltage switch, CID / CSD / SCR, 4-bit, CMD6 high speed / UHS-I, SD status) is
//!    the `sd-proto` crate (hardware independent, host-tested); `SdAdapter` below maps this file's `Host` onto it.
//!  * eMMC: CMD1 polling (sector-mode OCR), CMD2, CMD3 (host-assigned RCA), CMD9, CMD7, CMD8 (EXT_CSD) for the
//!    sector count and DEVICE_TYPE; SWITCH (CMD6) HS_TIMING = high speed and 26 / 52 MHz; SWITCH BUS_WIDTH to 8, else
//!    4 bits, each verified by reading EXT_CSD again at the new width (a broken data line makes that fail and the
//!    next narrower width is tried: nothing is claimed that was not read back); optional HS200 (200 MHz, 1.8 V,
//!    tuning with CMD21 inside `Host::tune`), which falls back to high speed if the tuning fails.
//!    Not done: HS400 / enhanced strobe, DDR52, boot partitions, RPMB, cache / packed commands, power-off notification.
//!
//! Every failure is an `Err`: nothing here reports a capability the card did not confirm.

pub type Resp = [u32; 4];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The card did not answer the command (no response within the time-out).
    Timeout,
    /// CRC error, wrong index, data error, or the card reported an error in its status.
    Io,
    /// The controller or the card cannot do what was asked.
    Unsupported,
    /// No card of a known kind answered.
    NoCard,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RespKind {
    None,
    /// 48 bit, CRC and index checked.
    R1,
    /// R1 followed by busy on DAT0 (the host waits).
    R1b,
    /// 136 bit (CID / CSD).  The words are in the SDHCI `RESPONSE` register layout: response bit n = spec bit n+8.
    R2,
    /// 48 bit without CRC and index check (OCR of ACMD41 / CMD1).
    R3,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Timing {
    /// Default speed, up to 25 MHz (SD) / 26 MHz (eMMC), sampled on the rising edge.
    Legacy,
    /// High speed, eMMC up to 52 MHz.
    HighSpeed,
    /// eMMC HS200: up to 200 MHz, 1.8 V signalling, needs tuning.
    Hs200,
}

pub trait Host {
    /// Send a command without data and return the response words (R1 / R1b / R3: word 0).
    fn cmd(&mut self, index: u8, arg: u32, kind: RespKind) -> Result<Resp, Error>;
    /// Send a command that answers R1 and returns one data block of `buf.len()` bytes (CMD8 on an eMMC).
    fn read_block(&mut self, index: u8, arg: u32, buf: &mut [u8]) -> Result<(), Error>;
    fn set_clock(&mut self, hz: u32) -> Result<(), Error>;
    /// 1, 4 or 8.
    fn set_bus_width(&mut self, width: u8) -> Result<(), Error>;
    /// `Hs200` may fail with `Unsupported` (no 1.8 V signalling in the controller).
    fn set_timing(&mut self, t: Timing) -> Result<(), Error>;
    /// HS200 sampling-point tuning (CMD21 loop of the controller).  Default: not supported.
    fn tune(&mut self) -> Result<(), Error> {
        Err(Error::Unsupported)
    }
    /// Milestone hook of the SD sequence (timing instrumentation); default: nothing.
    fn trace(&mut self, _stage: &'static str) {}
    // ---- SD cards only (defaults: a plain 3.3 V host with high speed) ----
    /// What the host can do for an SD card, besides `Config`.
    fn sd_caps(&self) -> sd_proto::HostCaps {
        sd_proto::HostCaps { max_bus_width: 4, high_speed: true, ..sd_proto::HostCaps::basic() }
    }
    /// Program the controller for an SD speed mode (the clock is set separately).
    fn sd_set_mode(&mut self, m: sd_proto::SpeedMode) -> Result<(), Error> {
        use sd_proto::SpeedMode as M;
        match m {
            M::Default | M::Sdr12 => self.set_timing(Timing::Legacy),
            M::HighSpeed | M::Sdr25 => self.set_timing(Timing::HighSpeed),
            _ => Err(Error::Unsupported),
        }
    }
    /// CMD11 voltage switch, steps 1..3 (see `sd_proto::Host`).
    fn sd_vs_begin(&mut self) -> Result<(), Error> {
        Err(Error::Unsupported)
    }
    fn sd_vs_set_voltage(&mut self) -> Result<(), Error> {
        Err(Error::Unsupported)
    }
    fn sd_vs_finish(&mut self) -> Result<(), Error> {
        Err(Error::Unsupported)
    }
    /// SD sampling-point tuning (CMD19).
    fn sd_tune(&mut self) -> Result<(), Error> {
        Err(Error::Unsupported)
    }
    /// Power the card off and on at 3.3 V.
    fn sd_power_cycle(&mut self) -> Result<(), Error> {
        Err(Error::Unsupported)
    }
    fn delay_us(&mut self, us: u32);
}

#[derive(Clone, Copy, Debug)]
pub struct Config {
    /// Widest bus the board wires and the controller supports: 1, 4 or 8.
    pub max_bus_width: u8,
    /// Highest card clock the board allows (`max-frequency`); 0 = no limit from the board.
    pub max_clock: u32,
    /// eMMC high speed (26 / 52 MHz).
    pub allow_hs: bool,
    /// eMMC HS200: the board has 1.8 V I/O (`mmc-hs200-1_8v`) and the controller can tune.
    pub allow_hs200: bool,
    /// `no-sd` / `no-mmc` of the device tree: refuse a card of that kind.
    pub allow_sd: bool,
    pub allow_mmc: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Sd,
    Mmc,
}

#[derive(Clone, Copy, Debug)]
#[allow(dead_code)] // (`rca`, `ext_csd_rev`: reported to the caller and checked by the host test)
pub struct Card {
    pub kind: Kind,
    pub rca: u32,
    /// Block (sector) addressing; false = byte addressing.
    pub high_capacity: bool,
    pub sectors: u64,
    pub bus_width: u8,
    pub timing: Timing,
    pub clock: u32,
    /// eMMC: SPEC_VERS of the CSD (4 = 4.x) and EXT_CSD_REV (0 if the card has none).
    pub ext_csd_rev: u8,
}

/// Bits `hi..=lo` (spec numbering, 127..8 valid) of a CSD / CID in the `RESPONSE` register layout.
pub fn csd_bits(r: &Resp, hi: u32, lo: u32) -> u32 {
    let (hi, lo) = (hi - 8, lo - 8);
    let mut v = 0u64;
    for b in (lo..=hi).rev() {
        v = v << 1 | (r[(b / 32) as usize] >> (b % 32) & 1) as u64;
    }
    v as u32
}

const CARD_STATUS_ERRORS: u32 = 0xfdf8_0000 | 1 << 7; // R1 error bits (card-is-locked excluded) + SWITCH_ERROR
const STATUS_READY: u32 = 1 << 8;

const EXT_CSD_BUS_WIDTH: u8 = 183;
const EXT_CSD_HS_TIMING: u8 = 185;

fn ocr_wait<H: Host>(h: &mut H, mut poll: impl FnMut(&mut H) -> Result<u32, Error>) -> Result<u32, Error> {
    for _ in 0..1000 {
        let ocr = poll(h)?;
        if ocr & 1 << 31 != 0 {
            return Ok(ocr);
        }
        h.delay_us(1000);
    }
    Err(Error::Timeout)
}

/// Identify and set up the card behind `h`.  The host must be powered with the clock stopped or at any speed: this
/// function starts with 1 bit, legacy timing, 400 kHz.
#[allow(dead_code)] // (the callers use `init_ex`; kept for the host test `mmctest` and for other users)
pub fn init<H: Host>(h: &mut H, cfg: &Config) -> Result<Card, Error> {
    init_ex(h, cfg).map(|c| c.0)
}

/// Like `init`; for an SD card also the full decoded card (CID, CSD, SCR, SD status, speed mode, ...).
pub fn init_ex<H: Host>(h: &mut H, cfg: &Config) -> Result<(Card, Option<sd_proto::Card>), Error> {
    h.set_bus_width(1)?;
    h.set_timing(Timing::Legacy)?;
    h.set_clock(400_000)?;
    h.delay_us(300); // 74 clocks at 400 kHz are 185 us
    h.cmd(0, 0, RespKind::None)?;
    h.delay_us(500);
    // SD first.
    let v2 = match h.cmd(8, 0x1aa, RespKind::R1) {
        Ok(r) if r[0] & 0xfff == 0x1aa => Some(true),
        Ok(_) => return Err(Error::Io), // answers with a wrong check pattern: an SD card we cannot talk to
        Err(Error::Timeout) => None,
        Err(e) => return Err(e),
    };
    match h.cmd(55, 0, RespKind::R1) {
        Ok(_) => init_sd(h, cfg, v2.is_some()),
        Err(Error::Timeout) if v2.is_none() => {
            h.cmd(0, 0, RespKind::None)?;
            h.delay_us(2000);
            init_mmc(h, cfg).map(|c| (c, None))
        }
        Err(Error::Timeout) => Err(Error::NoCard),
        Err(e) => Err(e),
    }
}

fn sd_err(e: sd_proto::Error) -> Error {
    match e {
        sd_proto::Error::Timeout => Error::Timeout,
        sd_proto::Error::Crc | sd_proto::Error::Io | sd_proto::Error::Invalid => Error::Io,
        sd_proto::Error::Unsupported => Error::Unsupported,
        sd_proto::Error::NoCard => Error::NoCard,
    }
}

fn to_sd(e: Error) -> sd_proto::Error {
    match e {
        Error::Timeout => sd_proto::Error::Timeout,
        Error::Io => sd_proto::Error::Io,
        Error::Unsupported => sd_proto::Error::Unsupported,
        Error::NoCard => sd_proto::Error::NoCard,
    }
}

/// `mmc::Host` seen as an `sd_proto::Host`.
struct SdAdapter<'a, H: Host> {
    h: &'a mut H,
    caps: sd_proto::HostCaps,
}

impl<H: Host> sd_proto::Host for SdAdapter<'_, H> {
    fn caps(&self) -> sd_proto::HostCaps {
        self.caps
    }
    fn cmd(&mut self, index: u8, arg: u32, kind: sd_proto::RespKind) -> Result<Resp, sd_proto::Error> {
        let k = match kind {
            sd_proto::RespKind::None => RespKind::None,
            sd_proto::RespKind::R1 => RespKind::R1,
            sd_proto::RespKind::R1b => RespKind::R1b,
            sd_proto::RespKind::R2 => RespKind::R2,
            sd_proto::RespKind::R3 => RespKind::R3,
        };
        self.h.cmd(index, arg, k).map_err(to_sd)
    }
    fn read_data(&mut self, index: u8, arg: u32, buf: &mut [u8]) -> Result<(), sd_proto::Error> {
        self.h.read_block(index, arg, buf).map_err(to_sd)
    }
    fn set_clock(&mut self, hz: u32) -> Result<(), sd_proto::Error> {
        self.h.set_clock(hz).map_err(to_sd)
    }
    fn set_bus_width(&mut self, width: u8) -> Result<(), sd_proto::Error> {
        self.h.set_bus_width(width).map_err(to_sd)
    }
    fn set_speed_mode(&mut self, mode: sd_proto::SpeedMode) -> Result<(), sd_proto::Error> {
        self.h.sd_set_mode(mode).map_err(to_sd)
    }
    fn vs_begin(&mut self) -> Result<(), sd_proto::Error> {
        self.h.sd_vs_begin().map_err(to_sd)
    }
    fn vs_set_voltage(&mut self) -> Result<(), sd_proto::Error> {
        self.h.sd_vs_set_voltage().map_err(to_sd)
    }
    fn vs_finish(&mut self) -> Result<(), sd_proto::Error> {
        self.h.sd_vs_finish().map_err(to_sd)
    }
    fn tune(&mut self) -> Result<(), sd_proto::Error> {
        self.h.sd_tune().map_err(to_sd)
    }
    fn power_cycle(&mut self) -> Result<(), sd_proto::Error> {
        self.h.sd_power_cycle().map_err(to_sd)
    }
    fn delay_us(&mut self, us: u32) {
        self.h.delay_us(us)
    }
    fn trace(&mut self, stage: &'static str) {
        self.h.trace(stage)
    }
}

fn init_sd<H: Host>(h: &mut H, cfg: &Config, v2: bool) -> Result<(Card, Option<sd_proto::Card>), Error> {
    if !cfg.allow_sd {
        return Err(Error::Unsupported);
    }
    let mut caps = h.sd_caps();
    caps.max_bus_width = caps.max_bus_width.max(1).min(cfg.max_bus_width.max(1)).min(4);
    if cfg.max_clock != 0 {
        caps.max_clock = if caps.max_clock != 0 { caps.max_clock.min(cfg.max_clock) } else { cfg.max_clock };
    }
    caps.high_speed &= cfg.allow_hs;
    // CMD0 and CMD8 were done by the detection: the SD sequence continues with ACMD41 (one pass, no second reset).
    let sd = sd_proto::init_detected(&mut SdAdapter { h, caps }, v2).map_err(|e| sd_err(e.error))?;
    let timing = match sd.speed {
        sd_proto::SpeedMode::Default | sd_proto::SpeedMode::Sdr12 => Timing::Legacy,
        _ => Timing::HighSpeed,
    };
    let card = Card {
        kind: Kind::Sd,
        rca: sd.rca,
        high_capacity: sd.high_capacity,
        sectors: sd.sectors,
        bus_width: sd.bus_width,
        timing,
        clock: sd.clock,
        ext_csd_rev: 0,
    };
    Ok((card, Some(sd)))
}

/// CMD6 SWITCH on the EXT_CSD byte `index`, then wait until the card is ready and check SWITCH_ERROR with CMD13
/// (`check`: false for the HS200 switch, where the status cannot be trusted before tuning).
fn switch<H: Host>(h: &mut H, rca: u32, index: u8, value: u8, check: bool) -> Result<(), Error> {
    let r = h.cmd(6, 3 << 24 | (index as u32) << 16 | (value as u32) << 8 | 1, RespKind::R1b)?;
    if r[0] & CARD_STATUS_ERRORS != 0 {
        return Err(Error::Io);
    }
    if !check {
        return Ok(());
    }
    status(h, rca)
}

fn status<H: Host>(h: &mut H, rca: u32) -> Result<(), Error> {
    for _ in 0..200 {
        let s = h.cmd(13, rca << 16, RespKind::R1)?[0];
        if s & CARD_STATUS_ERRORS != 0 {
            return Err(Error::Io);
        }
        if s & STATUS_READY != 0 {
            return Ok(());
        }
        h.delay_us(1000);
    }
    Err(Error::Timeout)
}

fn read_ext_csd<H: Host>(h: &mut H, buf: &mut [u8; 512]) -> Result<(), Error> {
    h.read_block(8, 0, buf)
}

fn init_mmc<H: Host>(h: &mut H, cfg: &Config) -> Result<Card, Error> {
    if !cfg.allow_mmc {
        return Err(Error::Unsupported);
    }
    // OCR: sector mode (bit 30) and 2.7-3.6 V (bits 15..23); the card answers with the access mode it uses.
    let ocr = ocr_wait(h, |h| h.cmd(1, 0x40ff_8000, RespKind::R3).map(|r| r[0]))
        .map_err(|e| if e == Error::Timeout { Error::NoCard } else { e })?;
    let sector_mode = ocr >> 29 & 3 == 2;
    h.cmd(2, 0, RespKind::R2)?;
    let rca = 1; // assigned by the host (CMD3 on an eMMC sets the RCA)
    h.cmd(3, rca << 16, RespKind::R1)?;
    let csd = h.cmd(9, rca << 16, RespKind::R2)?;
    let spec_vers = csd_bits(&csd, 125, 122);
    let c_size = csd_bits(&csd, 73, 62) as u64;
    let mult = csd_bits(&csd, 49, 47) as u64;
    let bl = csd_bits(&csd, 83, 80) as u64;
    let mut sectors = ((c_size + 1) << (mult + 2) << bl) / 512;
    h.cmd(7, rca << 16, RespKind::R1b)?;
    let mut card = Card {
        kind: Kind::Mmc,
        rca,
        high_capacity: sector_mode,
        sectors,
        bus_width: 1,
        timing: Timing::Legacy,
        clock: 0,
        ext_csd_rev: 0,
    };
    let mut ext = [0u8; 512];
    let mut device_type = 0u8;
    if spec_vers >= 4 {
        // EXT_CSD exists (MMC 4.x and later).
        read_ext_csd(h, &mut ext)?;
        card.ext_csd_rev = ext[192];
        device_type = ext[196];
        let sec_count = u32::from_le_bytes([ext[212], ext[213], ext[214], ext[215]]) as u64;
        if sector_mode {
            if sec_count == 0 {
                return Err(Error::Io); // a sector-mode device must report its size in EXT_CSD
            }
            sectors = sec_count;
        } else if c_size == 0xfff {
            return Err(Error::Io); // byte mode cannot address more than 2 GiB
        }
    } else if sector_mode {
        return Err(Error::Io); // sector mode before EXT_CSD existed: not a card we know
    }
    if sectors == 0 {
        return Err(Error::Io);
    }
    card.sectors = sectors;
    let limit = |hz: u32| if cfg.max_clock != 0 { hz.min(cfg.max_clock) } else { hz };
    card.clock = limit(26_000_000);
    h.set_clock(card.clock)?;
    if spec_vers < 4 {
        // MMC 3.x and older: 1 bit, 20 MHz class.
        card.clock = limit(20_000_000);
        h.set_clock(card.clock)?;
        if !card.high_capacity {
            h.cmd(16, 512, RespKind::R1)?;
        }
        return Ok(card);
    }
    // High speed.
    if cfg.allow_hs && device_type & 3 != 0 {
        switch(h, rca, EXT_CSD_HS_TIMING, 1, true)?;
        h.set_timing(Timing::HighSpeed)?;
        card.timing = Timing::HighSpeed;
        card.clock = limit(if device_type & 2 != 0 { 52_000_000 } else { 26_000_000 });
        h.set_clock(card.clock)?;
        // The card must still answer at that speed.
        let mut again = [0u8; 512];
        read_ext_csd(h, &mut again)?;
        if again[212..216] != ext[212..216] {
            return Err(Error::Io);
        }
    }
    // Bus width: the widest the board allows whose read-back works.
    let mut width = 1u8;
    for (w, value) in [(8u8, 2u8), (4, 1)] {
        if cfg.max_bus_width < w {
            continue;
        }
        if switch(h, rca, EXT_CSD_BUS_WIDTH, value, true).is_err() {
            continue;
        }
        h.set_bus_width(w)?;
        let mut again = [0u8; 512];
        if read_ext_csd(h, &mut again).is_ok() && again[212..216] == ext[212..216] && again[196] == ext[196] {
            width = w;
            break;
        }
        // Wrong: back to 1 bit on both sides (the card was switched; the command goes out on CMD, which is 1 bit).
        h.set_bus_width(1)?;
        switch(h, rca, EXT_CSD_BUS_WIDTH, 0, true)?;
    }
    card.bus_width = width;
    h.set_bus_width(width)?;
    // HS200.
    if cfg.allow_hs200 && device_type & 0x10 != 0 && width >= 4 {
        match h.set_timing(Timing::Hs200) {
            // The controller cannot do 1.8 V / UHS timing: stay at high speed, nothing was changed.
            Err(Error::Unsupported) => {}
            Err(e) => return Err(e),
            Ok(()) => match hs200(h, rca, cfg, &ext) {
                Ok(hz) => {
                    card.timing = Timing::Hs200;
                    card.clock = hz;
                }
                Err(_) => {
                    // Tuning or read-back failed: back to the high speed (or legacy) we had.  If even that fails the
                    // card is unusable and the error is returned.
                    h.set_clock(card.clock.min(26_000_000))?;
                    switch(h, rca, EXT_CSD_HS_TIMING, (card.timing == Timing::HighSpeed) as u8, false)?;
                    h.set_timing(card.timing)?;
                    h.set_clock(card.clock)?;
                    let mut again = [0u8; 512];
                    read_ext_csd(h, &mut again)?;
                    if again[212..216] != ext[212..216] {
                        return Err(Error::Io);
                    }
                }
            },
        }
    }
    status(h, rca)?;
    Ok(card)
}

/// The card side of HS200 after the host went to its HS200 mode (`set_timing`): switch, clock, tune, read back; returns
/// the clock.  On `Err` the caller restores the previous mode.
fn hs200<H: Host>(h: &mut H, rca: u32, cfg: &Config, ext: &[u8; 512]) -> Result<u32, Error> {
    switch(h, rca, EXT_CSD_HS_TIMING, 2, false)?;
    let hz = if cfg.max_clock != 0 { cfg.max_clock.min(200_000_000) } else { 200_000_000 };
    h.set_clock(hz)?;
    h.tune()?;
    status(h, rca)?;
    let mut again = [0u8; 512];
    read_ext_csd(h, &mut again)?;
    if again[212..216] != ext[212..216] {
        return Err(Error::Io);
    }
    Ok(hz)
}
