// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! A software model of an SD card and of eMMC devices (card state machine, CSD / EXT_CSD, the width / timing
//! the card was told) behind the `mmc::Host` trait.  The model is written from the JEDEC / SD command descriptions
//! and, like every model, only proves that the driver does what its author understood the specification to say:
//! it is NOT a real device (docs/arm64-pi.md).  It does check the things a real card would punish: the response type
//! the host asks for, the card state of every command, the bus width / clock / timing the host uses for data against
//! what the card was told, tuning before HS200 data.

use crate::mmc::*;

#[derive(Clone, Copy, PartialEq, Debug)]
enum St {
    Idle,
    Ready,
    Ident,
    Stby,
    Tran,
}

#[derive(Clone)]
pub struct Spec {
    pub emmc: bool,
    /// eMMC: SPEC_VERS 4 (EXT_CSD) or 3 (none).
    pub ext_csd: bool,
    pub sectors: u64,
    pub sector_mode: bool,
    pub device_type: u8,
    /// Data lines of an 8 / 4 bit bus that do not work (the card is switched, reads then fail).
    pub broken8: bool,
    pub broken4: bool,
    /// The card refuses SWITCH to this bus width value (SWITCH_ERROR).
    pub refuse8: bool,
    pub host_hs200: bool,
    pub tune_fails: bool,
    /// SD only: version 1 (no CMD8 answer), and OCR polls before ready.
    pub sd_v1: bool,
    pub no_card: bool,
    pub ocr_polls: u32,
    /// Wrong EXT_CSD check pattern answer for SD CMD8.
    pub bad_cmd8: bool,
}

impl Spec {
    pub fn emmc(sectors: u64) -> Spec {
        Spec {
            emmc: true,
            ext_csd: true,
            sectors,
            sector_mode: true,
            device_type: 0x57, // HS26, HS52, DDR52 1.8V, HS200 1.8V
            broken8: false,
            broken4: false,
            refuse8: false,
            host_hs200: true,
            tune_fails: false,
            sd_v1: false,
            no_card: false,
            ocr_polls: 3,
            bad_cmd8: false,
        }
    }
    pub fn sd(sectors: u64) -> Spec {
        Spec { emmc: false, device_type: 0, ..Spec::emmc(sectors) }
    }
}

pub struct Model {
    pub spec: Spec,
    st: St,
    rca: u32,
    app: bool,
    polls: u32,
    pub card_width: u8,
    pub card_timing: u8,
    switch_error: bool,
    pub host_width: u8,
    pub host_clock: u32,
    pub host_timing: Timing,
    tuned: bool,
    pub ext: [u8; 512],
    pub log: Vec<(u8, u32)>,
    pub sd_acmd6: bool,
}

fn put(csd: &mut u128, hi: u32, lo: u32, v: u64) {
    let mask = ((1u128 << (hi - lo + 1)) - 1) << lo;
    *csd = (*csd & !mask) | ((v as u128) << lo) & mask;
}

impl Model {
    pub fn new(spec: Spec) -> Model {
        let mut ext = [0u8; 512];
        if spec.emmc && spec.ext_csd {
            ext[192] = 8; // EXT_CSD_REV (5.1)
            ext[196] = spec.device_type;
            ext[212..216].copy_from_slice(&(spec.sectors as u32).to_le_bytes());
        }
        Model {
            spec,
            st: St::Idle,
            rca: 0,
            app: false,
            polls: 0,
            card_width: 1,
            card_timing: 0,
            switch_error: false,
            host_width: 1,
            host_clock: 0,
            host_timing: Timing::Legacy,
            tuned: false,
            ext,
            log: Vec::new(),
            sd_acmd6: false,
        }
    }

    fn csd(&self) -> Resp {
        let mut c = 0u128;
        if self.spec.emmc {
            put(&mut c, 127, 126, 3);
            put(&mut c, 125, 122, if self.spec.ext_csd { 4 } else { 3 });
            put(&mut c, 83, 80, 9); // READ_BL_LEN 512
            if self.spec.sector_mode || self.spec.sectors > 4 << 20 {
                put(&mut c, 73, 62, 0xfff);
            } else {
                // 512-byte blocks: capacity = (C_SIZE + 1) << (C_SIZE_MULT + 2) * 512
                let (mut mult, mut size) = (0u64, self.spec.sectors);
                while size > 4096 && mult < 7 {
                    size >>= 1;
                    mult += 1;
                }
                put(&mut c, 49, 47, mult);
                put(&mut c, 73, 62, (self.spec.sectors >> (mult + 2)) - 1);
            }
        } else if self.spec.sector_mode {
            put(&mut c, 103, 96, 0x32); // TRAN_SPEED 25 MHz
            put(&mut c, 127, 126, 1);
            put(&mut c, 69, 48, self.spec.sectors / 1024 - 1);
        } else {
            put(&mut c, 103, 96, 0x32);
            put(&mut c, 83, 80, 9);
            let (mut mult, mut size) = (0u64, self.spec.sectors);
            while size > 4096 && mult < 7 {
                size >>= 1;
                mult += 1;
            }
            put(&mut c, 49, 47, mult);
            put(&mut c, 73, 62, (self.spec.sectors >> (mult + 2)) - 1);
        }
        let r = c >> 8;
        [r as u32, (r >> 32) as u32, (r >> 64) as u32, (r >> 96) as u32]
    }

    fn state_bits(&self) -> u32 {
        let s = match self.st {
            St::Idle => 0,
            St::Ready => 1,
            St::Ident => 2,
            St::Stby => 3,
            St::Tran => 4,
        };
        s << 9 | 1 << 8 | if self.app { 1 << 5 } else { 0 }
    }

    fn check_link(&self) {
        // nothing: command line checks are in `cmd`
    }

    fn data_limit_hz(&self) -> u32 {
        match self.card_timing {
            0 => 26_000_000,
            1 => 52_000_000,
            _ => 200_000_000,
        }
    }
}

fn expect(index: u8, kind: RespKind, want: RespKind) {
    assert_eq!(kind, want, "CMD{index}: the host asked for response type {kind:?}, the card answers {want:?}");
}

impl Host for Model {
    fn cmd(&mut self, index: u8, arg: u32, kind: RespKind) -> Result<Resp, Error> {
        self.check_link();
        self.log.push((index, arg));
        if self.spec.no_card {
            return Err(Error::Timeout);
        }
        // A real card at > 52 MHz in HS200 cannot be talked to before tuning (the host samples at the wrong point).
        if self.host_clock > 52_000_000 && !self.tuned {
            return Err(Error::Io);
        }
        let was_app = std::mem::replace(&mut self.app, false);
        let st = self.state_bits();
        match (index, self.st) {
            (0, _) => {
                expect(index, kind, RespKind::None);
                self.st = St::Idle;
                self.polls = 0;
                self.card_width = 1;
                self.card_timing = 0;
                Ok([0; 4])
            }
            (8, St::Idle) if !self.spec.emmc && !self.spec.sd_v1 => {
                expect(index, kind, RespKind::R1);
                Ok([if self.spec.bad_cmd8 { 0x155 } else { arg & 0xfff }, 0, 0, 0])
            }
            (55, St::Idle | St::Ready | St::Ident | St::Stby | St::Tran) if !self.spec.emmc => {
                expect(index, kind, RespKind::R1);
                self.app = true;
                Ok([self.state_bits() | 1 << 5, 0, 0, 0])
            }
            (41, St::Idle) if was_app && !self.spec.emmc => {
                expect(index, kind, RespKind::R3);
                self.polls += 1;
                let busy = self.polls <= self.spec.ocr_polls;
                if !busy {
                    self.st = St::Ready;
                }
                Ok([if busy { 0 } else { 1 << 31 } | (self.spec.sector_mode as u32) << 30 | 0xff8000, 0, 0, 0])
            }
            (1, St::Idle | St::Ready) if self.spec.emmc => {
                expect(index, kind, RespKind::R3);
                assert_eq!(arg & 0xff_ffff, 0xff8000, "OCR voltage window");
                assert_eq!(arg >> 29 & 3, 2, "the host must request sector mode");
                self.polls += 1;
                let busy = self.polls <= self.spec.ocr_polls;
                if !busy {
                    self.st = St::Ready;
                }
                Ok([if busy { 0 } else { 1 << 31 } | if self.spec.sector_mode { 2 << 29 } else { 0 } | 0xff8000, 0, 0, 0])
            }
            (2, St::Ready) => {
                expect(index, kind, RespKind::R2);
                self.st = St::Ident;
                Ok([0x1111, 0x2222, 0x3333, 0x4444])
            }
            (3, St::Ident | St::Stby) => {
                expect(index, kind, RespKind::R1);
                if self.spec.emmc {
                    assert_ne!(arg >> 16, 0, "eMMC: CMD3 must assign a non-zero RCA");
                    self.rca = arg >> 16;
                    self.st = St::Stby;
                    Ok([st, 0, 0, 0])
                } else {
                    self.rca = 0xaaaa;
                    self.st = St::Stby;
                    Ok([self.rca << 16, 0, 0, 0])
                }
            }
            (9, St::Stby) => {
                expect(index, kind, RespKind::R2);
                assert_eq!(arg >> 16, self.rca);
                Ok(self.csd())
            }
            (7, St::Stby) => {
                expect(index, kind, RespKind::R1b);
                assert_eq!(arg >> 16, self.rca);
                self.st = St::Tran;
                Ok([self.state_bits(), 0, 0, 0])
            }
            (16, St::Tran) if !self.spec.sector_mode => {
                expect(index, kind, RespKind::R1);
                assert_eq!(arg, 512);
                Ok([st, 0, 0, 0])
            }
            (13, St::Tran) => {
                expect(index, kind, RespKind::R1);
                assert_eq!(arg >> 16, self.rca);
                let e = if std::mem::take(&mut self.switch_error) { 1 << 7 } else { 0 };
                Ok([st | e, 0, 0, 0])
            }
            (6, St::Tran) if was_app && !self.spec.emmc => {
                expect(index, kind, RespKind::R1);
                assert_eq!(arg, 2, "ACMD6 arg: 4-bit bus");
                self.card_width = 4;
                self.sd_acmd6 = true;
                Ok([st, 0, 0, 0])
            }
            (6, St::Tran) if self.spec.emmc => {
                expect(index, kind, RespKind::R1b);
                assert_eq!(arg >> 24, 3, "SWITCH access mode: write byte");
                assert_eq!(arg & 7, 1, "SWITCH command set 1");
                let (idx, val) = ((arg >> 16 & 0xff) as usize, (arg >> 8 & 0xff) as u8);
                let ok = match idx {
                    183 => (val == 0 || val == 1 || (val == 2 && !self.spec.refuse8)) && (val != 2 || true),
                    185 => val <= 2 && (val != 2 || self.spec.device_type & 0x10 != 0),
                    _ => false,
                };
                if ok {
                    self.ext[idx] = val;
                    if idx == 183 {
                        self.card_width = [1, 4, 8][val as usize];
                    } else {
                        self.card_timing = val;
                        self.tuned = false;
                    }
                } else {
                    self.switch_error = true;
                }
                Ok([st, 0, 0, 0])
            }
            _ => {
                // An unexpected command in this state: a real card does not answer or flags an error.
                if self.st == St::Idle {
                    Err(Error::Timeout)
                } else {
                    panic!("CMD{index} (arg {arg:#x}) in state {:?}: driver bug", self.st)
                }
            }
        }
    }

    fn read_block(&mut self, index: u8, arg: u32, buf: &mut [u8]) -> Result<(), Error> {
        self.log.push((index, arg));
        if !self.spec.emmc {
            // SD: ACMD51 (SCR, 8 bytes) and ACMD13 (SD status, 64 bytes); the card has no CMD6 class in this model.
            assert!(std::mem::take(&mut self.app), "SD data reads here are application commands");
            assert_eq!(self.st, St::Tran);
            match index {
                51 => buf.copy_from_slice(&[0x02, 0x35, 0x80, 0x00, 0, 0, 0, 0]), // spec 2.00, 1 and 4 bit, no CMD23
                13 => buf.fill(0),
                _ => panic!("unexpected SD data command {index}"),
            }
            return Ok(());
        }
        assert_eq!(index, 8, "only CMD8 (SEND_EXT_CSD) reads a block during init");
        assert_eq!(buf.len(), 512);
        assert_eq!(self.st, St::Tran, "CMD8 data read outside transfer state");
        assert!(self.spec.emmc && self.spec.ext_csd);
        if self.host_width != self.card_width {
            return Err(Error::Io); // card and host disagree on the bus: garbage / CRC error
        }
        if (self.card_width == 8 && self.spec.broken8) || (self.card_width == 4 && self.spec.broken4) {
            return Err(Error::Io);
        }
        if self.host_clock > self.data_limit_hz() {
            return Err(Error::Io);
        }
        let host_t = match self.host_timing {
            Timing::Legacy => 0,
            Timing::HighSpeed => 1,
            Timing::Hs200 => 2,
        };
        if self.card_timing != host_t && !(self.card_timing == 1 && host_t == 0 && self.host_clock <= 26_000_000) {
            return Err(Error::Io);
        }
        if host_t == 2 && !self.tuned {
            return Err(Error::Io);
        }
        buf.copy_from_slice(&self.ext);
        Ok(())
    }

    fn set_clock(&mut self, hz: u32) -> Result<(), Error> {
        self.host_clock = hz;
        Ok(())
    }
    fn set_bus_width(&mut self, w: u8) -> Result<(), Error> {
        assert!(matches!(w, 1 | 4 | 8));
        self.host_width = w;
        Ok(())
    }
    fn set_timing(&mut self, t: Timing) -> Result<(), Error> {
        if t == Timing::Hs200 && !self.spec.host_hs200 {
            return Err(Error::Unsupported);
        }
        self.host_timing = t;
        self.tuned = false;
        Ok(())
    }
    fn tune(&mut self) -> Result<(), Error> {
        assert_eq!(self.host_timing, Timing::Hs200);
        assert_eq!(self.card_timing, 2, "tuning before the card was switched to HS200");
        assert!(self.host_clock > 52_000_000, "tuning at the target clock");
        if self.spec.tune_fails {
            return Err(Error::Io);
        }
        self.tuned = true;
        Ok(())
    }
    fn delay_us(&mut self, _us: u32) {}
}

// ------------------------------------------------------------------------------------------------------------

fn cfg() -> Config {
    Config { max_bus_width: 8, max_clock: 0, allow_hs: true, allow_hs200: true, allow_sd: true, allow_mmc: true }
}

const SW_HS: u32 = 0x03b9_0101; // SWITCH, write byte, index 185, value 1
const SW_HS200: u32 = 0x03b9_0201;
const SW_W8: u32 = 0x03b7_0201; // index 183, value 2
const SW_W4: u32 = 0x03b7_0101;
const SW_W1: u32 = 0x03b7_0001;

fn count(m: &Model, idx: u8) -> usize {
    m.log.iter().filter(|c| c.0 == idx).count()
}

#[test]
fn csd_bits_extract_spec_positions() {
    // spec bits 127..126 = 3, bits 73..62 = 0xabc, bit 8 = 1, in the SDHCI layout (bit n -> response bit n-8)
    let mut c = 0u128;
    put(&mut c, 127, 126, 3);
    put(&mut c, 73, 62, 0xabc);
    put(&mut c, 8, 8, 1);
    let r = c >> 8;
    let r = [r as u32, (r >> 32) as u32, (r >> 64) as u32, (r >> 96) as u32];
    assert_eq!(csd_bits(&r, 127, 126), 3);
    assert_eq!(csd_bits(&r, 73, 62), 0xabc);
    assert_eq!(csd_bits(&r, 8, 8), 1);
}

#[test]
fn sd_v2_sdhc_detected_not_emmc() {
    let mut m = Model::new(Spec { sector_mode: true, ..Spec::sd(16 << 21) });
    let c = init(&mut m, &cfg()).unwrap();
    assert_eq!(c.kind, Kind::Sd);
    assert!(c.high_capacity);
    assert_eq!(c.sectors, 16 << 21);
    assert_eq!((c.bus_width, c.clock, c.timing), (4, 25_000_000, Timing::Legacy));
    assert!(m.sd_acmd6 && m.card_width == 4 && m.host_width == 4 && m.host_clock == 25_000_000);
    assert_eq!(count(&m, 1), 0, "CMD1 must not be sent to an SD card");
    assert_eq!(count(&m, 6), 0 + 1, "only ACMD6, no SWITCH");
    assert_eq!(count(&m, 16), 0, "block addressing: no CMD16");
}

#[test]
fn sd_v1_standard_capacity_sets_block_length() {
    let mut m = Model::new(Spec { sector_mode: false, sd_v1: true, ..Spec::sd(1 << 20) });
    let c = init(&mut m, &cfg()).unwrap();
    assert_eq!(c.kind, Kind::Sd);
    assert!(!c.high_capacity);
    assert_eq!(c.sectors, 1 << 20);
    assert_eq!(count(&m, 16), 1);
}

#[test]
fn sd_one_bit_board_does_not_widen() {
    let mut m = Model::new(Spec { sector_mode: true, ..Spec::sd(1 << 21) });
    let c = init(&mut m, &Config { max_bus_width: 1, ..cfg() }).unwrap();
    assert_eq!(c.bus_width, 1);
    assert!(!m.sd_acmd6);
}

#[test]
fn sd_wrong_cmd8_pattern_is_an_error() {
    let mut m = Model::new(Spec { sector_mode: true, bad_cmd8: true, ..Spec::sd(1 << 21) });
    assert_eq!(init(&mut m, &cfg()).unwrap_err(), Error::Io);
}

#[test]
fn emmc_detected_after_sd_probes_time_out() {
    let mut m = Model::new(Spec::emmc(15_269_888)); // a 7.28 GiB part
    let c = init(&mut m, &Config { allow_hs200: false, ..cfg() }).unwrap();
    assert_eq!(c.kind, Kind::Mmc);
    assert_eq!(c.rca, 1);
    assert_eq!(c.sectors, 15_269_888, "sector count comes from EXT_CSD SEC_COUNT");
    assert!(c.high_capacity);
    assert_eq!((c.bus_width, c.timing, c.clock), (8, Timing::HighSpeed, 52_000_000));
    // card side agrees with what the host did
    assert_eq!((m.card_width, m.card_timing, m.host_width, m.host_clock), (8, 1, 8, 52_000_000));
    let order: Vec<u8> = m.log.iter().map(|c| c.0).collect();
    assert_eq!(&order[..5], &[0, 8, 55, 0, 1], "SD probes first, then CMD0 and CMD1");
    assert!(m.log.contains(&(6, SW_HS)) && m.log.contains(&(6, SW_W8)));
    let hs = m.log.iter().position(|c| *c == (6, SW_HS)).unwrap();
    let w8 = m.log.iter().position(|c| *c == (6, SW_W8)).unwrap();
    assert!(hs < w8, "HS_TIMING before BUS_WIDTH");
    assert!(m.log.contains(&(3, 1 << 16)));
    assert_eq!(count(&m, 41), 0, "no ACMD41 to an eMMC");
}

#[test]
fn emmc_board_limited_to_4_bit_and_max_frequency() {
    let mut m = Model::new(Spec::emmc(1 << 22));
    let c = init(&mut m, &Config { max_bus_width: 4, max_clock: 25_000_000, allow_hs200: false, ..cfg() }).unwrap();
    assert_eq!(c.bus_width, 4);
    assert_eq!(c.clock, 25_000_000, "max-frequency honoured");
    assert!(!m.log.contains(&(6, SW_W8)));
}

#[test]
fn emmc_one_bit_board_sends_no_width_switch() {
    let mut m = Model::new(Spec::emmc(1 << 22));
    let c = init(&mut m, &Config { max_bus_width: 1, ..cfg() }).unwrap();
    assert_eq!(c.bus_width, 1);
    assert!(!m.log.iter().any(|&(i, a)| i == 6 && a >> 16 & 0xff == 183));
}

#[test]
fn emmc_broken_8bit_lines_fall_back_to_4_and_say_so() {
    let mut m = Model::new(Spec { broken8: true, ..Spec::emmc(1 << 22) });
    let c = init(&mut m, &Config { allow_hs200: false, ..cfg() }).unwrap();
    assert_eq!(c.bus_width, 4);
    assert_eq!((m.card_width, m.host_width), (4, 4));
    let w: Vec<u32> = m.log.iter().filter(|c| c.0 == 6 && c.1 >> 16 & 0xff == 183).map(|c| c.1).collect();
    assert_eq!(w, vec![SW_W8, SW_W1, SW_W4], "8 tried, undone, 4 chosen");
}

#[test]
fn emmc_all_data_lines_broken_ends_at_1_bit_consistently() {
    let mut m = Model::new(Spec { broken8: true, broken4: true, ..Spec::emmc(1 << 22) });
    let c = init(&mut m, &Config { allow_hs200: false, ..cfg() }).unwrap();
    assert_eq!(c.bus_width, 1);
    assert_eq!((m.card_width, m.host_width), (1, 1));
}

#[test]
fn emmc_refusing_8bit_switch_uses_4() {
    let mut m = Model::new(Spec { refuse8: true, ..Spec::emmc(1 << 22) });
    let c = init(&mut m, &Config { allow_hs200: false, ..cfg() }).unwrap();
    assert_eq!(c.bus_width, 4);
    assert_eq!(m.card_width, 4);
}

#[test]
fn emmc_hs200_with_tuning() {
    let mut m = Model::new(Spec::emmc(1 << 24));
    let c = init(&mut m, &cfg()).unwrap();
    assert_eq!((c.bus_width, c.timing, c.clock), (8, Timing::Hs200, 200_000_000));
    assert_eq!((m.card_timing, m.host_timing), (2, Timing::Hs200));
    assert!(m.log.contains(&(6, SW_HS200)));
    let w8 = m.log.iter().position(|c| *c == (6, SW_W8)).unwrap();
    let hs200 = m.log.iter().position(|c| *c == (6, SW_HS200)).unwrap();
    assert!(w8 < hs200, "bus width before HS200");
}

#[test]
fn emmc_hs200_tuning_failure_falls_back_to_working_high_speed() {
    let mut m = Model::new(Spec { tune_fails: true, ..Spec::emmc(1 << 24) });
    let c = init(&mut m, &cfg()).unwrap();
    assert_eq!((c.timing, c.clock, c.bus_width), (Timing::HighSpeed, 52_000_000, 8));
    assert_eq!((m.card_timing, m.host_timing, m.host_clock), (1, Timing::HighSpeed, 52_000_000));
    // and the card still answers
    let mut b = [0u8; 512];
    m.read_block(8, 0, &mut b).unwrap();
}

#[test]
fn emmc_host_without_1v8_stays_at_high_speed() {
    let mut m = Model::new(Spec { host_hs200: false, ..Spec::emmc(1 << 24) });
    let c = init(&mut m, &cfg()).unwrap();
    assert_eq!((c.timing, c.clock), (Timing::HighSpeed, 52_000_000));
    assert!(!m.log.contains(&(6, SW_HS200)), "the card must not be switched when the host cannot follow");
}

#[test]
fn emmc_hs200_not_requested_unless_board_allows() {
    let mut m = Model::new(Spec::emmc(1 << 24));
    let c = init(&mut m, &Config { allow_hs200: false, ..cfg() }).unwrap();
    assert_eq!(c.timing, Timing::HighSpeed);
}

#[test]
fn emmc_card_without_hs200_bit_not_switched() {
    let mut m = Model::new(Spec { device_type: 0x03, ..Spec::emmc(1 << 24) });
    let c = init(&mut m, &cfg()).unwrap();
    assert_eq!(c.timing, Timing::HighSpeed);
}

#[test]
fn emmc_hs26_only_device_runs_26mhz() {
    let mut m = Model::new(Spec { device_type: 0x01, ..Spec::emmc(1 << 24) });
    let c = init(&mut m, &Config { allow_hs200: false, ..cfg() }).unwrap();
    assert_eq!(c.clock, 26_000_000);
}

#[test]
fn old_byte_addressed_mmc_without_ext_csd() {
    let mut m = Model::new(Spec { ext_csd: false, sector_mode: false, ..Spec::emmc(1 << 20) });
    let c = init(&mut m, &cfg()).unwrap();
    assert_eq!(c.kind, Kind::Mmc);
    assert!(!c.high_capacity);
    assert_eq!(c.sectors, 1 << 20);
    assert_eq!((c.bus_width, c.clock), (1, 20_000_000));
    assert_eq!(count(&m, 8), 1, "only the SD probe CMD8 (unanswered), no SEND_EXT_CSD");
    assert_eq!(count(&m, 16), 1);
}

#[test]
fn sector_mode_emmc_reporting_zero_sectors_is_rejected() {
    let mut m = Model::new(Spec::emmc(0));
    assert_eq!(init(&mut m, &cfg()).unwrap_err(), Error::Io);
}

#[test]
fn nothing_answering_is_no_card() {
    let mut m = Model::new(Spec { no_card: true, ..Spec::emmc(1 << 20) });
    assert_eq!(init(&mut m, &cfg()).unwrap_err(), Error::Timeout);
}

#[test]
fn emmc_that_never_leaves_busy_is_no_card() {
    let mut m = Model::new(Spec { ocr_polls: u32::MAX, ..Spec::emmc(1 << 20) });
    assert_eq!(init(&mut m, &cfg()).unwrap_err(), Error::NoCard);
}

#[test]
fn sd_that_never_leaves_busy_is_no_card() {
    let mut m = Model::new(Spec { sector_mode: true, ocr_polls: u32::MAX, ..Spec::sd(1 << 21) });
    assert_eq!(init(&mut m, &cfg()).unwrap_err(), Error::NoCard);
}

#[test]
fn no_mmc_property_refuses_an_emmc_and_no_sd_refuses_a_card() {
    let mut m = Model::new(Spec::emmc(1 << 22));
    assert_eq!(init(&mut m, &Config { allow_mmc: false, ..cfg() }).unwrap_err(), Error::Unsupported);
    let mut m = Model::new(Spec { sector_mode: true, ..Spec::sd(1 << 21) });
    assert_eq!(init(&mut m, &Config { allow_sd: false, ..cfg() }).unwrap_err(), Error::Unsupported);
}
