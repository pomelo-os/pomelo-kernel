// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! A software SD card + host controller behind `sd_proto::Host`, written from the SD Physical Layer description.
#![allow(dead_code)]
use sd_proto::bits::set_resp_bits;
use sd_proto::{Error, Host, HostCaps, Resp, RespKind, SpeedMode};

pub fn set_be(data: &mut [u8], hi: u32, lo: u32, v: u32) {
    let total = data.len() as u32 * 8;
    for b in lo..=hi {
        let idx = (total - 1 - b) as usize;
        let bit = (v >> (b - lo) & 1) as u8;
        data[idx / 8] = data[idx / 8] & !(0x80 >> (idx % 8)) | bit << (7 - idx % 8);
    }
}

#[derive(Clone)]
pub struct CardSpec {
    pub answers_cmd8: bool,
    pub ccs: bool,
    /// CSD structure to report (0, 1, 2)
    pub csd_structure: u32,
    pub c_size: u32,
    pub read_bl_len: u32,
    pub mult: u32,
    pub sd_spec: u32,
    pub spec3: bool,
    pub four_bit: bool,
    pub cmd23: bool,
    pub ccc: u32,
    pub never_ready: bool,
    pub s18a: bool,
    /// group 1 support bits (bit n = function n)
    pub group1: u16,
    /// 0 = never, n = fails at voltage-switch step n (1 = CMD11 refused, 2 = vs_begin, 3 = set voltage, 4 = finish)
    pub vs_fail_step: u32,
    pub garbage_csd: bool,
    pub rca: u32,
    pub rca_zero_always: bool,
    pub uc2: bool,
    pub bad_cmd8: bool,
    pub csd_raw: Option<Resp>,
}

impl CardSpec {
    pub fn sdsc_1gb() -> CardSpec {
        CardSpec {
            answers_cmd8: false,
            ccs: false,
            csd_structure: 0,
            c_size: 4095,
            read_bl_len: 9,
            mult: 7,
            sd_spec: 0,
            spec3: false,
            four_bit: true,
            cmd23: false,
            ccc: 0x5b5,
            never_ready: false,
            s18a: false,
            group1: 1,
            vs_fail_step: 0,
            garbage_csd: false,
            rca: 0x1234,
            rca_zero_always: false,
            uc2: false,
            bad_cmd8: false,
            csd_raw: None,
        }
    }
    /// SDHC / SDXC card (CSD v2) of `c_size + 1` * 512 KiB, spec 3.0, CMD6 capable, CMD23.
    pub fn sdhc(c_size: u32) -> CardSpec {
        CardSpec {
            answers_cmd8: true,
            ccs: true,
            csd_structure: 1,
            c_size,
            read_bl_len: 9,
            mult: 0,
            sd_spec: 2,
            spec3: true,
            four_bit: true,
            cmd23: true,
            group1: 3,
            ccc: 0x5b5 | 1 << 10,
            ..CardSpec::sdsc_1gb()
        }
    }
    pub fn sdhc_32gb() -> CardSpec {
        CardSpec::sdhc(65535)
    }
    pub fn sdxc_256gb() -> CardSpec {
        CardSpec::sdhc(524287)
    }
    /// UHS-I SDXC: S18A, all UHS-I modes.
    pub fn uhs() -> CardSpec {
        CardSpec { s18a: true, group1: 0x1f, ..CardSpec::sdxc_256gb() }
    }
    pub fn hs_only() -> CardSpec {
        CardSpec { group1: 0x3, ..CardSpec::sdhc_32gb() }
    }
}

#[derive(Clone)]
pub struct MockHost {
    pub spec: CardSpec,
    pub caps: HostCaps,
    pub log: Vec<(u8, u32)>,
    pub width: u8,
    pub clock: u32,
    pub mode: SpeedMode,
    pub volt_1v8: bool,
    pub card_1v8: bool,
    pub card_func: u8,
    pub power_cycles: u32,
    pub delay_us_total: u64,
    pub acmd41_polls: u32,
    pub app: bool,
    pub selected: bool,
    pub tuned: bool,
    pub tune_fails: bool,
    /// data reads fail while the host is in this mode (a bad link at that speed)
    pub data_fails_in: Vec<SpeedMode>,
    pub cmd_calls: u32,
    pub card_rca_set: bool,
    pub card_width4: bool,
    pub vs_calls: u32,
}

impl MockHost {
    pub fn new(spec: CardSpec, caps: HostCaps) -> MockHost {
        MockHost {
            spec,
            caps,
            log: vec![],
            width: 1,
            clock: 0,
            mode: SpeedMode::Default,
            volt_1v8: false,
            card_1v8: false,
            card_func: 0,
            power_cycles: 0,
            delay_us_total: 0,
            acmd41_polls: 0,
            app: false,
            selected: false,
            tuned: false,
            tune_fails: false,
            data_fails_in: vec![],
            cmd_calls: 0,
            card_rca_set: false,
            card_width4: false,
            vs_calls: 0,
        }
    }
    pub fn sent(&self, idx: u8) -> bool {
        self.log.iter().any(|l| l.0 == idx)
    }
    pub fn pos(&self, idx: u8) -> Option<usize> {
        self.log.iter().position(|l| l.0 == idx)
    }
    fn csd(&self) -> Resp {
        if let Some(r) = self.spec.csd_raw {
            return r;
        }
        let s = &self.spec;
        let mut r: Resp = [0; 4];
        if s.garbage_csd {
            return [0xdead_beef, 0xffff_ffff, 0x1234_5678, 0xcafe_f00d];
        }
        set_resp_bits(&mut r, 127, 126, s.csd_structure);
        set_resp_bits(&mut r, 103, 96, 0x32);
        set_resp_bits(&mut r, 95, 84, s.ccc);
        set_resp_bits(&mut r, 83, 80, s.read_bl_len);
        if s.csd_structure == 0 {
            set_resp_bits(&mut r, 73, 62, s.c_size);
            set_resp_bits(&mut r, 49, 47, s.mult);
        } else {
            set_resp_bits(&mut r, 69, 48, s.c_size);
        }
        set_resp_bits(&mut r, 25, 22, 9);
        r
    }
    fn cid(&self) -> Resp {
        let mut r: Resp = [0; 4];
        set_resp_bits(&mut r, 127, 120, 0x03);
        set_resp_bits(&mut r, 119, 104, u16::from_be_bytes(*b"SD") as u32);
        for (i, c) in b"SD64G".iter().enumerate() {
            let hi = 103 - 8 * i as u32;
            set_resp_bits(&mut r, hi, hi - 7, *c as u32);
        }
        set_resp_bits(&mut r, 63, 56, 0x80);
        set_resp_bits(&mut r, 55, 24, 0xdead_0001);
        set_resp_bits(&mut r, 19, 8, (23 << 4) | 5);
        r
    }
    fn scr(&self) -> [u8; 8] {
        let mut d = [0u8; 8];
        set_be(&mut d, 59, 56, self.spec.sd_spec);
        set_be(&mut d, 51, 48, 1 | if self.spec.four_bit { 4 } else { 0 });
        set_be(&mut d, 47, 47, self.spec.spec3 as u32);
        set_be(&mut d, 33, 33, self.spec.cmd23 as u32);
        d
    }
    fn data_ok(&self) -> bool {
        !self.data_fails_in.contains(&self.mode)
    }
}

impl Host for MockHost {
    fn caps(&self) -> HostCaps {
        self.caps
    }
    fn cmd(&mut self, index: u8, arg: u32, _kind: RespKind) -> Result<Resp, Error> {
        self.cmd_calls += 1;
        assert!(self.cmd_calls < 5000, "runaway command loop");
        self.log.push((index, arg));
        let was_app = self.app;
        self.app = false;
        let s = self.spec.clone();
        let r1 = |state: u32| -> Result<Resp, Error> { Ok([state << 9 | 1 << 8, 0, 0, 0]) };
        match (was_app, index) {
            (_, 0) => {
                self.selected = false;
                self.card_1v8 = false;
                self.card_func = 0;
                Ok([0; 4])
            }
            (_, 8) => {
                if !s.answers_cmd8 {
                    return Err(Error::Timeout);
                }
                Ok([if s.bad_cmd8 { 0x1ab } else { arg & 0xfff }, 0, 0, 0])
            }
            (_, 55) => {
                self.app = true;
                r1(1)
            }
            (true, 41) => {
                self.acmd41_polls += 1;
                if s.never_ready || self.acmd41_polls < 3 {
                    return Ok([0x00ff_8000, 0, 0, 0]);
                }
                let mut ocr = 0x80ff_8000u32;
                if s.ccs && arg >> 30 & 1 != 0 {
                    ocr |= 1 << 30;
                }
                if s.s18a && arg >> 24 & 1 != 0 {
                    ocr |= 1 << 24;
                }
                if s.uc2 {
                    ocr |= 1 << 27;
                }
                Ok([ocr, 0, 0, 0])
            }
            (_, 11) => {
                self.vs_calls += 1;
                if s.vs_fail_step == 1 {
                    return Err(Error::Timeout);
                }
                if !s.s18a {
                    return Err(Error::Timeout);
                }
                r1(1)
            }
            (_, 2) => Ok(self.cid()),
            (_, 3) => {
                self.card_rca_set = true;
                Ok([(if s.rca_zero_always { 0 } else { s.rca }) << 16 | 1 << 8 | 3 << 9, 0, 0, 0])
            }
            (_, 9) => {
                if arg >> 16 != s.rca {
                    return Err(Error::Timeout);
                }
                Ok(self.csd())
            }
            (_, 7) => {
                self.selected = arg >> 16 == s.rca;
                if self.selected { r1(4) } else { Err(Error::Timeout) }
            }
            (_, 16) => r1(4),
            (true, 6) => {
                assert!(arg == 0 || arg == 2);
                self.card_width4 = arg == 2;
                if arg == 2 && !s.four_bit {
                    return Ok([1 << 19 | 4 << 9, 0, 0, 0]);
                }
                r1(4)
            }
            (_, 13) => {
                if !self.data_ok() {
                    return Err(Error::Crc);
                }
                r1(4)
            }
            (_, 12) => r1(4),
            _ => Err(Error::Timeout),
        }
    }
    fn read_data(&mut self, index: u8, arg: u32, buf: &mut [u8]) -> Result<(), Error> {
        self.cmd_calls += 1;
        self.log.push((index, arg));
        let was_app = self.app;
        self.app = false;
        if !self.data_ok() {
            return Err(Error::Crc);
        }
        match (was_app, index) {
            (true, 51) => {
                buf.copy_from_slice(&self.scr());
                Ok(())
            }
            (true, 13) => {
                assert_eq!(buf.len(), 64);
                buf.fill(0);
                set_be(buf, 511, 510, if self.card_width4 { 2 } else { 0 });
                set_be(buf, 447, 440, 4); // class 10
                set_be(buf, 431, 428, 9); // AU 4 MiB
                set_be(buf, 399, 396, 3); // U3
                Ok(())
            }
            (_, 6) => {
                assert_eq!(buf.len(), 64);
                buf.fill(0);
                let switch = arg >> 31 != 0;
                let func = (arg & 0xf) as u8;
                let mut sel = self.card_func;
                if switch {
                    let usable = func == 0xf || (self.spec.group1 >> func & 1 != 0 && (func <= 1 || self.card_1v8));
                    if func != 0xf && usable {
                        self.card_func = func;
                        sel = func;
                    } else if func != 0xf {
                        sel = 0xf;
                    }
                }
                set_be(buf, 415, 400, self.spec.group1 as u32);
                set_be(buf, 379, 376, sel as u32);
                set_be(buf, 375, 368, 1);
                set_be(buf, 511, 496, 200);
                Ok(())
            }
            _ => Err(Error::Timeout),
        }
    }
    fn set_clock(&mut self, hz: u32) -> Result<(), Error> {
        self.clock = hz;
        Ok(())
    }
    fn set_bus_width(&mut self, width: u8) -> Result<(), Error> {
        self.width = width;
        Ok(())
    }
    fn set_speed_mode(&mut self, mode: SpeedMode) -> Result<(), Error> {
        self.mode = mode;
        Ok(())
    }
    fn vs_begin(&mut self) -> Result<(), Error> {
        if self.spec.vs_fail_step == 2 { Err(Error::Io) } else { Ok(()) }
    }
    fn vs_set_voltage(&mut self) -> Result<(), Error> {
        if self.spec.vs_fail_step == 3 {
            return Err(Error::Io);
        }
        self.volt_1v8 = true;
        self.card_1v8 = true;
        Ok(())
    }
    fn vs_finish(&mut self) -> Result<(), Error> {
        if self.spec.vs_fail_step == 4 { Err(Error::Timeout) } else { Ok(()) }
    }
    fn tune(&mut self) -> Result<(), Error> {
        if self.tune_fails {
            return Err(Error::Io);
        }
        self.tuned = true;
        Ok(())
    }
    fn power_cycle(&mut self) -> Result<(), Error> {
        self.power_cycles += 1;
        self.volt_1v8 = false;
        self.card_1v8 = false;
        self.card_func = 0;
        self.width = 1;
        self.mode = SpeedMode::Default;
        self.card_width4 = false;
        Ok(())
    }
    fn delay_us(&mut self, us: u32) {
        self.delay_us_total += us as u64;
    }
}

pub fn caps_basic4() -> HostCaps {
    HostCaps { max_bus_width: 4, ..HostCaps::basic() }
}
pub fn caps_hs() -> HostCaps {
    HostCaps { high_speed: true, ..caps_basic4() }
}
pub fn caps_uhs() -> HostCaps {
    HostCaps { signal_1v8: true, sdr50: true, sdr104: true, ddr50: true, ..caps_hs() }
}
