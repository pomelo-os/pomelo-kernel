// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
mod mock;
use mock::*;
use sd_proto::bits::{be_bits, resp_bits, set_resp_bits};
use sd_proto::recover::{self, Action, Class, Counters};
use sd_proto::regs::{tran_speed_hz, Cid, Csd, Scr, SdStatus};
use sd_proto::switch::{self, cmd6_arg, SwitchStatus};
use sd_proto::{init, Error, HostCaps, SpeedMode, VoltageSwitch, VsState};

const GIB: u64 = 1 << 30;

#[test]
fn sdsc_1gb() {
    let mut h = MockHost::new(CardSpec::sdsc_1gb(), caps_hs());
    let c = init(&mut h).unwrap();
    assert_eq!(c.sectors * 512, GIB);
    assert!(!c.high_capacity);
    assert_eq!(c.csd.version, 1);
    assert!(h.sent(16), "SDSC needs CMD16 512");
    assert!(!h.sent(11) && !h.sent(6) || h.log.iter().filter(|l| l.0 == 6).count() == 1, "only ACMD6, no CMD6 switch");
    assert_eq!(c.speed, SpeedMode::Default);
    assert_eq!(c.clock, 25_000_000);
    assert_eq!(c.bus_width, 4);
    assert_eq!(h.width, 4);
    // no HCS in ACMD41 of a v1 card
    let a41 = h.log.iter().find(|l| l.0 == 41).unwrap().1;
    assert_eq!(a41 >> 30 & 1, 0);
    assert!(!c.cmd23);
}

#[test]
fn sdhc_32gb() {
    let mut h = MockHost::new(CardSpec::sdhc_32gb(), caps_hs());
    let c = init(&mut h).unwrap();
    assert_eq!(c.sectors * 512, 32 * GIB);
    assert!(c.high_capacity);
    assert_eq!(c.csd.version, 2);
    assert!(!h.sent(16), "block addressed cards do not get CMD16");
    assert_eq!(c.speed, SpeedMode::HighSpeed);
    assert_eq!(c.clock, 50_000_000);
    assert_eq!(h.card_func, 1);
    assert_eq!(h.mode, SpeedMode::HighSpeed);
    assert!(c.cmd23);
    assert_eq!(c.scr.spec_version(), 300);
    assert!(c.status.is_some(), "the verification read after a mode switch fills it");
    assert_eq!(c.status.unwrap().speed_class, 10);
    let a41 = h.log.iter().find(|l| l.0 == 41).unwrap().1;
    assert_eq!(a41 >> 30 & 1, 1);
    assert_eq!(a41 >> 24 & 1, 0, "no S18R without a 1.8 V host");
    assert_eq!(c.rca, 0x1234);
    assert_eq!(&c.cid.product_name(), b"SD64G");
}

#[test]
fn sdxc_256gb_does_not_overflow_32_bits() {
    let mut h = MockHost::new(CardSpec::sdxc_256gb(), caps_hs());
    let c = init(&mut h).unwrap();
    assert_eq!(c.sectors * 512, 256 * GIB);
    assert_eq!(c.csd.bytes(), 256 * GIB);
    assert!(c.sectors <= u32::MAX as u64, "256 GB still addressable with 32-bit sector numbers");
}

#[test]
fn host_without_hs_stays_default_speed() {
    let mut h = MockHost::new(CardSpec::sdhc_32gb(), caps_basic4());
    let c = init(&mut h).unwrap();
    assert_eq!(c.speed, SpeedMode::Default);
    assert_eq!(c.clock, 25_000_000);
    assert_eq!(h.card_func, 0);
    // a 1-bit-only host
    let mut h = MockHost::new(CardSpec::sdhc_32gb(), HostCaps::basic());
    let c = init(&mut h).unwrap();
    assert_eq!(c.bus_width, 1);
    assert!(!h.sent(6) || h.log.iter().all(|l| !(l.0 == 6 && l.1 == 2)));
}

#[test]
fn board_clock_limit_applies() {
    let mut h = MockHost::new(CardSpec::sdhc_32gb(), HostCaps { max_clock: 20_000_000, ..caps_hs() });
    let c = init(&mut h).unwrap();
    assert_eq!(c.clock, 20_000_000);
    assert_eq!(h.clock, 20_000_000);
}

#[test]
fn card_refuses_cmd8_is_v1() {
    let mut h = MockHost::new(CardSpec::sdsc_1gb(), caps_basic4());
    let c = init(&mut h).unwrap();
    assert!(!c.high_capacity);
    // a v1.x card with a CSD v1: and the OCR never claims CCS
    assert!(!c.ocr.high_capacity());
}

#[test]
fn wrong_cmd8_echo_is_rejected() {
    let mut spec = CardSpec::sdhc_32gb();
    spec.bad_cmd8 = true;
    let e = init(&mut MockHost::new(spec, caps_hs())).unwrap_err();
    assert_eq!(e.error, Error::Invalid);
    assert_eq!(e.stage, "CMD8");
}

#[test]
fn acmd41_never_ready_times_out_without_hanging() {
    let mut spec = CardSpec::sdhc_32gb();
    spec.never_ready = true;
    let mut h = MockHost::new(spec, caps_hs());
    let e = init(&mut h).unwrap_err();
    assert_eq!(e.error, Error::NoCard);
    assert_eq!(h.acmd41_polls, 2000);
    assert!(h.delay_us_total <= 2_100_000 + 10_000, "bounded wait of about 2 s: {}", h.delay_us_total);
}

#[test]
fn uhs_card_sdr104_with_tuning() {
    let mut h = MockHost::new(CardSpec::uhs(), caps_uhs());
    let c = init(&mut h).unwrap();
    assert!(c.signal_1v8);
    assert_eq!(c.speed, SpeedMode::Sdr104);
    assert_eq!(c.clock, 208_000_000);
    assert!(h.tuned);
    assert_eq!(h.card_func, 3);
    assert!(h.pos(11).unwrap() < h.pos(2).unwrap(), "CMD11 before CMD2");
    assert!(h.pos(41).unwrap() < h.pos(11).unwrap());
    let a41 = h.log.iter().find(|l| l.0 == 41).unwrap().1;
    assert_eq!(a41 >> 24 & 1, 1, "S18R requested");
    assert!(!c.vs_failed);
    assert_eq!(h.power_cycles, 0);
    assert_eq!(c.sectors * 512, 256 * GIB);
}

#[test]
fn uhs_card_on_host_with_sdr50_only() {
    let caps = HostCaps { sdr104: false, ddr50: false, ..caps_uhs() };
    let mut h = MockHost::new(CardSpec::uhs(), caps);
    let c = init(&mut h).unwrap();
    assert_eq!(c.speed, SpeedMode::Sdr50);
    assert_eq!(c.clock, 100_000_000);
    assert!(h.tuned);
}

#[test]
fn uhs_ddr50_needs_no_tuning_and_runs_50mhz() {
    let caps = HostCaps { sdr104: false, sdr50: false, ..caps_uhs() };
    let mut h = MockHost::new(CardSpec::uhs(), caps);
    let c = init(&mut h).unwrap();
    assert_eq!(c.speed, SpeedMode::Ddr50);
    assert_eq!(c.clock, 50_000_000);
    assert!(!h.tuned);
}

#[test]
fn uhs_with_host_clock_limit() {
    let caps = HostCaps { max_clock: 100_000_000, ..caps_uhs() };
    let mut h = MockHost::new(CardSpec::uhs(), caps);
    let c = init(&mut h).unwrap();
    assert_eq!(c.speed, SpeedMode::Sdr104);
    assert_eq!(c.clock, 100_000_000);
}

#[test]
fn failed_voltage_switch_falls_back_to_33v_high_speed() {
    for step in 1..=4 {
        let mut spec = CardSpec::uhs();
        spec.vs_fail_step = step;
        let mut h = MockHost::new(spec, caps_uhs());
        let c = init(&mut h).unwrap_or_else(|e| panic!("step {step}: {e:?}"));
        assert!(c.vs_failed, "step {step}");
        assert!(!c.signal_1v8);
        assert_eq!(h.power_cycles, 1, "step {step}");
        assert_eq!(c.speed, SpeedMode::HighSpeed, "step {step}");
        assert_eq!(c.clock, 50_000_000);
        assert!(!h.volt_1v8);
        assert_eq!(c.sectors * 512, 256 * GIB);
        // the second pass did not ask for 1.8 V again
        let a41s: Vec<u32> = h.log.iter().filter(|l| l.0 == 41).map(|l| l.1).collect();
        assert_eq!(a41s.last().unwrap() >> 24 & 1, 0);
        assert!(a41s[0] >> 24 & 1 == 1);
    }
}

#[test]
fn tuning_failure_falls_back_to_ddr50_then_further() {
    let mut h = MockHost::new(CardSpec::uhs(), caps_uhs());
    h.tune_fails = true;
    let c = init(&mut h).unwrap();
    assert_eq!(c.speed, SpeedMode::Ddr50);
    assert_eq!(c.mode_fallbacks, 1);
    assert_eq!(h.card_func, 4);
    // SDR50-only host with failing tuning: down to SDR25 at 1.8 V
    let caps = HostCaps { sdr104: false, ddr50: false, ..caps_uhs() };
    let mut h = MockHost::new(CardSpec::uhs(), caps);
    h.tune_fails = true;
    let c = init(&mut h).unwrap();
    assert_eq!(c.speed, SpeedMode::Sdr25);
    assert_eq!(c.clock, 50_000_000);
}

#[test]
fn bad_link_at_high_speed_falls_back_to_default() {
    let mut h = MockHost::new(CardSpec::hs_only(), caps_hs());
    h.data_fails_in = vec![SpeedMode::HighSpeed];
    let c = init(&mut h).unwrap();
    assert_eq!(c.speed, SpeedMode::Default);
    assert_eq!(c.clock, 25_000_000);
    assert_eq!(h.card_func, 0, "card switched back to function 0");
    assert_eq!(h.mode, SpeedMode::Default);
    assert_eq!(c.mode_fallbacks, 1);
}

#[test]
fn card_without_sdr104_support_bit() {
    let mut spec = CardSpec::uhs();
    spec.group1 = 0b00111; // default, HS/SDR25, SDR50
    let mut h = MockHost::new(spec, caps_uhs());
    let c = init(&mut h).unwrap();
    assert_eq!(c.speed, SpeedMode::Sdr50);
}

#[test]
fn garbage_csd_is_rejected() {
    let mut spec = CardSpec::sdhc_32gb();
    spec.garbage_csd = true;
    let e = init(&mut MockHost::new(spec, caps_hs())).unwrap_err();
    assert_eq!(e.error, Error::Invalid);
    assert_eq!(e.stage, "CSD");
    // reserved structure 3, zero capacity, bad READ_BL_LEN, CCS / structure mismatch
    let mut spec = CardSpec::sdhc_32gb();
    spec.csd_structure = 3;
    assert_eq!(init(&mut MockHost::new(spec, caps_hs())).unwrap_err().error, Error::Invalid);
    let mut spec = CardSpec::sdsc_1gb();
    spec.read_bl_len = 15;
    assert_eq!(init(&mut MockHost::new(spec, caps_hs())).unwrap_err().error, Error::Invalid);
    let mut spec = CardSpec::sdsc_1gb();
    spec.csd_raw = Some([0; 4]);
    assert_eq!(init(&mut MockHost::new(spec, caps_hs())).unwrap_err().error, Error::Invalid);
    // OCR says byte addressing, CSD says v2
    let mut spec = CardSpec::sdhc_32gb();
    spec.ccs = false;
    let e = init(&mut MockHost::new(spec, caps_hs())).unwrap_err();
    assert_eq!(e.stage, "CSD / OCR mismatch");
}

#[test]
fn rca_zero_is_bounded() {
    let mut spec = CardSpec::sdhc_32gb();
    spec.rca_zero_always = true;
    let mut h = MockHost::new(spec, caps_hs());
    let e = init(&mut h).unwrap_err();
    assert_eq!(e.stage, "CMD3");
    assert_eq!(h.log.iter().filter(|l| l.0 == 3).count(), 3);
}

#[test]
fn sduc_is_refused() {
    let mut spec = CardSpec::sdhc_32gb();
    spec.uc2 = true;
    let e = init(&mut MockHost::new(spec, caps_hs())).unwrap_err();
    assert_eq!(e.error, Error::Unsupported);
}

#[test]
fn csd_capacity_math() {
    let mk = |st: u32, c: u32, bl: u32, mult: u32| {
        let mut r = [0u32; 4];
        set_resp_bits(&mut r, 127, 126, st);
        set_resp_bits(&mut r, 103, 96, 0x32);
        set_resp_bits(&mut r, 83, 80, bl);
        if st == 0 {
            set_resp_bits(&mut r, 73, 62, c);
            set_resp_bits(&mut r, 49, 47, mult);
        } else if st == 1 {
            set_resp_bits(&mut r, 69, 48, c);
        } else {
            set_resp_bits(&mut r, 75, 48, c);
        }
        Csd::parse(&r)
    };
    // v1: 2 GB with 1024 byte blocks: (c+1) * 2^(mult+2) * 1024
    let c = mk(0, 4095, 10, 7).unwrap();
    assert_eq!(c.bytes(), 2 * GIB);
    assert_eq!(mk(0, 4095, 11, 7).unwrap().bytes(), 4 * GIB);
    // v2: SDXC 2 TB: C_SIZE max 0x3FFFFF -> 2 TB
    assert_eq!(mk(1, 0x3fffff, 9, 0).unwrap().bytes(), 2048 * GIB);
    // v3 (SDUC): 28 bit C_SIZE, 128 TB
    assert_eq!(mk(2, 0xfffffff, 9, 0).unwrap().bytes(), 128 * 1024 * GIB);
    assert!(mk(3, 1, 9, 0).is_err());
    assert!(mk(0, 1, 8, 0).is_err());
    assert!(mk(0, 1, 12, 0).is_err());
}

#[test]
fn tran_speed_decode() {
    assert_eq!(tran_speed_hz(0x32), 25_000_000);
    assert_eq!(tran_speed_hz(0x5a), 50_000_000);
    assert_eq!(tran_speed_hz(0x0b), 100_000_000);
    assert_eq!(tran_speed_hz(0x2b), 200_000_000);
    assert_eq!(tran_speed_hz(0x07), 0);
    assert_eq!(tran_speed_hz(0x00), 0);
}

#[test]
fn cid_decode() {
    let h = MockHost::new(CardSpec::sdhc_32gb(), caps_hs());
    let mut hh = h.clone();
    let c = init(&mut hh).unwrap();
    assert_eq!(c.cid.manufacturer, 3);
    assert_eq!(&c.cid.oem_name(), b"SD");
    assert_eq!(c.cid.serial, 0xdead_0001);
    assert_eq!((c.cid.year, c.cid.month), (2023, 5));
    assert_eq!(c.cid.revision_mn(), (8, 0));
    let mut r = [0u32; 4];
    set_resp_bits(&mut r, 19, 8, 0x0f0); // month 0
    assert_eq!(Cid::parse(&r).month, 0);
    set_resp_bits(&mut r, 103, 96, 0x01);
    assert_eq!(Cid::parse(&r).product_name()[0], b'?');
}

fn scr_bytes(spec: u32, spec3: bool, spec4: bool, specx: u32, widths: u32, cmds: u32) -> [u8; 8] {
    let mut d = [0u8; 8];
    set_be(&mut d, 59, 56, spec);
    set_be(&mut d, 51, 48, widths);
    set_be(&mut d, 47, 47, spec3 as u32);
    set_be(&mut d, 42, 42, spec4 as u32);
    set_be(&mut d, 41, 38, specx);
    set_be(&mut d, 35, 32, cmds);
    d
}

#[test]
fn scr_decode() {
    let s = Scr::parse(&scr_bytes(0, false, false, 0, 1, 0)).unwrap();
    assert_eq!(s.spec_version(), 100);
    assert!(!s.four_bit() && !s.has_cmd6() && !s.cmd23());
    let s = Scr::parse(&scr_bytes(1, false, false, 0, 5, 0)).unwrap();
    assert_eq!(s.spec_version(), 110);
    assert!(s.four_bit() && s.has_cmd6());
    assert_eq!(Scr::parse(&scr_bytes(2, false, false, 0, 5, 0)).unwrap().spec_version(), 200);
    assert_eq!(Scr::parse(&scr_bytes(2, true, false, 0, 5, 0)).unwrap().spec_version(), 300);
    assert_eq!(Scr::parse(&scr_bytes(2, true, true, 0, 5, 0)).unwrap().spec_version(), 400);
    assert_eq!(Scr::parse(&scr_bytes(2, true, false, 1, 5, 0)).unwrap().spec_version(), 500);
    let s = Scr::parse(&scr_bytes(2, true, false, 0, 5, 0b0011)).unwrap();
    assert!(s.cmd20() && s.cmd23());
    // 1-bit must be supported; structure must be 0; length 8
    assert!(Scr::parse(&scr_bytes(2, true, false, 0, 4, 0)).is_err());
    assert!(Scr::parse(&[0; 7]).is_err());
    let mut d = scr_bytes(2, true, false, 0, 5, 0);
    d[0] |= 0x10;
    assert!(Scr::parse(&d).is_err());
}

#[test]
fn sd_status_decode() {
    let mut d = [0u8; 64];
    set_be(&mut d, 511, 510, 2);
    set_be(&mut d, 447, 440, 4);
    set_be(&mut d, 431, 428, 9);
    set_be(&mut d, 399, 396, 3);
    set_be(&mut d, 391, 384, 2);
    set_be(&mut d, 339, 336, 2);
    set_be(&mut d, 439, 432, 7);
    set_be(&mut d, 479, 448, 0x1234_5678);
    let s = SdStatus::parse(&d).unwrap();
    assert_eq!(s.bus_width, 2);
    assert_eq!(s.speed_class, 10);
    assert_eq!(s.au_size, 4 * 1024 * 1024);
    assert_eq!(s.uhs_grade, 3);
    assert_eq!(s.video_class, 10);
    assert_eq!(s.app_perf_class, 2);
    assert_eq!(s.performance_move, 7);
    assert_eq!(s.protected_area, 0x1234_5678);
    set_be(&mut d, 447, 440, 9); // reserved class code
    assert_eq!(SdStatus::parse(&d).unwrap().speed_class, 0);
    assert!(SdStatus::parse(&d[..63]).is_err());
}

#[test]
fn switch_status_and_selection() {
    let mut d = [0u8; 64];
    set_be(&mut d, 415, 400, 0x1f);
    set_be(&mut d, 379, 376, 0xf);
    set_be(&mut d, 375, 368, 1);
    set_be(&mut d, 511, 496, 800);
    let s = SwitchStatus::parse(&d).unwrap();
    assert_eq!(s.max_current_ma, 800);
    assert!(s.supports(4) && !s.supports(5) && !s.supports(16));
    assert_eq!(s.access_selected, 0xf);
    assert!(!s.access_busy);
    set_be(&mut d, 287, 272, 2);
    assert!(SwitchStatus::parse(&d).unwrap().access_busy);
    assert!(SwitchStatus::parse(&d[..10]).is_err());
    assert_eq!(cmd6_arg(true, 1), 0x80ff_fff1);
    assert_eq!(cmd6_arg(false, 0xf), 0x00ff_ffff);
}

#[test]
fn speed_selection_matrix() {
    let all = 0x1fu16;
    let full = caps_uhs();
    assert_eq!(switch::select_speed(all, &full, true), SpeedMode::Sdr104);
    assert_eq!(switch::select_speed(all, &HostCaps { sdr104: false, ..full }, true), SpeedMode::Ddr50);
    assert_eq!(switch::select_speed(all, &HostCaps { sdr104: false, ddr50: false, ..full }, true), SpeedMode::Sdr50);
    assert_eq!(switch::select_speed(all, &HostCaps { sdr104: false, ddr50: false, sdr50: false, ..full }, true), SpeedMode::Sdr25);
    assert_eq!(switch::select_speed(1, &full, true), SpeedMode::Sdr12);
    assert_eq!(switch::select_speed(all, &full, false), SpeedMode::HighSpeed, "3.3 V: never a UHS mode");
    assert_eq!(switch::select_speed(0b11, &caps_basic4(), false), SpeedMode::Default);
    assert_eq!(switch::select_speed(1, &caps_hs(), false), SpeedMode::Default);
    assert_eq!(switch::fallback(SpeedMode::Sdr104, true), Some(SpeedMode::Ddr50));
    assert_eq!(switch::fallback(SpeedMode::Sdr25, true), Some(SpeedMode::Sdr12));
    assert_eq!(switch::fallback(SpeedMode::Default, false), None);
    // default speed obeys TRAN_SPEED, high speed does not
    assert_eq!(switch::mode_clock(SpeedMode::Default, &full, 20_000_000), 20_000_000);
    assert_eq!(switch::mode_clock(SpeedMode::HighSpeed, &full, 20_000_000), 50_000_000);
}

#[test]
fn voltage_switch_state_machine_steps() {
    let mut h = MockHost::new(CardSpec::uhs(), caps_uhs());
    let mut vs = VoltageSwitch::new();
    assert_eq!(vs.state, VsState::Idle);
    assert_eq!(vs.step(&mut h), VsState::Cmd11Accepted);
    assert_eq!(vs.step(&mut h), VsState::ClockStopped);
    assert_eq!(vs.step(&mut h), VsState::Voltage1v8);
    assert!(h.volt_1v8);
    assert_eq!(vs.step(&mut h), VsState::Done);
    assert_eq!(vs.step(&mut h), VsState::Done);
    // a card that does not support it refuses CMD11
    let mut h = MockHost::new(CardSpec::sdhc_32gb(), caps_uhs());
    let mut vs = VoltageSwitch::new();
    assert_eq!(vs.run(&mut h), Err(Error::Timeout));
    assert_eq!(vs.state, VsState::Failed(Error::Timeout));
    assert_eq!(vs.step(&mut h), VsState::Failed(Error::Timeout), "failed is terminal");
    // a host that cannot do it (default methods)
    for step in 2..=4 {
        let mut spec = CardSpec::uhs();
        spec.vs_fail_step = step;
        let mut h = MockHost::new(spec, caps_uhs());
        assert!(VoltageSwitch::new().run(&mut h).is_err(), "step {step}");
    }
}

#[test]
fn uhs_card_but_host_cannot_switch_voltage() {
    // a host that advertises UHS modes without a 1.8 V regulator must not ask for S18R
    let caps = HostCaps { signal_1v8: false, ..caps_uhs() };
    let mut h = MockHost::new(CardSpec::uhs(), caps);
    let c = init(&mut h).unwrap();
    assert!(!h.sent(11));
    assert_eq!(c.speed, SpeedMode::HighSpeed);
}

#[test]
fn error_classification_and_retries() {
    assert_eq!(recover::classify(Error::Crc), Class::Retry);
    assert_eq!(recover::classify(Error::Timeout), Class::Retry);
    assert_eq!(recover::classify(Error::Invalid), Class::Fatal);
    assert_eq!(recover::classify(Error::Unsupported), Class::Fatal);
    assert_eq!(recover::classify(Error::NoCard), Class::NoCard);
    let mut n = 0;
    assert_eq!(recover::retry(3, |_| { n += 1; if n < 3 { Err(Error::Crc) } else { Ok(7) } }), Ok(7));
    let mut n = 0;
    assert_eq!(recover::retry(3, |_| { n += 1; Err::<(), _>(Error::Crc) }), Err(Error::Crc));
    assert_eq!(n, 3);
    let mut n = 0;
    assert_eq!(recover::retry(5, |_| { n += 1; Err::<(), _>(Error::Invalid) }), Err(Error::Invalid));
    assert_eq!(n, 1, "fatal errors are not retried");
    let mut n = 0;
    let _ = recover::retry(0, |_| { n += 1; Err::<(), _>(Error::Io) });
    assert_eq!(n, 1);
}

#[test]
fn data_recovery_policy_is_bounded() {
    assert_eq!(recover::data_action(Error::Crc, 1, 4, true), Action::Retry { stop: true, single: false, reset: true });
    assert_eq!(recover::data_action(Error::Timeout, 2, 4, true), Action::Retry { stop: true, single: true, reset: true });
    assert_eq!(recover::data_action(Error::Io, 1, 4, false), Action::Retry { stop: false, single: false, reset: true });
    assert_eq!(recover::data_action(Error::Io, 4, 4, true), Action::Abort);
    assert_eq!(recover::data_action(Error::Invalid, 1, 4, true), Action::Abort);
    assert_eq!(recover::data_action(Error::NoCard, 1, 4, true), Action::Abort);
    // a transfer that always fails stops after `max` failures
    let mut failures = 0;
    loop {
        failures += 1;
        if recover::data_action(Error::Crc, failures, 4, true) == Action::Abort {
            break;
        }
        assert!(failures < 100);
    }
    assert_eq!(failures, 4);
    let mut c = Counters::new();
    c.record(Error::Crc);
    c.record(Error::Timeout);
    c.record(Error::Io);
    c.record(Error::Invalid);
    assert_eq!((c.crc, c.timeouts, c.io), (1, 1, 2));
    assert!(recover::check_status(1 << 19).is_err());
    assert!(recover::check_status(1 << 25).is_ok(), "card is locked is not a command error");
    assert!(recover::check_status(1 << 31).is_err());
    assert_eq!(recover::card_state(4 << 9 | 1 << 8), recover::STATE_TRAN);
}

#[test]
fn bit_helpers() {
    let mut r = [0u32; 4];
    set_resp_bits(&mut r, 127, 120, 0xa5);
    assert_eq!(resp_bits(&r, 127, 120), 0xa5);
    assert_eq!(r[3] >> 16 & 0xff, 0xa5);
    set_resp_bits(&mut r, 8, 8, 1);
    assert_eq!(r[0], 1);
    assert_eq!(resp_bits(&r, 200, 100), 0);
    assert_eq!(resp_bits(&r, 5, 0), 0);
    let d = [0x80u8, 0, 0, 0x01];
    assert_eq!(be_bits(&d, 31, 31), 1);
    assert_eq!(be_bits(&d, 0, 0), 1);
    assert_eq!(be_bits(&d, 31, 0), 0x8000_0001);
    assert_eq!(be_bits(&d, 99, 0), 0);
    assert_eq!(be_bits(&[0u8; 16], 127, 0), 0, "wider than 32 bits");
}

/// Untrusted data: random registers never panic, and accepted ones satisfy the invariants.
#[test]
fn random_registers_never_panic() {
    let mut x = 0x1234_5678_9abc_def0u64;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for _ in 0..200_000 {
        let r = [next() as u32, next() as u32, next() as u32, next() as u32];
        let _ = Cid::parse(&r);
        if let Ok(c) = Csd::parse(&r) {
            assert!(c.sectors > 0 && c.max_clock > 0);
            assert!(c.sectors <= 128 * 1024 * 1024 * 1024 * 2 && c.version >= 1 && c.version <= 3);
        }
        let mut d = [0u8; 64];
        for b in d.iter_mut() {
            *b = next() as u8;
        }
        let _ = SdStatus::parse(&d);
        let _ = SwitchStatus::parse(&d);
        let _ = Scr::parse(&d[..8]);
        let _ = Scr::parse(&d[..(next() % 65) as usize]);
    }
}

/// Random garbage from the card in every response: init must end (Ok or Err) in bounded time.
#[test]
fn init_with_random_csd_terminates() {
    let mut x = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for _ in 0..2000 {
        let mut spec = CardSpec::sdhc_32gb();
        spec.csd_raw = Some([next() as u32, next() as u32, next() as u32, next() as u32]);
        spec.ccs = next() & 1 != 0;
        let mut h = MockHost::new(spec, caps_uhs());
        let _ = init(&mut h);
        assert!(h.cmd_calls < 1000);
    }
}

#[test]
fn init_detected_does_one_pass_without_second_reset() {
    let mut h = MockHost::new(CardSpec::sdhc_32gb(), caps_hs());
    // the caller already did CMD0 + CMD8
    let c = sd_proto::init_detected(&mut h, true).unwrap();
    assert!(!h.sent(0) && !h.sent(8), "no CMD0 / CMD8 again");
    assert_eq!(c.sectors * 512, 32 * GIB);
    assert_eq!(c.speed, SpeedMode::HighSpeed);
    // v1 card: no HCS
    let mut h = MockHost::new(CardSpec::sdsc_1gb(), caps_hs());
    sd_proto::init_detected(&mut h, false).unwrap();
    assert_eq!(h.log.iter().find(|l| l.0 == 41).unwrap().1 >> 30 & 1, 0);
}

#[test]
fn init_is_fast_and_skips_cmd6_when_useless() {
    let mut h = MockHost::new(CardSpec::sdhc_32gb(), caps_basic4());
    let c = init(&mut h).unwrap();
    assert_eq!(c.speed, SpeedMode::Default);
    assert!(h.log.iter().all(|l| l.0 != 6 || l.1 == 2), "no CMD6 switch/check on a host without high speed");
    assert!(h.delay_us_total < 5_000, "fixed delays on the init path: {} us", h.delay_us_total);
}
