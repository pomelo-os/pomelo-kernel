// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
extern crate std;
use crate::ft5x06::*;
use crate::goodix::*;
use crate::mock::*;
use crate::panel::*;
use crate::spec::*;
use crate::tracker::*;
use crate::transform::*;
use crate::*;
use alloc::boxed::Box;
use alloc::vec;

fn fing(id: u8, x: i32, y: i32) -> Finger {
    Finger { id, x, y, size: 10 }
}
fn ev(ty: u16, code: u16, value: i32) -> Ev {
    Ev { ty, code, value }
}
fn abs(code: u16, value: i32) -> Ev {
    ev(EV_ABS, code, value)
}
const SYN: Ev = Ev { ty: EV_SYN, code: SYN_REPORT, value: 0 };

// ---------------------------------------------------------------- Goodix parsing
#[test]
fn goodix_status_and_points() {
    assert_eq!(parse_status(0x82), Status { ready: true, have_key: false, count: 2 });
    assert_eq!(parse_status(0x12), Status { ready: false, have_key: true, count: 2 });
    let mut b = [0u8; 16];
    b[0] = 3;
    b[1..3].copy_from_slice(&1000u16.to_le_bytes());
    b[3..5].copy_from_slice(&600u16.to_le_bytes());
    b[5..7].copy_from_slice(&42u16.to_le_bytes());
    b[8] = 20; // id > 15: discarded
    let p = parse_points(&b, 2).unwrap();
    assert_eq!(p, vec![RawPoint { id: 3, x: 1000, y: 600, size: 42 }]);
    assert!(parse_points(&b[..10], 2).is_err());
    assert!(parse_points(&[0u8; 200], 11).is_err());
}

#[test]
fn goodix_product_id_and_checksum() {
    assert_eq!(parse_product_id(b"911\0").as_deref(), Some("911"));
    assert_eq!(parse_product_id(b"9271").as_deref(), Some("9271"));
    assert_eq!(parse_product_id(&[0xff; 4]), None);
    assert_eq!(parse_product_id(&[0; 4]), None);
    assert_eq!(parse_product_id(b"91"), None);
    let mut cfg = [0u8; CONFIG_LEN];
    for (i, c) in cfg.iter_mut().enumerate().take(184) {
        *c = (i * 7) as u8;
    }
    cfg[184] = config_checksum(&cfg);
    assert!(config_ok(&cfg));
    assert_eq!(cfg[..184].iter().fold(cfg[184], |a, &b| a.wrapping_add(b)), 0, "sum of all bytes incl. checksum is 0");
    cfg[10] ^= 1;
    assert!(!config_ok(&cfg));
}

fn goodix() -> (GoodixSim, Goodix) {
    (GoodixSim::new(0x5d, 800, 480, 5), Goodix::new(0x5d))
}

#[test]
fn goodix_probe() {
    let (mut sim, mut g) = goodix();
    let info = g.probe(&mut sim).unwrap();
    assert_eq!(info.product_id, "911");
    assert_eq!((info.x_max, info.y_max, info.max_touches), (800, 480, 5));
    assert_eq!(info.fw_version, 0x1060);
    assert_eq!(info.cfg_checksum_ok, Some(true));
    assert!(sim.acks >= 1, "stale ready flag cleared");
    // wrong address / bus gone
    let mut g2 = Goodix::new(0x14);
    assert_eq!(g2.probe(&mut sim), Err(TouchError::Bus(i2c_core::I2cError::AddrNack)));
    // a chip that answers with garbage as product id
    let mut ft = FtSim::new(0x5d);
    assert!(matches!(g.probe(&mut ft), Err(TouchError::Protocol(_)) | Err(TouchError::Bus(_))));
}

#[test]
fn goodix_poll_acks_every_frame() {
    let (mut sim, mut g) = goodix();
    g.probe(&mut sim).unwrap();
    let acks0 = sim.acks;
    assert_eq!(g.poll(&mut sim), Ok(Poll::NoData), "after probe's acknowledge nothing is pending");
    sim.inject_line("D 0 100 200").unwrap();
    sim.inject_line("D 2 300 50 77").unwrap();
    let p = g.poll(&mut sim).unwrap();
    assert_eq!(p, Poll::Frame(vec![RawPoint { id: 0, x: 100, y: 200, size: 30 }, RawPoint { id: 2, x: 300, y: 50, size: 77 }]));
    assert_eq!(sim.acks, acks0 + 1);
    assert_eq!(g.poll(&mut sim), Ok(Poll::NoData), "not ready until the controller has a new frame");
    sim.inject_line("U 0").unwrap();
    sim.inject_line("U 2").unwrap();
    assert_eq!(g.poll(&mut sim), Ok(Poll::Frame(vec![])));
    assert_eq!(sim.acks, acks0 + 2);
}

#[test]
fn goodix_failure_modes() {
    let (mut sim, mut g) = goodix();
    g.probe(&mut sim).unwrap();
    sim.inject_line("D 0 1 1").unwrap();
    sim.inject_line("F garbage").unwrap();
    let a = sim.acks;
    assert_eq!(g.poll(&mut sim), Err(TouchError::BadCount(15)));
    assert_eq!(sim.acks, a + 1, "a garbage frame is acknowledged so the controller does not stall");
    sim.inject_line("F stuck").unwrap();
    assert_eq!(g.poll(&mut sim), Ok(Poll::NoData));
    sim.inject_line("F nack").unwrap();
    assert!(matches!(g.poll(&mut sim), Err(TouchError::Bus(_))));
    sim.inject_line("F ok").unwrap();
    sim.inject_line("D 0 1 1").unwrap();
    sim.inject_line("T 2").unwrap();
    assert!(g.poll(&mut sim).is_err());
    assert!(g.poll(&mut sim).is_err());
    assert!(matches!(g.poll(&mut sim), Ok(Poll::Frame(_))));
}

// ---------------------------------------------------------------- FT5x06
#[test]
fn ft_block_parsing() {
    let mut b = [0u8; 33];
    b[2] = 3;
    // down, id 1, (0x123, 0x0456), weight 9
    b[3] = (0 << 6) | 0x01;
    b[4] = 0x23;
    b[5] = (1 << 4) | 0x04;
    b[6] = 0x56;
    b[7] = 9;
    // up record: ignored
    b[9] = (1 << 6) | 0x01;
    b[11] = (2 << 4) | 0x01;
    // contact, id 0xf = invalid: ignored
    b[15] = (2 << 6) | 0x02;
    b[17] = 0xf0;
    assert_eq!(parse_block(&b, 5).unwrap(), vec![RawPoint { id: 1, x: 0x123, y: 0x456, size: 9 }]);
    b[2] = 6;
    assert_eq!(parse_block(&b, 5), Err(TouchError::BadCount(6)));
    assert!(parse_block(&b[..2], 5).is_err());
    b[2] = 5;
    assert!(parse_block(&b[..20], 5).is_err());
    // high nibble of the count is ignored (gesture/reserved bits)
    b[2] = 0xa1;
    assert!(parse_block(&b, 5).is_ok());
}

#[test]
fn rpi_shared_memory() {
    let mut m = [0u8; RPI_SHM_LEN];
    m[2] = RPI_NO_DATA;
    assert_eq!(parse_rpi_shm(&m), Ok(None));
    m[2] = 2;
    m[3] = 0x01; // down, xh=1
    m[4] = 0x02;
    m[5] = (4 << 4) | 0x03;
    m[6] = 0x04;
    m[7] = 50;
    m[9] = 1 << 6; // up
    let p = parse_rpi_shm(&m).unwrap().unwrap();
    assert_eq!(p, vec![RawPoint { id: 4, x: 0x102, y: 0x304, size: 50 }]);
    m[2] = 11;
    assert_eq!(parse_rpi_shm(&m), Err(TouchError::BadCount(11)));
    assert!(parse_rpi_shm(&m[..10]).is_err());
    m[2] = 0;
    assert_eq!(parse_rpi_shm(&m), Ok(Some(vec![])));
}

#[test]
fn ft_controller_with_sim() {
    let mut sim = FtSim::new(0x38);
    let mut c = Ft5x06::new(0x38, 800, 480);
    let info = c.probe(&mut sim).unwrap();
    assert_eq!((info.x_max, info.y_max, info.fw_version), (800, 480, 0x11));
    assert_eq!(c.poll(&mut sim), Ok(Poll::Frame(vec![])));
    sim.inject(parse_cmd("D 0 400 240 20").unwrap());
    assert_eq!(c.poll(&mut sim), Ok(Poll::Frame(vec![RawPoint { id: 0, x: 400, y: 240, size: 20 }])));
    sim.inject(parse_cmd("U 0").unwrap());
    assert_eq!(c.poll(&mut sim), Ok(Poll::Frame(vec![])), "UP record is not a finger");
    sim.inject(parse_cmd("F garbage").unwrap());
    assert_eq!(c.poll(&mut sim), Err(TouchError::BadCount(15)));
    sim.inject(parse_cmd("F nack").unwrap());
    assert!(c.probe(&mut sim).is_err());
    // an absent chip: floating bus reads zeros
    let mut empty = FtSim::new(0x38);
    empty.inject(parse_cmd("F ok").unwrap());
    let mut wrong = Ft5x06::new(0x39, 800, 480);
    assert!(wrong.probe(&mut empty).is_err());
}

// ---------------------------------------------------------------- tracker
fn run(t: &mut Tracker, f: &[Finger]) -> Vec<Ev> {
    let mut o = Vec::new();
    t.update(f, &mut o);
    o
}
use alloc::vec::Vec;

#[test]
fn tap_sequence() {
    let mut t = Tracker::new(5);
    let o = run(&mut t, &[Finger { id: 0, x: 100, y: 200, size: 30 }]);
    assert_eq!(
        o,
        vec![abs(ABS_MT_SLOT, 0), abs(ABS_MT_TRACKING_ID, 0), abs(ABS_MT_POSITION_X, 100), abs(ABS_MT_POSITION_Y, 200), abs(ABS_MT_TOUCH_MAJOR, 30), abs(ABS_MT_PRESSURE, 30), ev(EV_KEY, BTN_TOUCH, 1), abs(ABS_X, 100), abs(ABS_Y, 200), SYN]
    );
    assert!(run(&mut t, &[Finger { id: 0, x: 100, y: 200, size: 30 }]).is_empty(), "no change, no event");
    let o = run(&mut t, &[Finger { id: 0, x: 120, y: 200, size: 30 }]);
    assert_eq!(o, vec![abs(ABS_MT_POSITION_X, 120), abs(ABS_X, 120), SYN]);
    let o = run(&mut t, &[]);
    assert_eq!(o, vec![abs(ABS_MT_TRACKING_ID, -1), ev(EV_KEY, BTN_TOUCH, 0), SYN]);
    assert_eq!(t.active(), 0);
    assert!(run(&mut t, &[]).is_empty());
}

#[test]
fn two_fingers_distinct_tracking_ids() {
    let mut t = Tracker::new(5);
    run(&mut t, &[fing(3, 10, 10)]);
    let o = run(&mut t, &[fing(3, 10, 10), fing(7, 50, 60)]);
    // second finger: slot 1, new tracking id 1, no BTN_TOUCH, legacy untouched
    assert_eq!(o[0], abs(ABS_MT_SLOT, 1));
    assert_eq!(o[1], abs(ABS_MT_TRACKING_ID, 1));
    assert!(!o.iter().any(|e| e.code == BTN_TOUCH || (e.ty == EV_ABS && e.code == ABS_X)));
    // lift the first: slot 0 released, slot 1 now primary: legacy follows it
    let o = run(&mut t, &[fing(7, 50, 60)]);
    assert_eq!(o[..2], [abs(ABS_MT_SLOT, 0), abs(ABS_MT_TRACKING_ID, -1)]);
    assert!(o.contains(&abs(ABS_X, 50)) && o.contains(&abs(ABS_Y, 60)));
    // id reuse: hw id 3 appears again: it gets the free slot 0 and a NEW tracking id
    let o = run(&mut t, &[fing(7, 50, 60), fing(3, 5, 5)]);
    // (slot 0 is already the current slot from the previous lift: no ABS_MT_SLOT needed)
    assert_eq!(o[0], abs(ABS_MT_TRACKING_ID, 2));
    let o = run(&mut t, &[]);
    assert_eq!(o.iter().filter(|e| e.code == ABS_MT_TRACKING_ID && e.value == -1).count(), 2);
    assert_eq!(o.iter().filter(|e| e.code == BTN_TOUCH).count(), 1);
    assert_eq!(*o.last().unwrap(), SYN);
}

#[test]
fn more_fingers_than_slots_ghosts_and_duplicates() {
    let mut t = Tracker::new(2);
    let o = run(&mut t, &[fing(0, 1, 1), fing(1, 2, 2), fing(2, 3, 3)]);
    assert_eq!(t.active(), 2);
    assert_eq!(t.dropped_points, 1);
    assert_eq!(o.iter().filter(|e| e.code == ABS_MT_TRACKING_ID).count(), 2);
    // tracked fingers keep their slots even when a new one comes first in the frame
    let o = run(&mut t, &[fing(5, 9, 9), fing(0, 1, 1), fing(1, 2, 2)]);
    assert!(o.is_empty());
    // duplicate id in one frame: the first wins
    let mut t = Tracker::new(5);
    run(&mut t, &[fing(0, 10, 10), fing(0, 99, 99)]);
    assert_eq!(t.active(), 1);
    assert_eq!(t.dropped_points, 1);
    // ghost: another id at exactly the same spot
    run(&mut t, &[fing(0, 10, 10), fing(1, 10, 10)]);
    assert_eq!(t.active(), 1);
    assert_eq!(t.dropped_points, 2);
}

#[test]
fn tracking_id_wraps_and_release_all() {
    let mut t = Tracker::new(1);
    let mut last = -2;
    for i in 0..70000u32 {
        let mut o = Vec::new();
        t.update(&[fing(0, 1 + (i % 3) as i32, 1)], &mut o);
        if let Some(e) = o.iter().find(|e| e.code == ABS_MT_TRACKING_ID) {
            last = e.value;
            assert!((0..=MAX_TRACKING_ID).contains(&e.value));
        }
        let mut o = Vec::new();
        t.release_all(&mut o);
    }
    assert!(last >= 0);
    let mut t = Tracker::new(3);
    run(&mut t, &[fing(0, 1, 1), fing(1, 5, 5)]);
    let mut o = Vec::new();
    t.release_all(&mut o);
    assert_eq!(t.active(), 0);
    assert_eq!(o.iter().filter(|e| e.value == -1).count(), 2);
}

// ---------------------------------------------------------------- transform
#[test]
fn transform_options() {
    let mut x = Transform::new(799, 479);
    assert_eq!(x.apply(100, 200), (100, 200));
    assert_eq!(x.out_max(), (799, 479));
    x.invert_x = true;
    assert_eq!(x.apply(100, 200), (699, 200));
    x.invert_y = true;
    assert_eq!(x.apply(100, 200), (699, 279));
    let mut s = Transform::new(799, 479);
    s.swap_xy = true;
    assert_eq!(s.out_max(), (479, 799));
    assert_eq!(s.apply(100, 200), (200, 100));
    let mut sc = Transform::new(4095, 4095);
    sc.out_w = 800;
    sc.out_h = 480;
    assert_eq!(sc.apply(0, 0), (0, 0));
    assert_eq!(sc.apply(4095, 4095), (799, 479));
    assert_eq!(sc.apply(2048, 2048), (400, 240));
    assert_eq!(sc.apply(60000, 60000), (799, 479), "raw values beyond the range are clamped");
    // swap + invert order: invert acts on the swapped axes
    let mut c = Transform::new(799, 479);
    c.swap_xy = true;
    c.invert_x = true;
    assert_eq!(c.apply(100, 200), (479 - 200, 100));
}

#[test]
fn affine_calibration() {
    // raw 3 points -> a screen with x scaled by 2, y shifted by 10
    let a = Affine::from_3points([(0, 0), (100, 0), (0, 100)], [(0, 10), (200, 10), (0, 110)]).unwrap();
    assert_eq!(a.apply(50, 50), (100, 60));
    assert_eq!(a.apply(100, 100), (200, 110));
    // rotation by 90 degrees
    let r = Affine::from_3points([(0, 0), (10, 0), (0, 10)], [(0, 0), (0, 10), (-10, 0)]).unwrap();
    assert_eq!(r.apply(10, 0), (0, 10));
    // collinear points
    assert!(Affine::from_3points([(0, 0), (1, 1), (2, 2)], [(0, 0), (1, 1), (2, 2)]).is_none());
    assert_eq!(Affine::parse("1:0:0:0:1:0:1"), Some(Affine::IDENTITY));
    assert_eq!(Affine::parse("1:0:0:0:1:0:0"), None);
    assert_eq!(Affine::parse("1:0:0"), None);
    // negative determinant and rounding
    let n = Affine::from_3points([(0, 0), (0, 100), (100, 0)], [(0, 0), (0, 100), (100, 0)]).unwrap();
    assert_eq!(n.apply(33, 77), (33, 77));
    // within Transform: calibrated output is clamped to the output range
    let mut t = Transform::new(799, 479);
    t.cal = Some(Affine { a: 2, b: 0, c: 0, d: 0, e: 1, f: 0, div: 1 });
    assert_eq!(t.apply(700, 10), (799, 10));
}

// ---------------------------------------------------------------- spec
#[test]
fn cmdline_parsing() {
    assert!(parse_cmdline("console=ttyAMA0 quiet").is_none());
    let s = parse_cmdline("a touch=goodix,i2c1,0x5d,irq=gpio27 b").unwrap().unwrap();
    assert_eq!((s.kind, s.bus, s.addr, s.irq_gpio, s.mock), (Kind::Goodix, 1, 0x5d, Some(27), false));
    let s = parse_cmdline("touch=ft5x06,i2c1").unwrap().unwrap();
    assert_eq!((s.kind, s.addr), (Kind::Ft5x06, 0x38));
    let s = parse_cmdline("touch=ft5x06,i2c1,0x39,swap,invx,size=480x800 touch.invy=1").unwrap().unwrap();
    assert!(s.swap && s.invx && s.invy);
    assert_eq!((s.addr, s.size), (0x39, Some((480, 800))));
    let t = s.transform(799, 479);
    assert_eq!(t.out_max(), (479, 799));
    let s = parse_cmdline("touch.mock=goodix touch.swap=1 touch.size=100x200").unwrap().unwrap();
    assert!(s.mock && s.swap && s.addr == 0x5d);
    assert!(parse_cmdline("touch=foo,i2c1").unwrap().is_err());
    assert!(parse_cmdline("touch=goodix,i2c99").unwrap().is_err());
    assert!(parse_cmdline("touch=goodix,0xfffff").unwrap().is_err());
    assert!(parse_cmdline("touch=goodix,size=0x5").unwrap().is_err());
    assert!(parse_cmdline("touch=goodix,bogus=1").unwrap().is_err());
    assert!(parse_cmdline("touch.mock=zzz").unwrap().is_err());
    let s = parse_cmdline("touch=goodix,i2c0,cal=1:0:0:0:1:0:1").unwrap().unwrap();
    assert_eq!(s.cal, Some(Affine::IDENTITY));
}

// ---------------------------------------------------------------- panel end to end
fn panel(sim: &mut Sim) -> Panel {
    let mut g = Goodix::new(0x5d);
    let info = g.probe(sim).unwrap();
    let xf = Transform::new(info.x_max as u32, info.y_max as u32);
    Panel::new(Box::new(g), info, xf, 5)
}

#[test]
fn panel_trace_and_failures() {
    let mut sim = Sim::Goodix(GoodixSim::new(0x5d, 799, 479, 5));
    let mut p = panel(&mut sim);
    let mut out = Vec::new();
    assert_eq!(p.poll_once(&mut sim, &mut out), Activity::Idle);
    sim.inject_line("D 0 100 200").unwrap();
    assert_eq!(p.poll_once(&mut sim, &mut out), Activity::Active);
    assert!(out.contains(&abs(ABS_MT_POSITION_X, 100)));
    sim.inject_line("D 1 300 100").unwrap();
    sim.inject_line("M 0 110 200").unwrap();
    out.clear();
    p.poll_once(&mut sim, &mut out);
    assert_eq!(p.tracker.active(), 2);
    // controller dies while two fingers are down: after LIFT_AFTER_ERRORS polls everything is released
    sim.inject_line("F nack").unwrap();
    out.clear();
    for _ in 0..LIFT_AFTER_ERRORS {
        p.poll_once(&mut sim, &mut out);
    }
    assert_eq!(p.tracker.active(), 0);
    assert_eq!(out.iter().filter(|e| e.value == -1).count(), 2);
    assert_eq!(p.stats.bus_errors, LIFT_AFTER_ERRORS as u64);
    assert!(p.stats.last_error.as_deref().unwrap().contains("AddrNack"));
    // garbage frame is dropped, then recovery
    sim.inject_line("F garbage").unwrap();
    p.poll_once(&mut sim, &mut out);
    assert_eq!(p.stats.bad_frames, 1);
    sim.inject_line("F ok").unwrap();
    sim.inject_line("C").unwrap();
    sim.inject_line("D 0 5 5").unwrap();
    out.clear();
    p.poll_once(&mut sim, &mut out);
    assert_eq!(p.tracker.active(), 1);
    assert_eq!(p.stats.consecutive_errors, 0);
}

#[test]
fn inject_parser() {
    assert_eq!(parse_cmd("D 0 100 200"), Ok(Cmd::Down(0, 100, 200, 30)));
    assert_eq!(parse_cmd("M 3 1 2 9"), Ok(Cmd::Move(3, 1, 2, 9)));
    assert_eq!(parse_cmd("U 2"), Ok(Cmd::Up(2)));
    assert_eq!(parse_cmd("C"), Ok(Cmd::Clear));
    assert_eq!(parse_cmd("F nack"), Ok(Cmd::Fail(Fail::Nack)));
    assert!(parse_cmd("D 10 1 1").is_err());
    assert!(parse_cmd("D 0 70000 1").is_err());
    assert!(parse_cmd("D 0 x 1").is_err());
    assert!(parse_cmd("Z").is_err());
    assert!(parse_cmd("").is_err());
    assert!(parse_cmd("F what").is_err());
}

// RV32 audit: calibration arithmetic must not panic (overflow checks are on in the kernel) for extreme coefficients.
#[test]
fn affine_extreme_coefficients_do_not_overflow() {
    let a = Affine { a: i64::MAX, b: i64::MIN, c: i64::MAX, d: i64::MIN, e: i64::MAX, f: i64::MIN, div: -1 };
    let _ = a.apply(i64::MAX, i64::MIN);
    let _ = Affine { div: i64::MIN, ..a }.apply(i64::MIN, i64::MIN);
    let big = 1i64 << 40;
    assert!(Affine::from_3points([(0, 0), (big, 0), (0, big)], [(0, 0), (big, 0), (0, big)]).is_none()); // det = 2^80 does not fit i64: refused, not a panic
    // ordinary calibration still exact
    let id = Affine::from_3points([(0, 0), (100, 0), (0, 100)], [(0, 0), (100, 0), (0, 100)]).unwrap();
    assert_eq!(id.apply(30, 40), (30, 40));
}
