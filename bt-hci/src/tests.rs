// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Host tests: framing, builders, parsers, and the init state machine against a mock controller.

use crate::event::*;
use crate::h4::*;
use crate::init::*;
use crate::{BdAddr, Error, cmd, hcd};
use alloc::vec::Vec;
use std::vec;

fn cc(opcode: u16, status: u8, ret: &[u8]) -> Vec<u8> {
    let mut v = vec![4, COMMAND_COMPLETE, (4 + ret.len()) as u8, 1];
    v.extend_from_slice(&opcode.to_le_bytes());
    v.push(status);
    v.extend_from_slice(ret);
    v
}

fn reassemble(dir: Direction, chunks: &[&[u8]]) -> (Vec<Packet>, u64) {
    let mut r = Reassembler::new(dir);
    let mut out = Vec::new();
    for c in chunks {
        r.push(c, &mut out);
    }
    (out, r.dropped)
}

// ---- framing ----

#[test]
fn reassemble_split_anywhere() {
    let mut wire = cc(cmd::RESET, 0, &[]);
    wire.extend(cc(cmd::READ_BD_ADDR, 0, &[1, 2, 3, 4, 5, 6]));
    wire.extend(encode_acl(0x0042, 2, 0, &[9, 8, 7]).unwrap());
    for step in 1..wire.len() {
        let chunks: Vec<&[u8]> = wire.chunks(step).collect();
        let (p, dropped) = reassemble(Direction::FromController, &chunks);
        assert_eq!(p.len(), 3, "chunk size {step}");
        assert_eq!(dropped, 0);
        assert_eq!(p[2].kind, PacketType::Acl);
        assert_eq!(parse_acl(&p[2].bytes).unwrap(), (0x42, 2, 0, &[9u8, 8, 7][..]));
        assert_eq!(p[0].to_h4(), cc(cmd::RESET, 0, &[]));
    }
}

#[test]
fn resync_on_garbage() {
    let good = cc(cmd::RESET, 0, &[]);
    let mut wire = vec![0x00, 0xff, 0x77, 0x01, 0x42]; // 0x01 is not legal from the controller
    wire.extend(&good);
    wire.extend([0x04, 0x00]); // event code 0: impossible
    wire.extend(&good);
    wire.extend([0x04, 0x0f, 0x01]); // Command Status with a bad length
    wire.extend(&good);
    wire.extend([0x02, 0x01, 0x00, 0xff, 0xff]); // oversized ACL
    wire.extend(&good);
    let (p, dropped) = reassemble(Direction::FromController, &[&wire]);
    assert_eq!(p.iter().filter(|x| x.to_h4() == good).count(), 4);
    assert!(dropped > 0);
    assert_eq!(p.len(), 4);
}

#[test]
fn host_direction_takes_commands_not_events() {
    let c = cmd::reset();
    let (p, _) = reassemble(Direction::FromHost, &[&c]);
    assert_eq!(p.len(), 1);
    assert_eq!(p[0].kind, PacketType::Command);
    let (p, d) = reassemble(Direction::FromController, &[&c]);
    assert!(p.is_empty());
    assert!(d >= 1);
}

#[test]
fn random_bytes_never_panic_and_never_wedge() {
    let mut x = 0x1234_5678u32;
    let mut next = || {
        x = x.wrapping_mul(1664525).wrapping_add(1013904223);
        (x >> 24) as u8
    };
    for dir in [Direction::FromController, Direction::FromHost] {
        let mut r = Reassembler::new(dir);
        let mut out = Vec::new();
        for _ in 0..200 {
            let n = 1 + (next() as usize % 50);
            let chunk: Vec<u8> = (0..n).map(|_| next()).collect();
            r.push(&chunk, &mut out);
            assert!(r.pending() < 70_000);
        }
        // a valid packet still gets through after enough bytes to flush any pending garbage header
        let flush = vec![0u8; 8192];
        r.push(&flush, &mut out);
        out.clear();
        let good = if dir == Direction::FromController { cc(cmd::RESET, 0, &[]) } else { cmd::reset() };
        r.push(&good, &mut out);
        assert_eq!(out.len(), 1, "stream wedged");
    }
}

#[test]
fn acl_encode_decode_and_limits() {
    assert!(encode_acl(0x1000, 0, 0, &[]).is_err());
    assert!(encode_acl(1, 4, 0, &[]).is_err());
    let p = encode_acl(0x0fff, 3, 1, &[1, 2]).unwrap();
    assert_eq!(parse_acl(&p[1..]).unwrap(), (0x0fff, 3, 1, &[1u8, 2][..]));
    assert_eq!(parse_acl(&p[1..p.len() - 1]), Err(Error::Truncated));
    assert_eq!(parse_acl(&[1, 2, 3]), Err(Error::Truncated));
}

// ---- builders ----

#[test]
fn builders_encode() {
    assert_eq!(cmd::reset(), [1, 0x03, 0x0c, 0]);
    assert_eq!(cmd::read_local_version(), [1, 0x01, 0x10, 0]);
    assert_eq!(cmd::read_bd_addr(), [1, 0x09, 0x10, 0]);
    assert_eq!(cmd::read_local_features(), [1, 0x03, 0x10, 0]);
    assert_eq!(cmd::set_event_mask(0x0102030405060708), [1, 0x01, 0x0c, 8, 8, 7, 6, 5, 4, 3, 2, 1]);
    assert_eq!(cmd::le_set_scan_enable(true, false), [1, 0x0c, 0x20, 2, 1, 0]);
    assert_eq!(cmd::le_set_adv_enable(true), [1, 0x0a, 0x20, 1, 1]);
    let s = cmd::le_set_scan_params(1, 0x10, 0x10, 0, 0).unwrap();
    assert_eq!(s, [1, 0x0b, 0x20, 7, 1, 0x10, 0, 0x10, 0, 0, 0]);
    assert!(cmd::le_set_scan_params(2, 0x10, 0x10, 0, 0).is_err());
    assert!(cmd::le_set_scan_params(1, 0x10, 0x20, 0, 0).is_err());
    assert!(cmd::le_set_scan_params(1, 2, 2, 0, 0).is_err());
    let a = cmd::le_set_adv_data(&[2, 1, 6]).unwrap();
    assert_eq!(a.len(), 4 + 32);
    assert_eq!(&a[..8], &[1, 0x08, 0x20, 32, 3, 2, 1, 6]);
    assert_eq!(cmd::le_set_adv_data(&[0; 32]), Err(Error::TooLong));
    let p = cmd::le_set_adv_params(0x40, 0x80, 0, 0, 7).unwrap();
    assert_eq!(&p[..4], &[1, 0x06, 0x20, 15]);
    assert!(cmd::le_set_adv_params(0x80, 0x40, 0, 0, 7).is_err());
    assert!(cmd::le_set_adv_params(0x40, 0x80, 0, 0, 0).is_err());
    let c = cmd::le_create_connection(0x60, 0x30, 0, BdAddr([1, 2, 3, 4, 5, 6]), 0x18, 0x28, 0, 0x100).unwrap();
    assert_eq!(&c[..4], &[1, 0x0d, 0x20, 25]);
    assert_eq!(&c[10..16], &[1, 2, 3, 4, 5, 6]);
    assert!(cmd::le_create_connection(0x60, 0x30, 2, BdAddr::default(), 0x18, 0x28, 0, 0x100).is_err());
    assert_eq!(cmd::disconnect(0x0041, 0x13).unwrap(), [1, 0x06, 0x04, 3, 0x41, 0, 0x13]);
    assert!(cmd::disconnect(0x1000, 0x13).is_err());
    assert_eq!(cmd::inquiry(0x9e8b33, 8, 0).unwrap(), [1, 0x01, 0x04, 5, 0x33, 0x8b, 0x9e, 8, 0]);
    assert!(cmd::inquiry(0x123456, 8, 0).is_err());
    assert!(cmd::inquiry(0x9e8b33, 0, 0).is_err());
}

#[test]
fn vendor_builders_encode() {
    assert_eq!(cmd::bcm_update_uart_baud(3_000_000).unwrap(), [1, 0x18, 0xfc, 6, 0, 0, 0xc0, 0xc6, 0x2d, 0]);
    assert!(cmd::bcm_update_uart_baud(0).is_err());
    assert_eq!(cmd::bcm_write_bd_addr(BdAddr([1, 2, 3, 4, 5, 6])), [1, 0x01, 0xfc, 6, 1, 2, 3, 4, 5, 6]);
    assert_eq!(cmd::bcm_download_minidriver(), [1, 0x2e, 0xfc, 0]);
    assert_eq!(cmd::bcm_write_ram(0x0021_0000, &[0xaa, 0xbb]).unwrap(), [1, 0x4c, 0xfc, 6, 0, 0, 0x21, 0, 0xaa, 0xbb]);
    assert_eq!(cmd::bcm_write_ram(0, &[0; 252]), Err(Error::TooLong));
    assert!(cmd::bcm_write_ram(0, &[0; 251]).is_ok());
    assert_eq!(cmd::bcm_launch_ram(0xffff_ffff), [1, 0x4e, 0xfc, 4, 255, 255, 255, 255]);
    assert_eq!(cmd::command(1, &[0; 256]), Err(Error::TooLong));
}

// ---- events ----

#[test]
fn parse_events() {
    let e = Event::parse(&cc(cmd::READ_BD_ADDR, 0, &[6, 5, 4, 3, 2, 1])[1..]).unwrap();
    let (st, ret) = e.complete_for(cmd::READ_BD_ADDR).unwrap();
    assert_eq!(st, 0);
    assert_eq!(parse_bd_addr(ret).unwrap().display(), "01:02:03:04:05:06");
    assert!(e.complete_for(cmd::RESET).is_none());

    assert_eq!(
        Event::parse(&[COMMAND_STATUS, 4, 0x0c, 1, 0x0d, 0x20]).unwrap(),
        Event::CommandStatus { status: 0x0c, num_cmds: 1, opcode: 0x200d }
    );
    assert_eq!(
        Event::parse(&[DISCONNECTION_COMPLETE, 4, 0, 0x41, 0xf0, 0x13]).unwrap(),
        Event::DisconnectionComplete { status: 0, handle: 0x41, reason: 0x13 }
    );
    assert_eq!(
        Event::parse(&[NUM_COMPLETED_PACKETS, 9, 2, 1, 0, 2, 0, 5, 0, 6, 0]).unwrap(),
        Event::NumCompletedPackets(vec![(1, 5), (2, 6)])
    );
    // the count says 2 handles, the block holds 1
    assert_eq!(Event::parse(&[NUM_COMPLETED_PACKETS, 5, 2, 1, 0, 5, 0]), Err(Error::Truncated));
    assert_eq!(Event::parse(&[0x10, 1, 7]).unwrap(), Event::Other { code: 0x10, params: vec![7] });
}

#[test]
fn parse_le_events() {
    let mut p = vec![LE_META, 0, LE_ADVERTISING_REPORT, 1, 0, 1, 1, 2, 3, 4, 5, 6, 3, 2, 1, 6, 0xc4];
    p[1] = (p.len() - 2) as u8;
    let Event::Le(LeEvent::AdvertisingReports(r)) = Event::parse(&p).unwrap() else { panic!() };
    assert_eq!(r.len(), 1);
    assert_eq!(r[0].addr, BdAddr([1, 2, 3, 4, 5, 6]));
    assert_eq!((r[0].event_type, r[0].addr_type, r[0].rssi), (0, 1, -60));
    assert_eq!(r[0].data, [2, 1, 6]);
    // data length beyond the event, beyond 31, zero reports
    let mut bad = p.clone();
    bad[10 + 2] = 30;
    assert_eq!(Event::parse(&bad), Err(Error::Truncated));
    bad[12] = 32;
    assert_eq!(Event::parse(&bad), Err(Error::Invalid("adv data length")));
    let z = [LE_META, 2, LE_ADVERTISING_REPORT, 0];
    assert!(Event::parse(&z).is_err());
    let mut cx = vec![LE_META, 19, LE_CONNECTION_COMPLETE, 0, 0x40, 0x00, 0, 0, 9, 8, 7, 6, 5, 4, 0x18, 0, 0, 0, 0x2a, 0, 1];
    cx[1] = (cx.len() - 2) as u8;
    let Event::Le(LeEvent::ConnectionComplete(c)) = Event::parse(&cx).unwrap() else { panic!() };
    assert_eq!((c.status, c.handle, c.role, c.interval, c.latency, c.supervision_timeout), (0, 0x40, 0, 0x18, 0, 0x2a));
    assert_eq!(c.peer, BdAddr([9, 8, 7, 6, 5, 4]));
    assert_eq!(Event::parse(&[LE_META, 1, 0x7f]).unwrap(), Event::Le(LeEvent::Other { subevent: 0x7f, params: vec![] }));
    assert!(Event::parse(&[LE_META, 0]).is_err());
    assert_eq!(Event::parse(&[1]), Err(Error::Truncated));
    assert_eq!(Event::parse(&[COMMAND_COMPLETE, 9, 1, 2]), Err(Error::Truncated));
}

#[test]
fn every_truncation_of_events_is_an_error_not_a_panic() {
    let evs: Vec<Vec<u8>> = vec![
        vec![LE_META, 17, LE_ADVERTISING_REPORT, 1, 0, 1, 1, 2, 3, 4, 5, 6, 3, 2, 1, 6, 0xc4],
        vec![NUM_COMPLETED_PACKETS, 5, 1, 1, 0, 5, 0],
        vec![COMMAND_COMPLETE, 4, 1, 3, 12, 0],
    ];
    for e in evs {
        for n in 0..e.len() {
            let _ = Event::parse(&e[..n]);
        }
    }
}

#[test]
fn local_version_parse() {
    let v = LocalVersion::parse(&[9, 0x34, 0x12, 9, 15, 0, 0x01, 0x22]).unwrap();
    assert_eq!((v.hci_version, v.hci_revision, v.manufacturer, v.lmp_subversion), (9, 0x1234, 15, 0x2201));
    assert!(v.is_broadcom());
    assert_eq!(LocalVersion::parse(&[1, 2, 3]), Err(Error::Truncated));
}

// ---- hcd ----

fn fw_file(n: usize) -> Vec<u8> {
    let mut f = Vec::new();
    for i in 0..n {
        let data: Vec<u8> = [&(0x0021_0000u32 + i as u32 * 8).to_le_bytes()[..], &[i as u8; 8]].concat();
        f.extend_from_slice(&cmd::BCM_WRITE_RAM.to_le_bytes());
        f.push(data.len() as u8);
        f.extend(data);
    }
    f.extend_from_slice(&cmd::BCM_LAUNCH_RAM.to_le_bytes());
    f.push(4);
    f.extend(0x0021_0000u32.to_le_bytes());
    f
}

#[test]
fn hcd_parse_and_validate() {
    let f = fw_file(3);
    assert_eq!(hcd::validate(&f), Ok(4));
    let recs: Vec<_> = hcd::records(&f).map(|r| r.unwrap()).collect();
    assert_eq!(recs[0].opcode, cmd::BCM_WRITE_RAM);
    assert_eq!(recs[3].opcode, cmd::BCM_LAUNCH_RAM);
    assert_eq!(recs[0].to_command().unwrap()[..4], [1, 0x4c, 0xfc, 12]);
    for n in 1..f.len() {
        // every cut is either a record boundary (then "no Launch_RAM") or truncated: never ok, never a panic
        assert!(hcd::validate(&f[..n]).is_err());
    }
    assert!(hcd::validate(&[]).is_err());
    let mut bad = fw_file(1);
    bad[1] = 0x0c; // opcode 0x0c4c: not vendor
    assert_eq!(hcd::validate(&bad), Err(Error::Invalid("non-vendor record")));
    let mut it = hcd::records(&f[..5]);
    assert!(it.next().unwrap().is_err());
    assert!(it.next().is_none());
}

// ---- the mock controller ----

struct Mock {
    rx: Reassembler,
    manufacturer: u16,
    addr: BdAddr,
    log: Vec<u16>,
    ram: Vec<(u32, Vec<u8>)>,
    launched: Option<u32>,
    in_download: bool,
    baud: Option<u32>,
    bd_addr_written: Option<BdAddr>,
    event_mask: Option<u64>,
    fail: Option<(u16, u8)>,
    /// Ignore this many commands (no answer at all).
    mute: u32,
    resets: u32,
}

impl Mock {
    fn new(manufacturer: u16) -> Mock {
        Mock {
            rx: Reassembler::new(Direction::FromHost),
            manufacturer,
            addr: BdAddr([0x11, 0x22, 0x33, 0x44, 0x55, 0x66]),
            log: vec![],
            ram: vec![],
            launched: None,
            in_download: false,
            baud: None,
            bd_addr_written: None,
            event_mask: None,
            fail: None,
            mute: 0,
            resets: 0,
        }
    }

    /// Bytes from the host; returns what the controller sends back.
    fn feed(&mut self, bytes: &[u8]) -> Vec<u8> {
        let mut pk = Vec::new();
        self.rx.push(bytes, &mut pk);
        let mut out = Vec::new();
        for p in pk {
            if p.kind != PacketType::Command {
                continue;
            }
            let op = u16::from_le_bytes([p.bytes[0], p.bytes[1]]);
            let params = &p.bytes[3..];
            self.log.push(op);
            if self.mute > 0 {
                self.mute -= 1;
                continue;
            }
            if let Some((fop, st)) = self.fail
                && fop == op
            {
                out.extend(cc(op, st, &[]));
                continue;
            }
            let ret: Vec<u8> = match op {
                cmd::RESET => {
                    self.resets += 1;
                    self.in_download = false;
                    vec![]
                }
                cmd::READ_LOCAL_VERSION => vec![9, 0x34, 0x12, 9, self.manufacturer as u8, (self.manufacturer >> 8) as u8, 0x01, 0x22],
                cmd::READ_BD_ADDR => self.addr.0.to_vec(),
                cmd::READ_LOCAL_FEATURES => vec![0xff, 0xfe, 0x0f, 0xfe, 0xd8, 0x3f, 0x5b, 0x87],
                cmd::SET_EVENT_MASK => {
                    self.event_mask = Some(u64::from_le_bytes(params.try_into().unwrap()));
                    vec![]
                }
                cmd::BCM_DOWNLOAD_MINIDRIVER => {
                    self.in_download = true;
                    vec![]
                }
                cmd::BCM_WRITE_RAM => {
                    if !self.in_download {
                        out.extend(cc(op, 0x01, &[]));
                        continue;
                    }
                    self.ram.push((u32::from_le_bytes(params[..4].try_into().unwrap()), params[4..].to_vec()));
                    vec![]
                }
                cmd::BCM_LAUNCH_RAM => {
                    self.launched = Some(u32::from_le_bytes(params.try_into().unwrap()));
                    self.in_download = false;
                    vec![]
                }
                cmd::BCM_WRITE_BD_ADDR => {
                    self.bd_addr_written = Some(BdAddr(params.try_into().unwrap()));
                    self.addr = self.bd_addr_written.unwrap();
                    vec![]
                }
                cmd::BCM_UPDATE_UART_BAUD => {
                    self.baud = Some(u32::from_le_bytes(params[2..6].try_into().unwrap()));
                    vec![]
                }
                _ => vec![],
            };
            out.extend(cc(op, 0, &ret));
        }
        out
    }
}

struct Run {
    delays: Vec<u32>,
    bauds: Vec<u32>,
    end: Step,
}

/// Drive the state machine; the wire is chopped in `chunk` byte pieces both ways.
fn drive(init: &mut Init, m: &mut Mock, chunk: usize) -> Run {
    let mut run = Run { delays: vec![], bauds: vec![], end: Step::Wait };
    let mut rx = Reassembler::new(Direction::FromController);
    let mut step = init.start();
    for _ in 0..10_000 {
        match step {
            Step::Send(pkt) => {
                let mut back = Vec::new();
                for c in pkt.chunks(chunk) {
                    back.extend(m.feed(c));
                }
                let mut evs = Vec::new();
                for c in back.chunks(chunk) {
                    rx.push(c, &mut evs);
                }
                step = if evs.is_empty() {
                    init.on_timeout()
                } else {
                    let mut s = Step::Wait;
                    for p in evs {
                        let e = Event::parse(&p.bytes).unwrap();
                        s = init.on_event(&e);
                        if s != Step::Wait {
                            break;
                        }
                    }
                    if s == Step::Wait { init.on_timeout() } else { s }
                };
            }
            Step::Delay(ms) => {
                run.delays.push(ms);
                step = init.resume();
            }
            Step::SetBaud(b) => {
                run.bauds.push(b);
                step = init.resume();
            }
            Step::Wait => {
                step = init.on_timeout();
            }
            s @ (Step::Done | Step::Failed(_)) => {
                run.end = s;
                return run;
            }
        }
    }
    panic!("state machine does not terminate");
}

#[test]
fn init_plain_controller_no_firmware() {
    for chunk in [1, 3, 64] {
        let mut m = Mock::new(15);
        let mut i = Init::new(Config::default());
        let r = drive(&mut i, &mut m, chunk);
        assert_eq!(r.end, Step::Done);
        assert_eq!(i.state(), State::Ready);
        assert_eq!(m.log, [cmd::RESET, cmd::READ_LOCAL_VERSION, cmd::READ_BD_ADDR, cmd::READ_LOCAL_FEATURES, cmd::SET_EVENT_MASK, cmd::LE_SET_EVENT_MASK]);
        assert_eq!(i.info().bd_addr.unwrap().display(), "66:55:44:33:22:11");
        assert_eq!(i.info().version.unwrap().manufacturer, 15);
        assert_eq!(i.info().features.unwrap()[0], 0xff);
        assert_eq!(m.event_mask, Some(cmd::DEFAULT_EVENT_MASK));
        assert_eq!(i.firmware(), Fw::NotUsed);
        assert!(r.delays.is_empty() && r.bauds.is_empty());
    }
}

#[test]
fn init_broadcom_patchram_addr_baud() {
    let fw = fw_file(5);
    let mut m = Mock::new(15);
    let cfg = Config { firmware: Some(fw), bd_addr: Some(BdAddr([1, 2, 3, 4, 5, 6])), baud: Some(3_000_000), ..Config::default() };
    let mut i = Init::new(cfg);
    let r = drive(&mut i, &mut m, 7);
    assert_eq!(r.end, Step::Done);
    assert_eq!(i.firmware(), Fw::Loaded);
    assert_eq!(m.ram.len(), 5);
    assert_eq!(m.ram[2], (0x0021_0010, vec![2; 8]));
    assert_eq!(m.launched, Some(0x0021_0000));
    assert_eq!(m.resets, 2);
    assert_eq!(m.baud, Some(3_000_000));
    assert_eq!(r.bauds, [3_000_000]);
    assert_eq!(r.delays, [250]);
    assert_eq!(i.info().bd_addr, Some(BdAddr([1, 2, 3, 4, 5, 6])));
    let order: Vec<u16> = m.log.iter().copied().filter(|o| *o >> 10 == 0x3f).collect();
    assert_eq!(order[0], cmd::BCM_DOWNLOAD_MINIDRIVER);
    assert_eq!(order[6], cmd::BCM_LAUNCH_RAM);
    assert_eq!(order[7], cmd::BCM_WRITE_BD_ADDR);
    assert_eq!(order[8], cmd::BCM_UPDATE_UART_BAUD);
}

#[test]
fn init_non_broadcom_skips_vendor_steps() {
    let mut m = Mock::new(2); // Intel
    let cfg = Config { firmware: Some(fw_file(2)), bd_addr: Some(BdAddr([1; 6])), baud: Some(921600), ..Config::default() };
    let mut i = Init::new(cfg);
    assert_eq!(drive(&mut i, &mut m, 5).end, Step::Done);
    assert!(m.log.iter().all(|o| *o >> 10 != 0x3f));
}

#[test]
fn init_invalid_firmware_is_skipped() {
    let mut f = fw_file(2);
    f.truncate(f.len() - 2);
    let mut m = Mock::new(15);
    let mut i = Init::new(Config { firmware: Some(f), ..Config::default() });
    assert_eq!(i.firmware(), Fw::Invalid);
    assert_eq!(drive(&mut i, &mut m, 9).end, Step::Done);
    assert!(m.ram.is_empty());
}

#[test]
fn init_command_failure() {
    let mut m = Mock::new(15);
    m.fail = Some((cmd::READ_LOCAL_VERSION, 0x01));
    let mut i = Init::new(Config::default());
    let r = drive(&mut i, &mut m, 4);
    assert_eq!(r.end, Step::Failed(InitError::CommandFailed { opcode: cmd::READ_LOCAL_VERSION, status: 1 }));
    assert_eq!(i.state(), State::Failed);
    assert!(i.error().is_some());
}

#[test]
fn init_retries_then_times_out() {
    let mut m = Mock::new(15);
    m.mute = 2; // the first Reset and one retry are lost
    let mut i = Init::new(Config::default());
    assert_eq!(drive(&mut i, &mut m, 4).end, Step::Done);
    assert_eq!(m.log.iter().filter(|o| **o == cmd::RESET).count(), 3);

    let mut m = Mock::new(15);
    m.mute = 100;
    let mut i = Init::new(Config::default());
    assert_eq!(drive(&mut i, &mut m, 4).end, Step::Failed(InitError::Timeout(cmd::RESET)));
    assert_eq!(m.log.len(), 3);
}

#[test]
fn init_ignores_unrelated_events() {
    let mut i = Init::new(Config::default());
    let Step::Send(_) = i.start() else { panic!() };
    // an advertising report, a Command Complete for another opcode, a Command Status OK for ours
    assert_eq!(i.on_event(&Event::parse(&[LE_META, 1, 0x7f]).unwrap()), Step::Wait);
    assert_eq!(i.on_event(&Event::parse(&cc(cmd::READ_BD_ADDR, 0, &[0; 6])[1..]).unwrap()), Step::Wait);
    assert_eq!(i.on_event(&Event::CommandStatus { status: 0, num_cmds: 1, opcode: cmd::RESET }), Step::Wait);
    assert_eq!(i.state(), State::Reset);
    // a short Read_Local_Version reply is a failure, not a panic
    let Step::Send(_) = i.on_event(&Event::parse(&cc(cmd::RESET, 0, &[])[1..]).unwrap()) else { panic!() };
    assert_eq!(
        i.on_event(&Event::parse(&cc(cmd::READ_LOCAL_VERSION, 0, &[1, 2])[1..]).unwrap()),
        Step::Failed(InitError::BadReply(cmd::READ_LOCAL_VERSION))
    );
}

#[test]
fn garbage_between_command_and_answer_does_not_stop_init() {
    // the answers arrive behind garbage bytes; the reassembler resyncs and the machine proceeds
    let mut m = Mock::new(15);
    let mut i = Init::new(Config::default());
    let mut rx = Reassembler::new(Direction::FromController);
    let mut step = i.start();
    let mut n = 0;
    while let Step::Send(pkt) = step {
        n += 1;
        let mut wire = vec![0xde, 0xad, 0x00, 0x04, 0x00];
        wire.extend(m.feed(&pkt));
        let mut evs = Vec::new();
        rx.push(&wire, &mut evs);
        step = Step::Wait;
        for p in evs {
            step = i.on_event(&Event::parse(&p.bytes).unwrap());
        }
    }
    assert_eq!(step, Step::Done);
    assert_eq!(n, 6);
    assert!(rx.dropped >= 15);
}
