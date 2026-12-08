// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Whole sequences against the scripted mock chip: bring-up -> scan -> join -> data -> disconnect, regulatory filtering, failure paths.
//! The mock is the same understanding of the protocol as the driver: this proves self-consistency, not that real hardware agrees.
use wifi_fullmac::chanspec::Band;
use wifi_fullmac::chip::*;
use wifi_fullmac::conn::{FailReason, State};
use wifi_fullmac::driver::*;
use wifi_fullmac::mock::*;
use wifi_fullmac::iovar::*;
use wifi_fullmac::Error;

fn fw() -> Vec<u8> {
    let mut v = vec![0u8; 20_000];
    for (i, b) in v.iter_mut().enumerate() {
        *b = (i * 7 + 3) as u8;
    }
    v[..4].copy_from_slice(&0xea00_0006u32.to_le_bytes());
    v
}
const NVRAM: &[u8] = b"# board\nmanfid=0x2d0\nboardtype=0x6e4\nsromrev=11\n";

fn up(country: &str) -> Wifi<MockChip> {
    let mut w = Wifi::new(MockChip::new());
    let clm = vec![0x5a; 3000];
    w.bring_up(&fw(), NVRAM, Some(&clm), country).unwrap();
    w
}

fn pump(w: &mut Wifi<MockChip>, ms: u32) {
    for _ in 0..ms {
        w.poll().unwrap();
        w.bp.s.delay_ms(1);
    }
}

fn scan(w: &mut Wifi<MockChip>) {
    w.start_scan().unwrap();
    assert_eq!(w.conn.state, State::Scanning);
    let mut n = 0;
    while w.conn.state == State::Scanning && n < 5000 {
        pump(w, 1);
        n += 1;
    }
    assert_eq!(w.conn.state, State::Idle, "scan finished");
}

fn names(w: &Wifi<MockChip>) -> Vec<String> {
    let mut v: Vec<String> = w.scans.list.iter().map(|b| b.ssid_text()).collect();
    v.sort();
    v
}

#[test]
fn bring_up_downloads_firmware_and_nvram() {
    let w = up("US");
    let f = fw();
    assert!(w.bp.s.fw_alive);
    assert_eq!(&w.bp.s.ram[..f.len()], &f[..], "firmware at the RAM base");
    let n = w.bp.s.ram.len();
    let tok = u32::from_le_bytes(w.bp.s.ram[n - 4..].try_into().unwrap());
    let words = (tok & 0xffff) as usize;
    assert_eq!(tok >> 16, !tok & 0xffff, "NVRAM length token footer");
    let nv = &w.bp.s.ram[n - 4 - words * 4..n - 4];
    assert!(nv.starts_with(b"manfid=0x2d0\0boardtype=0x6e4\0sromrev=11\0\0"));
    assert_eq!(w.info.unwrap().id, CHIP_43455);
    assert_eq!(w.mac, [0xb8, 0x27, 0xeb, 0x50, 0x4f, 0x4d]);
    assert_eq!(w.bp.s.clm.len(), 3000, "CLM blob in 1400-byte chunks reassembled");
    assert_eq!(&w.bp.s.country, b"US");
    assert_eq!(w.bp.s.seq_errors, 0);
    assert!(w.bp.s.log.contains(&WLC_UP));
    assert!(w.up);
}

#[test]
fn bring_up_failures_are_clean() {
    // empty firmware
    let mut w = Wifi::new(MockChip::new());
    assert_eq!(w.bring_up(&[], NVRAM, None, "US"), Err(Error::BadFirmware));
    // NVRAM without a single key=value
    let mut w = Wifi::new(MockChip::new());
    assert_eq!(w.bring_up(&fw(), b"# nothing\n", None, "US"), Err(Error::BadFirmware));
    // firmware larger than RAM
    let mut w = Wifi::new(MockChip::new());
    assert_eq!(w.bring_up(&vec![1u8; 0xc_8000], NVRAM, None, "US"), Err(Error::BadFirmware));
    // unknown country
    let mut w = Wifi::new(MockChip::new());
    assert_eq!(w.bring_up(&fw(), NVRAM, None, "ZZ"), Err(Error::Invalid));
    // an all-zero firmware does not start (the mock ARM never raises the HT clock): times out instead of hanging
    let mut w = Wifi::new(MockChip::new());
    let mut z = vec![0u8; 4096];
    z[..4].copy_from_slice(&[0; 4]);
    assert_eq!(w.bring_up(&z, NVRAM, None, "US"), Err(Error::Timeout));
    assert!(!w.up);
    // not usable before bring-up
    assert_eq!(w.start_scan(), Err(Error::State));
}

#[test]
fn window_addressing_crosses_32k_boundaries() {
    // the 20000-byte firmware plus the 2048-byte chunks and the 0x198000 base (not 32 KiB aligned: 0x198000 = 51 * 0x8000) is fine; use an odd
    // size so a chunk straddles a window edge: the mock rejects any transfer that leaves the current window
    let mut w = Wifi::new(MockChip::new());
    let mut f = vec![0u8; 70_001 / 4 * 4];
    for (i, b) in f.iter_mut().enumerate() {
        *b = (i % 251) as u8;
    }
    f[..4].copy_from_slice(&1u32.to_le_bytes());
    w.bring_up(&f, NVRAM, None, "US").unwrap();
    assert_eq!(&w.bp.s.ram[..f.len()], &f[..]);
    // and a direct unaligned memory write crossing an edge
    let mut bp = Bp::new(MockChip::new());
    let data: Vec<u8> = (0..300u32).map(|i| i as u8).collect();
    bp.write_mem(0x19_8000 + 0x7f00, &data).unwrap();
    let mut back = vec![0u8; 300];
    bp.read_mem(0x19_8000 + 0x7f00, &mut back).unwrap();
    assert_eq!(back, data);
}

#[test]
fn scan_sees_both_bands_and_filters_by_country() {
    let mut w = up("US");
    scan(&mut w);
    let n = names(&w);
    assert!(n.contains(&"PomeloNet-2G".to_string()) && n.contains(&"PomeloNet-5G".to_string()), "{n:?}");
    assert!(w.scans.list.iter().any(|b| b.band == Band::Ghz2) && w.scans.list.iter().any(|b| b.band == Band::Ghz5));
    assert!(n.contains(&"HighBand-149".to_string()), "US allows 149");
    assert!(n.contains(&"Radar-DFS-100".to_string()), "DFS channel found by the passive step");
    assert!(!n.contains(&"Ch13-Europe".to_string()), "US has no channel 13");
    // the plan: 2.4 GHz active, 5 GHz active (non-DFS), 5 GHz passive (DFS only)
    let e = &w.bp.s.escans;
    assert_eq!(e.len(), 3);
    assert_eq!((e[0].0, e[0].1.len()), (false, 11));
    assert_eq!(e[1].0, false);
    assert_eq!(e[2].0, true, "DFS channels are scanned passively");
    assert_eq!(e[2].1.len(), 4 + 12, "52-64 (4) and 100-144 (12)");
}

#[test]
fn dfs_plan_details() {
    let mut w = up("US");
    scan(&mut w);
    let e = &w.bp.s.escans;
    assert_eq!(e[0].1.len(), 11);
    assert_eq!(e[1].1.len(), 4 + 5, "36-48 and 149-165");
    assert_eq!(e[2].1.len(), 16);
}

#[test]
fn eu_and_jp_filtering() {
    let mut w = up("DE");
    scan(&mut w);
    let n = names(&w);
    assert!(n.contains(&"Ch13-Europe".to_string()), "EU has channel 13");
    assert!(!n.contains(&"HighBand-149".to_string()), "EU has no 149");
    assert!(n.contains(&"Radar-DFS-100".to_string()));
    w.set_country("JP").unwrap();
    assert!(!names(&w).contains(&"HighBand-149".to_string()));
    scan(&mut w);
    let n = names(&w);
    assert!(n.contains(&"Ch13-Europe".to_string()), "JP allows 13");
    assert!(!n.contains(&"HighBand-149".to_string()), "JP has no 149");
    w.set_country("CN").unwrap();
    scan(&mut w);
    let n = names(&w);
    assert!(n.contains(&"HighBand-149".to_string()));
    assert!(!n.contains(&"Radar-DFS-100".to_string()), "CN has no 100..144");
    assert_eq!(w.set_country("ZZ"), Err(Error::Invalid));
    // world domain: conservative
    w.set_country("00").unwrap();
    scan(&mut w);
    let n = names(&w);
    assert!(!n.contains(&"Ch13-Europe".to_string()) && !n.contains(&"Radar-DFS-100".to_string()) && n.contains(&"PomeloNet-5G".to_string()));
}

#[test]
fn band_preference() {
    let mut w = up("US");
    w.set_band(BandPref::Ghz5).unwrap();
    scan(&mut w);
    assert!(w.scans.list.iter().all(|b| b.band == Band::Ghz5) && !w.scans.list.is_empty());
    assert!(w.bp.s.escans.iter().all(|e| e.1.iter().all(|&c| c & 0xc000 == 0xc000)), "no 2.4 GHz channel was requested");
    w.set_band(BandPref::Ghz2).unwrap();
    scan(&mut w);
    assert!(w.scans.list.iter().all(|b| b.band == Band::Ghz2) && !w.scans.list.is_empty());
    w.set_band(BandPref::Auto).unwrap();
    scan(&mut w);
    assert!(w.scans.list.iter().any(|b| b.band == Band::Ghz5) && w.scans.list.iter().any(|b| b.band == Band::Ghz2));
}

fn join(w: &mut Wifi<MockChip>, ssid: &str, pass: Option<&str>) {
    w.connect(ssid.as_bytes(), pass, None).unwrap();
    for _ in 0..200 {
        if w.conn.state != State::Joining {
            break;
        }
        pump(w, 1);
    }
}

#[test]
fn connect_5ghz_wpa2_and_data_path() {
    let mut w = up("US");
    scan(&mut w);
    join(&mut w, "PomeloNet-5G", Some("pomelo-secret-5g"));
    assert_eq!(w.conn.state, State::Connected, "{:?}", w.last_fail);
    let cur = w.cur.clone().unwrap();
    assert_eq!((cur.channel, cur.band), (36, Band::Ghz5));
    assert_eq!(w.bp.s.pmk.as_deref(), Some(&b"pomelo-secret-5g"[..]));
    assert!(w.report().contains("link: up ssid PomeloNet-5G channel 36 band 5GHz"));
    assert!(!w.report().contains("pomelo-secret"), "the passphrase never reaches the report");
    // ARP for the gateway, answered by the mock
    let mut arp = Vec::new();
    arp.extend_from_slice(&[0xff; 6]);
    arp.extend_from_slice(&w.mac);
    arp.extend_from_slice(&[8, 6, 0, 1, 8, 0, 6, 4, 0, 1]);
    arp.extend_from_slice(&w.mac);
    arp.extend_from_slice(&CLIENT_IP);
    arp.extend_from_slice(&[0; 6]);
    arp.extend_from_slice(&GW_IP);
    arp.resize(60, 0);
    w.send_eth(&arp).unwrap();
    pump(&mut w, 3);
    let r = w.recv_eth().expect("arp reply");
    assert_eq!(r[12..14], [8, 6]);
    assert_eq!(r[6..12], GW_MAC);
    assert_eq!(r[20..22], [0, 2], "reply opcode");
    assert!(w.recv_eth().is_none());
    assert_eq!(w.bp.s.seq_errors, 0);
    // many frames: credits keep flowing
    for _ in 0..50 {
        w.send_eth(&arp).unwrap();
        pump(&mut w, 1);
        while w.recv_eth().is_some() {}
    }
    // disconnect
    w.disconnect().unwrap();
    assert_eq!(w.conn.state, State::Idle);
    assert_eq!(w.send_eth(&arp), Err(Error::State));
    assert!(w.report().contains("link: down"));
}

#[test]
fn connect_24ghz_and_open() {
    let mut w = up("US");
    scan(&mut w);
    join(&mut w, "PomeloNet-2G", Some("pomelo-secret-2g"));
    assert_eq!(w.conn.state, State::Connected);
    assert_eq!(w.cur.as_ref().unwrap().band, Band::Ghz2);
    // join another one: the old link is dropped first
    join(&mut w, "OpenCafe", None);
    assert_eq!(w.conn.state, State::Connected, "{:?}", w.last_fail);
    assert_eq!(w.cur.as_ref().unwrap().channel, 11);
    assert_eq!(w.bp.s.log.iter().filter(|&&c| c == WLC_SET_WSEC_PMK).count(), 1, "no passphrase for the open network");
}

#[test]
fn wrong_passphrase_fails() {
    let mut w = up("US");
    scan(&mut w);
    join(&mut w, "PomeloNet-2G", Some("not-the-passphrase"));
    assert_eq!(w.conn.state.name(), "failed");
    assert!(matches!(w.last_fail, Some(FailReason::AuthFailed(_))), "{:?}", w.last_fail);
    assert!(w.cur.is_none());
    assert!(w.report().contains("failure:"));
    // and a retry with the right one works
    join(&mut w, "PomeloNet-2G", Some("pomelo-secret-2g"));
    assert_eq!(w.conn.state, State::Connected);
}

#[test]
fn connect_argument_checks() {
    let mut w = up("US");
    scan(&mut w);
    assert_eq!(w.connect(b"PomeloNet-2G", None, None), Err(Error::Invalid), "secured network needs a passphrase");
    assert_eq!(w.connect(b"OpenCafe", Some("surprise-psk"), None), Err(Error::Invalid), "open network does not");
    assert_eq!(w.connect(b"PomeloNet-2G", Some("short"), None), Err(Error::Invalid));
    assert_eq!(w.connect(&[b'x'; 33], None, None), Err(Error::Invalid));
    assert_eq!(w.connect(b"", None, None), Err(Error::Invalid));
    assert_eq!(w.connect(b"OpenCafe", None, Some("QQ")), Err(Error::Invalid));
    assert_eq!(w.conn.state, State::Idle, "nothing was started");
    // unknown network: the firmware says no
    join(&mut w, "NoSuchNet", None);
    assert!(matches!(w.last_fail, Some(FailReason::JoinFailed(3))), "{:?}", w.last_fail);
}

#[test]
fn join_timeout_when_chip_is_silent() {
    let mut w = up("US");
    scan(&mut w);
    // the chip is told to send no events at all: the join must time out, not hang
    w.bp.s.event_mask = vec![0; 20];
    w.connect(b"OpenCafe", None, None).unwrap();
    pump(&mut w, 15_100);
    assert_eq!(w.last_fail, Some(FailReason::Timeout));
    assert_eq!(w.conn.state.name(), "failed");
}

#[test]
fn no_credit_is_an_error_not_a_hang() {
    let mut w = up("US");
    scan(&mut w);
    join(&mut w, "OpenCafe", None);
    assert_eq!(w.conn.state, State::Connected);
    w.bp.s.no_credit = true;
    let frame = vec![0u8; 60];
    let mut r = Ok(());
    for _ in 0..16 {
        r = w.send_eth(&frame);
        pump(&mut w, 1);
        if r.is_err() {
            break;
        }
    }
    assert_eq!(r, Err(Error::NoCredit));
}

#[test]
fn commands() {
    assert_eq!(parse_command("scan"), Ok(Command::Scan));
    assert_eq!(parse_command("disconnect\n"), Ok(Command::Disconnect));
    assert_eq!(parse_command("band 5g"), Ok(Command::Band(BandPref::Ghz5)));
    assert_eq!(parse_command("band 6g"), Err(Error::Invalid));
    assert_eq!(parse_command("country JP"), Ok(Command::Country("JP".into())));
    let c = parse_command("connect Home hunter2hunter2 US").unwrap();
    assert_eq!(c, Command::Connect { ssid: b"Home".to_vec(), pass: Some("hunter2hunter2".into()), country: Some("US".into()) });
    assert!(!format!("{c:?}").contains("hunter2"), "Debug redacts the passphrase");
    assert_eq!(parse_command("connect Cafe -"), Ok(Command::Connect { ssid: b"Cafe".to_vec(), pass: None, country: None }));
    assert_eq!(parse_command("connect"), Err(Error::Invalid));
    assert_eq!(parse_command("connect a b c d"), Err(Error::Invalid));
    assert_eq!(parse_command(""), Err(Error::Invalid));
    assert_eq!(parse_command("reboot"), Err(Error::Invalid));
}

#[test]
fn hostile_chip_data_is_survived() {
    // garbage frames queued by a misbehaving chip: counted, never a panic or a hang
    let mut w = up("US");
    for pat in 0..=255u8 {
        let mut f = vec![pat; 64];
        f[0] = 64;
        f[1] = 0;
        f[2] = !64;
        f[3] = 0xff;
        w.bp.s.inject_raw(f);
    }
    for _ in 0..40 {
        let _ = w.poll();
    }
    assert!(w.bad_frames > 0 || w.rx_frames > 0);
    scan(&mut w); // still works afterwards
    assert!(!w.scans.list.is_empty());
}

#[test]
fn mock_does_not_start_without_event_mask() {
    // the chip only sends events the host asked for in "event_msgs": a driver that skipped it would never see a scan result
    let mut c = MockChip::new();
    c.event_mask = vec![0; 20];
    let mut w = Wifi::new(c);
    w.bring_up(&fw(), NVRAM, None, "US").unwrap();
    assert!(w.bp.s.event_mask.iter().any(|&b| b != 0), "bring-up programmed the mask");
}

#[test]
fn udp_echo_through_the_chip_ignores_padding() {
    let mut w = up("US");
    scan(&mut w);
    join(&mut w, "OpenCafe", None);
    // minimal Ethernet frame (60 bytes, padded) carrying a 4-byte UDP payload to the gateway's echo port
    let mut f = Vec::new();
    f.extend_from_slice(&GW_MAC);
    f.extend_from_slice(&w.mac);
    f.extend_from_slice(&[8, 0, 0x45, 0, 0, 32, 0, 1, 0, 0, 64, 17, 0, 0]);
    f.extend_from_slice(&CLIENT_IP);
    f.extend_from_slice(&GW_IP);
    f.extend_from_slice(&[0x30, 0x39, 0, 7, 0, 12, 0, 0, b'p', b'i', b'n', b'g']);
    f.resize(60, 0xee); // padding that must not come back
    w.send_eth(&f).unwrap();
    pump(&mut w, 3);
    let r = w.recv_eth().unwrap();
    assert_eq!(&r[26..30], &GW_IP, "source is the gateway");
    assert_eq!(&r[14 + 20 + 8..14 + 20 + 12], b"ping");
    let total = u16::from_be_bytes([r[16], r[17]]);
    assert_eq!(total, 32, "IP length covers exactly the echoed datagram");
}

// RV32 audit: an ioctl payload whose frame cannot be described by the 16-bit SDPCM length (or exceeds MAX_FRAME) must be
// refused up front; `v.len() as u16` used to truncate the length field and put a malformed frame on the bus.
#[test]
fn ioctl_oversize_payload_is_refused_not_truncated() {
    let mut w = up("US");
    for n in [65_536 - 12 - 16 + 1, 65_536 + 100, 5000] {
        let r = w.ioctl(262, true, &vec![0u8; n], 0);
        assert!(matches!(r, Err(Error::Invalid)), "payload {n}: {r:?}");
    }
}
