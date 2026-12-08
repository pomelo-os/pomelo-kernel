// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
use super::*;

const GGA: &str = "$GPGGA,123519,4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,*47";
const RMC: &str = "$GPRMC,123519,A,4807.038,N,01131.000,E,022.4,084.4,230394,003.1,W*6A";
const VTG: &str = "$GPVTG,054.7,T,034.4,M,005.5,N,010.2,K*48";
const GLL: &str = "$GPGLL,4916.45,N,12311.12,W,225444,A,*1D";
const GSA: &str = "$GPGSA,A,3,04,05,,09,12,,,24,,,,,2.5,1.3,2.1*39";
const GSV: &str = "$GPGSV,2,1,08,01,40,083,46,02,17,308,41,12,07,344,39,14,22,228,45*75";

fn ok(s: &str) -> Parsed {
    parse(s.as_bytes()).unwrap_or_else(|e| panic!("{s}: {e:?}"))
}

fn line(body: &str) -> Vec<u8> {
    let f = frame(body);
    f.trim_end().as_bytes().to_vec()
}

#[test]
fn reference_checksums() {
    for s in [GGA, RMC, VTG, GLL, GSA, GSV] {
        assert!(verify(s.as_bytes()).is_ok(), "{s}");
    }
}

#[test]
fn gga() {
    let Msg::Gga(g) = ok(GGA).msg else { panic!() };
    assert_eq!(g.time, Some(Time { hour: 12, min: 35, sec: 19, millis: 0 }));
    assert_eq!(g.lat_udeg, Some(48_117_300));
    assert_eq!(g.lon_udeg, Some(11_516_667)); // 11 + 31/60 = 11.516666..
    assert_eq!((g.quality, g.sats_used, g.hdop), (Some(1), Some(8), Some(90)));
    assert_eq!((g.alt_mm, g.geoid_sep_mm), (Some(545_400), Some(46_900)));
    assert_eq!(ok(GGA).talker, Some(Talker::Gps));
}

#[test]
fn rmc() {
    let Msg::Rmc(r) = ok(RMC).msg else { panic!() };
    assert_eq!(r.valid, Some(true));
    assert_eq!(r.speed_mmps, Some(11_523)); // 22.4 kn
    assert_eq!(r.course_mdeg, Some(84_400));
    assert_eq!(r.date, Some(Date { year: 1994, month: 3, day: 23 }));
}

#[test]
fn vtg_gll_gsa_gsv() {
    let Msg::Vtg(v) = ok(VTG).msg else { panic!() };
    assert_eq!(v.course_mdeg, Some(54_700));
    assert_eq!(v.speed_mmps, Some(2_829)); // 5.5 kn (preferred over 10.2 km/h)
    let Msg::Gll(l) = ok(GLL).msg else { panic!() };
    assert_eq!((l.lat_udeg, l.lon_udeg), (Some(49_274_167), Some(-123_185_333)));
    assert_eq!(l.valid, Some(true));
    let Msg::Gsa(a) = ok(GSA).msg else { panic!() };
    assert_eq!((a.auto, a.fix_type, a.nsats), (Some(true), Some(3), 5));
    assert_eq!(&a.sats[..5], &[4, 5, 9, 12, 24]);
    assert_eq!((a.pdop, a.hdop, a.vdop), (Some(250), Some(130), Some(210)));
    let Msg::Gsv(g) = ok(GSV).msg else { panic!() };
    assert_eq!((g.total_msgs, g.msg_num, g.in_view), (2, 1, 8));
    assert_eq!(g.sats[0].unwrap().prn, 1);
    assert_eq!(g.sats[3].unwrap().snr, Some(45));
    assert_eq!(g.sats[2].unwrap().azimuth, Some(344));
}

#[test]
fn talkers() {
    for (t, want) in [("GP", Talker::Gps), ("GN", Talker::Combined), ("GL", Talker::Glonass), ("GA", Talker::Galileo), ("BD", Talker::BeiDou), ("GB", Talker::BeiDou), ("GQ", Talker::Qzss)] {
        let l = line(&format!("{t}GLL,4916.45,N,12311.12,W,225444,A,A"));
        assert_eq!(parse(&l).unwrap().talker, Some(want));
    }
    assert_eq!(parse(&line("ZZGLL,,,,,,V,N")).unwrap().talker, Some(Talker::Other(*b"ZZ")));
}

#[test]
fn southern_and_western() {
    let l = line("GNGGA,000001.50,3351.2345,S,15112.5000,W,2,12,0.60,-12.5,M,0.0,M,,");
    let Msg::Gga(g) = parse(&l).unwrap().msg else { panic!() };
    assert_eq!(g.lat_udeg, Some(-33_853_908)); // 33 + 51.2345/60 = 33.8539083
    assert_eq!(g.lon_udeg, Some(-151_208_333));
    assert_eq!(g.alt_mm, Some(-12_500));
    assert_eq!(g.time.unwrap().millis, 500);
}

#[test]
fn empty_fields_are_none() {
    let l = line("GPGGA,,,,,,0,00,,,M,,M,,");
    let Msg::Gga(g) = parse(&l).unwrap().msg else { panic!() };
    assert_eq!((g.time, g.lat_udeg, g.lon_udeg, g.hdop, g.alt_mm), (None, None, None, None, None));
    assert_eq!(g.quality, Some(0));
    let l = line("GPRMC,,V,,,,,,,,,,N");
    let Msg::Rmc(r) = parse(&l).unwrap().msg else { panic!() };
    assert_eq!((r.valid, r.lat_udeg, r.date, r.speed_mmps), (Some(false), None, None, None));
}

#[test]
fn rejects_malformed() {
    assert_eq!(parse(b""), Err(Error::NoStart));
    assert_eq!(parse(b"GPGGA,1*00"), Err(Error::NoStart));
    assert_eq!(parse(b"$GP"), Err(Error::TooShort));
    assert_eq!(parse(b"$GPGGA,1,2,3"), Err(Error::NoChecksum));
    assert_eq!(parse(GGA.replace("*47", "*48").as_bytes()), Err(Error::BadChecksum));
    assert_eq!(parse(GGA.replace("*47", "*4G").as_bytes()), Err(Error::BadChecksum));
    assert_eq!(parse(GGA.replace("545.4", "545.5").as_bytes()), Err(Error::BadChecksum));
    // lower-case hex is accepted
    assert!(parse(line("GPGLL,,,,,,V,N").as_slice()).is_ok());
    assert_eq!(parse(&line("GPGGA,12\u{1}519,,,,,0,00,,,M,,M,,")), Err(Error::BadChar));
    for bad in [
        "GPGGA,123519,4807.038,X,01131.000,E,1,08,0.9,545.4,M,,M,,", // hemisphere
        "GPGGA,123519,4807.038,N,01131.000,E,1,08,0.9,5x5.4,M,,M,,", // altitude
        "GPGGA,256100,4807.038,N,01131.000,E,1,08,0.9,545.4,M,,M,,", // time
        "GPGGA,123519,4860.000,N,01131.000,E,1,08,0.9,545.4,M,,M,,", // minutes 60
        "GPGGA,123519,9100.000,N,01131.000,E,1,08,0.9,545.4,M,,M,,", // lat > 90
        "GPGGA,123519,4807038,N,01131.000,E,1,08,0.9,545.4,M,,M,,", // no dot
        "GPGGA,123519,-807.038,N,01131.000,E,1,08,0.9,545.4,M,,M,,", // sign
        "GPGGA,123519,4807.038,N,01131.000,E,1,08,0.9,99999999999999999999999,M,,M,,", // overflow
        "GPGGA,123519,4807.038,N,01131.000,E,99,08,0.9,545.4,M,,M,,", // quality
        "GPRMC,123519,X,4807.038,N,01131.000,E,022.4,084.4,230394,,",
        "GPRMC,123519,A,4807.038,N,01131.000,E,022.4,484.4,230394,,",
        "GPRMC,123519,A,4807.038,N,01131.000,E,022.4,084.4,320394,,",
        "GPRMC,123519,A,4807.038,N,01131.000,E,022.4,084.4,231394,,",
        "GPRMC,123519,A,4807.038,N,01131.000,E,-1.0,084.4,230394,,",
        "GPGSA,Q,3,,,,,,,,,,,,,,,",
        "GPGSV,x,1,08",
        "GPGSV,2,1,08,01,95,083,46",
        "GPVTG,1e5,T,,M,,N,,K",
    ] {
        let r = parse(&line(bad));
        assert!(matches!(r, Err(Error::BadField(_))), "{bad}: {r:?}");
    }
    // too few fields
    assert_eq!(parse(&line("GPGGA,123519,4807.038,N")), Err(Error::MissingFields));
    assert_eq!(parse(&line("GPRMC,123519,A")), Err(Error::MissingFields));
    assert_eq!(parse(&line("GPGSA,A,3")), Err(Error::MissingFields));
    assert_eq!(parse(&line("GPGSV,1")), Err(Error::MissingFields));
    // address field not letters
    assert!(parse(&line("gpgga,1,2,3,4,5,6,7,8,9")).is_err());
    assert!(parse(&line("GPGGAX,1")).is_err());
}

#[test]
fn unknown_and_proprietary_are_other() {
    assert_eq!(parse(&line("GPXYZ,1,2,3")).unwrap(), Parsed { talker: Some(Talker::Gps), msg: Msg::Other });
    assert_eq!(parse(&line("PMTK001,314,3")).unwrap(), Parsed { talker: None, msg: Msg::Other });
    assert_eq!(parse(&line("PUBX,00,1")).unwrap().msg, Msg::Other);
    assert!(parse(&line("P")).is_err());
}

#[test]
fn two_digit_year_pivot() {
    for (d, y) in [("010179", 2079), ("010180", 1980), ("010199", 1999), ("010100", 2000)] {
        let l = line(&format!("GPRMC,000000,V,,,,,,,{d},,,N"));
        let Msg::Rmc(r) = parse(&l).unwrap().msg else { panic!() };
        assert_eq!(r.date.unwrap().year, y);
    }
}

#[test]
fn coordinate_rounding_and_extremes() {
    let c = |v: &str, h: &str, lon: bool| coord(v.as_bytes(), h.as_bytes(), lon, "x");
    assert_eq!(c("0000.0000", "N", false), Ok(Some(0)));
    assert_eq!(c("9000.0000", "S", false), Ok(Some(-90_000_000)));
    assert!(c("9000.0001", "N", false).is_err());
    assert_eq!(c("18000.0000", "E", true), Ok(Some(180_000_000)));
    assert!(c("18000.0001", "E", true).is_err());
    assert_eq!(c("4807.038123456789", "N", false), Ok(Some(48_117_302)));
    assert_eq!(c("4807.", "N", false), Ok(Some(48_116_667)));
    assert!(c("4807.x", "N", false).is_err());
    assert!(c("4807.038", "E", false).is_err());
    assert!(c("4807.038", "", false).is_err());
    assert_eq!(c("", "", false), Ok(None));
}

#[test]
fn assembler_chunks() {
    let mut text = Vec::new();
    for s in [GGA, RMC, VTG] {
        text.extend_from_slice(s.as_bytes());
        text.extend_from_slice(b"\r\n");
    }
    // every chunk size gives the same lines
    for n in 1..=text.len() {
        let mut a = LineAssembler::new();
        let mut got: Vec<Vec<u8>> = Vec::new();
        for c in text.chunks(n) {
            a.feed(c, |l| got.push(l.to_vec()));
        }
        assert_eq!(got, vec![GGA.as_bytes().to_vec(), RMC.as_bytes().to_vec(), VTG.as_bytes().to_vec()], "chunk {n}");
        assert_eq!((a.overlong, a.garbage), (0, 0));
    }
}

#[test]
fn assembler_garbage_overlong_resync() {
    let mut a = LineAssembler::new();
    let mut got = Vec::new();
    let mut data = Vec::new();
    data.extend_from_slice(b"\xff\xfe noise \x00\r\n");
    data.extend_from_slice(b"$GPGGA,123519,4807"); // cut off by the next '$'
    data.extend_from_slice(GLL.as_bytes());
    data.extend_from_slice(b"\n");
    data.push(b'$');
    data.extend(core::iter::repeat_n(b'A', 5000)); // overlong
    data.extend_from_slice(b"\r\n");
    data.extend_from_slice(GSA.as_bytes());
    data.extend_from_slice(b"\r\n\r\n\n$\r\n$$\r\n"); // empty lines
    data.extend_from_slice(GSV.as_bytes()); // no terminator yet
    a.feed(&data, |l| got.push(l.to_vec()));
    assert_eq!(got, vec![GLL.as_bytes().to_vec(), GSA.as_bytes().to_vec()]);
    assert_eq!(a.overlong, 1);
    assert!(a.garbage >= 10);
    a.feed(b"\r\n", |l| got.push(l.to_vec()));
    assert_eq!(got.len(), 3);
    // a line of exactly MAX_LINE bytes is fine, one more is not
    let mut a = LineAssembler::new();
    let mut n = 0;
    let mut l = vec![b'$'];
    l.extend(core::iter::repeat_n(b'x', MAX_LINE - 1));
    a.feed(&l, |_| n += 1);
    a.feed(b"\n", |_| n += 1);
    assert_eq!((n, a.overlong), (1, 0));
    l.push(b'x');
    a.feed(&l, |_| n += 1);
    a.feed(b"\n", |_| n += 1);
    assert_eq!((n, a.overlong), (1, 1));
}

#[test]
fn fix_no_fix_until_valid_sentence() {
    let mut r = Receiver::default();
    assert!(!r.fix.valid);
    assert!(r.render(None).starts_with("fix: no\n"));
    assert!(!r.render(None).contains("latitude"));
    // bad checksum: rejected, no state change
    let bad = GGA.replace("*47", "*00");
    assert_eq!(r.feed(format!("{bad}\r\n").as_bytes()), 0);
    assert!(!r.fix.valid && r.fix.lat_udeg.is_none());
    assert_eq!(r.stats, Stats { ok: 0, bad_checksum: 1, malformed: 0 });
    // GGA with quality 0 is not a fix
    assert_eq!(r.feed(frame("GPGGA,123519,,,,,0,00,,,M,,M,,").as_bytes()), 1);
    assert!(!r.fix.valid);
    assert_eq!(r.fix.time.unwrap().hour, 12);
    // a valid GGA is
    assert_eq!(r.feed(format!("{GGA}\r\n").as_bytes()), 1);
    assert!(r.fix.valid);
    assert_eq!((r.fix.lat_udeg, r.fix.lon_udeg), (Some(48_117_300), Some(11_516_667)));
    // RMC V drops validity but keeps the last position
    r.feed(frame("GPRMC,123520,V,,,,,,,230394,,,N").as_bytes());
    assert!(!r.fix.valid);
    assert_eq!(r.fix.lat_udeg, Some(48_117_300));
    assert!(!r.render(None).contains("latitude"));
}

#[test]
fn fix_merges_everything() {
    let mut r = Receiver::default();
    let mut s = String::new();
    for l in [GSV, GSA, GGA, RMC, VTG, GLL] {
        s.push_str(l);
        s.push_str("\r\n");
    }
    s.push_str(&frame("GPGSV,2,2,08,15,40,100,30,16,10,200,,20,50,300,40,21,60,350,42"));
    s.push_str(&frame("GLGSV,1,1,02,65,30,100,20,66,31,101,21"));
    assert_eq!(r.feed(s.as_bytes()), 8);
    let f = &r.fix;
    assert!(f.valid);
    assert_eq!(f.sats_used, Some(8));
    assert_eq!(f.fix_type, Some(3));
    assert_eq!(f.hdop, Some(90)); // GSA came first, GGA then overrides it
    assert_eq!(f.date.unwrap().year, 1994);
    assert_eq!(f.speed_mmps, Some(2_829)); // VTG last
    assert_eq!(f.in_view[0], 8);
    assert_eq!(f.in_view[1], 2);
    assert_eq!(f.sats_in_view(), 10);
    assert_eq!(f.sats.len(), 10);
    assert_eq!(f.sats.iter().find(|s| s.prn == 16).unwrap().snr, None);
    let t = r.render(Some(5));
    assert!(t.contains("latitude: 49.274167\n"), "{t}"); // GLL last
    assert!(t.contains("longitude: -123.185333\n"));
    assert!(t.contains("time: 22:54:44.000\n"));
    assert!(t.contains("satellites_in_view: 10\n"));
    assert!(t.contains("sentences_ok: 8\n"));
    assert!(t.contains("age_ms: 5\n"));
    // a repeated GSV set replaces, not duplicates
    r.feed(s.as_bytes());
    assert_eq!(r.fix.sats.len(), 10);
}

#[test]
fn receiver_survives_noise() {
    // deterministic pseudo-random bytes, with real sentences mixed in
    let mut x: u32 = 0x1234_5678;
    let mut r = Receiver::default();
    let mut data = Vec::new();
    for i in 0..200_000 {
        x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        data.push(match i % 97 {
            0 => b'$',
            1 => b'*',
            2 => b',',
            3 => b'\n',
            _ => (x >> 24) as u8,
        });
    }
    for chunk in data.chunks(37) {
        r.feed(chunk);
    }
    r.feed(format!("{GGA}\r\n").as_bytes());
    assert!(r.fix.valid);
    // mutate every byte position of a valid sentence: never a panic, and almost never accepted
    let base = GGA.as_bytes();
    for i in 0..base.len() {
        for m in [0u8, b'9', b'*', b'$', b',', 0xff] {
            let mut v = base.to_vec();
            v[i] = m;
            let _ = parse(&v);
        }
    }
    // truncations
    for n in 0..base.len() {
        let _ = parse(&base[..n]);
    }
}

#[test]
fn numeric_helpers() {
    assert_eq!(udeg(-1), "-0.000001");
    assert_eq!(udeg(i32::MIN), "-2147.483648");
    assert_eq!(milli(-12_500), "-12.500");
    assert_eq!(dec(b"", 2, "x"), Ok(None));
    assert_eq!(dec(b"1.239", 2, "x"), Ok(Some(123)));
    assert_eq!(dec(b".5", 2, "x"), Ok(Some(50)));
    assert_eq!(dec(b"5.", 2, "x"), Ok(Some(500)));
    assert!(dec(b".", 2, "x").is_err());
    assert!(dec(b"-", 2, "x").is_err());
    assert!(dec(b"1.2.3", 2, "x").is_err());
    assert!(dec(b"9999999999999999999999", 2, "x").is_err());
    assert_eq!(frame("GPGLL,,,,,,V,N").len(), "$GPGLL,,,,,,V,N*00\r\n".len());
}

#[test]
fn vtg_kmh_only() {
    let Msg::Vtg(v) = parse(&line("GPVTG,,T,,M,,N,010.2,K,A")).unwrap().msg else { panic!() };
    assert_eq!((v.course_mdeg, v.speed_mmps, v.mode), (None, Some(2_833), Some(b'A')));
}

/// `cargo test --release -- --ignored --nocapture throughput`
#[test]
#[ignore]
fn throughput() {
    let mut text = Vec::new();
    for s in [GGA, RMC, VTG, GLL, GSA, GSV] {
        text.extend_from_slice(s.as_bytes());
        text.extend_from_slice(b"\r\n");
    }
    let mut r = Receiver::default();
    let n = 200_000u32;
    let t = std::time::Instant::now();
    for _ in 0..n {
        r.feed(&text);
    }
    let dt = t.elapsed();
    let sentences = n as u64 * 6;
    println!("{} sentences in {:?}: {} sentences/s, {} ns per sentence", sentences, dt, sentences * 1_000_000_000 / dt.as_nanos() as u64, dt.as_nanos() as u64 / sentences);
    assert_eq!(r.stats.ok as u64, sentences);
}
