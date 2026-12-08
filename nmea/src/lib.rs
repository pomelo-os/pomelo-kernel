// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! NMEA 0183 for a GPS receiver on a serial line.  The input is UNTRUSTED (noise on the wire, a receiver in
//! another dialect, a hostile device): nothing here panics or overflows on any byte sequence.
//!
//! * [`LineAssembler`]: bytes in arbitrary chunks -> complete `$...` lines (resynchronises on `$`, drops
//!   overlong lines and garbage, counts what it dropped).
//! * [`parse`]: one line -> [`Msg`] (checksum verified first).  GGA, RMC, GSA, GSV, VTG, GLL; talkers GP, GN,
//!   GL, GA, BD (GB), GQ and any other two letters.  Empty fields are `None`; a non-empty malformed field is an error.
//! * [`Fix`]: the aggregate state; [`Receiver`] = assembler + fix + statistics, fed with `feed(&[u8])`.
//!
//! No floating point: latitude and longitude are micro-degrees (i32), altitude millimetres, speed mm/s,
//! course milli-degrees, HDOP/PDOP/VDOP hundredths.  No unsafe code, no I/O, no architecture dependence.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;

/// Longest line kept (the standard says 82 bytes including `$` and CR LF; some receivers add proprietary data).
pub const MAX_LINE: usize = 120;
/// Satellites kept from GSV.
pub const MAX_SATS: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Not even `$` + talker + type + `*hh`.
    TooShort,
    NoStart,
    NoChecksum,
    BadChecksum,
    /// A byte outside printable ASCII in the body.
    BadChar,
    /// A field that is present but malformed (its name).
    BadField(&'static str),
    /// Too few fields for the message type.
    MissingFields,
}

// ---------------------------------------------------------------------------------------------------------------
// Line assembler
// ---------------------------------------------------------------------------------------------------------------

/// Cuts a byte stream into lines `$...` (up to, not including, CR/LF).  Feed it chunks of any size.
pub struct LineAssembler {
    buf: [u8; MAX_LINE],
    len: usize,
    /// Inside a line (a `$` was seen).
    active: bool,
    /// The current line outgrew `buf`: ignore the rest of it.
    overflow: bool,
    /// Lines dropped for length.
    pub overlong: u32,
    /// Bytes outside any line (noise between sentences, other than CR/LF) and lines cut off by a new `$`.
    pub garbage: u32,
}

impl Default for LineAssembler {
    fn default() -> Self {
        Self::new()
    }
}

impl LineAssembler {
    pub const fn new() -> Self {
        Self { buf: [0; MAX_LINE], len: 0, active: false, overflow: false, overlong: 0, garbage: 0 }
    }

    fn reset(&mut self) {
        self.len = 0;
        self.active = false;
        self.overflow = false;
    }

    /// One byte; `Some(line)` when it completed a line.  The slice is valid until the next call.
    pub fn push(&mut self, b: u8) -> Option<&[u8]> {
        match b {
            b'$' => {
                if self.active {
                    // the previous line never ended
                    self.garbage = self.garbage.saturating_add(1);
                }
                self.reset();
                self.active = true;
                self.buf[0] = b'$';
                self.len = 1;
                None
            }
            b'\r' | b'\n' => {
                if !self.active {
                    return None;
                }
                let done = !self.overflow && self.len > 1;
                let n = self.len;
                self.reset();
                if done { Some(&self.buf[..n]) } else { None }
            }
            _ if !self.active => {
                self.garbage = self.garbage.saturating_add(1);
                None
            }
            _ => {
                if self.overflow {
                    return None;
                }
                if self.len >= MAX_LINE {
                    self.overflow = true;
                    self.overlong = self.overlong.saturating_add(1);
                    return None;
                }
                self.buf[self.len] = b;
                self.len += 1;
                None
            }
        }
    }

    /// All lines completed by `data`, in order.
    pub fn feed(&mut self, data: &[u8], mut each: impl FnMut(&[u8])) {
        for &b in data {
            if let Some(l) = self.push(b) {
                each(l);
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Checksum and fields
// ---------------------------------------------------------------------------------------------------------------

/// XOR of the bytes.
pub fn checksum(body: &[u8]) -> u8 {
    body.iter().fold(0, |a, &b| a ^ b)
}

fn hexval(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'A'..=b'F' => Some(c - b'A' + 10),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    }
}

/// `$body*HH` (no CR/LF) -> `body` once the checksum matches.
pub fn verify(line: &[u8]) -> Result<&[u8], Error> {
    if line.first() != Some(&b'$') {
        return Err(Error::NoStart);
    }
    if line.len() < 6 {
        return Err(Error::TooShort);
    }
    let star = line.len() - 3;
    if line[star] != b'*' {
        return Err(Error::NoChecksum);
    }
    let body = &line[1..star];
    if body.iter().any(|&b| !(0x20..0x7f).contains(&b) || b == b'$' || b == b'*') {
        return Err(Error::BadChar);
    }
    let want = match (hexval(line[star + 1]), hexval(line[star + 2])) {
        (Some(h), Some(l)) => h << 4 | l,
        _ => return Err(Error::BadChecksum),
    };
    if checksum(body) != want {
        return Err(Error::BadChecksum);
    }
    Ok(body)
}

/// Build `$body*HH` (for tests, and for commands written to a receiver).
pub fn frame(body: &str) -> String {
    let mut s = String::new();
    let _ = write!(s, "${}*{:02X}\r\n", body, checksum(body.as_bytes()));
    s
}

/// Decimal `[-]ddd[.ddd]` scaled by 10^`frac`: extra fraction digits are truncated.  Empty = `Ok(None)`.
fn dec(f: &[u8], frac: u32, name: &'static str) -> Result<Option<i64>, Error> {
    if f.is_empty() {
        return Ok(None);
    }
    let bad = Error::BadField(name);
    let (neg, mut s) = match f[0] {
        b'-' => (true, &f[1..]),
        b'+' => (false, &f[1..]),
        _ => (false, f),
    };
    let mut int: i64 = 0;
    let mut digits = 0;
    while let Some((&c, rest)) = s.split_first() {
        if !c.is_ascii_digit() {
            break;
        }
        int = int.checked_mul(10).and_then(|v| v.checked_add((c - b'0') as i64)).ok_or(bad)?;
        digits += 1;
        s = rest;
    }
    let mut fr: i64 = 0;
    let mut fd = 0u32;
    if let Some((&b'.', rest)) = s.split_first() {
        s = rest;
        while let Some((&c, rest)) = s.split_first() {
            if !c.is_ascii_digit() {
                break;
            }
            if fd < frac {
                fr = fr * 10 + (c - b'0') as i64;
                fd += 1;
            }
            digits += 1;
            s = rest;
        }
    }
    if !s.is_empty() || digits == 0 || int > 1 << 40 {
        return Err(bad);
    }
    while fd < frac {
        fr *= 10;
        fd += 1;
    }
    let v = int.checked_mul(10i64.pow(frac)).ok_or(bad)? + fr;
    Ok(Some(if neg { -v } else { v }))
}

fn uint(f: &[u8], max: u32, name: &'static str) -> Result<Option<u32>, Error> {
    if f.is_empty() {
        return Ok(None);
    }
    let mut v = 0u32;
    for &c in f {
        if !c.is_ascii_digit() {
            return Err(Error::BadField(name));
        }
        v = v.saturating_mul(10).saturating_add((c - b'0') as u32);
        if v > max {
            return Err(Error::BadField(name));
        }
    }
    Ok(Some(v))
}

fn d2(f: &[u8]) -> Option<u32> {
    match f {
        [a, b] if a.is_ascii_digit() && b.is_ascii_digit() => Some(((a - b'0') * 10 + (b - b'0')) as u32),
        _ => None,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Time {
    pub hour: u8,
    pub min: u8,
    pub sec: u8,
    pub millis: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Date {
    pub year: u16,
    pub month: u8,
    pub day: u8,
}

/// `hhmmss[.sss]`
fn time(f: &[u8]) -> Result<Option<Time>, Error> {
    if f.is_empty() {
        return Ok(None);
    }
    let bad = Error::BadField("time");
    if f.len() < 6 {
        return Err(bad);
    }
    let (h, m, s) = (d2(&f[0..2]).ok_or(bad)?, d2(&f[2..4]).ok_or(bad)?, d2(&f[4..6]).ok_or(bad)?);
    if h > 23 || m > 59 || s > 60 {
        return Err(bad);
    }
    let millis = if f.len() == 6 {
        0
    } else if f[6] == b'.' && f.len() > 7 {
        dec(&f[6..], 3, "time")?.ok_or(bad)? as u16
    } else {
        return Err(bad);
    };
    Ok(Some(Time { hour: h as u8, min: m as u8, sec: s as u8, millis }))
}

/// `ddmmyy` (two-digit year: 80..99 = 19xx, 00..79 = 20xx)
fn date(f: &[u8]) -> Result<Option<Date>, Error> {
    if f.is_empty() {
        return Ok(None);
    }
    let bad = Error::BadField("date");
    if f.len() != 6 {
        return Err(bad);
    }
    let (d, m, y) = (d2(&f[0..2]).ok_or(bad)?, d2(&f[2..4]).ok_or(bad)?, d2(&f[4..6]).ok_or(bad)?);
    if !(1..=31).contains(&d) || !(1..=12).contains(&m) {
        return Err(bad);
    }
    Ok(Some(Date { year: if y >= 80 { 1900 + y as u16 } else { 2000 + y as u16 }, month: m as u8, day: d as u8 }))
}

/// `ddmm.mmmm` / `dddmm.mmmm` + hemisphere -> signed micro-degrees.
fn coord(v: &[u8], hemi: &[u8], lon: bool, name: &'static str) -> Result<Option<i32>, Error> {
    if v.is_empty() {
        return Ok(None);
    }
    let bad = Error::BadField(name);
    if !v.iter().all(|c| c.is_ascii_digit() || *c == b'.') {
        return Err(bad);
    }
    let dd = if lon { 3 } else { 2 };
    let dot = v.iter().position(|&c| c == b'.').unwrap_or(v.len());
    if dot != dd + 2 {
        return Err(bad);
    }
    let deg = dec(&v[..dd], 0, name)?.ok_or(bad)?;
    // minutes in millionths: [mm.mmmmmm]
    let min6 = dec(&v[dd..], 6, name)?.ok_or(bad)?;
    if min6 >= 60_000_000 || deg > if lon { 180 } else { 90 } {
        return Err(bad);
    }
    let ud = deg * 1_000_000 + (min6 + 30) / 60;
    if ud > if lon { 180_000_000 } else { 90_000_000 } {
        return Err(bad);
    }
    let neg = match (lon, hemi) {
        (false, b"N") | (true, b"E") => false,
        (false, b"S") | (true, b"W") => true,
        _ => return Err(Error::BadField("hemisphere")),
    };
    Ok(Some(if neg { -(ud as i32) } else { ud as i32 }))
}

fn status(f: &[u8], name: &'static str) -> Result<Option<bool>, Error> {
    match f {
        b"" => Ok(None),
        b"A" => Ok(Some(true)),
        b"V" => Ok(Some(false)),
        _ => Err(Error::BadField(name)),
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Messages
// ---------------------------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Talker {
    Gps,
    Glonass,
    Galileo,
    BeiDou,
    Qzss,
    /// GN: several systems combined.
    Combined,
    Other([u8; 2]),
}

impl Talker {
    pub fn from_id(id: [u8; 2]) -> Talker {
        match &id {
            b"GP" => Talker::Gps,
            b"GL" => Talker::Glonass,
            b"GA" => Talker::Galileo,
            b"BD" | b"GB" => Talker::BeiDou,
            b"GQ" => Talker::Qzss,
            b"GN" => Talker::Combined,
            _ => Talker::Other(id),
        }
    }
    pub fn name(&self) -> &'static str {
        match self {
            Talker::Gps => "GPS",
            Talker::Glonass => "GLONASS",
            Talker::Galileo => "Galileo",
            Talker::BeiDou => "BeiDou",
            Talker::Qzss => "QZSS",
            Talker::Combined => "combined",
            Talker::Other(_) => "other",
        }
    }
    fn index(&self) -> u8 {
        match self {
            Talker::Gps => 0,
            Talker::Glonass => 1,
            Talker::Galileo => 2,
            Talker::BeiDou => 3,
            Talker::Qzss => 4,
            Talker::Combined => 5,
            Talker::Other(_) => 6,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Gga {
    pub time: Option<Time>,
    pub lat_udeg: Option<i32>,
    pub lon_udeg: Option<i32>,
    /// 0 = no fix, 1 = GPS, 2 = DGPS, 3 = PPS, 4 = RTK, 5 = float RTK, 6 = estimated, 7 = manual, 8 = simulation.
    pub quality: Option<u8>,
    pub sats_used: Option<u8>,
    /// Hundredths.
    pub hdop: Option<u32>,
    /// Above mean sea level, millimetres.
    pub alt_mm: Option<i32>,
    pub geoid_sep_mm: Option<i32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Rmc {
    pub time: Option<Time>,
    /// A = valid, V = warning (no fix).
    pub valid: Option<bool>,
    pub lat_udeg: Option<i32>,
    pub lon_udeg: Option<i32>,
    pub speed_mmps: Option<u32>,
    /// Milli-degrees true.
    pub course_mdeg: Option<u32>,
    pub date: Option<Date>,
    /// NMEA 2.3 mode indicator (A, D, E, N ...).
    pub mode: Option<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Gsa {
    /// true = automatic 2D/3D selection (A), false = manual (M)
    pub auto: Option<bool>,
    /// 1 = none, 2 = 2D, 3 = 3D
    pub fix_type: Option<u8>,
    pub sats: [u8; 12],
    pub nsats: u8,
    pub pdop: Option<u32>,
    pub hdop: Option<u32>,
    pub vdop: Option<u32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sat {
    pub talker: u8,
    pub prn: u8,
    pub elevation: Option<u8>,
    pub azimuth: Option<u16>,
    pub snr: Option<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Gsv {
    pub total_msgs: u8,
    pub msg_num: u8,
    pub in_view: u8,
    pub sats: [Option<Sat>; 4],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Vtg {
    pub course_mdeg: Option<u32>,
    pub speed_mmps: Option<u32>,
    pub mode: Option<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Gll {
    pub lat_udeg: Option<i32>,
    pub lon_udeg: Option<i32>,
    pub time: Option<Time>,
    pub valid: Option<bool>,
    pub mode: Option<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Msg {
    Gga(Gga),
    Rmc(Rmc),
    Gsa(Gsa),
    Gsv(Gsv),
    Vtg(Vtg),
    Gll(Gll),
    /// A well-formed sentence of a type we do not decode (proprietary `P...` sentences included).
    Other,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Parsed {
    /// None for proprietary sentences.
    pub talker: Option<Talker>,
    pub msg: Msg,
}

struct Fields<'a> {
    v: [&'a [u8]; 24],
    n: usize,
}

impl<'a> Fields<'a> {
    fn new(s: &'a [u8]) -> Fields<'a> {
        let mut f = Fields { v: [&[]; 24], n: 0 };
        for p in s.split(|&c| c == b',') {
            if f.n < f.v.len() {
                f.v[f.n] = p;
                f.n += 1;
            }
        }
        f
    }
    /// Field `i` (empty when absent).
    fn g(&self, i: usize) -> &'a [u8] {
        if i < self.n { self.v[i] } else { &[] }
    }
    fn need(&self, n: usize) -> Result<(), Error> {
        if self.n >= n { Ok(()) } else { Err(Error::MissingFields) }
    }
}

fn mode_char(f: &[u8]) -> Option<u8> {
    f.first().copied().filter(|c| c.is_ascii_alphabetic())
}

/// knots (thousandths) -> mm/s
fn knots_to_mmps(mk: i64) -> Option<u32> {
    u32::try_from(mk.checked_mul(1852)? / 3600).ok()
}

fn course(f: &[u8]) -> Result<Option<u32>, Error> {
    match dec(f, 3, "course")? {
        None => Ok(None),
        Some(v) if (0..=360_000).contains(&v) => Ok(Some(v as u32)),
        Some(_) => Err(Error::BadField("course")),
    }
}

fn nonneg(f: &[u8], frac: u32, name: &'static str) -> Result<Option<u32>, Error> {
    match dec(f, frac, name)? {
        None => Ok(None),
        Some(v) => u32::try_from(v).map(Some).map_err(|_| Error::BadField(name)),
    }
}

fn metres_mm(f: &[u8], name: &'static str) -> Result<Option<i32>, Error> {
    match dec(f, 3, name)? {
        None => Ok(None),
        Some(v) => i32::try_from(v).map(Some).map_err(|_| Error::BadField(name)),
    }
}

/// Parse one line (`$...*HH`, no CR/LF).
pub fn parse(line: &[u8]) -> Result<Parsed, Error> {
    let body = verify(line)?;
    if body[0] == b'P' {
        // proprietary: not decoded
        return if body.len() >= 4 { Ok(Parsed { talker: None, msg: Msg::Other }) } else { Err(Error::TooShort) };
    }
    if body.len() < 5 {
        return Err(Error::TooShort);
    }
    let (talker, ty, rest) = ([body[0], body[1]], &body[2..5], &body[5..]);
    if !talker.iter().all(u8::is_ascii_uppercase) || !ty.iter().all(u8::is_ascii_uppercase) {
        return Err(Error::BadField("address"));
    }
    let tk = Talker::from_id(talker);
    // fields start after the comma that follows the type
    let rest = match rest.split_first() {
        None => &[][..],
        Some((&b',', r)) => r,
        Some(_) => return Err(Error::BadField("address")),
    };
    let f = Fields::new(rest);
    let msg = match ty {
        b"GGA" => {
            f.need(9)?;
            Msg::Gga(Gga {
                time: time(f.g(0))?,
                lat_udeg: coord(f.g(1), f.g(2), false, "latitude")?,
                lon_udeg: coord(f.g(3), f.g(4), true, "longitude")?,
                quality: uint(f.g(5), 9, "quality")?.map(|v| v as u8),
                sats_used: uint(f.g(6), 99, "satellites")?.map(|v| v as u8),
                hdop: nonneg(f.g(7), 2, "hdop")?,
                alt_mm: metres_mm(f.g(8), "altitude")?,
                geoid_sep_mm: metres_mm(f.g(10), "geoid")?,
            })
        }
        b"RMC" => {
            f.need(9)?;
            Msg::Rmc(Rmc {
                time: time(f.g(0))?,
                valid: status(f.g(1), "status")?,
                lat_udeg: coord(f.g(2), f.g(3), false, "latitude")?,
                lon_udeg: coord(f.g(4), f.g(5), true, "longitude")?,
                speed_mmps: match dec(f.g(6), 3, "speed")? {
                    None => None,
                    Some(v) if v >= 0 => Some(knots_to_mmps(v).ok_or(Error::BadField("speed"))?),
                    Some(_) => return Err(Error::BadField("speed")),
                },
                course_mdeg: course(f.g(7))?,
                date: date(f.g(8))?,
                mode: mode_char(f.g(11)),
            })
        }
        b"GSA" => {
            f.need(17)?;
            let mut g = Gsa {
                auto: match f.g(0) {
                    b"" => None,
                    b"A" => Some(true),
                    b"M" => Some(false),
                    _ => return Err(Error::BadField("mode")),
                },
                fix_type: uint(f.g(1), 3, "fix type")?.map(|v| v as u8),
                pdop: nonneg(f.g(14), 2, "pdop")?,
                hdop: nonneg(f.g(15), 2, "hdop")?,
                vdop: nonneg(f.g(16), 2, "vdop")?,
                ..Gsa::default()
            };
            for i in 0..12 {
                if let Some(p) = uint(f.g(2 + i), 255, "prn")? {
                    g.sats[g.nsats as usize] = p as u8;
                    g.nsats += 1;
                }
            }
            Msg::Gsa(g)
        }
        b"GSV" => {
            f.need(3)?;
            let total = uint(f.g(0), 99, "gsv total")?.ok_or(Error::BadField("gsv total"))? as u8;
            let num = uint(f.g(1), 99, "gsv number")?.ok_or(Error::BadField("gsv number"))? as u8;
            let in_view = uint(f.g(2), 255, "gsv in view")?.unwrap_or(0) as u8;
            let mut sats = [None; 4];
            for (k, slot) in sats.iter_mut().enumerate() {
                let b = 3 + 4 * k;
                if b >= f.n {
                    break;
                }
                let Some(prn) = uint(f.g(b), 255, "prn")? else { continue };
                *slot = Some(Sat {
                    talker: tk.index(),
                    prn: prn as u8,
                    elevation: uint(f.g(b + 1), 90, "elevation")?.map(|v| v as u8),
                    azimuth: uint(f.g(b + 2), 359, "azimuth")?.map(|v| v as u16),
                    snr: uint(f.g(b + 3), 99, "snr")?.map(|v| v as u8),
                });
            }
            Msg::Gsv(Gsv { total_msgs: total, msg_num: num, in_view, sats })
        }
        b"VTG" => {
            f.need(8)?;
            let kn = nonneg(f.g(4), 3, "speed")?.and_then(|v| knots_to_mmps(v as i64));
            let kmh = nonneg(f.g(6), 3, "speed")?.map(|v| (v as u64 * 10 / 36) as u32);
            Msg::Vtg(Vtg { course_mdeg: course(f.g(0))?, speed_mmps: kn.or(kmh), mode: mode_char(f.g(8)) })
        }
        b"GLL" => {
            f.need(6)?;
            Msg::Gll(Gll {
                lat_udeg: coord(f.g(0), f.g(1), false, "latitude")?,
                lon_udeg: coord(f.g(2), f.g(3), true, "longitude")?,
                time: time(f.g(4))?,
                valid: status(f.g(5), "status")?,
                mode: mode_char(f.g(6)),
            })
        }
        _ => Msg::Other,
    };
    Ok(Parsed { talker: Some(tk), msg })
}

// ---------------------------------------------------------------------------------------------------------------
// Aggregate
// ---------------------------------------------------------------------------------------------------------------

/// Everything known about the position, merged from the sentences seen so far.
#[derive(Clone, Debug, Default)]
pub struct Fix {
    /// The latest GGA/RMC/GLL said the position is valid.  False until a valid sentence arrived.
    pub valid: bool,
    /// Last position (kept when the receiver loses the fix; only meaningful once `valid` was true).
    pub lat_udeg: Option<i32>,
    pub lon_udeg: Option<i32>,
    pub alt_mm: Option<i32>,
    pub geoid_sep_mm: Option<i32>,
    pub time: Option<Time>,
    pub date: Option<Date>,
    /// GGA quality indicator.
    pub quality: Option<u8>,
    pub sats_used: Option<u8>,
    /// GSA: 1 = none, 2 = 2D, 3 = 3D
    pub fix_type: Option<u8>,
    pub hdop: Option<u32>,
    pub pdop: Option<u32>,
    pub vdop: Option<u32>,
    pub speed_mmps: Option<u32>,
    pub course_mdeg: Option<u32>,
    /// Satellites in view per talker index (GPS, GLONASS, Galileo, BeiDou, QZSS, combined, other).
    pub in_view: [u8; 7],
    /// Satellites from GSV.
    pub sats: Vec<Sat>,
    /// Sentences merged into this state.
    pub updates: u32,
}

impl Fix {
    pub fn sats_in_view(&self) -> u32 {
        self.in_view.iter().map(|&v| v as u32).sum()
    }

    pub fn update(&mut self, talker: Option<Talker>, msg: &Msg) {
        self.updates = self.updates.wrapping_add(1);
        match msg {
            Msg::Gga(g) => {
                self.quality = g.quality;
                self.valid = g.quality.is_some_and(|q| q > 0) && g.lat_udeg.is_some() && g.lon_udeg.is_some();
                self.set_pos(g.lat_udeg, g.lon_udeg);
                self.time = g.time.or(self.time);
                self.sats_used = g.sats_used.or(self.sats_used);
                self.hdop = g.hdop.or(self.hdop);
                self.alt_mm = g.alt_mm.or(self.alt_mm);
                self.geoid_sep_mm = g.geoid_sep_mm.or(self.geoid_sep_mm);
            }
            Msg::Rmc(r) => {
                self.valid = r.valid == Some(true) && r.lat_udeg.is_some() && r.lon_udeg.is_some() && r.mode != Some(b'N');
                self.set_pos(r.lat_udeg, r.lon_udeg);
                self.time = r.time.or(self.time);
                self.date = r.date.or(self.date);
                if self.valid {
                    self.speed_mmps = r.speed_mmps.or(self.speed_mmps);
                    self.course_mdeg = r.course_mdeg.or(self.course_mdeg);
                }
            }
            Msg::Gll(l) => {
                self.valid = l.valid == Some(true) && l.lat_udeg.is_some() && l.lon_udeg.is_some() && l.mode != Some(b'N');
                self.set_pos(l.lat_udeg, l.lon_udeg);
                self.time = l.time.or(self.time);
            }
            Msg::Gsa(a) => {
                self.fix_type = a.fix_type.or(self.fix_type);
                self.pdop = a.pdop.or(self.pdop);
                self.hdop = a.hdop.or(self.hdop);
                self.vdop = a.vdop.or(self.vdop);
            }
            Msg::Vtg(v) => {
                self.speed_mmps = v.speed_mmps.or(self.speed_mmps);
                self.course_mdeg = v.course_mdeg.or(self.course_mdeg);
            }
            Msg::Gsv(v) => {
                let ti = talker.map_or(6, |t| t.index());
                self.in_view[ti as usize] = v.in_view;
                if v.msg_num <= 1 {
                    self.sats.retain(|s| s.talker != ti);
                }
                for s in v.sats.iter().flatten() {
                    if let Some(old) = self.sats.iter_mut().find(|o| o.talker == s.talker && o.prn == s.prn) {
                        *old = *s;
                    } else if self.sats.len() < MAX_SATS {
                        self.sats.push(*s);
                    }
                }
            }
            Msg::Other => {}
        }
    }

    fn set_pos(&mut self, lat: Option<i32>, lon: Option<i32>) {
        if let (Some(a), Some(o)) = (lat, lon) {
            self.lat_udeg = Some(a);
            self.lon_udeg = Some(o);
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    /// Sentences with a good checksum that parsed (decoded types and `Other`).
    pub ok: u32,
    pub bad_checksum: u32,
    /// Lines with a good checksum (or none) that could not be parsed.
    pub malformed: u32,
}

/// Assembler + aggregate + statistics.
#[derive(Default)]
pub struct Receiver {
    asm: LineAssembler,
    pub fix: Fix,
    pub stats: Stats,
}

impl Receiver {
    /// Feed received bytes; returns how many sentences were merged into `fix`.
    pub fn feed(&mut self, data: &[u8]) -> u32 {
        let mut n = 0;
        let (fix, stats) = (&mut self.fix, &mut self.stats);
        self.asm.feed(data, |line| match parse(line) {
            Ok(p) => {
                stats.ok = stats.ok.saturating_add(1);
                fix.update(p.talker, &p.msg);
                n += 1;
            }
            Err(Error::BadChecksum) => stats.bad_checksum = stats.bad_checksum.saturating_add(1),
            Err(_) => stats.malformed = stats.malformed.saturating_add(1),
        });
        n
    }

    pub fn overlong(&self) -> u32 {
        self.asm.overlong
    }
    pub fn garbage(&self) -> u32 {
        self.asm.garbage
    }

    /// The text of a status file (`age_ms`: time since the last merged sentence, if the caller knows it).
    pub fn render(&self, age_ms: Option<u64>) -> String {
        let f = &self.fix;
        let mut s = String::new();
        let _ = writeln!(s, "fix: {}", if f.valid { "yes" } else { "no" });
        if let Some(q) = f.quality {
            let _ = writeln!(s, "quality: {} ({})", q, quality_name(q));
        }
        if let Some(t) = f.fix_type {
            let _ = writeln!(s, "mode: {}", match t { 2 => "2D", 3 => "3D", _ => "none" });
        }
        if f.valid {
            if let (Some(a), Some(o)) = (f.lat_udeg, f.lon_udeg) {
                let _ = writeln!(s, "latitude: {}", udeg(a));
                let _ = writeln!(s, "longitude: {}", udeg(o));
            }
        }
        if let Some(a) = f.alt_mm {
            let _ = writeln!(s, "altitude_m: {}", milli(a as i64));
        }
        if let Some(t) = f.time {
            let _ = writeln!(s, "time: {:02}:{:02}:{:02}.{:03}", t.hour, t.min, t.sec, t.millis);
        }
        if let Some(d) = f.date {
            let _ = writeln!(s, "date: {:04}-{:02}-{:02}", d.year, d.month, d.day);
        }
        if let Some(n) = f.sats_used {
            let _ = writeln!(s, "satellites_used: {}", n);
        }
        let _ = writeln!(s, "satellites_in_view: {}", f.sats_in_view());
        for (name, v) in [("hdop", f.hdop), ("pdop", f.pdop), ("vdop", f.vdop)] {
            if let Some(v) = v {
                let _ = writeln!(s, "{}: {}.{:02}", name, v / 100, v % 100);
            }
        }
        if let Some(v) = f.speed_mmps {
            let _ = writeln!(s, "speed_mm_s: {}", v);
        }
        if let Some(c) = f.course_mdeg {
            let _ = writeln!(s, "course_deg: {}", milli(c as i64));
        }
        for sat in &f.sats {
            let _ = write!(s, "sat: {} prn {}", talker_name(sat.talker), sat.prn);
            if let Some(v) = sat.elevation {
                let _ = write!(s, " elev {}", v);
            }
            if let Some(v) = sat.azimuth {
                let _ = write!(s, " az {}", v);
            }
            if let Some(v) = sat.snr {
                let _ = write!(s, " snr {}", v);
            }
            s.push('\n');
        }
        let _ = writeln!(s, "sentences_ok: {}", self.stats.ok);
        let _ = writeln!(s, "checksum_errors: {}", self.stats.bad_checksum);
        let _ = writeln!(s, "malformed: {}", self.stats.malformed);
        let _ = writeln!(s, "overlong: {}", self.asm.overlong);
        let _ = writeln!(s, "garbage_bytes: {}", self.asm.garbage);
        if let Some(a) = age_ms {
            let _ = writeln!(s, "age_ms: {}", a);
        }
        s
    }
}

fn talker_name(i: u8) -> &'static str {
    ["GPS", "GLONASS", "Galileo", "BeiDou", "QZSS", "combined", "other"].get(i as usize).copied().unwrap_or("other")
}

pub fn quality_name(q: u8) -> &'static str {
    match q {
        0 => "invalid",
        1 => "GPS",
        2 => "DGPS",
        3 => "PPS",
        4 => "RTK",
        5 => "float RTK",
        6 => "estimated",
        7 => "manual",
        8 => "simulation",
        _ => "unknown",
    }
}

/// Micro-degrees as `[-]d.dddddd`.
pub fn udeg(v: i32) -> String {
    let a = (v as i64).unsigned_abs();
    alloc::format!("{}{}.{:06}", if v < 0 { "-" } else { "" }, a / 1_000_000, a % 1_000_000)
}

/// Thousandths as `[-]n.nnn`.
pub fn milli(v: i64) -> String {
    let a = v.unsigned_abs();
    alloc::format!("{}{}.{:03}", if v < 0 { "-" } else { "" }, a / 1000, a % 1000)
}

#[cfg(test)]
mod tests;
