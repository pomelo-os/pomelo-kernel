// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! The CMOS real-time clock (MC146818 and compatibles) as `/dev/rtc0`,
//! `/sys/class/rtc/rtc0` and the interface `hwclock` expects.
//!
//! Like every driver here it is polled: the RTC interrupt (IRQ 8) stays masked and the timer tick
//! reads status register C, which latches the alarm (AF) and update-ended (UF) flags whether or not
//! their interrupt enables are set.  The tick runs at 100 Hz, so a once-a-second UF is never missed.
//! The periodic interrupt (PIE, 2..8192 Hz) cannot be served that way and is refused.
//!
//! The clock is kept in UTC (like `hwclock --utc`); `settimeofday` is not touched.  Hardware that
//! only has the time-of-day alarm registers (no day/month alarm, as in QEMU and most PCs unless the
//! FADT names them) can only be armed less than 24 hours ahead.
//!
//! Layout of `struct rtc_time`, `struct rtc_wkalrm` and the ioctl numbers: include/uapi/linux/rtc.h.

use crate::drivers::devreg::{self, DeviceInfo};
use crate::errno::*;
use crate::fs::{self, FileObject, POLLIN};
use crate::sync::Spinlock;
use crate::task::Process;
use alloc::string::String;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

const REG_SEC: u8 = 0;
const REG_SEC_ALARM: u8 = 1;
const REG_MIN: u8 = 2;
const REG_MIN_ALARM: u8 = 3;
const REG_HOUR: u8 = 4;
const REG_HOUR_ALARM: u8 = 5;
const REG_WDAY: u8 = 6;
const REG_MDAY: u8 = 7;
const REG_MON: u8 = 8;
const REG_YEAR: u8 = 9;
const REG_A: u8 = 0x0a;
const REG_B: u8 = 0x0b;
const REG_C: u8 = 0x0c;
const REG_D: u8 = 0x0d;
const REG_CENTURY: u8 = 0x32;

const B_SET: u8 = 0x80;
const B_PIE: u8 = 0x40;
const B_AIE: u8 = 0x20;
const B_UIE: u8 = 0x10;
const B_DM: u8 = 0x04; // binary
const B_24H: u8 = 0x02;

const C_AF: u8 = 0x20;
const C_UF: u8 = 0x10;

pub const RTC_IRQF: u64 = 0x80;
pub const RTC_AF: u64 = 0x20;
pub const RTC_UF: u64 = 0x10;

/// The CMOS index/data ports are shared with everything that pokes the NMI mask: one lock.
static CMOS: Spinlock<()> = Spinlock::new(());

fn cmos_read(reg: u8) -> u8 {
    // Safety: ports 0x70/0x71 are the CMOS index/data pair on every PC; bit 7 of the index is the
    // NMI mask, which the boot code keeps masked.
    unsafe {
        crate::arch::cpu::outb(0x70, reg | 0x80);
        crate::arch::cpu::inb(0x71)
    }
}

fn cmos_write(reg: u8, v: u8) {
    // Safety: as for `cmos_read`.
    unsafe {
        crate::arch::cpu::outb(0x70, reg | 0x80);
        crate::arch::cpu::outb(0x71, v);
    }
}

/// `struct rtc_time`: nine ints.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Tm {
    pub sec: i32,
    pub min: i32,
    pub hour: i32,
    pub mday: i32,
    /// 0..11
    pub mon: i32,
    /// Years since 1900.
    pub year: i32,
    pub wday: i32,
    pub yday: i32,
    pub isdst: i32,
}

impl Tm {
    fn to_bytes(self) -> [u8; 36] {
        let mut b = [0u8; 36];
        for (i, v) in [self.sec, self.min, self.hour, self.mday, self.mon, self.year, self.wday, self.yday, self.isdst].iter().enumerate() {
            b[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
        }
        b
    }
    fn from_bytes(b: &[u8]) -> Tm {
        let g = |i: usize| i32::from_le_bytes(b[i * 4..i * 4 + 4].try_into().unwrap());
        Tm { sec: g(0), min: g(1), hour: g(2), mday: g(3), mon: g(4), year: g(5), wday: g(6), yday: g(7), isdst: g(8) }
    }
}

fn is_leap(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

fn days_in_month(y: i64, m: i64) -> i64 {
    match m {
        1 => 28 + is_leap(y) as i64,
        3 | 5 | 8 | 10 => 30,
        _ => 31,
    }
}

/// Days since 1970-01-01 of a civil date (month 1..12).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Seconds since the epoch of a (validated) `Tm`.
pub fn tm_to_epoch(t: &Tm) -> i64 {
    days_from_civil(t.year as i64 + 1900, t.mon as i64 + 1, t.mday as i64) * 86_400 + t.hour as i64 * 3600 + t.min as i64 * 60 + t.sec as i64
}

pub fn epoch_to_tm(e: i64) -> Tm {
    let days = e.div_euclid(86_400);
    let rem = e.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    Tm {
        sec: (rem % 60) as i32,
        min: (rem / 60 % 60) as i32,
        hour: (rem / 3600) as i32,
        mday: d as i32,
        mon: (m - 1) as i32,
        year: (y - 1900) as i32,
        wday: (days + 4).rem_euclid(7) as i32,
        yday: (days - days_from_civil(y, 1, 1)) as i32,
        isdst: 0,
    }
}

/// A fully specified, existing date and time?  (`rtc_valid_tm`)
fn valid(t: &Tm) -> bool {
    let y = t.year as i64 + 1900;
    (1970..=2099).contains(&y)
        && (0..12).contains(&t.mon)
        && t.mday >= 1
        && (t.mday as i64) <= days_in_month(y, t.mon as i64)
        && (0..24).contains(&t.hour)
        && (0..60).contains(&t.min)
        && (0..60).contains(&t.sec)
}

fn bcd2bin(v: u8) -> i32 {
    (v & 0x0f) as i32 + (v >> 4) as i32 * 10
}

fn bin2bcd(v: i32) -> u8 {
    (((v / 10) << 4) | (v % 10)) as u8
}

// ---------------------------------------------------------------------------
// Register model: decoding and encoding (pure, so the self-test can drive it)
// ---------------------------------------------------------------------------

/// Raw register snapshot: seconds, minutes, hours, weekday, day, month, year, century, register B.
#[derive(Clone, Copy, Default, Debug)]
pub struct Raw {
    pub sec: u8,
    pub min: u8,
    pub hour: u8,
    pub wday: u8,
    pub mday: u8,
    pub mon: u8,
    pub year: u8,
    pub century: u8,
    pub b: u8,
}

fn dec(v: u8, b: u8) -> i32 {
    if b & B_DM != 0 { v as i32 } else { bcd2bin(v) }
}

fn enc(v: i32, b: u8) -> u8 {
    if b & B_DM != 0 { v as u8 } else { bin2bcd(v) }
}

fn dec_hour(h: u8, b: u8) -> i32 {
    if b & B_24H != 0 {
        dec(h, b)
    } else {
        let pm = h & 0x80 != 0;
        let v = dec(h & 0x7f, b) % 12;
        v + if pm { 12 } else { 0 }
    }
}

fn enc_hour(h: i32, b: u8) -> u8 {
    if b & B_24H != 0 {
        enc(h, b)
    } else {
        let pm = h >= 12;
        let h12 = if h % 12 == 0 { 12 } else { h % 12 };
        enc(h12, b) | if pm { 0x80 } else { 0 }
    }
}

/// Decode raw registers.  The century register is trusted only if it decodes to 19..=21.
pub fn decode(r: &Raw) -> Option<Tm> {
    let b = r.b;
    let yy = dec(r.year, b);
    let cent = dec(r.century, b);
    let year = if (19..=21).contains(&cent) { cent * 100 + yy } else { 2000 + yy };
    let t = Tm { sec: dec(r.sec, b), min: dec(r.min, b), hour: dec_hour(r.hour, b), mday: dec(r.mday, b), mon: dec(r.mon, b) - 1, year: year - 1900, wday: 0, yday: 0, isdst: 0 };
    if !(0..12).contains(&t.mon) || t.mday < 1 || t.mday > 31 || t.hour > 23 || t.min > 59 || t.sec > 59 {
        return None;
    }
    let mut full = epoch_to_tm(tm_to_epoch(&t));
    full.isdst = 0;
    Some(full)
}

pub fn encode(t: &Tm, b: u8, with_century: bool) -> Raw {
    let y = t.year + 1900;
    Raw {
        sec: enc(t.sec, b),
        min: enc(t.min, b),
        hour: enc_hour(t.hour, b),
        wday: enc(t.wday + 1, b),
        mday: enc(t.mday, b),
        mon: enc(t.mon + 1, b),
        year: enc(y % 100, b),
        century: if with_century { enc(y / 100, b) } else { 0 },
        b,
    }
}

// ---------------------------------------------------------------------------
// The device
// ---------------------------------------------------------------------------

struct State {
    present: bool,
    /// The century register held something sane when we looked.
    century: bool,
    /// Software view of the interrupt enables (hardware B register bits).
    aie: bool,
    uie: bool,
    /// Accumulated event data for `read()`: low byte flags, upper bits a count.
    data: u64,
    /// Alarm as last set (time of day), and the full wake time of the last WKALM_SET.
    alarm: Tm,
    wake_enabled: bool,
}

static STATE: Spinlock<State> = Spinlock::new(State { present: false, century: false, aie: false, uie: false, data: 0, alarm: Tm { sec: -1, min: -1, hour: -1, mday: -1, mon: -1, year: -1, wday: -1, yday: -1, isdst: -1 }, wake_enabled: false });
/// Somebody wants events: the tick must read register C.
static WATCH: AtomicBool = AtomicBool::new(false);
static OPENS: AtomicU64 = AtomicU64::new(0);

/// Read the clock consistently: wait out an update, read twice until stable.
fn read_raw() -> Raw {
    let _g = CMOS.lock();
    let mut last = Raw::default();
    for _ in 0..8 {
        let mut spins = 0;
        while cmos_read(REG_A) & 0x80 != 0 && spins < 100_000 {
            spins += 1;
        }
        let now = Raw { sec: cmos_read(REG_SEC), min: cmos_read(REG_MIN), hour: cmos_read(REG_HOUR), wday: cmos_read(REG_WDAY), mday: cmos_read(REG_MDAY), mon: cmos_read(REG_MON), year: cmos_read(REG_YEAR), century: cmos_read(REG_CENTURY), b: cmos_read(REG_B) };
        let same = (now.sec, now.min, now.hour, now.mday, now.mon, now.year) == (last.sec, last.min, last.hour, last.mday, last.mon, last.year);
        last = now;
        if same {
            break;
        }
    }
    last
}

pub fn read_time() -> Result<Tm, Errno> {
    if !STATE.lock().present {
        return Err(ENODEV);
    }
    let raw = read_raw();
    decode(&raw).ok_or_else(|| {
        println!("rtc: unusable registers {:x?}", raw);
        EINVAL
    })
}

/// Program the clock (`hwclock -w`): the SET bit stops updates while the registers are written.
pub fn set_time(t: &Tm) -> Result<(), Errno> {
    let century = {
        let st = STATE.lock();
        if !st.present {
            return Err(ENODEV);
        }
        st.century
    };
    let mut t = *t;
    if !valid(&t) || (!century && t.year + 1900 > 2099) {
        return Err(EINVAL);
    }
    t.wday = epoch_to_tm(tm_to_epoch(&t)).wday;
    let _g = CMOS.lock();
    let b = cmos_read(REG_B);
    let r = encode(&t, b, century);
    cmos_write(REG_B, b | B_SET);
    cmos_write(REG_SEC, r.sec);
    cmos_write(REG_MIN, r.min);
    cmos_write(REG_HOUR, r.hour);
    cmos_write(REG_WDAY, r.wday);
    cmos_write(REG_MDAY, r.mday);
    cmos_write(REG_MON, r.mon);
    cmos_write(REG_YEAR, r.year);
    if century {
        cmos_write(REG_CENTURY, r.century);
    }
    cmos_write(REG_B, b & !B_SET);
    Ok(())
}

/// Write the alarm registers; negative fields are "don't care" (0xff).
fn write_alarm(t: &Tm) {
    let _g = CMOS.lock();
    let b = cmos_read(REG_B);
    let any = |v: i32| v < 0;
    let (s, m, h) = (if any(t.sec) { 0xff } else { enc(t.sec, b) }, if any(t.min) { 0xff } else { enc(t.min, b) }, if any(t.hour) { 0xff } else { enc_hour(t.hour, b) });
    // Disable the alarm while the three registers are inconsistent, and drop a stale AF.
    cmos_write(REG_B, b & !B_AIE);
    cmos_write(REG_SEC_ALARM, s);
    cmos_write(REG_MIN_ALARM, m);
    cmos_write(REG_HOUR_ALARM, h);
    let _ = cmos_read(REG_C);
    cmos_write(REG_B, b);
}

fn read_alarm() -> Tm {
    let _g = CMOS.lock();
    let b = cmos_read(REG_B);
    let get = |r: u8, hour: bool| {
        let v = cmos_read(r);
        if v & 0xc0 == 0xc0 {
            -1
        } else if hour {
            dec_hour(v, b)
        } else {
            dec(v, b)
        }
    };
    Tm { sec: get(REG_SEC_ALARM, false), min: get(REG_MIN_ALARM, false), hour: get(REG_HOUR_ALARM, true), mday: -1, mon: -1, year: -1, wday: -1, yday: -1, isdst: -1 }
}

fn set_irq_bits(aie: Option<bool>, uie: Option<bool>) {
    let mut st = STATE.lock();
    if let Some(a) = aie {
        st.aie = a;
    }
    if let Some(u) = uie {
        st.uie = u;
    }
    let (a, u) = (st.aie, st.uie);
    drop(st);
    {
        let _g = CMOS.lock();
        let mut b = cmos_read(REG_B);
        // The interrupt output stays masked at the PIC, but the enables gate the status flags that
        // some chipsets only latch when enabled, and they let the alarm wake the machine.
        b = (b & !(B_AIE | B_UIE | B_PIE)) | if a { B_AIE } else { 0 } | if u { B_UIE } else { 0 };
        cmos_write(REG_B, b);
        let _ = cmos_read(REG_C);
    }
    WATCH.store(a || u || OPENS.load(Ordering::Relaxed) > 0, Ordering::Relaxed);
}

/// Timer tick: collect alarm and update flags.
pub fn on_tick() {
    if !WATCH.load(Ordering::Relaxed) {
        return;
    }
    let c = {
        let _g = CMOS.lock();
        cmos_read(REG_C)
    };
    let mut flags = 0u64;
    let mut st = STATE.lock();
    if c & C_AF != 0 && st.aie {
        flags |= RTC_AF;
    }
    if c & C_UF != 0 && st.uie {
        flags |= RTC_UF;
    }
    if flags != 0 {
        // The word `read()` returns (rtc_handle_legacy_irq): flags in the low byte, event count above.
        st.data = ((st.data & !0xff) + (1 << 8)) | (st.data & 0xff) | RTC_IRQF | flags;
        st.wake_enabled = st.wake_enabled && flags & RTC_AF == 0;
        drop(st);
        fs::notify();
    }
}

pub struct RtcFile;

fn root_only() -> Result<(), Errno> {
    if crate::task::current().cred.lock().euid != 0 {
        return Err(EACCES);
    }
    Ok(())
}

pub fn open(flags: u32, path: String) -> Result<Arc<fs::File>, Errno> {
    if !STATE.lock().present {
        return Err(ENODEV);
    }
    root_only()?; // node mode 0660 root:root
    OPENS.fetch_add(1, Ordering::Relaxed);
    // Whoever opens the device starts with a clean event word (Linux: rtc_dev_open).
    STATE.lock().data = 0;
    Ok(fs::File::object_at(Arc::new(RtcFile), flags, path))
}

impl Drop for RtcFile {
    fn drop(&mut self) {
        if OPENS.fetch_sub(1, Ordering::Relaxed) == 1 {
            // Last close: interrupts off, as in Linux (rtc_dev_release -> rtc_irq_set_state(0)).
            set_irq_bits(Some(false), Some(false));
        }
    }
}

impl FileObject for RtcFile {
    fn read(&self, out: &mut [u8], nonblock: bool) -> Result<usize, Errno> {
        // Native: one `unsigned long`.  A 4-byte buffer is the 32-bit ABI.
        if out.len() < 4 {
            return Err(EINVAL);
        }
        loop {
            let d = {
                let mut st = STATE.lock();
                let d = st.data;
                if d & 0xff != 0 {
                    st.data = 0;
                }
                d
            };
            if d & 0xff != 0 {
                if out.len() >= 8 {
                    out[..8].copy_from_slice(&d.to_le_bytes());
                    return Ok(8);
                }
                out[..4].copy_from_slice(&(d as u32).to_le_bytes());
                return Ok(4);
            }
            if nonblock {
                return Err(EAGAIN);
            }
            if crate::task::signal::pending() {
                return Err(EINTR);
            }
            fs::POLL_WQ.sleep_until(Some(crate::arch::pic::ticks() + 1));
        }
    }

    fn poll(&self) -> u32 {
        if STATE.lock().data & 0xff != 0 {
            POLLIN
        } else {
            0
        }
    }

    fn mode(&self) -> u32 {
        0o020660
    }

    fn rdev(&self) -> u64 {
        RDEV
    }

    fn label(&self) -> &'static str {
        "/dev/rtc0"
    }

    fn ioctl(&self, p: &Process, request: u64, arg: u64) -> Option<Result<u64, Errno>> {
        let req = request as u32;
        if (req >> 8) & 0xff != b'p' as u32 {
            return None;
        }
        Some(rtc_ioctl(p, req, arg))
    }

    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

pub const RDEV: u64 = (252 << 8) | 0;

const fn io(dir: u32, nr: u8, size: u32) -> u32 {
    dir << 30 | size << 16 | (b'p' as u32) << 8 | nr as u32
}
const AIE_ON: u32 = io(0, 1, 0);
const AIE_OFF: u32 = io(0, 2, 0);
const UIE_ON: u32 = io(0, 3, 0);
const UIE_OFF: u32 = io(0, 4, 0);
const PIE_ON: u32 = io(0, 5, 0);
const PIE_OFF: u32 = io(0, 6, 0);
const WIE_ON: u32 = io(0, 0x0f, 0);
const WIE_OFF: u32 = io(0, 0x10, 0);
const ALM_SET: u32 = io(1, 7, 36);
const ALM_READ: u32 = io(2, 8, 36);
const RD_TIME: u32 = io(2, 9, 36);
const SET_TIME: u32 = io(1, 0x0a, 36);
const IRQP_READ: u32 = io(2, 0x0b, 8);
const IRQP_SET: u32 = io(1, 0x0c, 8);
const EPOCH_READ: u32 = io(2, 0x0d, 8);
const EPOCH_SET: u32 = io(1, 0x0e, 8);
const WKALM_SET: u32 = io(1, 0x0f, 40);
const WKALM_RD: u32 = io(2, 0x10, 40);
const VL_READ: u32 = io(2, 0x13, 4);
const VL_CLR: u32 = io(0, 0x14, 0);

fn rtc_ioctl(p: &Process, req: u32, arg: u64) -> Result<u64, Errno> {
    use crate::syscall::{uread, uwrite};
    match req {
        RD_TIME => {
            let t = read_time()?;
            uwrite(p, arg, &t.to_bytes())?;
        }
        SET_TIME => {
            root_only()?; // CAP_SYS_TIME
            let mut b = [0u8; 36];
            uread(p, arg, &mut b)?;
            set_time(&Tm::from_bytes(&b))?;
        }
        ALM_READ => {
            let mut t = read_alarm();
            // Fill the date from today so tools see a complete time (Linux does the same).
            if let Ok(now) = read_time() {
                t.mday = now.mday;
                t.mon = now.mon;
                t.year = now.year;
            }
            uwrite(p, arg, &t.to_bytes())?;
        }
        ALM_SET => {
            root_only()?;
            let mut b = [0u8; 36];
            uread(p, arg, &mut b)?;
            let t = Tm::from_bytes(&b);
            // -1 = don't care; anything else must be a valid time of day.
            if (t.sec != -1 && !(0..60).contains(&t.sec)) || (t.min != -1 && !(0..60).contains(&t.min)) || (t.hour != -1 && !(0..24).contains(&t.hour)) {
                return Err(EINVAL);
            }
            STATE.lock().alarm = t;
            write_alarm(&t);
        }
        AIE_ON | AIE_OFF => {
            root_only()?;
            set_irq_bits(Some(req == AIE_ON), None);
        }
        UIE_ON | UIE_OFF => {
            root_only()?;
            set_irq_bits(None, Some(req == UIE_ON));
        }
        WIE_ON | WIE_OFF => {}
        PIE_ON | IRQP_SET => return Err(EINVAL), // periodic interrupts need IRQ 8, which stays masked
        PIE_OFF => {}
        IRQP_READ => uwrite(p, arg, &64u64.to_le_bytes())?,
        EPOCH_READ => uwrite(p, arg, &1900u64.to_le_bytes())?,
        EPOCH_SET => {}
        WKALM_SET => {
            root_only()?;
            let mut b = [0u8; 40];
            uread(p, arg, &mut b)?;
            let enabled = b[0] != 0;
            let t = Tm::from_bytes(&b[4..40]);
            set_wake(enabled, &t)?;
        }
        WKALM_RD => {
            let (enabled, mut t) = {
                let st = STATE.lock();
                (st.wake_enabled, st.alarm)
            };
            if let Ok(now) = read_time() {
                if t.mday < 0 {
                    t.mday = now.mday;
                    t.mon = now.mon;
                    t.year = now.year;
                }
            } else {
                t = read_alarm();
            }
            let mut b = [0u8; 40];
            b[0] = enabled as u8;
            b[1] = (STATE.lock().data & RTC_AF != 0) as u8;
            b[4..40].copy_from_slice(&t.to_bytes());
            uwrite(p, arg, &b)?;
        }
        VL_READ => {
            // Bit 7 of register D (VRT) clear: the battery is gone and the time is garbage.
            let vrt = { let _g = CMOS.lock(); cmos_read(REG_D) } & 0x80 != 0;
            uwrite(p, arg, &(if vrt { 0u32 } else { 1u32 }).to_le_bytes())?;
        }
        VL_CLR => {}
        _ => return Err(ENOTTY),
    }
    Ok(0)
}

/// Arm (or disarm) the wake alarm for an absolute time that must lie less than 24 h ahead.
fn set_wake(enabled: bool, t: &Tm) -> Result<(), Errno> {
    if !enabled {
        STATE.lock().wake_enabled = false;
        set_irq_bits(Some(false), None);
        return Ok(());
    }
    let now = read_time()?;
    // A wildcard date means "the next time this time of day comes".
    let mut target = *t;
    if t.year < 0 || t.mon < 0 || t.mday < 1 {
        target.year = now.year;
        target.mon = now.mon;
        target.mday = now.mday;
    }
    if !valid(&target) {
        return Err(EINVAL);
    }
    let (n, a) = (tm_to_epoch(&now), tm_to_epoch(&target));
    if a < n || a - n >= 86_400 {
        return Err(EINVAL); // no day/month alarm registers: only the next 24 hours
    }
    STATE.lock().alarm = target;
    write_alarm(&Tm { sec: target.sec, min: target.min, hour: target.hour, ..target });
    STATE.lock().wake_enabled = true;
    set_irq_bits(Some(true), None);
    Ok(())
}

/// `/sys/class/rtc/rtc0/wakealarm`: "" when disarmed, else the epoch second.
fn wake_text() -> String {
    let st = STATE.lock();
    if st.wake_enabled { alloc::format!("{}", tm_to_epoch(&st.alarm)) } else { String::new() }
}

/// Writing `+N` (seconds from now) or an absolute epoch second arms the alarm; `0` or empty disarms.
fn wake_set(s: &str) -> Result<(), Errno> {
    if s.is_empty() || s == "0" {
        return set_wake(false, &Tm::default());
    }
    let now = tm_to_epoch(&read_time()?);
    let at = if let Some(rel) = s.strip_prefix('+') { now + rel.parse::<i64>().map_err(|_| EINVAL)?.max(1) } else { s.parse::<i64>().map_err(|_| EINVAL)? };
    if at <= now {
        return Err(EINVAL);
    }
    set_wake(true, &epoch_to_tm(at))
}

/// Find the clock and publish it.
pub fn init() {
    // A working RTC has VRT set; a missing one reads all ones or all zeros everywhere.
    let (a, d) = {
        let _g = CMOS.lock();
        (cmos_read(REG_A), cmos_read(REG_D))
    };
    if a == 0xff && d == 0xff {
        return;
    }
    let century = {
        let _g = CMOS.lock();
        let b = cmos_read(REG_B);
        (19..=21).contains(&dec(cmos_read(REG_CENTURY), b))
    };
    {
        let mut st = STATE.lock();
        st.present = true;
        st.century = century;
    }
    // Interrupt enables are ours to manage: start with all off and the flags cleared.
    set_irq_bits(Some(false), Some(false));
    let now = read_time().map(|t| alloc::format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02}", t.year + 1900, t.mon + 1, t.mday, t.hour, t.min, t.sec)).unwrap_or_else(|_| "invalid".into());
    let b = { let _g = CMOS.lock(); cmos_read(REG_B) };
    println!("rtc: CMOS clock {} UTC ({}, {}h, century register {}, VRT {})", now, if b & B_DM != 0 { "binary" } else { "BCD" }, if b & B_24H != 0 { 24 } else { 12 }, if century { "used" } else { "absent" }, if d & 0x80 != 0 { "ok" } else { "LOW BATTERY" });
    let info = DeviceInfo::new("/devices/platform/rtc_cmos/rtc/rtc0", "rtc")
        .node("rtc0", 252, 0, false, 0o660, 0)
        .attr("name", "rtc_cmos")
        .attr("hctosys", "1")
        .attr("max_user_freq", "64")
        .attr("offset", "0")
        .dynattr("date", || read_time().map(|t| alloc::format!("{:04}-{:02}-{:02}", t.year + 1900, t.mon + 1, t.mday)).unwrap_or_default())
        .dynattr("time", || read_time().map(|t| alloc::format!("{:02}:{:02}:{:02}", t.hour, t.min, t.sec)).unwrap_or_default())
        .dynattr("since_epoch", || read_time().map(|t| alloc::format!("{}", tm_to_epoch(&t))).unwrap_or_default())
        .rwattr("wakealarm", wake_text, wake_set);
    devreg::register(info);
}

/// `rtc.selftest=1`: the register model (BCD and binary, 12 and 24 hour, century) and the civil-date
/// arithmetic, without touching the hardware.
pub fn selftest() {
    let mut fail = 0;
    let mut check = |ok: bool, what: &str| {
        println!("rtc-selftest: {} {}", if ok { "ok  " } else { "FAIL" }, what);
        if !ok {
            fail += 1;
        }
    };
    let samples = [0i64, 951_782_400 /* 2000-02-29 */, 1_700_000_000, 4_102_444_799 /* 2099-12-31 23:59:59 */, 1_234_567_890, 86_399];
    check(samples.iter().all(|&e| tm_to_epoch(&epoch_to_tm(e)) == e), "epoch <-> civil date round trip");
    let t = epoch_to_tm(1_700_000_000);
    check((t.year, t.mon, t.mday, t.hour, t.min, t.sec, t.wday, t.yday) == (123, 10, 14, 22, 13, 20, 2, 317), "2023-11-14 22:13:20 UTC, a Tuesday, day 317");
    for &(b, name) in &[(B_24H, "BCD 24 h"), (B_24H | B_DM, "binary 24 h"), (0, "BCD 12 h"), (B_DM, "binary 12 h")] {
        let mut ok = true;
        for &e in &samples {
            let t = epoch_to_tm(e);
            if t.year + 1900 < 1970 {
                continue;
            }
            let raw = encode(&t, b, true);
            ok &= decode(&raw).map(|d| (d.sec, d.min, d.hour, d.mday, d.mon, d.year) == (t.sec, t.min, t.hour, t.mday, t.mon, t.year)).unwrap_or(false);
        }
        check(ok, name);
    }
    let raw = encode(&epoch_to_tm(1_700_000_000), 0, true);
    check(raw.hour == 0x80 | 0x10 && raw.year == 0x23 && raw.century == 0x20, "12 h BCD encoding: 22:xx is 10 PM, bit 7 set");
    // Century register absent (garbage): the year is taken as 20xx.
    let mut raw = encode(&epoch_to_tm(1_700_000_000), B_24H, false);
    raw.century = 0xff;
    check(decode(&raw).map(|d| d.year) == Some(123), "garbage century register is ignored");
    // Hostile register contents decode to None, not to a panic.
    let bad = Raw { sec: 0x99, min: 0x61, hour: 0x25, wday: 0, mday: 0x32, mon: 0x13, year: 0xaa, century: 0x20, b: B_24H };
    check(decode(&bad).is_none(), "out-of-range registers are rejected");
    check(!valid(&Tm { sec: 0, min: 0, hour: 0, mday: 31, mon: 3, year: 120, ..Tm::default() }) && !valid(&Tm { sec: 0, min: 0, hour: 0, mday: 29, mon: 1, year: 123, ..Tm::default() }) && valid(&Tm { sec: 0, min: 0, hour: 0, mday: 29, mon: 1, year: 124, ..Tm::default() }), "date validation: April 31 and Feb 29 2023 refused, Feb 29 2024 accepted");
    println!("rtc-selftest: {}", if fail == 0 { "PASSED" } else { "FAILED" });
}

pub fn boot_args(cmdline: &str) {
    if cmdline.split_ascii_whitespace().any(|w| w == "rtc.selftest=1") {
        selftest();
    }
}

/// Is a wake alarm armed (and not yet fired)?  The tick handler disarms it when the alarm flag shows up.
pub fn wake_armed() -> bool {
    STATE.lock().wake_enabled
}

/// System resume: the chipset may have cleared the interrupt-enable bits; write them again.
pub fn pm_resume() {
    let (a, u) = {
        let st = STATE.lock();
        (st.aie, st.uie)
    };
    if STATE.lock().present {
        set_irq_bits(Some(a), Some(u));
    }
}
