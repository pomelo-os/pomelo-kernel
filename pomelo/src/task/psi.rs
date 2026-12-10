//! Pressure stall information: /proc/pressure/cpu (the format of Linux's PSI).
//!
//! "some" is the share of time during which at least one runnable thread was waiting for a CPU.  It is sampled at the
//! timer tick (the queue is looked at once per tick, the time since the previous tick is charged to the state seen), so
//! the totals are statistical, not exact; the averages are the usual 10, 60 and 300 second exponential windows, updated
//! every 2 seconds.  There is no memory or io file: this kernel does not reclaim or swap (no memory stall exists) and
//! its disk I/O is polled by the driver (no thread blocks on it), so there is nothing true to report for them.
use core::sync::atomic::{AtomicU64, Ordering};

const PERIOD_NS: u64 = 2_000_000_000;
/// exp(-2/10), exp(-2/60), exp(-2/300) in 11-bit fixed point.
const EXP: [u64; 3] = [1676, 1981, 2034];

static LAST_NS: AtomicU64 = AtomicU64::new(0);
static TOTAL_NS: AtomicU64 = AtomicU64::new(0);
static PERIOD_STALL_NS: AtomicU64 = AtomicU64::new(0);
static PERIOD_START_NS: AtomicU64 = AtomicU64::new(0);
/// The averages in hundredths of a percent.
static AVG: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];

/// Charge the time since the last call to the state seen now.  Called from the timer tick of one CPU.
pub fn sample(now_ns: u64, waiting: bool) {
    let last = LAST_NS.swap(now_ns, Ordering::Relaxed);
    if last == 0 {
        PERIOD_START_NS.store(now_ns, Ordering::Relaxed);
        return;
    }
    let dt = now_ns.saturating_sub(last);
    if waiting {
        TOTAL_NS.fetch_add(dt, Ordering::Relaxed);
        PERIOD_STALL_NS.fetch_add(dt, Ordering::Relaxed);
    }
    let start = PERIOD_START_NS.load(Ordering::Relaxed);
    let len = now_ns.saturating_sub(start);
    if len >= PERIOD_NS {
        let stall = PERIOD_STALL_NS.swap(0, Ordering::Relaxed).min(len);
        PERIOD_START_NS.store(now_ns, Ordering::Relaxed);
        let x = stall * 10_000 / len;
        for (a, e) in AVG.iter().zip(EXP) {
            let old = a.load(Ordering::Relaxed);
            a.store((old * e + x * (2048 - e)) / 2048, Ordering::Relaxed);
        }
    }
}

/// The text of /proc/pressure/cpu.
pub fn cpu_text() -> alloc::string::String {
    let a = |i: usize| AVG[i].load(Ordering::Relaxed);
    alloc::format!(
        "some avg10={}.{:02} avg60={}.{:02} avg300={}.{:02} total={}\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n",
        a(0) / 100,
        a(0) % 100,
        a(1) / 100,
        a(1) % 100,
        a(2) / 100,
        a(2) % 100,
        TOTAL_NS.load(Ordering::Relaxed) / 1000
    )
}
