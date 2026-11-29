// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Text of the scheduler-related /proc files: /proc/PID/stat and /proc/PID/task/TID/stat, the status lines
//! `Cpus_allowed*`, /proc/PID/sched, /proc/stat and /proc/loadavg (docs/scheduler.md).

use crate::arch::cpumask::CpuMask;
use crate::arch::pic;
use crate::task::{self, Process, Thread};
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use core::fmt::Write;
use core::sync::atomic::Ordering;

/// "0-3,8" for every CPU in the mask.
pub fn cpulist(m: &CpuMask) -> String {
    let mut s = String::new();
    let mut i = 0;
    let n = crate::arch::acpi::MAX_CPUS;
    while i < n {
        if !m.test(i) {
            i += 1;
            continue;
        }
        let mut j = i;
        while j + 1 < n && m.test(j + 1) {
            j += 1;
        }
        if !s.is_empty() {
            s.push(',');
        }
        let _ = if i == j { write!(s, "{i}") } else { write!(s, "{i}-{j}") };
        i = j + 1;
    }
    s
}

/// Linux's "%*pb": ceil(nbits/4) hex digits, a comma after every 8 digits.
pub fn cpumap(m: &CpuMask, nbits: usize) -> String {
    let digits = nbits.max(1).div_ceil(4);
    let mut s = String::new();
    for d in (0..digits).rev() {
        let bit = d * 4;
        let nib = (0..4).filter(|k| m.test(bit + k)).fold(0u32, |a, k| a | 1 << k);
        s.push(char::from_digit(nib, 16).unwrap_or('0'));
        if d % 8 == 0 && d != 0 {
            s.push(',');
        }
    }
    s
}

/// The Cpus_allowed / Mems_allowed lines of /proc/PID/status for a thread with affinity `mask`.
pub fn allowed_status(mask: &CpuMask) -> String {
    let n = crate::arch::smp::online();
    let mask = mask.and(&CpuMask::first(n));
    let k = crate::arch::cpuinfo::numa().nodes.len();
    let nodes = CpuMask::first(k);
    format!(
        "Cpus_allowed:\t{}\nCpus_allowed_list:\t{}\nMems_allowed:\t{}\nMems_allowed_list:\t{}\n",
        cpumap(&mask, n),
        cpulist(&mask),
        cpumap(&nodes, k),
        cpulist(&nodes)
    )
}

fn ticks(us: u64) -> u64 {
    us / (1_000_000 / pic::HZ)
}

/// One line of /proc/PID/stat (`thread` None) or /proc/PID/task/TID/stat (`thread` Some), 52 fields.
pub fn stat_line(p: &Process, pid: u32, thread: Option<&Arc<Thread>>, comm: &str, state: char) -> String {
    let main = if thread.is_none() { task::find_thread(pid) } else { None };
    let t = thread.or(main.as_ref());
    let (utime, stime) = match thread {
        Some(t) => t.cpu_times_us(),
        None => {
            let r = p.rusage();
            (r.utime_us, r.stime_us)
        }
    };
    let (cu, cs) = {
        let c = p.children.lock();
        (c.utime_us, c.stime_us)
    };
    let vsize = p.mm.lock().as_ref().map_or(0, |mm| mm.mapped_bytes());
    let rss = p.mm.read().as_ref().map_or(0, |mm| mm.rss_pages().0);
    let nice = t.map_or(0, |t| t.nice());
    let r = p.rusage();
    let mut f: [String; 52] = core::array::from_fn(|_| String::from("0"));
    f[0] = format!("{}", thread.map_or(pid, |t| t.tid));
    f[1] = format!("({comm})");
    f[2] = format!("{state}");
    f[3] = format!("{}", p.ppid.load(Ordering::Relaxed));
    f[4] = format!("{}", p.pgid.load(Ordering::Relaxed));
    f[5] = format!("{}", p.sid.load(Ordering::Relaxed));
    // Fields 7 and 8: the controlling terminal's device number and its foreground group (sudo keys its time stamp on the device,
    // bash and ps use tpgid); 0 and -1 for a process without one.
    match crate::fs::pty::ctty_stat(p.sid.load(Ordering::Relaxed)) {
        Some((dev, fg)) => {
            f[6] = format!("{dev}");
            f[7] = format!("{fg}");
        }
        None => f[7] = String::from("-1"),
    }
    f[9] = format!("{}", r.minflt);
    f[11] = format!("{}", r.majflt);
    f[13] = format!("{}", ticks(utime));
    f[14] = format!("{}", ticks(stime));
    f[15] = format!("{}", ticks(cu));
    f[16] = format!("{}", ticks(cs));
    f[17] = format!("{}", 20 + nice);
    f[18] = format!("{nice}");
    f[19] = format!("{}", p.thread_count());
    f[21] = format!("{}", p.started);
    f[22] = format!("{vsize}");
    f[23] = format!("{rss}");
    f[24] = String::from("18446744073709551615");
    f[37] = String::from("17");
    f[38] = format!("{}", t.map_or(0, |t| t.last_cpu()));
    f[40] = format!("{}", t.map_or(0, |t| t.policy()));
    let mut s = f.join(" ");
    s.push('\n');
    s
}

/// /proc/PID/sched (Linux layout is much longer: the fields that exist here).
pub fn sched_text(t: &Arc<Thread>, comm: &str) -> String {
    let (u, s) = t.cpu_times_us();
    format!(
        "{} ({}, {})\n\
         -------------------------------------------------------------------\n\
         se.vruntime                                  : {:>14}\n\
         se.sum_exec_runtime                          : {:>14}.{:03}\n\
         policy                                       : {:>14}\n\
         prio                                         : {:>14}\n\
         nice                                         : {:>14}\n\
         weight                                       : {:>14}\n\
         last_cpu                                     : {:>14}\n\
         utime_us                                     : {:>14}\n\
         stime_us                                     : {:>14}\n",
        comm,
        t.tid,
        t.proc.pid,
        t.virtual_runtime(),
        (u + s) / 1000,
        (u + s) % 1000,
        t.policy(),
        120 + t.nice(),
        t.nice(),
        t.weight(),
        t.last_cpu(),
        u,
        s
    )
}

/// /proc/stat: the aggregate line and one line per CPU (user nice system idle iowait irq softirq steal guest guest_nice).
pub fn stat_text() -> String {
    let n = crate::arch::smp::online();
    let up = pic::ticks();
    let mut rows = alloc::vec::Vec::new();
    let mut tot = (0u64, 0u64, 0u64, 0u64);
    for i in 0..n {
        let r = crate::task::sched::cpu_jiffies(i, up);
        tot = (tot.0 + r.0, tot.1 + r.1, tot.2 + r.2, tot.3 + r.3);
        rows.push(r);
    }
    let mut text = format!("cpu  {} {} {} {} 0 0 0 0 0 0\n", tot.0, tot.1, tot.2, tot.3);
    for (i, r) in rows.iter().enumerate() {
        let _ = writeln!(text, "cpu{i} {} {} {} {} 0 0 0 0 0 0", r.0, r.1, r.2, r.3);
    }
    let ctxt: u64 = (0..n).map(task::switches).sum();
    let (running, _) = task::run_counts();
    let _ = write!(
        text,
        "intr 0\nctxt {ctxt}\nbtime {}\nprocesses {}\nprocs_running {}\nprocs_blocked 0\n",
        pic::boot_epoch(),
        task::count(),
        running.max(1)
    );
    text
}

/// /proc/loadavg.
pub fn loadavg_text() -> String {
    let (running, total) = task::run_counts();
    format!("{} {}/{} {}\n", crate::task::sched::load_text(), running.max(1), total, task::current().pid)
}
