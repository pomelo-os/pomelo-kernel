// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
// Group m30 of ktest (included by ktest.rs with `include!`): network DoS hardening.
//
// * `ktest m30`: the guest's NIC is wired to tools/arm64-netdos-host.py (QEMU `-netdev dgram`), which forges frames from many
//   source addresses.  The guest runs a TCP server and asks the host for load phases (UDP "phase NAME" to 10.0.2.2:9000);
//   after each phase it compares the counters of /proc/net/netstat and checks the caps.
// * `ktest m30b <host tcp port> <host udp port>`: throughput / latency numbers over QEMU user networking (no checks beyond
//   data integrity); the same program is run against the baseline kernel for the before / after comparison.

use std::collections::HashMap;

static M30_RESETS: AtomicU32 = AtomicU32::new(0);
static M30_TIMEDOUT: AtomicU32 = AtomicU32::new(0);
static M30_MAX_HALF_OPEN: AtomicU64 = AtomicU64::new(0);
static M30_MAX_CONNS: AtomicU64 = AtomicU64::new(0);
static M30_MAX_SYNRCVD: AtomicU64 = AtomicU64::new(0);

fn m30_stat() -> HashMap<String, u64> {
    let t = std::fs::read_to_string("/proc/net/netstat").unwrap_or_default();
    t.lines().filter_map(|l| {
        let mut w = l.split_whitespace();
        Some((w.next()?.to_string(), w.next()?.parse().ok()?))
    }).collect()
}

fn m30_sockaddr(ip: [u8; 4]) -> [u8; 16] {
    let mut a = [0u8; 16];
    a[..2].copy_from_slice(&2u16.to_le_bytes());
    a[4..8].copy_from_slice(&ip);
    a
}

fn m30_ifconfig_static(fd: u64) {
    let mut ifr = [0u8; 40];
    ifr[..4].copy_from_slice(b"eth0");
    ifr[16..32].copy_from_slice(&m30_sockaddr([10, 0, 2, 15]));
    checkv("m30: SIOCSIFADDR 10.0.2.15", unsafe { sys(29, fd, 0x8916, ifr.as_mut_ptr() as u64, 0, 0, 0) }, 0);
    ifr[16..32].copy_from_slice(&m30_sockaddr([255, 255, 255, 0]));
    checkv("m30: SIOCSIFNETMASK", unsafe { sys(29, fd, 0x891c, ifr.as_mut_ptr() as u64, 0, 0, 0) }, 0);
    let mut rt = [0u8; 64];
    rt[24..40].copy_from_slice(&m30_sockaddr([10, 0, 2, 2]));
    rt[56..58].copy_from_slice(&3u16.to_le_bytes());
    checkv("m30: SIOCADDRT default via 10.0.2.2", unsafe { sys(29, fd, 0x890b, rt.as_mut_ptr() as u64, 0, 0, 0) }, 0);
    ifr[16..18].copy_from_slice(&1u16.to_le_bytes());
    checkv("m30: SIOCSIFFLAGS UP", unsafe { sys(29, fd, 0x8914, ifr.as_mut_ptr() as u64, 0, 0, 0) }, 0);
}

/// Ask the host for a phase and wait for its "done" line; returns its key=value pairs.
fn m30_phase(ctl: &std::net::UdpSocket, name: &str, extra: &str) -> HashMap<String, String> {
    use std::time::{Duration, Instant};
    let msg = format!("phase {name} {extra}");
    ctl.send_to(msg.trim_end().as_bytes(), "10.0.2.2:9000").ok();
    let t0 = Instant::now();
    let mut b = [0u8; 1024];
    let mut res = HashMap::new();
    while t0.elapsed() < Duration::from_secs(120) {
        if let Ok((n, _)) = ctl.recv_from(&mut b) {
            let s = String::from_utf8_lossy(&b[..n]).to_string();
            let mut w = s.split_whitespace();
            if w.next() == Some("done") && w.next() == Some(name) {
                for kv in w {
                    if let Some((k, v)) = kv.split_once('=') {
                        res.insert(k.to_string(), v.to_string());
                    }
                }
                res.insert("ok".into(), "1".into());
                break;
            }
        }
    }
    println!("ktest: info: phase {name} ({:.1}s): {:?}", t0.elapsed().as_secs_f32(), { let mut v: Vec<_> = res.iter().collect(); v.sort(); v });
    res
}

fn m30_num(r: &HashMap<String, String>, k: &str) -> i64 {
    r.get(k).and_then(|v| v.parse().ok()).unwrap_or(-1)
}

fn m30_delta(a: &HashMap<String, u64>, b: &HashMap<String, u64>, k: &str) -> i64 {
    b.get(k).copied().unwrap_or(0) as i64 - a.get(k).copied().unwrap_or(0) as i64
}

fn m30_memfree() -> u64 {
    let t = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
    t.lines().find(|l| l.starts_with("MemFree:")).and_then(|l| l.split_whitespace().nth(1)?.parse().ok()).unwrap_or(0)
}

fn m30_synrcvd() -> u64 {
    // /proc/net/tcp: st column 03 = SYN_RECV
    std::fs::read_to_string("/proc/net/tcp").unwrap_or_default().lines().skip(1).filter(|l| l.split_whitespace().nth(3) == Some("03")).count() as u64
}

fn m30_server() {
    use std::net::TcpListener;
    use std::os::fd::AsRawFd;
    let l = TcpListener::bind("0.0.0.0:7777").unwrap();
    // a small backlog on purpose: SYN queue cap = max(8, backlog)
    unsafe { sys(201, l.as_raw_fd() as u64, 16, 0, 0, 0, 0) };
    std::thread::spawn(move || {
        for c in l.incoming() {
            let Ok(mut c) = c else { continue };
            std::thread::spawn(move || {
                let mut buf = [0u8; 256];
                loop {
                    match c.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            if buf[..n].starts_with(b"hello") {
                                let _ = c.write_all(b"olleh");
                            }
                        }
                        Err(e) => {
                            match e.raw_os_error() {
                                Some(104) => { M30_RESETS.fetch_add(1, Ordering::Relaxed); }
                                Some(110) => { M30_TIMEDOUT.fetch_add(1, Ordering::Relaxed); }
                                _ => {}
                            }
                            break;
                        }
                    }
                }
            });
        }
    });
}

fn m30() {
    use std::net::UdpSocket;
    use std::os::fd::AsRawFd;
    use std::time::{Duration, Instant};
    let ctl = UdpSocket::bind("0.0.0.0:9001").unwrap();
    ctl.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
    m30_ifconfig_static(ctl.as_raw_fd() as u64);
    let mut hi = false;
    let t0 = Instant::now();
    while t0.elapsed() < Duration::from_secs(30) && !hi {
        ctl.send_to(b"hello", "10.0.2.2:9000").ok();
        let mut b = [0u8; 64];
        if let Ok((n, _)) = ctl.recv_from(&mut b) {
            hi = &b[..n] == b"hi";
        }
    }
    check("m30: the L2 peer answers (ARP + UDP through the static configuration)", hi);
    if !hi {
        return;
    }
    // ---- credentials and limits that need no load
    let st = m30_stat();
    check("m30: /proc/net/netstat is readable by root and lists the counters", st.contains_key("cookies_sent") && st.contains_key("syn_queue_overflow") && st.contains_key("limit_half_open"));
    let unpriv = fork_run(|| {
        unsafe { sys(146, 1000, 0, 0, 0, 0, 0) }; // setuid(1000)
        let raw = unsafe { sys(198, 2, 3, 1, 0, 0, 0) };
        let ping = unsafe { sys(198, 2, 2, 1, 0, 0, 0) };
        let rd = std::fs::read_to_string("/proc/net/netstat");
        let mut code = 0;
        if raw != -1 { code |= 1; } // raw ICMP socket for a normal user must be EPERM
        if ping < 0 { code |= 2; } // the datagram "ping" socket stays available
        if rd.is_ok() { code |= 4; } // netstat is root only
        code
    });
    checkv("m30: non-root: raw ICMP socket is EPERM, ping socket works, /proc/net/netstat is unreadable", unpriv, 0);
    let root_raw = s3(198, 2, 3, 1);
    check("m30: root may open a raw ICMP socket", root_raw >= 0);
    if root_raw >= 0 {
        unsafe { sys(57, root_raw as u64, 0, 0, 0, 0, 0) };
    }
    check("m30: raw_denied counter moved", m30_stat().get("raw_denied").copied().unwrap_or(0) >= 1);

    m30_server();
    std::thread::sleep(Duration::from_millis(200));
    // sampler: the highest half-open count / table size seen while the phases run
    std::thread::spawn(|| loop {
        let s = m30_stat();
        for (k, m) in [("tcp_half_open", &M30_MAX_HALF_OPEN), ("tcp_conns", &M30_MAX_CONNS)] {
            let v = s.get(k).copied().unwrap_or(0);
            if v > m.load(Ordering::Relaxed) {
                m.store(v, Ordering::Relaxed);
            }
        }
        let v = m30_synrcvd();
        if v > M30_MAX_SYNRCVD.load(Ordering::Relaxed) {
            M30_MAX_SYNRCVD.store(v, Ordering::Relaxed);
        }
        std::thread::sleep(Duration::from_millis(100));
    });

    // ---- 1. SYN flood from 4000 forged source addresses while 20 legitimate clients connect
    let (s0, mem0) = (m30_stat(), m30_memfree());
    let r = m30_phase(&ctl, "synflood", "4000 20");
    let (s1, mem1) = (m30_stat(), m30_memfree());
    check("m30: syn flood: host phase completed", r.contains_key("ok"));
    println!("ktest: info: syn flood: {} SYNs from {} addresses sent, guest processed {} (syn_rx), memfree {} -> {} kB", m30_num(&r, "flood_sent"), m30_num(&r, "sources"), m30_delta(&s0, &s1, "syn_rx"), mem0, mem1);
    check("m30: syn flood: a substantial part of the flood reached the stack", m30_delta(&s0, &s1, "syn_rx") >= 500);
    check("m30: syn flood: SYN queue overflowed into cookies (queue full -> cookies_sent > 0)", m30_delta(&s0, &s1, "cookies_sent") > 0 && m30_delta(&s0, &s1, "syn_queue_overflow") > 0);
    // The atomic counter (tcp_half_open) is the authoritative cap and is checked strictly.  /proc/net/tcp is read lock by lock,
    // not as one snapshot, so a count of SYN_RECV lines can transiently be one higher; that view is allowed one extra.
    println!("ktest: info: syn flood: max SYN_RECV seen {} max tcp_half_open seen {}", M30_MAX_SYNRCVD.load(Ordering::Relaxed), M30_MAX_HALF_OPEN.load(Ordering::Relaxed));
    check("m30: syn flood: half-open connections never exceeded the per-listener cap of 16", M30_MAX_SYNRCVD.load(Ordering::Relaxed) <= 17 && M30_MAX_HALF_OPEN.load(Ordering::Relaxed) <= 16);
    check("m30: syn flood: connection table stayed small (<= 16 half-open + legitimate ones)", M30_MAX_CONNS.load(Ordering::Relaxed) <= 16 + 20 + 8);
    checkv("m30: syn flood: every legitimate client connected and was served", m30_num(&r, "legit_ok"), m30_num(&r, "legit_total"));
    check("m30: syn flood: legitimate connections were completed through cookies", m30_delta(&s0, &s1, "cookies_validated") >= m30_num(&r, "legit_ok") / 2);
    check("m30: syn flood: memory use did not grow with the flood (< 4 MB)", mem0.saturating_sub(mem1) < 4096);

    // ---- 2. segments to a closed port: rate limited RSTs, nothing stored
    let (s0, mem0) = (m30_stat(), m30_memfree());
    let conns0 = s0.get("tcp_conns").copied().unwrap_or(0);
    let r = m30_phase(&ctl, "closedport", "2000");
    let (s1, mem1) = (m30_stat(), m30_memfree());
    check("m30: closed port: RSTs seen by the sender are within the token-bucket budget", m30_num(&r, "rst_seen") >= 1 && m30_num(&r, "rst_seen") <= m30_num(&r, "budget"));
    check("m30: closed port: rst_ratelimited moved", m30_delta(&s0, &s1, "rst_ratelimited") > 0);
    check("m30: closed port: a polite client later gets its RST", m30_num(&r, "late_rst") >= 1);
    check("m30: closed port: no connection state was created", s1.get("tcp_conns").copied().unwrap_or(0) <= conns0 + 2 && mem0.saturating_sub(mem1) < 2048);

    // ---- 3. RFC 5961: blind RST / SYN / ACK flood against an established connection
    let (s0, rs0) = (m30_stat(), M30_RESETS.load(Ordering::Relaxed));
    let r = m30_phase(&ctl, "rfc5961", "");
    let s1 = m30_stat();
    checkv("m30: rfc5961: the connection works", m30_num(&r, "first"), 1);
    check("m30: rfc5961: in-window RST and SYN are answered by challenge ACKs", m30_num(&r, "challenge_acks") >= 2);
    checkv("m30: rfc5961: in-window RST, out-of-window RST and SYN did not kill the connection", m30_num(&r, "alive_after_bad_rst_syn"), 1);
    check("m30: rfc5961: ACK flood replies within the challenge-ACK budget", m30_num(&r, "ackflood_replies") <= m30_num(&r, "ackflood_budget"));
    println!("ktest: info: rfc5961: {} bogus ACKs -> {} challenge ACKs (budget {}), ratelimited {}", m30_num(&r, "ackflood_sent"), m30_num(&r, "ackflood_replies"), m30_num(&r, "ackflood_budget"), m30_delta(&s0, &s1, "challenge_ack_ratelimited"));
    check("m30: rfc5961: challenge_ack_ratelimited moved", m30_delta(&s0, &s1, "challenge_ack_ratelimited") > 0);
    checkv("m30: rfc5961: the connection survived the ACK flood", m30_num(&r, "alive_after_ackflood"), 1);
    check("m30: rfc5961: rst_invalid_seq counted the two bad RSTs", m30_delta(&s0, &s1, "rst_invalid_seq") >= 2);
    std::thread::sleep(Duration::from_millis(500));
    check("m30: rfc5961: an RST with the exact sequence number did reset it", M30_RESETS.load(Ordering::Relaxed) > rs0);

    // ---- 4. ICMP: echo flood, smurf, martian sources, TTL 0, redirects
    let s0 = m30_stat();
    let r = m30_phase(&ctl, "icmp", "");
    let s1 = m30_stat();
    println!("ktest: info: icmp: one source {} requests -> {} replies (budget {}); 500 sources {} -> {} (budget {})", m30_num(&r, "one_src_sent"), m30_num(&r, "one_src_replies"), m30_num(&r, "one_src_budget"), m30_num(&r, "many_src_sent"), m30_num(&r, "many_src_replies"), m30_num(&r, "many_src_budget"));
    check("m30: icmp: one source is limited per source (and still gets some replies)", m30_num(&r, "one_src_replies") >= 1 && m30_num(&r, "one_src_replies") <= m30_num(&r, "one_src_budget"));
    check("m30: icmp: many sources are limited globally", m30_num(&r, "many_src_replies") >= 1 && m30_num(&r, "many_src_replies") <= m30_num(&r, "many_src_budget"));
    check("m30: icmp: icmp_ratelimited moved", m30_delta(&s0, &s1, "icmp_ratelimited") > 0);
    checkv("m30: icmp: broadcast / multicast pings get no reply (smurf)", m30_num(&r, "bcast_replies"), 0);
    check("m30: icmp: icmp_bcast_ignored counted the broadcasts", m30_delta(&s0, &s1, "icmp_bcast_ignored") >= 10);
    checkv("m30: icmp: martian sources (0/8, loopback, multicast, class E, own, broadcast) get no reply", m30_num(&r, "martian_replies"), 0);
    check("m30: icmp: ip_bad_src counted them", m30_delta(&s0, &s1, "ip_bad_src") >= 7);
    checkv("m30: icmp: TTL 0 is dropped", m30_delta(&s0, &s1, "ip_ttl0"), 1);
    checkv("m30: icmp: redirects are ignored and counted", m30_delta(&s0, &s1, "icmp_redirect_ignored"), 10);
    checkv("m30: icmp: a polite ping after the flood is answered", m30_num(&r, "polite_reply"), 1);

    // ---- 5. IP fragments (never reassembled: nothing to exhaust)
    let (s0, mem0) = (m30_stat(), m30_memfree());
    let r = m30_phase(&ctl, "frag", "");
    let (s1, mem1) = (m30_stat(), m30_memfree());
    println!("ktest: info: frag: {} fragments sent, {} dropped by the stack, memfree {} -> {} kB", m30_num(&r, "sent"), m30_delta(&s0, &s1, "frag_dropped"), mem0, mem1);
    check("m30: frag: fragments are dropped and counted", m30_delta(&s0, &s1, "frag_dropped") >= 1000);
    check("m30: frag: memory use did not grow (< 1 MB)", mem0.saturating_sub(mem1) < 1024);
    checkv("m30: frag: normal traffic still works afterwards", m30_num(&r, "polite_reply"), 1);

    // ---- 6. ARP: cache cap, rate limit, poisoning policy
    let s0 = m30_stat();
    let r = m30_phase(&ctl, "arp", "");
    let s1 = m30_stat();
    let arp = std::fs::read_to_string("/proc/net/arp").unwrap_or_default();
    let entries = arp.lines().skip(1).count();
    println!("ktest: info: arp: {} requests+gratuitous from 252 hosts; cache has {} entries (cap 128), evicted {}, rejected {}, replies sent {} (budget {})", m30_num(&r, "req_sent"), entries, m30_delta(&s0, &s1, "arp_evicted"), m30_delta(&s0, &s1, "arp_rejected"), m30_num(&r, "arp_replies"), m30_num(&r, "budget"));
    check("m30: arp: the cache never exceeds 128 entries", entries <= 128 && entries >= 2);
    check("m30: arp: oldest entries were evicted (arp_evicted > 0)", m30_delta(&s0, &s1, "arp_evicted") > 0);
    check("m30: arp: replies we sent are within the rate limit", m30_num(&r, "arp_replies") >= 1 && m30_num(&r, "arp_replies") <= m30_num(&r, "budget"));
    check("m30: arp: the gateway entry kept its MAC (never evicted, unsolicited ARP did not change it)", arp.lines().any(|l| l.starts_with("10.0.2.2 ") && l.contains("52:55:0a:00:02:02")) && !arp.contains("de:ad:be:ef"));
    check("m30: arp: poisoning attempts and malformed ARP were rejected and counted", m30_delta(&s0, &s1, "arp_rejected") >= 15);
    check("m30: arp: no entry for a sender whose ARP MAC differs from the frame source, or for martian / off-link senders", !arp.contains("10.0.2.200") && !arp.contains("192.168.77.7") && !arp.contains("127.0.0.1"));

    // ---- 7. keepalive: a silent peer is dropped, an answering peer is kept
    std::fs::write("/proc/net/netctl", "keepalive 1500 500 3\n").unwrap();
    let (s0, to0) = (m30_stat(), M30_TIMEDOUT.load(Ordering::Relaxed));
    let r = m30_phase(&ctl, "keepalive", "");
    let s1 = m30_stat();
    std::fs::write("/proc/net/netctl", "keepalive 7200000 75000 9\n").unwrap();
    check("m30: keepalive: connections worked", m30_num(&r, "a_first") == 1 && m30_num(&r, "b_first") == 1);
    checkv("m30: keepalive: three probes went to the silent peer", m30_num(&r, "a_probes"), 3);
    check("m30: keepalive: the silent peer's connection died with ETIMEDOUT", M30_TIMEDOUT.load(Ordering::Relaxed) > to0 && m30_delta(&s0, &s1, "keepalive_timeouts") >= 1);
    check("m30: keepalive: the answering peer was probed and the connection stayed up", m30_num(&r, "b_probes") >= 2 && m30_num(&r, "b_alive") == 1);

    // ---- 8. system-wide socket cap
    unsafe {
        let lim = [8192u64, 8192u64];
        sys(164, 7, lim.as_ptr() as u64, 0, 0, 0, 0); // setrlimit(RLIMIT_NOFILE) so that the fd limit is not what stops us
    }
    let s0 = m30_stat();
    let mut fds = Vec::new();
    let mut err = 0i64;
    for _ in 0..6000 {
        let fd = s3(198, 2, 2, 17);
        if fd < 0 {
            err = fd;
            break;
        }
        fds.push(fd);
    }
    let s1 = m30_stat();
    println!("ktest: info: sockets: {} UDP sockets opened before error {}", fds.len(), err);
    checkv("m30: sockets: the system-wide inet socket cap answers ENOBUFS", err, -105);
    check("m30: sockets: it stopped at the cap (4096 including the ones already open)", fds.len() <= 4096 && fds.len() >= 4000);
    check("m30: sockets: sock_limit counted it", m30_delta(&s0, &s1, "sock_limit") >= 1);
    for fd in fds {
        unsafe { sys(57, fd as u64, 0, 0, 0, 0, 0) };
    }
    let again = s3(198, 2, 2, 17);
    check("m30: sockets: sockets can be opened again after closing", again >= 0);
    if again >= 0 {
        unsafe { sys(57, again as u64, 0, 0, 0, 0, 0) };
    }

    // ---- 9. nothing leaked: the half-open accounting returns to 0 once the SYN-ACK retries are over
    let t1 = Instant::now();
    let mut ho = u64::MAX;
    while t1.elapsed() < Duration::from_secs(60) {
        let s = m30_stat();
        ho = s.get("tcp_half_open").copied().unwrap_or(99);
        if ho == 0 && m30_synrcvd() == 0 {
            break;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    println!("ktest: info: half-open entries aged out after {:.0}s more", t1.elapsed().as_secs_f32());
    checkv("m30: half-open entries from the flood expired (counter back to 0)", ho, 0);
    let s = m30_stat();
    println!("ktest: info: final netstat: {:?}", { let mut v: Vec<_> = s.iter().filter(|(_, v)| **v > 0).collect(); v.sort(); v });
    println!("ktest: info: m30 done");
}

/// Throughput and latency over QEMU user networking, for the before / after comparison.
fn m30b() {
    use std::net::{TcpStream, UdpSocket};
    use std::os::fd::AsRawFd;
    use std::time::{Duration, Instant};
    let args: Vec<String> = std::env::args().collect();
    let tport: u16 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(0);
    let uport: u16 = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(0);
    let us = UdpSocket::bind("0.0.0.0:0").unwrap();
    let fd = us.as_raw_fd() as u64;
    let mut ifr = [0u8; 40];
    ifr[..4].copy_from_slice(b"eth0");
    ifr[16..18].copy_from_slice(&1u16.to_le_bytes());
    checkv("m30b: SIOCSIFFLAGS UP", unsafe { sys(29, fd, 0x8914, ifr.as_mut_ptr() as u64, 0, 0, 0) }, 0);
    let t0 = Instant::now();
    let mut ip = [0u8; 4];
    while t0.elapsed() < Duration::from_secs(20) {
        let mut q = [0u8; 40];
        q[..4].copy_from_slice(b"eth0");
        if unsafe { sys(29, fd, 0x8915, q.as_mut_ptr() as u64, 0, 0, 0) } == 0 {
            ip.copy_from_slice(&q[20..24]);
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    check("m30b: DHCP lease 10.0.2.15", ip == [10, 0, 2, 15]);
    // UDP round trips
    us.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let mut rtt = Vec::new();
    let payload = [0x5au8; 64];
    for _ in 0..400 {
        let t = Instant::now();
        us.send_to(&payload, ("10.0.2.2", uport)).unwrap();
        let mut b = [0u8; 128];
        if us.recv_from(&mut b).is_ok() {
            rtt.push(t.elapsed().as_micros() as u64);
        }
    }
    rtt.sort();
    check("m30b: UDP echo round trips completed", rtt.len() >= 380);
    if !rtt.is_empty() {
        let mean = rtt.iter().sum::<u64>() / rtt.len() as u64;
        println!("ktest: info: PERF udp_rtt_us median={} p90={} mean={} n={}", rtt[rtt.len() / 2], rtt[rtt.len() * 9 / 10], mean, rtt.len());
    }
    // TCP connect latency
    let mut conn = Vec::new();
    for _ in 0..30 {
        let t = Instant::now();
        if let Ok(c) = TcpStream::connect(("10.0.2.2", tport)) {
            conn.push(t.elapsed().as_micros() as u64);
            drop(c);
        }
    }
    conn.sort();
    check("m30b: TCP connects completed", conn.len() >= 28);
    if !conn.is_empty() {
        println!("ktest: info: PERF tcp_connect_us median={} max={}", conn[conn.len() / 2], conn[conn.len() - 1]);
    }
    // bulk
    const N: usize = 16 << 20;
    let blk = vec![0xc3u8; 32768];
    let rounds: usize = args.get(4).and_then(|s| s.parse().ok()).unwrap_or(3);
    for round in 0..rounds {
        let mut c = TcpStream::connect(("10.0.2.2", tport)).unwrap();
        c.write_all(b"U\0\0\0\0").unwrap();
        let t = Instant::now();
        let mut sent = 0;
        while sent < N {
            c.write_all(&blk).unwrap();
            sent += blk.len();
        }
        c.shutdown(std::net::Shutdown::Write).unwrap();
        let mut r = [0u8; 8];
        let ok = c.read_exact(&mut r).is_ok() && u64::from_be_bytes(r) == N as u64;
        let up = t.elapsed().as_secs_f64();
        check("m30b: upload of 16 MiB acknowledged by the host", ok);
        let mut c = TcpStream::connect(("10.0.2.2", tport)).unwrap();
        let mut h = [b'D', 0, 0, 0, 0];
        h[1..].copy_from_slice(&(N as u32).to_be_bytes());
        c.write_all(&h).unwrap();
        let t = Instant::now();
        let mut got = 0;
        let mut b = vec![0u8; 65536];
        loop {
            match c.read(&mut b) {
                Ok(0) | Err(_) => break,
                Ok(n) => got += n,
            }
        }
        let down = t.elapsed().as_secs_f64();
        checkv("m30b: download of 16 MiB complete", got, N);
        println!("ktest: info: PERF round={} tcp_upload_MBps={:.2} tcp_download_MBps={:.2}", round, N as f64 / up / 1048576.0, N as f64 / down / 1048576.0);
    }
    println!("ktest: info: m30b done");
}
