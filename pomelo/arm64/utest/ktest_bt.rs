// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
// Group m21 of ktest (included by ktest.rs): Bluetooth HCI.  The "controller" is a mock written in Python on the host
// (tools/arm64-user-test.py, BtHost), behind a QEMU virtconsole; the kernel resets and initialises it, and /dev/hci0
// carries the raw H4 stream.  Argument: `fw` when /lib/firmware/brcm/BCM4345C0.hcd is in the initramfs.

fn bt_write(fd: i64, b: &[u8]) -> i64 {
    unsafe { sys(64, fd as u64, b.as_ptr() as u64, b.len() as u64, 0, 0, 0) }
}

fn bt_read(fd: i64) -> Vec<u8> {
    let mut b = vec![0u8; 4096];
    let r = unsafe { sys(63, fd as u64, b.as_mut_ptr() as u64, 4096, 0, 0, 0) };
    b.truncate(r.max(0) as usize);
    b
}

fn bt_proc() -> String {
    std::fs::read_to_string("/proc/bluetooth").unwrap_or_default()
}

fn bt_field(txt: &str, key: &str) -> String {
    txt.lines().find_map(|l| l.strip_prefix(key).and_then(|r| r.strip_prefix(": "))).unwrap_or("").to_string()
}

/// Split a byte stream of controller to host H4 packets (events and ACL): (type, bytes after the indicator).
fn bt_packets(stream: &mut Vec<u8>) -> Vec<(u8, Vec<u8>)> {
    let mut out = Vec::new();
    loop {
        let (hl, bl) = match stream.first() {
            Some(4) if stream.len() >= 3 => (2, stream[2] as usize),
            Some(2) if stream.len() >= 5 => (4, u16::from_le_bytes([stream[3], stream[4]]) as usize),
            _ => break,
        };
        if stream.len() < 1 + hl + bl {
            break;
        }
        let t = stream[0];
        out.push((t, stream[1..1 + hl + bl].to_vec()));
        stream.drain(..1 + hl + bl);
    }
    out
}

/// Read packets from the device until `want` says enough (or 5 s pass).
fn bt_collect(fd: i64, got: &mut Vec<(u8, Vec<u8>)>, want: impl Fn(&[(u8, Vec<u8>)]) -> bool) {
    let mut stream = Vec::new();
    let t0 = std::time::Instant::now();
    while !want(got) && t0.elapsed().as_secs() < 5 {
        let (r, ev) = ppoll1(fd as i32, 1, 200);
        if r > 0 && ev & 1 != 0 {
            stream.extend(bt_read(fd));
            got.extend(bt_packets(&mut stream));
        }
    }
}

fn bt_cc(p: &(u8, Vec<u8>), op: u16) -> bool {
    p.0 == 4 && p.1.len() >= 6 && p.1[0] == 0x0e && u16::from_le_bytes([p.1[3], p.1[4]]) == op
}

fn m21(with_fw: bool) {
    // 1. the kernel initialised the controller
    let mut txt = String::new();
    for _ in 0..400 {
        txt = bt_proc();
        if txt.contains("state: ready") || txt.contains("state: failed") {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    println!("{txt}");
    checkv("m21: /proc/bluetooth state", bt_field(&txt, "state"), "ready".to_string());
    checkv("m21: transport", bt_field(&txt, "transport"), "virtio-console".to_string());
    checkv("m21: bd_addr of the mock controller", bt_field(&txt, "bd_addr"), "AA:BB:CC:DD:EE:01".to_string());
    checkv("m21: HCI version", bt_field(&txt, "hci_version"), "9 (revision 0x1234)".to_string());
    checkv("m21: LMP version", bt_field(&txt, "lmp_version"), "9 (subversion 0x2201)".to_string());
    checkv("m21: manufacturer (Broadcom)", bt_field(&txt, "manufacturer"), "15".to_string());
    checkv("m21: features", bt_field(&txt, "features"), "ff fe 0f fe d8 3f 5b 87".to_string());
    let fw = bt_field(&txt, "firmware");
    if with_fw {
        check("m21: firmware loaded from the initramfs", fw.starts_with("loaded ("));
    } else {
        checkv("m21: no firmware file: step skipped", fw, "none (0 bytes)".to_string());
    }
    let garbage0: u64 = bt_field(&txt, "rx_garbage_bytes").parse().unwrap_or(0);
    check("m21: garbage the controller sent after reset was skipped", garbage0 >= 5);

    // 2. /dev/hci0
    let fd = open_raw("/dev/hci0", 2);
    check("m21: open /dev/hci0", fd >= 0);
    checkv("m21: a second open is EBUSY", open_raw("/dev/hci0", 2), -16);
    check("m21: idle: no POLLIN, POLLOUT set", { let (r, ev) = ppoll1(fd as i32, 1 | 4, 50); r == 1 && ev == 4 });

    // 3. a user command gets its Command Complete
    checkv("m21: write Read_BD_ADDR", bt_write(fd, &[1, 0x09, 0x10, 0]), 4);
    let mut got = Vec::new();
    bt_collect(fd, &mut got, |g| g.iter().any(|p| bt_cc(p, 0x1009)));
    let cc = got.iter().find(|p| bt_cc(p, 0x1009));
    check("m21: Command Complete for Read_BD_ADDR arrives", cc.is_some());
    checkv("m21: ... with status 0 and the address", cc.map(|p| p.1[5..12].to_vec()).unwrap_or_default(), vec![0, 1, 0xee, 0xdd, 0xcc, 0xbb, 0xaa]);

    // 4. malformed writes are refused and nothing reaches the controller
    checkv("m21: write of a truncated command is EINVAL", bt_write(fd, &[1, 0x03, 0x0c]), -22);
    checkv("m21: write of two packets is EINVAL", bt_write(fd, &[1, 0x03, 0x0c, 0, 1, 0x03, 0x0c, 0]), -22);
    checkv("m21: write of an event packet is EINVAL", bt_write(fd, &[4, 0x0e, 3, 1, 0, 0]), -22);
    checkv("m21: write of garbage is EINVAL", bt_write(fd, &[0xde, 0xad, 0xbe, 0xef]), -22);
    check("m21: nothing queued after refused writes", ppoll1(fd as i32, 1, 100).0 == 0);

    // 5. an advertising report arrives as an event (LE Set Scan Enable: Command Complete, then a report in two pieces)
    checkv("m21: write LE_Set_Scan_Enable", bt_write(fd, &[1, 0x0c, 0x20, 2, 1, 0]), 6);
    let mut got = Vec::new();
    let is_adv = |p: &(u8, Vec<u8>)| p.0 == 4 && p.1.len() > 4 && p.1[0] == 0x3e && p.1[2] == 2;
    bt_collect(fd, &mut got, |g| g.iter().any(is_adv) && g.iter().any(|p| bt_cc(p, 0x200c)));
    check("m21: Command Complete for LE_Set_Scan_Enable", got.iter().any(|p| bt_cc(p, 0x200c)));
    let adv = got.iter().find(|p| is_adv(p));
    check("m21: advertising report event arrives", adv.is_some());
    checkv(
        "m21: report content (type, address, data, rssi)",
        adv.map(|p| p.1[4..].to_vec()).unwrap_or_default(),
        vec![0, 1, 1, 2, 3, 4, 5, 6, 3, 2, 1, 6, 0xc4],
    );

    // 6. garbage on the wire does not wedge the stream
    let before: u64 = bt_field(&bt_proc(), "rx_garbage_bytes").parse().unwrap_or(0);
    checkv("m21: write vendor test command", bt_write(fd, &[1, 0x90, 0xfc, 0]), 4);
    let mut got = Vec::new();
    bt_collect(fd, &mut got, |g| g.iter().any(|p| bt_cc(p, 0xfc90)));
    check("m21: Command Complete behind garbage", got.iter().any(|p| bt_cc(p, 0xfc90)));
    let after: u64 = bt_field(&bt_proc(), "rx_garbage_bytes").parse().unwrap_or(0);
    check("m21: garbage bytes were counted and dropped", after >= before + 12);
    check("m21: only whole packets reached user space", got.iter().all(|p| p.0 == 4 && p.1[1] as usize + 2 == p.1.len()));
    checkv("m21: write Read_BD_ADDR again", bt_write(fd, &[1, 0x09, 0x10, 0]), 4);
    let mut got = Vec::new();
    bt_collect(fd, &mut got, |g| g.iter().any(|p| bt_cc(p, 0x1009)));
    check("m21: stream still works after the garbage", got.iter().any(|p| bt_cc(p, 0x1009)));

    // 7. ACL data both ways (the mock echoes ACL packets)
    let acl = [2u8, 0x40, 0x20, 5, 0, b'h', b'e', b'l', b'l', b'o'];
    checkv("m21: write an ACL packet", bt_write(fd, &acl), 10);
    let mut got = Vec::new();
    bt_collect(fd, &mut got, |g| g.iter().any(|p| p.0 == 2));
    checkv("m21: ACL echo arrives intact", got.iter().find(|p| p.0 == 2).map(|p| p.1.clone()).unwrap_or_default(), acl[1..].to_vec());

    // 8. a blocking read sleeps until data comes (the mock answers a command after 300 ms)
    checkv("m21: write delayed-answer command", bt_write(fd, &[1, 0x91, 0xfc, 0]), 4);
    let t0 = std::time::Instant::now();
    let b = bt_read(fd);
    check("m21: blocking read returned the delayed answer", b.len() >= 7 && b[0] == 4 && t0.elapsed().as_millis() >= 100);
    unsafe { sys(57, fd as u64, 0, 0, 0, 0, 0) };
    let fd2 = open_raw("/dev/hci0", 2 | 0o4000);
    check("m21: reopen after close", fd2 >= 0);
    let mut one = [0u8; 16];
    checkv("m21: non-blocking read on an empty queue is EAGAIN", unsafe { sys(63, fd2 as u64, one.as_mut_ptr() as u64, 16, 0, 0, 0) }, -11);
    unsafe { sys(57, fd2 as u64, 0, 0, 0, 0, 0) };
    let fin = bt_proc();
    check("m21: counters", bt_field(&fin, "rx_packets").parse::<u64>().unwrap_or(0) >= 12 && bt_field(&fin, "tx_packets").parse::<u64>().unwrap_or(0) >= 8);
}
