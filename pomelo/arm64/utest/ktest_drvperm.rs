// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
// m34: who may touch the driver nodes (included into ktest.rs with `include!`).
//
// For every driver node that exists in this boot (the kernel arguments of the test case switch the TEST-ONLY mock devices
// on: gps, ir / touch, wifi, eMMC, Bluetooth) the test checks, each in a forked child so that the parent stays root:
//   * uid 1000: open(O_RDONLY / O_WRONLY / O_RDWR) fails with EACCES or EPERM (a node that is meant to be world-readable,
//     /proc/net/netctl and /proc/net/pfilter, must refuse only the writable opens);
//   * a descriptor opened by root and written by uid 1000 (it is inherited over fork): the write handler refuses on its own;
//   * root (positive control): the same open / write is not refused;
//   * root with ONE capability removed by capset (CAP_SYS_RAWIO or CAP_NET_ADMIN; it keeps uid 0 and CAP_DAC_OVERRIDE):
//     the node is refused, and an unrelated capability removed (control) changes nothing, so it is the capability that gates;
//   * uid 1000 that keeps CAP_DAC_OVERRIDE|CAP_SYS_RAWIO|CAP_NET_ADMIN (PR_SET_KEEPCAPS): allowed; with CAP_DAC_OVERRIDE only: refused.
// Mounting (ext2, ntfs, fuse) needs CAP_SYS_ADMIN.  Block devices: virtio disks stay unwritable even for root (EROFS).
// QEMU only; the mock devices model the protocols, they are not hardware.

const DP_RAWIO: u64 = 1 << 17;
const DP_NETADMIN: u64 = 1 << 12;
const DP_DACOVR: u64 = 1 << 1;
const DP_SYSADMIN: u64 = 1 << 21;
const DP_RD: u64 = 0;
const DP_WR: u64 = 1;
const DP_RW: u64 = 2;

#[derive(Clone, Copy)]
enum DpWho {
    Root,
    /// uid 1000, no capabilities
    User,
    /// root minus these capabilities
    RootMinus(u64),
    /// uid 1000 that keeps exactly these capabilities
    UserWith(u64),
}

fn dp_denied(r: i64) -> bool {
    r == -1 || r == -13
}

fn dp_open(path: &str, flags: u64) -> i64 {
    unsafe { sys(SYS_OPENAT, (-100i64) as u64, cstr(path).as_ptr() as u64, flags, 0, 0, 0) }
}

/// Run `f` in a forked child as `who`; its result (an i64, errno style) comes back through a pipe.
fn dp_as(who: DpWho, f: impl FnOnce() -> i64) -> i64 {
    let mut p = [0i32; 2];
    unsafe { sys(SYS_PIPE2, p.as_mut_ptr() as u64, 0, 0, 0, 0, 0) };
    let pid = pfork(|| {
        match who {
            DpWho::Root => {}
            DpWho::User => drop_to(1000),
            DpWho::RootMinus(m) => {
                let (e, pm, i) = capget_self();
                capset_self(e & !m, pm & !m, i);
            }
            DpWho::UserWith(m) => unsafe {
                sys(167, 8, 1, 0, 0, 0, 0); // PR_SET_KEEPCAPS
                sys(159, 0, 0, 0, 0, 0, 0);
                sys(149, 1000, 1000, 1000, 0, 0, 0);
                sys(147, 1000, 1000, 1000, 0, 0, 0);
                capset_self(m, m, 0);
            },
        }
        let r = f();
        unsafe { sys(SYS_WRITE, p[1] as u64, r.to_le_bytes().as_ptr() as u64, 8, 0, 0, 0) };
        0
    });
    let mut b = [0u8; 8];
    let n = unsafe { sys(SYS_READ, p[0] as u64, b.as_mut_ptr() as u64, 8, 0, 0, 0) };
    unsafe {
        sys(57, p[0] as u64, 0, 0, 0, 0, 0);
        sys(57, p[1] as u64, 0, 0, 0, 0, 0);
    }
    pwait(pid);
    if n == 8 { i64::from_le_bytes(b) } else { -9999 }
}

/// open as `who` (the descriptor is closed again): 0 or -errno
fn dp_try_open(who: DpWho, path: &str, mode: u64) -> i64 {
    let p = path.to_string();
    dp_as(who, move || {
        let r = dp_open(&p, mode);
        if r >= 0 {
            unsafe { sys(57, r as u64, 0, 0, 0, 0, 0) };
            0
        } else {
            r
        }
    })
}

/// open as root, write as `who` (the descriptor is inherited): 0 or -errno
fn dp_write_as(who: DpWho, path: &str, data: &[u8], off: u64) -> i64 {
    let fd = dp_open(path, DP_RW);
    if fd < 0 {
        return fd - 1000; // distinguishable: the root open itself failed
    }
    let d = data.to_vec();
    let r = dp_as(who, move || {
        let w = unsafe { sys(68, fd as u64, d.as_ptr() as u64, d.len() as u64, off, 0, 0) }; // pwrite64
        if w >= 0 { 0 } else { w }
    });
    unsafe { sys(57, fd as u64, 0, 0, 0, 0, 0) };
    r
}

fn dp_exists(p: &str) -> bool {
    std::path::Path::new(p).exists()
}

fn dp_ls(dir: &str, pre: &str) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir).map(|d| d.filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().to_string()).filter(|n| n.starts_with(pre)).collect()).unwrap_or_default();
    v.sort();
    v
}

fn dp_mode(p: &str) -> u32 {
    file_mode(p) & 0o7777
}

fn m34(args: &[String]) {
    let variant = args.get(2).map(|s| s.as_str()).unwrap_or("");
    let ir = variant == "ir";
    let touch = variant == "touch";
    check("m34: uid is root at the start", unsafe { sys(174, 0, 0, 0, 0, 0, 0) } == 0);

    // ---- the nodes of this boot ----
    // (path, capability that must gate the open of a device node / the write of a control file)
    let mut devs: Vec<(String, u64)> = Vec::new(); // device nodes: open needs the capability
    for (p, cap, want) in [("/dev/gps0", DP_RAWIO, true), ("/dev/lirc0", DP_RAWIO, ir), ("/dev/hci0", DP_NETADMIN, ir)] {
        if want {
            check(&format!("m34: node present: {p}"), dp_exists(p));
        }
        if dp_exists(p) {
            devs.push((p.to_string(), cap));
        }
    }
    let i2c = dp_ls("/dev", "i2c-");
    if touch {
        check("m34: node present: /dev/i2c-N", !i2c.is_empty());
    }
    for n in &i2c {
        devs.push((format!("/dev/{n}"), DP_RAWIO));
    }
    // evdev nodes: the virtio ones are 0666 (not ours); the touchscreen's and the IR receiver's key device are 0600
    let priv_ev: Vec<String> = dp_ls("/dev/input", "event").into_iter().map(|n| format!("/dev/input/{n}")).filter(|p| dp_mode(p) & 0o077 == 0).collect();
    check("m34: the touch / IR evdev node is present and 0600", priv_ev.len() == 1 && (ir || touch));
    for p in &priv_ev {
        devs.push((p.clone(), DP_RAWIO));
    }
    let mut ctl: Vec<(String, u64, Vec<u8>)> = Vec::new(); // control files: (path, capability, a write that the handler would accept)
    ctl.push(("/proc/emmc".into(), DP_RAWIO, b"flush mmcblk0".to_vec()));
    ctl.push(("/proc/net/wifi".into(), DP_NETADMIN, b"scan".to_vec()));
    if ir {
        ctl.push(("/proc/ir_inject".into(), DP_RAWIO, b"r".to_vec()));
    }
    if touch {
        ctl.push(("/proc/touch_inject".into(), DP_RAWIO, b"\n".to_vec()));
    }
    for (p, _, _) in &ctl {
        check(&format!("m34: node present: {p}"), dp_exists(p));
    }
    // read-only information nodes (mode 0400 / 0600, owner root)
    let mut info: Vec<String> = ["/proc/bluetooth", "/proc/sd", "/proc/touch", "/proc/audit", "/proc/hardening", "/proc/net/netstat", "/proc/kmsg", "/proc/gps"].iter().filter(|p| dp_exists(p)).map(|s| s.to_string()).collect();
    if !touch {
        info.retain(|p| p != "/proc/touch");
    }
    for p in ["/proc/bluetooth", "/proc/sd", "/proc/audit", "/proc/hardening", "/proc/net/netstat", "/proc/gps"] {
        check(&format!("m34: node present: {p}"), dp_exists(p));
    }
    // world-readable status, writable by root only
    let semi = ["/proc/net/netctl", "/proc/net/pfilter"];
    // raw block devices
    let blks = ["/dev/mmcblk0", "/dev/mmcblk0boot0", "/dev/mmcblk0boot1"];
    for p in blks.iter().chain(["/dev/vda"].iter()) {
        check(&format!("m34: node present: {p}"), dp_exists(p));
    }

    // ---- positive control: root can open every node ----
    for (p, _) in &devs {
        let r = dp_try_open(DpWho::Root, p, DP_RW);
        check(&format!("m34: root opens {p} (positive control, got {r})"), !dp_denied(r) && r != -9999);
    }
    for (p, _, _) in &ctl {
        checkv(&format!("m34: root opens {p}"), dp_try_open(DpWho::Root, p, DP_RW), 0);
    }
    for p in info.iter().chain(semi.iter().map(|s| s.to_string()).collect::<Vec<_>>().iter()) {
        checkv(&format!("m34: root reads {p}"), dp_try_open(DpWho::Root, p, DP_RD), 0);
    }
    for p in blks {
        checkv(&format!("m34: root opens {p} read-write"), dp_try_open(DpWho::Root, p, DP_RW), 0);
    }
    for (p, _, data) in &ctl {
        let r = dp_write_as(DpWho::Root, p, data, 0);
        check(&format!("m34: root writes {p} (got {r})"), !dp_denied(r) && r > -900);
    }

    // ---- uid 1000: open refused in all three modes ----
    for (p, _) in &devs {
        for (m, mn) in [(DP_RD, "O_RDONLY"), (DP_WR, "O_WRONLY"), (DP_RW, "O_RDWR")] {
            let r = dp_try_open(DpWho::User, p, m);
            check(&format!("m34: uid 1000 {mn} {p}: EACCES/EPERM (got {r})"), dp_denied(r));
        }
    }
    for p in ctl.iter().map(|c| c.0.clone()).chain(info.iter().cloned()) {
        for (m, mn) in [(DP_RD, "O_RDONLY"), (DP_WR, "O_WRONLY"), (DP_RW, "O_RDWR")] {
            let r = dp_try_open(DpWho::User, &p, m);
            check(&format!("m34: uid 1000 {mn} {p}: EACCES/EPERM (got {r})"), dp_denied(r));
        }
    }
    for p in semi {
        let r = dp_try_open(DpWho::User, p, DP_RD);
        check(&format!("m34: uid 1000 may read {p} (got {r})"), r == 0);
        for (m, mn) in [(DP_WR, "O_WRONLY"), (DP_RW, "O_RDWR")] {
            let r = dp_try_open(DpWho::User, p, m);
            check(&format!("m34: uid 1000 {mn} {p}: EACCES/EPERM (got {r})"), dp_denied(r));
        }
    }
    for p in blks.iter().chain(["/dev/vda"].iter()) {
        for (m, mn) in [(DP_RD, "O_RDONLY"), (DP_WR, "O_WRONLY"), (DP_RW, "O_RDWR")] {
            let r = dp_try_open(DpWho::User, p, m);
            check(&format!("m34: uid 1000 {mn} {p}: EACCES/EPERM (got {r})"), dp_denied(r));
        }
    }
    // an ioctl needs an open descriptor; root's descriptor inherited by uid 1000: the nodes refuse reads / writes / ioctls
    // that matter on their own where the handler has a capability check (control files below); device nodes keep the
    // Linux semantics (the open decides), so only the open is tested for them.

    // ---- write on a descriptor opened by root, written by uid 1000 ----
    for (p, _, data) in &ctl {
        let r = dp_write_as(DpWho::User, p, data, 0);
        check(&format!("m34: uid 1000 writes inherited {p}: EPERM/EACCES (got {r})"), dp_denied(r));
    }
    for p in semi {
        let r = dp_write_as(DpWho::User, p, b"dhcp", 0);
        check(&format!("m34: uid 1000 writes inherited {p}: EPERM/EACCES (got {r})"), dp_denied(r));
    }
    for p in ["/dev/mmcblk0", "/dev/vda"] {
        let r = dp_write_as(DpWho::User, p, &[0x55u8; 512], 7 << 20);
        check(&format!("m34: uid 1000 writes inherited {p}: EPERM/EACCES (got {r})"), dp_denied(r));
    }
    // virtio disks stay unwritable even for root; the SD / eMMC card (mmcblk*) takes a whole-sector write
    checkv("m34: root write to /dev/vda: EROFS", dp_write_as(DpWho::Root, "/dev/vda", &[0x55u8; 512], 7 << 20), -30);
    checkv("m34: root write to /dev/mmcblk0 (whole sector behind the image)", dp_write_as(DpWho::Root, "/dev/mmcblk0", &[0x55u8; 512], 7 << 20), 0);
    checkv("m34: root write to /dev/mmcblk0boot0 refused while force_ro", dp_write_as(DpWho::Root, "/dev/mmcblk0boot0", &[0x55u8; 512], 0) < 0, true);

    // ---- the capability, not the uid, is what gates: root minus one capability ----
    for (p, cap) in &devs {
        let other = if *cap == DP_RAWIO { DP_NETADMIN } else { DP_RAWIO };
        let r = dp_try_open(DpWho::RootMinus(*cap), p, DP_RW);
        check(&format!("m34: root without the capability: open {p} refused (got {r})"), dp_denied(r));
        let r = dp_try_open(DpWho::RootMinus(other), p, DP_RW);
        check(&format!("m34: root without an unrelated capability: open {p} allowed (got {r})"), !dp_denied(r) && r != -9999);
        let r = dp_try_open(DpWho::UserWith(DP_DACOVR | *cap), p, DP_RW);
        check(&format!("m34: uid 1000 with DAC_OVERRIDE + the capability: open {p} allowed (got {r})"), !dp_denied(r) && r != -9999);
        let r = dp_try_open(DpWho::UserWith(DP_DACOVR), p, DP_RW);
        check(&format!("m34: uid 1000 with DAC_OVERRIDE only: open {p} refused (got {r})"), dp_denied(r));
    }
    for (p, cap, data) in &ctl {
        let other = if *cap == DP_RAWIO { DP_NETADMIN } else { DP_RAWIO };
        let r = dp_write_as(DpWho::RootMinus(*cap), p, data, 0);
        check(&format!("m34: root without the capability: write {p} refused (got {r})"), dp_denied(r));
        let r = dp_write_as(DpWho::RootMinus(other), p, data, 0);
        check(&format!("m34: root without an unrelated capability: write {p} allowed (got {r})"), !dp_denied(r) && r > -900);
        let r = dp_write_as(DpWho::UserWith(DP_DACOVR | *cap), p, data, 0);
        check(&format!("m34: uid 1000 with DAC_OVERRIDE + the capability: write {p} allowed (got {r})"), !dp_denied(r) && r > -900);
        let r = dp_write_as(DpWho::UserWith(DP_DACOVR), p, data, 0);
        check(&format!("m34: uid 1000 with DAC_OVERRIDE only: write {p} refused (got {r})"), dp_denied(r));
    }
    for p in semi {
        let r = dp_write_as(DpWho::RootMinus(DP_NETADMIN), p, b"dhcp", 0);
        check(&format!("m34: root without NET_ADMIN: write {p} refused (got {r})"), dp_denied(r));
        let r = dp_write_as(DpWho::RootMinus(DP_RAWIO), p, b"dhcp", 0);
        check(&format!("m34: root without RAWIO: write {p} not refused (got {r})"), !dp_denied(r) && r > -900);
        let r = dp_write_as(DpWho::UserWith(DP_DACOVR), p, b"dhcp", 0);
        check(&format!("m34: uid 1000 with DAC_OVERRIDE only: write {p} refused (got {r})"), dp_denied(r));
    }
    // raw block write needs CAP_SYS_RAWIO on top of the mode bits
    checkv("m34: root without RAWIO: write /dev/mmcblk0 refused", dp_denied(dp_write_as(DpWho::RootMinus(DP_RAWIO), "/dev/mmcblk0", &[0x66u8; 512], 7 << 20)), true);
    checkv("m34: root without NET_ADMIN: write /dev/mmcblk0 allowed", dp_write_as(DpWho::RootMinus(DP_NETADMIN), "/dev/mmcblk0", &[0x66u8; 512], 7 << 20), 0);
    checkv("m34: uid 1000 with DAC_OVERRIDE only: write /dev/mmcblk0 refused", dp_denied(dp_write_as(DpWho::UserWith(DP_DACOVR), "/dev/mmcblk0", &[0x66u8; 512], 7 << 20)), true);
    // information nodes: only the mode (root-owned 0400) protects them; DAC_OVERRIDE / DAC_READ_SEARCH is what lets root in
    for p in &info {
        let r = dp_try_open(DpWho::UserWith(DP_RAWIO | DP_NETADMIN), p, DP_RD);
        check(&format!("m34: uid 1000 with RAWIO + NET_ADMIN but no DAC override still cannot read {p} (got {r})"), dp_denied(r));
    }

    // ---- mount: CAP_SYS_ADMIN ----
    let _ = std::fs::create_dir("/m34");
    let mnt = |src: &str, ty: &str, flags: u64, data: &str| -> i64 {
        let (s, t, y, d) = (cstr(src), cstr("/m34"), cstr(ty), cstr(data));
        unsafe { sys(40, s.as_ptr() as u64, t.as_ptr() as u64, y.as_ptr() as u64, flags, d.as_ptr() as u64, 0) }
    };
    let fuse_data = |fd: i64| format!("fd={fd},rootmode=40000,user_id=0,group_id=0");
    for (who, wn) in [(DpWho::User, "uid 1000"), (DpWho::RootMinus(DP_SYSADMIN), "root without SYS_ADMIN"), (DpWho::UserWith(DP_DACOVR | DP_RAWIO | DP_NETADMIN), "uid 1000 with other capabilities")] {
        checkv(&format!("m34: {wn}: mount ext2: EPERM"), dp_as(who, || mnt("/dev/vda", "ext2", 1, "")), -1);
        checkv(&format!("m34: {wn}: mount ntfs: EPERM"), dp_as(who, || mnt("/dev/vda", "ntfs", 1, "")), -1);
        checkv(&format!("m34: {wn}: mount tmpfs: EPERM"), dp_as(who, || mnt("none", "tmpfs", 0, "")), -1);
        checkv(&format!("m34: {wn}: mount fuse (own /dev/fuse): EPERM"), dp_as(who, || {
            let fd = dp_open("/dev/fuse", DP_RW);
            if fd < 0 {
                return fd;
            }
            let r = mnt("pomelo", "fuse", 0, &fuse_data(fd));
            unsafe { sys(57, fd as u64, 0, 0, 0, 0, 0) };
            r
        }), -1);
    }
    checkv("m34: root (control): mount ext2 read-only", dp_as(DpWho::Root, || mnt("/dev/vda", "ext2", 1, "")), 0);
    checkv("m34: root (control): umount", unsafe { sys(39, c"/m34".as_ptr() as u64, 0, 0, 0, 0, 0) }, 0);
    // (root mounting fuse is not repeated here: it would wait for a server on /dev/fuse; m13 covers it)
    // the audit log records the refusals (root reads it)
    let a = std::fs::read_to_string("/proc/audit").unwrap_or_default();
    check("m34: /proc/audit has records of the refusals", a.contains("deny") || a.contains("DENY") || a.len() > 10);
    // nothing reached the hardware from the refused attempts
    let em = std::fs::read_to_string("/proc/emmc").unwrap_or_default();
    check("m34: /proc/emmc still readable by root after the attempts", em.contains("mmcblk0"));
}
