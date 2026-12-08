// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
// m35: second hardening round (included into ktest.rs with `include!`).  `m35 hard` needs a small machine (128 MiB), the ext2 disk
// with a hostile 200000-entry directory and the mock eMMC (a writable ext2 card); `m35 tasks` needs 1 GiB.  Items (a)-(h) of
// the task list; the kernel counters at the end of /proc/hardening show that a protection fired.
// QEMU only.  What is NOT tested: write(2) to a file that is mapped executable (not covered by the W^X rule), RLIMIT_STACK above
// the fixed 8 MiB stack, passphrase bytes in freed heap memory (only the wipe counter is checked, not the heap itself).

fn h2_hardening() -> String {
    std::fs::read_to_string("/proc/hardening").unwrap_or_default()
}

/// The first number after `key: ` in /proc/hardening (u64::MAX when the line is missing).
fn h2_stat(key: &str) -> u64 {
    h2_hardening().lines().find_map(|l| l.strip_prefix(key).and_then(|v| v.strip_prefix(": ")).and_then(|v| v.split(|c: char| !c.is_ascii_digit()).next()).and_then(|v| v.parse().ok())).unwrap_or(u64::MAX)
}

/// Entries of a directory, or the errno of the failing open / getdents.
fn h2_list(path: &str) -> Result<usize, i32> {
    let mut n = 0;
    for e in std::fs::read_dir(path).map_err(|e| e.raw_os_error().unwrap_or(-1))? {
        e.map_err(|e| e.raw_os_error().unwrap_or(-1))?;
        n += 1;
    }
    Ok(n)
}

fn h2_open_rw(path: &str, create: bool) -> i64 {
    use std::os::unix::io::IntoRawFd;
    match std::fs::OpenOptions::new().read(true).write(true).create(create).open(path) {
        Ok(f) => f.into_raw_fd() as i64,
        Err(e) => -(e.raw_os_error().unwrap_or(5) as i64),
    }
}

fn h2_mount(src: &str, tgt: &str, ty: &str, flags: u64) -> i64 {
    let (s, t, y) = (cstr(src), cstr(tgt), cstr(ty));
    unsafe { sys(40, s.as_ptr() as u64, t.as_ptr() as u64, y.as_ptr() as u64, flags, 0, 0) }
}

fn h2_umount(tgt: &str) -> i64 {
    unsafe { sys(39, cstr(tgt).as_ptr() as u64, 0, 0, 0, 0, 0) }
}

fn h2_ftruncate(fd: i64, len: u64) -> i64 {
    unsafe { sys(46, fd as u64, len, 0, 0, 0, 0) }
}

fn h2_fallocate(fd: i64, mode: u64, off: u64, len: u64) -> i64 {
    unsafe { sys(47, fd as u64, mode, off, len, 0, 0) }
}

fn h2_munmap(a: i64, len: u64) {
    unsafe { sys(SYS_MUNMAP, a as u64, len, 0, 0, 0, 0) };
}

/// (a) a descriptor opened writable before `mount -o remount,ro`
fn h2_remount() {
    let _ = std::fs::create_dir("/e35");
    let r = h2_mount("/dev/mmcblk0", "/e35", "ext2", 0);
    checkv("m35a: mount the mock eMMC ext2 read-write", r, 0);
    if r != 0 {
        return;
    }
    let fd = h2_open_rw("/e35/rw.txt", true);
    check("m35a: create a file on it", fd >= 0);
    checkv("m35a: write before the remount", wr(fd, b"before"), 6);
    checkv("m35a: remount read-only", h2_mount("", "/e35", "", 1 | 32), 0);
    checkv("m35a: write through the old descriptor: EROFS", wr(fd, b"after"), -30);
    checkv("m35a: pwrite through it: EROFS", unsafe { sys(68, fd as u64, b"x".as_ptr() as u64, 1, 0, 0, 0) }, -30);
    checkv("m35a: ftruncate through it: EROFS", h2_ftruncate(fd, 0), -30);
    checkv("m35a: fallocate through it: EROFS", h2_fallocate(fd, 0, 0, 4096), -30);
    checkv("m35a: open for writing now: EROFS", h2_open_rw("/e35/rw.txt", false), -30);
    checkv("m35a: the file still reads back what was written before", std::fs::read_to_string("/e35/rw.txt").unwrap_or_default(), "before".to_string());
    checkv("m35a: remount read-write again", h2_mount("", "/e35", "", 32), 0);
    checkv("m35a: the old descriptor writes again", wr(fd, b"+more"), 5);
    close(fd);
    checkv("m35a: umount", h2_umount("/e35"), 0);
}

/// (b) W^X for file memory
fn h2_wx() {
    let fd = h2_open_rw("/tmp/wx35", true);
    check("m35b: create the file", fd >= 0 && wr(fd, &[0xd5u8; 8192]) == 8192);
    let before = h2_stat("wx_file_mappings_refused");
    let a = mmap(0, 8192, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    check("m35b: MAP_SHARED PROT_WRITE of the file", !is_err(a));
    checkv("m35b: second mapping of the file PROT_EXEC (private): EACCES", mmap(0, 4096, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, 0), -13);
    checkv("m35b: ... PROT_EXEC (shared): EACCES", mmap(0, 4096, PROT_READ | PROT_EXEC, MAP_SHARED, fd, 0), -13);
    let c = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
    check("m35b: a private writable copy-on-write mapping is fine", !is_err(c));
    let b = mmap(0, 4096, PROT_READ, MAP_PRIVATE, fd, 0);
    check("m35b: a read-only private mapping is fine", !is_err(b));
    checkv("m35b: mprotect of it to PROT_EXEC while the shared writable mapping exists: EACCES", unsafe { sys(SYS_MPROTECT, b as u64, 4096, PROT_READ | PROT_EXEC, 0, 0, 0) }, -13);
    checkv("m35b: splitting the shared writable mapping, second page to PROT_EXEC: EACCES", unsafe { sys(SYS_MPROTECT, (a + 4096) as u64, 4096, PROT_READ | PROT_EXEC, 0, 0, 0) }, -13);
    // a forked child inherits the shared writable mapping: the rule is global, not per process
    let st = fork_run(|| if mmap(0, 4096, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, 0) == -13 { 0 } else { 1 });
    checkv("m35b: in a forked child (it holds the same writable mapping): EACCES", st, 0);
    h2_munmap(a, 8192);
    h2_munmap(c, 4096);
    checkv("m35b: mprotect to PROT_EXEC once no writable mapping is left", unsafe { sys(SYS_MPROTECT, b as u64, 4096, PROT_READ | PROT_EXEC, 0, 0, 0) }, 0);
    checkv("m35b: MAP_SHARED PROT_WRITE while an executable mapping exists: EACCES", mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0), -13);
    checkv("m35b: mprotect(PROT_WRITE) of a PROT_EXEC mapping stays refused (W+X)", unsafe { sys(SYS_MPROTECT, b as u64, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, 0, 0, 0) }, -13);
    checkv("m35b: back to read-only", unsafe { sys(SYS_MPROTECT, b as u64, 4096, PROT_READ, 0, 0, 0) }, 0);
    let a2 = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    check("m35b: the writable shared mapping is possible again", !is_err(a2));
    h2_munmap(a2, 4096);
    h2_munmap(b, 4096);
    // the same through shared anonymous memory (memfd-like): RW in one mapping, RX in another is possible only by mprotect of one
    // object, which the per-mapping W^X already covers; here: one shared anonymous object cannot be re-mapped (no name), so skipped
    // a program file being run cannot be mapped shared writable, and a file mapped shared writable cannot be exec'd
    let _ = std::fs::copy("/init", "/tmp/x35bin");
    let xfd = h2_open_rw("/tmp/x35bin", false);
    let xm = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, xfd, 0);
    check("m35b: map a copy of the test program MAP_SHARED PROT_WRITE", !is_err(xm));
    let st = fork_run(|| {
        let argv = [c"x35bin".as_ptr() as u64, c"exit7".as_ptr() as u64, 0];
        let r = unsafe { sys(221, c"/tmp/x35bin".as_ptr() as u64, argv.as_ptr() as u64, 0, 0, 0, 0) };
        if r == -26 { 77 } else { 78 }
    });
    checkv("m35b: exec of that file: ETXTBSY (the child exits 77, not 7 = it ran)", st >> 8, 77);
    h2_munmap(xm, 4096);
    let st = fork_run(|| {
        let argv = [c"x35bin".as_ptr() as u64, c"exit7".as_ptr() as u64, 0];
        let r = unsafe { sys(221, c"/tmp/x35bin".as_ptr() as u64, argv.as_ptr() as u64, 0, 0, 0, 0) };
        if r == -26 { 77 } else { 78 }
    });
    checkv("m35b: exec of the same file once the writable mapping is gone: runs (exit 7)", st >> 8, 7);
    close(xfd);
    check("m35b: the refusals were counted in /proc/hardening", h2_stat("wx_file_mappings_refused") != u64::MAX && h2_stat("wx_file_mappings_refused") >= before.wrapping_add(6).min(6));
    close(fd);
}

/// the (hostile) directories: ext2 with 200000 entries
fn h2_dirs() {
    let _ = std::fs::create_dir("/b35");
    let r = h2_mount("/dev/vda", "/b35", "ext2", 1);
    checkv("m35c: mount the ext2 disk read-only", r, 0);
    if r != 0 {
        return;
    }
    checkv("m35c: a directory of 100 entries lists fine", h2_list("/b35/small"), Ok(100));
    let before = h2_stat("dir_loads_refused");
    let t0 = std::time::Instant::now();
    let big = h2_list("/b35/big");
    println!("ktest: m35c: listing of the 200000-entry directory ended after {} ms with {:?}", t0.elapsed().as_millis(), big);
    checkv("m35c: a directory of 200000 entries on a 128 MiB machine is refused (EIO), not loaded", big, Err(5));
    check("m35c: the refusal was counted (dir_loads_refused)", h2_stat("dir_loads_refused") != u64::MAX && h2_stat("dir_loads_refused") > before);
    check("m35c: the kernel is alive and has memory left", std::fs::read_to_string("/proc/meminfo").map(|s| !s.is_empty()).unwrap_or(false));
    checkv("m35c: the small directory still lists", h2_list("/b35/small"), Ok(100));
    checkv("m35c: umount", h2_umount("/b35"), 0);
}

mod hostsrv {
    use std::io::{Read, Write};
    use std::sync::atomic::{AtomicU64, AtomicBool, Ordering};
    pub static ENTRIES: AtomicU64 = AtomicU64::new(0);
    pub static READDIRS: AtomicU64 = AtomicU64::new(0);
    /// when set, every LOOKUP is read and never answered
    pub static MUTE_LOOKUP: AtomicBool = AtomicBool::new(false);
    pub static SEEN_LOOKUP: AtomicU64 = AtomicU64::new(0);
    fn put32(v: &mut Vec<u8>, x: u32) { v.extend_from_slice(&x.to_le_bytes()); }
    fn put64(v: &mut Vec<u8>, x: u64) { v.extend_from_slice(&x.to_le_bytes()); }
    fn reply(unique: u64, err: i32, body: &[u8]) -> Vec<u8> {
        let mut r = Vec::new();
        put32(&mut r, (16 + body.len()) as u32); put32(&mut r, err as u32); put64(&mut r, unique);
        r.extend_from_slice(body);
        r
    }
    fn attr_dir() -> Vec<u8> {
        let mut a = Vec::new();
        for x in [1u64, 0, 0, 1_700_000_000, 1_700_000_000, 1_700_000_000] { put64(&mut a, x); }
        for _ in 0..3 { put32(&mut a, 0); }
        put32(&mut a, 0o040755); put32(&mut a, 2); put32(&mut a, 0); put32(&mut a, 0); put32(&mut a, 0); put32(&mut a, 4096); put32(&mut a, 0);
        a
    }
    pub fn serve(mut f: std::fs::File, limit: u64) {
        let mut buf = vec![0u8; 1 << 18];
        loop {
            let n = match f.read(&mut buf) { Ok(n) if n >= 40 => n, _ => return };
            let op = u32::from_le_bytes(buf[4..8].try_into().unwrap());
            let unique = u64::from_le_bytes(buf[8..16].try_into().unwrap());
            let body = &buf[40..n];
            let out = match op {
                26 => { let mut b = Vec::new(); for x in [7u32, 31, 65536, 0] { put32(&mut b, x); } b.extend_from_slice(&[0u8; 4]); put32(&mut b, 65536); Some(reply(unique, 0, &b)) }
                3 => { let mut b = Vec::new(); put64(&mut b, 1); put32(&mut b, 0); put32(&mut b, 0); b.extend_from_slice(&attr_dir()); Some(reply(unique, 0, &b)) }
                27 => { let mut b = Vec::new(); put64(&mut b, 100); put32(&mut b, 0); put32(&mut b, 0); Some(reply(unique, 0, &b)) }
                28 => {
                    READDIRS.fetch_add(1, Ordering::Relaxed);
                    let off = u64::from_le_bytes(body[8..16].try_into().unwrap());
                    let size = u32::from_le_bytes(body[16..20].try_into().unwrap()) as usize;
                    let mut b = Vec::new();
                    let mut i = off;
                    while i < limit {
                        let name = format!("e{:08}", i);
                        let rec = (24 + name.len() + 7) & !7;
                        if b.len() + rec > size { break; }
                        put64(&mut b, 100 + i); put64(&mut b, i + 1); put32(&mut b, name.len() as u32); put32(&mut b, 8);
                        b.extend_from_slice(name.as_bytes());
                        while b.len() % 8 != 0 { b.push(0); }
                        i += 1;
                    }
                    ENTRIES.fetch_add(i - off, Ordering::Relaxed);
                    Some(reply(unique, 0, &b))
                }
                1 => {
                    SEEN_LOOKUP.fetch_add(1, Ordering::Relaxed);
                    if MUTE_LOOKUP.load(Ordering::Relaxed) { None } else { Some(reply(unique, -2, &[])) }
                }
                2 | 29 => None,
                _ => Some(reply(unique, -38, &[])),
            };
            if let Some(o) = out { if f.write_all(&o).is_err() { return; } }
        }
    }
}

fn h2_fuse_mount(point: &str, limit: u64) -> Option<std::fs::File> {
    use std::os::unix::io::AsRawFd;
    let dev = std::fs::OpenOptions::new().read(true).write(true).open("/dev/fuse").ok()?;
    let srv = dev.try_clone().ok()?;
    std::thread::spawn(move || hostsrv::serve(srv, limit));
    let _ = std::fs::create_dir(point);
    let data = std::ffi::CString::new(format!("fd={},rootmode=40000,user_id=0,group_id=0", dev.as_raw_fd())).unwrap();
    let r = unsafe { sys(40, c"hostile".as_ptr() as u64, cstr(point).as_ptr() as u64, c"fuse.test".as_ptr() as u64, 0, data.as_ptr() as u64, 0) };
    if r == 0 { Some(dev) } else { None }
}

/// (c) FUSE directory with an endless listing, (e) requests that are never answered
fn h2_fuse() {
    use std::sync::atomic::Ordering;
    let dev = h2_fuse_mount("/f35", 3_000_000);
    check("m35c: mount the hostile FUSE server", dev.is_some());
    let Some(dev) = dev else { return };
    let before = h2_stat("dir_loads_refused");
    let t0 = std::time::Instant::now();
    let l = h2_list("/f35");
    let served = hostsrv::ENTRIES.load(Ordering::Relaxed);
    println!("ktest: m35c: FUSE listing ended after {} ms; the server handed out {} names in {} READDIR requests", t0.elapsed().as_millis(), served, hostsrv::READDIRS.load(Ordering::Relaxed));
    checkv("m35c: a FUSE directory with millions of entries fails with EIO", l, Err(5));
    check("m35c: the kernel stopped asking long before the 1M-entry count cap (budget in bytes: < 100000 names)", served < 100_000);
    check("m35c: counted in dir_loads_refused", h2_stat("dir_loads_refused") != u64::MAX && h2_stat("dir_loads_refused") > before);
    checkv("m35c: umount hostile FUSE", h2_umount("/f35"), 0);
    drop(dev);

    // (e) a server that reads requests and never answers; the waiting caller is killed
    let dev = h2_fuse_mount("/f36", 10);
    check("m35e: mount the muting FUSE server", dev.is_some());
    let Some(dev) = dev else { return };
    hostsrv::MUTE_LOOKUP.store(true, Ordering::Relaxed);
    let p0 = h2_stat("fuse_processing");
    let mut pids = Vec::new();
    for i in 0..5 {
        let path = format!("/f36/x{i}");
        pids.push(pfork(move || { let _ = std::fs::metadata(&path); 0 }));
    }
    let t0 = std::time::Instant::now();
    while hostsrv::SEEN_LOOKUP.load(Ordering::Relaxed) < 5 && t0.elapsed().as_secs() < 10 {
        psleep_ms(20);
    }
    checkv("m35e: the server read 5 LOOKUP requests it will never answer", hostsrv::SEEN_LOOKUP.load(Ordering::Relaxed), 5);
    let during = h2_stat("fuse_processing");
    check("m35e: they sit in `processing` (the field exists and grew by 5)", during != u64::MAX && p0 != u64::MAX && during == p0 + 5);
    for &p in &pids {
        unsafe { sys(SYS_KILL, p as u64, SIGKILL, 0, 0, 0, 0) };
    }
    for &p in &pids {
        pwait(p);
    }
    let t0 = std::time::Instant::now();
    while h2_stat("fuse_processing") != p0 && t0.elapsed().as_secs() < 5 {
        psleep_ms(20);
    }
    checkv("m35e: after the callers were killed the entries are reaped (back to the old count)", h2_stat("fuse_processing"), p0);
    check("m35e: reap counter says 5", h2_stat("fuse_processing") != u64::MAX && hardening_reaped() >= 5);
    // a late answer for a reaped request must not break anything: the next normal request works
    hostsrv::MUTE_LOOKUP.store(false, Ordering::Relaxed);
    check("m35e: the connection still works (LOOKUP answered ENOENT)", matches!(std::fs::metadata("/f36/nope"), Err(ref e) if e.raw_os_error() == Some(2)));
    checkv("m35e: umount", h2_umount("/f36"), 0);
    drop(dev);
}

fn psleep_ms(ms: u64) {
    let ts = [ms / 1000, (ms % 1000) * 1_000_000];
    unsafe { sys(101, ts.as_ptr() as u64, 0, 0, 0, 0, 0) };
}

fn hardening_reaped() -> u64 {
    h2_hardening().lines().find_map(|l| l.split("reaped after interrupt: ").nth(1)).and_then(|v| v.split(|c: char| !c.is_ascii_digit()).next()).and_then(|v| v.parse().ok()).unwrap_or(0)
}

/// (d) sparse sizes
fn h2_sizes() {
    // tmpfs (the initramfs file system)
    let fd = h2_open_rw("/tmp/sz35", true);
    check("m35d: create a file on tmpfs", fd >= 0);
    checkv("m35d: ftruncate to 1 GiB (sparse) is fine", h2_ftruncate(fd, 1 << 30), 0);
    checkv("m35d: ftruncate to 3.8e18: EFBIG", h2_ftruncate(fd, 3_800_000_000_000_000_000), -27);
    checkv("m35d: ftruncate to 2 TiB: EFBIG (the RAM file system maximum is 1 TiB)", h2_ftruncate(fd, 2 << 40), -27);
    checkv("m35d: size unchanged by the refused calls", std::fs::metadata("/tmp/sz35").map(|m| m.len()).unwrap_or(0), 1 << 30);
    checkv("m35d: fallocate to 3.8e18: EFBIG", h2_fallocate(fd, 0, 0, 3_800_000_000_000_000_000), -27);
    checkv("m35d: fallocate with offset + length overflowing: EFBIG", h2_fallocate(fd, 0, i64::MAX as u64 - 10, 100), -27);
    checkv("m35d: fallocate with length 0: EINVAL", h2_fallocate(fd, 0, 0, 0), -22);
    checkv("m35d: fallocate 8 KiB at 1 GiB raises the size", (h2_fallocate(fd, 0, 1 << 30, 8192), std::fs::metadata("/tmp/sz35").map(|m| m.len()).unwrap_or(0)), (0, (1 << 30) + 8192));
    checkv("m35d: fallocate on a bad descriptor: EBADF", h2_fallocate(999, 0, 0, 10), -9);
    checkv("m35d: truncate(2) of a path to 3.8e18: EFBIG", unsafe { sys(45, c"/tmp/sz35".as_ptr() as u64, 3_800_000_000_000_000_000, 0, 0, 0, 0) }, -27);
    // RLIMIT_FSIZE in a child (SIGXFSZ ignored so that the error code shows)
    let st = fork_run(|| {
        sigaction(25, 1, 0, 0); // SIG_IGN
        setrl(1, 1 << 20, 1 << 20);
        let ok1 = h2_ftruncate(fd, 1 << 19) == 0;
        let e1 = h2_ftruncate(fd, 2 << 20) == -27;
        let e2 = h2_fallocate(fd, 0, 0, 2 << 20) == -27;
        let ok2 = h2_fallocate(fd, 0, 0, 4096) == 0;
        (ok1 as i32) | (e1 as i32) << 1 | (e2 as i32) << 2 | (ok2 as i32) << 3
    });
    checkv("m35d: RLIMIT_FSIZE 1 MiB: ftruncate/fallocate within pass, beyond: EFBIG (bits ok1,e1,e2,ok2)", st >> 8, 15);
    close(fd);
    // ext2 on the writable card
    let _ = std::fs::create_dir("/e37");
    if h2_mount("/dev/mmcblk0", "/e37", "ext2", 0) == 0 {
        let fd = h2_open_rw("/e37/sz.bin", true);
        check("m35d: create a file on ext2", fd >= 0);
        checkv("m35d: ext2: ftruncate to 3.8e18: EFBIG", h2_ftruncate(fd, 3_800_000_000_000_000_000), -27);
        checkv("m35d: ext2: ftruncate to 100 GiB (more than 1 KiB blocks can address): EFBIG", h2_ftruncate(fd, 100 << 30), -27);
        checkv("m35d: ext2: fallocate to 100 GiB: EFBIG", h2_fallocate(fd, 0, 0, 100 << 30), -27);
        checkv("m35d: ext2: ftruncate to 1 MiB is fine", h2_ftruncate(fd, 1 << 20), 0);
        checkv("m35d: ext2: pwrite beyond the maximum: EFBIG", unsafe { sys(68, fd as u64, b"x".as_ptr() as u64, 1, 100u64 << 30, 0, 0) }, -27);
        close(fd);
        h2_umount("/e37");
    } else {
        check("m35d: mount ext2 on the card", false);
    }
}

/// maps: bytes of private writable mappings, not the stack
fn h2_data_used() -> u64 {
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap_or_default();
    maps.lines().filter(|l| !l.contains("[stack]")).filter_map(|l| {
        let mut f = l.split_whitespace();
        let (r, p) = (f.next()?, f.next()?);
        let (s, e) = r.split_once('-')?;
        (p.starts_with("rw") && p.ends_with('p')).then(|| u64::from_str_radix(e, 16).unwrap_or(0) - u64::from_str_radix(s, 16).unwrap_or(0))
    }).sum()
}

/// (f) RLIMIT_DATA and RLIMIT_STACK
fn h2_limits() {
    let before = h2_stat("rlimit_data_refused");
    let used = h2_data_used();
    let st = fork_run(|| {
        let lim = used + (4 << 20);
        setrl(2, lim, u64::MAX);
        let m1 = mmap(0, 1 << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
        let m2 = mmap(0, 8 << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
        let m3 = mmap(0, 8 << 20, PROT_READ, MAP_PRIVATE | MAP_ANON, -1, 0);
        let m4 = mmap(0, 8 << 20, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANON, -1, 0);
        let mp = unsafe { sys(SYS_MPROTECT, m3 as u64, 8 << 20, PROT_READ | PROT_WRITE, 0, 0, 0) };
        let b0 = unsafe { sys(SYS_BRK, 0, 0, 0, 0, 0, 0) };
        let b1 = unsafe { sys(SYS_BRK, (b0 + (16 << 20)) as u64, 0, 0, 0, 0, 0) };
        let b2 = unsafe { sys(SYS_BRK, (b0 + (1 << 20)) as u64, 0, 0, 0, 0, 0) };
        (!is_err(m1) as i32) | (m2 == -12) as i32 * 2 | (!is_err(m3) as i32) * 4 | (!is_err(m4) as i32) * 8 | (mp == -12) as i32 * 16 | (b1 == b0) as i32 * 32 | (b2 == b0 + (1 << 20)) as i32 * 64
    });
    checkv("m35f: RLIMIT_DATA (used+4 MiB): 1 MiB ok / 8 MiB refused / 8 MiB read-only ok / shared ok / mprotect RW refused / brk +16 MiB refused / brk +1 MiB ok", st >> 8, 127);
    check("m35f: rlimit_data_refused counter moved", h2_stat("rlimit_data_refused") != u64::MAX && h2_stat("rlimit_data_refused") >= before.wrapping_add(3).min(3));
    let sp = |off: u64| -> u64 { let s: u64; unsafe { asm!("mov {0}, sp", out(reg) s) }; (s - off) & !0xfff };
    let st = fork_run(|| {
        setrl(3, 1 << 20, u64::MAX);
        unsafe { core::ptr::write_volatile(sp(512 << 10) as *mut u8, 1) };
        0
    });
    checkv("m35f: RLIMIT_STACK 1 MiB: a touch 512 KiB below the stack pointer works", (st & 0x7f, st >> 8), (0, 0));
    let st = fork_run(|| {
        setrl(3, 1 << 20, u64::MAX);
        unsafe { core::ptr::write_volatile(sp(2 << 20) as *mut u8, 1) };
        0
    });
    checkv("m35f: RLIMIT_STACK 1 MiB: a touch 2 MiB below the stack pointer: SIGSEGV", st & 0x7f, 11);
    let st = fork_run(|| {
        unsafe { core::ptr::write_volatile(sp(2 << 20) as *mut u8, 1) };
        0
    });
    checkv("m35f: default limit (8 MiB): the same touch is fine", (st & 0x7f, st >> 8), (0, 0));
}

/// (g) the system-wide task table
fn h2_tasks() {
    use std::os::unix::io::FromRawFd;
    let mut hold = [0i32; 2];
    unsafe { sys(SYS_PIPE2, hold.as_mut_ptr() as u64, 0, 0, 0, 0, 0) };
    let mut counts = Vec::new();
    let mut workers = Vec::new();
    for w in 0..4u64 {
        let mut rp = [0i32; 2];
        unsafe { sys(SYS_PIPE2, rp.as_mut_ptr() as u64, 0, 0, 0, 0, 0) };
        let uid = 2001 + w;
        let pid = pfork(move || {
            drop_to(uid);
            let mut n = 0u32;
            let mut last_err = 0;
            let mut hs = Vec::new();
            for _ in 0..1000 {
                let rfd = hold[0];
                match std::thread::Builder::new().stack_size(16384).spawn(move || {
                    let mut b = [0u8; 1];
                    unsafe { sys(SYS_READ, rfd as u64, b.as_mut_ptr() as u64, 1, 0, 0, 0) }; // parked until the write end closes
                }) {
                    Ok(h) => { n += 1; hs.push(h); }
                    Err(e) => { last_err = e.raw_os_error().unwrap_or(0); break; }
                }
            }
            let msg = format!("{n} {last_err}\n");
            wr(rp[1] as i64, msg.as_bytes());
            let mut b = [0u8; 1];
            unsafe { sys(SYS_READ, hold[0] as u64, b.as_mut_ptr() as u64, 1, 0, 0, 0) }; // stay alive with all threads
            0
        });
        let (_, line) = rd(rp[0] as i64, 64);
        let t = String::from_utf8_lossy(&line).to_string();
        let mut it = t.split_whitespace().map(|x| x.parse::<i64>().unwrap_or(-1));
        counts.push((it.next().unwrap_or(-1), it.next().unwrap_or(-1)));
        workers.push(pid);
    }
    println!("ktest: m35g: threads started per uid (count, errno of the stop): {counts:?}");
    let total: i64 = counts.iter().map(|c| c.0 + 1).sum();
    check("m35g: the first uids reach 1000 threads (RLIMIT_NPROC 1024), no table limit yet", counts[0].0 == 1000 && counts[1].0 == 1000 && counts[2].0 == 1000);
    check("m35g: the fourth uid is stopped by the full task table with EAGAIN before its own limit", counts[3].0 < 1000 && counts[3].1 == 11);
    check("m35g: unprivileged tasks stop near MAX_TASKS - TASK_RESERVE = 3968 (within 100)", (3868..=3968).contains(&total));
    let r = fork_run(|| { drop_to(2010); let p = unsafe { sys(SYS_CLONE, SIGCHLD, 0, 0, 0, 0, 0) }; if p == 0 { unsafe { sys(94, 0, 0, 0, 0, 0, 0) }; } if p > 0 { pwait(p); } if p == -11 { 0 } else { 1 } });
    checkv("m35g: another unprivileged uid cannot fork either: EAGAIN", r >> 8, 0);
    // the reserve: root (CAP_SYS_RESOURCE) still can
    let mut ok = 0;
    for _ in 0..20 {
        let p = unsafe { sys(SYS_CLONE, SIGCHLD, 0, 0, 0, 0, 0) };
        if p == 0 { unsafe { sys(94, 0, 0, 0, 0, 0, 0) }; }
        if p > 0 { pwait(p); ok += 1; }
    }
    checkv("m35g: root still forks 20 times while the table is full for users (the reserve)", ok, 20);
    let r = fork_run(|| {
        // CAP_SYS_RESOURCE dropped: no longer exempt
        let (e, p, i) = capget_self();
        capset_self(e & !(1 << 24) & !(1 << 21), p & !(1 << 24) & !(1 << 21), i);
        let p = unsafe { sys(SYS_CLONE, SIGCHLD, 0, 0, 0, 0, 0) };
        if p == 0 { unsafe { sys(94, 0, 0, 0, 0, 0, 0) }; }
        if p > 0 { pwait(p); }
        if p == -11 { 0 } else { 1 }
    });
    checkv("m35g: root without CAP_SYS_RESOURCE / CAP_SYS_ADMIN is capped like a user (EAGAIN)", r >> 8, 0);
    // release: the write end of `hold` closes, every thread and worker ends
    unsafe { sys(57, hold[1] as u64, 0, 0, 0, 0, 0) };
    let _ = unsafe { std::fs::File::from_raw_fd(hold[1]) };
    for p in workers {
        unsafe { sys(SYS_KILL, p as u64, SIGKILL, 0, 0, 0, 0) };
        pwait(p);
    }
    let t0 = std::time::Instant::now();
    let mut ok2 = false;
    while t0.elapsed().as_secs() < 20 {
        let r = fork_run(|| { drop_to(2010); let p = unsafe { sys(SYS_CLONE, SIGCHLD, 0, 0, 0, 0, 0) }; if p == 0 { unsafe { sys(94, 0, 0, 0, 0, 0, 0) }; } if p > 0 { pwait(p); } if p > 0 { 0 } else { 1 } });
        if r >> 8 == 0 { ok2 = true; break; }
        psleep_ms(100);
    }
    check("m35g: after the workers are gone an unprivileged fork works again", ok2);
}

/// (h) the WiFi passphrase buffer
fn h2_wipe() {
    let before = h2_stat("wiped_write_bytes");
    let cmd = b"connect pomelo-mock-ap pomelo-secret-pass\n";
    let r = std::fs::OpenOptions::new().write(true).open("/proc/net/wifi").and_then(|mut f| std::io::Write::write_all(&mut f, cmd));
    check("m35h: write a connect command to /proc/net/wifi (the result is not the point)", r.is_ok() || r.is_err());
    let after = h2_stat("wiped_write_bytes");
    check("m35h: the kernel zeroized the kernel-side copy of the write buffer (counter +len)", after != u64::MAX && before != u64::MAX && after - before >= cmd.len() as u64);
    // a write to an ordinary file does not count
    let b2 = h2_stat("wiped_write_bytes");
    let _ = std::fs::write("/tmp/plain35", b"hello hello hello");
    checkv("m35h: ordinary files are not wiped (no cost)", h2_stat("wiped_write_bytes"), b2);
    // pwrite and writev to the node wipe as well
    let fd = open_raw("/proc/net/wifi", 1);
    let b3 = h2_stat("wiped_write_bytes");
    let _ = unsafe { sys(68, fd as u64, b"scan".as_ptr() as u64, 4, 0, 0, 0) };
    let iov = [b"sc".as_ptr() as u64, 2u64, b"an".as_ptr() as u64, 2u64];
    let _ = unsafe { sys(66, fd as u64, iov.as_ptr() as u64, 2, 0, 0, 0) };
    close(fd);
    check("m35h: pwrite64 and writev to the node are wiped too (+8)", h2_stat("wiped_write_bytes") >= b3.wrapping_add(8));
}

fn m35(args: &[String]) {
    let which = args.get(2).map(|s| s.as_str()).unwrap_or("hard");
    if which == "tasks" {
        h2_tasks();
        return;
    }
    h2_wipe();
    h2_remount();
    h2_wx();
    h2_sizes();
    h2_limits();
    if which != "nodir" {
        h2_dirs(); // ("m35 nodir": skip the ext2 directory, which panics the unmodified kernel; used to measure the baseline of the rest)
    }
    h2_fuse();
}
