// SPDX-License-Identifier: GPL-2.0-only
// Kernel heap / path resolution tests and counters (included by ktest.rs): `ktest p-heapcnt` (counts per syscall, not in any group) and group m39.

/// /proc/heapstat as (name, value) pairs.
fn hs_read() -> Vec<(String, u64)> {
    let t = std::fs::read_to_string("/proc/heapstat").unwrap_or_default();
    t.lines().filter_map(|l| { let (k, v) = l.split_once(' ')?; Some((k.to_string(), v.parse().ok()?)) }).collect()
}

fn hs_get(v: &[(String, u64)], k: &str) -> i64 {
    v.iter().find(|(n, _)| n == k).map(|x| x.1 as i64).unwrap_or(0)
}

// `ktest p-heapcnt` as init: kernel heap calls and global-heap-lock acquisitions per call of the hot syscalls.
fn c_heapcnt() {
    std::fs::create_dir_all("/tmp/a/b/c/d/e/f").ok();
    std::fs::write("/tmp/bench", b"0123456789abcdef").unwrap();
    std::fs::write("/tmp/a/b/c/d/e/f/g", b"x").unwrap();
    let keys = ["allocs", "deallocs", "locks", "hits", "refills", "flushes"];
    let snap = || { let v = hs_read(); keys.map(|k| hs_get(&v, k)) };
    // overhead of one read pair (the second read's open path allocates before its snapshot)
    let _ = snap();
    let a = snap();
    let b = snap();
    let ov: Vec<i64> = (0..keys.len()).map(|i| b[i] - a[i]).collect();
    let fd = unsafe { sys(56, AT_FDCWD_U, c"/tmp/bench".as_ptr() as u64, 2, 0, 0, 0) };
    let buf = [7u8; 16];
    let mut rb = [0u8; 16];
    let run = |name: &str, n: i64, f: &mut dyn FnMut()| {
        for _ in 0..20 { f(); } // warm up (magazines, caches)
        let a = snap();
        for _ in 0..n { f(); }
        let b = snap();
        let per: Vec<String> = (0..keys.len()).map(|i| format!("{} {:.2}", keys[i], (b[i] - a[i] - ov[i]) as f64 / n as f64)).collect();
        println!("heapcnt: {name}: {}", per.join(" "));
    };
    let ex = |p: &std::ffi::CStr| { let mut st = [0u8; 128]; unsafe { sys(79, AT_FDCWD_U, p.as_ptr() as u64, st.as_mut_ptr() as u64, 0, 0, 0) }; };
    run("getpid", 2000, &mut || { unsafe { sys(172, 0, 0, 0, 0, 0, 0) }; });
    run("openat+close /tmp/bench", 2000, &mut || { let f = unsafe { sys(56, AT_FDCWD_U, c"/tmp/bench".as_ptr() as u64, 0, 0, 0, 0) }; unsafe { sys(57, f as u64, 0, 0, 0, 0, 0) }; });
    run("openat+close /tmp/a/b/c/d/e/f/g", 2000, &mut || { let f = unsafe { sys(56, AT_FDCWD_U, c"/tmp/a/b/c/d/e/f/g".as_ptr() as u64, 0, 0, 0, 0) }; unsafe { sys(57, f as u64, 0, 0, 0, 0, 0) }; });
    run("stat /tmp/bench", 2000, &mut || ex(c"/tmp/bench"));
    run("stat /tmp/a/b/c/d/e/f/g", 2000, &mut || ex(c"/tmp/a/b/c/d/e/f/g"));
    run("pwrite 16 B", 2000, &mut || { unsafe { sys(68, fd as u64, buf.as_ptr() as u64, 16, 0, 0, 0) }; });
    run("pread 16 B", 2000, &mut || { unsafe { sys(67, fd as u64, rb.as_mut_ptr() as u64, 16, 0, 0, 0) }; });
    run("mmap+munmap 4 KiB", 2000, &mut || { let p = mmap(0, 4096, 3, 0x22, -1, 0); unsafe { sys(SYS_MUNMAP, p as u64, 4096, 0, 0, 0, 0) }; });
    run("fork+exit+wait", 200, &mut || { let c = pfork(|| 0); pwait(c); });
    run("fork+exec(/init)+wait", 100, &mut || {
        let c = pfork(|| {
            let argv = [c"init".as_ptr() as u64, c"p-nop".as_ptr() as u64, 0];
            let envp = [0u64];
            unsafe { sys(221, c"/init".as_ptr() as u64, argv.as_ptr() as u64, envp.as_ptr() as u64, 0, 0, 0) };
            1
        });
        pwait(c);
    });
    let (mut p1, mut p2) = ([0i32; 2], [0i32; 2]);
    run("pipe2+close x2", 1000, &mut || { unsafe { sys(SYS_PIPE2, p1.as_mut_ptr() as u64, 0, 0, 0, 0, 0); sys(57, p1[0] as u64, 0, 0, 0, 0, 0); sys(57, p1[1] as u64, 0, 0, 0, 0, 0); } });
    let _ = &mut p2;
}

// ---------------------------------------------------------------------------------------------------------------
// `ktest p-walkdiff` (init): differential test of the path resolution against a kernel built with the old implementation
// next to the new one (/proc/walkdiff exists only in that special build; see docs/lock-scaling/SCALING.md).  Not part of any group.
// ---------------------------------------------------------------------------------------------------------------
fn wd_build_tree() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let long = "n".repeat(255);
    let toolong = "t".repeat(256);
    for d in ["/w", "/w/a", "/w/a/b", "/w/a/b/c", "/w/b", "/w/noperm", "/w/noperm/x", "/w/ro", "/w/a/b/c/d", "/w/z"] {
        std::fs::create_dir_all(d).unwrap();
    }
    for f in ["/w/f", "/w/a/f", "/w/a/b/f", "/w/a/b/c/f", "/w/noperm/x/f", "/w/z/g"] {
        std::fs::write(f, b"x").unwrap();
    }
    std::fs::write(format!("/w/{long}"), b"x").unwrap();
    let _ = std::fs::write(format!("/w/{toolong}"), b"x");
    for (target, link) in [
        ("a", "/w/rel"), ("/w/a", "/w/abs"), ("..", "/w/a/up"), ("../..", "/w/a/b/up2"), ("/", "/w/a/toroot"), ("l2", "/w/l1"), ("l1", "/w/l2"), ("loop", "/w/loop"),
        ("a/b/c", "/w/dirlink"), ("f", "/w/flink"), ("/w/a/b/../b/c/./f", "/w/weird"), ("nonexist", "/w/dangling"), ("./a/./b/", "/w/slashlink"),
        ("../../..", "/w/a/b/up3"), ("/w/a/b/up3/w", "/w/chain1"), ("chain1", "/w/chain2"), ("dirlink/d", "/w/a/viadir"), ("noperm", "/w/np"), ("z/g", "/w/zg"),
    ] {
        let _ = symlink(target, link);
    }
    // a chain of 45 links: ELOOP territory (MAX_SYMLINKS = 40)
    for i in 0..45 {
        let _ = symlink(if i == 44 { "/w/f".to_string() } else { format!("c{}", i + 1) }, format!("/w/c{i}"));
    }
    std::fs::set_permissions("/w/noperm", std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions("/w/a/b/c/d", std::fs::Permissions::from_mode(0o600)).unwrap();
    for d in ["/w", "/w/a", "/w/a/b", "/w/a/b/c", "/w/b", "/w/ro", "/w/z"] {
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
}

fn wd_fuzz(tag: &str, iters: u64, seed: u64, bases: &[&str], ctl: &std::fs::File) {
    let long = "n".repeat(255);
    let toolong = "t".repeat(256);
    let vocab: Vec<String> = ["", ".", "..", "..", "a", "b", "c", "d", "f", "g", "x", "z", "l1", "l2", "loop", "abs", "rel", "up", "up2", "up3", "toroot", "dirlink", "flink", "weird", "dangling",
        "slashlink", "chain1", "chain2", "c0", "c10", "c44", "viadir", "np", "noperm", "zg", "w", "nonexist"].iter().map(|s| s.to_string()).chain([long.clone(), toolong.clone()]).collect();
    let good = ["a", "b", "c", "d", "f", "..", "..", ".", "a", "b", "c", "up", "up2", "rel", "abs", "l1", "dirlink", "flink", "weird", "slashlink", "chain1", "c0", "c30", "np", "noperm", "x", "viadir", "z", "g", "zg", "toroot", "w"];
    let mut s = seed | 1;
    let mut rnd = move || { s ^= s << 13; s ^= s >> 7; s ^= s << 17; s };
    use std::io::Write;
    let mut ctl = ctl;
    for _ in 0..iters {
        let n = 1 + (rnd() % 4) as usize;
        let mut p = String::new();
        if rnd() % 3 != 0 { p.push('/'); if rnd() % 6 != 0 { p.push_str("w/"); } }
        for i in 0..n {
            if i > 0 { p.push('/'); }
            if rnd() % 5 == 0 && i > 0 { p.push('/'); }
            // mostly names that exist (so that walks get deep and symlinks are followed), sometimes anything
            let k = if rnd() % 16 != 0 { (rnd() % good.len() as u64) as usize } else { (rnd() % vocab.len() as u64) as usize };
            p.push_str(if rnd() % 16 != 0 { good[k % good.len()] } else { &vocab[k % vocab.len()] });
        }
        if rnd() % 4 == 0 { p.push('/'); }
        if rnd() % 40 == 0 { p = "/".repeat(1 + (rnd() % 5) as usize); }
        if rnd() % 2 == 0 {
            // a path that exists (so that the walk gets deep, goes through symlinks and "..", and succeeds) from the process's own view
            let mut cur = if rnd() % 3 == 0 { String::from("/") } else { String::from("/w") };
            if std::fs::metadata(&cur).is_err() { cur = String::from("/"); }
            let steps = 1 + rnd() % 6;
            for _ in 0..steps {
                let mut names: Vec<String> = std::fs::read_dir(&cur).map(|d| d.filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().into_owned()).collect()).unwrap_or_default();
                names.extend(["..", ".", "..", "x"].iter().map(|s| s.to_string()));
                let pick = names[(rnd() % names.len() as u64) as usize].clone();
                let next = if cur.ends_with('/') { format!("{cur}{pick}") } else { format!("{cur}/{pick}") };
                if std::fs::metadata(&next).is_err() && rnd() % 4 != 0 { break; }
                cur = next;
            }
            p = cur;
            if rnd() % 2 == 0 && p.starts_with('/') && p.len() > 1 { p = p[1..].to_string(); } // relative to the base
            if rnd() % 6 == 0 { p.push('/'); }
        }
        let base = bases[(rnd() % bases.len() as u64) as usize];
        let msg = format!("{base}\x01{p}\x01{}", if rnd() % 2 == 0 { "1" } else { "0" });
        ctl.write_all(msg.as_bytes()).unwrap();
    }
    // a few deep / long paths
    for depth in [10usize, 17, 18, 40, 300, 2000] {
        let p = format!("/{}", "a/..".repeat(depth / 2) + &"/w".repeat(depth % 3));
        let _ = ctl.write_all(format!("/\x01{p}\x01{}", 1).as_bytes());
        let deep = format!("/w/{}", "a/../".repeat(depth / 2));
        let _ = ctl.write_all(format!("/w\x01{deep}f\x01{}", 0).as_bytes());
    }
    let _ = tag;
}

fn c_walkdiff() {
    wd_build_tree();
    let bases = ["/", "/w", "/w/a", "/w/a/b", "/w/a/b/c", "/w/l1", "/w/rel", "/w/a/..", "/zz", "/w/noperm/x", "/w/a/up", "/w/dirlink", "/w/f"];
    let iters = 20_000u64;
    let ctl = std::fs::OpenOptions::new().write(true).open("/proc/walkdiff").expect("open /proc/walkdiff");
    let ctl = &ctl;
    wd_fuzz("root", iters, 0x1234_5678_9abc_def1, &bases, ctl);
    let c = pfork(|| { drop_to(1000); wd_fuzz("uid1000", iters, 0xdead_beef_cafe_f00d, &bases, ctl); 0 });
    pwait(c);
    let c = pfork(|| { unsafe { sys(51, c"/w".as_ptr() as u64, 0, 0, 0, 0, 0) }; wd_fuzz("chroot /w", iters, 0x1111_2222_3333_4444, &bases, ctl); 0 });
    pwait(c);
    let c = pfork(|| { unsafe { sys(51, c"/w/a/b".as_ptr() as u64, 0, 0, 0, 0, 0) }; wd_fuzz("chroot /w/a/b", iters, 0x5555_6666_7777_8888, &bases, ctl); 0 });
    pwait(c);
    let c = pfork(|| { unsafe { sys(51, c"/w/a".as_ptr() as u64, 0, 0, 0, 0, 0) }; drop_to(1000); wd_fuzz("chroot /w/a uid1000", iters, 0x9999_aaaa_bbbb_cccc, &bases, ctl); 0 });
    pwait(c);
    let c = pfork(|| { unsafe { sys(51, c"/w/dirlink".as_ptr() as u64, 0, 0, 0, 0, 0) }; wd_fuzz("chroot via symlink", iters, 0x0f0f_1e1e_2d2d_3c3c, &bases, ctl); 0 });
    pwait(c);
    println!("walkdiff result: {}", std::fs::read_to_string("/proc/walkdiff").unwrap_or_default().trim());
}

// ---------------------------------------------------------------------------------------------------------------
// Group m39 (`ktest m39`): the per-CPU kernel heap cache and path resolution.  Not part of `all`.
// ---------------------------------------------------------------------------------------------------------------
fn m39_stat(name: &str) -> i64 {
    hs_get(&hs_read(), name)
}

fn m39_free_kb() -> i64 {
    let t = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
    t.lines().find(|l| l.starts_with("MemFree:")).and_then(|l| l.split_whitespace().nth(1)).and_then(|v| v.parse().ok()).unwrap_or(0)
}

fn m39_heap() {
    use std::os::unix::net::UnixDatagram;
    std::fs::create_dir_all("/tmp/p39").unwrap();
    std::fs::write("/tmp/p39/empty", b"").unwrap();
    let pcpu = m39_stat("pcpu");
    std::thread::sleep(std::time::Duration::from_millis(300)); // let the CPUs go idle and flush
    let (used0, free0) = (m39_stat("used"), m39_free_kb());
    let s0 = hs_read();
    // 1. random-size kernel buffers from 4 threads: read(fd, buf, n) allocates and frees an n-byte kernel buffer (sizes cross the cache classes: 1..6000)
    let ths: Vec<_> = (0..4u64).map(|t| std::thread::spawn(move || {
        let fd = unsafe { sys(56, AT_FDCWD_U, c"/tmp/p39/empty".as_ptr() as u64, 0, 0, 0, 0) };
        let mut x = 0x9e37_79b9_7f4a_7c15u64 ^ (t + 1).wrapping_mul(0x1234_5678_9abc_def1);
        let mut buf = vec![0u8; 6000];
        let mut bad = 0u32;
        for _ in 0..4000 {
            x ^= x << 13; x ^= x >> 7; x ^= x << 17;
            let n = if x % 10 != 0 { 1 + (x >> 8) % 512 } else { 1 + (x >> 8) % 6000 };
            if unsafe { sys(63, fd as u64, buf.as_mut_ptr() as u64, n, 0, 0, 0) } != 0 { bad += 1; }
        }
        unsafe { sys(57, fd as u64, 0, 0, 0, 0, 0) };
        bad
    })).collect();
    let bad: u32 = ths.into_iter().map(|h| h.join().unwrap()).sum();
    checkv("m39: random-size kernel buffers from 4 threads", bad, 0);
    // 2. blocks allocated on one CPU and freed on another: datagrams (one kernel buffer per message) sent by two threads, received by two others;
    //    payload = byte pattern of the sequence number, checked on receipt
    let (a1, b1) = UnixDatagram::pair().unwrap();
    let (a2, b2) = UnixDatagram::pair().unwrap();
    let per = 6000u32;
    let mk = |s: UnixDatagram, tag: u8| std::thread::spawn(move || {
        let mut x = 0x2545_f491_4f6c_dd1du64 ^ tag as u64;
        for i in 0..per {
            x ^= x << 13; x ^= x >> 7; x ^= x << 17;
            let n = 1 + (x % 500) as usize;
            let msg: Vec<u8> = (0..n).map(|k| (i as u8).wrapping_add(k as u8).wrapping_add(tag)).collect();
            s.send(&msg).unwrap();
        }
    });
    let rv = |r: UnixDatagram, tag: u8| std::thread::spawn(move || {
        let mut buf = [0u8; 512];
        let mut bad = 0u32;
        for i in 0..per {
            let n = r.recv(&mut buf).unwrap();
            if n == 0 || (0..n).any(|k| buf[k] != (i as u8).wrapping_add(k as u8).wrapping_add(tag)) { bad += 1; }
        }
        bad
    });
    let (p1, p2) = (mk(a1, 1), mk(a2, 2));
    let (c1, c2) = (rv(b1, 1), rv(b2, 2));
    p1.join().unwrap();
    p2.join().unwrap();
    let bad = c1.join().unwrap() + c2.join().unwrap();
    checkv("m39: datagrams allocated on one CPU, freed on another keep their contents", bad, 0);
    // 3. the cache did its job (or, with heap.pcpu=0, did not exist), and no memory was lost
    let s1 = hs_read();
    let d = |k: &str| hs_get(&s1, k) - hs_get(&s0, k);
    let calls = d("allocs") + d("deallocs");
    println!("ktest: m39: stress: {} allocs, {} deallocs, {} global heap lock acquisitions, {} cache hits, {} refills, {} flushes, pcpu {}", d("allocs"), d("deallocs"), d("locks"), d("hits"), d("refills"), d("flushes"), pcpu);
    println!("ktest: m39: uncached allocations by size: <=1K {} <=2K {} <=4K {} <=8K {} <=16K {} <=64K {} <=1M {} >1M {}", d("uncached_le1K"), d("uncached_le2K"), d("uncached_le4K"), d("uncached_le8K"), d("uncached_le16K"), d("uncached_le64K"), d("uncached_le1M"), d("uncached_gt1M"));
    check("m39: enough calls were counted", calls > 50_000);
    if pcpu == 1 {
        check("m39: global heap lock taken for less than 1/4 of the calls", d("locks") * 4 < calls);
        check("m39: cache served most allocations", d("hits") * 2 > d("allocs"));
    } else {
        check("m39: cache off: every call took the global lock", d("locks") >= calls && d("hits") == 0);
    }
    std::thread::sleep(std::time::Duration::from_millis(400)); // all CPUs idle for a few ticks: the idle loop gives the cache back
    let cached = m39_stat("cached_bytes");
    println!("ktest: m39: cached bytes after idle: {cached}");
    check("m39: idle CPUs gave their blocks back", cached < 16 * 1024);
    let (used1, free1) = (m39_stat("used"), m39_free_kb());
    println!("ktest: m39: heap used {used0} -> {used1}, free {free0} -> {free1} kB");
    check("m39: no kernel heap leak after 2 x 24000 buffers and 12000 datagrams", (used1 - used0).abs() < 64 * 1024);
    check("m39: no frame leak", (free1 - free0).abs() < 256);
}

fn m39_open(path: &str, flags: u64) -> i64 {
    let r = unsafe { sys(56, AT_FDCWD_U, cstr(path).as_ptr() as u64, flags, 0, 0, 0) };
    if r >= 0 { unsafe { sys(57, r as u64, 0, 0, 0, 0, 0) }; 0 } else { r }
}

fn m39_stat_path(path: &str, flags: u64) -> i64 {
    let mut st = [0u8; 128];
    unsafe { sys(79, AT_FDCWD_U, cstr(path).as_ptr() as u64, st.as_mut_ptr() as u64, flags, 0, 0) }
}

fn m39_getcwd() -> String {
    let mut b = [0u8; 512];
    let n = unsafe { sys(17, b.as_mut_ptr() as u64, 512, 0, 0, 0, 0) };
    if n <= 0 { return format!("err{n}"); }
    String::from_utf8_lossy(&b[..(n as usize - 1)]).into_owned()
}

fn m39_paths() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let r = "/tmp/p39t";
    let _ = std::fs::remove_dir_all(r);
    std::fs::create_dir_all(format!("{r}/a/b")).unwrap();
    std::fs::write(format!("{r}/f"), b"file").unwrap();
    std::fs::write(format!("{r}/a/b/g"), b"g").unwrap();
    let deep = format!("{r}/deep/{}", "d/".repeat(40));
    std::fs::create_dir_all(&deep).unwrap();
    std::fs::write(format!("{deep}end"), b"end").unwrap();
    let name255 = "n".repeat(255);
    std::fs::write(format!("{r}/{name255}"), b"x").unwrap();
    symlink("f", format!("{r}/lf")).unwrap();
    symlink("a/b", format!("{r}/ld")).unwrap();
    symlink("l2", format!("{r}/l1")).unwrap();
    symlink("l1", format!("{r}/l2")).unwrap();
    symlink("self", format!("{r}/self")).unwrap();
    symlink("../../f", format!("{r}/a/b/up")).unwrap();
    for i in 0..45 {
        symlink(if i == 44 || i == 39 && false { "f".to_string() } else { format!("k{}", i + 1) }, format!("{r}/k{i}")).unwrap();
    }
    // a chain of exactly 40 links ending at a file, one of 41 ending at it, from different starts
    symlink("f", format!("{r}/j39")).unwrap();
    for i in (0..39).rev() { symlink(format!("j{}", i + 1), format!("{r}/j{i}")).unwrap(); }   // j0 -> j1 -> ... -> j39 -> f : 40 links
    symlink("j0", format!("{r}/m0")).unwrap();                                                 // 41 links
    let p = |s: &str| format!("{r}/{s}");
    checkv("m39: plain path", m39_open(&p("a/b/g"), 0), 0);
    checkv("m39: missing component", m39_open(&p("a/x/g"), 0), -2);
    checkv("m39: file used as a directory", m39_open(&p("f/x"), 0), -20);
    checkv("m39: trailing slash on a file", m39_open(&format!("{}/", p("f")), 0), -20);
    checkv("m39: trailing slash on a directory", m39_open(&format!("{}/", p("a")), 0), 0);
    checkv("m39: slashes and dots", m39_open(&format!("{r}//a/./b///../b/./g"), 0), 0);
    checkv("m39: symlink to file", m39_open(&p("lf"), 0), 0);
    checkv("m39: symlink to file with trailing slash", m39_open(&format!("{}/", p("lf")), 0), -20);
    checkv("m39: symlink to directory", m39_open(&p("ld/g"), 0), 0);
    checkv("m39: O_NOFOLLOW on a symlink", m39_open(&p("lf"), 0x8000 /* O_NOFOLLOW */), -40);
    checkv("m39: lstat of a symlink", m39_stat_path(&p("lf"), 0x100), 0);
    checkv("m39: symlink loop", m39_open(&p("l1"), 0), -40);
    checkv("m39: self loop", m39_open(&p("self"), 0), -40);
    checkv("m39: relative symlink with ..", m39_open(&p("a/b/up"), 0), 0);
    checkv("m39: 40 symlinks in a row are allowed", m39_open(&p("j0"), 0), 0);
    checkv("m39: the 41st is ELOOP", m39_open(&p("m0"), 0), -40);
    checkv("m39: 45 symlinks in a row", m39_open(&p("k0"), 0), -40);
    checkv("m39: path of 40 nested directories", m39_open(&format!("{deep}end"), 0), 0);
    checkv("m39: 40 nested directories, then .. back out", m39_open(&format!("{deep}{}f", "../".repeat(41)), 0), 0);
    checkv("m39: .. above the root stays at the root", m39_open(&format!("{}tmp/p39t/f", "../".repeat(50)), 0), 0);
    checkv("m39: 255-byte name", m39_open(&p(&name255), 0), 0);
    checkv("m39: 256-byte name", m39_open(&p(&"n".repeat(256)), 0), -36);
    let pad = |n: usize| { let base = format!("{r}/"); let mut s = base.clone(); while s.len() + 2 <= n - 1 { s.push_str("./"); } while s.len() < n - 1 { s.push('/'); } s.push('f'); s };
    checkv("m39: path of exactly 4096 bytes", { let s = pad(4096); assert_eq!(s.len(), 4096); m39_open(&s, 0) }, 0);
    checkv("m39: path of 4097 bytes", { let s = pad(4097); assert_eq!(s.len(), 4097); m39_open(&s, 0) }, -36);
    checkv("m39: empty path", m39_open("", 0), -2);
    // relative lookups: chdir, getcwd, openat with a directory descriptor
    let c = pfork(|| {
        let ok = |b: bool| if b { 0 } else { 1 };
        let mut bad = 0;
        bad += ok(unsafe { sys(49, cstr(&format!("{deep}")).as_ptr() as u64, 0, 0, 0, 0, 0) } == 0);
        bad += ok(m39_getcwd() == deep.trim_end_matches('/'));
        bad += ok(m39_open("end", 0) == 0);
        bad += ok(m39_open("../d/end", 0) == 0);
        bad += ok(m39_open(&"../".repeat(41).to_string(), 0) == 0);
        bad += ok(unsafe { sys(49, c"..".as_ptr() as u64, 0, 0, 0, 0, 0) } == 0);
        bad += ok(m39_getcwd().ends_with("/d/d") );
        let dfd = unsafe { sys(56, AT_FDCWD_U, cstr(&format!("{r}/a")).as_ptr() as u64, 0x10000 /* O_DIRECTORY */, 0, 0, 0) };
        bad += ok(dfd >= 0);
        bad += ok(unsafe { sys(56, dfd as u64, c"b/g".as_ptr() as u64, 0, 0, 0, 0) } >= 0);
        bad += ok(unsafe { sys(56, dfd as u64, c"../f".as_ptr() as u64, 0, 0, 0, 0) } >= 0);
        bad += ok(unsafe { sys(56, dfd as u64, c"nope".as_ptr() as u64, 0, 0, 0, 0) } == -2);
        let mut buf = [0u8; 64];
        let n = unsafe { sys(78, AT_FDCWD_U, cstr(&format!("{r}/ld")).as_ptr() as u64, buf.as_mut_ptr() as u64, 64, 0, 0) };
        bad += ok(n == 3 && &buf[..3] == b"a/b");
        bad
    });
    checkv("m39: chdir / getcwd / openat(dirfd) / readlinkat", pwait(c), (true, 0));
    // chroot: nothing above the root can be named, absolute symlinks start at the new root
    std::fs::create_dir_all(format!("{r}/jail/inner")).unwrap();
    std::fs::write(format!("{r}/jail/secret"), b"inside").unwrap();
    std::fs::write(format!("{r}/outside"), b"outside").unwrap();
    symlink("/secret", format!("{r}/jail/abs")).unwrap();
    symlink("../../../../outside", format!("{r}/jail/inner/esc")).unwrap();
    symlink("/../../secret", format!("{r}/jail/abs2")).unwrap();
    symlink("/tmp/p39t/outside", format!("{r}/jail/abs3")).unwrap();
    let outfd = unsafe { sys(56, AT_FDCWD_U, cstr(&format!("{r}")).as_ptr() as u64, 0x10000, 0, 0, 0) };
    let c = pfork(|| {
        let ok = |b: bool| if b { 0 } else { 1 };
        let mut bad = 0;
        bad += ok(unsafe { sys(51, cstr(&format!("{r}/jail")).as_ptr() as u64, 0, 0, 0, 0, 0) } == 0);
        bad += ok(m39_open("/secret", 0) == 0);
        bad += ok(m39_open("/abs", 0) == 0);
        bad += ok(m39_open("/abs2", 0) == 0);
        bad += ok(m39_open("/abs3", 0) == -2);
        bad += ok(m39_open("/../../../secret", 0) == 0);
        bad += ok(m39_open("/inner/../../../secret", 0) == 0);
        bad += ok(m39_open("/inner/esc", 0) == -2);
        bad += ok(m39_open("/outside", 0) == -2);
        bad += ok(m39_open("/tmp/p39t/outside", 0) == -2);
        bad += ok(m39_getcwd() == "/");
        bad += ok(unsafe { sys(49, c"/inner".as_ptr() as u64, 0, 0, 0, 0, 0) } == 0);
        bad += ok(m39_getcwd() == "/inner");
        bad += ok(m39_open("../../../secret", 0) == 0);
        bad += ok(m39_open("esc", 0) == -2);
        // a directory opened before the chroot (outside the jail): relative names start at the jail root, .. cannot climb
        bad += ok(unsafe { sys(56, outfd as u64, c"outside".as_ptr() as u64, 0, 0, 0, 0) } == -2);
        bad += ok(unsafe { sys(56, outfd as u64, c"jail/secret".as_ptr() as u64, 0, 0, 0, 0) } == -2);
        bad += ok(unsafe { sys(56, outfd as u64, c"secret".as_ptr() as u64, 0, 0, 0, 0) } >= 0);
        bad += ok(unsafe { sys(56, outfd as u64, c"../../secret".as_ptr() as u64, 0, 0, 0, 0) } >= 0);
        bad += ok(unsafe { sys(50, outfd as u64, 0, 0, 0, 0, 0) } == 0);
        bad += ok(m39_getcwd() == "/");
        bad
    });
    checkv("m39: chroot: absolute symlinks, .. at the root, fd outside the jail", pwait(c), (true, 0));
    // permissions: a directory without search permission blocks the walk for uid 1000 but not for root
    std::fs::create_dir_all(format!("{r}/closed/in")).unwrap();
    std::fs::write(format!("{r}/closed/in/x"), b"x").unwrap();
    std::fs::set_permissions(format!("{r}/closed"), std::fs::Permissions::from_mode(0o700)).unwrap();
    for d in [r.to_string(), format!("{r}/a"), format!("{r}/a/b")] { std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap(); }
    symlink("closed/in/x", format!("{r}/to_closed")).unwrap();
    for d in ["/tmp"] { let _ = std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o1777)); }
    let _ = std::fs::set_permissions(format!("{r}/deep"), std::fs::Permissions::from_mode(0o755));
    checkv("m39: root searches a closed directory", m39_open(&p("closed/in/x"), 0), 0);
    let c = pfork(|| {
        drop_to(1000);
        let ok = |b: bool| if b { 0 } else { 1 };
        let mut bad = 0;
        bad += ok(m39_open(&p("closed/in/x"), 0) == -13);
        bad += ok(m39_stat_path(&p("closed/in/x"), 0) == -13);
        bad += ok(m39_stat_path(&p("closed"), 0) == 0);
        bad += ok(m39_open(&p("to_closed"), 0) == -13);
        bad += ok(m39_open(&p("a/b/g"), 0) == 0);
        bad += ok(m39_open(&p("a/b/up"), 0) == 0);
        bad += ok(m39_open(&format!("{}x", format!("{r}/a/b/../../closed/in/")), 0) == -13);
        bad += ok(m39_open(&format!("{r}/closed/in/../../a/b/g"), 0) == m39_open(&format!("{r}/closed/in/../../a/b/g"), 0));
        bad
    });
    checkv("m39: uid 1000 denied where it was before", pwait(c), (true, 0));
    // many lookups of changing shapes: no heap or fd leak
    let u0 = m39_stat("used");
    for i in 0..3000 {
        let s = match i % 5 { 0 => p("a/b/g"), 1 => p("ld/g"), 2 => format!("{r}//a/../a/./b/g"), 3 => p("nope/x"), _ => format!("{deep}end") };
        m39_open(&s, 0);
        m39_stat_path(&s, 0);
    }
    let u1 = m39_stat("used");
    println!("ktest: m39: heap used {u0} -> {u1} after 6000 lookups");
    check("m39: lookups do not leak", (u1 - u0).abs() < 32 * 1024);
}

/// Wake-ups through `fs::notify()` / the wait queues must never be lost (the wake side skips the lock when nobody waits): ping-pong over pipes
/// with ppoll (even pairs) and epoll (odd pairs); every wait has a 5 s timeout that must not fire.
fn m39_poll() {
    let rounds = 2500u32;
    let mut ths = Vec::new();
    for pair in 0..4u32 {
        let (mut a, mut b) = ([0i32; 2], [0i32; 2]);
        unsafe { sys(SYS_PIPE2, a.as_mut_ptr() as u64, 0, 0, 0, 0, 0); sys(SYS_PIPE2, b.as_mut_ptr() as u64, 0, 0, 0, 0, 0) };
        let epoll = pair % 2 == 1;
        let wait_in = move |fd: i32| -> bool {
            if epoll {
                let ep = unsafe { sys(SYS_EPOLL_CREATE1, 0, 0, 0, 0, 0, 0) };
                let ev = [1u32 /* EPOLLIN */, 0, fd as u32, 0]; // struct epoll_event { u32 events; u64 data } (packed on aarch64: 12 bytes; 16 here is enough)
                unsafe { sys(SYS_EPOLL_CTL, ep as u64, 1, fd as u64, ev.as_ptr() as u64, 0, 0) };
                let mut out = [0u32; 4];
                let n = unsafe { sys(SYS_EPOLL_PWAIT, ep as u64, out.as_mut_ptr() as u64, 1, 5000, 0, 8) };
                unsafe { sys(57, ep as u64, 0, 0, 0, 0, 0) };
                n == 1
            } else {
                let pfd = [fd as u32, 1u32 /* POLLIN */];
                let ts = [5u64, 0u64];
                let n = unsafe { sys(73, pfd.as_ptr() as u64, 1, ts.as_ptr() as u64, 0, 8, 0) };
                n == 1
            }
        };
        let client = std::thread::spawn(move || {
            let mut timeouts = 0u32;
            let mut x = [0u8; 1];
            for i in 0..rounds {
                x[0] = i as u8;
                unsafe { sys(SYS_WRITE, a[1] as u64, x.as_ptr() as u64, 1, 0, 0, 0) };
                if !wait_in(b[0]) { timeouts += 1; }
                unsafe { sys(SYS_READ, b[0] as u64, x.as_mut_ptr() as u64, 1, 0, 0, 0) };
            }
            timeouts
        });
        let server = std::thread::spawn(move || {
            let mut timeouts = 0u32;
            let mut x = [0u8; 1];
            for _ in 0..rounds {
                if !wait_in(a[0]) { timeouts += 1; }
                unsafe { sys(SYS_READ, a[0] as u64, x.as_mut_ptr() as u64, 1, 0, 0, 0) };
                unsafe { sys(SYS_WRITE, b[1] as u64, x.as_ptr() as u64, 1, 0, 0, 0) };
            }
            timeouts
        });
        ths.push(client);
        ths.push(server);
    }
    let lost: u32 = ths.into_iter().map(|h| h.join().unwrap()).sum();
    checkv("m39: 4 poll/epoll pipe ping-pongs, no lost wake-up (no 5 s timeout)", lost, 0);
}

fn m39() {
    m39_heap();
    m39_paths();
    m39_poll();
}
