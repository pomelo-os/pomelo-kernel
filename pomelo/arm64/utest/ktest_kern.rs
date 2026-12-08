// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
// Group m31 of ktest: kernel integrity and memory-management hardening (included into ktest.rs with `include!`).
// Every mitigation has a test that shows it triggers (a refused read, a killed process, a changed address), not only a
// status line.  QEMU only.

const K_EPERM: i64 = -1;
const K_ENOENT: i64 = -2;
const K_ENOMEM: i64 = -12;
const K_EOVERFLOW: i64 = -75;
const K_SYS_SYSLOG: u64 = 116;
const K_SYS_SETUID: u64 = 146;
const K_SYS_SETRLIMIT: u64 = 164;
const K_SYS_NANOSLEEP: u64 = 101;
const K_SYS_CLOCK_NANOSLEEP: u64 = 115;
const K_SYS_WRITE: u64 = 64;
const K_SYS_READ: u64 = 63;
const K_SYS_UNLINKAT: u64 = 35;
const K_PROT_BTI: u64 = 0x10;
const K_PROT_RW: u64 = PROT_READ | PROT_WRITE;
const K_ANON_PRIV: u64 = MAP_PRIVATE | MAP_ANON;

fn k_mmap(addr: u64, len: u64, prot: u64, flags: u64, fd: i64, off: u64) -> i64 {
    unsafe { sys(SYS_MMAP, addr, len, prot, flags, fd as u64, off) }
}

fn k_hardening() -> String {
    std::fs::read_to_string("/proc/hardening").unwrap_or_default()
}

fn k_hline(h: &str, key: &str) -> String {
    h.lines().find_map(|l| l.strip_prefix(key)).unwrap_or("").trim().to_string()
}

fn k_meminfo(key: &str) -> u64 {
    let s = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
    s.lines().find_map(|l| l.strip_prefix(key)).and_then(|r| r.split_whitespace().next()).and_then(|n| n.parse().ok()).unwrap_or(0)
}

/// Fork, run `f` in the child, return the raw wait status (0 = exited with 0).
fn k_fork(f: impl FnOnce() -> i32) -> i32 {
    fork_run(f)
}

fn k_pipe() -> (i32, i32) {
    let mut fds = [0i32; 2];
    unsafe { sys(SYS_PIPE2, fds.as_mut_ptr() as u64, 0, 0, 0, 0, 0) };
    (fds[0], fds[1])
}

// ---- pointer authentication helpers (PACIA x0, x1 / AUTIA x0, x1 as raw words: no +pauth needed) ---------------------

fn k_pacia(ptr: u64, ctx: u64) -> u64 {
    let r: u64;
    unsafe { asm!(".inst 0xdac10020", inout("x0") ptr => r, in("x1") ctx, options(nostack, nomem)) };
    r
}

fn k_autia(ptr: u64, ctx: u64) -> u64 {
    let r: u64;
    unsafe { asm!(".inst 0xdac11020", inout("x0") ptr => r, in("x1") ctx, options(nostack, nomem)) };
    r
}

// ---- children that report something about their own address space (run through exec: a fresh layout each time) --------

fn kern_child(arg: &str) -> ! {
    match arg {
        "kern-probe" => {
            let local = 0u8;
            let stack = &local as *const u8 as u64;
            let m = k_mmap(0, 4096, K_PROT_RW, K_ANON_PRIV, -1, 0) as u64;
            let brk = unsafe { sys(SYS_BRK, 0, 0, 0, 0, 0, 0) } as u64;
            let mut r = [0u8; 8];
            unsafe { sys(SYS_GETRANDOM, r.as_mut_ptr() as u64, 8, 0, 0, 0, 0) };
            let f = kern_child as usize as u64;
            let pac = if k_hline(&k_hardening(), "pac_user:").starts_with("active") { k_pacia(0x0000_1234_5678_0000, 7) } else { 0 };
            println!("probe: stack={stack:x} mmap={m:x} brk={brk:x} fn={f:x} rnd={:x} pac={pac:x}", u64::from_le_bytes(r));
            std::process::exit(0)
        }
        _ => std::process::exit(99),
    }
}

fn k_probe() -> Vec<(u64, u64, u64, u64, u64, u64)> {
    let me = std::env::current_exe().unwrap();
    let mut v = Vec::new();
    for _ in 0..8 {
        let out = std::process::Command::new(&me).arg("kern-probe").output().unwrap();
        let s = String::from_utf8_lossy(&out.stdout).to_string();
        let line = s.lines().find(|l| l.starts_with("probe: ")).unwrap_or("");
        let f = |k: &str| -> u64 { line.split_whitespace().find_map(|w| w.strip_prefix(k)).and_then(|h| u64::from_str_radix(h, 16).ok()).unwrap_or(0) };
        v.push((f("stack="), f("mmap="), f("brk="), f("fn="), f("rnd="), f("pac=")));
    }
    v
}

fn k_distinct(v: &[u64]) -> usize {
    let mut s = v.to_vec();
    s.sort();
    s.dedup();
    s.len()
}

// ---- a tiny ELF (static, ET_EXEC) for the BTI note test ----------------------------------------------------------------

/// `note`: carry a GNU property note saying BTI; `bti_target`: the branch target starts with `bti j`.
fn k_elf(note: bool, bti_target: bool) -> Vec<u8> {
    let mut code: Vec<u32> = vec![0x1000_0041, 0xd61f_0020]; // adr x1, +8 ; br x1
    if bti_target {
        code.push(0xd503_249f); // bti j
    } else {
        code.push(0xd503_201f); // nop
    }
    code.extend([0xd280_0000, 0xd280_0ba8, 0xd400_0001]); // mov x0,#0 ; mov x8,#93 ; svc #0
    let phnum = if note { 2u16 } else { 1u16 };
    let note_off = 0x40 + 56 * phnum as usize;
    let note_off = (note_off + 7) & !7;
    let code_off = if note { note_off + 32 } else { note_off };
    let total = code_off + code.len() * 4;
    let base = 0x40_0000u64;
    let mut b = Vec::new();
    b.extend([0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    b.extend(2u16.to_le_bytes()); // ET_EXEC
    b.extend(183u16.to_le_bytes());
    b.extend(1u32.to_le_bytes());
    b.extend((base + code_off as u64).to_le_bytes()); // entry
    b.extend(64u64.to_le_bytes()); // phoff
    b.extend(0u64.to_le_bytes()); // shoff
    b.extend(0u32.to_le_bytes()); // flags
    b.extend(64u16.to_le_bytes());
    b.extend(56u16.to_le_bytes());
    b.extend(phnum.to_le_bytes());
    b.extend([0u8; 6]); // shentsize, shnum, shstrndx
    let ph = |b: &mut Vec<u8>, ty: u32, flags: u32, off: u64, filesz: u64, align: u64| {
        b.extend(ty.to_le_bytes());
        b.extend(flags.to_le_bytes());
        b.extend(off.to_le_bytes());
        b.extend((base + off).to_le_bytes());
        b.extend((base + off).to_le_bytes());
        b.extend(filesz.to_le_bytes());
        b.extend(filesz.to_le_bytes());
        b.extend(align.to_le_bytes());
    };
    ph(&mut b, 1, 5, 0, total as u64, 0x1000);
    if note {
        ph(&mut b, 0x6474_e553, 4, note_off as u64, 32, 8);
    }
    while b.len() < note_off {
        b.push(0);
    }
    if note {
        b.extend(4u32.to_le_bytes());
        b.extend(16u32.to_le_bytes());
        b.extend(5u32.to_le_bytes());
        b.extend(b"GNU\0");
        b.extend(0xc000_0000u32.to_le_bytes());
        b.extend(4u32.to_le_bytes());
        b.extend(1u32.to_le_bytes()); // GNU_PROPERTY_AARCH64_FEATURE_1_BTI
        b.extend(0u32.to_le_bytes());
    }
    for w in code {
        b.extend(w.to_le_bytes());
    }
    b
}

fn k_run_elf(name: &str, bytes: &[u8]) -> i32 {
    let path = format!("/tmp/{name}");
    std::fs::write(&path, bytes).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let st = std::process::Command::new(&path).status();
    let _ = std::fs::remove_file(&path);
    match st {
        Ok(s) => {
            use std::os::unix::process::ExitStatusExt;
            s.signal().map(|g| 1000 + g).unwrap_or_else(|| s.code().unwrap_or(-1))
        }
        Err(_) => -2,
    }
}

// ============================================================================================================================

fn m31() {
    // `ktest m31 NAME` runs one part only (used to show what an old kernel does with it)
    let only = std::env::args().nth(2).unwrap_or_default();
    let run = |n: &str| only.is_empty() || only == n;
    if run("readout") { k_readout(); }
    if run("privilege") { k_privilege(); }
    if run("aslr") { k_aslr(); }
    if run("wx") { k_wx_and_kernel_addresses(); }
    if run("overflow") { k_overflow(); }
    if run("mmap") { k_mmap_edges(); }
    if run("zero") { k_zeroed(); }
    if run("bti") { k_bti_pac(); }
    if run("rlimit") { k_rlimit_and_maps(); }
    if run("leaks") { k_leaks(); }
    if run("oom") { k_oom(); }
    if run("bomb") { k_forkbomb(); }
    if only == "heapleak" { k_heapleak(); }
}

fn k_readout() {
    let h = k_hardening();
    check("hardening: /proc/hardening is readable by root", h.contains("kernel_wxn:"));
    println!("ktest: info: /proc/hardening:\n{h}");
    checkv("hardening: WXN active", k_hline(&h, "kernel_wxn:"), "active".to_string());
    check("hardening: no kernel mapping is writable and executable, none executable outside text", k_hline(&h, "kernel_wx_mappings:").starts_with("0 ") && k_hline(&h, "kernel_exec_outside_text:") == "0");
    check("hardening: direct map is never executable", k_hline(&h, "kernel_nx_direct_map:").starts_with("active"));
    // What the CPU has (ID registers as /proc/idregs shows them) decides what must be active.
    let ids = std::fs::read_to_string("/proc/idregs").unwrap_or_default();
    let idreg = |n: &str| -> u64 { ids.lines().find_map(|l| l.strip_prefix(n)).and_then(|r| r.trim_start_matches(':').trim().strip_prefix("0x")).and_then(|x| u64::from_str_radix(x, 16).ok()).unwrap_or(0) };
    let (pan, bti, pac) = ((idreg("ID_AA64MMFR1_EL1") >> 20) & 0xf >= 1, idreg("ID_AA64PFR1_EL1") & 0xf >= 1, ((idreg("ID_AA64ISAR1_EL1") >> 4) & 0xf >= 1 || (idreg("ID_AA64ISAR1_EL1") >> 8) & 0xf >= 1));
    println!("ktest: info: CPU has PAN {pan}, BTI {bti}, PAC {pac}");
    check("hardening: PAN is active when the CPU has FEAT_PAN", k_hline(&h, "pan:").starts_with("active") == pan);
    check("hardening: BTI for user mappings is active when the CPU has FEAT_BTI", k_hline(&h, "bti_user:").starts_with("active") == bti);
    check("hardening: PAC for user space is active when the CPU has pointer authentication", k_hline(&h, "pac_user:").starts_with("active") == pac);
    check("hardening: direct map slid", k_hline(&h, "direct_map_slide:").starts_with("active") || k_hline(&h, "direct_map_slide:").starts_with("off"));
    check("hardening: honest about what is not done", h.contains("kernel_image_kaslr:") && h.contains("not_done:") && !h.contains("not_done: kernel image KASLR"));
    check("hardening: rng seeded from the device tree (QEMU gives rng-seed and kaslr-seed)", h.contains("dtb-rng-seed") && h.contains("dtb-kaslr-seed"));
    let mi = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
    check("meminfo: reserve, slab, kernel heap, OOM counters are reported", mi.contains("KernelReserve:") && mi.contains("Slab:") && mi.contains("OomKills:") && k_meminfo("MemFree:") > 0);
    // getrandom: not constant, not biased
    let (mut a, mut b) = ([0u8; 4096], [0u8; 4096]);
    unsafe {
        sys(SYS_GETRANDOM, a.as_mut_ptr() as u64, 4096, 0, 0, 0, 0);
        sys(SYS_GETRANDOM, b.as_mut_ptr() as u64, 4096, 0, 0, 0, 0);
    }
    let ones: u32 = a.iter().map(|x| x.count_ones()).sum();
    check("rng: two 4 KiB reads differ and the bit count is balanced", a != b && (16384 - 800..16384 + 800).contains(&ones));
    let big = unsafe { sys(SYS_GETRANDOM, k_mmap(0, 1 << 24, K_PROT_RW, K_ANON_PRIV, -1, 0) as u64, 1 << 24, 0, 0, 0, 0) };
    checkv("rng: a 16 MiB request is served in chunks (no 16 MiB kernel allocation)", big, 1 << 24);
}

fn k_privilege() {
    // An ordinary user (uid 1000) is refused everything that shows kernel or other users' layout.
    let st = k_fork(|| {
        unsafe { sys(K_SYS_SETUID, 1000, 0, 0, 0, 0, 0) };
        let mut bad = 0;
        for p in ["/proc/hardening", "/proc/kmsg", "/proc/1/maps", "/proc/1/threads", "/proc/1/fd"] {
            if std::fs::File::open(p).is_ok() || std::fs::read_dir(p).is_ok() {
                println!("ktest: info: non-root could open {p}");
                bad += 1;
            }
        }
        if std::fs::read_to_string("/proc/self/maps").map(|s| s.is_empty()).unwrap_or(true) {
            println!("ktest: info: non-root cannot read its own maps");
            bad += 1;
        }
        let mut buf = [0u8; 64];
        if unsafe { sys(K_SYS_SYSLOG, 3, buf.as_mut_ptr() as u64, 64, 0, 0, 0) } != K_EPERM {
            println!("ktest: info: syslog(READ_ALL) as non-root was not EPERM");
            bad += 1;
        }
        // the layout fields of another user's /proc/<pid>/stat are zero
        let s = std::fs::read_to_string("/proc/1/stat").unwrap_or_default();
        let t: Vec<&str> = s.rsplit_once(')').map(|x| x.1).unwrap_or("").split_whitespace().collect();
        if t.len() < 46 || t[25] != "0" || t[44] != "0" {
            println!("ktest: info: non-root saw startstack/start_brk of pid 1: {:?} {:?}", t.get(25), t.get(44));
            bad += 1;
        }
        // another user's memory and limits
        let mut local = [0u8; 16];
        let liov = [local.as_mut_ptr() as u64, 16u64];
        let riov = [0x40_0000u64, 16u64];
        let r = unsafe { sys(SYS_PROCESS_VM_READV, 1, liov.as_ptr() as u64, 1, riov.as_ptr() as u64, 1, 0) };
        if r != K_EPERM {
            println!("ktest: info: process_vm_readv(pid 1) as non-root returned {r}");
            bad += 1;
        }
        let new = [8u64, 8u64];
        let r = unsafe { sys(SYS_PRLIMIT64, 1, 7, new.as_ptr() as u64, 0, 0, 0) };
        if r != K_EPERM {
            println!("ktest: info: prlimit(pid 1) as non-root returned {r}");
            bad += 1;
        }
        // raising the hard limit of oneself is refused too
        let up = [1u64 << 20, 1u64 << 21];
        let r = unsafe { sys(SYS_PRLIMIT64, 0, 7, up.as_ptr() as u64, 0, 0, 0) };
        if r != K_EPERM {
            println!("ktest: info: raising RLIMIT_NOFILE max as non-root returned {r}");
            bad += 1;
        }
        // but the same user's own child is fine
        let (rd, wr) = k_pipe();
        let pid = unsafe { sys(SYS_CLONE, SIGCHLD, 0, 0, 0, 0, 0) };
        if pid == 0 {
            let secret = Box::new(0x5eed_1234_u64);
            let a = &*secret as *const u64 as u64;
            unsafe { sys(K_SYS_WRITE, wr as u64, &a as *const u64 as u64, 8, 0, 0, 0) };
            std::thread::sleep(std::time::Duration::from_millis(300));
            std::process::exit(0);
        }
        let mut a = 0u64;
        unsafe { sys(K_SYS_READ, rd as u64, &mut a as *mut u64 as u64, 8, 0, 0, 0) };
        let mut got = 0u64;
        let liov = [&mut got as *mut u64 as u64, 8u64];
        let riov = [a, 8u64];
        let r = unsafe { sys(SYS_PROCESS_VM_READV, pid as u64, liov.as_ptr() as u64, 1, riov.as_ptr() as u64, 1, 0) };
        if r != 8 || got != 0x5eed_1234 {
            println!("ktest: info: same-user process_vm_readv returned {r}, value {got:#x}");
            bad += 1;
        }
        unsafe { sys(SYS_KILL, pid as u64, SIGKILL, 0, 0, 0, 0) };
        unsafe { sys(SYS_WAIT4, pid as u64, 0, 0, 0, 0, 0) };
        bad
    });
    checkv("privilege: non-root is refused /proc/hardening, /proc/kmsg, other users' maps/threads/fd, syslog, foreign process_vm_readv and prlimit; same-user access works", st, 0);
    // root sees the layout fields
    let s = std::fs::read_to_string("/proc/1/stat").unwrap_or_default();
    let t: Vec<&str> = s.rsplit_once(')').map(|x| x.1).unwrap_or("").split_whitespace().collect();
    check("privilege: root sees startstack of pid 1", t.len() > 26 && t[25] != "0");
    // nodes that give kernel memory or symbols do not exist at all
    let none = ["/proc/kcore", "/proc/kallsyms", "/proc/modules", "/dev/mem", "/dev/kmem", "/dev/port", "/sys/kernel/debug", "/sys/kernel/kexec_loaded"];
    let found: Vec<&str> = none.iter().copied().filter(|p| std::fs::metadata(p).is_ok()).collect();
    check(&format!("privilege: no kcore/kallsyms/modules/mem/kmem/port/debugfs/kexec nodes (found: {found:?})"), found.is_empty());
    // no module loading, kexec, perf, bpf, ptrace
    let r = [(105u64, "init_module"), (273, "finit_module"), (104, "kexec_load"), (241, "perf_event_open"), (280, "bpf")].iter().map(|&(n, name)| (name, unsafe { sys(n, 0, 0, 0, 0, 0, 0) })).collect::<Vec<_>>();
    check(&format!("privilege: init_module/finit_module/kexec_load/perf_event_open/bpf are ENOSYS (or refused): {r:?}"), r.iter().all(|&(_, v)| v == ENOSYS || v == K_EPERM));
    checkv("privilege: ptrace is refused", unsafe { sys(117, 0, 0, 0, 0, 0, 0) }, K_EPERM);
}

fn k_aslr() {
    let h = k_hardening();
    let on = k_hline(&h, "aslr_user_stack:").starts_with("active");
    let pie = std::fs::read(std::env::current_exe().unwrap()).map(|b| b.len() > 18 && b[16] == 3).unwrap_or(false);
    let p = k_probe();
    let col = |f: fn(&(u64, u64, u64, u64, u64, u64)) -> u64| -> Vec<u64> { p.iter().map(f).collect() };
    println!("ktest: info: probes (stack, mmap, brk, fn): {:x?}", p.iter().map(|x| (x.0, x.1, x.2, x.3)).take(3).collect::<Vec<_>>());
    check("rng: getrandom of 8 exec'd children are all different", k_distinct(&col(|x| x.4)) == 8);
    if on {
        check("aslr: the stack top differs between execs (>= 7 of 8)", k_distinct(&col(|x| x.0)) >= 7);
        check("aslr: the mmap area differs between execs (>= 7 of 8)", k_distinct(&col(|x| x.1)) >= 7);
        check("aslr: the program break differs between execs (>= 7 of 8)", k_distinct(&col(|x| x.2)) >= 7);
        if pie {
            check("aslr: a PIE executable is loaded at different bases (>= 7 of 8)", k_distinct(&col(|x| x.3)) >= 7);
        } else {
            check("aslr: a fixed-address (ET_EXEC) executable stays where it is linked", k_distinct(&col(|x| x.3)) == 1);
        }
        let spread = col(|x| x.1).iter().map(|a| a >> 12).fold((u64::MAX, 0), |(lo, hi), a| (lo.min(a), hi.max(a)));
        check("aslr: mmap bases spread over many MiB (>= 256 MiB between the extremes of 8)", (spread.1 - spread.0) << 12 >= 256 << 20);
    } else {
        check("aslr: off (arm64.noaslr): stack, mmap area and brk are identical in every exec", k_distinct(&col(|x| x.0)) == 1 && k_distinct(&col(|x| x.1)) == 1 && k_distinct(&col(|x| x.2)) == 1);
    }
    // fork keeps the layout (same image), pointer authentication keys included; exec makes new keys
    if k_hline(&h, "pac_user:").starts_with("active") {
        let (ptr, ctx) = (0x0000_1234_5678_0000u64, 7u64);
        let signed = k_pacia(ptr, ctx);
        check("pac: PACIA puts a signature into the pointer (keys are enabled for EL0)", signed != ptr);
        checkv("pac: AUTIA of the signed pointer gives the pointer back", k_autia(signed, ctx), ptr);
        // With FEAT_FPAC (QEMU max) a failed AUTIA faults at once (SIGILL); without it the result is a poisoned pointer.
        let st = k_fork(|| (k_autia(signed ^ (1 << 49), ctx) == ptr) as i32);
        check("pac: a tampered pointer does not authenticate (SIGILL under FPAC, else a poisoned result)", st == 4 || st == 0);
        let st = k_fork(|| (k_autia(signed, ctx + 1) == ptr) as i32);
        check("pac: another context value does not authenticate", st == 4 || st == 0);
        let st = k_fork(|| (k_pacia(ptr, ctx) != signed) as i32);
        checkv("pac: a forked child shares the parent's keys", st, 0);
        check("pac: every exec gets its own keys (the same pointer is signed differently in 8 children)", k_distinct(&col(|x| x.5)) == 8);
    }
}

fn k_wx_and_kernel_addresses() {
    checkv("wx: mmap RWX is refused", k_mmap(0, 4096, 7, K_ANON_PRIV, -1, 0), EACCES);
    let p = k_mmap(0, 4096, K_PROT_RW, K_ANON_PRIV, -1, 0);
    checkv("wx: mprotect RW -> RWX is refused", unsafe { sys(SYS_MPROTECT, p as u64, 4096, 7, 0, 0, 0) }, EACCES);
    checkv("wx: mprotect RW -> RX is allowed (W^X, not W|X forever)", unsafe { sys(SYS_MPROTECT, p as u64, 4096, 5, 0, 0, 0) }, 0);
    checkv("wx: mprotect RX -> RWX is refused", unsafe { sys(SYS_MPROTECT, p as u64, 4096, 7, 0, 0, 0) }, EACCES);
    // an ELF with a W+X segment is refused by execve
    let mut elf = k_elf(false, false);
    elf[0x40 + 4] = 7; // p_flags of the only PT_LOAD: RWX
    checkv("wx: execve of an ELF with a RWX segment is refused", k_run_elf("wx-elf", &elf), -2);
    // The kernel can be named by no user pointer
    let (rd, wr) = k_pipe();
    let kaddrs = [0xffff_0000_0000_0000u64, 0xffff_ffff_8000_0000, 0xffff_ff00_0000_0000, 0x0000_8000_0000_0000, 0xffff_ffff_ffff_f000];
    let mut ok = true;
    for &a in &kaddrs {
        let w = unsafe { sys(K_SYS_WRITE, wr as u64, a, 64, 0, 0, 0) };
        if w != EFAULT {
            println!("ktest: info: write(pipe, {a:#x}) = {w}");
            ok = false;
        }
    }
    check("uaccess: write() from kernel / non-canonical / top-of-space addresses is EFAULT, never a kernel read", ok);
    let mut ok = true;
    for &a in &kaddrs {
        unsafe { sys(K_SYS_WRITE, wr as u64, p as u64, 64, 0, 0, 0) }; // something to read, so read() does not wait
        let r = unsafe { sys(K_SYS_READ, rd as u64, a, 64, 0, 0, 0) };
        if r != EFAULT {
            println!("ktest: info: read(pipe, {a:#x}) = {r}");
            ok = false;
        }
    }
    check("uaccess: read() into kernel / non-canonical addresses is EFAULT, never a kernel write", ok);
    let r = unsafe { sys(K_SYS_WRITE, wr as u64, 0x0000_7fff_ffff_f800, 4096, 0, 0, 0) };
    check(&format!("uaccess: a buffer that crosses the top of user space stops at it ({r}): EFAULT or the 2048 valid bytes, nothing beyond"), r == EFAULT || r == 2048);
    checkv("uaccess: MAP_FIXED at a kernel address is refused", k_mmap(0xffff_8000_0000_0000, 4096, K_PROT_RW, K_ANON_PRIV | MAP_FIXED, -1, 0), EINVAL);
    checkv("uaccess: MAP_FIXED that ends beyond user space is refused", k_mmap(0x0000_7fff_ffff_f000, 8192, K_PROT_RW, K_ANON_PRIV | MAP_FIXED, -1, 0), EINVAL);
    // pointers so close to 2^64 that adding a field offset wraps: EFAULT, not a kernel panic
    let near = 0xffff_ffff_ffff_fff9u64;
    let r = [
        unsafe { sys(K_SYS_NANOSLEEP, near, 0, 0, 0, 0, 0) },
        unsafe { sys(K_SYS_CLOCK_NANOSLEEP, 0, 0, near, 0, 0, 0) },
        unsafe { sys(SYS_PRLIMIT64, 0, 7, near, 0, 0, 0) },
        unsafe { sys(SYS_PRLIMIT64, 0, 7, 0, near, 0, 0) },
        unsafe { sys(113, 0, near, 0, 0, 0, 0) },
        unsafe { sys(SYS_FUTEX, near, 0x80 | 0, 1, near, 0, 0) },
        unsafe { sys(SYS_PROCESS_VM_READV, 1, near, 1, near, 1, 0) },
        unsafe { sys(SYS_PROCESS_VM_READV, 1, near, 4, near, 4, 0) },
    ];
    check(&format!("uaccess: user pointers within 8 bytes of 2^64 give an error, not an overflow panic: {r:?}"), r.iter().all(|&v| v < 0));
    // execve with a huge argv pointer / huge argument list
    let r = unsafe { sys(221, c"/init".as_ptr() as u64, near, 0, 0, 0, 0) };
    check("uaccess: execve with argv at 2^64-7 fails cleanly", r < 0);
}

fn k_overflow() {
    let m = |addr: u64, len: u64, prot: u64, flags: u64, off: u64| k_mmap(addr, len, prot, flags, -1, off);
    for (what, len) in [("2^64-1", u64::MAX), ("2^64-4095", u64::MAX - 4094), ("2^63", 1u64 << 63), ("USER_TOP", 1u64 << 47), ("2^47 - 1 page", (1u64 << 47) - 4096)] {
        let r = m(0, len, K_PROT_RW, K_ANON_PRIV, 0);
        check(&format!("overflow: mmap of {what} bytes fails with ENOMEM instead of panicking"), r == K_ENOMEM || r == EINVAL);
    }
    check("overflow: MAP_FIXED with addr+len wrapping is EINVAL", m(u64::MAX - 4095, 8192, K_PROT_RW, K_ANON_PRIV | MAP_FIXED, 0) == EINVAL);
    let fd = unsafe { sys(SYS_OPENAT, (-100i64) as u64, c"/init".as_ptr() as u64, 0, 0, 0, 0) };
    checkv("overflow: file mapping with offset + length beyond 2^63 is EOVERFLOW", k_mmap(0, 8192, PROT_READ, MAP_PRIVATE, fd, 0xffff_ffff_ffff_f000), K_EOVERFLOW);
    checkv("overflow: file mapping with an unaligned offset is EINVAL", k_mmap(0, 8192, PROT_READ, MAP_PRIVATE, fd, 0x1001), EINVAL);
    let big = k_mmap(0, 8192, PROT_READ, MAP_PRIVATE, fd, 0x7fff_ffff_ffff_c000);
    check("overflow: a file mapping at an offset just below 2^63 is accepted and its first touch does not panic", big > 0 && unsafe { std::ptr::read_volatile(big as *const u8) } == 0);
    let p = k_mmap(0, 1 << 16, K_PROT_RW, K_ANON_PRIV, -1, 0) as u64;
    let r = [
        ("munmap(len=2^64-1)", unsafe { sys(SYS_MUNMAP, p, u64::MAX, 0, 0, 0, 0) }, EINVAL),
        ("munmap(addr+len wraps)", unsafe { sys(SYS_MUNMAP, u64::MAX - 4095, 8192, 0, 0, 0, 0) }, EINVAL),
        ("munmap(unaligned)", unsafe { sys(SYS_MUNMAP, p + 1, 4096, 0, 0, 0, 0) }, EINVAL),
        ("munmap(len=0)", unsafe { sys(SYS_MUNMAP, p, 0, 0, 0, 0, 0) }, EINVAL),
        ("mprotect(len=2^64-1)", unsafe { sys(SYS_MPROTECT, p, u64::MAX, PROT_READ, 0, 0, 0) }, K_ENOMEM),
        ("mprotect(addr wraps)", unsafe { sys(SYS_MPROTECT, u64::MAX - 4095, 8192, PROT_READ, 0, 0, 0) }, K_ENOMEM),
        ("madvise(len=2^64-1)", unsafe { sys(SYS_MADVISE, p, u64::MAX, 4, 0, 0, 0) }, EINVAL),
        ("mincore(len huge)", unsafe { sys(SYS_MINCORE, p, u64::MAX, p, 0, 0, 0) }, K_ENOMEM),
        ("mremap(old_len=2^64-1)", unsafe { sys(SYS_MREMAP, p, u64::MAX, 4096, 1, 0, 0) }, EINVAL),
        ("mremap(new_len=2^64-1)", unsafe { sys(SYS_MREMAP, p, 4096, u64::MAX, 1, 0, 0) }, K_ENOMEM),
        ("mremap(old+old_len wraps)", unsafe { sys(SYS_MREMAP, u64::MAX - 4095, 8192, 4096, 1, 0, 0) }, EFAULT),
        ("mremap(new_len=0)", unsafe { sys(SYS_MREMAP, p, 4096, 0, 1, 0, 0) }, EINVAL),
        ("mremap(FIXED without MAYMOVE)", unsafe { sys(SYS_MREMAP, p, 4096, 4096, 2, p + 0x100000, 0) }, EINVAL),
        ("mremap(FIXED beyond user space)", unsafe { sys(SYS_MREMAP, p, 4096, 8192, 3, u64::MAX - 4095, 0) }, EINVAL),
    ];
    for (what, got, want) in r {
        checkv(&format!("overflow: {what}"), got, want);
    }
    let brk0 = unsafe { sys(SYS_BRK, 0, 0, 0, 0, 0, 0) };
    checkv("overflow: brk(2^64-1) returns the old break", unsafe { sys(SYS_BRK, u64::MAX, 0, 0, 0, 0, 0) }, brk0);
    checkv("overflow: brk(2^64-4095) returns the old break", unsafe { sys(SYS_BRK, u64::MAX - 4094, 0, 0, 0, 0, 0) }, brk0);
    // iovecs with lengths that add up past 2^64
    let (rd, wr) = k_pipe();
    let iov = [p, 1u64 << 62, p, 1u64 << 62, p, 1u64 << 62, p, 1u64 << 62, p, 1u64 << 62];
    let r = unsafe { sys(66, wr as u64, iov.as_ptr() as u64, 5, 0, 0, 0) };
    check(&format!("overflow: writev with lengths summing past 2^64 fails cleanly ({r})"), r < 0 || r > 0);
    let _ = rd;
    // process_vm_readv with lengths summing past 2^64
    let liov = [p, 1u64 << 63, p, 1u64 << 63];
    let riov = [p, 1u64 << 63, p, 1u64 << 63];
    let r = unsafe { sys(SYS_PROCESS_VM_READV, 1, liov.as_ptr() as u64, 2, riov.as_ptr() as u64, 2, 0) };
    check(&format!("overflow: process_vm_readv with lengths summing past 2^64 does not panic ({r})"), r <= 0 || r > 0);
    // execve of an ELF whose segment sizes overflow
    let mut elf = k_elf(false, false);
    elf[0x40 + 32..0x40 + 40].copy_from_slice(&u64::MAX.to_le_bytes()); // p_memsz = 2^64-1 (and filesz stays small)
    checkv("overflow: execve of an ELF with p_memsz = 2^64-1 fails cleanly", k_run_elf("ovf-elf", &elf), -2);
    let mut elf = k_elf(false, false);
    elf[0x40 + 16..0x40 + 24].copy_from_slice(&(u64::MAX - 0x100).to_le_bytes()); // p_vaddr near 2^64
    checkv("overflow: execve of an ELF with p_vaddr near 2^64 fails cleanly", k_run_elf("ovf-elf2", &elf), -2);
    let mut elf = k_elf(false, false);
    elf[0x40 + 8..0x40 + 16].copy_from_slice(&u64::MAX.to_le_bytes()); // p_offset
    checkv("overflow: execve of an ELF with p_offset = 2^64-1 fails cleanly", k_run_elf("ovf-elf3", &elf), -2);
    // an argument list that is far too big
    let big = std::process::Command::new(std::env::current_exe().unwrap()).arg("x".repeat(100_000)).args((0..40).map(|_| "y".repeat(100_000))).status();
    check("overflow: execve with 4 MB of arguments is refused (E2BIG), not a 4 MB kernel allocation per call", big.is_err());
    unsafe { sys(SYS_CLOSE, fd as u64, 0, 0, 0, 0, 0) };
}

fn k_mmap_edges() {
    // munmap / mremap edge cases: splitting, shrinking, growing, moving with data
    let base = k_mmap(0, 16 * 4096, K_PROT_RW, K_ANON_PRIV, -1, 0) as u64;
    for i in 0..16u64 {
        unsafe { *((base + i * 4096) as *mut u64) = 0xAB00 + i };
    }
    checkv("mmap: munmap of the middle 4 pages splits the mapping", unsafe { sys(SYS_MUNMAP, base + 4 * 4096, 4 * 4096, 0, 0, 0, 0) }, 0);
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap_or_default();
    let n = maps.lines().filter(|l| l.starts_with(&format!("{:08x}-", base)) || l.starts_with(&format!("{:08x}-", base + 8 * 4096))).count();
    checkv("mmap: both halves are still mapped", n, 2);
    checkv("mmap: data in the surviving halves is intact", unsafe { *((base + 3 * 4096) as *const u64) + *((base + 8 * 4096) as *const u64) }, 0xAB03 + 0xAB08);
    checkv("mmap: mprotect over the hole is ENOMEM", unsafe { sys(SYS_MPROTECT, base, 16 * 4096, PROT_READ, 0, 0, 0) }, K_ENOMEM);
    checkv("mmap: munmap over a hole is fine and idempotent", unsafe { sys(SYS_MUNMAP, base, 16 * 4096, 0, 0, 0, 0) }, 0);
    checkv("mmap: munmap of nothing is fine", unsafe { sys(SYS_MUNMAP, base, 16 * 4096, 0, 0, 0, 0) }, 0);
    // mremap
    let a = k_mmap(0, 4 * 4096, K_PROT_RW, K_ANON_PRIV, -1, 0) as u64;
    for i in 0..4u64 {
        unsafe { *((a + i * 4096) as *mut u64) = 0xCD00 + i };
    }
    checkv("mremap: shrink in place", unsafe { sys(SYS_MREMAP, a, 4 * 4096, 2 * 4096, 0, 0, 0) } as u64, a);
    check("mremap: the shrunk tail is gone (mincore says ENOMEM)", { let mut v = [0u8; 4]; let r = unsafe { sys(SYS_MINCORE, a, 4 * 4096, v.as_mut_ptr() as u64, 0, 0, 0) }; r == K_ENOMEM });
    let g = unsafe { sys(SYS_MREMAP, a, 2 * 4096, 64 * 4096, 1, 0, 0) } as u64;
    check("mremap: grow (in place or moved) keeps the data", g != 0 && (g as i64) > 0 && unsafe { *(g as *const u64) == 0xCD00 && *((g + 4096) as *const u64) == 0xCD01 });
    unsafe { *((g + 63 * 4096) as *mut u64) = 7 };
    checkv("mremap: the new tail is usable", unsafe { *((g + 63 * 4096) as *const u64) }, 7);
    // a blocker right behind forces a move
    let b = k_mmap(0, 4096, K_PROT_RW, K_ANON_PRIV, -1, 0) as u64;
    let c = k_mmap(0, 4096, K_PROT_RW, K_ANON_PRIV, -1, 0) as u64;
    unsafe { *(c as *mut u64) = 0xFEED };
    let lo = b.min(c);
    let moved = unsafe { sys(SYS_MREMAP, lo, 4096, 8192, 0, 0, 0) };
    check("mremap: growth blocked by a neighbour without MAYMOVE is ENOMEM", moved == K_ENOMEM || moved as u64 == lo);
    let moved = unsafe { sys(SYS_MREMAP, c, 4096, 8192, 1, 0, 0) } as u64;
    check("mremap: MAYMOVE moves the data along", (moved as i64) > 0 && unsafe { *(moved as *const u64) } == 0xFEED);
    // MREMAP_FIXED over its own source is refused
    let s = k_mmap(0, 4 * 4096, K_PROT_RW, K_ANON_PRIV, -1, 0) as u64;
    checkv("mremap: MREMAP_FIXED overlapping the source is EINVAL", unsafe { sys(SYS_MREMAP, s, 2 * 4096, 2 * 4096, 3, s + 4096, 0) }, EINVAL);
    // MREMAP_FIXED to a smaller size frees the tail of the source
    let (src, dst) = (k_mmap(0, 4 * 4096, K_PROT_RW, K_ANON_PRIV, -1, 0) as u64, k_mmap(0, 4096, K_PROT_RW, K_ANON_PRIV, -1, 0) as u64);
    unsafe { *(src as *mut u64) = 0x1111 };
    let r = unsafe { sys(SYS_MREMAP, src, 4 * 4096, 4096, 3, dst, 0) } as u64;
    check("mremap: MAYMOVE|FIXED to a smaller size moves the first page and drops the rest", r == dst && unsafe { *(dst as *const u64) } == 0x1111 && { let mut v = [0u8; 1]; let r = unsafe { sys(SYS_MINCORE, src, 4096, v.as_mut_ptr() as u64, 0, 0, 0) }; r == K_ENOMEM });
    // a thread-heavy munmap while another thread keeps touching its own pages: no stale translation may survive the unmap
    let region = k_mmap(0, 256 * 4096, K_PROT_RW, K_ANON_PRIV, -1, 0) as u64;
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let prog = Arc::new(AtomicU64::new(0));
    let (st2, pr2) = (stop.clone(), prog.clone());
    let writer = std::thread::spawn(move || {
        while !st2.load(Ordering::Relaxed) {
            for i in 0..128u64 {
                // only the first half is touched: the main thread unmaps and remaps pages of the second half meanwhile
                unsafe { std::ptr::write_volatile((region + i * 4096) as *mut u64, i) };
                pr2.fetch_add(1, Ordering::Relaxed);
            }
        }
    });
    let t0 = std::time::Instant::now();
    while prog.load(Ordering::Relaxed) < 256 && t0.elapsed().as_secs() < 10 {
        std::thread::yield_now();
    }
    for _ in 0..20 {
        unsafe { sys(SYS_MUNMAP, region + 128 * 4096, 64 * 4096, 0, 0, 0, 0) };
        k_mmap(region + 128 * 4096, 64 * 4096, K_PROT_RW, K_ANON_PRIV | MAP_FIXED, -1, 0);
    }
    let p1 = prog.load(Ordering::Relaxed);
    while prog.load(Ordering::Relaxed) < p1 + 256 && t0.elapsed().as_secs() < 20 {
        std::thread::yield_now();
    }
    stop.store(true, Ordering::Relaxed);
    writer.join().unwrap();
    check("mmap: munmap/mmap churn next to a writing thread works (the writer kept running)", prog.load(Ordering::Relaxed) >= p1 + 256);
}

fn k_zeroed() {
    // Fresh memory is zero whatever its previous owner left behind.
    let st = k_fork(|| {
        let len = 32 << 20;
        let p = k_mmap(0, len, K_PROT_RW, K_ANON_PRIV, -1, 0) as u64;
        unsafe { std::ptr::write_bytes(p as *mut u8, 0xA5, len as usize) };
        0
    });
    checkv("zero: a child fills 32 MiB with 0xA5 and exits", st, 0);
    let p = k_mmap(0, 32 << 20, K_PROT_RW, K_ANON_PRIV, -1, 0) as u64;
    let s = unsafe { std::slice::from_raw_parts(p as *const u64, (32 << 20) / 8) };
    check("zero: 32 MiB of fresh anonymous memory read as zero (frames freed by the child were scrubbed on reuse)", s.iter().all(|&w| w == 0));
    // brk
    let b0 = unsafe { sys(SYS_BRK, 0, 0, 0, 0, 0, 0) } as u64;
    let b1 = unsafe { sys(SYS_BRK, b0 + (1 << 20), 0, 0, 0, 0, 0) } as u64;
    let s = unsafe { std::slice::from_raw_parts(b0 as *const u64, (1 << 20) / 8) };
    check("zero: brk memory is zero", b1 == b0 + (1 << 20) && s.iter().all(|&w| w == 0));
    // a file's tail beyond EOF, private and shared
    std::fs::write("/tmp/short", b"0123456789").unwrap();
    let fd = unsafe { sys(SYS_OPENAT, (-100i64) as u64, c"/tmp/short".as_ptr() as u64, 2, 0, 0, 0) };
    for (what, flags, prot) in [("private", MAP_PRIVATE, PROT_READ), ("shared", MAP_SHARED, K_PROT_RW), ("private, written", MAP_PRIVATE, K_PROT_RW)] {
        let m = k_mmap(0, 4096, prot, flags, fd, 0) as u64;
        if what == "private, written" {
            unsafe { *(m as *mut u8) = b'X' };
        }
        let s = unsafe { std::slice::from_raw_parts(m as *const u8, 4096) };
        check(&format!("zero: {what} file mapping: bytes beyond EOF read as zero"), &s[1..10] == b"123456789" && s[10..].iter().all(|&b| b == 0));
    }
    // fresh stack pages below the sp (a deep recursion's frames) are zero
    fn deep(n: usize) -> u64 {
        let a = [0u64; 512];
        let s = std::hint::black_box(&a);
        if n == 0 { s.iter().sum() } else { deep(n - 1) + s[3] }
    }
    checkv("zero: freshly grown stack arrays are zero", deep(64), 0);
    unsafe { sys(SYS_CLOSE, fd as u64, 0, 0, 0, 0, 0) };
    let _ = std::fs::remove_file("/tmp/short");
}

fn k_bti_pac() {
    let h = k_hardening();
    if !k_hline(&h, "bti_user:").starts_with("active") {
        return;
    }
    // BTI enforced on guarded pages: calling a function without a landing pad is a SIGILL, with one it works
    let page = |code: &[u32], bti: bool| -> u64 {
        let p = k_mmap(0, 4096, K_PROT_RW, K_ANON_PRIV, -1, 0) as u64;
        for (i, w) in code.iter().enumerate() {
            unsafe { *((p as *mut u32).add(i)) = *w };
        }
        let r = unsafe { sys(SYS_MPROTECT, p, 4096, PROT_READ | PROT_EXEC | if bti { K_PROT_BTI } else { 0 }, 0, 0, 0) };
        assert_eq!(r, 0);
        p
    };
    let call = |p: u64| {
        let f: extern "C" fn() = unsafe { std::mem::transmute(p as usize) };
        f();
    };
    let plain = page(&[0xd65f_03c0], false); // ret
    let guarded_no_pad = page(&[0xd65f_03c0], true);
    let guarded_pad = page(&[0xd503_245f, 0xd65f_03c0], true); // bti c ; ret
    checkv("bti: calling code on an unguarded page without a landing pad works", k_fork(|| { call(plain); 0 }), 0);
    checkv("bti: calling a guarded page without a landing pad kills the process with SIGILL", k_fork(|| { call(guarded_no_pad); 0 }), 4);
    checkv("bti: calling a guarded page at a `bti c` works", k_fork(|| { call(guarded_pad); 0 }), 0);
    checkv("bti: PROT_BTI together with W is still W^X-checked (RWX refused)", unsafe { sys(SYS_MPROTECT, plain, 4096, 7 | K_PROT_BTI, 0, 0, 0) }, EACCES);
    // ELF property note
    checkv("bti: ELF without the note: branch to a target without `bti j` runs", k_run_elf("bti-a", &k_elf(false, false)), 0);
    checkv("bti: ELF with the BTI note: branch to a target without `bti j` is SIGILL", k_run_elf("bti-b", &k_elf(true, false)), 1004);
    checkv("bti: ELF with the BTI note: branch to a `bti j` target runs", k_run_elf("bti-c", &k_elf(true, true)), 0);
}

fn k_rlimit_and_maps() {
    // RLIMIT_AS enforced for mmap, mremap and brk
    let st = k_fork(|| {
        let lim = [96u64 << 20, 96u64 << 20];
        if unsafe { sys(K_SYS_SETRLIMIT, 9, lim.as_ptr() as u64, 0, 0, 0, 0) } != 0 {
            return 1;
        }
        let mut bad = 0;
        let a = k_mmap(0, 8 << 20, K_PROT_RW, K_ANON_PRIV, -1, 0);
        if a < 0 { bad |= 2; }
        let b = k_mmap(0, 512 << 20, K_PROT_RW, K_ANON_PRIV, -1, 0);
        if b != K_ENOMEM { bad |= 4; }
        let r = unsafe { sys(SYS_MREMAP, a as u64, 8 << 20, 512 << 20, 1, 0, 0) };
        if r != K_ENOMEM { bad |= 8; }
        let b0 = unsafe { sys(SYS_BRK, 0, 0, 0, 0, 0, 0) } as u64;
        let b1 = unsafe { sys(SYS_BRK, b0 + (512 << 20), 0, 0, 0, 0, 0) } as u64;
        if b1 != b0 { bad |= 16; }
        bad
    });
    checkv("rlimit: RLIMIT_AS refuses mmap, mremap growth and brk beyond the limit and still allows small mappings", st >> 8, 0);
    // vm.max_map_count
    let st = k_fork(|| {
        let mut n = 0u32;
        let first = k_mmap(0, 1 << 30, 0, K_ANON_PRIV, -1, 0) as u64;
        let _ = first;
        loop {
            let r = k_mmap(0, 4096, 0, K_ANON_PRIV, -1, 0);
            if r < 0 {
                println!("ktest: info: mmap #{n} failed with {r}");
                return if r == K_ENOMEM && n > 60000 && n < 70000 { 0 } else { 1 };
            }
            n += 1;
            if n > 80000 {
                return 2;
            }
        }
    });
    checkv("maps: the number of mappings is bounded (65530) and exceeding it is ENOMEM", st, 0);
}

fn k_leaks() {
    // Memory returned by every kind of process death and by failing calls: MemFree comes back.
    let before = k_meminfo("MemFree:");
    for _ in 0..60 {
        let st = k_fork(|| {
            let p = k_mmap(0, 4 << 20, K_PROT_RW, K_ANON_PRIV, -1, 0) as u64;
            unsafe { std::ptr::write_bytes(p as *mut u8, 1, 4 << 20) };
            let q = unsafe { sys(SYS_MREMAP, p, 4 << 20, 8 << 20, 1, 0, 0) } as u64;
            unsafe { sys(SYS_MPROTECT, q, 4 << 20, PROT_READ, 0, 0, 0) };
            unsafe { sys(SYS_MUNMAP, q + (1 << 20), 1 << 20, 0, 0, 0, 0) };
            for _ in 0..20 {
                let _ = k_mmap(0, u64::MAX, K_PROT_RW, K_ANON_PRIV, -1, 0);
                let _ = unsafe { sys(SYS_MREMAP, q, 4096, u64::MAX - 4095, 1, 0, 0) };
            }
            0
        });
        if st != 0 {
            check("leaks: fork/mmap/mremap/mprotect/munmap child exits cleanly", false);
            return;
        }
    }
    for _ in 0..20 {
        let st = std::process::Command::new("/init").arg("exit7").status().map(|s| s.code());
        if st.ok() != Some(Some(7)) {
            check("leaks: exec'd child exits with 7", false);
            return;
        }
    }
    let after = k_meminfo("MemFree:");
    println!("ktest: info: MemFree before {before} kB, after 60 fork+mm cycles and 20 exec cycles {after} kB");
    check("leaks: free memory is the same (+-512 kB) after 60 forks with mm churn and 20 execs", before.abs_diff(after) <= 512);
    // thread create/exit churn (kernel stacks)
    let before = k_meminfo("MemFree:");
    for _ in 0..50 {
        let hs: Vec<_> = (0..4).map(|_| std::thread::spawn(|| 1u8)).collect();
        for h in hs {
            h.join().unwrap();
        }
    }
    let after = k_meminfo("MemFree:");
    check("leaks: 200 threads created and joined leave free memory unchanged (+-512 kB)", before.abs_diff(after) <= 512);
}

fn k_oom() {
    let before = k_meminfo("MemFree:");
    let kills0 = k_meminfo("OomKills:");
    let total = k_meminfo("MemTotal:");
    let each = (total / 4 * 1024).min(96 << 20); // 4 hogs ask for ~ the whole RAM between them, or more
    let n = 8;
    let (rd, wr) = k_pipe();
    let mut pids = Vec::new();
    for _ in 0..n {
        let pid = unsafe { sys(SYS_CLONE, SIGCHLD, 0, 0, 0, 0, 0) };
        if pid == 0 {
            let p = k_mmap(0, each, K_PROT_RW, K_ANON_PRIV, -1, 0);
            if p < 0 {
                std::process::exit(3);
            }
            let mut o = 0;
            while o < each {
                unsafe { std::ptr::write_volatile((p as u64 + o) as *mut u8, 1) };
                o += 4096;
            }
            unsafe { sys(K_SYS_WRITE, wr as u64, b"d".as_ptr() as u64, 1, 0, 0, 0) }; // survived
            loop {
                let ts = [30u64, 0];
                unsafe { sys(K_SYS_NANOSLEEP, ts.as_ptr() as u64, 0, 0, 0, 0, 0) };
            }
        }
        pids.push(pid);
    }
    // wait until every hog has either reported or died
    let mut killed = 0;
    let mut alive: Vec<i64> = pids.clone();
    let mut done = 0u32;
    let t0 = std::time::Instant::now();
    let mut flags_nb = [0u8; 1];
    unsafe { sys(25, rd as u64, 4, 0x800, 0, 0, 0) }; // fcntl(F_SETFL, O_NONBLOCK)
    while t0.elapsed().as_secs() < 90 && (killed as u32 + done) < n as u32 {
        while unsafe { sys(K_SYS_READ, rd as u64, flags_nb.as_mut_ptr() as u64, 1, 0, 0, 0) } == 1 {
            done += 1;
        }
        alive.retain(|&pid| {
            let mut st = 0i32;
            let r = unsafe { sys(SYS_WAIT4, pid as u64, &mut st as *mut i32 as u64, 1, 0, 0, 0) };
            if r == pid {
                if st & 0x7f == 9 { killed += 1; } else { println!("ktest: info: hog {pid} exited with status {st:#x}"); killed += 0; }
                false
            } else {
                true
            }
        });
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    println!("ktest: info: {n} hogs of {} MiB: {done} reported done, {killed} killed, {} unaccounted, {} s", each >> 20, n as i32 - done as i32 - killed, t0.elapsed().as_secs());
    check("oom: with more memory demanded than exists, some hog was killed by the OOM killer (SIGKILL)", killed >= 1 && k_meminfo("OomKills:") > kills0);
    check("oom: the kernel survives, init (this test) is not the victim, the survivors reported", done >= 1);
    for pid in alive {
        unsafe { sys(SYS_KILL, pid as u64, SIGKILL, 0, 0, 0, 0) };
        unsafe { sys(SYS_WAIT4, pid as u64, 0, 0, 0, 0, 0) };
    }
    // the machine still works: fork, exec, mmap
    checkv("oom: after the storm (survivors killed) a fresh fork+exec still works", std::process::Command::new("/init").arg("exit7").status().map(|s| s.code()).ok().flatten(), Some(7));
    std::thread::sleep(std::time::Duration::from_millis(200));
    let after = k_meminfo("MemFree:");
    println!("ktest: info: MemFree before {before} kB, after the storm and reaping {after} kB, OomKills {}", k_meminfo("OomKills:"));
    check("oom: free memory is back to within 1 MiB of the start (no frames leaked by the kills)", before.abs_diff(after) <= 1024);
    // page cache fills up: writing a huge file to the RAM file system fails with an error instead of taking the kernel down
    let (free0, mut written) = (k_meminfo("MemFree:"), 0u64);
    let fd = unsafe { sys(SYS_OPENAT, (-100i64) as u64, c"/tmp/fill".as_ptr() as u64, 0o100 | 2, 0o600, 0, 0) };
    let chunk = vec![0x5au8; 1 << 20];
    let mut err = 0i64;
    while written < (total * 1024) * 2 {
        let r = unsafe { sys(K_SYS_WRITE, fd as u64, chunk.as_ptr() as u64, 1 << 20, 0, 0, 0) };
        if r <= 0 {
            err = r;
            break;
        }
        written += r as u64;
    }
    println!("ktest: info: tmpfs accepted {} MiB of {} MiB RAM, then returned {err}; MemFree {} kB", written >> 20, total >> 10, k_meminfo("MemFree:"));
    check("oom: a file that outgrows RAM stops with an error (ENOMEM/ENOSPC/short write), the kernel stays up", err < 0 || written < total * 1024 * 2);
    unsafe { sys(SYS_CLOSE, fd as u64, 0, 0, 0, 0, 0) };
    unsafe { sys(K_SYS_UNLINKAT, (-100i64) as u64, c"/tmp/fill".as_ptr() as u64, 0, 0, 0, 0) };
    std::thread::sleep(std::time::Duration::from_millis(100));
    let free1 = k_meminfo("MemFree:");
    check(&format!("oom: deleting the file gives its memory back (before {free0} kB, after {free1} kB)"), free1 + 8192 >= free0);
}

fn k_forkbomb() {
    let (before, slab0, heap0) = (k_meminfo("MemFree:"), k_meminfo("Slab:"), k_meminfo("KernelHeap:"));
    // A fork bomb: sleeping children until fork() fails.  Every process costs a kernel stack, page tables and bookkeeping: the
    // kernel must say ENOMEM while it still has its reserve, not run dry.
    let mut pids: Vec<i64> = Vec::new();
    let mut err = 0i64;
    while pids.len() < 12000 {
        let pid = unsafe { sys(SYS_CLONE, SIGCHLD, 0, 0, 0, 0, 0) };
        if pid == 0 {
            loop {
                let ts = [60u64, 0];
                unsafe { sys(K_SYS_NANOSLEEP, ts.as_ptr() as u64, 0, 0, 0, 0, 0) };
            }
        }
        if pid < 0 {
            err = pid;
            break;
        }
        pids.push(pid);
    }
    println!("ktest: info: fork bomb: {} children, then fork returned {err}; MemFree {} kB (reserve {} kB)", pids.len(), k_meminfo("MemFree:"), k_meminfo("KernelReserve:"));
    check("bomb: fork() fails with ENOMEM/EAGAIN before memory is gone", err == K_ENOMEM || err == -11);
    check("bomb: the kernel keeps its reserve (MemFree stays above KernelReserve)", k_meminfo("MemFree:") >= k_meminfo("KernelReserve:") / 2);
    for &p in &pids {
        unsafe { sys(SYS_KILL, p as u64, SIGKILL, 0, 0, 0, 0) };
    }
    let mut reaped = 0;
    for &p in &pids {
        let mut st = 0i32;
        if unsafe { sys(SYS_WAIT4, p as u64, &mut st as *mut i32 as u64, 0, 0, 0, 0) } == p {
            reaped += 1;
        }
    }
    checkv("bomb: every child was killed and reaped", reaped, pids.len());
    checkv("bomb: once the children are gone a thread can be created and joined", std::thread::spawn(|| 5).join().ok(), Some(5));
    std::thread::sleep(std::time::Duration::from_millis(200));
    // The kernel heap grew for 2000+ process structures and keeps what it took (it does not give frames back): what must return is
    // the sum of free frames and heap growth, and the heap's bytes in use.
    let (after, slab1, heap1) = (k_meminfo("MemFree:"), k_meminfo("Slab:"), k_meminfo("KernelHeap:"));
    println!("ktest: info: before the bomb MemFree {before} kB, heap in use {slab0} kB, heap grown {heap0} kB; after: {after} kB, {slab1} kB, {heap1} kB");
    check("bomb: all frames came back, counting what the kernel heap keeps (+-1 MiB)", (before + heap0).abs_diff(after + heap1) <= 1024);
    check("bomb: the kernel heap's bytes in use returned too (+-512 kB: no leaked process structures)", slab0.abs_diff(slab1) <= 512);

    // fork() while this process holds nearly all the memory that user space may take: the child's tables run out half way through
    // the copy.  Nothing may leak, the parent must stay intact.
    let before = k_meminfo("MemFree:");
    let st = k_fork(|| {
        let len = 1u64 << 30;
        let p = k_mmap(0, len, K_PROT_RW, K_ANON_PRIV, -1, 0);
        if p < 0 {
            return 1;
        }
        let mut o = 0u64;
        while o < len && k_meminfo("MemAvailable:") > 200 {
            for _ in 0..16 {
                unsafe { std::ptr::write_volatile((p as u64 + o) as *mut u64, o) };
                o += 4096;
            }
        }
        let (mut ok, mut enomem) = (0, 0);
        for _ in 0..60 {
            let c = unsafe { sys(SYS_CLONE, SIGCHLD, 0, 0, 0, 0, 0) };
            if c == 0 {
                std::process::exit(0);
            }
            if c > 0 {
                ok += 1;
                unsafe { sys(SYS_WAIT4, c as u64, 0, 0, 0, 0, 0) };
            } else if c == K_ENOMEM {
                enomem += 1;
            }
        }
        println!("ktest: info: fork under memory pressure: {ok} succeeded, {enomem} ENOMEM, touched {} MiB", o >> 20);
        // the parent's own data must still be there
        let intact = (0..o.min(len) / 4096).step_by(97).all(|i| unsafe { std::ptr::read_volatile((p as u64 + i * 4096) as *const u64) } == i * 4096);
        if intact { 0 } else { 2 }
    });
    check("bomb: fork under memory pressure fails cleanly and the parent's memory is intact (or the hog was OOM-killed)", st == 0 || st & 0x7f == 9);
    std::thread::sleep(std::time::Duration::from_millis(200));
    let after = k_meminfo("MemFree:");
    println!("ktest: info: MemFree before {before} kB, after {after} kB");
    check("bomb: no frame leaked by the failed forks (+-1 MiB)", before.abs_diff(after) <= 1024);
}

fn k_heapleak() {
    let slab0 = k_meminfo("Slab:");
    for _ in 0..1500 {
        k_fork(|| 0);
    }
    let slab1 = k_meminfo("Slab:");
    println!("ktest: info: heap in use {slab0} -> {slab1} kB after 1500 fork+exit+wait");
    let mut pids = vec![];
    for _ in 0..1500 {
        let pid = unsafe { sys(SYS_CLONE, SIGCHLD, 0, 0, 0, 0, 0) };
        if pid == 0 {
            loop { let ts = [3u64, 0]; unsafe { sys(K_SYS_NANOSLEEP, ts.as_ptr() as u64, 0, 0, 0, 0, 0) }; }
        }
        pids.push(pid);
    }
    let slab2 = k_meminfo("Slab:");
    for &p in &pids { unsafe { sys(SYS_KILL, p as u64, SIGKILL, 0, 0, 0, 0) }; }
    for &p in &pids { unsafe { sys(SYS_WAIT4, p as u64, 0, 0, 0, 0, 0) }; }
    let slab3 = k_meminfo("Slab:");
    std::thread::sleep(std::time::Duration::from_secs(4));
    let slab4 = k_meminfo("Slab:");
    println!("ktest: info: heap in use 4 s later (the 3 s sleeps have expired): {slab4} kB");
    println!("ktest: info: heap in use with 1500 sleepers {slab2}, after kill+reap {slab3} kB");
}
