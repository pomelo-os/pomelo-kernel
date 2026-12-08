// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
// m36: kernel pointer authentication / BTI, Spectre mitigations and the MTE evaluation (included into ktest.rs with `include!`).
//
// `ktest m36 <what>`: <what> says which CPU / kernel mode the test case runs: max (QEMU -cpu max: PAC, BTI, CSV2/ECBHB), a72, a53
// (no PAC, no BTI; a72 needs the BHB loop, a53 is not affected), force (arm64.spec_force on -cpu max), el2 (kernel entered at EL2),
// mte (-machine virt,mte=on).  The kernel-side checks (BTI exception, signed context pointers, corrupted LR panic) are boot log
// lines of `arm64.hardening_test`, looked for by the test case in tools/arm64-user-test.py.
// QEMU only: nothing here shows a mitigation works against a real speculative attack.

const M35_PR_SET_TAGGED_ADDR_CTRL: u64 = 55;
const M35_PR_GET_TAGGED_ADDR_CTRL: u64 = 56;
const M35_PR_SET_SPECULATION_CTRL: u64 = 53;
const M35_PR_GET_SPECULATION_CTRL: u64 = 52;
const M35_SYS_PRCTL: u64 = 167;
const M35_SYS_PRLIMIT: u64 = 261;
const M35_SYS_RT_SIGACTION: u64 = 134;
const M35_EBADF: i64 = -9;

/// Run getpid with distinctive values in x1-x7 and x9-x15 and return the XOR difference afterwards (0 = all preserved).
fn m36_regs_after_svc() -> u64 {
    let acc: u64;
    unsafe {
        asm!(
            "movz x1, #0x1001", "movk x1, #0xeffe, lsl #32", "movk x1, #0x3003, lsl #48",
            "movz x2, #0x1112", "movk x2, #0xeeed, lsl #32", "movk x2, #0x3336, lsl #48",
            "movz x3, #0x1223", "movk x3, #0xeddc, lsl #32", "movk x3, #0x3669, lsl #48",
            "movz x4, #0x1334", "movk x4, #0xeccb, lsl #32", "movk x4, #0x399c, lsl #48",
            "movz x5, #0x1445", "movk x5, #0xebba, lsl #32", "movk x5, #0x3ccf, lsl #48",
            "movz x6, #0x1556", "movk x6, #0xeaa9, lsl #32", "movk x6, #0x4002, lsl #48",
            "movz x7, #0x1667", "movk x7, #0xe998, lsl #32", "movk x7, #0x4335, lsl #48",
            "movz x9, #0x1778", "movk x9, #0xe887, lsl #32", "movk x9, #0x4668, lsl #48",
            "movz x10, #0x1889", "movk x10, #0xe776, lsl #32", "movk x10, #0x499b, lsl #48",
            "movz x11, #0x199a", "movk x11, #0xe665, lsl #32", "movk x11, #0x4cce, lsl #48",
            "movz x12, #0x1aab", "movk x12, #0xe554, lsl #32", "movk x12, #0x5001, lsl #48",
            "movz x13, #0x1bbc", "movk x13, #0xe443, lsl #32", "movk x13, #0x5334, lsl #48",
            "movz x14, #0x1ccd", "movk x14, #0xe332, lsl #32", "movk x14, #0x5667, lsl #48",
            "movz x15, #0x1dde", "movk x15, #0xe221, lsl #32", "movk x15, #0x599a, lsl #48",
            "mov x16, xzr",
            "svc 0",
            "movz x17, #0x1001", "movk x17, #0xeffe, lsl #32", "movk x17, #0x3003, lsl #48", "eor x17, x17, x1", "orr x16, x16, x17",
            "movz x17, #0x1112", "movk x17, #0xeeed, lsl #32", "movk x17, #0x3336, lsl #48", "eor x17, x17, x2", "orr x16, x16, x17",
            "movz x17, #0x1223", "movk x17, #0xeddc, lsl #32", "movk x17, #0x3669, lsl #48", "eor x17, x17, x3", "orr x16, x16, x17",
            "movz x17, #0x1334", "movk x17, #0xeccb, lsl #32", "movk x17, #0x399c, lsl #48", "eor x17, x17, x4", "orr x16, x16, x17",
            "movz x17, #0x1445", "movk x17, #0xebba, lsl #32", "movk x17, #0x3ccf, lsl #48", "eor x17, x17, x5", "orr x16, x16, x17",
            "movz x17, #0x1556", "movk x17, #0xeaa9, lsl #32", "movk x17, #0x4002, lsl #48", "eor x17, x17, x6", "orr x16, x16, x17",
            "movz x17, #0x1667", "movk x17, #0xe998, lsl #32", "movk x17, #0x4335, lsl #48", "eor x17, x17, x7", "orr x16, x16, x17",
            "movz x17, #0x1778", "movk x17, #0xe887, lsl #32", "movk x17, #0x4668, lsl #48", "eor x17, x17, x9", "orr x16, x16, x17",
            "movz x17, #0x1889", "movk x17, #0xe776, lsl #32", "movk x17, #0x499b, lsl #48", "eor x17, x17, x10", "orr x16, x16, x17",
            "movz x17, #0x199a", "movk x17, #0xe665, lsl #32", "movk x17, #0x4cce, lsl #48", "eor x17, x17, x11", "orr x16, x16, x17",
            "movz x17, #0x1aab", "movk x17, #0xe554, lsl #32", "movk x17, #0x5001, lsl #48", "eor x17, x17, x12", "orr x16, x16, x17",
            "movz x17, #0x1bbc", "movk x17, #0xe443, lsl #32", "movk x17, #0x5334, lsl #48", "eor x17, x17, x13", "orr x16, x16, x17",
            "movz x17, #0x1ccd", "movk x17, #0xe332, lsl #32", "movk x17, #0x5667, lsl #48", "eor x17, x17, x14", "orr x16, x16, x17",
            "movz x17, #0x1dde", "movk x17, #0xe221, lsl #32", "movk x17, #0x599a, lsl #48", "eor x17, x17, x15", "orr x16, x16, x17",
            "mov {r}, x16",
            r = out(reg) acc,
            in("x8") SYS_GETPID,
            lateout("x0") _,
            out("x1") _,
            out("x2") _,
            out("x3") _,
            out("x4") _,
            out("x5") _,
            out("x6") _,
            out("x7") _,
            out("x9") _,
            out("x10") _,
            out("x11") _,
            out("x12") _,
            out("x13") _,
            out("x14") _,
            out("x15") _,
            out("x16") _,
            out("x17") _,
        );
    }
    acc
}

fn m36_hline(h: &str, key: &str) -> String {
    k_hline(h, key)
}

fn m36() {
    let args: Vec<String> = std::env::args().collect();
    let mode = args.get(2).cloned().unwrap_or_else(|| "max".to_string());
    let h = k_hardening();
    let ids = std::fs::read_to_string("/proc/idregs").unwrap_or_default();
    let idreg = |n: &str| -> u64 { ids.lines().find_map(|l| l.strip_prefix(n)).and_then(|r| r.trim_start_matches(':').trim().strip_prefix("0x")).and_then(|x| u64::from_str_radix(x, 16).ok()).unwrap_or(0) };
    let (pfr0, pfr1, isar1, mmfr1, isar2) = (idreg("ID_AA64PFR0_EL1"), idreg("ID_AA64PFR1_EL1"), idreg("ID_AA64ISAR1_EL1"), idreg("ID_AA64MMFR1_EL1"), idreg("ID_AA64ISAR2_EL1"));
    let pac = (isar1 >> 4) & 0xf >= 1 || (isar1 >> 8) & 0xf >= 1;
    let bti = pfr1 & 0xf >= 1;
    let mte = (pfr1 >> 8) & 0xf;
    println!("ktest: info: m36 mode {mode}: PAC {pac}, BTI {bti}, MTE {mte}, CSV2 {}, CSV3 {}, ECBHB {}, CLRBHB {}", (pfr0 >> 56) & 0xf, (pfr0 >> 60) & 0xf, (mmfr1 >> 60) & 0xf, (isar2 >> 28) & 0xf);
    println!("ktest: info: /proc/hardening speculation lines:");
    for k in ["bti_kernel:", "pac_kernel:", "spectre_v1:", "spectre_v2:", "spectre_bhb:", "spectre_v4_ssbs:", "meltdown_kpti:", "el0_entry_spectre_work:", "mte:", "not_done:"] {
        println!("ktest: info:   {k} {}", m36_hline(&h, k));
    }

    // ---- /proc/hardening says what is true -----------------------------------------------------------------------------
    check("m36: bti_kernel line present", !m36_hline(&h, "bti_kernel:").is_empty());
    check("m36: pac_kernel line present", !m36_hline(&h, "pac_kernel:").is_empty());
    check("m36: kernel PAC is active exactly when the CPU has pointer authentication", m36_hline(&h, "pac_kernel:").starts_with("active") == pac);
    check("m36: kernel BTI is active exactly when the CPU has BTI", m36_hline(&h, "bti_kernel:").starts_with("active") == bti);
    check("m36: kernel PAC line says plainly that compiled Rust code is not covered", !pac || m36_hline(&h, "pac_kernel:").contains("compiled Rust code does NOT"));
    check("m36: kernel BTI line says plainly that compiled Rust code is not guarded", !bti || m36_hline(&h, "bti_kernel:").contains("NOT guarded"));
    check("m36: kernel PAC / BTI absent: the line says not supported by this CPU", pac || m36_hline(&h, "pac_kernel:").starts_with("not supported by this CPU"));
    check("m36: user PAC is active when the CPU has it, whatever EL the kernel was entered at", m36_hline(&h, "pac_user:").starts_with("active") == pac);
    if mode == "el2" {
        check("m36: kernel entered at EL2 and PAC works there", m36_hline(&h, "pac_user:").contains("entered at EL2") && m36_hline(&h, "pac_kernel:").contains("entered at EL2"));
    }
    let nd = m36_hline(&h, "not_done:");
    check("m36: not_done no longer claims Spectre mitigations are all missing", !nd.contains("Spectre v1/v2/BHB mitigations"));
    check("m36: not_done still lists compiler-inserted kernel PAC/BTI, MTE, KPTI honestly", nd.contains("compiler-inserted kernel PAC/BTI") && nd.contains("MTE") && nd.contains("KPTI"));
    check("m36: spectre_v1 line names what is masked", m36_hline(&h, "spectre_v1:").contains("syscall number") && m36_hline(&h, "spectre_v1:").contains("fd table"));
    // per CPU class
    match mode.as_str() {
        "max" | "el2" | "mte" => {
            check("m36: -cpu max: Spectre v2 not affected (CSV2)", m36_hline(&h, "spectre_v2:").starts_with("not affected (CSV2="));
            check("m36: -cpu max: BHB not affected, nothing runs on EL0 entry for Spectre", (m36_hline(&h, "spectre_bhb:").starts_with("not affected") || m36_hline(&h, "spectre_bhb:").starts_with("UNKNOWN, NOT MITIGATED")) && m36_hline(&h, "el0_entry_spectre_work:").starts_with("flags 0x0 "));
            check("m36: -cpu max: the BHB line does not claim a mitigation that is not running (QEMU TCG: unknown core, no ECBHB/CLRBHB)", !m36_hline(&h, "spectre_bhb:").starts_with("mitigated"));
            check("m36: -cpu max: Meltdown not affected (CSV3)", m36_hline(&h, "meltdown_kpti:").starts_with("not affected (CSV3="));
        }
        "v1" => {
            check("m36: neoverse-v1: PAC on without BTI; Spectre v2 not affected (CSV2=1); BHB loop of 32 on every EL0 entry", pac && !bti && m36_hline(&h, "spectre_v2:").starts_with("not affected (CSV2=1") && m36_hline(&h, "spectre_bhb:").contains("32-iteration") && m36_hline(&h, "el0_entry_spectre_work:").contains("loop 32"));
            check("m36: neoverse-v1: kernel BTI reported as not supported", m36_hline(&h, "bti_kernel:").starts_with("not supported by this CPU"));
        }
        "a72" => {
            check("m36: a72: Spectre v2 reported as affected and unmitigated (no firmware workaround in QEMU)", m36_hline(&h, "spectre_v2:").starts_with("AFFECTED, NOT MITIGATED (Cortex-A72"));
            check("m36: a72: BHB loop of 8 branches runs on every EL0 entry", m36_hline(&h, "spectre_bhb:").contains("8-iteration") && m36_hline(&h, "el0_entry_spectre_work:").contains("loop 8"));
            check("m36: a72: Meltdown reported as affected, not mitigated (no KPTI)", m36_hline(&h, "meltdown_kpti:").starts_with("AFFECTED, NOT MITIGATED (Cortex-A72"));
            check("m36: a72: no pointer authentication, no BTI in the kernel", m36_hline(&h, "pac_kernel:").starts_with("not supported by this CPU") && m36_hline(&h, "bti_kernel:").starts_with("not supported by this CPU"));
        }
        "a53" => {
            check("m36: a53: Spectre v2 / BHB / Meltdown not affected (in-order core)", m36_hline(&h, "spectre_v2:").starts_with("not affected (Cortex-A53") && m36_hline(&h, "spectre_bhb:").starts_with("not affected (Cortex-A53") && m36_hline(&h, "meltdown_kpti:").starts_with("not affected (Cortex-A53"));
            check("m36: a53: nothing runs on EL0 entry", m36_hline(&h, "el0_entry_spectre_work:").starts_with("flags 0x0 "));
        }
        "force" => {
            check("m36: arm64.spec_force: loop 32, CLEARBHB and the workaround call are on", m36_hline(&h, "el0_entry_spectre_work:").contains("loop 32") && m36_hline(&h, "el0_entry_spectre_work:").contains("clearbhb 1") && m36_hline(&h, "el0_entry_spectre_work:").contains("call 1"));
            check("m36: arm64.spec_force is announced in the lines", m36_hline(&h, "spectre_v2:").contains("FORCED"));
        }
        _ => {}
    }

    // ---- the EL0 entry path keeps every register ------------------------------------------------------------------------
    let mut bad = 0u64;
    for _ in 0..200_000 {
        bad |= m36_regs_after_svc();
    }
    checkv("m36: x1-x7 and x9-x15 are unchanged over 200000 system calls (key swap / workaround / BHB loop on the entry path)", bad, 0);
    // interrupts from EL0 (timer ticks) go through the same entry: spin in user mode for a while with the registers loaded
    let t0 = std::time::Instant::now();
    let mut bad2 = 0u64;
    while t0.elapsed().as_millis() < 300 {
        bad2 |= m36_regs_after_svc();
    }
    checkv("m36: registers unchanged while timer interrupts hit the loop", bad2, 0);

    // ---- user pointer authentication keys survive the kernel's own use of the A key -----------------------------------------
    if pac {
        let (ptr, ctx) = (0x0000_1234_5678_9abcu64, 0x77u64);
        let signed = k_pacia(ptr, ctx);
        check("m36: user pacia adds a signature", signed != ptr);
        for _ in 0..5000 {
            unsafe { sys(SYS_GETPID, 0, 0, 0, 0, 0, 0) };
        }
        checkv("m36: user signature still authenticates after 5000 system calls", k_autia(signed, ctx), ptr);
        let ts = [0u64, 20_000_000];
        unsafe { sys(101, ts.as_ptr() as u64, 0, 0, 0, 0, 0) }; // sleep: other tasks run, the key slot of this CPU is rewritten
        checkv("m36: ... and after a sleep during which other tasks ran", k_autia(signed, ctx), ptr);
        let st = k_fork(|| (k_autia(signed, ctx) != ptr) as i32);
        checkv("m36: a forked child authenticates the parent's signature (keys inherited)", st, 0);
        // two processes ping-pong through a pipe: many context switches, each signing and authenticating the saved LR
        let (a, b) = (k_pipe(), k_pipe());
        let echo = pfork(|| {
            let mut x = [0u8; 1];
            let mut bad = 0;
            let s2 = k_pacia(ptr, ctx);
            for _ in 0..3000 {
                if unsafe { sys(SYS_READ, a.0 as u64, x.as_mut_ptr() as u64, 1, 0, 0, 0) } != 1 { return 90; }
                if k_autia(s2, ctx) != ptr { bad = 1; }
                unsafe { sys(SYS_WRITE, b.1 as u64, x.as_ptr() as u64, 1, 0, 0, 0) };
            }
            bad
        });
        let mut x = [7u8; 1];
        let mut bad = 0;
        for _ in 0..3000 {
            unsafe { sys(SYS_WRITE, a.1 as u64, x.as_ptr() as u64, 1, 0, 0, 0); sys(SYS_READ, b.0 as u64, x.as_mut_ptr() as u64, 1, 0, 0, 0) };
            if k_autia(signed, ctx) != ptr { bad = 1; }
        }
        checkv("m36: user signatures hold over 3000 pipe round trips between two processes", bad, 0);
        checkv("m36: the peer's signatures held too", pwait(echo), (true, 0));
        // a new image has new keys: the old signature does not authenticate in a freshly exec'd process
        println!("ktest: info: (exec key change is covered by m31)");
    }
    // The key registers are not reachable from EL0 (undefined instruction -> SIGILL): APIAKeyLo_EL1, and the kernel's key is in it
    let st = k_fork(|| {
        let v: u64;
        unsafe { asm!("mrs {0}, S3_0_C2_C1_0", out(reg) v) };
        (v != 0) as i32
    });
    checkv("m36: reading APIAKeyLo_EL1 from user mode is SIGILL", st, 4);
    let st = k_fork(|| {
        unsafe { asm!("msr S3_0_C2_C1_0, xzr") };
        0
    });
    checkv("m36: writing APIAKeyLo_EL1 from user mode is SIGILL", st, 4);

    // ---- Spectre v1: out-of-range indices are still refused cleanly --------------------------------------------------------
    for nr in [511u64, 512, 513, 1000, 4096, 1 << 20, 1 << 32, u64::MAX >> 1, u64::MAX] {
        let r = unsafe { sys(nr, 0, 0, 0, 0, 0, 0) };
        if r != ENOSYS {
            println!("ktest: m36: syscall {nr} returned {r}");
        }
        check(&format!("m36: system call {nr} -> ENOSYS"), r == ENOSYS);
    }
    let pid = unsafe { sys(SYS_GETPID, 0, 0, 0, 0, 0, 0) };
    check("m36: getpid still works after the masking", pid > 0);
    check("m36: the highest real system calls still dispatch (441 epoll_pwait2 is not ENOSYS-masked)", unsafe { sys(441, u64::MAX, 0, 0, 0, 0, 0) } != ENOSYS);
    let mut buf = [0u8; 4];
    for fd in [-1i64, 1 << 16, (1 << 16) + 1, 1 << 20, 1 << 31, (1 << 32) | 0x10000, (1 << 40) | (1 << 20), i64::MAX, (1i64 << 62) | 0x7fff_0000] {
        let r = unsafe { sys(SYS_READ, fd as u64, buf.as_mut_ptr() as u64, 4, 0, 0, 0) };
        check(&format!("m36: read(fd {fd}) -> EBADF"), r == M35_EBADF);
    }
    // the first descriptor past the table end
    let f = std::fs::File::open("/dev/null").unwrap();
    use std::os::fd::AsRawFd;
    let n = f.as_raw_fd() as u64;
    checkv("m36: read on the last open descriptor works", unsafe { sys(SYS_READ, n, buf.as_mut_ptr() as u64, 4, 0, 0, 0) }, 0);
    checkv("m36: read on the descriptor right after it is EBADF", unsafe { sys(SYS_READ, n + 1, buf.as_mut_ptr() as u64, 4, 0, 0, 0) }, M35_EBADF);
    checkv("m36: ... and 64 past it", unsafe { sys(SYS_READ, n + 64, buf.as_mut_ptr() as u64, 4, 0, 0, 0) }, M35_EBADF);
    // rlimit resource, signal number
    let mut lim = [0u64; 2];
    for res in [16u64, 17, 255, 1 << 32, 1 << 63, u64::MAX] {
        let r = unsafe { sys(M35_SYS_PRLIMIT, 0, res, 0, lim.as_mut_ptr() as u64, 0, 0) };
        check(&format!("m36: prlimit64 resource {res:#x} -> EINVAL"), r == EINVAL);
    }
    checkv("m36: prlimit64 resource 15 (the last one) works", unsafe { sys(M35_SYS_PRLIMIT, 0, 15, 0, lim.as_mut_ptr() as u64, 0, 0) }, 0);
    for sig in [0u64, 65, 1 << 32 | 2, u64::MAX] {
        let r = unsafe { sys(M35_SYS_RT_SIGACTION, sig, 0, lim.as_mut_ptr() as u64, 8, 0, 0) };
        check(&format!("m36: rt_sigaction signal {sig:#x} -> EINVAL"), r == EINVAL);
    }
    checkv("m36: rt_sigaction signal 64 still works", unsafe { sys(M35_SYS_RT_SIGACTION, 64, 0, lim.as_mut_ptr() as u64, 8, 0, 0) }, 0);

    // ---- Spectre v4: no per-process control (documented, not claimed) --------------------------------------------------------
    let r = unsafe { sys(M35_SYS_PRCTL, M35_PR_GET_SPECULATION_CTRL, 0, 0, 0, 0, 0) };
    check("m36: prctl(PR_GET_SPECULATION_CTRL) is refused (not implemented), as /proc/hardening says", r < 0);
    let r = unsafe { sys(M35_SYS_PRCTL, M35_PR_SET_SPECULATION_CTRL, 0, 1, 0, 0, 0) };
    check("m36: prctl(PR_SET_SPECULATION_CTRL) is refused", r < 0);
    check("m36: SSBS line says no per-process control", m36_hline(&h, "spectre_v4_ssbs:").contains("no prctl") || m36_hline(&h, "spectre_v4_ssbs:").starts_with("not implemented"));

    // ---- MTE: evaluated, NOT supported ---------------------------------------------------------------------------------------
    let ml = m36_hline(&h, "mte:");
    check("m36: /proc/hardening mte line exists and does not claim support", !ml.is_empty() && !ml.starts_with("active") && (ml.starts_with("not implemented") || ml.contains("UNSUPPORTED")));
    check("m36: mte line matches the CPU (detected iff ID_AA64PFR1_EL1.MTE != 0)", (mte != 0) == ml.starts_with("detected"));
    let r = unsafe { sys(M35_SYS_PRCTL, M35_PR_SET_TAGGED_ADDR_CTRL, 1 | (1 << 1) | (0xfffe << 3), 0, 0, 0, 0) };
    check("m36: prctl(PR_SET_TAGGED_ADDR_CTRL, TAGGED_ADDR_ENABLE|MTE_TCF_SYNC) is refused", r < 0);
    let r = unsafe { sys(M35_SYS_PRCTL, M35_PR_GET_TAGGED_ADDR_CTRL, 0, 0, 0, 0, 0) };
    check("m36: prctl(PR_GET_TAGGED_ADDR_CTRL) is refused", r < 0);
    let r = k_mmap(0, 4096, K_PROT_RW | 0x20, K_ANON_PRIV, -1, 0);
    check("m36: mmap(PROT_MTE) is refused", r < 0);
    let p = k_mmap(0, 4096, K_PROT_RW, K_ANON_PRIV, -1, 0);
    check("m36: mprotect(PROT_MTE) is refused", p > 0 && unsafe { sys(SYS_MPROTECT, p as u64, 4096, K_PROT_RW | 0x20, 0, 0, 0) } < 0);
    if mode == "mte" {
        // The kernel boots with tag memory present and does not use it; nothing may change for programs that do not ask.
        check("m36: mte machine: the CPU reports FEAT_MTE2 or better and the kernel still says UNSUPPORTED", mte >= 2 && ml.contains("UNSUPPORTED"));
    }
    println!("ktest: m36: mte user tag check (SIGSEGV/SEGV_MTESERR on a mismatching tagged access): NOT IMPLEMENTED, test ignored (docs/arm64-mte-design.md)");
}
