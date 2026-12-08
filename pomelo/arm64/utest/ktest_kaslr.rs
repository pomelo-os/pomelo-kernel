// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
// Group m37 (`ktest m37 kaslr`: kernel image KASLR, kernel pointer hygiene, kernel stack guard bookkeeping) and `ktest m37 <recurse|array|ptr>` (kernel stack overflow: ends in a
// panic on purpose) of ktest, included into ktest.rs with `include!`.  Run through tools/arm64-user-test.py, which also compares the
// `ktest: kaslr-base` lines of several boots (two boots must differ, `arm64.noaslr` must give the link address).

const KL_FIXED_BASE: u64 = 0xffff_ffff_8000_0000;
const KL_WINDOW_LO: u64 = 0xffff_6000_0000_0000;
const KL_WINDOW_HI: u64 = 0xffff_ff00_0000_0000;
const KL_O_NONBLOCK: u64 = 0o4000;

fn kl_cmdline() -> String {
    std::fs::read_to_string("/proc/cmdline").unwrap_or_default()
}

/// First `0x...` hex number after `key` in `s`.
fn kl_hex_after(s: &str, key: &str) -> Option<u64> {
    let r = s.split_once(key)?.1;
    let r = r.strip_prefix("0x").unwrap_or(r);
    let end = r.find(|c: char| !c.is_ascii_hexdigit()).unwrap_or(r.len());
    u64::from_str_radix(&r[..end], 16).ok()
}

/// Address ranges of the kernel that no user-visible byte may point into (from the root-only /proc/hardening).
struct KlRanges(Vec<(u64, u64, &'static str)>);

impl KlRanges {
    fn new(h: &str, base: u64) -> KlRanges {
        let direct = kl_hex_after(&k_hline(h, "direct_map_slide:"), "base ").unwrap_or(0xffff_0000_0000_0000);
        KlRanges(vec![
            (base, base + (16 << 20), "kernel image"),
            (direct, direct + (16 << 30), "direct map"),
            (0xffff_5000_0000_0000, 0xffff_5100_0000_0000, "kernel stack region"),
            (0xffff_ff00_0000_0000, 0xffff_ff00_4000_0000, "device mappings"),
        ])
    }
    fn hit(&self, v: u64) -> Option<&'static str> {
        // The test itself holds the start of each range (it read them from /proc/hardening as root), so a register or a stack slot
        // that equals one exactly says nothing about the kernel: those values are skipped.
        if self.0.iter().any(|r| r.0 == v) {
            return None;
        }
        self.0.iter().find(|r| v >= r.0 && v < r.1).map(|r| r.2)
    }
    /// Look for kernel pointers in `data` as raw 64-bit words, as hex numbers and as decimal numbers.
    fn scan(&self, what: &str, data: &[u8]) -> usize {
        let mut bad = 0;
        let mut seen = |v: u64, how: &str| {
            if let Some(r) = self.hit(v) {
                if bad < 8 {
                    println!("ktest: info: kernel pointer {v:#x} ({r}) in {what} as {how}");
                }
                bad += 1;
            }
        };
        for w in data.chunks_exact(8) {
            seen(u64::from_le_bytes(w.try_into().unwrap()), "a raw word");
        }
        // Only the unaligned raw words are missed above; the text scans follow.
        let mut i = 0;
        while i < data.len() {
            if data[i].is_ascii_hexdigit() {
                let s = i;
                while i < data.len() && data[i].is_ascii_hexdigit() {
                    i += 1;
                }
                if i - s == 16 {
                    if let Ok(v) = u64::from_str_radix(std::str::from_utf8(&data[s..i]).unwrap(), 16) {
                        seen(v, "hex text");
                    }
                }
                if (18..=20).contains(&(i - s)) {
                    if let Ok(v) = std::str::from_utf8(&data[s..i]).unwrap().parse::<u64>() {
                        seen(v, "decimal text");
                    }
                }
            } else {
                i += 1;
            }
        }
        bad
    }
}

fn kl_read_file(path: &str) -> Vec<u8> {
    let fd = open_raw(path, KL_O_NONBLOCK);
    if fd < 0 {
        return Vec::new();
    }
    let mut all = Vec::new();
    for _ in 0..16 {
        let (n, b) = rd(fd, 4096);
        if n <= 0 {
            break;
        }
        all.extend_from_slice(&b);
    }
    close(fd);
    all
}

fn kl_walk(dir: &str, depth: u32, r: &KlRanges, files: &mut usize, bad: &mut usize) {
    use std::os::unix::fs::{DirEntryExt, FileTypeExt, MetadataExt};
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for e in rd.flatten().take(400) {
        let p = e.path();
        let ps = p.to_string_lossy().to_string();
        let Ok(md) = std::fs::symlink_metadata(&p) else { continue };
        *bad += r.scan(&format!("st_ino of {ps}"), &md.ino().to_le_bytes());
        *bad += r.scan(&format!("d_ino of {ps}"), &e.ino().to_le_bytes());
        let ft = md.file_type();
        if ft.is_dir() && depth > 0 {
            kl_walk(&ps, depth - 1, r, files, bad);
        } else if ft.is_file() && !ft.is_fifo() {
            *files += 1;
            let d = kl_read_file(&ps);
            *bad += r.scan(&ps, &d);
        } else if ft.is_symlink() {
            if let Ok(t) = std::fs::read_link(&p) {
                *bad += r.scan(&format!("link {ps}"), t.to_string_lossy().as_bytes());
            }
        }
    }
}

static KL_UC: [AtomicU64; 640] = [const { AtomicU64::new(0) }; 640];

extern "C" fn kl_segv(_sig: i32, info: *const u8, uc: *mut u8) {
    unsafe {
        for i in 0..16 {
            KL_UC[i].store(*(info as *const u64).add(i), Ordering::SeqCst);
        }
        // ucontext: 176 bytes header, then mcontext (fault address, x0..x30, sp, pc, pstate, reserved area): copy 4 KiB
        for i in 0..512 {
            KL_UC[128 + i].store(*(uc as *const u64).add(i), Ordering::SeqCst);
        }
        let pc = uc.add(176 + 264) as *mut u64;
        *pc += 4;
    }
}

fn kl_noaslr() -> bool {
    kl_cmdline().split_whitespace().any(|w| w == "arm64.noaslr")
}

fn kl_kaslr() {
    let h = k_hardening();
    let line = k_hline(&h, "kernel_image_kaslr:");
    let base = kl_hex_after(&line, "image at ").unwrap_or(0);
    let noaslr = kl_noaslr();
    println!("ktest: info: kernel_image_kaslr: {line}");
    println!("ktest: kaslr-base {base:#x}");
    if noaslr {
        check("kaslr: arm64.noaslr leaves the image at its link address", line.starts_with("no (off") && base == KL_FIXED_BASE);
    } else {
        check("kaslr: /proc/hardening says kernel_image_kaslr: yes", line.starts_with("yes"));
        check("kaslr: the image base is 2 MiB aligned, in the KASLR window, and not the link address", base & 0x1f_ffff == 0 && base >= KL_WINDOW_LO && base < KL_WINDOW_HI && base != KL_FIXED_BASE);
        let bits: u32 = line.split_once("; ").and_then(|x| x.1.split_whitespace().next()).and_then(|n| n.parse().ok()).unwrap_or(0);
        check(&format!("kaslr: {bits} bits of entropy reported (>= 24)"), bits >= 24);
        check("kaslr: sources reported, the device tree's kaslr-seed among them (QEMU gives one)", line.contains("sources:") && line.contains("dtb-kaslr-seed") && !line.contains("WEAK"));
        check("kaslr: physical load address is reported separately", line.contains("physical 0x"));
    }
    // W^X, WXN and the read-only mappings are what they were before the slide.
    check("kaslr: WXN is active", k_hline(&h, "kernel_wxn:") == "active");
    check("kaslr: no W+X leaf, nothing executable outside the text", k_hline(&h, "kernel_wx_mappings:").starts_with("0 ") && k_hline(&h, "kernel_exec_outside_text:") == "0");
    check("kaslr: direct map never executable", k_hline(&h, "kernel_nx_direct_map:").starts_with("active"));
    check("kaslr: no user-accessible leaf in the kernel tables", k_hline(&h, "kernel_user_leaves_in_ttbr1:") == "0");
    check("kaslr: not_done no longer lists KASLR or stack guards", h.contains("not_done:") && !h.lines().any(|l| l.starts_with("not_done:") && (l.contains("image KASLR") || l.contains("stack guard"))));
    check("stack guard: /proc/hardening says kernel_stack_guard: yes", k_hline(&h, "kernel_stack_guard:").starts_with("yes"));

    // kptr hygiene: as uid 1000 read everything readable under /proc and /sys, stat it, take a SIGSEGV with a handler.
    let r = KlRanges::new(&h, base);
    let st = k_fork(|| {
        unsafe { sys(K_SYS_SETUID, 1000, 0, 0, 0, 0, 0) };
        let (mut files, mut bad) = (0usize, 0usize);
        for d in ["/proc", "/sys", "/dev"] {
            kl_walk(d, 3, &r, &mut files, &mut bad);
        }
        println!("ktest: info: kptr scan as uid 1000: {files} files read, {bad} kernel pointers");
        if files < 40 {
            println!("ktest: info: too few files read");
            return 2;
        }
        // the signal frame and siginfo
        sigaction(SIGSEGV, kl_segv as usize, SA_SIGINFO, 0);
        unsafe { core::ptr::write_volatile(8 as *mut u8, 1) };
        let copy: Vec<u8> = KL_UC.iter().flat_map(|w| w.load(Ordering::SeqCst).to_le_bytes()).collect();
        let nz = KL_UC.iter().filter(|w| w.load(Ordering::SeqCst) != 0).count();
        bad += r.scan("the SIGSEGV siginfo / ucontext", &copy);
        println!("ktest: info: signal frame: {nz} non-zero words, {bad} kernel pointers in total");
        // an error path: syscalls that fail with EFAULT / EINVAL return plain errno values
        let e = unsafe { sys(SYS_WRITE, 1, KL_FIXED_BASE, 8, 0, 0, 0) };
        if e != EFAULT {
            bad += 1;
        }
        if bad != 0 { 1 } else if nz < 8 { 3 } else { 0 }
    });
    checkv("kptr: no kernel address in any /proc /sys /dev file, stat, dirent, siginfo or ucontext seen by uid 1000", st, 0);
    // The same for root: only /proc/hardening (and kmsg) may hold addresses; everything else must be clean of the slid base.
    let (mut files, mut bad) = (0usize, 0usize);
    for d in ["/proc/self", "/proc/1", "/proc/sys", "/proc/net"] {
        kl_walk(d, 2, &r, &mut files, &mut bad);
    }
    println!("ktest: info: kptr scan of root-visible per-process and net nodes: {files} files, {bad} hits");
    check("kptr: not even root sees kernel pointers in /proc/<pid>/*, /proc/sys, /proc/net", bad == 0 && files > 10);

    // Kernel stacks come and go with tasks: frames and slots must be given back.
    let live = |h: &str| -> u64 { k_hline(h, "kernel_stack_guard:").split_once("live stacks ").and_then(|x| x.1.split(|c: char| !c.is_ascii_digit()).next().map(|n| n.parse().unwrap_or(9999))).unwrap_or(9999) };
    let burst = || -> (u64, i32) {
        let mut bad = 0;
        for _ in 0..300 {
            if k_fork(|| 0) != 0 {
                bad += 1;
            }
        }
        let ts: Vec<_> = (0..64).map(|_| std::thread::spawn(|| 1u32)).collect();
        let sum: u32 = ts.into_iter().map(|t| t.join().unwrap_or(0)).sum();
        if sum != 64 {
            bad += 1;
        }
        // Many tasks alive at once: each has its own stack slot.
        let kids: Vec<i64> = (0..40)
            .map(|_| unsafe { sys(SYS_CLONE, SIGCHLD, 0, 0, 0, 0, 0) })
            .map(|p| {
                if p == 0 {
                    std::thread::sleep(std::time::Duration::from_millis(300));
                    std::process::exit(0);
                }
                p
            })
            .collect();
        let during = live(&k_hardening());
        for p in kids {
            let mut st = 0i32;
            unsafe { sys(SYS_WAIT4, p as u64, &mut st as *mut _ as u64, 0, 0, 0, 0) };
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
        (during, bad)
    };
    // The first burst grows the stack region's page tables and the heap once; the second must be neutral.
    let (_, bad0) = burst();
    let (l0, f0) = (live(&k_hardening()), k_meminfo("MemFree:"));
    let (during, bad1) = burst();
    let (l1, f1) = (live(&k_hardening()), k_meminfo("MemFree:"));
    checkv("kstack: 2 x (300 fork+exit+wait, 64 threads, 40 simultaneous children) all worked", (bad0, bad1), (0, 0));
    println!("ktest: info: live kernel stacks {l0} -> {during} (40 children) -> {l1}; MemFree {f0} -> {f1} kB");
    check("kstack: 40 children really had 40 more stacks", during >= l0 + 40);
    check("kstack: every stack slot is given back (live count returns to the start)", l1 <= l0 + 1);
    check("kstack: no frame leaked by the second burst (+-128 kB)", f0.abs_diff(f1) <= 128);
}

/// Group m37 overflow modes: the kernel stack of this very task overflows through the test hook (`arm64.test_kstack`); the machine must stop with a
/// clear panic and power off (the host checks the console).  Before that, the hook must be unreachable for everyone but root.
fn kl_overflow() {
    let hook = "/proc/kstack_test";
    check("kstack test hook: exists only because arm64.test_kstack was given", std::path::Path::new(hook).exists());
    let st = k_fork(|| {
        unsafe { sys(K_SYS_SETUID, 1000, 0, 0, 0, 0, 0) };
        let w = std::fs::OpenOptions::new().write(true).open(hook);
        if w.is_ok() { 1 } else { 0 }
    });
    checkv("kstack test hook: not writable by uid 1000", st, 0);
    // In a thread, not the main thread: every task has its own guarded stack.
    println!("ktest: m37: overflowing this task's kernel stack now (panic expected)");
    let mode = std::env::args().nth(2).unwrap_or_else(|| "recurse".to_string());
    let t = std::thread::spawn(move || {
        let r = std::fs::write("/proc/kstack_test", mode.as_bytes());
        println!("ktest: m37: the write returned {r:?}: no overflow detected: FAIL");
    });
    let _ = t.join();
    println!("ktest: m37: survived the overflow: FAIL");
}
