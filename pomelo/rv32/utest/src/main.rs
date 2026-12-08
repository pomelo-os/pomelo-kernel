// SPDX-License-Identifier: GPL-2.0-only
//! U-mode test programs of the Pomelo rv32 kernel.  One binary; the kernel starts it with a0 = program number, a1 = argument.
//! Program 0 is `init`, the test driver: it spawns the others, collects their exit status and prints `TEST name: PASS|FAIL`.
#![no_std]
#![no_main]
#![allow(clippy::missing_safety_doc)]

use core::arch::asm;

#[path = "../../src/abi.rs"]
#[allow(dead_code)]
mod abi;
use abi::*;

core::arch::global_asm!(".section .text.entry,\"ax\"", ".globl _start", "_start:", "j {m}", m = sym entry_c);

#[inline(always)]
fn sys(n: usize, a0: usize, a1: usize, a2: usize) -> isize {
    let r: usize;
    // SAFETY: ecall into the kernel; arguments are plain integers.
    unsafe { asm!("ecall", in("a7") n, inlateout("a0") a0 => r, in("a1") a1, in("a2") a2, options(nostack)) };
    r as isize
}
fn sys3(n: usize, a0: usize, a1: usize, a2: usize) -> isize {
    sys(n, a0, a1, a2)
}
/// Linux-style error test: pointers returned by the kernel can have the top bit set, only -4095..-1 are errors.
fn err(r: isize) -> bool {
    (-4095..0).contains(&r)
}
fn exit(c: i32) -> ! {
    sys(SYS_EXIT, c as usize, 0, 0);
    loop {}
}
fn write(fd: usize, b: &[u8]) -> isize {
    sys(SYS_WRITE, fd, b.as_ptr() as usize, b.len())
}
fn puts(s: &str) {
    write(1, s.as_bytes());
}
fn put_num(mut v: u32, neg: bool) {
    let mut b = [0u8; 12];
    let mut i = b.len();
    loop {
        i -= 1;
        b[i] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    if neg {
        i -= 1;
        b[i] = b'-';
    }
    write(1, &b[i..]);
}
fn pi(v: isize) {
    put_num(v.unsigned_abs() as u32, v < 0);
}
fn pu(v: u32) {
    put_num(v, false);
}
fn line(parts: &[&dyn Fn()]) {
    // Compose a line from several writes: only used by init, which is the only task running at those moments.
    for p in parts {
        p();
    }
}
fn s(x: &'static str) -> impl Fn() {
    move || puts(x)
}
fn n(x: isize) -> impl Fn() {
    move || pi(x)
}
fn getpid() -> usize {
    sys(SYS_GETPID, 0, 0, 0) as usize
}
fn info(w: usize) -> usize {
    sys(SYS_INFO, w, 0, 0) as usize
}
fn now() -> usize {
    sys(SYS_TIME, 0, 0, 0) as usize
}
fn open(p: &str, flags: usize) -> isize {
    sys(SYS_OPEN, p.as_ptr() as usize, p.len(), flags)
}
fn spawn(prog: usize, arg: usize, arena: usize) -> isize {
    sys(SYS_SPAWN, prog, arg, arena)
}
fn wait(pid: isize) -> isize {
    let mut st: i32 = 0;
    let r = sys(SYS_WAIT, pid as usize, &mut st as *mut i32 as usize, 0);
    if r < 0 { r } else { st as isize }
}
fn run(prog: usize, arg: usize) -> isize {
    let p = spawn(prog, arg, 0);
    if p < 0 { p - 100000 } else { wait(p) }
}

struct Rng(u32);
impl Rng {
    fn next(&mut self) -> u32 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 17;
        self.0 ^= self.0 << 5;
        self.0
    }
}

const RAM_BASE: usize = 0x8005_8000; // storage: was 0x8002_8000 (KTEXT grew 192K) // kernel .data/.bss of the qemu-virt map (never granted to a task)
const E_FAULT: isize = 14;
const E_NOMEM: isize = 12;
const E_PERM: isize = 1;
const E_ACCES: isize = 13;
const E_AGAIN: isize = 11;
const E_NOSPC: isize = 28;
const E_NOSYS: isize = 38;
const E_CHILD: isize = 10;


#[unsafe(no_mangle)]
extern "C" fn entry_c(prog: usize, arg: usize) -> ! {
    match prog {
        0 => init(),
        1 => exit(0),
        2 | 3 => spin(if prog == 2 { b'A' } else { b'B' }),
        4 => {
            let v = unsafe { core::ptr::read_volatile(arg as *const u32) };
            exit(v as i32 & 0x7f) // reached only if the read was allowed
        }
        5 => {
            unsafe { core::ptr::write_volatile(arg as *mut u32, 0xdead) };
            exit(0)
        }
        6 => recurse(0),
        7 => wx(),
        8 => {
            // store into our own text: R-X, not writable
            unsafe { core::ptr::write_volatile(entry_c as usize as *mut u32, 0) };
            exit(0)
        }
        9 => fuzz(arg as u32),
        10 => heap_task(),
        11 => {
            sys(SYS_SLEEP, 100000, 0, 0); // holds its memory until killed
            exit(0)
        }
        12 => bomb(),
        13 => {
            sys(SYS_SLEEP, 60, 0, 0);
            exit(0)
        }
        14 => pipe_child(),
        15 => canary_task(),
        16 => cred_child(),
        17 => region_task(),
        18 | 19 => yielder(prog == 18),
        20 => {
            // privileged instruction in U-mode
            unsafe { asm!("csrr {0}, mstatus", out(reg) _) };
            exit(0)
        }
        21 => syscall_edge(),
        22 => {
            // read kernel text: allowed without Smepmp (documented), refused with it
            let v = unsafe { core::ptr::read_volatile(arg as *const u32) };
            exit(if v == 0 { 1 } else { 0 })
        }
        23 => {
            // write into a pipe nobody reads, then exit: EPIPE path
            exit(0)
        }
        24 => fp_task(arg as u32),
        25 => place_task(),
        26 => concur_task(),
        // ---- storage (BEGIN) ----
        27 => stor_child(), // storage: renumbered 24/25 -> 27/28 (24..26 belong to the P4 FPU/PSRAM/SMP programs)
        28 => stor_root(),
        // ---- storage (END) ----
        _ => exit(99),
    }
}

// ============ F extension / PSRAM / SMP test programs (24..26) ============
// The utest image is built for riscv32imc (it must run on every chip), so FP instructions only appear inside inline asm that
// switches the assembler on with `.option arch, +f`.  The FP registers hold the test state across compiler-generated code: this is
// sound because an imc compilation never touches f0..f31.  Programs 24 (FP) is skipped by the driver unless the kernel reports F.

/// f0..f30 = float(seed + n), f31 = 1.0, fcsr = (frm << 5) | flags.  Returns nothing.
#[inline(never)]
fn fp_init(seed: u32, fcsr: u32) {
    unsafe {
        asm!(
            ".option push", ".option arch, +f",
            "fscsr zero, {fc}",
            "li t0, 0x3f800000",
            "fmv.w.x f31, t0",
            ".irp n, 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30",
            "addi t0, {seed}, \\n",
            "fcvt.s.w f\\n, t0",
            ".endr",
            ".option pop",
            seed = in(reg) seed, fc = in(reg) fcsr, out("t0") _, options(nostack)
        );
    }
}
/// `iters` times: f0..f30 += 1.0 (f31), then snapshot f0 and f30 bits (read-only afterwards).
#[inline(never)]
fn fp_chunk(iters: u32) -> (u32, u32) {
    let (a, b): (u32, u32);
    unsafe {
        asm!(
            ".option push", ".option arch, +f",
            "1:",
            ".irp n, 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30",
            "fadd.s f\\n, f\\n, f31",
            ".endr",
            "addi {c}, {c}, -1",
            "bnez {c}, 1b",
            "fmv.x.w {a}, f0",
            "fmv.x.w {b}, f30",
            ".option pop",
            c = inout(reg) iters => _, a = out(reg) a, b = out(reg) b, options(nostack)
        );
    }
    (a, b)
}
/// Read-only look at f0 and f30 (does not dirty the FPU state).
#[inline(never)]
fn fp_peek() -> (u32, u32) {
    let (a, b): (u32, u32);
    unsafe {
        asm!(".option push", ".option arch, +f", "fmv.x.w {a}, f0", "fmv.x.w {b}, f30", ".option pop", a = out(reg) a, b = out(reg) b, options(nostack));
    }
    (a, b)
}
/// Final check: every fN == seed + n + total (exact integers in f32), fcsr unchanged, rounding mode honoured.  Returns an error bitmask.
#[inline(never)]
fn fp_final(seed_plus_total: u32, fcsr_expect: u32, frm_expect_cvt: u32) -> u32 {
    let mut errs: u32 = 0;
    unsafe {
        asm!(
            ".option push", ".option arch, +f",
            "frcsr t3",
            "beq t3, {fc}, 3f",
            "lui t2, 0x80000",
            "or {e}, {e}, t2",
            "3:",
            "fmv.x.w t3, f31",
            "li t2, 0x3f800000",
            "beq t3, t2, 4f",
            "lui t2, 0x40000",
            "or {e}, {e}, t2",
            "4:",
            ".irp n, 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30",
            "fcvt.w.s t0, f\\n, rtz",
            "addi t1, {sp}, \\n",
            "beq t0, t1, 2f",
            "li t2, 1",
            "slli t2, t2, \\n",
            "or {e}, {e}, t2",
            "2:",
            ".endr",
            // rounding: 1.5 with the dynamic mode (frm = seed % 5): RNE 2, RTZ 1, RDN 1, RUP 2, RMM 2
            "li t0, 0x3fc00000",
            "fmv.w.x f31, t0",
            "fcvt.w.s t0, f31",
            "beq t0, {rc}, 5f",
            "lui t2, 0x20000",
            "or {e}, {e}, t2",
            "5:",
            ".option pop",
            e = inout(reg) errs, sp = in(reg) seed_plus_total, fc = in(reg) fcsr_expect, rc = in(reg) frm_expect_cvt,
            out("t0") _, out("t1") _, out("t2") _, out("t3") _, options(nostack)
        );
    }
    errs
}
fn fp_task(idx: u32) -> ! {
    const CHUNK: u32 = 40_000;
    const CHUNKS: u32 = 20;
    let seed = idx * 7 + 3;
    let frm = idx % 5; // 0 RNE, 1 RTZ, 2 RDN, 3 RUP, 4 RMM
    let flags = (idx * 5 + 1) & 0x1f;
    let fcsr = (frm << 5) | flags;
    fp_init(seed, fcsr);
    let mut bad = 0u32;
    for _ in 0..CHUNKS {
        let snap = fp_chunk(CHUNK);
        sys(SYS_YIELD, 0, 0, 0); // another FP task runs and overwrites the FPU: our state was saved (dirty)
        if fp_peek() != snap {
            bad |= 1 << 29;
        }
        sys(SYS_YIELD, 0, 0, 0); // switched out with only a read since the restore: no save needed (clean)
    }
    let cvt = [2, 1, 1, 2, 2][frm as usize];
    let e = fp_final(seed + CHUNK * CHUNKS, fcsr, cvt);
    exit(((e | bad) & 0x7fff_ffff) as i32)
}

fn place_task() -> ! {
    // memory of the task block (stack + arena) must be fully usable wherever the kernel put it
    let p = sys(SYS_ALLOC, 3000, 0, 0) as usize;
    if err(p as isize) {
        exit(101);
    }
    let w = p as *mut u32;
    for i in 0..750usize {
        unsafe { core::ptr::write_volatile(w.add(i), (i as u32).wrapping_mul(0x9e37_79b9)) };
    }
    let mut stack = [0u32; 64];
    for (i, v) in stack.iter_mut().enumerate() {
        unsafe { core::ptr::write_volatile(v, i as u32 ^ 0xa5a5) };
    }
    for i in 0..750usize {
        if unsafe { core::ptr::read_volatile(w.add(i)) } != (i as u32).wrapping_mul(0x9e37_79b9) {
            exit(102);
        }
    }
    for (i, v) in stack.iter().enumerate() {
        if unsafe { core::ptr::read_volatile(v) } != i as u32 ^ 0xa5a5 {
            exit(103);
        }
    }
    exit(info(INFO_STACK_REGION) as i32) // 0 = SRAM, 1 = PSRAM
}

fn concur_task() -> ! {
    // two of these run at once: each asks the kernel how many harts are executing user tasks right now; 2 = true concurrency
    let t0 = now();
    let mut samples = 0u32;
    while now() - t0 < 1500 {
        samples += 1;
        if info(INFO_USER_HARTS) >= 2 {
            exit(0);
        }
    }
    exit(1 + (samples & 0xff) as i32)
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    exit(0xFE)
}

fn spin(c: u8) -> ! {
    let t0 = now();
    let mut last = t0;
    while now() - t0 < 100 {
        if now() - last >= 8 {
            last = now();
            write(1, &[c]);
        }
    }
    exit(0)
}

fn recurse(d: u32) -> ! {
    let mut a = [d; 24];
    unsafe { core::ptr::write_volatile(&mut a[(d % 24) as usize], d) };
    let r = recurse(d + 1);
    #[allow(unreachable_code)]
    {
        unsafe { core::ptr::read_volatile(&a[0]) };
        r
    }
}

fn wx() -> ! {
    // (1) ask for a writable+executable region: refused
    let r1 = sys(SYS_REGION, 64, PROT_R | PROT_W | PROT_X, 0);
    let r2 = sys(SYS_REGION, 64, PROT_R | PROT_X, 0);
    puts("wx: region(RWX)=");
    pi(r1);
    puts(" region(RX)=");
    pi(r2);
    puts("\n");
    if r1 != -E_PERM || r2 != -E_PERM {
        exit(3);
    }
    // (2) write code into the arena and jump to it: the arena is RW- in PMP, fetch must fault
    let p = sys(SYS_ALLOC, 64, 0, 0);
    if err(p) {
        exit(4);
    }
    unsafe {
        core::ptr::write_volatile(p as *mut u32, 0x0000_8067); // jalr x0, 0(ra) = ret
        let f: extern "C" fn() = core::mem::transmute(p as usize);
        f();
    }
    exit(5) // executing data was NOT refused
}

fn heap_task() -> ! {
    let mut ok = 0;
    let mut last = 0isize;
    loop {
        let r = sys(SYS_ALLOC, 512, 0, 0);
        if err(r) {
            last = r;
            break;
        }
        unsafe { core::ptr::write_volatile(r as *mut u32, 0x1234) };
        ok += 1;
    }
    let huge = sys(SYS_ALLOC, usize::MAX, 0, 0);
    let huge2 = sys(SYS_ALLOC, usize::MAX - 3, 0, 0);
    let alive = getpid() != 0;
    puts("heap: ");
    pu(ok);
    puts(" x 512B then errno ");
    pi(last);
    puts(", alloc(-1)=");
    pi(huge);
    puts(" alloc(-4)=");
    pi(huge2);
    puts("\n");
    exit(if last == -E_NOMEM && huge == -E_NOMEM && huge2 == -E_NOMEM && alive { 0 } else { 1 })
}

fn bomb() -> ! {
    if sys(SYS_SETUID, 1000, 0, 0) != 0 {
        exit(90);
    }
    let (mut ok, mut again, mut other) = (0u32, 0u32, 0u32);
    let mut pids = [0u32; 40];
    for _ in 0..40 {
        let p = spawn(13, 0, 0);
        if p > 0 {
            pids[ok as usize] = p as u32;
            ok += 1;
        } else if p == -E_AGAIN {
            again += 1;
        } else {
            other += 1;
        }
    }
    puts("bomb: spawned ");
    pu(ok);
    puts(", EAGAIN ");
    pu(again);
    puts(", other ");
    pu(other);
    puts(", uid tasks ");
    pu(info(INFO_UCOUNT) as u32);
    puts("\n");
    for i in 0..ok as usize {
        wait(pids[i] as isize);
    }
    exit(if ok >= 1 && ok <= 7 && again > 0 && other == 0 { 0 } else { 1 })
}

fn pipe_child() -> ! {
    let r = open("/pipe/t1", O_RDONLY);
    if r < 0 {
        exit(60);
    }
    let mut buf = [0u8; 40];
    let mut sum = 0u32;
    let mut total = 0u32;
    loop {
        let k = sys(SYS_READ, r as usize, buf.as_mut_ptr() as usize, buf.len());
        if k <= 0 {
            break;
        }
        for b in &buf[..k as usize] {
            sum = sum.wrapping_add(*b as u32);
        }
        total += k as u32;
    }
    // message queue: expect three messages "m0","m1","m2" on queue 1
    let mut m = [0u8; 32];
    for i in 0..3u8 {
        let k = sys(SYS_MQ_RECV, 1, m.as_mut_ptr() as usize, 32);
        if k != 2 || m[0] != b'm' || m[1] != b'0' + i {
            exit(61);
        }
    }
    exit(if total == 400 { (sum % 200) as i32 + 1 } else { 62 })
}

fn canary_task() -> ! {
    // overwrite the stack canary (lowest word of our stack) then make a syscall: the kernel must kill us
    let sp: usize;
    unsafe { asm!("mv {0}, sp", out(reg) sp) };
    let lo = info(10);
    let _ = sp;
    unsafe { core::ptr::write_volatile(lo as *mut u32, 0) };
    getpid();
    exit(0) // survived: bad
}

fn cred_child() -> ! {
    // uid 0 here (inherited from init, which is root); first prove root can read the audit log, then drop privileges
    let a0 = open("/dev/audit", O_RDONLY);
    let root_ok = a0 >= 0;
    sys(SYS_CLOSE, a0 as usize, 0, 0);
    if sys(SYS_SETUID, 1000, 0, 0) != 0 {
        exit(70);
    }
    let again = sys(SYS_SETUID, 0, 0, 0); // regain root: must fail
    let audit = open("/dev/audit", O_RDONLY);
    let secret = open("/secret", O_WRONLY);
    let rnd = open("/dev/random", O_RDONLY);
    let uid = sys(SYS_GETUID, 0, 0, 0);
    let kill_init = sys(SYS_KILL, 1, 0, 0);
    let unlink = sys(SYS_UNLINK, b"/secret".as_ptr() as usize, 7, 0);
    puts("cred: root-audit-open=");
    pi(a0);
    puts(" uid=");
    pi(uid);
    puts(" setuid(0)=");
    pi(again);
    puts(" open(/dev/audit)=");
    pi(audit);
    puts(" open(/secret,W)=");
    pi(secret);
    puts(" open(/dev/random)>=0:");
    pu((rnd >= 0) as u32);
    puts(" kill(init)=");
    pi(kill_init);
    puts(" unlink=");
    pi(unlink);
    puts("\n");
    let ok = root_ok && uid == 1000 && again == -E_PERM && audit == -E_ACCES && secret == -E_ACCES && rnd >= 0 && kill_init == -E_PERM && unlink == -E_PERM;
    exit(if ok { 0 } else { 1 })
}


// ---- storage (BEGIN): U-mode tests of /flash, /sd and /dev/blkN (see docs/RV32-STORAGE.md) ----
const E_NOENT: isize = 2;
fn unlink(p: &str) -> isize {
    sys(SYS_UNLINK, p.as_ptr() as usize, p.len(), 0)
}
fn rename4(a: &str, b: &str) -> isize {
    let r: isize;
    unsafe {
        asm!("ecall", in("a7") SYS_RENAME, inlateout("a0") a.as_ptr() as usize => r, in("a1") a.len(), in("a2") b.as_ptr() as usize, in("a3") b.len());
    }
    r
}
fn ctl(fd: isize, cmd: usize, arg: usize) -> isize {
    sys(SYS_STORCTL, fd as usize, cmd, arg)
}
fn rd(fd: isize, b: &mut [u8]) -> isize {
    sys(SYS_READ, fd as usize, b.as_mut_ptr() as usize, b.len())
}
fn wr(fd: isize, b: &[u8]) -> isize {
    sys(SYS_WRITE, fd as usize, b.as_ptr() as usize, b.len())
}
fn pattern(b: &mut [u8], seed: u8) {
    for (i, x) in b.iter_mut().enumerate() {
        *x = (i as u8).wrapping_mul(7).wrapping_add(seed);
    }
}

/// Root half of the storage tests: prints its own `TEST` lines, exits with the number of failures.
fn stor_root() -> ! {
    let mut c = Counts { pass: 0, fail: 0 };
    let devs = info(INFO_STOR_DEVS); // first use: board bring-up (runs on a temporary big stack, not part of the steady-state numbers)
    let mut a = [0u8; 600];
    let mut b = [0u8; 100];
    pattern(&mut a, 3);
    let same = |f: isize, total: usize| -> bool {
        // read `total` bytes from the current position in 100-byte pieces and compare with the pattern
        let mut b = [0u8; 100];
        let mut exp = [0u8; 600];
        pattern(&mut exp, 3);
        let mut off = 0;
        while off < total {
            let n = (total - off).min(100);
            if rd(f, &mut b[..n]) != n as isize || b[..n] != exp[off..off + n] {
                return false;
            }
            off += n;
        }
        true
    };
    let f = open("/flash/hello", O_CREAT | O_RDWR);
    let w = wr(f, &a);
    let sk = ctl(f, STOR_SEEK, 0);
    let ok1 = same(f, 600);
    let fs = ctl(f, STOR_FSYNC, 0);
    sys(SYS_CLOSE, f as usize, 0, 0);
    let f2 = open("/flash/hello", O_RDONLY);
    let ok2 = same(f2, 600);
    sys(SYS_CLOSE, f2 as usize, 0, 0);
    verdict(&mut c, "stor-flash-roundtrip", f >= 0 && w == 600 && sk == 0 && ok1 && fs == 0 && ok2, &|| {
        puts("(600 bytes written through the 512-byte buffer, read back via seek and after reopen)");
        if !(f >= 0 && w == 600 && sk == 0 && ok1 && fs == 0 && ok2) {
            puts(" dbg f="); pi(f); puts(" w="); pi(w); puts(" sk="); pi(sk); puts(" ok1="); pu(ok1 as u32); puts(" fs="); pi(fs); puts(" ok2="); pu(ok2 as u32);
        }
    });
    let rn = rename4("/flash/hello", "/flash/hello2");
    let gone = open("/flash/hello", O_RDONLY);
    let f3 = open("/flash/hello2", O_RDONLY);
    let ok3 = same(f3, 600);
    sys(SYS_CLOSE, f3 as usize, 0, 0);
    let ul = unlink("/flash/hello2");
    let gone2 = open("/flash/hello2", O_RDONLY);
    verdict(&mut c, "stor-flash-rename-unlink", rn == 0 && gone == -E_NOENT && ok3 && ul == 0 && gone2 == -E_NOENT, &|| {});
    let g = open("/sd/rootfile", O_CREAT | O_RDWR);
    let w = wr(g, &a);
    sys(SYS_CLOSE, g as usize, 0, 0);
    let g = open("/sd/rootfile", O_RDONLY);
    let ok = same(g, 600);
    sys(SYS_CLOSE, g as usize, 0, 0);
    verdict(&mut c, "stor-sd-roundtrip", w == 600 && ok, &|| {
        puts("(file on the mock SD card behind the NOR adapter)");
    });
    let mut pubf = [0x11u8; 16];
    pubf[15] = 0x22;
    let p = open("/flash/pub", O_CREAT | O_RDWR);
    wr(p, &pubf);
    sys(SYS_CLOSE, p as usize, 0, 0);
    let d = open("/dev/blk0", O_RDONLY);
    let ss = ctl(d, STOR_SECTOR_SIZE, 0);
    let ns = ctl(d, STOR_SECTORS, 0);
    let k = rd(d, &mut b[..4]);
    let wp = ctl(d, STOR_WP, 0);
    let wmax = ctl(d, STOR_WEAR_MAX, 0);
    sys(SYS_CLOSE, d as usize, 0, 0);
    let o = open("/dev/blk1", O_RDWR); // ota_0 is registered read-only
    let busy = open("/dev/blk0", O_RDWR); // mounted by /flash: not writable raw
    verdict(&mut c, "stor-raw-root", d >= 0 && ss == 4096 && ns == 64 && k == 4 && wp == 0 && wmax >= 0 && o == -30 && busy == -16, &|| {
        puts("(root reads /dev/blk0: 4096-byte sectors x 64, wear counters; ota slot read-only; mounted device not writable raw)");
        puts(" dbg d="); pi(d); puts(" ss="); pi(ss); puts(" ns="); pi(ns); puts(" k="); pi(k); puts(" wp="); pi(wp); puts(" wmax="); pi(wmax); puts(" o="); pi(o); puts(" busy="); pi(busy);
    });
    let st = run(27, 0);
    verdict(&mut c, "stor-nonroot-denied", st == 0, &|| {
        puts("(uid 1000: no create on /flash, no raw devices, no foreign unlink/rename/write, /sd quota 4 files)");
    });
    let f = open("/flash/pub", O_RDONLY);
    let mut r = [0u8; 16];
    let k = rd(f, &mut r);
    sys(SYS_CLOSE, f as usize, 0, 0);
    verdict(&mut c, "stor-survives-denials", k == 16 && r == pubf && info(INFO_STOR_FLASH_FILES) == 1 && info(INFO_STOR_SD_FILES) == 5, &|| {
        puts("(root's file intact after the denied attempts; flash files ");
        pu(info(INFO_STOR_FLASH_FILES) as u32);
        puts(", sd files ");
        pu(info(INFO_STOR_SD_FILES) as u32);
        puts(")");
    });
    // wear + GC on the real syscall path: 700 x 512 B rewrites (350 KiB through a 256 KiB device)
    let e0 = info(INFO_STOR_FLASH_ERASES);
    let h = open("/flash/hot", O_CREAT | O_RDWR);
    let mut bad = h < 0;
    for i in 0..700usize {
        a[0] = i as u8;
        a[511] = (i >> 8) as u8;
        bad |= ctl(h, STOR_SEEK, 0) != 0 || wr(h, &a[..512]) != 512 || ctl(h, STOR_FSYNC, 0) != 0;
    }
    ctl(h, STOR_SEEK, 0);
    let rb = rd(h, &mut b[..4]);
    sys(SYS_CLOSE, h as usize, 0, 0);
    let e1 = info(INFO_STOR_FLASH_ERASES);
    verdict(&mut c, "stor-flash-gc-wear", !bad && rb == 4 && b[0] == (699 & 255) as u8 && e1 > e0 + 2 && unlink("/flash/hot") == 0, &|| {
        puts("(700 x 512 B overwrites with fsync: sector erases ");
        pu(e0 as u32);
        puts(" -> ");
        pu(e1 as u32);
        puts(", GC ran inside the syscall)");
    });
    let sm = info(INFO_STOR_STACK_MAX);
    verdict(&mut c, "stor-kernel-stack", devs == 4 && sm > 0 && sm < 2600, &|| {
        puts("(deepest kernel stack use of any storage syscall: ");
        pu(sm as u32);
        puts(" of 3072 bytes; open/read/write/unlink/rename/ctl:");
        for k in 0..6 {
            puts(" ");
            pu(info(INFO_STOR_STACK_OP + k) as u32);
        }
        puts(")");
    });
    exit(c.fail as i32)
}

/// uid 1000: everything storage must refuse, and the few things it must allow.
fn stor_child() -> ! {
    if sys(SYS_SETUID, 1000, 0, 0) != 0 {
        exit(70);
    }
    let mut r = [0u8; 16];
    let mut bad = 0u32;
    let mut chk = |name: &str, ok: bool| {
        if !ok {
            bad += 1;
            puts("stor-child FAIL ");
            puts(name);
            puts("\n");
        }
    };
    chk("create-on-flash", open("/flash/mine", O_CREAT | O_RDWR) == -E_ACCES);
    chk("raw-read", open("/dev/blk0", O_RDONLY) == -E_ACCES);
    chk("raw-write", open("/dev/blk0", O_RDWR) == -E_ACCES);
    chk("raw-ota", open("/dev/blk1", O_RDONLY) == -E_ACCES);
    let f = open("/flash/pub", O_RDONLY);
    chk("read-public", f >= 0 && rd(f, &mut r) == 16 && r[0] == 0x11);
    sys(SYS_CLOSE, f as usize, 0, 0);
    chk("write-public", open("/flash/pub", O_WRONLY) == -E_ACCES);
    chk("unlink-foreign-flash", unlink("/flash/pub") == -E_PERM);
    chk("rename-foreign-flash", rename4("/flash/pub", "/flash/zzz") == -E_PERM);
    chk("unlink-foreign-sd", unlink("/sd/rootfile") == -E_PERM);
    chk("write-foreign-sd", open("/sd/rootfile", O_RDWR) == -E_ACCES);
    let names = ["/sd/u0", "/sd/u1", "/sd/u2", "/sd/u3"];
    for nm in names {
        let f = open(nm, O_CREAT | O_RDWR);
        chk("sd-create", f >= 0 && wr(f, b"mine") == 4);
        sys(SYS_CLOSE, f as usize, 0, 0);
    }
    chk("sd-quota", open("/sd/u4", O_CREAT | O_RDWR) == -E_NOSPC);
    chk("sd-own-unlink", unlink("/sd/u0") == 0 && open("/sd/u4", O_CREAT | O_RDWR) >= 0);
    chk("sd-own-rename", rename4("/sd/u1", "/sd/u1b") == 0);
    chk("missing", open("/flash/none", O_RDONLY) == -E_NOENT);
    exit(bad as i32)
}
// ---- storage (END) ----

fn region_task() -> ! {
    let mut n = 0;
    let mut last = 0;
    let mut first = 0usize;
    for i in 0..16 {
        let prot = if i % 2 == 0 { PROT_R } else { PROT_R | PROT_W };
        let r = sys(SYS_REGION, 32, prot, 0);
        if err(r) {
            last = r;
            break;
        }
        if n == 0 {
            first = r as usize;
        }
        n += 1;
    }
    let used = info(INFO_PMP_USED);
    let budget = info(INFO_PMP_BUDGET);
    // earlier regions still work after the failure
    let rd = unsafe { core::ptr::read_volatile(first as *const u32) };
    puts("region: ");
    pu(n);
    puts(" extra regions granted, then errno ");
    pi(last);
    puts("; PMP entries used ");
    pu(used as u32);
    puts("/");
    pu(budget as u32);
    puts("\n");
    exit(if last == -E_NOSPC && used <= budget && rd == 0 { 0 } else { 1 })
}

fn yielder(measure: bool) -> ! {
    if !measure {
        for _ in 0..1500 {
            sys(SYS_YIELD, 0, 0, 0);
        }
        exit(0);
    }
    sys(SYS_YIELD, 0, 0, 0);
    let (s0, i0) = (info(INFO_SWITCHES), info(INFO_INSTRET));
    for _ in 0..1000 {
        sys(SYS_YIELD, 0, 0, 0);
    }
    let (s1, i1) = (info(INFO_SWITCHES), info(INFO_INSTRET));
    let sw = (s1 - s0).max(1);
    puts("bench ctxswitch-user: ");
    pu(((i1 - i0) / sw) as u32);
    puts(" instructions/switch incl. ecall entry+exit and PMP reload (");
    pu(sw as u32);
    puts(" switches)\n");
    exit(0)
}

fn syscall_edge() -> ! {
    let a = sys(9999, 0, 0, 0);
    let b = sys(usize::MAX, 0, 0, 0);
    let c = sys(SYS_CLOSE, 99, 0, 0);
    let d = sys(SYS_WAIT, 12345, 0, 0);
    let e = sys(SYS_ALLOC, 0, 0, 0);
    let f = sys(SYS_REGION, 0, PROT_R, 0);
    let g = sys(SYS_SLEEP, 0, 0, 0);
    let h = sys(SYS_OPEN, b"x".as_ptr() as usize, 0, 0);
    let ok = a == -E_NOSYS && b == -E_NOSYS && c == -9 && d == -E_CHILD && e == -22 && f == -22 && g == 0 && h == -2;
    exit(if ok { 0 } else { 1 })
}

fn fuzz(seed: u32) -> ! {
    let mut r = Rng(seed | 1);
    let null = open("/dev/null", O_RDWR);
    let (mut calls, mut fault, mut okc, mut other, mut anomalies) = (0u32, 0u32, 0u32, 0u32, 0u32);
    let mut first_bad = 0u32;
    let arena = sys(SYS_ALLOC, 64, 0, 0) as usize;
    // deterministic edge: exactly the arena slice works, one byte more is EFAULT
    if sys(SYS_WRITE, null as usize, arena, 64) != 64 || sys(SYS_WRITE, null as usize, arena, 65) != -E_FAULT || sys(SYS_WRITE, null as usize, arena + 63, 2) != -E_FAULT {
        anomalies += 1;
    }
    let sp: usize;
    unsafe { asm!("mv {0}, sp", out(reg) sp) };
    for i in 0..600u32 {
        let ptr_class = r.next() % 8;
        let ptr = match ptr_class {
            0 => 0,
            1 => RAM_BASE + (r.next() as usize & 0xffff),
            2 => usize::MAX - (r.next() as usize & 0xff),
            3 => 0x8000_0000 + (r.next() as usize & 0x3ffff),
            4 => sp.wrapping_sub(r.next() as usize & 0x7ff),
            5 => arena.wrapping_add(r.next() as usize & 0x7f).wrapping_sub(32),
            6 => r.next() as usize,
            _ => (r.next() as usize) & !3,
        };
        let len = match r.next() % 7 {
            0 => 0,
            1 => 1,
            2 => r.next() as usize & 0x3f,
            3 => usize::MAX,
            4 => 0x8000_0000,
            5 => usize::MAX - (r.next() as usize & 7),
            _ => r.next() as usize,
        };
        let rc = match i % 9 {
            0 => sys3(SYS_WRITE, null as usize, ptr, len),
            1 => sys3(SYS_READ, null as usize, ptr, len),
            2 => sys3(SYS_OPEN, ptr, len, O_RDONLY),
            3 => sys3(SYS_GETRANDOM, ptr, len, 0),
            4 => sys3(SYS_PIPE, ptr, 0, 0),
            5 => sys3(SYS_WAIT, 777, ptr, 0),
            6 => sys3(SYS_MQ_SEND, 99, ptr, len), // queue 99 does not exist: the pointer is validated, nothing is queued (a valid send could block)
            7 => sys3(SYS_UNLINK, ptr, len, 0),
            _ => sys3(SYS_READ, 77, ptr, len),
        };
        calls += 1;
        if rc >= 0 {
            okc += 1;
        } else if rc >= -4095 {
            if rc == -E_FAULT {
                fault += 1;
            } else {
                other += 1;
            }
        } else {
            anomalies += 1;
        }
        // invariants for classes that can never be valid
        // top-of-address-space pointers can never be valid (nothing is mapped there, and ptr+len wraps for len >= 256)
        if ptr_class == 2 && len != 0 && i % 9 == 3 && rc != -E_FAULT {
            anomalies += 1;
            first_bad = i + 1;
        }
        if i % 9 == 0 && len == usize::MAX && rc != -E_FAULT {
            anomalies += 1;
            first_bad = i + 1;
        }
    }
    puts("fuzz: ");
    pu(calls);
    puts(" calls: ");
    pu(okc);
    puts(" ok, ");
    pu(fault);
    puts(" EFAULT, ");
    pu(other);
    puts(" other errno, anomalies ");
    pu(anomalies);
    if first_bad != 0 {
        puts(" (first at call ");
        pu(first_bad - 1);
        puts(")");
    }
    puts("\n");
    exit(if anomalies == 0 && getpid() != 0 { 0 } else { 1 })
}

// ============================ init: the driver ============================
struct Counts {
    pass: u32,
    fail: u32,
}
fn verdict(c: &mut Counts, name: &str, ok: bool, detail: &dyn Fn()) {
    puts("TEST ");
    puts(name);
    puts(": ");
    puts(if ok { "PASS" } else { "FAIL" });
    puts(" ");
    detail();
    puts("\n");
    if ok { c.pass += 1 } else { c.fail += 1 }
}
fn killed_by(st: isize) -> isize {
    // exit status of a task the kernel killed: -(KILLED_BASE + mcause)
    if st <= -(KILLED_BASE as isize) && st > -(KILLED_BASE as isize) - 64 { -(st + KILLED_BASE as isize) } else { -1 }
}

fn init() -> ! {
    let mut c = Counts { pass: 0, fail: 0 };
    puts("init: user mode up, pid ");
    pu(getpid() as u32);
    puts(", PMP budget ");
    pu(info(INFO_PMP_BUDGET) as u32);
    puts(", Smepmp ");
    pu(info(INFO_SMEPMP) as u32);
    puts("\n");
    while info(100) == 0 {
        sys(SYS_SLEEP, 10, 0, 0); // let the kernel self-test thread finish first: it prints too
    }
    let smepmp = info(INFO_SMEPMP) != 0;
    // ---- syscall sanity ----
    let st = run(21, 0);
    verdict(&mut c, "syscall-edge", st == 0, &|| {});
    // ---- timer preemption of two busy user tasks ----
    let pre0 = info(INFO_PREEMPTS);
    let (a, b) = (spawn(2, 0, 0), spawn(3, 0, 0));
    puts("preempt: ");
    let (sa, sb) = (wait(a), wait(b));
    puts("\n");
    let pre = info(INFO_PREEMPTS) - pre0;
    verdict(&mut c, "preempt-user", sa == 0 && sb == 0 && pre >= 6, &|| {
        puts("(");
        pu(pre as u32);
        puts(" preemptions while two tasks busy-looped without yielding)");
    });
    // ---- PMP faults ----
    let st = run(4, RAM_BASE);
    verdict(&mut c, "pmp-oob-read", killed_by(st) == 5, &|| {
        puts("(read of kernel RAM: killed, mcause ");
        pi(killed_by(st));
        puts(")");
    });
    let st = run(4, 0);
    verdict(&mut c, "pmp-null-read", killed_by(st) == 5, &|| {});
    let st = run(5, RAM_BASE);
    verdict(&mut c, "pmp-oob-write", killed_by(st) == 7, &|| {
        puts("(write to kernel RAM: killed, mcause ");
        pi(killed_by(st));
        puts(")");
    });
    let st = run(5, 0x1000_0000);
    verdict(&mut c, "pmp-mmio-write", killed_by(st) == 7, &|| {
        puts("(UART not reachable from U)");
    });
    let st = run(6, 0);
    verdict(&mut c, "stack-overflow-guard", killed_by(st) == 5 || killed_by(st) == 7, &|| {
        puts("(recursion ran into the guard: killed, mcause ");
        pi(killed_by(st));
        puts(")");
    });
    let st = run(15, 0);
    verdict(&mut c, "stack-canary", st == -(KILLED_BASE as isize) - 100, &|| {
        puts("(smashed canary: killed at next syscall)");
    });
    // ---- W^X ----
    let st = run(7, 0);
    verdict(&mut c, "wx-exec-data", killed_by(st) == 1, &|| {
        puts("(jump into RW arena: instruction access fault; status ");
        pi(st);
        puts(" mcause ");
        pi(killed_by(st));
        puts(")");
    });
    let st = run(8, 0);
    verdict(&mut c, "wx-write-text", killed_by(st) == 7, &|| {
        puts("(store into own text: mcause ");
        pi(killed_by(st));
        puts(")");
    });
    let st = run(20, 0);
    verdict(&mut c, "illegal-instruction", killed_by(st) == 2, &|| {});
    // kernel text readability from U: documented difference between plain PMP and Smepmp
    let st = run(22, 0x8000_0000);
    if smepmp {
        verdict(&mut c, "ktext-hidden-from-U", killed_by(st) == 5, &|| puts("(Smepmp: kernel text is M-only)"));
    } else {
        verdict(&mut c, "ktext-readable-from-U", st >= 0, &|| puts("(no Smepmp: locked R-X entry is visible to U; documented)"));
    }
    // ---- bad syscall pointers ----
    let st = run(9, 0x1234_5678);
    verdict(&mut c, "syscall-fuzz-600", st == 0, &|| {});
    let st = run(9, 0xdead_beef);
    verdict(&mut c, "syscall-fuzz-600-b", st == 0, &|| {});
    let abuf = sys(SYS_ALLOC, 3072, 0, 0) as usize;
    // ---- storage (BEGIN) ----
    let st = run(28, 0); // root half (own task: init's 2 KiB user stack is already tight); prints its own TEST lines, status = failures
    c.fail += if st > 0 && st < 100 { st as u32 } else { (st != 0) as u32 };
    c.pass += if st == 0 { 6 } else { 0 };
    // ---- storage (END) ----
    let au = open("/dev/audit", O_RDONLY);
    let k = sys(SYS_READ, au as usize, abuf, 3072);
    sys(SYS_CLOSE, au as usize, 0, 0);
    let txt = unsafe { core::slice::from_raw_parts(abuf as *const u8, if k > 0 { k as usize } else { 0 }) };
    let has = |pat: &[u8]| txt.windows(pat.len()).any(|w| w == pat);
    verdict(&mut c, "audit-ring", k > 0 && has(b"Fault") && has(b"BadPtr") && has(b"WxRefused") && has(b"StackSmash"), &|| {
        puts("(");
        pi(k);
        puts(" bytes, newest first: Fault/BadPtr/WxRefused/StackSmash records present)");
    });
    // ---- resource exhaustion ----
    let st = run(10, 0);
    verdict(&mut c, "heap-exhaustion-task", st == 0, &|| {});
    let st = run(17, 0);
    verdict(&mut c, "pmp-region-budget", st == 0, &|| {});
    // kernel heap exhaustion: root may ask for big arenas; sleepers hold the memory
    let free0 = info(INFO_HEAP_FREE);
    let mut pids = [0isize; 12];
    let mut n = 0;
    let mut err = 0;
    loop {
        let p = spawn(11, 0, 60 * 1024);
        if p < 0 || n == pids.len() {
            err = p;
            break;
        }
        pids[n] = p;
        n += 1;
    }
    let free_low = info(INFO_HEAP_FREE);
    for i in 0..n {
        sys(SYS_KILL, pids[i] as usize, 0, 0);
        wait(pids[i]);
    }
    let free1 = info(INFO_HEAP_FREE);
    verdict(&mut c, "heap-exhaustion-kernel", n >= 1 && (err == -E_NOMEM || err == -E_AGAIN) && free1 + 64 >= free0 && getpid() != 0, &|| {
        puts("(");
        pu(n as u32);
        puts(" tasks with 60 KiB arenas, then errno ");
        pi(err);
        puts("; heap free ");
        pu(free0 as u32);
        puts(" -> ");
        pu(free_low as u32);
        puts(" -> ");
        pu(free1 as u32);
        puts(")");
    });
    let st = run(12, 0);
    verdict(&mut c, "fork-bomb-limit", st == 0, &|| {});
    // ---- IPC ----
    let w = open("/pipe/t1", O_WRONLY);
    let p = spawn(14, 0, 0);
    let mut data = [0u8; 100];
    let mut sum = 0u32;
    for round in 0..4u8 {
        for (i, d) in data.iter_mut().enumerate() {
            *d = (i as u8).wrapping_mul(3).wrapping_add(round);
            sum = sum.wrapping_add(*d as u32);
        }
        sys(SYS_WRITE, w as usize, data.as_ptr() as usize, data.len());
    }
    for i in 0..3u8 {
        let m = [b'm', b'0' + i];
        sys(SYS_MQ_SEND, 1, m.as_ptr() as usize, 2);
    }
    sys(SYS_CLOSE, w as usize, 0, 0);
    let st = wait(p);
    verdict(&mut c, "ipc-pipe-mq", st == (sum % 200) as isize + 1, &|| {
        puts("(400 bytes through a 128-byte pipe + 3 messages, child status ");
        pi(st);
        puts(")");
    });
    let mut fds = [0u32; 2];
    sys(SYS_PIPE, fds.as_mut_ptr() as usize, 0, 0);
    let mut back = [0u8; 8];
    sys(SYS_WRITE, fds[1] as usize, b"anon".as_ptr() as usize, 4);
    let k = sys(SYS_READ, fds[0] as usize, back.as_mut_ptr() as usize, 8);
    verdict(&mut c, "pipe-anonymous", k == 4 && &back[..4] == b"anon", &|| {});
    // ---- file system / credentials ----
    let f = open("/secret", O_CREAT | O_RDWR);
    sys(SYS_WRITE, f as usize, b"pomelo".as_ptr() as usize, 6);
    sys(SYS_CLOSE, f as usize, 0, 0);
    let f = open("/secret", O_RDONLY);
    let mut rb = [0u8; 16];
    let k = sys(SYS_READ, f as usize, rb.as_mut_ptr() as usize, 16);
    sys(SYS_CLOSE, f as usize, 0, 0);
    verdict(&mut c, "ramfs-roundtrip", k == 6 && &rb[..6] == b"pomelo", &|| {});
    let st = run(16, 0);
    verdict(&mut c, "credentials", st == 0, &|| {});
    let au = open("/dev/audit", O_RDONLY);
    let k = sys(SYS_READ, au as usize, abuf, 3072);
    let txt = unsafe { core::slice::from_raw_parts(abuf as *const u8, if k > 0 { k as usize } else { 0 }) };
    let has = |pat: &[u8]| txt.windows(pat.len()).any(|w| w == pat);
    verdict(&mut c, "audit-ring-2", k > 0 && has(b"Limit") && has(b"Denied") && has(b"SetUid"), &|| {
        puts("(Limit/Denied/SetUid records from the bomb and credential tests)");
    });
    let mut r1 = [0u8; 16];
    let mut r2 = [0u8; 16];
    sys(SYS_GETRANDOM, r1.as_mut_ptr() as usize, 16, 0);
    sys(SYS_GETRANDOM, r2.as_mut_ptr() as usize, 16, 0);
    verdict(&mut c, "rng", r1 != r2 && r1 != [0; 16], &|| {});
    let t0 = now();
    sys(SYS_SLEEP, 50, 0, 0);
    let dt = now() - t0;
    verdict(&mut c, "sleep", (40..=80).contains(&dt), &|| {
        puts("(slept ");
        pu(dt as u32);
        puts(" ms for 50)");
    });
    // ---- F extension: several tasks doing float math concurrently, with yields in between (kernel built with F only) ----
    if info(INFO_FPU) != 0 {
        let (en0, sv0, cl0, al0, sw0) = (info(INFO_FP_ENABLES), info(INFO_FP_SAVES), info(INFO_FP_CLEAN), info(INFO_FP_ALLOCS), info(INFO_SWITCHES));
        let mut p = [0isize; 4];
        for (i, q) in p.iter_mut().enumerate() {
            *q = spawn(24, i, 0);
        }
        let mut st = [0isize; 4];
        for i in 0..4 {
            st[i] = wait(p[i]);
        }
        let ok = st.iter().all(|&x| x == 0);
        let (en, sv, cl, al, sw) = (info(INFO_FP_ENABLES) - en0, info(INFO_FP_SAVES) - sv0, info(INFO_FP_CLEAN) - cl0, info(INFO_FP_ALLOCS) - al0, info(INFO_SWITCHES) - sw0);
        verdict(&mut c, "fp-concurrent", ok, &|| {
            puts("(4 tasks x 20 chunks of 31 float adds, f0-f31/fcsr/rounding checked, exit statuses ");
            for x in st {
                pi(x);
                puts(" ");
            }
            puts(")");
        });
        verdict(&mut c, "fp-lazy-dirty-tracking", al == 4 && en >= 80 && sv >= 70 && cl >= 70 && sv < sw, &|| {
            puts("(FP enables ");
            pu(en as u32);
            puts(", saved dirty ");
            pu(sv as u32);
            puts(", clean no-save ");
            pu(cl as u32);
            puts(", save areas ");
            pu(al as u32);
            puts(", context switches ");
            pu(sw as u32);
            puts(")");
        });
        // integer-only tasks never get a save area or an FP trap
        let (en1, al1) = (info(INFO_FP_ENABLES), info(INFO_FP_ALLOCS));
        let st = run(1, 0);
        let st2 = run(20, 0); // illegal instruction (csrr mstatus): must still kill the task, not be taken for an FP instruction
        verdict(&mut c, "fp-int-tasks-untouched", st == 0 && killed_by(st2) == 2 && info(INFO_FP_ENABLES) == en1 && info(INFO_FP_ALLOCS) == al1, &|| {
            puts("(no FP trap, no save area for tasks that never use F; real illegal instructions still kill)");
        });
    }
    // ---- where task memory lives (SRAM vs PSRAM policy) ----
    {
        let ps = info(INFO_PSRAM_KIB);
        let small = spawn(25, 0, 4096);
        let big = spawn(25, 0, 12 * 1024);
        let (s1, s2) = (wait(small), wait(big));
        let want_big = if ps > 0 { 1 } else { 0 };
        verdict(&mut c, "psram-task-placement", s1 == 0 && s2 == want_big, &|| {
            puts("(PSRAM ");
            pu(ps as u32);
            puts(" KiB: 4 KiB-arena task block in region ");
            pi(s1);
            puts(", 12 KiB-arena task block in region ");
            pi(s2);
            puts(", both tasks verified stack+arena memory)");
        });
    }
    // ---- SMP: two user tasks executing at the same instant, on a kernel with two harts ----
    if info(INFO_HARTS) > 1 {
        let (a, b) = (spawn(26, 0, 0), spawn(26, 0, 0));
        let (sa, sb) = (wait(a), wait(b));
        verdict(&mut c, "smp-user-concurrent", sa == 0 && sb == 0, &|| {
            puts("(two U-mode tasks each saw 2 harts running user tasks at once; statuses ");
            pi(sa);
            puts(" ");
            pi(sb);
            puts(")");
        });
    }
    // ---- context switch cost between two user tasks ----
    let (x, y) = (spawn(18, 0, 0), spawn(19, 0, 0));
    wait(x);
    wait(y);
    // ---- done ----
    line(&[&s("RESULT: "), &|| pu(c.pass), &s(" passed, "), &|| pu(c.fail), &s(" failed\n")]);
    let _ = n;
    exit(c.fail as i32)
}
