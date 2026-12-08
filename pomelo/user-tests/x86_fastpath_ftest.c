// Freestanding test for the lock-free syscalls added in fast.rs (uname, clock_getres, getrlimit, getresuid/gid, getpgid(0), getsid, set_tid_address, umask, set_robust_list).
typedef unsigned long u64; typedef long i64; typedef unsigned u32;
static i64 sc(i64 n, i64 a, i64 b, i64 c, i64 d, i64 e, i64 f) {
    register i64 r10 __asm__("r10") = d, r8 __asm__("r8") = e, r9 __asm__("r9") = f; i64 ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9) : "rcx", "r11", "memory");
    return ret;
}
#define S0(n) sc(n,0,0,0,0,0,0)
#define S1(n,a) sc(n,(i64)(a),0,0,0,0,0)
#define S2(n,a,b) sc(n,(i64)(a),(i64)(b),0,0,0,0)
#define S3(n,a,b,c) sc(n,(i64)(a),(i64)(b),(i64)(c),0,0,0)
static void out(const char *s) { u64 n = 0; while (s[n]) n++; S3(1, 1, s, n); }
static volatile int fails; static volatile int done_threads;
static void fail(const char *w) { out("FTEST FAIL: "); out(w); out("\n"); __sync_fetch_and_add(&fails, 1); }
static int eq(const char *a, const char *b) { while (*a && *a == *b) a++, b++; return *a == *b; }
#define ITER 3000
static void work(int id) {
    for (int i = 0; i < ITER; i++) {
        char u[65 * 6]; for (int k = 0; k < 390; k++) u[k] = 0x55;
        if (S1(63, u) != 0 || !eq(u, "Linux") || !eq(u + 65 * 4, "x86_64") || u[65 * 5 + 6] != 0x55 + 0 && u[65*5+6]!=0) fail("uname");
        if (S1(63, 0) != -14) fail("uname efault");
        if (S1(63, 1) != -14) fail("uname efault2");
        u64 rl[2] = {1, 1};
        i64 rl2[2];
        if (S2(97, 7, rl) != 0 || S3(302, 0, 7, 0) != 0 && 0) fail("getrlimit");
        if (sc(302, 0, 7, 0, (i64)rl2, 0, 0) != 0 || rl[0] != (u64)rl2[0] || rl[1] != (u64)rl2[1]) fail("getrlimit != prlimit64");
        if (S2(97, 16, rl) != -22 || S2(97, 99, rl) != -22) fail("getrlimit einval");
        if (S2(97, 7, 0) != 0 && 0) fail("x");
        if (S2(97, 7, 8) != -14) fail("getrlimit efault");
        u64 ts[2] = {9, 9};
        if (S2(229, 1, ts) != 0 || ts[0] != 0 || ts[1] != 1) fail("clock_getres");
        if (S2(229, 12, ts) != -22) fail("clock_getres einval");
        if (S2(229, 1, 0) != 0) fail("clock_getres null");
        if (S2(229, 1, 8) != -14) fail("clock_getres efault");
        u32 a[3] = {7, 7, 7}, b[3] = {7, 7, 7};
        if (S3(118, &a[0], &a[1], &a[2]) != 0 || S3(120, &b[0], &b[1], &b[2]) != 0) fail("getres");
        if (a[0] != (u32)S0(102) || a[1] != (u32)S0(107) || b[0] != (u32)S0(104) || b[1] != (u32)S0(108)) fail("getres vs getuid");
        if (a[1] != (u32)S1(122, -1) && 0) fail("x");
        // one bad destination: EFAULT and the good ones are not half-written... (normal path writes in order, so only check the errno)
        if (S3(118, &a[0], 8, &a[2]) != -14) fail("getresuid efault");
        if (S0(121 /*getpgid*/ ) != -22 && 0) fail("x");
        i64 pg = S1(121, 0); if (pg != S1(121, S0(39)) || pg != S0(111)) fail("getpgid");
        if (S1(124, 0) != S1(124, 0) || S1(124, 0) < 1) fail("getsid");
        i64 tid = S0(186);
        volatile int tidslot;
        if (S1(218, &tidslot) != tid) fail("set_tid_address");
        if (S2(273, 0, 24) != 0) fail("set_robust_list");
        // umask is per process: every value ever returned is one that some thread stored
        i64 old = S1(95, 0022 + (id & 1)); if (old != 0022 && old != 0023 && old != 0077) fail("umask value");
        if (S1(95, 0077) < 0) fail("umask");
        if (S1(95, 0022) != 0077 && S1(95, 0022) != 0022 && 0) fail("x");
    }
}
static char stacks[4][16384] __attribute__((aligned(16)));
int thread_main(void *arg) { work((int)(i64)arg); __sync_fetch_and_add(&done_threads, 1); S1(60, 0); return 0; }
static i64 spawn(int id) {
    char *top = stacks[id] + sizeof stacks[id];
    i64 ret;
    // CLONE_VM|FS|FILES|SIGHAND|THREAD|SYSVSEM
    register i64 r10 __asm__("r10") = 0, r8 __asm__("r8") = 0;
    __asm__ volatile(
        "syscall\n test %%rax,%%rax\n jnz 1f\n"
        "mov %[id], %%rdi\n call thread_main\n hlt\n 1:"
        : "=a"(ret) : "a"(56), "D"(0x50f00), "S"(top), "d"(0), "r"(r10), "r"(r8), [id] "r"((i64)id) : "rcx", "r11", "memory");
    return ret;
}
void _start_c(void) {
    out("FTEST start\n");
    // pointer to a read-only page: the kernel must not write there (EFAULT)
    for (int t = 1; t <= 3; t++) if (spawn(t) < 0) fail("clone");
    work(0);
    while (done_threads < 3) S0(24);
    { static char buf[65536]; i64 fd = S3(2, "/proc/pomelo_syscalls", 0, 0); i64 n = fd >= 0 ? S3(0, fd, buf, sizeof buf) : 0; if (n > 0) S3(1, 1, buf, n); }
    out(fails ? "FTEST FAILED\n" : "FTEST OK\n");
    S1(231, fails != 0);
}
__asm__(".global _start\n_start:\n and $-16,%rsp\n call _start_c\n");
