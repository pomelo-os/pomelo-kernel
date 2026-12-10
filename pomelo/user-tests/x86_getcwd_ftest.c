// Freestanding test + benchmark for the lock-free getcwd (fast.rs 79): ERANGE/EFAULT, chdir flip race seen from another thread, chroot view, 4-thread throughput.  gcc -O1 -static -nostdlib -ffreestanding -fno-stack-protector -fno-pic -no-pie; run as init=/gctest (see docs/lock-scaling/X86-BKL.md section 6c).
typedef unsigned long u64; typedef long i64;
static i64 sc(i64 n, i64 a, i64 b, i64 c, i64 d) {
    register i64 r10 __asm__("r10") = d; i64 ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10) : "rcx", "r11", "memory");
    return ret;
}
static void out(const char *s) { u64 n = 0; while (s[n]) n++; sc(1, 1, (i64)s, n, 0); }
static volatile int fails, stop, done;
static void fail(const char *w) { out("GCTEST FAIL: "); out(w); out("\n"); __sync_fetch_and_add(&fails, 1); }
static int eq(const char *a, const char *b) { while (*a && *a == *b) a++, b++; return *a == *b; }
static i64 gc(char *b, u64 n) { return sc(79, (i64)b, n, 0, 0); }
static char stack[16384] __attribute__((aligned(16)));
#define NB 4
static volatile int bdone;
static i64 now(void) { i64 ts[2]; sc(228, 1, (i64)ts, 0, 0); return ts[0] * 1000000000 + ts[1]; }
void bench(void) {
    char b[64];
    for (int i = 0; i < 200000; i++) gc(b, sizeof b);
    __sync_fetch_and_add(&bdone, 1);
    for (;;) sc(60, 0, 0, 0, 0);
}
static char bstack[NB][16384] __attribute__((aligned(16)));
static void num(i64 v) { char t[24]; int n = 0; if (!v) t[n++] = '0'; while (v) { t[n++] = '0' + v % 10; v /= 10; } char o[24]; for (int i = 0; i < n; i++) o[i] = t[n - 1 - i]; o[n] = 0; out(o); }
void flipper(void) {
    while (!stop) { sc(80, (i64)"/gca", 0, 0, 0); sc(80, (i64)"/gca/b", 0, 0, 0); }
    __sync_fetch_and_add(&done, 1);
    for (;;) sc(60, 0, 0, 0, 0);
}
void _start_c(void) {
    char b[64];
    i64 n = gc(b, sizeof b);
    if (n != 2 || !eq(b, "/")) fail("root cwd");
    if (gc(b, 1) != -34) fail("ERANGE");
    if (gc(b, 2) != 2) fail("exact size");
    if (gc((char *)8, 64) != -14) fail("EFAULT");
    sc(83, (i64)"/gca", 0755, 0, 0); sc(83, (i64)"/gca/b", 0755, 0, 0);
    if (sc(80, (i64)"/gca/b", 0, 0, 0) != 0) fail("chdir");
    n = gc(b, sizeof b);
    if (n != 7 || !eq(b, "/gca/b")) fail("cwd /gca/b");
    // thread flips cwd between /gca and /gca/b; main must see exactly one of them
    char *top = stack + sizeof stack;
    i64 ret;
    register i64 r10 __asm__("r10") = 0, r8 __asm__("r8") = 0;
    __asm__ volatile("syscall\n test %%rax,%%rax\n jnz 1f\n and $-16,%%rsp\n call flipper\n hlt\n 1:"
        : "=a"(ret) : "a"(56), "D"(0x50f00), "S"(top), "d"(0), "r"(r10), "r"(r8) : "rcx", "r11", "memory");
    if (ret < 0) fail("clone");
    for (int i = 0; i < 300000; i++) {
        n = gc(b, sizeof b);
        if (!((n == 5 && eq(b, "/gca")) || (n == 7 && eq(b, "/gca/b")))) { fail("flip value"); break; }
    }
    stop = 1; while (!done) sc(24, 0, 0, 0, 0);
    // chroot into /gca (we are uid 0): cwd /gca/b is seen as /b
    if (sc(80, (i64)"/gca/b", 0, 0, 0) != 0) fail("chdir2");
    if (sc(161, (i64)"/gca", 0, 0, 0) != 0) fail("chroot");
    n = gc(b, sizeof b);
    if (n != 3 || !eq(b, "/b")) fail("cwd under chroot");
    sc(80, (i64)"/", 0, 0, 0);
    n = gc(b, sizeof b);
    if (n != 2 || !eq(b, "/")) fail("root under chroot");
    {
        i64 t0 = now(); i64 ret2;
        for (int k = 0; k < NB; k++) {
            register i64 r10 __asm__("r10") = 0, r8 __asm__("r8") = 0;
            __asm__ volatile("syscall\n test %%rax,%%rax\n jnz 1f\n and $-16,%%rsp\n call bench\n hlt\n 1:"
                : "=a"(ret2) : "a"(56), "D"(0x50f00), "S"(bstack[k] + 16384), "d"(0), "r"(r10), "r"(r8) : "rcx", "r11", "memory");
        }
        while (bdone < NB) sc(24, 0, 0, 0, 0);
        i64 dt = now() - t0;
        out("GCBENCH ops/s "); num((i64)NB * 200000 * 1000000000 / dt); out("\n");
    }
    out(fails ? "GCTEST FAILED\n" : "GCTEST OK\n");
    sc(231, fails != 0, 0, 0, 0);
}
__asm__(".global _start\n_start:\n and $-16,%rsp\n call _start_c\n");
