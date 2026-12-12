// Process context-switch cost: two processes bounce one byte over two pipes (every round is two switches between different address spaces).
// Used to measure the IBPB barrier at process switch (boot with spec=off to compare).  gcc -O1 -static -nostdlib -ffreestanding -fno-stack-protector -fno-pic -no-pie; run as init=/ctxsw.
typedef unsigned long u64; typedef long i64;
static i64 sc(i64 n, i64 a, i64 b, i64 c) { i64 r; __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a), "S"(b), "d"(c) : "rcx", "r11", "memory"); return r; }
static void out(const char *s) { u64 n = 0; while (s[n]) n++; sc(1, 1, (i64)s, n); }
static void num(u64 v) { char t[24], o[24]; int n = 0, k = 0; if (!v) t[n++] = '0'; while (v) { t[n++] = '0' + v % 10; v /= 10; } while (n) o[k++] = t[--n]; o[k] = 0; out(o); }
static u64 now_ns(void) { u64 ts[2]; sc(228, 1, (i64)ts, 0); return ts[0] * 1000000000UL + ts[1]; }
void _start(void) {
    int a[2], b[2]; char c = 'x';
    sc(22, (i64)a, 0, 0); sc(22, (i64)b, 0, 0);
    enum { N = 100000 };
    for (int rep = 0; rep < 6; rep++) {  // reps 0-2: same user; reps 3-5: the child runs as uid 1000 (every switch crosses a trust domain)
        i64 pid = sc(57, 0, 0, 0);
        if (pid == 0) { if (rep >= 3) sc(117, 1000, 1000, 1000); for (int i = 0; i < N; i++) { sc(0, a[0], (i64)&c, 1); sc(1, b[1], (i64)&c, 1); } sc(60, 0, 0, 0); }
        u64 t0 = now_ns();
        for (int i = 0; i < N; i++) { sc(1, a[1], (i64)&c, 1); sc(0, b[0], (i64)&c, 1); }
        u64 t1 = now_ns();
        sc(61, -1, 0, 0);
        out(rep < 3 ? "CTXSW same-user round-trips/s " : "CTXSW cross-user round-trips/s "); num((u64)N * 1000000000UL / (t1 - t0)); out("  ns per round-trip "); num((t1 - t0) / N); out("\n");
    }
    out("CTXSW DONE\n");
    sc(231, 0, 0, 0);
}
