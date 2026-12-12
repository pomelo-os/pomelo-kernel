// Correctness test for the lock-free open/openat of a regular file for reading (fast.rs 2, 257).  One line per case; run it with the
// default kernel and with `nofast`: the outputs must be equal.  Also checks the path the kernel records (readlink of /proc/self/fd/N),
// descriptor numbering, O_CLOEXEC, EMFILE, and an open/read/close churn by 4 threads against a rename race.
// gcc -O1 -static -nostdlib -ffreestanding -fno-stack-protector -fno-pic -no-pie; run as init=/openftest.
typedef unsigned long u64; typedef long i64;
static i64 sc6(i64 n, i64 a, i64 b, i64 c, i64 d, i64 e, i64 f) {
    register i64 r10 __asm__("r10") = d; register i64 r8 __asm__("r8") = e; register i64 r9 __asm__("r9") = f; i64 ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9) : "rcx", "r11", "memory");
    return ret;
}
static i64 sc(i64 n, i64 a, i64 b, i64 c, i64 d) { return sc6(n, a, b, c, d, 0, 0); }
static void out(const char *s) { u64 n = 0; while (s[n]) n++; sc(1, 1, (i64)s, n, 0); }
static void num(i64 v) { char t[24], o[24]; int n = 0, k = 0; if (v < 0) { out("-"); v = -v; } if (!v) t[n++] = '0'; while (v) { t[n++] = '0' + v % 10; v /= 10; } while (n) o[k++] = t[--n]; o[k] = 0; out(o); }
static int fails;
static void fail(const char *w) { out("OPENFTEST FAIL: "); out(w); out("\n"); fails++; }
static void mkfile(const char *p, const char *data, int n, int mode) { i64 fd = sc(85, (i64)p, mode, 0, 0); if (fd >= 0) { sc(1, fd, (i64)data, n, 0); sc(3, fd, 0, 0, 0); } }
static void fdpath(i64 fd) {
    char link[40] = "/proc/self/fd/", b[300]; int k = 14; i64 v = fd; char t[20]; int n = 0; if (!v) t[n++] = '0'; while (v) { t[n++] = '0' + v % 10; v /= 10; } while (n) link[k++] = t[--n]; link[k] = 0;
    i64 r = sc(89, (i64)link, (i64)b, sizeof b - 1, 0); out(" path "); if (r > 0) { b[r] = 0; out(b); } else num(r);
}
static void op(const char *name, i64 dirfd, const char *p, i64 flags, int show_content) {
    i64 fd = dirfd == -1000 ? sc(2, (i64)p, flags, 0, 0) : sc(257, dirfd, (i64)p, flags, 0);
    out(name); out(": "); num(fd);
    if (fd >= 0) {
        char b[32]; i64 n = sc(0, fd, (i64)b, 16, 0); out(" read "); num(n);
        if (show_content && n > 0) { b[n] = 0; out(" '"); out(b); out("'"); }
        out(" fdflags "); num(sc(72, fd, 1, 0, 0)); fdpath(fd); sc(3, fd, 0, 0, 0);
    }
    out("\n");
}

static void showfile(const char *p) { char b[64]; i64 fd = sc(2, (i64)p, 0, 0, 0); if (fd < 0) { out(" reopen "); num(fd); return; } i64 n = sc(0, fd, (i64)b, 63, 0); out(" now "); num(n); if (n > 0) { b[n] = 0; out(" '"); out(b); out("'"); } sc(3, fd, 0, 0, 0); }
static void wr(const char *name, i64 dirfd, const char *p, i64 flags, const char *data) {
    i64 fd = dirfd == -1000 ? sc(2, (i64)p, flags, 0644, 0) : sc(257, dirfd, (i64)p, flags, 0644);
    out(name); out(": "); num(fd);
    if (fd >= 0) { u64 n = 0; while (data[n]) n++; out(" write "); num(sc(1, fd, (i64)data, n, 0)); char b[8]; out(" read "); num(sc(0, fd, (i64)b, 8, 0)); out(" fdflags "); num(sc(72, fd, 1, 0, 0)); out(" getfl "); num(sc(72, fd, 3, 0, 0) & 0x403); fdpath(fd); sc(3, fd, 0, 0, 0); }
    showfile(p); out("\n");
}
static volatile int stop, done, bad;
static char stack[4][16384] __attribute__((aligned(16)));
void flipper(void) { while (!stop) { sc(82, (i64)"/r/a", (i64)"/r/b", 0, 0); sc(82, (i64)"/r/b", (i64)"/r/a", 0, 0); } __sync_fetch_and_add(&done, 1); for (;;) sc(60, 0, 0, 0, 0); }
void churn(void) {
    char b[16];
    for (int i = 0; i < 100000; i++) { i64 fd = sc(2, (i64)"/t/chf", 0, 0, 0); if (fd < 0) { bad++; continue; } i64 n = sc(0, fd, (i64)b, 16, 0); if (n != 5 || b[0] != 'h') bad++; sc(3, fd, 0, 0, 0); }
    __sync_fetch_and_add(&done, 1); for (;;) sc(60, 0, 0, 0, 0);
}
static void spawn(char *top, void (*fn)(void)) {
    i64 ret; register i64 r10 __asm__("r10") = 0, r8 __asm__("r8") = 0; register void (*f)(void) __asm__("rbx") = fn;
    __asm__ volatile("syscall\n test %%rax,%%rax\n jnz 1f\n and $-16,%%rsp\n call *%%rbx\n hlt\n 1:" : "=a"(ret) : "a"(56), "D"(0x50f00), "S"(top), "d"(0), "r"(r10), "r"(r8), "r"(f) : "rcx", "r11", "memory");
}
void _start_c(void) {
    sc(83, (i64)"/t", 0755, 0, 0); sc(83, (i64)"/t/d", 0755, 0, 0);
    mkfile("/t/f", "hello", 5, 0644); mkfile("/t/d/g", "0123456789", 10, 0600); mkfile("/t/z", "secret", 6, 0000); mkfile("/t/empty", "", 0, 0644);
    sc(88, (i64)"/t/f", (i64)"/t/lnk", 0, 0); sc(88, (i64)"/t/d", (i64)"/t/dl", 0, 0); sc(88, (i64)"/t/nowhere", (i64)"/t/dang", 0, 0);
    sc(83, (i64)"/t/nx", 0000, 0, 0); mkfile("/t/nx/s", "x", 1, 0644); sc(83, (i64)"/r", 0755, 0, 0); mkfile("/r/a", "abcde", 5, 0644);
    op("file", -1000, "/t/f", 0, 1); op("file openat", -100, "/t/f", 0, 1); op("cloexec", -100, "/t/f", 0x80000, 1); op("nested", -1000, "/t/d/g", 0, 1);
    op("empty file", -1000, "/t/empty", 0, 1); op("symlink", -1000, "/t/lnk", 0, 1); op("symlink dir", -1000, "/t/dl/g", 0, 1); op("dangling", -1000, "/t/dang", 0, 0);
    op("dir", -1000, "/t/d", 0, 0); op("dir slash", -1000, "/t/d/", 0, 0); op("file slash", -1000, "/t/f/", 0, 0); op("dot", -1000, "/t/./d/../f", 0, 1);
    op("double slash", -1000, "//t//f", 0, 1); op("missing", -1000, "/t/nope", 0, 0); op("file as dir", -1000, "/t/f/x", 0, 0); op("devnull", -1000, "/dev/null", 0, 0);
    op("proc", -1000, "/proc/self/stat", 0, 0); op("wronly", -1000, "/t/f", 1, 0); op("rdwr", -1000, "/t/f", 2, 0); op("trunc ro", -1000, "/t/f", 0x200, 1);
    op("directory flag", -1000, "/t/f", 0x10000, 0); op("nofollow", -1000, "/t/lnk", 0x20000, 0); op("nonblock", -1000, "/t/f", 0x800, 1); op("unreadable", -1000, "/t/z", 0, 0);
    op("empty path", -1000, "", 0, 0); op("null path", -1000, (const char *)0, 0, 0); op("bad path", -1000, (const char *)8, 0, 0);
    sc(80, (i64)"/t/d", 0, 0, 0); op("rel file", -1000, "g", 0, 1); op("rel dotdot", -1000, "../f", 0, 1); op("rel dir", -1000, ".", 0, 0);
    { i64 d = sc(2, (i64)"/t", 0x10000, 0, 0); op("dirfd rel", d, "f", 0, 1); op("dirfd abs", d, "/t/f", 0, 1); sc(3, d, 0, 0, 0); }
    // descriptor numbers: lowest free first
    { i64 a = sc(2, (i64)"/t/f", 0, 0, 0), b = sc(2, (i64)"/t/f", 0, 0, 0); sc(3, a, 0, 0, 0); i64 c = sc(2, (i64)"/t/f", 0, 0, 0); out("fd numbers: "); num(a); out(" "); num(b); out(" "); num(c); out("\n"); sc(3, b, 0, 0, 0); sc(3, c, 0, 0, 0); }
    // EMFILE
    { u64 lim[2] = {40, 40}; sc(160, 7, (i64)lim, 0, 0); i64 n = 0, last = 0; for (int i = 0; i < 100; i++) { last = sc(2, (i64)"/t/f", 0, 0, 0); if (last < 0) break; n++; } out("EMFILE after "); num(n); out(" last "); num(last); out("\n"); for (i64 k = 3; k < 40; k++) sc(3, k, 0, 0, 0); u64 lim2[2] = {1024, 1024}; sc(160, 7, (i64)lim2, 0, 0); }
    // writable opens of existing files
    mkfile("/t/w", "AAAAA", 5, 0644); mkfile("/t/w2", "BBBBB", 5, 0644); mkfile("/t/w3", "CCCCC", 5, 0600);
    wr("wronly", -1000, "/t/w", 1, "xy"); wr("rdwr", -1000, "/t/w", 2, "z"); wr("append", -1000, "/t/w", 1 | 02000, "++"); wr("rdwr append", -1000, "/t/w", 2 | 02000 | 02000000, "!");
    wr("trunc", -1000, "/t/w", 1 | 01000, "n"); wr("trunc rdonly", -1000, "/t/w2", 01000, "q"); wr("creat existing", -1000, "/t/w2", 1 | 0100, "c"); wr("creat trunc existing", -1000, "/t/w2", 1 | 0100 | 01000, "d");
    wr("creat excl existing", -1000, "/t/w2", 1 | 0100 | 0200, "e"); wr("creat new", -1000, "/t/new1", 1 | 0100, "fresh"); wr("creat new excl", -1000, "/t/new2", 1 | 0100 | 0200, "fresh2"); wr("creat new again", -1000, "/t/new1", 1 | 0100 | 01000, "r");
    wr("wr dir", -1000, "/t/d", 1, "x"); wr("wr dir creat", -1000, "/t/d", 1 | 0100, "x"); wr("wr symlink", -1000, "/t/lnk", 1, "S"); wr("wr dangling creat", -1000, "/t/dang", 1 | 0100, "D");
    wr("wr devnull", -1000, "/dev/null", 1, "x"); wr("wr badmode", -1000, "/t/w", 3, "x"); wr("wr nonblock", -1000, "/t/w", 1 | 04000, "nb"); wr("wr sync", -1000, "/t/w", 1 | 04010000, "sy"); wr("wr direct", -1000, "/t/w", 1 | 040000, "di");
    wr("wr relative", -1000, "w3", 1, "R");
    sc(80, (i64)"/t", 0, 0, 0); wr("wr relative2", -1000, "w3", 2, "Q"); wr("wr openat", -100, "w3", 1, "T"); { i64 dd = sc(2, (i64)"/t", 0x10000, 0, 0); wr("wr dirfd", dd, "w3", 1, "U"); sc(3, dd, 0, 0, 0); }
    // set-uid file: opening it for writing clears the bits
    mkfile("/t/suid", "S", 1, 04755); sc(90, (i64)"/t/suid", 04755, 0, 0); { struct { u64 a[3]; unsigned m; } s; sc(4, (i64)"/t/suid", (i64)&s, 0, 0); out("suid before mode "); num(s.m); }
    wr("wr suid", -1000, "/t/suid", 1, "W"); { struct { u64 a[3]; unsigned m; } s; sc(4, (i64)"/t/suid", (i64)&s, 0, 0); out("suid after mode "); num(s.m); out("\n"); }
    // two descriptors, shared file contents, truncate while another is open
    { i64 a = sc(2, (i64)"/t/w", 2, 0, 0), b = sc(2, (i64)"/t/w", 1 | 01000, 0, 0); sc(1, b, (i64)"shared", 6, 0); char buf[16]; i64 n = sc(0, a, (i64)buf, 16, 0); out("two fds read "); num(n); sc(3, a, 0, 0, 0); sc(3, b, 0, 0, 0); out("\n"); }
    sc(80, (i64)"/", 0, 0, 0);
    // non-root
    sc(80, (i64)"/", 0, 0, 0); sc(90, (i64)"/t/d", 0700, 0, 0);
    if (sc(117, 1000, 1000, 0, 0) == 0) { op("user ok", -1000, "/t/f", 0, 1); op("user denied dir", -1000, "/t/d/g", 0, 0); op("user nx", -1000, "/t/nx/s", 0, 0); op("user z", -1000, "/t/z", 0, 0); wr("user wr ok", -1000, "/t/w2", 1, "u"); wr("user wr denied", -1000, "/t/w3", 1, "u"); wr("user wr creat denied", -1000, "/t/w3", 1 | 0100, "u"); wr("user rdwr 0644 other", -1000, "/t/f", 2, "u"); sc(117, 0, 0, 0, 0); }
    // rename race plus churn
    spawn(stack[0] + 16384, flipper);
    { char b[8]; int ok = 0, nof = 0, oth = 0; for (int i = 0; i < 100000; i++) { i64 fd = sc(2, (i64)"/r/a", 0, 0, 0); if (fd >= 0) { i64 n = sc(0, fd, (i64)b, 8, 0); if (n == 5 && b[0] == 'a') ok++; else oth++; sc(3, fd, 0, 0, 0); } else if (fd == -2) nof++; else oth++; }
      stop = 1; while (!done) sc(24, 0, 0, 0, 0); if (oth) fail("rename race"); if (!ok) fail("rename race: never opened"); out("race other: "); num(oth); out("\n"); (void)nof; }
    mkfile("/t/chf", "hello", 5, 0644);
    done = 0; for (int k = 1; k < 4; k++) spawn(stack[k] + 16384, churn);
    churn_main: { char b[16]; for (int i = 0; i < 100000; i++) { i64 fd = sc(2, (i64)"/t/chf", 0, 0, 0); if (fd < 0) { bad++; continue; } i64 n = sc(0, fd, (i64)b, 16, 0); if (n != 5 || b[0] != 'h') bad++; sc(3, fd, 0, 0, 0); } }
    while (done < 3) sc(24, 0, 0, 0, 0);
    if (bad) fail("churn"); out("churn bad: "); num(bad); out("\n");
    out(fails ? "OPENFTEST FAILED\n" : "OPENFTEST OK\n");
    sc(231, fails != 0, 0, 0, 0);
}
__asm__(".global _start\n_start:\n and $-16,%rsp\n call _start_c\n");
