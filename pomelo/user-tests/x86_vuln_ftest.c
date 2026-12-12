// Prints /sys/devices/system/cpu/vulnerabilities/* as root and as uid 1000 (readable by everyone, like Linux).
// gcc -O1 -static -nostdlib -ffreestanding -fno-stack-protector -fno-pic -no-pie; run as init=/vulncat.
typedef unsigned long u64; typedef long i64;
static i64 sc(i64 n, i64 a, i64 b, i64 c) { i64 r; __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a), "S"(b), "d"(c) : "rcx", "r11", "memory"); return r; }
static void out(const char *s) { u64 n = 0; while (s[n]) n++; sc(1, 1, (i64)s, n); }
static const char *names[] = {"../../../../kernel/osrelease", "../online", "meltdown", "spectre_v1", "spectre_v2", "spec_store_bypass", "mds", "tsx_async_abort", "l1tf", "srbds", "retbleed", 0};
static void dump(const char *who) {
    for (int i = 0; names[i]; i++) {
        char path[96] = "/sys/devices/system/cpu/vulnerabilities/", buf[256]; int k = 40; for (int j = 0; names[i][j]; j++) path[k++] = names[i][j]; path[k] = 0;
        i64 fd = sc(2, (i64)path, 0, 0); out(who); out(" "); out(names[i]); out(": ");
        if (fd < 0) { out("OPEN FAILED\n"); continue; }
        i64 n = sc(0, fd, (i64)buf, 255); if (n < 0) { out("read error "); buf[0] = 0; n = 0; } buf[n] = 0; out(buf); if (n == 0 || buf[n - 1] != '\n') out("\n"); sc(3, fd, 0, 0);
    }
}
void _start(void) { dump("root"); sc(117, 1000, 1000, 1000); dump("user"); out("VULN DONE\n"); sc(231, 0, 0, 0); }
