/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* Processor identification, topology and NUMA as user space reads them: /proc/cpuinfo, /sys/devices/system/cpu,
 * /sys/devices/system/node, the NUMA system calls.
 *
 * Default mode (make test): self-consistency whatever the machine looks like, and read-path fuzzing
 * (partial reads, short reads, lseek past the end, pread at odd offsets).
 * cpuinfo=facts: print "FACT path=value" lines for tools/cpuinfo-test.py, which compares them with the -smp /
 * -numa options QEMU was given. */
#define _GNU_SOURCE
#include "test.h"
#include <dirent.h>
#include <fcntl.h>
#include <sched.h>
#include <sys/stat.h>
#include <sys/syscall.h>

#ifndef SYS_get_mempolicy
#define SYS_mbind 237
#define SYS_set_mempolicy 238
#define SYS_get_mempolicy 239
#endif

static int slurp(const char *path, char *buf, size_t n)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    ssize_t r = read(fd, buf, n - 1);
    close(fd);
    if (r < 0) return -1;
    buf[r] = 0;
    while (r > 0 && buf[r - 1] == '\n') buf[--r] = 0;
    return (int)r;
}

/* Parse "0-3,8" into a bit mask (CPUs/nodes < 64). */
static unsigned long long parse_list(const char *s)
{
    unsigned long long m = 0;
    while (*s) {
        char *e;
        long a = strtol(s, &e, 10), b = a;
        if (e == s) break;
        if (*e == '-') b = strtol(e + 1, &e, 10);
        for (long i = a; i <= b && i < 64; i++) m |= 1ULL << i;
        s = *e == ',' ? e + 1 : e;
    }
    return m;
}

static int field(const char *blk, const char *key, char *out, size_t n)
{
    size_t kl = strlen(key);
    for (const char *l = blk; l && *l; l = strchr(l, '\n') ? strchr(l, '\n') + 1 : NULL) {
        if (!strncmp(l, key, kl) && (l[kl] == '\t' || l[kl] == ' ' || l[kl] == ':')) {
            const char *c = strchr(l, ':');
            if (!c) continue;
            c++;
            while (*c == ' ' || *c == '\t') c++;
            size_t i = 0;
            while (c[i] && c[i] != '\n' && i + 1 < n) { out[i] = c[i]; i++; }
            out[i] = 0;
            return 1;
        }
    }
    return 0;
}

static char *slurp_all(const char *path)
{
    static char big[1 << 17];
    int n = slurp(path, big, sizeof big);
    return n < 0 ? NULL : big;
}

static int mode_facts(void)
{
    static const char *files[] = {"/proc/cpuinfo", "/proc/cpuinfo_raw", "/proc/hypervisor", NULL};
    static char buf[1 << 16];
    for (int i = 0; files[i]; i++) {
        if (slurp(files[i], buf, sizeof buf) < 0) continue;
        for (char *p = buf; *p; p++) if (*p == '\n') *p = '|';
        printf("FACT %s=%s\n", files[i], buf);
    }
    const char *dirs[] = {"/sys/devices/system/cpu", "/sys/devices/system/node", NULL};
    for (int i = 0; dirs[i]; i++) {
        char stack[16][160];
        int sp = 0;
        snprintf(stack[sp++], 160, "%s", dirs[i]);
        while (sp) {
            char dir[160];
            snprintf(dir, sizeof dir, "%s", stack[--sp]);
            DIR *d = opendir(dir);
            if (!d) continue;
            struct dirent *e;
            while ((e = readdir(d))) {
                if (e->d_name[0] == '.') continue;
                if (!strcmp(e->d_name, "cpuidle")) continue; /* idle-state counters change between two reads */
                char path[320];
                snprintf(path, sizeof path, "%s/%s", dir, e->d_name);
                struct stat st;
                if (lstat(path, &st)) continue;
                if (S_ISLNK(st.st_mode)) {
                    char t[200];
                    ssize_t r = readlink(path, t, sizeof t - 1);
                    if (r > 0) { t[r] = 0; printf("FACT %s->%s\n", path, t); }
                } else if (S_ISDIR(st.st_mode)) {
                    if (sp < 16) snprintf(stack[sp++], 160, "%s", path);
                } else if (slurp(path, buf, sizeof buf) >= 0) {
                    printf("FACT %s=%s\n", path, buf);
                }
            }
            closedir(d);
        }
    }
    printf("FACT done\n");
    return 0;
}

/* Every way of reading a file must give the same bytes as one big read. */
static void fuzz_file(const char *path)
{
    static char ref[1 << 16], tmp[1 << 16];
    int fd = open(path, O_RDONLY);
    if (fd < 0) return;
    ssize_t full = read(fd, ref, sizeof ref);
    close(fd);
    if (full < 0) { CHECK(0 && "read"); return; }
    static const size_t chunks[] = {1, 3, 7, 64, 100, 4096};
    for (unsigned c = 0; c < sizeof chunks / sizeof *chunks; c++) {
        fd = open(path, O_RDONLY);
        ssize_t got = 0, r;
        while (got < (ssize_t)sizeof tmp && (r = read(fd, tmp + got, chunks[c])) > 0) got += r;
        CHECK(got == full && !memcmp(tmp, ref, full));
        CHECK(read(fd, tmp, 16) == 0);
        close(fd);
    }
    fd = open(path, O_RDONLY);
    CHECK(lseek(fd, full + 100, SEEK_SET) == full + 100);
    CHECK(read(fd, tmp, 16) == 0);
    CHECK(lseek(fd, 1 << 30, SEEK_SET) >= 0);
    CHECK(read(fd, tmp, 16) == 0);
    CHECK(pread(fd, tmp, 16, full) == 0);
    CHECK(pread(fd, tmp, 16, 1LL << 40) == 0);
    CHECK(lseek(fd, -1, SEEK_SET) == -1 && errno == EINVAL);
    CHECK(lseek(fd, 0, SEEK_END) >= 0);
    CHECK(read(fd, tmp, 16) == 0);
    off_t end = lseek(fd, 0, SEEK_END);
    CHECK(end == -1 || end == full);
    for (ssize_t off = 0; off < full; off += full / 5 + 1) {
        ssize_t r2 = pread(fd, tmp, 50, off);
        ssize_t want = full - off < 50 ? full - off : 50;
        CHECK(r2 == want && !memcmp(tmp, ref + off, want));
        CHECK(lseek(fd, off, SEEK_SET) == off);
        r2 = read(fd, tmp, 3);
        want = full - off < 3 ? full - off : 3;
        CHECK(r2 == want && !memcmp(tmp, ref + off, want));
    }
    CHECK(read(fd, tmp, 0) == 0);
    close(fd);
}

static void fuzz_tree(const char *dir, int *count)
{
    DIR *d = opendir(dir);
    if (!d) return;
    struct dirent *e;
    while ((e = readdir(d))) {
        if (e->d_name[0] == '.') continue;
        if (!strcmp(e->d_name, "cpuidle")) continue; /* idle-state counters change between two reads */
        char path[320];
        snprintf(path, sizeof path, "%s/%s", dir, e->d_name);
        struct stat st;
        if (lstat(path, &st)) continue;
        if (S_ISDIR(st.st_mode)) fuzz_tree(path, count);
        else if (S_ISREG(st.st_mode)) { fuzz_file(path); (*count)++; }
    }
    closedir(d);
}

static int popcount64(unsigned long long m) { return __builtin_popcountll(m); }

int main(void)
{
    TEST_INIT("t_cpuinfo");
    char cmd[1024] = "";
    slurp("/proc/cmdline", cmd, sizeof cmd);
    if (strstr(cmd, "cpuinfo=facts")) return mode_facts();

    char *info = slurp_all("/proc/cpuinfo");
    REQUIRE(info != NULL);
    static char text[1 << 17];
    strcpy(text, info);
    /* split blocks on blank lines */
    char *blocks[64];
    int nblk = 0;
    for (char *p = text; *p && nblk < 64;) {
        blocks[nblk++] = p;
        char *e = strstr(p, "\n\n");
        if (!e) break;
        e[1] = 0;
        p = e + 2;
    }
    long online = sysconf(_SC_NPROCESSORS_ONLN);
    char buf[512], v[512];
    CHECK(online == nblk);
    CHECK(slurp("/sys/devices/system/cpu/online", buf, sizeof buf) > 0);
    unsigned long long on = parse_list(buf);
    CHECK(popcount64(on) == nblk);
    cpu_set_t cs;
    CHECK(sched_getaffinity(0, sizeof cs, &cs) == 0 && CPU_COUNT(&cs) == nblk);
    CHECK(slurp("/sys/devices/system/cpu/possible", buf, sizeof buf) > 0 && parse_list(buf) >= on);
    CHECK(slurp("/sys/devices/system/cpu/offline", buf, sizeof buf) >= 0);

    CHECK(access("/sys/devices/system/cpu/cpu0/cpufreq", F_OK) != 0);
    char *raw = slurp_all("/proc/cpuinfo_raw");
    CHECK(raw != NULL && strstr(raw, "processor\t: 0\n"));

    for (int i = 0; i < nblk; i++) {
        char *b = blocks[i];
        CHECK(field(b, "processor", v, sizeof v) && atoi(v) == i);
        CHECK(field(b, "vendor_id", v, sizeof v) && strcmp(v, "unknown") && v[0]);
        CHECK(field(b, "model name", v, sizeof v) && strcmp(v, "x86_64 processor") && v[0]);
        CHECK(field(b, "cpu family", v, sizeof v) && atoi(v) > 0);
        CHECK(field(b, "cpu MHz", v, sizeof v) && atof(v) > 100.0);
        CHECK(field(b, "bogomips", v, sizeof v) && atof(v) > 100.0);
        CHECK(field(b, "address sizes", v, sizeof v) && strstr(v, " bits physical, ") && strstr(v, " bits virtual"));
        CHECK(field(b, "clflush size", v, sizeof v) && atoi(v) >= 16);
        CHECK(field(b, "fpu", v, sizeof v) && !strcmp(v, "yes"));
        CHECK(field(b, "wp", v, sizeof v) && !strcmp(v, "yes"));
        char flags[4096];
        CHECK(field(b, "flags", flags, sizeof flags));
        memmove(flags + 1, flags, strlen(flags) + 1);
        flags[0] = ' ';
        strcat(flags, " ");
        CHECK(strstr(flags, " fpu ") && strstr(flags, " sse2 ") && strstr(flags, " lm ") && strstr(flags, " syscall "));
        /* Anything that needs XSAVE/AVX state may only be advertised together with xsave (the kernel enables it, xsave.rs). */
        CHECK(!(strstr(flags, " avx ") || strstr(flags, " fma ")) || strstr(flags, " xsave "));
        CHECK(!strstr(flags, "  ") && flags[1] != ' ');

        char path[200], sv[200];
        int pid, cid, sib, cores, apic;
        CHECK(field(b, "physical id", v, sizeof v)); pid = atoi(v);
        CHECK(field(b, "core id", v, sizeof v)); cid = atoi(v);
        CHECK(field(b, "siblings", v, sizeof v)); sib = atoi(v);
        CHECK(field(b, "cpu cores", v, sizeof v)); cores = atoi(v);
        CHECK(field(b, "apicid", v, sizeof v)); apic = atoi(v);
        (void)apic;
        snprintf(path, sizeof path, "/sys/devices/system/cpu/cpu%d/topology/physical_package_id", i);
        CHECK(slurp(path, sv, sizeof sv) > 0 && atoi(sv) == pid);
        snprintf(path, sizeof path, "/sys/devices/system/cpu/cpu%d/topology/core_id", i);
        CHECK(slurp(path, sv, sizeof sv) > 0 && atoi(sv) == cid);
        snprintf(path, sizeof path, "/sys/devices/system/cpu/cpu%d/topology/core_siblings_list", i);
        CHECK(slurp(path, sv, sizeof sv) > 0);
        unsigned long long pk = parse_list(sv);
        CHECK(popcount64(pk) == sib && (pk >> i & 1));
        snprintf(path, sizeof path, "/sys/devices/system/cpu/cpu%d/topology/thread_siblings_list", i);
        CHECK(slurp(path, sv, sizeof sv) > 0);
        unsigned long long th = parse_list(sv);
        CHECK((th >> i & 1) && (th & ~pk) == 0 && cores * popcount64(th) >= sib);
        unsigned long long sibs = th;
        for (int j = 0; j < 64; j++) {
            if (!(pk >> j & 1)) continue;
            snprintf(path, sizeof path, "/sys/devices/system/cpu/cpu%d/topology/core_siblings_list", j);
            CHECK(slurp(path, sv, sizeof sv) > 0 && parse_list(sv) == pk);
            snprintf(path, sizeof path, "/sys/devices/system/cpu/cpu%d/topology/physical_package_id", j);
            CHECK(slurp(path, sv, sizeof sv) > 0 && atoi(sv) == pid);
            snprintf(path, sizeof path, "/sys/devices/system/cpu/cpu%d/topology/thread_siblings_list", j);
            CHECK(slurp(path, sv, sizeof sv) > 0);
            if (sibs >> j & 1) {
                CHECK(parse_list(sv) == th);
                snprintf(path, sizeof path, "/sys/devices/system/cpu/cpu%d/topology/core_id", j);
                CHECK(slurp(path, sv, sizeof sv) > 0 && atoi(sv) == cid);
            }
        }
        /* caches */
        int nidx = 0;
        for (;; nidx++) {
            snprintf(path, sizeof path, "/sys/devices/system/cpu/cpu%d/cache/index%d/level", i, nidx);
            if (access(path, F_OK)) break;
            snprintf(path, sizeof path, "/sys/devices/system/cpu/cpu%d/cache/index%d/shared_cpu_list", i, nidx);
            CHECK(slurp(path, sv, sizeof sv) > 0 && (parse_list(sv) >> i & 1));
            snprintf(path, sizeof path, "/sys/devices/system/cpu/cpu%d/cache/index%d/size", i, nidx);
            CHECK(slurp(path, sv, sizeof sv) > 0 && atoi(sv) > 0 && sv[strlen(sv) - 1] == 'K');
            snprintf(path, sizeof path, "/sys/devices/system/cpu/cpu%d/cache/index%d/type", i, nidx);
            CHECK(slurp(path, sv, sizeof sv) > 0 && (!strcmp(sv, "Data") || !strcmp(sv, "Instruction") || !strcmp(sv, "Unified")));
        }
        CHECK(nidx >= 1);
        /* NUMA node link */
        int links = 0;
        for (int n = 0; n < 64; n++) {
            snprintf(path, sizeof path, "/sys/devices/system/cpu/cpu%d/node%d", i, n);
            if (!access(path, F_OK)) {
                links++;
                snprintf(path, sizeof path, "/sys/devices/system/node/node%d/cpulist", n);
                CHECK(slurp(path, sv, sizeof sv) >= 0 && (parse_list(sv) >> i & 1));
            }
        }
        CHECK(links == 1);
    }

    /* Nodes: lists cover the online CPUs exactly once; distance rows have one entry per node, local = 10. */
    CHECK(slurp("/sys/devices/system/node/online", buf, sizeof buf) > 0);
    unsigned long long nodes = parse_list(buf), seen = 0;
    CHECK(nodes & 1);
    for (int n = 0; n < 64; n++) {
        if (!(nodes >> n & 1)) continue;
        char path[200], sv[300];
        snprintf(path, sizeof path, "/sys/devices/system/node/node%d/cpulist", n);
        CHECK(slurp(path, sv, sizeof sv) >= 0);
        unsigned long long m = parse_list(sv);
        CHECK((seen & m) == 0);
        seen |= m;
        snprintf(path, sizeof path, "/sys/devices/system/node/node%d/distance", n);
        CHECK(slurp(path, sv, sizeof sv) > 0);
        int cnt = 0, diag = -1;
        for (char *p = sv; *p;) {
            char *e;
            long d = strtol(p, &e, 10);
            if (e == p) break;
            if (cnt == n) diag = (int)d;
            CHECK(d >= 10 && d <= 255);
            cnt++;
            p = e;
        }
        CHECK(cnt == popcount64(nodes) && diag == 10);
        snprintf(path, sizeof path, "/sys/devices/system/node/node%d/meminfo", n);
        CHECK(slurp(path, sv, sizeof sv) > 0 && strstr(sv, "MemTotal:"));
    }
    CHECK(seen == on);

    /* NUMA system calls: present, default policy only. */
    int mode = -1;
    CHECK(syscall(SYS_get_mempolicy, NULL, NULL, 0, 0, 0) == 0);
    CHECK(syscall(SYS_get_mempolicy, &mode, NULL, 0, 0, 0) == 0 && mode == 0);
    unsigned long mask[2] = {~0ul, ~0ul};
    CHECK(syscall(SYS_get_mempolicy, &mode, mask, 129, 0, 4) == 0 && mask[0] == (1ul << popcount64(nodes)) - 1 && mask[1] == 0);
    CHECK(syscall(SYS_set_mempolicy, 0, NULL, 0) == 0);
    CHECK(syscall(SYS_set_mempolicy, 99, NULL, 0) == -1 && errno == EINVAL);
    CHECK(syscall(SYS_get_mempolicy, &mode, NULL, 0, 0, 0x80) == -1 && errno == EINVAL);
    unsigned long bit1 = 2;
    if (popcount64(nodes) > 1) {
        CHECK(syscall(SYS_set_mempolicy, 2 /* MPOL_BIND */, &bit1, 64) == -1 && errno == EOPNOTSUPP);
    }
    unsigned long toomany = 1ul << 40;
    CHECK(syscall(SYS_set_mempolicy, 2, &toomany, 64) == -1 && errno == EINVAL);
    CHECK(syscall(SYS_mbind, 0x10000, 4096, 0, NULL, 0, 0) == 0);
    CHECK(syscall(SYS_mbind, 0x10001, 4096, 0, NULL, 0, 0) == -1 && errno == EINVAL);

    /* Read paths. */
    static const char *procs[] = {"/proc/cpuinfo", "/proc/cpuinfo_raw", "/proc/hypervisor", "/proc/self/status", NULL};
    for (int i = 0; procs[i]; i++) fuzz_file(procs[i]);
    int files = 0;
    fuzz_tree("/sys/devices/system/cpu", &files);
    fuzz_tree("/sys/devices/system/node", &files);
    CHECK(files > 10);
    printf("t_cpuinfo: %d CPUs, %d sysfs files fuzzed\n", nblk, files);
    TEST_DONE();
}
