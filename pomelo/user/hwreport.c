// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 Pomelo OS 團隊 <pake@fedora.tw> - https://www.pomelo-os.org
/*
 * hwreport: the hardware diagnostics report for a first boot on real hardware (docs/hwdiag.md).
 *
 * It only READS: kernel facts from /proc and /sys, the kernel log, and the first MiB of every disk
 * (to see whether the driver can read at all).  It never opens a file for writing; the only output is
 * the console.  Run as /init of the diagnostics image (`make hwdiag`, kernel parameter blk.ro=1 makes
 * every disk refuse writes as a second line of defence), it shows the report page by page, turns to
 * the next page by itself every PAGE_SECS seconds (a key press turns it earlier; a dead keyboard is
 * one of the things being tested), and starts over after the last page, so each page can be photographed.
 *
 *   hwreport            loop over the pages forever (as PID 1)
 *   hwreport --once     print every page once, without pauses, and exit (used by tools/hwdiag-test.py)
 *   hwreport --selftest-write   try to WRITE to every block device and report what happened.  For the
 *                       QEMU test of blk.ro ONLY: never run it on a machine with data on its disks.
 */
#define _GNU_SOURCE
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/klog.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define PAGE_SECS 30
#define MAXLINES 4000

static int cols = 100, rows = 40;
static char *lines[MAXLINES]; /* the whole report, one entry per output line; "\f" = page break */
static int nlines;

static void add(const char *fmt, ...)
{
    char buf[2048];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    /* wrap long lines to the console width so a photographed page has every character */
    for (char *p = buf; *p || p == buf;) {
        size_t n = strlen(p);
        size_t take = n > (size_t)cols - 1 ? (size_t)cols - 1 : n;
        if (nlines < MAXLINES) {
            lines[nlines] = strndup(p, take);
            nlines++;
        }
        p += take;
        if (take == 0 || !*p)
            break;
    }
}

static void pagebreak(void)
{
    if (nlines && strcmp(lines[nlines - 1], "\f") != 0 && nlines < MAXLINES)
        lines[nlines++] = strdup("\f");
}

static ssize_t slurp(const char *path, char *buf, size_t n)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0)
        return -1;
    size_t got = 0;
    for (;;) {
        ssize_t r = read(fd, buf + got, n - 1 - got);
        if (r <= 0)
            break;
        got += (size_t)r;
        if (got >= n - 1)
            break;
    }
    close(fd);
    buf[got] = 0;
    return (ssize_t)got;
}

/* Print up to `max` lines of a file, optionally only those containing `needle`. */
static int file_lines(const char *path, const char *needle, int max, const char *indent)
{
    static char buf[65536];
    if (slurp(path, buf, sizeof buf) < 0) {
        add("%s(cannot read %s: %s)", indent, path, strerror(errno));
        return 0;
    }
    int shown = 0;
    for (char *s = buf, *e; *s && shown < max; s = e ? e + 1 : s + strlen(s)) {
        e = strchr(s, '\n');
        if (e)
            *e = 0;
        if (!needle || strstr(s, needle)) {
            add("%s%s", indent, s);
            shown++;
        }
        if (!e)
            break;
    }
    return shown;
}

static char *first_value(const char *path, const char *key, char *out, size_t n)
{
    static char buf[65536];
    out[0] = 0;
    if (slurp(path, buf, sizeof buf) < 0)
        return out;
    char *p = strstr(buf, key);
    if (!p)
        return out;
    p = strchr(p, ':');
    if (!p)
        return out;
    p++;
    while (*p == ' ' || *p == '\t')
        p++;
    size_t k = strcspn(p, "\n");
    if (k >= n)
        k = n - 1;
    memcpy(out, p, k);
    out[k] = 0;
    return out;
}

static int cmp_str(const void *a, const void *b)
{
    return strcmp(*(char *const *)a, *(char *const *)b);
}

static int list_dir(const char *dir, char **names, int max)
{
    DIR *d = opendir(dir);
    int n = 0;
    if (!d)
        return -1;
    struct dirent *de;
    while ((de = readdir(d)) && n < max)
        if (de->d_name[0] != '.')
            names[n++] = strdup(de->d_name);
    closedir(d);
    qsort(names, (size_t)n, sizeof *names, cmp_str);
    return n;
}

static long long now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000LL + ts.tv_nsec / 1000000;
}

/* ------------------------------------------------------------------ sections */

static void log_filter(const char *title, const char *const *words, int max);

static void sec_summary(void)
{
    static char b[4096];
    add("POMELO HARDWARE REPORT   (read-only; nothing is written to any disk)");
    add("");
    if (slurp("/proc/version", b, sizeof b) > 0) {
        b[strcspn(b, "\n")] = 0;
        add("kernel : %s", b);
    }
    if (slurp("/proc/cmdline", b, sizeof b) > 0) {
        b[strcspn(b, "\n")] = 0;
        add("cmdline: %s", b);
        add("disk write guard (blk.ro): %s", strstr(b, "blk.ro=1") || strstr(b, "blk.ro ") ? "ON - every disk refuses writes" : "OFF");
    }
    if (slurp("/proc/uptime", b, sizeof b) > 0)
        add("uptime : %s", strtok(b, "\n"));
    char mt[128], mf[128];
    first_value("/proc/meminfo", "MemTotal", mt, sizeof mt);
    first_value("/proc/meminfo", "MemFree", mf, sizeof mf);
    add("memory : %s total, %s free", mt, mf);
    int cpus = 0;
    static char ci[131072];
    if (slurp("/proc/cpuinfo", ci, sizeof ci) > 0)
        for (char *p = ci; (p = strstr(p, "processor")); p += 9)
            cpus++;
    add("cpus   : %d logical", cpus);
    add("");
    add("firmware / boot (/proc/firmware):");
    file_lines("/proc/firmware", NULL, 16, "  ");
    add("");
    add("Pages: 1 summary  2 cpu+virtualization+iommu  3.. PCI  disks  network  power  log problems  log tail");
}

static void sec_cpu(void)
{
    char v[512];
    add("CPU");
    const char *keys[] = {"vendor_id", "model name", "cpu family", "model", "stepping", "microcode", "cpu cores", "siblings", NULL};
    for (int i = 0; keys[i]; i++) {
        first_value("/proc/cpuinfo", keys[i], v, sizeof v);
        if (v[0])
            add("  %-10s: %s", keys[i], v);
    }
    first_value("/proc/cpuinfo", "flags", v, sizeof v);
    add("  flags     : %s", v);
    add("  svm/vmx   : %s%s", strstr(v, " svm") ? "svm " : "", strstr(v, " vmx") ? "vmx" : (strstr(v, " svm") ? "" : "none"));
    add("");
    add("SMP (/proc/smp):");
    file_lines("/proc/smp", NULL, 12, "  ");
    add("");
    add("Virtualization (/proc/kvm):");
    file_lines("/proc/kvm", NULL, 16, "  ");
    add("");
    add("IOMMU (/proc/iommu):");
    file_lines("/proc/iommu", NULL, 16, "  ");
}

static void sec_pci(void)
{
    static char *names[512];
    int n = list_dir("/sys/bus/pci/devices", names, 512);
    add("PCI DEVICES (%d)    bus:dev.fn  vendor:device  class  driver", n);
    if (n < 0) {
        add("  (cannot read /sys/bus/pci/devices: %s)", strerror(errno));
        return;
    }
    for (int i = 0; i < n; i++) {
        char p[256], ven[32] = "?", dev[32] = "?", cls[32] = "?", drv[96] = "-";
        snprintf(p, sizeof p, "/sys/bus/pci/devices/%s/vendor", names[i]);
        if (slurp(p, ven, sizeof ven) > 0) ven[strcspn(ven, "\n")] = 0;
        snprintf(p, sizeof p, "/sys/bus/pci/devices/%s/device", names[i]);
        if (slurp(p, dev, sizeof dev) > 0) dev[strcspn(dev, "\n")] = 0;
        snprintf(p, sizeof p, "/sys/bus/pci/devices/%s/class", names[i]);
        if (slurp(p, cls, sizeof cls) > 0) cls[strcspn(cls, "\n")] = 0;
        snprintf(p, sizeof p, "/sys/bus/pci/devices/%s/driver", names[i]);
        ssize_t r = readlink(p, drv, sizeof drv - 1);
        if (r > 0) {
            drv[r] = 0;
            char *s = strrchr(drv, '/');
            if (s) memmove(drv, s + 1, strlen(s));
        } else
            strcpy(drv, "-");
        add("  %-12s %s:%s  %s  %s", names[i], ven[0] == '0' && ven[1] == 'x' ? ven + 2 : ven, dev[0] == '0' && dev[1] == 'x' ? dev + 2 : dev, cls, drv);
    }
}

static uint64_t fnv(const unsigned char *p, size_t n)
{
    uint64_t h = 1469598103934665603ULL;
    while (n--)
        h = (h ^ *p++) * 1099511628211ULL;
    return h;
}

static void sec_disks(void)
{
    static char b[16384];
    add("DISKS: partition table facts (/proc/partinfo) and a 1 MiB read test of every entry");
    file_lines("/proc/partinfo", NULL, 30, "  ");
    add("");
    add("read test (/dev/NAME, first 1 MiB, read only):");
    if (slurp("/proc/partitions", b, sizeof b) < 0) {
        add("  (cannot read /proc/partitions)");
        return;
    }
    static unsigned char buf[1 << 20];
    int tested = 0;
    for (char *s = b, *e; *s && tested < 14; s = e ? e + 1 : s + strlen(s)) {
        e = strchr(s, '\n');
        if (e)
            *e = 0;
        unsigned ma, mi;
        unsigned long long blocks;
        char name[64];
        if (sscanf(s, "%u %u %llu %63s", &ma, &mi, &blocks, name) == 4) {
            char path[96];
            snprintf(path, sizeof path, "/dev/%s", name);
            long long t0 = now_ms();
            int fd = open(path, O_RDONLY);
            if (fd < 0) {
                add("  %-14s %10llu KiB  open: %s", name, blocks, strerror(errno));
            } else {
                ssize_t r = pread(fd, buf, sizeof buf, 0);
                long long dt = now_ms() - t0;
                if (r < 0)
                    add("  %-14s %10llu KiB  READ FAILED: %s", name, blocks, strerror(errno));
                else
                    add("  %-14s %10llu KiB  read %zd B in %lld ms  fnv %016llx", name, blocks, r, dt, (unsigned long long)fnv(buf, (size_t)r));
                close(fd);
            }
            tested++;
        }
        if (!e)
            break;
    }
    add("");
    {
        static const char *w[] = {"nvme", "ahci", "sata", "part:", "blk", "virtio-blk", "sdhci", "usb-storage", "lvm", "raid", NULL};
        log_filter("kernel log lines about disks:", w, 24);
    }
}

static void sec_net(void)
{
    static char *names[64];
    int n = list_dir("/sys/class/net", names, 64);
    add("NETWORK INTERFACES (%d)", n < 0 ? 0 : n);
    for (int i = 0; i < n; i++) {
        char p[256], mac[64] = "?", st[32] = "?";
        snprintf(p, sizeof p, "/sys/class/net/%s/address", names[i]);
        if (slurp(p, mac, sizeof mac) > 0) mac[strcspn(mac, "\n")] = 0;
        snprintf(p, sizeof p, "/sys/class/net/%s/operstate", names[i]);
        if (slurp(p, st, sizeof st) > 0) st[strcspn(st, "\n")] = 0;
        add("  %-10s mac %s  state %s", names[i], mac, st);
    }
    if (n <= 0)
        add("  (none: the Ethernet and Wi-Fi chips of this machine have no driver here, or did not initialise)");
}

static void sec_power(void)
{
    static char *names[64];
    add("POWER AND THERMAL (read-only)");
    int n = list_dir("/sys/class/power_supply", names, 64);
    add("  power supplies: %d", n < 0 ? 0 : n);
    for (int i = 0; i < n; i++) {
        char p[256], t[64] = "?", s[64] = "?", c[64] = "?";
        snprintf(p, sizeof p, "/sys/class/power_supply/%s/type", names[i]);
        if (slurp(p, t, sizeof t) > 0) t[strcspn(t, "\n")] = 0;
        snprintf(p, sizeof p, "/sys/class/power_supply/%s/status", names[i]);
        if (slurp(p, s, sizeof s) > 0) s[strcspn(s, "\n")] = 0;
        snprintf(p, sizeof p, "/sys/class/power_supply/%s/capacity", names[i]);
        if (slurp(p, c, sizeof c) > 0) c[strcspn(c, "\n")] = 0;
        add("    %-8s type %s status %s capacity %s", names[i], t, s, c);
    }
    n = list_dir("/sys/class/thermal", names, 64);
    add("  thermal zones: %d", n < 0 ? 0 : n);
    for (int i = 0; i < n; i++) {
        char p[256], t[64] = "?", ty[64] = "?";
        snprintf(p, sizeof p, "/sys/class/thermal/%s/type", names[i]);
        if (slurp(p, ty, sizeof ty) > 0) ty[strcspn(ty, "\n")] = 0;
        snprintf(p, sizeof p, "/sys/class/thermal/%s/temp", names[i]);
        if (slurp(p, t, sizeof t) > 0) t[strcspn(t, "\n")] = 0;
        add("    %-10s %-16s temp %s (milli-degC)", names[i], ty, t);
    }
    add("");
    add("sleep states advertised:");
    file_lines("/sys/power/state", NULL, 4, "  ");
    add("");
    add("ACPI lines of the boot log:");
}

/* ------------------------------------------------------------------ kernel log */

static char *klog;
static int klog_len;

static void load_klog(void)
{
    int size = klogctl(10, NULL, 0); /* SYSLOG_ACTION_SIZE_BUFFER */
    if (size <= 0 || size > (8 << 20))
        size = 1 << 20;
    klog = malloc((size_t)size + 1);
    if (!klog)
        return;
    int r = klogctl(3, klog, size); /* SYSLOG_ACTION_READ_ALL */
    klog_len = r < 0 ? 0 : r;
    klog[klog_len] = 0;
}

static int has_ci(const char *s, const char *needle)
{
    size_t n = strlen(needle);
    for (; *s; s++)
        if (strncasecmp(s, needle, n) == 0)
            return 1;
    return 0;
}

static void log_filter(const char *title, const char *const *words, int max)
{
    add("%s", title);
    int shown = 0, total = 0;
    for (char *s = klog, *e; s && *s; s = e ? e + 1 : NULL) {
        e = strchr(s, '\n');
        if (e)
            *e = 0;
        int hit = 0;
        for (int i = 0; words[i] && !hit; i++)
            hit = has_ci(s, words[i]);
        if (hit) {
            total++;
            if (shown < max) {
                add("  %s", s);
                shown++;
            }
        }
        if (!e)
            break;
        *e = '\n';
    }
    if (total > shown)
        add("  ... %d more", total - shown);
    if (!total)
        add("  (none)");
}

static void sec_log_problems(void)
{
    static const char *w[] = {"fail", "error", "unsupported", "not supported", "timeout", "timed out", "refus", "panic", "warn", "unknown", "skipp", "cannot", "no such", "disabled for good", NULL};
    add("KERNEL LOG: lines that look like problems (%d bytes of log)", klog_len);
    log_filter("", w, 60);
}

static void sec_log_devices(void)
{
    static const char *w[] = {"acpi:", "nvme", "ahci", "sata", "xhci", "usb", "iommu", "smp", "apic", "hda", "e1000", "net:", "tpm", "pci", "kvm", "i2c", "gpio", "thermal", NULL};
    add("KERNEL LOG: device and platform lines");
    log_filter("", w, 70);
}

static void sec_log_tail(void)
{
    add("KERNEL LOG: last lines");
    int count = 0;
    char *p = klog + klog_len;
    while (p > klog && count < rows - 6) {
        p--;
        if (*p == '\n' && p + 1 < klog + klog_len)
            count++;
    }
    if (*p == '\n')
        p++;
    for (char *s = p, *e; s && *s; s = e ? e + 1 : NULL) {
        e = strchr(s, '\n');
        if (e)
            *e = 0;
        add("%s", s);
        if (!e)
            break;
        *e = '\n';
    }
}

static void selftest_write(void)
{
    static char b[16384];
    printf("hwreport --selftest-write: trying to WRITE to every block device\n");
    if (slurp("/proc/partitions", b, sizeof b) < 0) {
        printf("no /proc/partitions\n");
        return;
    }
    int bad = 0, tried = 0;
    for (char *s = b, *e; *s; s = e ? e + 1 : s + strlen(s)) {
        e = strchr(s, '\n');
        if (e)
            *e = 0;
        unsigned ma, mi;
        unsigned long long blocks;
        char name[64], path[96];
        if (sscanf(s, "%u %u %llu %63s", &ma, &mi, &blocks, name) == 4) {
            snprintf(path, sizeof path, "/dev/%s", name);
            int fd = open(path, O_WRONLY);
            if (fd < 0) {
                printf("  %-14s open for write refused: %s\n", name, strerror(errno));
            } else {
                static const char pat[512] = "hwreport write test - must never reach a disk";
                ssize_t w = pwrite(fd, pat, sizeof pat, 0);
                printf("  %-14s pwrite -> %zd (%s)\n", name, w, w < 0 ? strerror(errno) : "WRITTEN");
                if (w >= 0)
                    bad++;
                close(fd);
            }
            tried++;
        }
        if (!e)
            break;
    }
    printf("selftest-write: %d device(s) tried, %d accepted a write: %s\n", tried, bad, bad ? "GUARD FAILED" : "all refused");
}

/* ------------------------------------------------------------------ output */

static void build(void)
{
    load_klog();
    sec_summary();
    pagebreak();
    sec_cpu();
    pagebreak();
    sec_pci();
    pagebreak();
    sec_disks();
    pagebreak();
    sec_net();
    pagebreak();
    sec_power();
    {
        static const char *w[] = {"acpi:", "thermal", "battery", "power", NULL};
        log_filter("", w, 30);
    }
    pagebreak();
    sec_log_problems();
    pagebreak();
    sec_log_devices();
    pagebreak();
    sec_log_tail();
}

static int key_pressed(void)
{
    struct pollfd p = {.fd = 0, .events = POLLIN};
    if (poll(&p, 1, 0) > 0 && (p.revents & POLLIN)) {
        char c[64];
        (void)!read(0, c, sizeof c);
        return 1;
    }
    return 0;
}

static int pg_start[512], pg_end[512], npg;

static void paginate(void)
{
    int row = 0, start = 0;
    npg = 0;
    for (int i = 0; i < nlines && npg < 510; i++) {
        if (strcmp(lines[i], "\f") == 0) {
            if (i > start) {
                pg_start[npg] = start;
                pg_end[npg++] = i;
            }
            start = i + 1;
            row = 0;
            continue;
        }
        if (row >= rows - 3) {
            pg_start[npg] = start;
            pg_end[npg++] = i;
            start = i;
            row = 0;
        }
        row++;
    }
    if (nlines > start && npg < 511) {
        pg_start[npg] = start;
        pg_end[npg++] = nlines;
    }
}

static void show(int once)
{
    paginate();
    for (int p = 0; p < npg; p++) {
        for (int i = pg_start[p]; i < pg_end[p]; i++)
            printf("%s\n", lines[i]);
        printf("--- page %d/%d ", p + 1, npg);
        if (!once)
            printf("(next page in %d s, any key = next) ", PAGE_SECS);
        printf("---\n");
        fflush(stdout);
        if (once) {
            putchar('\n');
            continue;
        }
        for (int s = 0; s < PAGE_SECS * 10 && !key_pressed(); s++)
            usleep(100000);
        for (int k = 0; k < rows; k++)
            putchar('\n'); /* scroll the old page away (no reliance on terminal escape codes) */
    }
}

static int cmdline_has(const char *word)
{
    char b[4096];
    return slurp("/proc/cmdline", b, sizeof b) > 0 && strstr(b, word) != NULL;
}

int main(int argc, char **argv)
{
    int once = (argc > 1 && strcmp(argv[1], "--once") == 0) || cmdline_has("hwreport.once");
    setvbuf(stdout, NULL, _IOLBF, 0);
    if ((argc > 1 && strcmp(argv[1], "--selftest-write") == 0) || cmdline_has("hwreport.selftest-write")) {
        selftest_write();
        return 0;
    }
    struct winsize ws;
    if (ioctl(1, TIOCGWINSZ, &ws) == 0 && ws.ws_col >= 40 && ws.ws_row >= 12) {
        cols = ws.ws_col;
        rows = ws.ws_row;
    }
    do {
        for (int i = 0; i < nlines; i++)
            free(lines[i]);
        nlines = 0;
        free(klog);
        klog = NULL;
        build();
        show(once);
    } while (!once);
    return 0;
}
