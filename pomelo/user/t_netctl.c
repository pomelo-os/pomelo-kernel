/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* /proc/net/netctl: the run-time switches behind the desktop's network settings (pomelo-net).
 * Read side: key=value lines.  Write side (root only): dns A [B C]|auto, search D...|none, ipv6 on|off, dhcp.
 * The results are visible in /proc/net/resolv.conf; /proc/sys/kernel/hostname follows sethostname().
 * Needs root (it drops privileges in a child for the refusal check); runs without a NIC. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static int fails;
#define CK(c) do { errno = 0; if (!(c)) { printf("FAIL line %d: %s (errno %d %s)\n", __LINE__, #c, errno, strerror(errno)); fails++; } } while (0)

static int slurp(const char *path, char *buf, size_t n)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    ssize_t k = read(fd, buf, n - 1);
    close(fd);
    buf[k > 0 ? k : 0] = 0;
    return (int)k;
}
static int ctl(const char *cmd)
{
    int fd = open("/proc/net/netctl", O_WRONLY);
    if (fd < 0) return -errno;
    ssize_t r = write(fd, cmd, strlen(cmd));
    int e = errno;
    close(fd);
    return r == (ssize_t)strlen(cmd) ? 0 : -e;
}

int main(void)
{
    char b[2048];
    CK(slurp("/proc/net/netctl", b, sizeof b) > 0);
    CK(strstr(b, "ipv4=") && strstr(b, "ipv6=") && strstr(b, "dns=auto") && strstr(b, "search="));
    if (geteuid() != 0) { printf("t_netctl: not root, skipped\n"); return 0; }

    CK(ctl("dns 9.9.9.9 8.8.4.4") == 0);
    CK(slurp("/proc/net/resolv.conf", b, sizeof b) >= 0 && strstr(b, "nameserver 9.9.9.9\nnameserver 8.8.4.4\n"));
    CK(slurp("/proc/net/netctl", b, sizeof b) > 0 && strstr(b, "dns=static"));
    CK(ctl("search lan.test home.arpa") == 0);
    CK(slurp("/proc/net/resolv.conf", b, sizeof b) >= 0 && strstr(b, "search lan.test home.arpa\n"));
    CK(slurp("/proc/net/netctl", b, sizeof b) > 0 && strstr(b, "search=lan.test home.arpa"));
    CK(ctl("search none") == 0);
    CK(slurp("/proc/net/resolv.conf", b, sizeof b) >= 0 && !strstr(b, "search"));
    CK(ctl("dns auto") == 0);
    CK(slurp("/proc/net/resolv.conf", b, sizeof b) >= 0 && !strstr(b, "9.9.9.9"));

    /* invalid input is refused */
    CK(ctl("search -bad.example") == -EINVAL);
    CK(ctl("search a b c d") == -EINVAL);
    CK(ctl("search under_score") == -EINVAL);
    CK(ctl("dns 0.0.0.0") == -EINVAL);
    CK(ctl("dns 1.2.3") == -EINVAL);
    CK(ctl("dns 1.1.1.1 2.2.2.2 3.3.3.3 4.4.4.4") == -EINVAL);
    CK(ctl("bogus") == -EINVAL);

    /* the host name is visible in /proc/sys/kernel/hostname */
    char old[80] = "";
    gethostname(old, sizeof old - 1);
    CK(sethostname("netctl-test", 11) == 0);
    CK(slurp("/proc/sys/kernel/hostname", b, sizeof b) > 0 && !strncmp(b, "netctl-test\n", 12));
    if (old[0]) sethostname(old, strlen(old));

    /* an ordinary user may read but not write */
    pid_t p = fork();
    if (p == 0) {
        if (setgid(1000) || setuid(1000)) _exit(100);
        char c[512];
        int bad = 0;
        if (slurp("/proc/net/netctl", c, sizeof c) <= 0) bad |= 1;
        int w = ctl("dns 6.6.6.6");
        if (w == 0 || (w != -EPERM && w != -EACCES)) bad |= 2;
        _exit(bad);
    }
    int st = 0;
    waitpid(p, &st, 0);
    CK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
    CK(slurp("/proc/net/resolv.conf", b, sizeof b) >= 0 && !strstr(b, "6.6.6.6"));

    if (fails) { printf("t_netctl: %d failures\n", fails); return 1; }
    printf("t_netctl: ok\n");
    return 0;
}
