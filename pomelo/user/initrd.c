/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* Pomelo /init of the initramfs in MODE=boot: find the root file system, switch to it, exec the real init.
 *
 * Deliberately small and generic.  Understands (from /proc/cmdline):
 *   root=/dev/NAME | PARTUUID=<guid> | UUID=<uuid> | (omitted)   see resolve_root()
 *   rootfstype=ext4|ext3|ext2|pomelofs   (default: try ext4, then pomelofs)
 *   rootflags=OPTS   passed to mount(2) as data; ro / rw   mount read-only / read-write (default rw)
 *   rootwait[=SECONDS]   keep retrying while the device does not exist yet (USB disks)
 *   init=/path           the real init (default /sbin/init, then /etc/init, /bin/init)
 *   emergency            go straight to the rescue shell
 * Anything that fails ends in a shell on the initramfs (/bin/sh), never in a panic.
 *
 * "root omitted": the root partition is the first non-ESP partition on the disk the firmware
 * booted from (the UEFI loader hands the boot partition's GPT GUID to the kernel; /proc/firmware
 * shows it).  So an installed disk boots without any root= on its command line.
 */
#define _GNU_SOURCE
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <stdarg.h>
#include <sys/wait.h>
#include <strings.h>
#include <unistd.h>

#ifndef MS_MOVE
#define MS_MOVE 8192
#endif

static char cmdline[1024];

static int slurp(const char *path, char *buf, size_t n)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    ssize_t r = read(fd, buf, n - 1);
    close(fd);
    if (r < 0) return -1;
    buf[r] = 0;
    return (int)r;
}

/* Value of KEY=VALUE (or "KEY" alone -> "") among the whitespace separated words. */
static const char *karg(const char *key, char *out, size_t n)
{
    size_t kl = strlen(key);
    for (const char *p = cmdline; *p;) {
        while (isspace((unsigned char)*p)) p++;
        const char *e = p;
        while (*e && !isspace((unsigned char)*e)) e++;
        if ((size_t)(e - p) >= kl && !strncmp(p, key, kl) && (p[kl] == '=' || p + kl == e)) {
            size_t vl = p[kl] == '=' ? (size_t)(e - p) - kl - 1 : 0;
            if (vl >= n) vl = n - 1;
            memcpy(out, p[kl] == '=' ? p + kl + 1 : "", vl);
            out[vl] = 0;
            return out;
        }
        p = e;
    }
    return NULL;
}

static void say(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void say(const char *fmt, ...)
{
    va_list ap;
    __builtin_va_start(ap, fmt);
    printf("initrd: ");
    vprintf(fmt, ap);
    printf("\n");
    fflush(stdout);
    __builtin_va_end(ap);
}

static void emergency(const char *why)
{
    say("%s", why);
    say("emergency shell on the initramfs (type 'exit' to power off)");
    for (;;) {
        pid_t pid = fork();
        if (pid == 0) {
            execl("/bin/sh", "sh", (char *)NULL);
            _exit(127);
        }
        if (pid < 0) break;
        int st;
        waitpid(pid, &st, 0);
        break;
    }
    sync();
    _exit(0);
}

/* /proc/partinfo: "name scheme start sectors type partuuid label" */
static int partinfo_find(const char *partuuid, char *name, size_t n)
{
    static char buf[16384];
    if (slurp("/proc/partinfo", buf, sizeof buf) < 0) return -1;
    for (char *line = strtok(buf, "\n"); line; line = strtok(NULL, "\n")) {
        char nm[64], sch[8], type[64], uuid[64];
        unsigned long long st, sz;
        if (sscanf(line, "%63s %7s %llu %llu %63s %63s", nm, sch, &st, &sz, type, uuid) == 6 && !strcasecmp(uuid, partuuid)) {
            snprintf(name, n, "/dev/%s", nm);
            return 0;
        }
    }
    return -1;
}

/* The boot partition's GUID from /proc/firmware ("boot_partition: N start .. GPT <guid>"). */
static int boot_guid(char *out, size_t n)
{
    static char buf[4096];
    if (slurp("/proc/firmware", buf, sizeof buf) < 0) return -1;
    char *p = strstr(buf, "GPT ");
    if (!p) return -1;
    p += 4;
    size_t l = strspn(p, "0123456789abcdefABCDEF-");
    if (l != 36 || l >= n) return -1;
    memcpy(out, p, l);
    out[l] = 0;
    return 0;
}

static int ext_uuid(const char *dev, char *out, size_t n)
{
    unsigned char sb[1024];
    int fd = open(dev, O_RDONLY);
    if (fd < 0) return -1;
    ssize_t r = pread(fd, sb, sizeof sb, 1024);
    close(fd);
    if (r != (ssize_t)sizeof sb || sb[56] != 0x53 || sb[57] != 0xef) return -1;
    const unsigned char *u = sb + 104;
    snprintf(out, n, "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x", u[0], u[1], u[2], u[3], u[4], u[5], u[6], u[7],
             u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]);
    return 0;
}

static int by_uuid(const char *uuid, char *name, size_t n)
{
    static char buf[16384];
    if (slurp("/proc/partitions", buf, sizeof buf) < 0) return -1;
    for (char *line = strtok(buf, "\n"); line; line = strtok(NULL, "\n")) {
        unsigned ma, mi;
        unsigned long long blocks;
        char nm[64], path[96], u[40];
        if (sscanf(line, "%u %u %llu %63s", &ma, &mi, &blocks, nm) != 4) continue;
        snprintf(path, sizeof path, "/dev/%s", nm);
        if (ext_uuid(path, u, sizeof u) == 0 && !strcasecmp(u, uuid)) {
            snprintf(name, n, "%s", path);
            return 0;
        }
    }
    return -1;
}

/* Turn the root= value (or its absence) into a device path; -1 = not there (yet). */
static int resolve_root(const char *spec, char *dev, size_t n)
{
    char guid[64];
    if (spec && !strncmp(spec, "/dev/", 5)) {
        if (access(spec, F_OK)) return -1;
        snprintf(dev, n, "%s", spec);
        return 0;
    }
    if (spec && !strncasecmp(spec, "PARTUUID=", 9)) return partinfo_find(spec + 9, dev, n);
    if (spec && !strncasecmp(spec, "UUID=", 5)) return by_uuid(spec + 5, dev, n);
    if (spec) return -1;
    /* Convention: no root= means "the root partition next to the ESP I was booted from". */
    static char buf[16384];
    char esp[64] = "";
    int have_esp = !boot_guid(guid, sizeof guid) && !partinfo_find(guid, esp, sizeof esp);
    if (slurp("/proc/partinfo", buf, sizeof buf) < 0) return -1;
    /* Legacy BIOS boot has no ESP GUID: fall back to the first Linux filesystem partition of any disk. */
    const char *base = have_esp ? esp + 5 : ""; /* "vda1" -> parent prefix "vda" */
    size_t bl = strlen(base);
    while (bl && isdigit((unsigned char)base[bl - 1])) bl--;
    if (bl && base[bl - 1] == 'p' && bl > 1 && isdigit((unsigned char)base[bl - 2])) bl--; /* nvme0n1p1 */
    for (char *line = strtok(buf, "\n"); line; line = strtok(NULL, "\n")) {
        char nm[64], sch[8], type[64], uuid[64];
        unsigned long long st, sz;
        if (sscanf(line, "%63s %7s %llu %llu %63s %63s", nm, sch, &st, &sz, type, uuid) != 6) continue;
        if (strncmp(nm, base, bl) || !strcmp(type, "EFI_System") || (have_esp && !strcasecmp(uuid, guid))) continue;
        if (strcmp(type, "Linux_filesystem")) continue;
        snprintf(dev, n, "/dev/%s", nm);
        return 0;
    }
    return -1;
}

static int try_mount(const char *dev, const char *fstype, unsigned long flags, const char *data)
{
    if (fstype && *fstype) return mount(dev, "/newroot", fstype, flags, data);
    if (mount(dev, "/newroot", "ext4", flags, data) == 0) return 0;
    return mount(dev, "/newroot", "pomelofs", flags, data);
}

int main(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    setvbuf(stdout, NULL, _IONBF, 0);
    if (getpid() != 1) return 1;
    if (slurp("/proc/cmdline", cmdline, sizeof cmdline) < 0) cmdline[0] = 0;
    char v[256], root[256], fstype[32], flags[256], wait_s[16], initp[256];
    if (karg("emergency", v, sizeof v)) emergency("emergency requested on the command line");

    const char *spec = karg("root", root, sizeof root);
    int rootwait = karg("rootwait", wait_s, sizeof wait_s) != NULL;
    int wait_max = rootwait ? (wait_s[0] ? atoi(wait_s) : 3600) : 0;
    if (!karg("rootfstype", fstype, sizeof fstype)) fstype[0] = 0;
    if (!karg("rootflags", flags, sizeof flags)) flags[0] = 0;
    unsigned long mflags = karg("ro", v, sizeof v) ? MS_RDONLY : 0;
    say("root=%s fstype=%s%s", spec ? spec : "(boot disk convention)", fstype[0] ? fstype : "auto", rootwait ? " rootwait" : "");

    char dev[96];
    int waited = 0;
    while (resolve_root(spec, dev, sizeof dev) < 0) {
        if (waited >= wait_max) emergency("root device not found");
        if (waited == 0) say("waiting for the root device");
        sleep(1);
        waited++;
    }
    mkdir("/newroot", 0755);
    /* A device may exist before its partition table has been read; keep trying for the same time. */
    int rc;
    while ((rc = try_mount(dev, fstype, mflags, flags)) < 0 && waited < wait_max) {
        sleep(1);
        waited++;
    }
    if (rc < 0) {
        char m[160];
        snprintf(m, sizeof m, "cannot mount %s: %s", dev, strerror(errno));
        emergency(m);
    }
    say("mounted %s on /newroot (%s)", dev, mflags & MS_RDONLY ? "ro" : "rw");

    /* Search the init before moving anything, so a failure leaves the initramfs untouched. */
    const char *want = karg("init", initp, sizeof initp);
    const char *cands[] = {want, "/sbin/init", "/etc/init", "/bin/init", NULL};
    const char *init = NULL;
    for (int i = 0; cands[i] || i == 0; i++) {
        if (!cands[i]) continue;
        char p[300];
        snprintf(p, sizeof p, "/newroot%s", cands[i]);
        if (access(p, X_OK) == 0) {
            init = cands[i];
            break;
        }
    }
    if (!init) {
        umount("/newroot");
        emergency("no init found on the root file system");
    }

    mkdir("/newroot/dev", 0755);
    mkdir("/newroot/oldroot", 0755);
    if (mount("/dev", "/newroot/dev", NULL, MS_MOVE, NULL) < 0) emergency("cannot move /dev");
    if (chdir("/newroot") < 0 || syscall(SYS_pivot_root, ".", "oldroot") < 0) emergency("pivot_root failed");
    if (chdir("/") < 0) emergency("chdir");
    say("switched root, starting %s", init);
    char *args[] = {(char *)init, NULL};
    char *env[] = {"HOME=/", "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "TERM=vt100", NULL};
    execve(init, args, env);
    emergency("exec of init failed");
    return 1;
}
