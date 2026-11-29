/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* Pomelo init (PID 1 of the installed system), also /sbin/{reboot,poweroff,halt,shutdown}.
 *
 * Boot:   /proc /run /tmp, /etc/fstab, hostname, services (/etc/pomelo/services.d/NAME.service),
 *         then one respawning pomelo-getty per console listed in /etc/pomelo/init.conf.
 * Run:    reaps every orphan, restarts services (Restart=always|on-failure) and gettys, handles
 *         SIGTERM/SIGINT = reboot, SIGUSR1 = halt, SIGUSR2 = power off.
 * Stop:   TERM all, wait, KILL, sync, unmount fstab mounts, reboot(2), exit; the kernel then
 *         flushes and unmounts what is left (including the root) before it stops the machine.
 * Called as reboot/poweroff/halt it only tells PID 1 to do that.
 *
 * Configuration files are treated as untrusted-ish: lines are length-limited, nothing is passed
 * to a shell, services run directly with execv and drop to their User= (setgroups, setgid, setuid
 * in that order) before exec.  Only root-owned files that are not group/world writable are read.
 *
 * /etc/pomelo/init.conf     key=value:  console=NAME (repeatable; default "console"), autologin=USER,
 *                           issue=/etc/issue, getty=/usr/sbin/pomelo-getty, term=vt100
 * /etc/pomelo/services.d/X.service   Exec=CMD ARGS (split on blanks, no quoting), Restart=no|always|on-failure,
 *                           After=other-service, User=name|uid, Environment=K=V (repeatable)
 */
#define _GNU_SOURCE
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define MAXCONS 8
#define MAXSVC 32
#define LINE 512

static volatile sig_atomic_t want_stop; /* 0 none, else RB_AUTOBOOT / RB_HALT_SYSTEM / RB_POWER_OFF */
static volatile sig_atomic_t chld;

struct getty { char tty[32]; pid_t pid; time_t last; int fast; };
struct service {
    char name[64], user[32], after[64], *argv[16], *env[8], argbuf[LINE];
    int restart; /* 0 no, 1 always, 2 on-failure */
    pid_t pid; time_t last; int started, done, fast, nenv;
};

static struct getty gettys[MAXCONS];
static int ngetty;
static struct service svcs[MAXSVC];
static int nsvc;
static char autologin[32], issue[96] = "/etc/issue", getty_bin[96] = "/usr/sbin/pomelo-getty", term[32] = "vt100";

static void log_(const char *fmt, ...)
{
    /* One write(): with stdout unbuffered, separate printf calls let a child that init just
     * started (getty) print its banner in the middle of the line. */
    char line[512];
    int n = snprintf(line, sizeof line, "init: ");
    va_list ap;
    va_start(ap, fmt);
    n += vsnprintf(line + n, sizeof line - n, fmt, ap);
    va_end(ap);
    if (n > (int)sizeof line - 2)
        n = (int)sizeof line - 2;
    line[n++] = '\n';
    fflush(stdout);
    ssize_t w = write(1, line, n);
    (void)w;
}

/* A config file is trusted only if root owns it and nobody else can write it. */
static FILE *open_conf(const char *path)
{
    struct stat st;
    int fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd < 0) return NULL;
    if (fstat(fd, &st) < 0 || st.st_uid != 0 || (st.st_mode & 022)) {
        log_("ignoring %s (not owned by root or writable by others)", path);
        close(fd);
        return NULL;
    }
    return fdopen(fd, "r");
}

static char *trim(char *s)
{
    while (isspace((unsigned char)*s)) s++;
    char *e = s + strlen(s);
    while (e > s && isspace((unsigned char)e[-1])) *--e = 0;
    return s;
}

static void copy(char *dst, size_t n, const char *src)
{
    snprintf(dst, n, "%s", src);
}

/* ---- device name resolution for fstab (UUID= LABEL= PARTUUID=) ---- */

static int ext_probe(const char *dev, char *uuid, char *label)
{
    unsigned char sb[1024];
    int fd = open(dev, O_RDONLY);
    if (fd < 0) return -1;
    ssize_t r = pread(fd, sb, sizeof sb, 1024);
    close(fd);
    if (r != (ssize_t)sizeof sb || sb[56] != 0x53 || sb[57] != 0xef) return -1;
    const unsigned char *u = sb + 104;
    snprintf(uuid, 40, "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x", u[0], u[1], u[2], u[3], u[4], u[5], u[6], u[7],
             u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]);
    memcpy(label, sb + 120, 16);
    label[16] = 0;
    return 0;
}

static int resolve_dev(const char *spec, char *out, size_t n)
{
    if (spec[0] == '/') {
        copy(out, n, spec);
        return 0;
    }
    int want_part = !strncasecmp(spec, "PARTUUID=", 9);
    int want_uuid = !strncasecmp(spec, "UUID=", 5);
    int want_label = !strncmp(spec, "LABEL=", 6);
    if (!want_part && !want_uuid && !want_label) return -1;
    const char *val = strchr(spec, '=') + 1;
    FILE *f = fopen(want_part ? "/proc/partinfo" : "/proc/partitions", "r");
    if (!f) return -1;
    char line[LINE];
    int found = -1;
    while (found < 0 && fgets(line, sizeof line, f)) {
        if (want_part) {
            char nm[64], sch[8], type[64], uuid[64];
            unsigned long long a, b;
            if (sscanf(line, "%63s %7s %llu %llu %63s %63s", nm, sch, &a, &b, type, uuid) == 6 && !strcasecmp(uuid, val)) {
                snprintf(out, n, "/dev/%s", nm);
                found = 0;
            }
        } else {
            unsigned ma, mi;
            unsigned long long bl;
            char nm[64], path[96], uuid[40], label[20];
            if (sscanf(line, "%u %u %llu %63s", &ma, &mi, &bl, nm) != 4) continue;
            snprintf(path, sizeof path, "/dev/%s", nm);
            if (ext_probe(path, uuid, label) == 0 && (want_uuid ? !strcasecmp(uuid, val) : !strcmp(label, val))) {
                copy(out, n, path);
                found = 0;
            }
        }
    }
    fclose(f);
    return found;
}

/* ---- fstab ---- */

struct mnt { char target[96]; };
static struct mnt mounted[32];
static int nmounted;

static unsigned long parse_opts(const char *opts, char *data, size_t n, int *noauto, int *nofail)
{
    unsigned long fl = 0;
    char copyo[LINE];
    copy(copyo, sizeof copyo, opts);
    data[0] = 0;
    for (char *o = strtok(copyo, ","); o; o = strtok(NULL, ",")) {
        if (!strcmp(o, "ro")) fl |= MS_RDONLY;
        else if (!strcmp(o, "nosuid")) fl |= MS_NOSUID;
        else if (!strcmp(o, "nodev")) fl |= MS_NODEV;
        else if (!strcmp(o, "noexec")) fl |= MS_NOEXEC;
        else if (!strcmp(o, "noauto")) *noauto = 1;
        else if (!strcmp(o, "nofail")) *nofail = 1;
        else if (!strcmp(o, "rw") || !strcmp(o, "defaults") || !strcmp(o, "auto") || !strcmp(o, "suid") || !strcmp(o, "dev") ||
                 !strcmp(o, "exec") || !strcmp(o, "async") || !strcmp(o, "relatime") || !strcmp(o, "x-initrd.mount")) {
        } else {
            size_t l = strlen(data);
            snprintf(data + l, n - l, "%s%s", l ? "," : "", o);
        }
    }
    return fl;
}

static int is_mounted(const char *target)
{
    FILE *f = fopen("/proc/mounts", "r");
    char line[LINE], src[128], tgt[128];
    int hit = 0;
    if (!f) return 0;
    while (fgets(line, sizeof line, f))
        if (sscanf(line, "%127s %127s", src, tgt) == 2 && !strcmp(tgt, target)) hit = 1;
    fclose(f);
    return hit;
}

static void do_fstab(void)
{
    FILE *f = open_conf("/etc/fstab");
    if (!f) return;
    char line[LINE];
    while (fgets(line, sizeof line, f)) {
        char *l = trim(line);
        if (!*l || *l == '#') continue;
        char src[160], tgt[96], type[32], opts[LINE] = "defaults";
        int nf = sscanf(l, "%159s %95s %31s %511s", src, tgt, type, opts);
        if (nf < 3) {
            log_("fstab: bad line ignored: %.60s", l);
            continue;
        }
        int noauto = 0, nofail = 0;
        char data[LINE];
        unsigned long fl = parse_opts(opts, data, sizeof data, &noauto, &nofail);
        if (noauto || !strcmp(type, "swap") || !strcmp(type, "none")) continue;
        if (!strcmp(tgt, "/") || is_mounted(tgt)) continue; /* the initramfs mounted the root already */
        char dev[96];
        int virt = !strcmp(type, "tmpfs") || !strcmp(type, "proc") || !strcmp(type, "sysfs") || !strcmp(type, "devtmpfs");
        if (!virt && resolve_dev(src, dev, sizeof dev) < 0) {
            log_("fstab: %s: no such device%s", src, nofail ? " (nofail)" : "");
            continue;
        }
        mkdir(tgt, 0755);
        const char *from = virt ? src : dev;
        if (mount(from, tgt, type, fl, data) == 0) {
            log_("mounted %s on %s (%s)", from, tgt, type);
            if (nmounted < 32) copy(mounted[nmounted++].target, sizeof mounted[0].target, tgt);
        } else {
            log_("fstab: mount %s on %s failed: %s%s", from, tgt, strerror(errno), nofail ? " (nofail)" : "");
        }
    }
    fclose(f);
}

/* ---- services ---- */

static void load_service(const char *path, const char *name)
{
    if (nsvc >= MAXSVC) return;
    FILE *f = open_conf(path);
    if (!f) return;
    struct service *s = &svcs[nsvc];
    memset(s, 0, sizeof *s);
    copy(s->name, sizeof s->name, name);
    char line[LINE];
    int have_exec = 0;
    while (fgets(line, sizeof line, f)) {
        char *l = trim(line);
        char *eq = strchr(l, '=');
        if (!*l || *l == '#' || *l == '[' || !eq) continue;
        *eq = 0;
        const char *k = trim(l), *v = trim(eq + 1);
        if (!strcmp(k, "Exec")) {
            copy(s->argbuf, sizeof s->argbuf, v);
            int n = 0;
            for (char *t = strtok(s->argbuf, " \t"); t && n < 15; t = strtok(NULL, " \t")) s->argv[n++] = t;
            s->argv[n] = NULL;
            have_exec = n > 0 && s->argv[0][0] == '/';
        } else if (!strcmp(k, "Restart")) s->restart = !strcmp(v, "always") ? 1 : !strcmp(v, "on-failure") ? 2 : 0;
        else if (!strcmp(k, "After")) copy(s->after, sizeof s->after, v);
        else if (!strcmp(k, "User")) copy(s->user, sizeof s->user, v);
        else if (!strcmp(k, "Environment") && s->nenv < 7) s->env[s->nenv++] = strdup(v);
    }
    fclose(f);
    if (!have_exec) {
        log_("service %s: Exec= must be an absolute path, ignored", name);
        return;
    }
    nsvc++;
}

static int cmp_svc(const void *a, const void *b) { return strcmp(((const struct service *)a)->name, ((const struct service *)b)->name); }

static void load_services(void)
{
    DIR *d = opendir("/etc/pomelo/services.d");
    if (!d) return;
    struct dirent *e;
    while ((e = readdir(d))) {
        size_t l = strlen(e->d_name);
        if (l < 9 || strcmp(e->d_name + l - 8, ".service")) continue;
        char path[300], name[64];
        snprintf(path, sizeof path, "/etc/pomelo/services.d/%s", e->d_name);
        snprintf(name, sizeof name, "%.*s", (int)(l - 8 > 63 ? 63 : l - 8), e->d_name);
        load_service(path, name);
    }
    closedir(d);
    qsort(svcs, nsvc, sizeof svcs[0], cmp_svc);
}

/* /etc/passwd lookup without NSS (a static binary cannot load NSS modules); numeric names are uids. */
static int lookup_user(const char *name, unsigned *uid, unsigned *gid)
{
    if (isdigit((unsigned char)name[0])) {
        *uid = *gid = (unsigned)atoi(name);
        return 0;
    }
    FILE *f = fopen("/etc/passwd", "r");
    char line[LINE];
    int rc = -1;
    while (f && rc && fgets(line, sizeof line, f)) {
        char *fld[7] = {0};
        int n = 0;
        for (char *p = line; n < 7;) {
            fld[n++] = p;
            char *c = strchr(p, ':');
            if (!c) break;
            *c = 0;
            p = c + 1;
        }
        if (n >= 4 && !strcmp(fld[0], name)) {
            *uid = (unsigned)atoi(fld[2]);
            *gid = (unsigned)atoi(fld[3]);
            rc = 0;
        }
    }
    if (f) fclose(f);
    return rc;
}

static pid_t spawn_service(struct service *s)
{
    pid_t pid = fork();
    if (pid != 0) return pid;
    setsid();
    if (s->user[0]) {
        unsigned uid, gid;
        if (lookup_user(s->user, &uid, &gid) || setgroups(0, NULL) || setgid(gid) || setuid(uid)) {
            printf("init: service %s: cannot become %s\n", s->name, s->user);
            _exit(126);
        }
    }
    static char *env[16];
    int n = 0;
    env[n++] = "PATH=/usr/sbin:/usr/bin:/sbin:/bin";
    for (int i = 0; i < s->nenv && n < 15; i++) env[n++] = s->env[i];
    env[n] = NULL;
    execve(s->argv[0], s->argv, env);
    printf("init: service %s: exec %s: %s\n", s->name, s->argv[0], strerror(errno));
    _exit(127);
}

static struct service *find_svc(const char *name)
{
    for (int i = 0; i < nsvc; i++)
        if (!strcmp(svcs[i].name, name)) return &svcs[i];
    return NULL;
}

static void start_ready_services(void)
{
    for (int i = 0; i < nsvc; i++) {
        struct service *s = &svcs[i];
        if (s->started) continue;
        struct service *dep = s->after[0] ? find_svc(s->after) : NULL;
        if (dep && !dep->started) continue;
        s->started = 1;
        s->last = time(NULL);
        s->pid = spawn_service(s);
        log_("service %s started (pid %d)", s->name, (int)s->pid);
    }
}

/* ---- getty ---- */

/* desk-rescue (rescue=1, or "the desktop could not start") owns the console while this file exists: no getty may read it then
 * (two readers of one console: the typed lines went to the login prompt and the rescue root shell never got them). */
static int console_busy(void) { return access("/run/pomelo-console-busy", F_OK) == 0; }

static void spawn_getty(struct getty *g)
{
    g->last = time(NULL);
    g->pid = fork();
    if (g->pid != 0) return;
    setsid();
    char *args[8];
    int n = 0;
    args[n++] = getty_bin;
    if (autologin[0]) {
        args[n++] = "-a";
        args[n++] = autologin;
    }
    args[n++] = "-i";
    args[n++] = issue;
    args[n++] = g->tty;
    args[n++] = term;
    args[n] = NULL;
    char *env[] = {"PATH=/usr/sbin:/usr/bin:/sbin:/bin", NULL};
    execve(getty_bin, args, env);
    printf("init: cannot exec %s: %s\n", getty_bin, strerror(errno));
    _exit(127);
}

static void load_conf(void)
{
    FILE *f = open_conf("/etc/pomelo/init.conf");
    if (f) {
        char line[LINE];
        while (fgets(line, sizeof line, f)) {
            char *l = trim(line), *eq = strchr(l, '=');
            if (!*l || *l == '#' || !eq) continue;
            *eq = 0;
            const char *k = trim(l), *v = trim(eq + 1);
            if (!strcmp(k, "console") && ngetty < MAXCONS && strlen(v) < sizeof gettys[0].tty) copy(gettys[ngetty++].tty, sizeof gettys[0].tty, v);
            else if (!strcmp(k, "autologin")) copy(autologin, sizeof autologin, v);
            else if (!strcmp(k, "issue")) copy(issue, sizeof issue, v);
            else if (!strcmp(k, "getty")) copy(getty_bin, sizeof getty_bin, v);
            else if (!strcmp(k, "term")) copy(term, sizeof term, v);
        }
        fclose(f);
    }
    if (!ngetty) copy(gettys[ngetty++].tty, sizeof gettys[0].tty, "console");
}

/* ---- signals, shutdown ---- */

static void on_signal(int sig)
{
    switch (sig) {
    case SIGTERM: case SIGINT: want_stop = RB_AUTOBOOT; break;
    case SIGUSR1: want_stop = RB_HALT_SYSTEM; break;
    case SIGUSR2: want_stop = RB_POWER_OFF; break;
    case SIGCHLD: chld = 1; break;
    }
}

static void reap(void)
{
    int st;
    pid_t pid;
    while ((pid = waitpid(-1, &st, WNOHANG)) > 0) {
        for (int i = 0; i < nsvc; i++)
            if (svcs[i].pid == pid) {
                svcs[i].pid = 0;
                int ok = WIFEXITED(st) && WEXITSTATUS(st) == 0;
                log_("service %s exited (%s %d)", svcs[i].name, WIFEXITED(st) ? "status" : "signal", WIFEXITED(st) ? WEXITSTATUS(st) : WTERMSIG(st));
                svcs[i].done = !(svcs[i].restart == 1 || (svcs[i].restart == 2 && !ok));
            }
        for (int i = 0; i < ngetty; i++)
            if (gettys[i].pid == pid) gettys[i].pid = 0;
    }
}

static void sleep_ms(long ms)
{
    struct timespec ts = {ms / 1000, (ms % 1000) * 1000000L};
    nanosleep(&ts, NULL);
}

static void shutdown_system(int how)
{
    log_("%s requested", how == RB_AUTOBOOT ? "reboot" : how == RB_POWER_OFF ? "power off" : "halt");
    signal(SIGTERM, SIG_IGN);
    kill(-1, SIGTERM);
    for (int i = 0; i < 30; i++) { /* up to 3 s for polite exits */
        reap();
        if (waitpid(-1, NULL, WNOHANG) < 0 && errno == ECHILD) break;
        sleep_ms(100);
    }
    kill(-1, SIGKILL);
    sleep_ms(100);
    reap();
    sync();
    for (int i = nmounted - 1; i >= 0; i--) {
        if (umount(mounted[i].target) == 0) log_("unmounted %s", mounted[i].target);
        else log_("umount %s: %s", mounted[i].target, strerror(errno));
    }
    sync();
    log_("syncing done; the kernel unmounts the root and stops the machine");
    reboot(how); /* only records the request; the kernel acts after init has exited */
    _exit(0);
}

int main(int argc, char **argv)
{
    const char *base = strrchr(argv[0], '/');
    base = base ? base + 1 : argv[0];
    if (getpid() != 1) {
        int sig = !strcmp(base, "poweroff") ? SIGUSR2 : !strcmp(base, "halt") ? SIGUSR1 : !strcmp(base, "reboot") ? SIGTERM : 0;
        if (!sig && !strcmp(base, "shutdown")) {
            sig = SIGUSR2;
            for (int i = 1; i < argc; i++)
                if (!strcmp(argv[i], "-r")) sig = SIGTERM;
                else if (!strcmp(argv[i], "-H")) sig = SIGUSR1;
        }
        if (!sig) {
            fprintf(stderr, "%s: must be PID 1 (or be called as reboot, poweroff, halt, shutdown)\n", base);
            return 1;
        }
        sync();
        if (kill(1, sig) < 0) {
            perror("kill init");
            return 1;
        }
        return 0;
    }
    setvbuf(stdout, NULL, _IONBF, 0);
    log_("pid 1 started from %s (real init on the root file system)", argv[0]);
    umask(022);

    struct sigaction sa = {0};
    sa.sa_handler = on_signal;
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGUSR1, &sa, NULL);
    sigaction(SIGUSR2, &sa, NULL);
    sigaction(SIGCHLD, &sa, NULL);

    mount("proc", "/proc", "proc", 0, NULL);
    mount("sysfs", "/sys", "sysfs", 0, NULL); /* /sys is built into the kernel: accepted, nothing to mount */
    /* Unix98 ptys: the nodes live in /dev/pts while a master is open; /dev/ptmx is a kernel node. */
    mkdir("/dev/pts", 0755);
    mkdir("/dev/shm", 01777);
    mkdir("/run", 0755);
    mount("devpts", "/dev/pts", "devpts", MS_NOSUID | MS_NOEXEC, "gid=5,mode=0620,ptmxmode=0666");
    mount("tmpfs", "/run", "tmpfs", MS_NOSUID | MS_NODEV, "mode=0755");
    mount("tmpfs", "/tmp", "tmpfs", MS_NOSUID | MS_NODEV, "mode=1777");
    do_fstab();

    /* udev database and hot-plug events for libudev users; settles coldplug, then keeps running. */
    static const char *const udevd[] = {"/usr/sbin/pomelo-udevd", "/sbin/pomelo-udevd", "/usr/bin/pomelo-udevd", NULL};
    for (int i = 0; udevd[i]; i++)
        if (access(udevd[i], X_OK) == 0) {
            pid_t up = fork();
            if (up == 0) {
                execl(udevd[i], "pomelo-udevd", (char *)NULL);
                _exit(127);
            }
            if (up > 0) {
                int ust;
                waitpid(up, &ust, 0);
                log_("pomelo-udevd coldplug done (status %d)", ust);
            }
            break;
        }

    char host[64] = "";
    FILE *hf = fopen("/etc/hostname", "r");
    if (hf) {
        if (fgets(host, sizeof host, hf)) {
            char *h = trim(host);
            if (*h && sethostname(h, strlen(h)) == 0) log_("hostname %s", h);
        }
        fclose(hf);
    }
    load_conf();
    load_services();
    start_ready_services();
    for (int i = 0; i < ngetty; i++) {
        if (console_busy()) continue;
        spawn_getty(&gettys[i]);
        log_("getty started on %s (pid %d)", gettys[i].tty, (int)gettys[i].pid);
    }

    for (;;) {
        if (want_stop) shutdown_system(want_stop);
        reap();
        chld = 0;
        start_ready_services();
        time_t now = time(NULL);
        for (int i = 0; i < nsvc; i++) {
            struct service *s = &svcs[i];
            if (s->started && !s->pid && !s->done) {
                if (now - s->last < 2 && ++s->fast > 5) {
                    log_("service %s restarts too fast, giving up", s->name);
                    s->done = 1;
                    continue;
                }
                s->last = now;
                s->pid = spawn_service(s);
            }
        }
        for (int i = 0; i < ngetty; i++) {
            struct getty *g = &gettys[i];
            if (g->pid) continue;
            if (console_busy()) continue;
            if (now - g->last < 2) { /* a broken console must not spin */
                if (++g->fast > 5) { sleep_ms(2000); g->fast = 0; }
            } else g->fast = 0;
            spawn_getty(g);
            log_("getty restarted on %s", g->tty);
        }
        sleep_ms(100);
    }
}
