/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* pomelo-desktop-session: starts and supervises the graphical session (init service desktop.service).
 *
 *   pomelo-desktop-session            run by init as root: prepare, start the compositor + shell as an
 *                                     unprivileged user, restart with back-off, give up cleanly
 *   pomelo-desktop-session ctl start|stop|status    ask the running supervisor (trigger files below)
 *
 * Mode (kernel command line `desktop=...` wins over /etc/pomelo/desktop.conf `desktop=`):
 *   off        nothing is started; the system stays on the text console
 *   on         the supervisor waits; `ctl start` (or touching /run/pomelo-desktop/start, writable by group
 *              video) starts the session, `ctl stop` ends it
 *   autologin  the session of `user=` starts at boot without a login
 * Other keys of desktop.conf: user=NAME (default pomelo), autostart=PATH (repeatable, started after the
 * compositor is up; default pomelo-panel and pomelo-notify), env=K=V (repeatable).  Kernel command line:
 * desktop.autostart=PATH adds one more program, desktop.compositor=PATH replaces the compositor, desktop.env=K=V adds an environment variable (tests, debugging).
 *
 * If the compositor keeps dying (4 starts in a row that live less than 20 s) the supervisor gives up and
 * exits with status 0: init does not restart it and the machine keeps the text console.  When the
 * compositor exits, the kernel drops the DRM master and gives the display back to the text console.
 *
 * Everything here parses untrusted-ish text (config, /etc/passwd, /etc/group, command line): fixed
 * buffers with length limits, no shell, the session runs with setgroups/setgid/setuid before exec.
 * Log: /var/log/pomelo-desktop.log (the supervisor and every session process write to it).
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
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define LINE 512
#define MAXAUTO 8
#define MAXENV 12
#define LOGFILE "/var/log/pomelo-desktop.log"
#define CTLDIR "/run/pomelo-desktop"

static char mode[16] = "autologin";
static char username[32] = "pomelo";
static char comp_path[128] = "/usr/bin/pomelo-compositor"; /* desktop.compositor=PATH overrides (tests) */
static char autostart[MAXAUTO][128];
static int nauto;
static char extra_env[MAXENV][128];
static int nenv_extra;
static int logfd = 2;
static volatile sig_atomic_t stop_req;

struct account {
    unsigned uid, gid;
    char home[96], shell[64];
    gid_t groups[32];
    int ngroups;
};

static void logf_(const char *fmt, ...)
{
    char buf[512];
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    int n = snprintf(buf, sizeof buf, "[%5ld.%02ld] desktop: ", (long)ts.tv_sec, ts.tv_nsec / 10000000);
    va_list ap;
    va_start(ap, fmt);
    n += vsnprintf(buf + n, sizeof buf - n, fmt, ap);
    va_end(ap);
    if (n > (int)sizeof buf - 2) n = (int)sizeof buf - 2;
    buf[n++] = '\n';
    ssize_t w = write(logfd, buf, n);
    (void)w;
    if (logfd != 1) { /* also on the console (serial) so a failing boot is visible */
        w = write(1, buf, n);
        (void)w;
    }
}

static char *trim(char *s)
{
    while (isspace((unsigned char)*s)) s++;
    char *e = s + strlen(s);
    while (e > s && isspace((unsigned char)e[-1])) *--e = 0;
    return s;
}

/* Trusted config: owned by root, not writable by group/others. */
static FILE *open_conf(const char *path)
{
    struct stat st;
    int fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd < 0) return NULL;
    if (fstat(fd, &st) < 0 || st.st_uid != 0 || (st.st_mode & 022)) {
        logf_("ignoring %s (not owned by root or writable by others)", path);
        close(fd);
        return NULL;
    }
    return fdopen(fd, "r");
}

static int valid_mode(const char *m) { return !strcmp(m, "off") || !strcmp(m, "on") || !strcmp(m, "autologin"); }

static int valid_name(const char *s)
{
    if (!*s || strlen(s) > 31) return 0;
    for (; *s; s++)
        if (!isalnum((unsigned char)*s) && *s != '_' && *s != '-' && *s != '.') return 0;
    return 1;
}

static void read_conf(void)
{
    FILE *f = open_conf("/etc/pomelo/desktop.conf");
    char line[LINE];
    int auto_set = 0;
    while (f && fgets(line, sizeof line, f)) {
        char *l = trim(line), *eq = strchr(l, '=');
        if (!*l || *l == '#' || !eq) continue;
        *eq = 0;
        const char *k = trim(l), *v = trim(eq + 1);
        if (!strcmp(k, "desktop") && valid_mode(v)) snprintf(mode, sizeof mode, "%s", v);
        else if (!strcmp(k, "user") && valid_name(v)) snprintf(username, sizeof username, "%s", v);
        else if (!strcmp(k, "autostart") && v[0] == '/' && nauto < MAXAUTO) { snprintf(autostart[nauto++], sizeof autostart[0], "%s", v); auto_set = 1; }
        else if (!strcmp(k, "env") && strchr(v, '=') && nenv_extra < MAXENV) snprintf(extra_env[nenv_extra++], sizeof extra_env[0], "%s", v);
    }
    if (f) fclose(f);
    if (!auto_set) {
        snprintf(autostart[nauto++], sizeof autostart[0], "/usr/bin/pomelo-panel");
        snprintf(autostart[nauto++], sizeof autostart[0], "/usr/bin/pomelo-notify");
    }
    /* kernel command line */
    int fd = open("/proc/cmdline", O_RDONLY);
    if (fd >= 0) {
        char cl[1024];
        ssize_t n = read(fd, cl, sizeof cl - 1);
        close(fd);
        if (n > 0) {
            cl[n] = 0;
            for (char *t = strtok(cl, " \t\r\n"); t; t = strtok(NULL, " \t\r\n")) {
                if (!strncmp(t, "desktop=", 8) && valid_mode(t + 8)) snprintf(mode, sizeof mode, "%s", t + 8);
                else if (!strncmp(t, "desktop.env=", 12) && strchr(t + 12, '=') && nenv_extra < MAXENV) snprintf(extra_env[nenv_extra++], sizeof extra_env[0], "%s", t + 12);
                else if (!strncmp(t, "desktop.compositor=/", 20)) snprintf(comp_path, sizeof comp_path, "%s", t + 19);
                else if (!strncmp(t, "desktop.autostart=/", 19) && nauto < MAXAUTO) snprintf(autostart[nauto++], sizeof autostart[0], "%s", t + 18);
            }
        }
    }
}

/* passwd/group lookup without NSS (static binary). */
static int lookup_account(const char *name, struct account *a)
{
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
        if (n >= 7 && !strcmp(fld[0], name)) {
            a->uid = (unsigned)atoi(fld[2]);
            a->gid = (unsigned)atoi(fld[3]);
            snprintf(a->home, sizeof a->home, "%s", fld[5]);
            snprintf(a->shell, sizeof a->shell, "%s", trim(fld[6]));
            rc = 0;
        }
    }
    if (f) fclose(f);
    if (rc) return rc;
    a->ngroups = 0;
    a->groups[a->ngroups++] = a->gid;
    f = fopen("/etc/group", "r");
    while (f && fgets(line, sizeof line, f)) {
        char *fld[4] = {0};
        int n = 0;
        for (char *p = line; n < 4;) {
            fld[n++] = p;
            char *c = strchr(p, ':');
            if (!c) break;
            *c = 0;
            p = c + 1;
        }
        if (n < 4) continue;
        gid_t g = (gid_t)atoi(fld[2]);
        for (char *m = strtok(trim(fld[3]), ","); m; m = strtok(NULL, ","))
            if (!strcmp(m, name) && a->ngroups < 32 && g != a->gid) a->groups[a->ngroups++] = g;
    }
    if (f) fclose(f);
    return 0;
}

static int group_gid(const char *name, gid_t *gid)
{
    FILE *f = fopen("/etc/group", "r");
    char line[LINE];
    int rc = -1;
    while (f && rc && fgets(line, sizeof line, f)) {
        char *c = strchr(line, ':');
        if (!c) continue;
        *c = 0;
        if (strcmp(line, name)) continue;
        char *p = strchr(c + 1, ':');
        if (p) { *gid = (gid_t)atoi(p + 1); rc = 0; }
    }
    if (f) fclose(f);
    return rc;
}

/* The device nodes the session needs are created by the kernel as root:root; give the video and input
 * groups access.  Done again while the session runs (USB devices appear later). */
static void fix_dev_perms(void)
{
    static const struct { const char *dir, *prefix, *group; } rules[] = {
        {"/dev/dri", "", "video"}, {"/dev/input", "event", "input"}, {"/dev/input", "mouse", "input"}, {"/dev", "fb", "video"}, {"/dev", "tty0", "tty"}};
    for (unsigned r = 0; r < sizeof rules / sizeof rules[0]; r++) {
        gid_t g;
        if (group_gid(rules[r].group, &g)) continue;
        DIR *d = opendir(rules[r].dir);
        if (!d) continue;
        struct dirent *e;
        while ((e = readdir(d))) {
            if (e->d_name[0] == '.' || strncmp(e->d_name, rules[r].prefix, strlen(rules[r].prefix))) continue;
            char path[300];
            snprintf(path, sizeof path, "%s/%s", rules[r].dir, e->d_name);
            struct stat st;
            if (stat(path, &st) < 0 || !(S_ISCHR(st.st_mode)) || (st.st_gid == g && (st.st_mode & 0660) == 0660)) continue;
            if (chown(path, 0, g) == 0) chmod(path, 0660);
        }
        closedir(d);
    }
}

static void on_signal(int sig)
{
    (void)sig;
    stop_req = 1;
}

struct proc {
    char path[128];
    pid_t pid;
    time_t last;
    int fast, gaveup;
};

static struct proc comp, apps[MAXAUTO];
static pid_t comp_pgrp;

static void session_env(const struct account *a, char **env, int *n, int with_wayland, const char *bus)
{
    static char buf[24][160];
    int b = 0, k = *n;
#define ADD(...) do { snprintf(buf[b], sizeof buf[0], __VA_ARGS__); env[k++] = buf[b++]; } while (0)
    ADD("PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin");
    ADD("HOME=%s", a->home);
    ADD("USER=%s", username);
    ADD("LOGNAME=%s", username);
    ADD("SHELL=%s", a->shell);
    ADD("XDG_RUNTIME_DIR=/run/user/%u", a->uid);
    ADD("XDG_CONFIG_HOME=%s/.config", a->home);
    ADD("XDG_CACHE_HOME=%s/.cache", a->home);
    ADD("XDG_DATA_DIRS=/usr/share");
    ADD("XDG_SESSION_TYPE=wayland");
    ADD("XDG_CURRENT_DESKTOP=Pomelo");
    ADD("LANG=C.UTF-8");
    ADD("LD_LIBRARY_PATH=/usr/lib/pomelo-desktop"); /* libudev of the desktop libs (see build-desktop-debs.py) */
    /* wlroots: software rendering; seat access without logind/seatd (we are the seat) */
    ADD("WLR_RENDERER=pixman");
    ADD("WLR_RENDERER_ALLOW_SOFTWARE=1");
    ADD("LIBSEAT_BACKEND=builtin");
    ADD("SEATD_VTBOUND=0");
    ADD("WLR_DRM_NO_ATOMIC=1");
    ADD("WLR_NO_HARDWARE_CURSORS=1");
    ADD("XKB_DEFAULT_LAYOUT=us");
    if (access("/dev/input/event0", F_OK) != 0) ADD("WLR_LIBINPUT_NO_DEVICES=1"); /* none yet: start anyway */
    if (with_wayland) ADD("WAYLAND_DISPLAY=wayland-0");
    if (bus && bus[0]) ADD("DBUS_SESSION_BUS_ADDRESS=%s", bus);
    for (int i = 0; i < nenv_extra && k < 38; i++) env[k++] = extra_env[i];
    env[k] = NULL;
    *n = k;
#undef ADD
}

/* Fork + exec `path` as the session user.  join: process group to join (0 = new group/session). */
static pid_t spawn(const struct account *a, const char *path, char *const argv[], int with_wayland, pid_t join)
{
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid) {
        if (join) setpgid(pid, join);
        return pid;
    }
    if (join) setpgid(0, join); else setsid();
    int nul = open("/dev/null", O_RDONLY);
    if (nul >= 0) { dup2(nul, 0); if (nul > 2) close(nul); }
    dup2(logfd, 1);
    dup2(logfd, 2);
    for (int fd = 3; fd < 64; fd++) close(fd);
    struct sigaction dfl = {.sa_handler = SIG_DFL};
    sigaction(SIGTERM, &dfl, NULL);
    sigaction(SIGINT, &dfl, NULL);
    sigaction(SIGPIPE, &dfl, NULL);
    if (setgroups(a->ngroups, a->groups) || setgid(a->gid) || setuid(a->uid)) {
        dprintf(2, "desktop: cannot become %s: %s\n", username, strerror(errno));
        _exit(126);
    }
    if (chdir(a->home) < 0 && chdir("/") < 0) _exit(126);
    umask(022);
    static char *env[48];
    int n = 0;
    char bus[96];
    snprintf(bus, sizeof bus, "unix:path=/run/user/%u/bus", a->uid);
    session_env(a, env, &n, with_wayland, access(bus + 10, F_OK) == 0 ? bus : NULL);
    execve(path, argv, env);
    dprintf(2, "desktop: exec %s: %s\n", path, strerror(errno));
    _exit(127);
}

static void kill_session(void)
{
    if (comp_pgrp > 0) kill(-comp_pgrp, SIGTERM);
    for (int i = 0; i < 20; i++) {
        int alive = 0;
        if (comp.pid > 0 && waitpid(comp.pid, NULL, WNOHANG) == 0) alive = 1; else comp.pid = 0;
        for (int j = 0; j < nauto; j++)
            if (apps[j].pid > 0) { if (waitpid(apps[j].pid, NULL, WNOHANG) == 0) alive = 1; else apps[j].pid = 0; }
        if (!alive) break;
        struct timespec ts = {0, 100000000};
        nanosleep(&ts, NULL);
    }
    if (comp_pgrp > 0) kill(-comp_pgrp, SIGKILL);
    for (int j = 0; j < nauto; j++) { if (apps[j].pid > 0) waitpid(apps[j].pid, NULL, 0); apps[j].pid = 0; }
    if (comp.pid > 0) waitpid(comp.pid, NULL, 0);
    comp.pid = 0;
    comp_pgrp = 0;
}

static void prepare_runtime(const struct account *a)
{
    char p[128];
    mkdir("/run/user", 0755);
    snprintf(p, sizeof p, "/run/user/%u", a->uid);
    mkdir(p, 0700);
    if (chown(p, a->uid, a->gid) < 0) logf_("chown %s: %s", p, strerror(errno));
    chmod(p, 0700);
    mkdir(CTLDIR, 0770);
    gid_t vg;
    if (!group_gid("video", &vg)) chown(CTLDIR, 0, vg);
    chmod(CTLDIR, 0770);
    /* the user's config/cache dirs (the home directory exists from the installer) */
    snprintf(p, sizeof p, "%s/.config", a->home);
    mkdir(p, 0700);
    chown(p, a->uid, a->gid);
    snprintf(p, sizeof p, "%s/.cache", a->home);
    mkdir(p, 0700);
    chown(p, a->uid, a->gid);
    fix_dev_perms();
}

static int file_exists(const char *p) { return access(p, F_OK) == 0; }

/* Run one session until it ends.  Returns 0 if the compositor never came up or died quickly (a crash),
 * 1 if it ran long, 2 if the user asked to stop. */
static int run_session(const struct account *a)
{
    char sock[96];
    snprintf(sock, sizeof sock, "/run/user/%u/wayland-0", a->uid);
    unlink(sock);
    time_t start = time(NULL);
    char *cargv[] = {"pomelo-compositor", NULL};
    snprintf(comp.path, sizeof comp.path, "%s", comp_path);
    comp.pid = spawn(a, comp.path, cargv, 0, 0);
    comp_pgrp = comp.pid;
    if (comp.pid < 0) { logf_("fork failed: %s", strerror(errno)); return 0; }
    logf_("compositor started (pid %d) as %s (uid %u)", (int)comp.pid, username, a->uid);
    int up = 0;
    long tick = 0;
    for (;;) {
        struct timespec ts = {0, 100000000};
        nanosleep(&ts, NULL);
        tick++;
        if (stop_req) { logf_("stop requested"); kill_session(); return 2; }
        if (file_exists(CTLDIR "/stop")) { unlink(CTLDIR "/stop"); logf_("stop requested (ctl)"); kill_session(); return 2; }
        int st;
        pid_t w;
        while ((w = waitpid(-1, &st, WNOHANG)) > 0) {
            if (w == comp.pid) {
                logf_("compositor exited (%s %d) after %ld s", WIFEXITED(st) ? "status" : "signal", WIFEXITED(st) ? WEXITSTATUS(st) : WTERMSIG(st), (long)(time(NULL) - start));
                comp.pid = 0;
                kill_session();
                return (time(NULL) - start >= 20) ? 1 : 0;
            }
            for (int i = 0; i < nauto; i++)
                if (apps[i].pid == w) {
                    apps[i].pid = 0;
                    time_t now = time(NULL);
                    apps[i].fast = (now - apps[i].last < 10) ? apps[i].fast + 1 : 0;
                    logf_("%s exited (%s %d)", apps[i].path, WIFEXITED(st) ? "status" : "signal", WIFEXITED(st) ? WEXITSTATUS(st) : WTERMSIG(st));
                }
        }
        if (!up) {
            if (access(sock, F_OK) == 0) {
                up = 1;
                logf_("compositor socket is up after %ld ms", tick * 100);
                static char dbus_addr_arg[96];
                if (access("/usr/bin/dbus-daemon", X_OK) == 0) {
                    snprintf(dbus_addr_arg, sizeof dbus_addr_arg, "--address=unix:path=/run/user/%u/bus", a->uid);
                    char *dargv[] = {"dbus-daemon", "--session", "--nofork", "--nopidfile", dbus_addr_arg, NULL};
                    pid_t dp = spawn(a, "/usr/bin/dbus-daemon", dargv, 0, comp_pgrp);
                    logf_("dbus-daemon started (pid %d)", (int)dp);
                    struct timespec t2 = {0, 300000000};
                    nanosleep(&t2, NULL);
                }
                for (int i = 0; i < nauto; i++) {
                    snprintf(apps[i].path, sizeof apps[i].path, "%s", autostart[i]);
                    if (access(autostart[i], X_OK) != 0) { logf_("autostart %s: not installed", autostart[i]); apps[i].gaveup = 1; continue; }
                    char *argv[] = {strrchr(autostart[i], '/') + 1, NULL};
                    apps[i].last = time(NULL);
                    apps[i].pid = spawn(a, autostart[i], argv, 1, comp_pgrp);
                    logf_("%s started (pid %d)", autostart[i], (int)apps[i].pid);
                }
            } else if (tick > 600) { /* 60 s without a socket: it hangs */
                logf_("compositor did not create its socket in 60 s, killing it");
                kill_session();
                return 0;
            }
        } else {
            for (int i = 0; i < nauto; i++) {
                struct proc *p = &apps[i];
                if (p->pid || p->gaveup) continue;
                if (p->fast > 5) { logf_("%s keeps dying, not restarted again", p->path); p->gaveup = 1; continue; }
                char *argv[] = {strrchr(p->path, '/') + 1, NULL};
                p->last = time(NULL);
                p->pid = spawn(a, p->path, argv, 1, comp_pgrp);
                logf_("%s restarted (pid %d)", p->path, (int)p->pid);
            }
            if (tick % 20 == 0) fix_dev_perms();
        }
    }
}

static int ctl(const char *what)
{
    if (!strcmp(what, "start") || !strcmp(what, "stop")) {
        char p[64];
        snprintf(p, sizeof p, CTLDIR "/%s", what);
        int fd = open(p, O_WRONLY | O_CREAT | O_NOFOLLOW, 0660);
        if (fd < 0) { fprintf(stderr, "pomelo-desktop-session: %s: %s (is the desktop service running?)\n", p, strerror(errno)); return 1; }
        close(fd);
        return 0;
    }
    if (!strcmp(what, "status")) {
        printf("%s\n", file_exists("/run/user/1000/wayland-0") ? "running" : "not running");
        return 0;
    }
    fprintf(stderr, "usage: pomelo-desktop-session ctl start|stop|status\n");
    return 2;
}

int main(int argc, char **argv)
{
    if (argc >= 3 && !strcmp(argv[1], "ctl")) return ctl(argv[2]);
    if (getuid() != 0) { fprintf(stderr, "pomelo-desktop-session: must run as root (it is an init service)\n"); return 1; }
    mkdir("/var/log", 0755);
    logfd = open(LOGFILE, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW, 0644);
    if (logfd < 0) logfd = 1;
    else if (lseek(logfd, 0, SEEK_END) > (1 << 20)) { /* keep the log bounded */
        rename(LOGFILE, LOGFILE ".1");
        close(logfd);
        logfd = open(LOGFILE, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW, 0644);
        if (logfd < 0) logfd = 1;
    }
    struct sigaction sa = {.sa_handler = on_signal};
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);
    read_conf();
    logf_("mode=%s user=%s", mode, username);
    if (!strcmp(mode, "off")) { logf_("desktop is off: staying on the text console"); return 0; }
    struct account acc;
    if (lookup_account(username, &acc) || acc.uid == 0) { logf_("user %s does not exist (or is root): no desktop", username); return 0; }
    if (access(comp_path, X_OK) != 0) { logf_("%s is not installed: no desktop", comp_path); return 0; }
    prepare_runtime(&acc);
    int want = !strcmp(mode, "autologin");
    int crashes = 0, backoff = 1;
    for (;;) {
        if (stop_req) return 0;
        if (!want) {
            if (file_exists(CTLDIR "/start")) { unlink(CTLDIR "/start"); want = 1; crashes = 0; logf_("start requested (ctl)"); }
            else { struct timespec ts = {0, 500000000}; nanosleep(&ts, NULL); continue; }
        }
        int r = run_session(&acc);
        if (r == 2) { want = 0; if (stop_req) return 0; continue; }
        if (r == 1) { crashes = 0; backoff = 1; }
        else if (++crashes >= 4) {
            logf_("the compositor failed %d times in a row: giving up, the text console stays (see %s)", crashes, LOGFILE);
            return 0;
        }
        logf_("restarting the session in %d s (failure %d of 4)", backoff, crashes);
        for (int i = 0; i < backoff * 10 && !stop_req; i++) { struct timespec ts = {0, 100000000}; nanosleep(&ts, NULL); }
        if (backoff < 16) backoff *= 2;
    }
}
