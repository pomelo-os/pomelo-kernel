/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* pomelo-udevd: a tiny udev for Pomelo.
 *
 * Coldplug: triggers "add" through every device's sysfs `uevent` file, then handles the kernel's
 * uevents (netlink group 1) as they come:
 *   - writes the udev database entry libudev/libinput read (/run/udev/data/c13:64, b8:0, n2, tags
 *     in /run/udev/tags/<tag>/), with the ID_INPUT_* properties of udev's input_id builtin,
 *   - creates /dev/char|block/MAJ:MIN, /dev/input/by-path, /dev/dri/by-path, /dev/disk/by-{uuid,label}
 *     symlinks and removes them again on "remove",
 *   - re-broadcasts the event on the "udev" group (2) in libudev's monitor format, so libudev
 *     monitors (libinput, Weston, wlroots) see hot-plugged devices.
 * Usage: pomelo-udevd [--coldplug-only | --foreground].  By default it settles coldplug, then
 * detaches and keeps handling events.  Not a rule engine: the policy is built in. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/netlink.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define MAXV 64
struct ev {
    char action[16], devpath[PATH_MAX], subsystem[64], devtype[64], devname[128], seqnum[24];
    unsigned maj, min;
    int have_dev;
    char vars[MAXV][320]; /* all KEY=VALUE of the kernel event */
    int nvars;
};

struct props {
    char e[48][160]; /* extra E: lines (KEY=VALUE) */
    int ne;
    char tags[8][32];
    int ntags;
    char links[8][PATH_MAX]; /* relative to /dev */
    int nlinks;
};

static void mkdirs(const char *path)
{
    char buf[PATH_MAX];
    snprintf(buf, sizeof buf, "%s", path);
    for (char *p = buf + 1; *p; p++)
        if (*p == '/') {
            *p = 0;
            mkdir(buf, 0755);
            *p = '/';
        }
    mkdir(buf, 0755);
}

static int slurp(const char *path, char *buf, size_t n)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0)
        return -1;
    ssize_t r = read(fd, buf, n - 1);
    close(fd);
    if (r < 0)
        return -1;
    buf[r] = 0;
    while (r > 0 && (buf[r - 1] == '\n' || buf[r - 1] == ' '))
        buf[--r] = 0;
    return (int)r;
}

static void addp(struct props *p, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void addp(struct props *p, const char *fmt, ...)
{
    if (p->ne >= 48)
        return;
    __builtin_va_list ap;
    __builtin_va_start(ap, fmt);
    vsnprintf(p->e[p->ne++], sizeof p->e[0], fmt, ap);
    __builtin_va_end(ap);
}

static void addtag(struct props *p, const char *t)
{
    if (p->ntags < 8)
        snprintf(p->tags[p->ntags++], sizeof p->tags[0], "%s", t);
}

static void addlink(struct props *p, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void addlink(struct props *p, const char *fmt, ...)
{
    if (p->nlinks >= 8)
        return;
    __builtin_va_list ap;
    __builtin_va_start(ap, fmt);
    vsnprintf(p->links[p->nlinks++], PATH_MAX, fmt, ap);
    __builtin_va_end(ap);
}

/* ---- sysfs readers ---------------------------------------------------------------------------- */

/* Parse a sysfs capability bitmap ("120013", "10000 0 ... ") into 64-bit words, least significant first. */
static void parse_caps(const char *path, unsigned long long *w, int nw)
{
    char buf[512];
    memset(w, 0, nw * sizeof *w);
    if (slurp(path, buf, sizeof buf) <= 0)
        return;
    char *words[64];
    int n = 0;
    for (char *s = strtok(buf, " "); s && n < 64; s = strtok(NULL, " "))
        words[n++] = s;
    for (int i = 0; i < n && i < nw; i++)
        w[i] = strtoull(words[n - 1 - i], NULL, 16);
}

static int bit(const unsigned long long *w, int nw, int b)
{
    return b / 64 < nw && (w[b / 64] >> (b % 64) & 1);
}

static void sysfs_subsystem(const char *syspath, char *out, size_t n)
{
    char p[PATH_MAX], t[PATH_MAX];
    snprintf(p, sizeof p, "%s/subsystem", syspath);
    ssize_t r = readlink(p, t, sizeof t - 1);
    out[0] = 0;
    if (r > 0) {
        t[r] = 0;
        const char *b = strrchr(t, '/');
        snprintf(out, n, "%s", b ? b + 1 : t);
    }
}

/* The first ancestor of `syspath` whose subsystem is `want`; fills `out` with its syspath. */
static int find_parent(const char *syspath, const char *want, char *out, size_t n)
{
    char cur[PATH_MAX], sub[64];
    snprintf(cur, sizeof cur, "%s", syspath);
    for (;;) {
        char *s = strrchr(cur, '/');
        if (!s || s == cur || strcmp(cur, "/sys/devices") == 0)
            return -1;
        *s = 0;
        char u[PATH_MAX];
        snprintf(u, sizeof u, "%s/uevent", cur);
        if (access(u, F_OK) != 0)
            continue;
        sysfs_subsystem(cur, sub, sizeof sub);
        if (strcmp(sub, want) == 0) {
            snprintf(out, n, "%s", cur);
            return 0;
        }
    }
}

static const char *base(const char *p)
{
    const char *b = strrchr(p, '/');
    return b ? b + 1 : p;
}

/* ---- the built-in rules ----------------------------------------------------------------------- */

static void rule_path(const char *syspath, struct props *p, char *id_path, size_t n)
{
    char par[PATH_MAX];
    id_path[0] = 0;
    if (find_parent(syspath, "usb", par, sizeof par) == 0) {
        char pci[PATH_MAX];
        if (find_parent(par, "pci", pci, sizeof pci) == 0)
            snprintf(id_path, n, "pci-%s-usb-0:%s", base(pci), strchr(base(par), '-') ? strchr(base(par), '-') + 1 : base(par));
        else
            snprintf(id_path, n, "usb-%s", base(par));
    } else if (find_parent(syspath, "pci", par, sizeof par) == 0) {
        snprintf(id_path, n, "pci-%s", base(par));
    } else if (strstr(syspath, "/virtual/")) {
        return;
    } else if (find_parent(syspath, "platform", par, sizeof par) == 0) {
        snprintf(id_path, n, "platform-%s", base(par));
    }
    if (id_path[0])
        addp(p, "ID_PATH=%s", id_path);
    if (id_path[0]) {
        char tag[160];
        snprintf(tag, sizeof tag, "%s", id_path);
        for (char *c = tag; *c; c++)
            if (!((*c >= '0' && *c <= '9') || (*c >= 'a' && *c <= 'z') || (*c >= 'A' && *c <= 'Z') || *c == '-' || *c == '.'))
                *c = '_';
        addp(p, "ID_PATH_TAG=%s", tag);
    }
}

/* udev's input_id builtin on the capabilities of the input device (the parent of eventN). */
static void rule_input(const char *syspath, const char *id_path, struct props *p, const char *devname)
{
    char par[PATH_MAX], f[PATH_MAX];
    snprintf(par, sizeof par, "%s", syspath);
    char *s = strrchr(par, '/');
    if (!s)
        return;
    *s = 0;
    unsigned long long ev[1], key[12], rel[1], abs[1], props[1];
    snprintf(f, sizeof f, "%s/capabilities/ev", par);
    parse_caps(f, ev, 1);
    snprintf(f, sizeof f, "%s/capabilities/key", par);
    parse_caps(f, key, 12);
    snprintf(f, sizeof f, "%s/capabilities/rel", par);
    parse_caps(f, rel, 1);
    snprintf(f, sizeof f, "%s/capabilities/abs", par);
    parse_caps(f, abs, 1);
    snprintf(f, sizeof f, "%s/properties", par);
    parse_caps(f, props, 1);
    int is_key = 0, is_kbd = 0, is_mouse = 0, is_pad = 0, is_ts = 0, is_tablet = 0, is_joy = 0;
    int has_ev_key = bit(ev, 1, 1), has_rel = bit(ev, 1, 2), has_abs = bit(ev, 1, 3);
    if (has_ev_key) {
        for (int i = 0; i < 0x100; i++)
            if (bit(key, 12, i)) {
                is_key = 1;
                break;
            }
        is_kbd = (key[0] & 0xfffffffeULL) == 0xfffffffeULL; /* every key from ESC to D */
    }
    if (has_abs && bit(abs, 1, 0) && bit(abs, 1, 1)) {
        if (bit(key, 12, 0x14b) || bit(key, 12, 0x140))
            is_tablet = 1;
        else if (bit(key, 12, 0x145) && !bit(key, 12, 0x140))
            is_pad = 1;
        else if (bit(key, 12, 0x110))
            is_mouse = 1;
        else if (bit(key, 12, 0x14a))
            is_ts = 1;
        else if (bit(key, 12, 0x120) || bit(key, 12, 0x130))
            is_joy = 1;
    }
    if (has_rel && bit(rel, 1, 0) && bit(rel, 1, 1) && bit(key, 12, 0x110))
        is_mouse = 1;
    if (!(is_key || is_kbd || is_mouse || is_pad || is_ts || is_tablet || is_joy) && !has_ev_key && !has_rel && !has_abs)
        return;
    addp(p, "ID_INPUT=1");
    if (is_key)
        addp(p, "ID_INPUT_KEY=1");
    if (is_kbd)
        addp(p, "ID_INPUT_KEYBOARD=1");
    if (is_mouse)
        addp(p, "ID_INPUT_MOUSE=1");
    if (is_pad)
        addp(p, "ID_INPUT_TOUCHPAD=1");
    if (is_ts)
        addp(p, "ID_INPUT_TOUCHSCREEN=1");
    if (is_tablet)
        addp(p, "ID_INPUT_TABLET=1");
    if (is_joy)
        addp(p, "ID_INPUT_JOYSTICK=1");
    addtag(p, "seat");
    addp(p, "ID_SEAT=seat0");
    if (id_path && id_path[0] && strncmp(devname, "input/event", 11) == 0)
        addlink(p, "input/by-path/%s-event-%s", id_path, is_kbd ? "kbd" : is_mouse ? "mouse" : is_joy ? "joystick" : "event");
}

static void rule_drm(const char *devname, const char *id_path, struct props *p)
{
    if (strncmp(devname, "dri/card", 8) == 0) {
        addtag(p, "seat");
        addtag(p, "master-of-seat");
        addp(p, "ID_SEAT=seat0");
        if (id_path[0])
            addlink(p, "dri/by-path/%s-card", id_path);
    } else if (strncmp(devname, "dri/renderD", 11) == 0 && id_path[0]) {
        addlink(p, "dri/by-path/%s-render", id_path);
    }
}

static void rule_block(const char *devname, struct props *p)
{
    char line[512];
    FILE *f = fopen("/proc/fsprobe", "r");
    if (!f)
        return;
    char want[160];
    snprintf(want, sizeof want, "/dev/%s:", devname);
    while (fgets(line, sizeof line, f)) {
        if (strncmp(line, want, strlen(want)) != 0)
            continue;
        const char *k;
        char val[160];
        const char *keys[][2] = {{"UUID", "ID_FS_UUID"}, {"LABEL", "ID_FS_LABEL"}, {"TYPE", "ID_FS_TYPE"}, {"PARTUUID", "ID_PART_ENTRY_UUID"}, {"PARTLABEL", "ID_PART_ENTRY_NAME"}};
        for (unsigned i = 0; i < sizeof keys / sizeof keys[0]; i++) {
            char pat[32];
            snprintf(pat, sizeof pat, " %s=\"", keys[i][0]);
            k = strstr(line, pat);
            if (!k)
                continue;
            k += strlen(pat);
            const char *e = strchr(k, '"');
            if (!e || (size_t)(e - k) >= sizeof val)
                continue;
            memcpy(val, k, e - k);
            val[e - k] = 0;
            addp(p, "%s=%s", keys[i][1], val);
            /* the value comes from the (untrusted) disk: it must stay one path component */
            for (char *c = val; *c; c++)
                if (*c == '/' || *c == ' ' || (unsigned char)*c < 0x20)
                    *c = '_';
            if (!strcmp(val, ".") || !strcmp(val, ".."))
                continue;
            if (i == 0)
                addlink(p, "disk/by-uuid/%s", val);
            if (i == 1)
                addlink(p, "disk/by-label/%s", val);
        }
        break;
    }
    fclose(f);
}

/* ---- database --------------------------------------------------------------------------------- */

static void db_name(const struct ev *e, const char *syspath, char *out, size_t n)
{
    if (e->have_dev)
        snprintf(out, n, "%c%u:%u", strcmp(e->subsystem, "block") == 0 ? 'b' : 'c', e->maj, e->min);
    else if (strcmp(e->subsystem, "net") == 0) {
        char f[PATH_MAX], v[32];
        snprintf(f, sizeof f, "%s/ifindex", syspath);
        snprintf(out, n, "n%s", slurp(f, v, sizeof v) > 0 ? v : "0");
    } else
        snprintf(out, n, "+%s:%s", e->subsystem, base(e->devpath));
}

static void remove_links_of(const char *dbfile)
{
    FILE *f = fopen(dbfile, "r");
    char line[PATH_MAX + 8];
    if (!f)
        return;
    while (fgets(line, sizeof line, f)) {
        if (line[0] == 'S' && line[1] == ':') {
            line[strcspn(line, "\n")] = 0;
            char p[PATH_MAX + 8];
            snprintf(p, sizeof p, "/dev/%s", line + 2);
            unlink(p);
        }
    }
    fclose(f);
}

static void db_remove(const struct ev *e, const char *syspath)
{
    char name[96], path[160];
    db_name(e, syspath, name, sizeof name);
    snprintf(path, sizeof path, "/run/udev/data/%s", name);
    remove_links_of(path);
    unlink(path);
    DIR *d = opendir("/run/udev/tags");
    struct dirent *de;
    while (d && (de = readdir(d))) {
        if (de->d_name[0] == '.')
            continue;
        char t[300];
        snprintf(t, sizeof t, "/run/udev/tags/%s/%s", de->d_name, name);
        unlink(t);
    }
    if (d)
        closedir(d);
    if (e->have_dev) {
        char l[64];
        snprintf(l, sizeof l, "/dev/%s/%u:%u", strcmp(e->subsystem, "block") == 0 ? "block" : "char", e->maj, e->min);
        unlink(l);
    }
}

static void make_link(const char *target_node, const char *link)
{
    char path[PATH_MAX + 8], rel[PATH_MAX + 16], up[PATH_MAX] = "";
    snprintf(path, sizeof path, "/dev/%s", link);
    mkdirs(path); /* creates the final component as a directory ... */
    rmdir(path);  /* ... which is not wanted */
    for (const char *c = link; *c; c++)
        if (*c == '/')
            strcat(up, "../");
    snprintf(rel, sizeof rel, "%s%s", up, target_node);
    unlink(path);
    if (symlink(rel, path) != 0)
        fprintf(stderr, "pomelo-udevd: symlink %s: %s\n", path, strerror(errno));
}

static void db_write(const struct ev *e, const char *syspath, const struct props *p)
{
    char name[96], path[160];
    db_name(e, syspath, name, sizeof name);
    mkdirs("/run/udev/data");
    snprintf(path, sizeof path, "/run/udev/data/%s", name);
    FILE *f = fopen(path, "w");
    if (!f)
        return;
    for (int i = 0; i < p->nlinks; i++)
        fprintf(f, "S:%s\n", p->links[i]);
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    fprintf(f, "I:%llu\n", (unsigned long long)ts.tv_sec * 1000000ULL + ts.tv_nsec / 1000 + 1);
    for (int i = 0; i < p->ne; i++)
        fprintf(f, "E:%s\n", p->e[i]);
    if (p->ntags) {
        fputs("E:TAGS=:", f);
        for (int i = 0; i < p->ntags; i++)
            fprintf(f, "%s:", p->tags[i]);
        fputs("\nE:CURRENT_TAGS=:", f);
        for (int i = 0; i < p->ntags; i++)
            fprintf(f, "%s:", p->tags[i]);
        fputs("\n", f);
    }
    for (int i = 0; i < p->ntags; i++)
        fprintf(f, "G:%s\n", p->tags[i]);
    for (int i = 0; i < p->ntags; i++)
        fprintf(f, "Q:%s\n", p->tags[i]);
    fputs("V:1\n", f);
    fclose(f);
    for (int i = 0; i < p->ntags; i++) {
        char t[300];
        snprintf(t, sizeof t, "/run/udev/tags/%s", p->tags[i]);
        mkdirs(t);
        snprintf(t, sizeof t, "/run/udev/tags/%s/%s", p->tags[i], name);
        close(open(t, O_WRONLY | O_CREAT, 0644));
    }
    if (e->have_dev) {
        char l[64], target[160];
        snprintf(l, sizeof l, "%s/%u:%u", strcmp(e->subsystem, "block") == 0 ? "block" : "char", e->maj, e->min);
        snprintf(target, sizeof target, "%s", e->devname);
        /* /dev/char/M:m -> ../name */
        make_link(target, l);
    }
    for (int i = 0; i < p->nlinks; i++)
        make_link(e->devname, p->links[i]);
}

static void process(const struct ev *e, struct props *p)
{
    char syspath[PATH_MAX + 8], id_path[160] = "";
    snprintf(syspath, sizeof syspath, "/sys%s", e->devpath);
    if (strcmp(e->action, "remove") == 0) {
        db_remove(e, syspath);
        return;
    }
    if (e->subsystem[0]) {
        if (strcmp(e->subsystem, "input") == 0 || strcmp(e->subsystem, "drm") == 0)
            rule_path(syspath, p, id_path, sizeof id_path);
        if (strcmp(e->subsystem, "input") == 0 && strncmp(e->devname, "input/event", 11) == 0)
            rule_input(syspath, id_path, p, e->devname);
        else if (strcmp(e->subsystem, "drm") == 0)
            rule_drm(e->devname, id_path, p);
        else if (strcmp(e->subsystem, "block") == 0)
            rule_block(e->devname, p);
        db_write(e, syspath, p);
    }
}

/* ---- events ------------------------------------------------------------------------------------ */

static int parse_event(const char *buf, size_t len, struct ev *e)
{
    memset(e, 0, sizeof *e);
    size_t off = 0;
    const char *at = memchr(buf, '@', len);
    if (!at)
        return -1;
    off = strnlen(buf, len) + 1;
    while (off < len) {
        const char *kv = buf + off;
        size_t l = strnlen(kv, len - off);
        const char *eq = memchr(kv, '=', l);
        if (eq && e->nvars < MAXV && l < sizeof e->vars[0]) {
            memcpy(e->vars[e->nvars], kv, l);
            e->vars[e->nvars++][l] = 0;
            size_t kl = eq - kv;
            const char *v = eq + 1;
#define K(name, dst) if (kl == strlen(name) && !memcmp(kv, name, kl)) snprintf(dst, sizeof dst, "%s", v)
            K("ACTION", e->action);
            K("DEVPATH", e->devpath);
            K("SUBSYSTEM", e->subsystem);
            K("DEVTYPE", e->devtype);
            K("DEVNAME", e->devname);
            K("SEQNUM", e->seqnum);
            if (kl == 5 && !memcmp(kv, "MAJOR", 5))
                e->maj = atoi(v), e->have_dev = 1;
            if (kl == 5 && !memcmp(kv, "MINOR", 5))
                e->min = atoi(v);
        }
        off += l + 1;
    }
    return e->devpath[0] && e->action[0] ? 0 : -1;
}

static unsigned hash32(const char *s)
{
    unsigned h = 5381; /* the exact value is only used for the (unused) kernel-side filter */
    while (*s)
        h = h * 33 + (unsigned char)*s++;
    return h;
}

static void forward(int sock, const struct ev *e, const struct props *p)
{
    char msg[8192], props[7168];
    size_t n = 0;
    for (int i = 0; i < e->nvars; i++) {
        size_t l = strlen(e->vars[i]) + 1;
        if (n + l > sizeof props - 512)
            break;
        memcpy(props + n, e->vars[i], l);
        n += l;
    }
    char extra[PATH_MAX];
    int has_db = e->subsystem[0] != 0;
    if (has_db && strcmp(e->action, "remove") != 0) {
        for (int i = 0; i < p->ne && n < sizeof props - 512; i++) {
            int l = snprintf(extra, sizeof extra, "%s", p->e[i]) + 1;
            memcpy(props + n, extra, l);
            n += l;
        }
        if (p->ntags) {
            int l = snprintf(extra, sizeof extra, "TAGS=:") ;
            for (int i = 0; i < p->ntags; i++)
                l += snprintf(extra + l, sizeof extra - l, "%s:", p->tags[i]);
            memcpy(props + n, extra, l + 1);
            n += l + 1;
        }
        int l = snprintf(extra, sizeof extra, "USEC_INITIALIZED=1") + 1;
        memcpy(props + n, extra, l);
        n += l;
    }
    memcpy(msg, "libudev\0", 8);
    unsigned hdr[8] = {htonl(0xfeedcafe), 40, 40, (unsigned)n, htonl(hash32(e->subsystem)), htonl(hash32(e->devtype)), 0xffffffff, 0xffffffff};
    /* prefix(8) + magic + header_size + properties_off + properties_len + 4 filter words = 40 bytes */
    memcpy(msg + 8, hdr, sizeof hdr);
    memcpy(msg + 40, props, n);
    struct sockaddr_nl to = {.nl_family = AF_NETLINK, .nl_groups = 2};
    sendto(sock, msg, 40 + n, 0, (struct sockaddr *)&to, sizeof to);
}

static void handle_event(int sock, const char *buf, size_t len)
{
    struct ev *e = malloc(sizeof *e);
    struct props *p = calloc(1, sizeof *p);
    if (e && p && parse_event(buf, len, e) == 0) {
        process(e, p);
        forward(sock, e, p);
    }
    free(e);
    free(p);
}

static int drain(int sock, int timeout_ms, int *count)
{
    struct pollfd pf = {.fd = sock, .events = POLLIN};
    char buf[16384];
    int got = 0;
    while (poll(&pf, 1, timeout_ms) > 0) {
        struct sockaddr_nl from;
        socklen_t fl = sizeof from;
        ssize_t r = recvfrom(sock, buf, sizeof buf, MSG_DONTWAIT, (struct sockaddr *)&from, &fl);
        if (r < 0) {
            if (errno == EAGAIN || errno == ENOBUFS || errno == EINTR)
                continue;
            return -1;
        }
        if (from.nl_pid != 0)
            continue; /* not from the kernel */
        handle_event(sock, buf, (size_t)r);
        got++;
        timeout_ms = timeout_ms > 0 ? timeout_ms : 0;
    }
    if (count)
        *count += got;
    return got;
}

static int trigger(const char *dirpath, const char *entry)
{
    char p[PATH_MAX], rp[PATH_MAX];
    snprintf(p, sizeof p, "%s/%s", dirpath, entry);
    if (!realpath(p, rp))
        return 0;
    strncat(rp, "/uevent", sizeof rp - strlen(rp) - 1);
    int fd = open(rp, O_WRONLY);
    if (fd < 0)
        return 0;
    int ok = write(fd, "add", 3) == 3;
    close(fd);
    return ok;
}

/* Trigger "add" on every device below `dir` (a directory with a uevent file is a device). */
static int trigger_tree(int sock, const char *dir, int depth, int *handled)
{
    char u[PATH_MAX + 16];
    int n = 0;
    snprintf(u, sizeof u, "%.4000s/uevent", dir);
    int fd = open(u, O_WRONLY);
    if (fd >= 0) {
        n += write(fd, "add", 3) == 3;
        close(fd);
        drain(sock, 0, handled); /* keep the socket queue short */
    }
    if (depth >= 16)
        return n;
    DIR *d = opendir(dir);
    struct dirent *de;
    while (d && (de = readdir(d))) {
        if (de->d_name[0] == '.' || de->d_type != DT_DIR)
            continue;
        char sub[PATH_MAX];
        snprintf(sub, sizeof sub, "%.4000s/%.200s", dir, de->d_name);
        n += trigger_tree(sock, sub, depth + 1, handled);
    }
    if (d)
        closedir(d);
    return n;
}

static void coldplug(int sock)
{
    int handled = 0;
    int total = trigger_tree(sock, "/sys/devices", 0, &handled);
    for (int tries = 0; handled < total && tries < 50; tries++)
        drain(sock, 100, &handled);
    printf("pomelo-udevd: coldplug: %d device(s) triggered, %d event(s) handled\n", total, handled);
}

int main(int argc, char **argv)
{
    int only = 0, fg = 0;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--coldplug-only"))
            only = 1;
        else if (!strcmp(argv[i], "--foreground"))
            fg = 1;
    }
    mkdirs("/run/udev/data");
    mkdirs("/run/udev/tags");
    mkdirs("/run/udev/links");
    mkdir("/dev/char", 0755);
    mkdir("/dev/block", 0755);
    setvbuf(stdout, NULL, _IOLBF, 0);
    int sock = socket(AF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC, NETLINK_KOBJECT_UEVENT);
    if (sock < 0) {
        perror("pomelo-udevd: netlink");
        return 1;
    }
    int rcv = 1 << 20;
    setsockopt(sock, SOL_SOCKET, SO_RCVBUFFORCE, &rcv, sizeof rcv);
    struct sockaddr_nl sa = {.nl_family = AF_NETLINK, .nl_groups = 1};
    if (bind(sock, (struct sockaddr *)&sa, sizeof sa) != 0) {
        perror("pomelo-udevd: bind");
        return 1;
    }
    coldplug(sock);
    if (only)
        return 0;
    if (!fg) {
        pid_t pid = fork();
        if (pid < 0)
            return 1;
        if (pid > 0)
            return 0;
        setsid();
    }
    signal(SIGPIPE, SIG_IGN);
    for (;;) {
        if (drain(sock, 1000, NULL) < 0)
            sleep(1);
    }
}
