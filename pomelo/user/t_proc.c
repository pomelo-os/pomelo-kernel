/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* The synthetic /proc tree.
 *
 * Pomelo provides a subset of Linux's /proc; only that subset is read here, and
 * only fields both kernels are expected to get right are asserted (pid, comm,
 * state, ppid in stat/status; start-end/perms/offset/path in maps). */
#define _GNU_SOURCE
#include "test.h"
#include <ctype.h>
#include <dirent.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/times.h>
#include <sys/vfs.h>

static char self_exe[PATH_MAX];

/* Whole (small) file into buf, NUL-terminated; returns the length or -1. */
static ssize_t slurp(const char *path, char *buf, size_t cap)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0)
        return -1;
    ssize_t n = read_all(fd, buf, cap - 1);
    close(fd);
    if (n >= 0)
        buf[n] = 0;
    return n;
}

static ssize_t link_of(const char *path, char *buf, size_t cap)
{
    ssize_t n = readlink(path, buf, cap - 1);
    if (n >= 0)
        buf[n] = 0;
    return n;
}

/* "Key:   value" from a status/meminfo style file; returns the value or NULL. */
static const char *field(const char *text, const char *key)
{
    static char val[128];
    size_t klen = strlen(key);
    for (const char *line = text; line && *line; line = strchr(line, '\n') ? strchr(line, '\n') + 1 : NULL) {
        if (strncmp(line, key, klen) == 0 && line[klen] == ':') {
            const char *v = line + klen + 1;
            while (*v == ' ' || *v == '\t')
                v++;
            size_t n = strcspn(v, "\n");
            snprintf(val, sizeof val, "%.*s", (int)n, v);
            return val;
        }
    }
    return NULL;
}

/* Parse /proc/<pid>/stat: "pid (comm) state ppid ...". comm may contain spaces. */
static int parse_stat(const char *path, int *pid, char *comm, size_t comm_cap, char *state, int *ppid)
{
    char buf[1024];
    if (slurp(path, buf, sizeof buf) <= 0)
        return -1;
    char *open_p = strchr(buf, '('), *close_p = strrchr(buf, ')');
    if (!open_p || !close_p || close_p < open_p)
        return -1;
    *pid = atoi(buf);
    snprintf(comm, comm_cap, "%.*s", (int)(close_p - open_p - 1), open_p + 1);
    return sscanf(close_p + 1, " %c %d", state, ppid) == 2 ? 0 : -1;
}

static void test_identity(char **argv, int argc)
{
    char buf[4096], want[64], comm[64], state = 0;
    int pid = 0, ppid = 0;
    struct stat st;

    CHECK(stat("/proc", &st) == 0 && S_ISDIR(st.st_mode));
    CHECK(lstat("/proc/self", &st) == 0 && S_ISLNK(st.st_mode));
    snprintf(want, sizeof want, "%d", (int)getpid());
    CHECK(link_of("/proc/self", buf, sizeof buf) > 0 && strcmp(buf, want) == 0);
    CHECK(stat("/proc/self", &st) == 0 && S_ISDIR(st.st_mode));

    /* exe: the path this binary was started from. */
    CHECK(link_of("/proc/self/exe", buf, sizeof buf) > 0 && strcmp(buf, self_exe) == 0);
    if (strcmp(buf, self_exe) != 0)
        printf("t_proc: /proc/self/exe -> \"%s\", expected \"%s\"\n", buf, self_exe);
    snprintf(want, sizeof want, "/proc/%d/exe", (int)getpid());
    CHECK(link_of(want, buf, sizeof buf) > 0 && strcmp(buf, self_exe) == 0);    /* by number too */

    /* cmdline: the arguments, each followed by a NUL. */
    char expect[1024];
    size_t elen = 0;
    for (int i = 0; i < argc; i++) {
        size_t l = strlen(argv[i]) + 1;
        memcpy(expect + elen, argv[i], l);
        elen += l;
    }
    int fd = open("/proc/self/cmdline", O_RDONLY);
    REQUIRE(fd >= 0);
    ssize_t n = read_all(fd, buf, sizeof buf);
    close(fd);
    CHECK(n == (ssize_t)elen && memcmp(buf, expect, elen) == 0);

    CHECK(slurp("/proc/self/comm", buf, sizeof buf) > 0 && strcmp(buf, "t_proc\n") == 0);
    /* TIOCSTI is root-only: su (shadow) reads this to decide whether to drop the controlling terminal (job control of `sudo su -`) */
    CHECK(slurp("/proc/sys/dev/tty/legacy_tiocsti", buf, sizeof buf) > 0 && strcmp(buf, "0\n") == 0);

    CHECK(parse_stat("/proc/self/stat", &pid, comm, sizeof comm, &state, &ppid) == 0);
    CHECK(pid == getpid() && strcmp(comm, "t_proc") == 0 && state == 'R' && ppid == getppid());

    CHECK(slurp("/proc/self/status", buf, sizeof buf) > 0);
    const char *v = field(buf, "Name");
    CHECK(v && strcmp(v, "t_proc") == 0);
    v = field(buf, "Pid");
    CHECK(v && atoi(v) == getpid());
    v = field(buf, "PPid");
    CHECK(v && atoi(v) == getppid());
    v = field(buf, "State");
    CHECK(v && v[0] == 'R');

    /* cwd follows chdir(). */
    char old[PATH_MAX];
    REQUIRE(getcwd(old, sizeof old) != NULL);
    CHECK(chdir("/tmp") == 0);
    CHECK(link_of("/proc/self/cwd", buf, sizeof buf) > 0 && strcmp(buf, "/tmp") == 0);
    CHECK(chdir(old) == 0);
    CHECK(link_of("/proc/self/cwd", buf, sizeof buf) > 0 && strcmp(buf, old) == 0);

    /* Reading in small pieces and seeking back gives a consistent file. */
    static char a[8192], b[8192];
    size_t alen = 0;
    fd = open("/proc/self/status", O_RDONLY);
    REQUIRE(fd >= 0);
    while (alen + 7 < sizeof a && (n = read(fd, a + alen, 7)) > 0)
        alen += (size_t)n;
    a[alen] = 0;
    CHECK(lseek(fd, 0, SEEK_SET) == 0);
    n = read_all(fd, b, sizeof b - 1);
    close(fd);
    CHECK(alen > 20 && field(a, "Pid") && atoi(field(a, "Pid")) == getpid());
    CHECK(n == (ssize_t)alen);                              /* same length both times */
    errno = 0;
    CHECK(open("/proc/self/no-such-entry", O_RDONLY) == -1 && errno == ENOENT);
    errno = 0;
    CHECK(open("/proc/999999999/stat", O_RDONLY) == -1 && errno == ENOENT);
    errno = 0;
    CHECK(mkdir("/proc/t_proc-dir", 0755) == -1 && errno != 0);     /* not a place to create things */
}

struct map { unsigned long start, end, off; char perms[8]; char path[256]; };

static int find_map(const char *maps, unsigned long addr, struct map *out)
{
    for (const char *line = maps; line && *line; line = strchr(line, '\n') ? strchr(line, '\n') + 1 : NULL) {
        struct map m;
        char dev[32];
        unsigned long ino;
        char one[512];                                      /* this line only, without its newline */
        snprintf(one, sizeof one, "%.*s", (int)strcspn(line, "\n"), line);
        m.path[0] = 0;
        int got = sscanf(one, "%lx-%lx %7s %lx %31s %lu %255[^\n]", &m.start, &m.end, m.perms, &m.off, dev, &ino,
                         m.path);
        if (got < 6)
            continue;
        if (addr >= m.start && addr < m.end) {
            *out = m;
            return 1;
        }
    }
    return 0;
}

static int g_data = 7;

static void test_maps(void)
{
    static char maps[65536];
    struct map m;
    int on_stack = 1, lines = 0, wx = 0, bad = 0;
    char *heap = malloc(64), fpath[64];
    REQUIRE(heap != NULL);

    void *anon = mmap(NULL, 3 * 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    snprintf(fpath, sizeof fpath, "/tmp/t_proc.%d.map", (int)getpid());
    int fd = open(fpath, O_CREAT | O_RDWR | O_TRUNC, 0644);
    REQUIRE(anon != MAP_FAILED && fd >= 0 && ftruncate(fd, 3 * 4096) == 0);
    void *file = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, fd, 2 * 4096);
    void *shared = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    void *none = mmap(NULL, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    REQUIRE(file != MAP_FAILED && shared != MAP_FAILED && none != MAP_FAILED);

    REQUIRE(slurp("/proc/self/maps", maps, sizeof maps) > 0);
    /* Every line is well-formed, ranges are page-aligned and ascending, nothing is W+X. */
    unsigned long prev_end = 0;
    for (const char *line = maps; *line; line = strchr(line, '\n') + 1) {
        unsigned long s, e, off;
        char perms[8];
        if (!strchr(line, '\n')) {
            bad++;
            break;
        }
        if (sscanf(line, "%lx-%lx %7s %lx", &s, &e, perms, &off) != 4 || strlen(perms) != 4 || s >= e ||
            (s & 4095) || (e & 4095) || s < prev_end) {
            bad++;
            continue;
        }
        if (strncmp(line + strcspn(line, "[\n"), "[vsyscall]", 10) != 0)
            prev_end = e;
        bad += !(strchr("r-", perms[0]) && strchr("w-", perms[1]) && strchr("x-", perms[2]) && strchr("ps", perms[3]));
        wx += perms[1] == 'w' && perms[2] == 'x';
        lines++;
    }
    CHECK(bad == 0 && lines >= 5);
    CHECK(wx == 0);

    /* The stack: read-write, never executable. */
    CHECK(find_map(maps, (unsigned long)&on_stack, &m) && strncmp(m.perms, "rw-p", 4) == 0);
    /* The heap. */
    CHECK(find_map(maps, (unsigned long)heap, &m) && strncmp(m.perms, "rw-p", 4) == 0);
    /* Program text: read+exec, not writable, backed by this very binary. */
    CHECK(find_map(maps, (unsigned long)test_maps, &m) && strncmp(m.perms, "r-xp", 4) == 0);
    CHECK(strcmp(m.path, self_exe) == 0);
    if (strcmp(m.path, self_exe) != 0)
        printf("t_proc: text mapping path \"%s\", expected \"%s\"\n", m.path, self_exe);
    /* Initialised data: writable, private, same file. */
    CHECK(find_map(maps, (unsigned long)&g_data, &m) && strncmp(m.perms, "rw-p", 4) == 0);
    CHECK(strcmp(m.path, self_exe) == 0);
    /* Our own mappings, with the protection, sharing mode, offset and path we asked for. */
    CHECK(find_map(maps, (unsigned long)anon + 4096, &m) && strncmp(m.perms, "rw-p", 4) == 0 && m.path[0] == 0);
    CHECK(find_map(maps, (unsigned long)file, &m) && strncmp(m.perms, "r--p", 4) == 0);
    CHECK(m.off == 2 * 4096 && strcmp(m.path, fpath) == 0);
    CHECK(m.start == (unsigned long)file && m.end == (unsigned long)file + 4096);
    CHECK(find_map(maps, (unsigned long)shared, &m) && strncmp(m.perms, "rw-s", 4) == 0);
    CHECK(m.off == 0 && strcmp(m.path, fpath) == 0);
    CHECK(find_map(maps, (unsigned long)none, &m) && strncmp(m.perms, "---p", 4) == 0);

    /* The file tracks changes: mprotect and munmap show up on the next read. */
    CHECK(mprotect((char *)anon + 4096, 4096, PROT_READ) == 0);
    CHECK(munmap(file, 4096) == 0 && munmap(none, 4096) == 0);
    REQUIRE(slurp("/proc/self/maps", maps, sizeof maps) > 0);
    CHECK(find_map(maps, (unsigned long)anon + 4096, &m) && strncmp(m.perms, "r--p", 4) == 0);
    CHECK(m.start == (unsigned long)anon + 4096 && m.end == (unsigned long)anon + 2 * 4096);    /* split */
    CHECK(find_map(maps, (unsigned long)anon, &m) && strncmp(m.perms, "rw-p", 4) == 0);
    CHECK(!find_map(maps, (unsigned long)file, &m) || m.start != (unsigned long)file || strcmp(m.path, fpath) != 0);

    munmap(anon, 3 * 4096);
    munmap(shared, 4096);
    close(fd);
    CHECK(unlink(fpath) == 0);
    free(heap);
}

static void test_fds(void)
{
    char path[64], target[PATH_MAX], fpath[64];
    unsigned char listed[1024] = { 0 }, open_now[1024] = { 0 };
    int p[2], sv[2];

    snprintf(fpath, sizeof fpath, "/tmp/t_proc.%d.file", (int)getpid());
    int file = open(fpath, O_CREAT | O_RDWR | O_TRUNC, 0644);
    int efd = eventfd(0, 0);
    int hi = fcntl(file, F_DUPFD, 200);                     /* a gap in the numbering */
    REQUIRE(file >= 0 && efd >= 0 && hi >= 200 && pipe(p) == 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);

    /* The listing shows exactly the descriptors that are open (which, while we
     * are listing, includes the directory stream itself). */
    DIR *d = opendir("/proc/self/fd");
    REQUIRE(d != NULL);
    for (int fd = 0; fd < 1024; fd++)
        open_now[fd] = fcntl(fd, F_GETFD) != -1;
    struct dirent *e;
    int extra = 0;
    while ((e = readdir(d))) {
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, ".."))
            continue;
        char *end;
        long n = strtol(e->d_name, &end, 10);
        if (*end || n < 0 || n >= 1024)
            extra++;
        else
            listed[n]++;
    }
    int mismatch = 0;
    for (int fd = 0; fd < 1024; fd++)
        if (listed[fd] != open_now[fd]) {
            mismatch++;
            printf("t_proc: fd %d: open=%d, listed %d time(s) in /proc/self/fd\n", fd, open_now[fd], listed[fd]);
        }
    CHECK(mismatch == 0 && extra == 0);
    CHECK(listed[file] && listed[hi] && listed[p[0]] && listed[sv[1]] && listed[dirfd(d)] && !listed[hi - 1]);
    closedir(d);

    /* Each entry is a symlink describing the open file. */
    struct stat st;
    snprintf(path, sizeof path, "/proc/self/fd/%d", file);
    CHECK(lstat(path, &st) == 0 && S_ISLNK(st.st_mode));
    CHECK(link_of(path, target, sizeof target) > 0 && strcmp(target, fpath) == 0);
    snprintf(path, sizeof path, "/proc/self/fd/%d", hi);
    CHECK(link_of(path, target, sizeof target) > 0 && strcmp(target, fpath) == 0);
    snprintf(path, sizeof path, "/proc/self/fd/%d", p[0]);
    CHECK(link_of(path, target, sizeof target) > 0 && strncmp(target, "pipe:[", 6) == 0);
    snprintf(path, sizeof path, "/proc/self/fd/%d", sv[0]);
    CHECK(link_of(path, target, sizeof target) > 0 && strncmp(target, "socket:[", 8) == 0);
    snprintf(path, sizeof path, "/proc/self/fd/%d", efd);
    CHECK(link_of(path, target, sizeof target) > 0 && strncmp(target, "anon_inode:", 11) == 0);
    /* Opening through the link reaches the same file. */
    CHECK(write(file, "via fd", 6) == 6);
    snprintf(path, sizeof path, "/proc/self/fd/%d", file);
    int again = open(path, O_RDONLY);
    CHECK(again >= 0);
    if (again >= 0) {
        CHECK(read(again, target, sizeof target) == 6 && memcmp(target, "via fd", 6) == 0);
        close(again);
    }
    /* Closed descriptors disappear. */
    close(hi);
    snprintf(path, sizeof path, "/proc/self/fd/%d", hi);
    errno = 0;
    CHECK(link_of(path, target, sizeof target) == -1 && errno == ENOENT);
    close(file), close(efd), close(p[0]), close(p[1]), close(sv[0]), close(sv[1]);
    CHECK(unlink(fpath) == 0);
}

static long kb(const char *text, const char *key)
{
    const char *v = field(text, key);
    if (!v || !strstr(v, "kB"))
        return -1;
    return atol(v);
}

static void test_system(void)
{
    static char buf[65536];
    struct utsname u;
    REQUIRE(uname(&u) == 0);

    REQUIRE(slurp("/proc/meminfo", buf, sizeof buf) > 0);
    long total = kb(buf, "MemTotal"), freek = kb(buf, "MemFree"), avail = kb(buf, "MemAvailable");
    CHECK(total >= 16 * 1024);                              /* at least 16 MiB of RAM */
    CHECK(freek > 0 && freek <= total);
    CHECK(avail > 0 && avail <= total);
    if (!(total >= 16 * 1024 && freek > 0 && freek <= total && avail > 0 && avail <= total))
        printf("t_proc: meminfo MemTotal=%ld MemFree=%ld MemAvailable=%ld kB\n", total, freek, avail);
    /* Allocating and touching memory is visible as less MemAvailable/MemFree... roughly;
     * only assert that the numbers stay sane while 8 MiB are in use. */
    char *hog = malloc(8 << 20);
    REQUIRE(hog != NULL);
    memset(hog, 1, 8 << 20);
    REQUIRE(slurp("/proc/meminfo", buf, sizeof buf) > 0);
    CHECK(kb(buf, "MemTotal") == total && kb(buf, "MemFree") > 0 && kb(buf, "MemFree") <= total);
    free(hog);

    REQUIRE(slurp("/proc/cpuinfo", buf, sizeof buf) > 0);
    int cpus = 0;
    for (const char *s = buf; (s = strstr(s, "processor")) != NULL; s++)
        cpus += s == buf || s[-1] == '\n';
    CHECK(cpus >= 1);
    if (on_pomelo())
        CHECK(cpus == sysconf(_SC_NPROCESSORS_ONLN)); /* SMP: one stanza per online CPU */

    double up1 = -1, idle = -1, up2 = -1;
    REQUIRE(slurp("/proc/uptime", buf, sizeof buf) > 0);
    CHECK(sscanf(buf, "%lf %lf", &up1, &idle) == 2 && up1 > 0 && idle >= 0);
    sleep_ms(30);
    REQUIRE(slurp("/proc/uptime", buf, sizeof buf) > 0);
    CHECK(sscanf(buf, "%lf", &up2) == 1 && up2 >= up1 && up2 < up1 + 60);
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    if (on_pomelo())                                        /* (differs on a host that has been suspended) */
        CHECK(up2 <= (double)ts.tv_sec + 2 && up2 >= (double)ts.tv_sec - 2);

    double l1, l5, l15;
    REQUIRE(slurp("/proc/loadavg", buf, sizeof buf) > 0);
    CHECK(sscanf(buf, "%lf %lf %lf", &l1, &l5, &l15) == 3 && l1 >= 0 && l5 >= 0 && l15 >= 0);

    REQUIRE(slurp("/proc/stat", buf, sizeof buf) > 0);
    CHECK(strncmp(buf, "cpu ", 4) == 0);
    const char *bt = strstr(buf, "\nbtime ");
    CHECK(bt != NULL && atol(bt + 7) > 0);
    if (bt)
        CHECK(atol(bt + 7) <= (long)time(NULL));

    CHECK(slurp("/proc/version", buf, sizeof buf) > 5 && strchr(buf, '\n') != NULL);
    CHECK(slurp("/proc/mounts", buf, sizeof buf) > 5 && strstr(buf, " / ") != NULL);
    CHECK(slurp("/proc/filesystems", buf, sizeof buf) > 3);
    CHECK(slurp("/proc/sys/kernel/osrelease", buf, sizeof buf) > 0);
    buf[strcspn(buf, "\n")] = 0;
    CHECK(strcmp(buf, u.release) == 0);
    CHECK(slurp("/proc/sys/kernel/hostname", buf, sizeof buf) > 0);
    buf[strcspn(buf, "\n")] = 0;
    CHECK(strcmp(buf, u.nodename) == 0);
    CHECK(slurp("/proc/sys/vm/overcommit_memory", buf, sizeof buf) > 0 && isdigit((unsigned char)buf[0]));
}

static int in_proc_listing(const char *name)
{
    DIR *d = opendir("/proc");
    struct dirent *e;
    int found = 0;
    if (!d)
        return -1;
    while ((e = readdir(d)))
        found |= strcmp(e->d_name, name) == 0;
    closedir(d);
    return found;
}

static void test_other_process(void)
{
    char name[32], path[64], buf[1024], comm[64], state = 0;
    int pid_in = 0, ppid = 0, hold[2];
    struct stat st;

    snprintf(name, sizeof name, "%d", (int)getpid());
    CHECK(in_proc_listing(name) == 1);
    CHECK(in_proc_listing("self") == 1 && in_proc_listing("meminfo") == 1 && in_proc_listing("uptime") == 1);
    CHECK(in_proc_listing("1") == 1);                       /* there is always a PID 1 */
    CHECK(in_proc_listing("t_proc-nonsense") == 0);

    REQUIRE(pipe(hold) == 0);
    pid_t pid = fork();
    REQUIRE(pid >= 0);
    if (pid == 0) {
        char c;
        close(hold[1]);
        while (read(hold[0], &c, 1) == -1 && errno == EINTR)
            ;
        _exit(0);
    }
    close(hold[0]);
    sleep_ms(30);                                           /* the child is asleep in read() now */
    snprintf(name, sizeof name, "%d", (int)pid);
    CHECK(in_proc_listing(name) == 1);
    snprintf(path, sizeof path, "/proc/%d", (int)pid);
    CHECK(stat(path, &st) == 0 && S_ISDIR(st.st_mode));
    snprintf(path, sizeof path, "/proc/%d/stat", (int)pid);
    CHECK(parse_stat(path, &pid_in, comm, sizeof comm, &state, &ppid) == 0);
    CHECK(pid_in == pid && ppid == getpid() && strcmp(comm, "t_proc") == 0);
    CHECK(state == 'S');                                    /* sleeping, not running */
    snprintf(path, sizeof path, "/proc/%d/status", (int)pid);
    CHECK(slurp(path, buf, sizeof buf) > 0 && field(buf, "PPid") && atoi(field(buf, "PPid")) == getpid());
    snprintf(path, sizeof path, "/proc/%d/exe", (int)pid);
    CHECK(link_of(path, buf, sizeof buf) > 0 && strcmp(buf, self_exe) == 0);
    snprintf(path, sizeof path, "/proc/%d/cmdline", (int)pid);
    CHECK(slurp(path, buf, sizeof buf) > 0 && strstr(buf, "t_proc") != NULL);
    snprintf(path, sizeof path, "/proc/%d/fd/%d", (int)pid, hold[0]);
    CHECK(link_of(path, buf, sizeof buf) > 0 && strncmp(buf, "pipe:[", 6) == 0);

    /* A zombie is still listed (state Z) until it is reaped; then it is gone. */
    close(hold[1]);
    snprintf(path, sizeof path, "/proc/%d/stat", (int)pid);
    for (int i = 0; i < 200; i++) {
        if (parse_stat(path, &pid_in, comm, sizeof comm, &state, &ppid) != 0 || state == 'Z')
            break;
        sleep_ms(10);
    }
    CHECK(state == 'Z' && ppid == getpid());
    CHECK_CHILD_EXIT(pid, 0);
    snprintf(path, sizeof path, "/proc/%d", (int)pid);
    errno = 0;
    CHECK(stat(path, &st) == -1 && errno == ENOENT);
    CHECK(in_proc_listing(name) == 0);
}

/* The small accounting calls that arrived together with /proc. */
static void test_misc(void)
{
    struct statfs sf;
    struct rusage ru;
    struct tms tm;
    memset(&sf, 0, sizeof sf);
    CHECK(statfs("/tmp", &sf) == 0 && sf.f_bsize > 0 && sf.f_blocks > 0 && sf.f_bfree <= sf.f_blocks);
    int fd = open("/tmp", O_RDONLY | O_DIRECTORY);
    memset(&sf, 0, sizeof sf);
    CHECK(fd >= 0 && fstatfs(fd, &sf) == 0 && sf.f_bsize > 0 && sf.f_namelen > 0);
    close(fd);
    errno = 0;
    CHECK(statfs("/tmp/t_proc-missing", &sf) == -1 && errno == ENOENT);
    CHECK(getrusage(RUSAGE_SELF, &ru) == 0 && ru.ru_maxrss >= 0);
    CHECK(getrusage(RUSAGE_CHILDREN, &ru) == 0);
    CHECK(times(&tm) != (clock_t)-1);
    errno = 0;
    int prio = getpriority(PRIO_PROCESS, 0);
    CHECK(errno == 0 && prio >= -20 && prio <= 19);
    CHECK(setpriority(PRIO_PROCESS, 0, prio) == 0);
}

int main(int argc, char **argv)
{
    TEST_INIT("t_proc");
    REQUIRE(realpath(strchr(argv[0], '/') ? argv[0] : bin_path("t_proc"), self_exe) != NULL);
    test_identity(argv, argc);
    test_maps();
    test_fds();
    test_system();
    test_other_process();
    test_misc();
    TEST_DONE();
}
