/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* Filesystem semantics, all under a private directory /tmp/t_fs.<pid>. */
#define _GNU_SOURCE
#include "test.h"
#include <dirent.h>
#include <fcntl.h>
#include <limits.h>
#include <sys/stat.h>

static char base[64];

static const char *P(const char *rel)          /* path under the test directory */
{
    static char bufs[4][256];
    static int i;
    char *b = bufs[i++ & 3];
    snprintf(b, sizeof bufs[0], "%s/%s", base, rel);
    return b;
}

static int put(const char *path, const char *text)
{
    int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    if (fd < 0)
        return -1;
    ssize_t n = write(fd, text, strlen(text));
    close(fd);
    return n == (ssize_t)strlen(text) ? 0 : -1;
}

/* Whole-file contents equal `text`? */
static int holds(const char *path, const char *text)
{
    char buf[512];
    int fd = open(path, O_RDONLY);
    if (fd < 0)
        return 0;
    ssize_t n = read_all(fd, buf, sizeof buf);
    close(fd);
    return n == (ssize_t)strlen(text) && memcmp(buf, text, (size_t)n) == 0;
}

static off_t size_of(const char *path)
{
    struct stat st;
    return stat(path, &st) == 0 ? st.st_size : -1;
}

static void rm_rf(const char *path)
{
    struct stat st;
    if (lstat(path, &st) != 0)
        return;
    if (S_ISDIR(st.st_mode)) {
        DIR *d = opendir(path);
        if (d) {
            struct dirent *e;
            while ((e = readdir(d))) {
                char sub[512];
                if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, ".."))
                    continue;
                snprintf(sub, sizeof sub, "%s/%s", path, e->d_name);
                rm_rf(sub);
            }
            closedir(d);
        }
        rmdir(path);
    } else {
        unlink(path);
    }
}

static void test_file_io(void)
{
    char buf[64];
    const char *f = P("file");

    int fd = open(f, O_CREAT | O_EXCL | O_RDWR, 0644);
    REQUIRE(fd >= 0);
    errno = 0;
    CHECK(open(f, O_CREAT | O_EXCL | O_RDWR, 0644) == -1 && errno == EEXIST);
    CHECK(read(fd, buf, sizeof buf) == 0);                  /* empty file */
    CHECK(write(fd, "0123456789", 10) == 10);
    CHECK(lseek(fd, 0, SEEK_CUR) == 10);
    CHECK(read(fd, buf, sizeof buf) == 0);                  /* at EOF */
    CHECK(lseek(fd, 0, SEEK_SET) == 0);
    CHECK(read(fd, buf, 4) == 4 && memcmp(buf, "0123", 4) == 0);
    CHECK(lseek(fd, 2, SEEK_CUR) == 6);
    CHECK(read(fd, buf, sizeof buf) == 4 && memcmp(buf, "6789", 4) == 0);
    CHECK(lseek(fd, -3, SEEK_END) == 7);
    CHECK(read(fd, buf, sizeof buf) == 3 && memcmp(buf, "789", 3) == 0);
    errno = 0;
    CHECK(lseek(fd, -1, SEEK_SET) == -1 && errno == EINVAL);
    /* Overwrite in the middle. */
    CHECK(lseek(fd, 3, SEEK_SET) == 3);
    CHECK(write(fd, "abc", 3) == 3);
    CHECK(holds(f, "012abc6789"));
    /* Seek past the end and write: the gap reads back as zeros. */
    CHECK(lseek(fd, 5, SEEK_END) == 15);
    CHECK(size_of(f) == 10);                                /* seeking alone does not grow it */
    CHECK(write(fd, "Z", 1) == 1);
    CHECK(size_of(f) == 16);
    CHECK(lseek(fd, 8, SEEK_SET) == 8);
    CHECK(read(fd, buf, sizeof buf) == 8 && memcmp(buf, "89\0\0\0\0\0Z", 8) == 0);

    /* ftruncate: shrink, then grow (zero-filled); the offset is not moved. */
    CHECK(ftruncate(fd, 4) == 0);
    CHECK(size_of(f) == 4 && holds(f, "012a"));
    CHECK(lseek(fd, 0, SEEK_CUR) == 16);
    CHECK(ftruncate(fd, 8) == 0);
    CHECK(lseek(fd, 0, SEEK_SET) == 0);
    CHECK(read(fd, buf, sizeof buf) == 8 && memcmp(buf, "012a\0\0\0\0", 8) == 0);
    struct stat st;
    CHECK(fstat(fd, &st) == 0 && st.st_size == 8 && S_ISREG(st.st_mode));

    /* dup shares the file offset; a second open() does not. */
    int d = dup(fd);
    REQUIRE(d >= 0);
    CHECK(lseek(fd, 2, SEEK_SET) == 2);
    CHECK(lseek(d, 0, SEEK_CUR) == 2);
    CHECK(read(d, buf, 1) == 1 && buf[0] == '2');
    CHECK(lseek(fd, 0, SEEK_CUR) == 3);
    int other = open(f, O_RDONLY);
    REQUIRE(other >= 0);
    CHECK(lseek(other, 0, SEEK_CUR) == 0);
    CHECK((fcntl(other, F_GETFL) & O_ACCMODE) == O_RDONLY);
    CHECK((fcntl(fd, F_GETFL) & O_ACCMODE) == O_RDWR);
    errno = 0;
    CHECK(write(other, "x", 1) == -1 && errno == EBADF);    /* read-only descriptor */
    close(other);
    close(d);
    close(fd);
    errno = 0;
    CHECK(close(fd) == -1 && errno == EBADF);

    /* O_APPEND always writes at the end, wherever the offset is. */
    CHECK(put(f, "start") == 0);
    fd = open(f, O_WRONLY | O_APPEND);
    REQUIRE(fd >= 0);
    CHECK(fcntl(fd, F_GETFL) & O_APPEND);
    CHECK(write(fd, "-one", 4) == 4);
    CHECK(lseek(fd, 0, SEEK_SET) == 0);
    CHECK(write(fd, "-two", 4) == 4);
    close(fd);
    CHECK(holds(f, "start-one-two"));
    errno = 0;
    fd = open(f, O_WRONLY);
    CHECK(read(fd, buf, 1) == -1 && errno == EBADF);        /* write-only descriptor */
    close(fd);

    /* O_TRUNC empties an existing file; O_CREAT alone leaves the contents. */
    fd = open(f, O_CREAT | O_WRONLY, 0644);
    REQUIRE(fd >= 0);
    close(fd);
    CHECK(size_of(f) == 13);
    fd = open(f, O_WRONLY | O_TRUNC);
    REQUIRE(fd >= 0);
    CHECK(size_of(f) == 0);
    close(fd);

    /* A file bigger than a page or two, verified byte for byte. */
    static unsigned char big[200000], back[200000];
    for (size_t i = 0; i < sizeof big; i++)
        big[i] = (unsigned char)(i * 7 + i / 251);
    fd = open(f, O_RDWR | O_TRUNC);
    REQUIRE(fd >= 0);
    CHECK(write_all(fd, big, sizeof big) == (ssize_t)sizeof big);
    CHECK(lseek(fd, 0, SEEK_SET) == 0);
    CHECK(read_all(fd, back, sizeof back) == (ssize_t)sizeof back);
    CHECK(memcmp(big, back, sizeof big) == 0);
    CHECK(lseek(fd, 123457, SEEK_SET) == 123457);
    CHECK(read(fd, back, 100) == 100 && memcmp(back, big + 123457, 100) == 0);
    close(fd);
    CHECK(size_of(f) == (off_t)sizeof big);
    CHECK(unlink(f) == 0);
    errno = 0;
    CHECK(unlink(f) == -1 && errno == ENOENT);
}

/* A read from a regular file is completed like on Linux (not cut at 64 KiB): bash's `source` fails on a short read. */
static void test_big_read(void)
{
    char f[300];
    snprintf(f, sizeof f, "%s/big", base);
    enum { N = 200000 };
    char *a = malloc(N), *b = malloc(N);
    REQUIRE(a && b);
    for (int i = 0; i < N; i++) a[i] = (char)(i * 7 + (i >> 8));
    int fd = open(f, O_CREAT | O_RDWR, 0644);
    REQUIRE(fd >= 0);
    CHECK(write(fd, a, N) == N);
    CHECK(lseek(fd, 0, SEEK_SET) == 0);
    CHECK(read(fd, b, N) == N && memcmp(a, b, N) == 0);       /* one call, whole file */
    CHECK(read(fd, b, N) == 0);                               /* EOF */
    CHECK(lseek(fd, 100000, SEEK_SET) == 100000);
    CHECK(read(fd, b, N) == N - 100000 && memcmp(a + 100000, b, N - 100000) == 0);   /* ends at EOF: the rest only */
    close(fd);
    CHECK(unlink(f) == 0);
    free(a);
    free(b);
}

static void test_stat(void)
{
    struct stat st, st2;
    CHECK(put(P("reg"), "twelve bytes") == 0);
    CHECK(mkdir(P("dir"), 0755) == 0);
    CHECK(symlink("reg", P("lnk")) == 0);

    CHECK(stat(P("reg"), &st) == 0 && S_ISREG(st.st_mode) && st.st_size == 12);
    CHECK(stat(P("dir"), &st2) == 0 && S_ISDIR(st2.st_mode));
    CHECK(st.st_ino != st2.st_ino);
    CHECK(lstat(P("lnk"), &st2) == 0 && S_ISLNK(st2.st_mode) && st2.st_size == 3);
    CHECK(stat(P("lnk"), &st2) == 0 && S_ISREG(st2.st_mode) && st2.st_size == 12);
    CHECK(st2.st_ino == st.st_ino);                         /* stat follows the link */
    CHECK(lstat(P("reg"), &st2) == 0 && S_ISREG(st2.st_mode));
    CHECK(fstatat(AT_FDCWD, P("lnk"), &st2, AT_SYMLINK_NOFOLLOW) == 0 && S_ISLNK(st2.st_mode));
    CHECK(stat("/", &st) == 0 && S_ISDIR(st.st_mode));
    CHECK(stat("/dev/null", &st) == 0 && S_ISCHR(st.st_mode));
    errno = 0;
    CHECK(stat(P("missing"), &st) == -1 && errno == ENOENT);
    CHECK(access(P("reg"), F_OK) == 0 && access(P("reg"), R_OK | W_OK) == 0);
    errno = 0;
    CHECK(access(P("missing"), F_OK) == -1 && errno == ENOENT);
    CHECK(chmod(P("reg"), 0600) == 0);
    CHECK(unlink(P("lnk")) == 0 && unlink(P("reg")) == 0 && rmdir(P("dir")) == 0);
}

static void test_dirs(void)
{
    char name[64];
    enum { NFILES = 20 };
    int seen[NFILES] = { 0 }, dot = 0, dotdot = 0, sub = 0, extra = 0;

    CHECK(mkdir(P("d"), 0755) == 0);
    errno = 0;
    CHECK(mkdir(P("d"), 0755) == -1 && errno == EEXIST);
    errno = 0;
    CHECK(mkdir(P("no/such/parent"), 0755) == -1 && errno == ENOENT);
    for (int i = 0; i < NFILES; i++) {
        snprintf(name, sizeof name, "d/entry-%02d", i);
        CHECK(put(P(name), "x") == 0);
    }
    CHECK(mkdir(P("d/sub"), 0755) == 0);
    errno = 0;
    CHECK(mkdir(P("d/entry-00"), 0755) == -1 && errno == EEXIST);

    DIR *dir = opendir(P("d"));
    REQUIRE(dir != NULL);
    struct dirent *e;
    while ((e = readdir(dir))) {
        int n;
        if (!strcmp(e->d_name, ".")) {
            dot++;
            CHECK(e->d_type == DT_DIR || e->d_type == DT_UNKNOWN);
        } else if (!strcmp(e->d_name, "..")) {
            dotdot++;
        } else if (!strcmp(e->d_name, "sub")) {
            sub++;
            CHECK(e->d_type == DT_DIR || e->d_type == DT_UNKNOWN);
        } else if (sscanf(e->d_name, "entry-%d", &n) == 1 && n >= 0 && n < NFILES) {
            seen[n]++;
            CHECK(e->d_type == DT_REG || e->d_type == DT_UNKNOWN);
        } else {
            extra++;
        }
    }
    /* rewinddir (lseek to 0 on the directory) starts the listing over. */
    rewinddir(dir);
    int again = 0;
    while (readdir(dir))
        again++;
    CHECK(again == NFILES + 3);
    CHECK(closedir(dir) == 0);
    CHECK(dot == 1 && dotdot == 1 && sub == 1 && extra == 0);
    for (int i = 0; i < NFILES; i++)
        CHECK(seen[i] == 1);

    errno = 0;
    CHECK(opendir(P("d/entry-00")) == NULL && errno == ENOTDIR);
    errno = 0;
    CHECK(rmdir(P("d")) == -1 && (errno == ENOTEMPTY || errno == EEXIST));
    errno = 0;
    CHECK(rmdir(P("d/entry-00")) == -1 && errno == ENOTDIR);
    errno = 0;
    CHECK(unlink(P("d/sub")) == -1 && errno == EISDIR);
    errno = 0;
    CHECK(rmdir(P("d/missing")) == -1 && errno == ENOENT);

    /* The *at() family relative to a directory fd. */
    int dfd = open(P("d"), O_RDONLY | O_DIRECTORY);
    REQUIRE(dfd >= 0);
    int fd = openat(dfd, "entry-03", O_RDONLY);
    CHECK(fd >= 0);
    close(fd);
    CHECK(mkdirat(dfd, "sub2", 0755) == 0);
    struct stat st;
    CHECK(fstatat(dfd, "sub2", &st, 0) == 0 && S_ISDIR(st.st_mode));
    CHECK(unlinkat(dfd, "sub2", AT_REMOVEDIR) == 0);
    errno = 0;
    CHECK(unlinkat(dfd, "sub", 0) == -1 && errno == EISDIR);
    CHECK(unlinkat(dfd, "entry-03", 0) == 0);
    errno = 0;
    CHECK(openat(dfd, "entry-03", O_RDONLY) == -1 && errno == ENOENT);
    close(dfd);
    errno = 0;
    CHECK(open(P("d/entry-00"), O_RDONLY | O_DIRECTORY) == -1 && errno == ENOTDIR);

    for (int i = 0; i < NFILES; i++) {
        snprintf(name, sizeof name, "d/entry-%02d", i);
        if (i != 3)
            CHECK(unlink(P(name)) == 0);
    }
    CHECK(rmdir(P("d/sub")) == 0);
    CHECK(rmdir(P("d")) == 0);
    errno = 0;
    CHECK(rmdir(P("d")) == -1 && errno == ENOENT);
}

static void test_rename(void)
{
    CHECK(put(P("a"), "AAA") == 0);
    CHECK(put(P("b"), "BBBBB") == 0);
    CHECK(rename(P("a"), P("c")) == 0);
    CHECK(access(P("a"), F_OK) == -1 && holds(P("c"), "AAA"));
    /* Overwrite an existing target: the old target's contents are gone. */
    CHECK(rename(P("c"), P("b")) == 0);
    CHECK(access(P("c"), F_OK) == -1 && holds(P("b"), "AAA"));
    errno = 0;
    CHECK(rename(P("missing"), P("x")) == -1 && errno == ENOENT);
    errno = 0;
    CHECK(rename(P("b"), P("no-dir/x")) == -1 && errno == ENOENT);
    CHECK(rename(P("b"), P("b")) == 0 && holds(P("b"), "AAA"));     /* onto itself: no-op */

    /* Move between directories, and move a whole directory with contents. */
    CHECK(mkdir(P("d1"), 0755) == 0 && mkdir(P("d2"), 0755) == 0);
    CHECK(rename(P("b"), P("d1/inner")) == 0);
    CHECK(rename(P("d1"), P("d2/moved")) == 0);
    CHECK(holds(P("d2/moved/inner"), "AAA"));
    CHECK(access(P("d1"), F_OK) == -1);
    errno = 0;
    CHECK(rename(P("d2"), P("d2/moved/loop")) == -1 && errno == EINVAL);  /* into itself */
    CHECK(put(P("plain"), "p") == 0);
    errno = 0;
    CHECK(rename(P("plain"), P("d2")) == -1 && errno == EISDIR);         /* file over dir */
    errno = 0;
    CHECK(rename(P("d2"), P("plain")) == -1 && errno == ENOTDIR);        /* dir over file */
    CHECK(renameat(AT_FDCWD, P("plain"), AT_FDCWD, P("plain2")) == 0);
    CHECK(unlink(P("plain2")) == 0);
    CHECK(unlink(P("d2/moved/inner")) == 0);
    CHECK(rmdir(P("d2/moved")) == 0 && rmdir(P("d2")) == 0);
}

static void test_symlink(void)
{
    char buf[128];
    struct stat st;

    CHECK(put(P("target"), "through the link") == 0);
    CHECK(symlink("target", P("rel")) == 0);                /* relative to the link's dir */
    CHECK(symlink(P("target"), P("abs")) == 0);
    errno = 0;
    CHECK(symlink("target", P("rel")) == -1 && errno == EEXIST);

    memset(buf, '#', sizeof buf);
    CHECK(readlink(P("rel"), buf, sizeof buf) == 6 && memcmp(buf, "target", 6) == 0);
    CHECK(buf[6] == '#');                                   /* no NUL appended */
    CHECK(readlink(P("rel"), buf, 3) == 3 && memcmp(buf, "tar", 3) == 0);   /* truncates */
    ssize_t n = readlink(P("abs"), buf, sizeof buf);
    CHECK(n == (ssize_t)strlen(P("target")) && memcmp(buf, P("target"), (size_t)n) == 0);
    errno = 0;
    CHECK(readlink(P("target"), buf, sizeof buf) == -1 && errno == EINVAL);  /* not a link */
    errno = 0;
    CHECK(readlink(P("missing"), buf, sizeof buf) == -1 && errno == ENOENT);

    CHECK(holds(P("rel"), "through the link"));
    CHECK(holds(P("abs"), "through the link"));
    /* Writing through the link changes the target. */
    CHECK(put(P("rel"), "rewritten") == 0);
    CHECK(holds(P("target"), "rewritten"));
    CHECK(lstat(P("rel"), &st) == 0 && S_ISLNK(st.st_mode));

    /* Link to a link, link to a directory, link used mid-path. */
    CHECK(symlink("rel", P("chain")) == 0);
    CHECK(holds(P("chain"), "rewritten"));
    CHECK(mkdir(P("sd"), 0755) == 0);
    CHECK(put(P("sd/f"), "in dir") == 0);
    CHECK(symlink("sd", P("dlink")) == 0);
    CHECK(holds(P("dlink/f"), "in dir"));
    CHECK(symlink("../target", P("sd/up")) == 0);
    CHECK(holds(P("dlink/up"), "rewritten"));
    CHECK(stat(P("dlink"), &st) == 0 && S_ISDIR(st.st_mode));

    /* Dangling link and a loop. */
    CHECK(symlink("nowhere", P("dangling")) == 0);
    errno = 0;
    CHECK(open(P("dangling"), O_RDONLY) == -1 && errno == ENOENT);
    CHECK(lstat(P("dangling"), &st) == 0 && S_ISLNK(st.st_mode));
    errno = 0;
    CHECK(stat(P("dangling"), &st) == -1 && errno == ENOENT);
    CHECK(symlink("loop2", P("loop1")) == 0 && symlink("loop1", P("loop2")) == 0);
    errno = 0;
    CHECK(open(P("loop1"), O_RDONLY) == -1 && errno == ELOOP);
    errno = 0;
    CHECK(open(P("rel"), O_RDONLY | O_NOFOLLOW) == -1 && errno == ELOOP);

    /* unlink removes the link, never the target. */
    CHECK(unlink(P("rel")) == 0);
    CHECK(holds(P("target"), "rewritten"));
    errno = 0;
    CHECK(open(P("chain"), O_RDONLY) == -1 && errno == ENOENT);      /* now dangling */
    CHECK(unlink(P("chain")) == 0 && unlink(P("abs")) == 0 && unlink(P("dangling")) == 0);
    CHECK(unlink(P("loop1")) == 0 && unlink(P("loop2")) == 0);
    CHECK(unlink(P("dlink")) == 0);
    CHECK(holds(P("sd/f"), "in dir"));
    CHECK(unlink(P("sd/up")) == 0 && unlink(P("sd/f")) == 0 && rmdir(P("sd")) == 0);
    CHECK(unlink(P("target")) == 0);
}

static void test_unlink_open(void)
{
    char buf[32];
    const char *f = P("ghost");
    int fd = open(f, O_CREAT | O_RDWR | O_EXCL, 0644);
    REQUIRE(fd >= 0);
    CHECK(write(fd, "still here", 10) == 10);
    CHECK(unlink(f) == 0);
    CHECK(access(f, F_OK) == -1);
    /* The name is gone but the open file lives on. */
    CHECK(lseek(fd, 0, SEEK_SET) == 0);
    CHECK(read(fd, buf, sizeof buf) == 10 && memcmp(buf, "still here", 10) == 0);
    CHECK(write(fd, "!", 1) == 1);
    struct stat st;
    CHECK(fstat(fd, &st) == 0 && st.st_size == 11);
    /* A new file under the same name is a different file. */
    CHECK(put(f, "new") == 0);
    CHECK(lseek(fd, 0, SEEK_SET) == 0);
    CHECK(read(fd, buf, sizeof buf) == 11 && memcmp(buf, "still here!", 11) == 0);
    close(fd);
    CHECK(holds(f, "new"));
    CHECK(unlink(f) == 0);
}

static void test_cwd(void)
{
    char buf[PATH_MAX], want[PATH_MAX];

    CHECK(mkdir(P("w"), 0755) == 0 && mkdir(P("w/deep"), 0755) == 0);
    CHECK(put(P("w/note"), "relative") == 0);

    CHECK(chdir(base) == 0);
    CHECK(getcwd(buf, sizeof buf) == buf && strcmp(buf, base) == 0);
    CHECK(chdir("w") == 0);
    snprintf(want, sizeof want, "%s/w", base);
    CHECK(getcwd(buf, sizeof buf) && strcmp(buf, want) == 0);
    CHECK(holds("note", "relative"));
    CHECK(holds("./note", "relative"));
    CHECK(holds("deep/../note", "relative"));
    CHECK(holds("../w/./deep/.././note", "relative"));
    CHECK(chdir("deep") == 0);
    CHECK(holds("../note", "relative"));
    CHECK(put("made-here", "x") == 0);                       /* created relative to cwd */
    CHECK(access(P("w/deep/made-here"), F_OK) == 0);
    CHECK(chdir("..") == 0);
    CHECK(getcwd(buf, sizeof buf) && strcmp(buf, want) == 0);
    CHECK(chdir("../..") == 0);
    CHECK(getcwd(buf, sizeof buf) && strcmp(buf, "/tmp") == 0);
    errno = 0;
    CHECK(getcwd(buf, 2) == NULL && errno == ERANGE);

    /* fchdir, and cwd is per-process: a child's chdir does not move the parent. */
    int dfd = open(P("w/deep"), O_RDONLY | O_DIRECTORY);
    REQUIRE(dfd >= 0);
    CHECK(fchdir(dfd) == 0);
    close(dfd);
    snprintf(want, sizeof want, "%s/w/deep", base);
    CHECK(getcwd(buf, sizeof buf) && strcmp(buf, want) == 0);
    pid_t pid = fork();
    REQUIRE(pid >= 0);
    if (pid == 0) {
        char b[PATH_MAX];
        CHILD_CHECK(getcwd(b, sizeof b) && strcmp(b, want) == 0, 10);    /* inherited */
        CHILD_CHECK(chdir("/") == 0, 11);
        _exit(0);
    }
    CHECK_CHILD_EXIT(pid, 0);
    CHECK(getcwd(buf, sizeof buf) && strcmp(buf, want) == 0);

    errno = 0;
    CHECK(chdir("made-here") == -1 && errno == ENOTDIR);
    errno = 0;
    CHECK(chdir("nope") == -1 && errno == ENOENT);
    /* "/.." is "/". */
    CHECK(chdir("/") == 0 && chdir("..") == 0);
    CHECK(getcwd(buf, sizeof buf) && strcmp(buf, "/") == 0);

    CHECK(unlink(P("w/deep/made-here")) == 0 && unlink(P("w/note")) == 0);
    CHECK(rmdir(P("w/deep")) == 0 && rmdir(P("w")) == 0);
}

static void test_errors(void)
{
    char buf[16];
    CHECK(put(P("plain"), "data") == 0);
    CHECK(mkdir(P("adir"), 0755) == 0);

    errno = 0;
    CHECK(open(P("missing"), O_RDONLY) == -1 && errno == ENOENT);
    errno = 0;
    CHECK(open(P("missing/child"), O_CREAT | O_WRONLY, 0644) == -1 && errno == ENOENT);
    errno = 0;
    CHECK(open(P("plain/child"), O_RDONLY) == -1 && errno == ENOTDIR);
    errno = 0;
    CHECK(open(P("plain/"), O_RDONLY) == -1 && errno == ENOTDIR);
    errno = 0;
    CHECK(open(P("adir"), O_WRONLY) == -1 && errno == EISDIR);
    errno = 0;
    CHECK(open(P("adir"), O_RDWR) == -1 && errno == EISDIR);
    int fd = open(P("adir"), O_RDONLY);
    CHECK(fd >= 0);
    errno = 0;
    CHECK(read(fd, buf, sizeof buf) == -1 && errno == EISDIR);
    close(fd);
    errno = 0;
    CHECK(open("", O_RDONLY) == -1 && errno == ENOENT);
    errno = 0;
    CHECK(read(-1, buf, 1) == -1 && errno == EBADF);
    errno = 0;
    CHECK(read(12345, buf, 1) == -1 && errno == EBADF);
    errno = 0;
    CHECK(lseek(12345, 0, SEEK_SET) == -1 && errno == EBADF);

    CHECK(unlink(P("plain")) == 0 && rmdir(P("adir")) == 0);
}

static void test_fds(void)
{
    /* Lowest free descriptor is always used; dup2/dup3/F_DUPFD behave. */
    int a = open("/dev/null", O_RDONLY);
    int b = open("/dev/null", O_RDONLY);
    REQUIRE(a >= 0 && b == a + 1);
    close(a);
    int c = open("/dev/null", O_RDONLY);
    CHECK(c == a);
    CHECK(dup2(c, 100) == 100);
    CHECK(fcntl(100, F_GETFD) == 0);
    CHECK(dup2(c, c) == c);
    CHECK(dup3(c, 101, O_CLOEXEC) == 101 && fcntl(101, F_GETFD) == FD_CLOEXEC);
    errno = 0;
    CHECK(dup3(c, c, 0) == -1 && errno == EINVAL);
    int d = fcntl(c, F_DUPFD, 50);
    CHECK(d >= 50 && d < 100 && fcntl(d, F_GETFD) == 0);
    int e = fcntl(c, F_DUPFD_CLOEXEC, 50);
    CHECK(e > d && fcntl(e, F_GETFD) == FD_CLOEXEC);
    errno = 0;
    CHECK(dup(12345) == -1 && errno == EBADF);
    close(100), close(101), close(d), close(e), close(b), close(c);
}

static void test_devices(void)
{
    unsigned char buf[4096], r1[32], r2[32], zero[32] = { 0 };
    int fd = open("/dev/zero", O_RDONLY);
    REQUIRE(fd >= 0);
    memset(buf, 0xff, sizeof buf);
    CHECK(read(fd, buf, sizeof buf) == (ssize_t)sizeof buf);
    int nonzero = 0;
    for (size_t i = 0; i < sizeof buf; i++)
        nonzero |= buf[i];
    CHECK(nonzero == 0);
    close(fd);

    fd = open("/dev/null", O_RDWR);
    REQUIRE(fd >= 0);
    CHECK(write(fd, buf, sizeof buf) == (ssize_t)sizeof buf);
    CHECK(read(fd, buf, sizeof buf) == 0);
    close(fd);

    fd = open("/dev/urandom", O_RDONLY);
    REQUIRE(fd >= 0);
    CHECK(read(fd, r1, sizeof r1) == 32 && read(fd, r2, sizeof r2) == 32);
    CHECK(memcmp(r1, r2, 32) != 0);
    CHECK(memcmp(r1, zero, 32) != 0 && memcmp(r2, zero, 32) != 0);
    int differs = 0;
    for (int i = 1; i < 32; i++)
        differs |= r1[i] != r1[0];
    CHECK(differs);                                         /* not one repeated byte */
    close(fd);
}

int main(void)
{
    TEST_INIT("t_fs");
    umask(022);
    snprintf(base, sizeof base, "/tmp/t_fs.%d", (int)getpid());
    rm_rf(base);
    REQUIRE(mkdir(base, 0755) == 0);

    test_file_io();
    test_big_read();
    test_stat();
    test_dirs();
    test_rename();
    test_symlink();
    test_unlink_open();
    test_cwd();
    test_errors();
    test_fds();
    test_devices();

    /* Every sub-test removes what it made: the directory must be empty by now. */
    CHECK(chdir("/") == 0);
    if (rmdir(base) != 0) {
        printf("t_fs: %s not empty at the end (errno=%d), removing leftovers\n", base, errno);
        t_failures++;
        rm_rf(base);
    }
    CHECK(access(base, F_OK) == -1);
    TEST_DONE();
}
