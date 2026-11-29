/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* inotify on a temporary directory.
 *
 * Only the event subset Pomelo provides is requested and checked: IN_CREATE,
 * IN_DELETE, IN_MOVED_FROM/TO (+IN_ISDIR), IN_MODIFY, IN_CLOSE_WRITE, IN_ATTRIB,
 * IN_DELETE_SELF and IN_IGNORED. IN_OPEN, IN_ACCESS and IN_CLOSE_NOWRITE are not
 * provided there, so they are never put in a watch mask. Stock Linux may emit
 * additional events of the requested kinds (e.g. IN_ATTRIB for the link-count
 * change on unlink); the matcher therefore looks for each expected event in
 * order and tolerates extra ones in between. */
#define _GNU_SOURCE
#include "test.h"
#include <fcntl.h>
#include <poll.h>
#include <sys/inotify.h>
#include <sys/stat.h>

#define DIR_MASK (IN_CREATE | IN_DELETE | IN_MOVED_FROM | IN_MOVED_TO | IN_MODIFY | \
                  IN_CLOSE_WRITE | IN_ATTRIB | IN_DELETE_SELF)

static char base[64];
static int ifd;

static const char *P(const char *rel)
{
    static char bufs[4][160];
    static int i;
    char *b = bufs[i++ & 3];
    snprintf(b, sizeof bufs[0], "%s/%s", base, rel);
    return b;
}

/* Queue of events read so far but not yet matched. */
struct ev { int wd; uint32_t mask, cookie; char name[64]; };
static struct ev queue[64];
static int q_len;
static int malformed;

static void pump(int timeout_ms)
{
    char buf[4096] __attribute__((aligned(__alignof__(struct inotify_event))));
    struct pollfd p = { ifd, POLLIN, 0 };
    if (poll(&p, 1, timeout_ms) != 1)
        return;
    ssize_t n = read(ifd, buf, sizeof buf);
    for (ssize_t off = 0; off + (ssize_t)sizeof(struct inotify_event) <= n;) {
        struct inotify_event *e = (struct inotify_event *)(buf + off);
        if (off + (ssize_t)sizeof *e + (ssize_t)e->len > n) {
            malformed++;
            break;
        }
        if (e->len && (strnlen(e->name, e->len) >= e->len))     /* name must be NUL-terminated */
            malformed++;
        if (q_len < 64) {
            struct ev *q = &queue[q_len++];
            q->wd = e->wd;
            q->mask = e->mask;
            q->cookie = e->cookie;
            snprintf(q->name, sizeof q->name, "%.*s", (int)e->len, e->len ? e->name : "");
        }
        off += (ssize_t)sizeof *e + (ssize_t)e->len;
    }
}

/* Find the next queued event on `wd` carrying all bits of `mask` and this name
 * (NULL: any). Earlier non-matching events are discarded. Returns its cookie + 1
 * (so 0 means "not found"). */
static uint32_t expect_ev(int wd, uint32_t mask, const char *name)
{
    for (int round = 0; round < 3; round++) {
        for (int i = 0; i < q_len; i++) {
            struct ev *e = &queue[i];
            if (e->wd == wd && (e->mask & mask) == mask && (!name || strcmp(e->name, name) == 0)) {
                uint32_t cookie = e->cookie;
                memmove(queue, queue + i + 1, sizeof queue[0] * (size_t)(q_len - i - 1));
                q_len -= i + 1;
                return cookie + 1;
            }
        }
        pump(round == 0 ? 200 : 1000);
    }
    printf("t_inotify: missing event wd=%d mask=%#x name=%s; queued:", wd, mask, name ? name : "*");
    for (int i = 0; i < q_len; i++)
        printf(" [wd=%d %#x %s]", queue[i].wd, queue[i].mask, queue[i].name);
    printf("\n");
    q_len = 0;
    return 0;
}

static void drain(void)
{
    pump(30);
    q_len = 0;
}

static void test_directory(void)
{
    int wd = inotify_add_watch(ifd, base, DIR_MASK);
    REQUIRE(wd >= 0);
    CHECK(inotify_add_watch(ifd, base, DIR_MASK) == wd);    /* same object: same descriptor */
    struct pollfd p = { ifd, POLLIN, 0 };
    CHECK(poll(&p, 1, 0) == 0);                             /* nothing happened yet */
    char buf[64];
    errno = 0;
    CHECK(read(ifd, buf, sizeof buf) == -1 && errno == EAGAIN);

    /* create, write, close */
    int fd = open(P("a"), O_CREAT | O_WRONLY | O_EXCL, 0644);
    REQUIRE(fd >= 0);
    CHECK(expect_ev(wd, IN_CREATE, "a"));
    CHECK(write(fd, "hello", 5) == 5);
    CHECK(expect_ev(wd, IN_MODIFY, "a"));
    close(fd);
    CHECK(expect_ev(wd, IN_CLOSE_WRITE, "a"));
    /* attribute change */
    CHECK(chmod(P("a"), 0600) == 0);
    CHECK(expect_ev(wd, IN_ATTRIB, "a"));
    /* truncation counts as a modification */
    fd = open(P("a"), O_WRONLY);
    REQUIRE(fd >= 0);
    CHECK(ftruncate(fd, 2) == 0);
    CHECK(expect_ev(wd, IN_MODIFY, "a"));
    close(fd);
    CHECK(expect_ev(wd, IN_CLOSE_WRITE, "a"));

    /* rename inside the directory: a pair tied together by the cookie */
    CHECK(rename(P("a"), P("b")) == 0);
    uint32_t from = expect_ev(wd, IN_MOVED_FROM, "a");
    uint32_t to = expect_ev(wd, IN_MOVED_TO, "b");
    CHECK(from != 0 && to != 0 && from == to && from != 1);     /* same, non-zero cookie */

    /* directories carry IN_ISDIR */
    CHECK(mkdir(P("sub"), 0755) == 0);
    CHECK(expect_ev(wd, IN_CREATE | IN_ISDIR, "sub"));
    CHECK(rename(P("sub"), P("sub2")) == 0);
    from = expect_ev(wd, IN_MOVED_FROM | IN_ISDIR, "sub");
    to = expect_ev(wd, IN_MOVED_TO | IN_ISDIR, "sub2");
    CHECK(from != 0 && from == to);
    /* Not recursive: things happening inside the subdirectory are not reported. */
    CHECK(mkdir(P("sub2/inner"), 0755) == 0 && rmdir(P("sub2/inner")) == 0);
    CHECK(rmdir(P("sub2")) == 0);
    CHECK(expect_ev(wd, IN_DELETE | IN_ISDIR, "sub2"));

    /* symlink creation and removal are ordinary create/delete */
    CHECK(symlink("b", P("lnk")) == 0);
    CHECK(expect_ev(wd, IN_CREATE, "lnk"));
    CHECK(unlink(P("lnk")) == 0);
    CHECK(expect_ev(wd, IN_DELETE, "lnk"));
    CHECK(unlink(P("b")) == 0);
    CHECK(expect_ev(wd, IN_DELETE, "b"));

    /* Activity by another process is seen just the same. */
    pid_t pid = fork();
    REQUIRE(pid >= 0);
    if (pid == 0) {
        int c = open(P("from-child"), O_CREAT | O_WRONLY, 0644);
        CHILD_CHECK(c >= 0 && write(c, "x", 1) == 1, 10);
        close(c);
        CHILD_CHECK(unlink(P("from-child")) == 0, 11);
        _exit(0);
    }
    CHECK_CHILD_EXIT(pid, 0);
    CHECK(expect_ev(wd, IN_CREATE, "from-child"));
    CHECK(expect_ev(wd, IN_CLOSE_WRITE, "from-child"));
    CHECK(expect_ev(wd, IN_DELETE, "from-child"));

    /* Moving between two watched directories: FROM on one, TO on the other. */
    CHECK(mkdir(P("other"), 0755) == 0);
    CHECK(expect_ev(wd, IN_CREATE | IN_ISDIR, "other"));
    int wd2 = inotify_add_watch(ifd, P("other"), DIR_MASK);
    REQUIRE(wd2 >= 0 && wd2 != wd);
    fd = open(P("m"), O_CREAT | O_WRONLY, 0644);
    close(fd);
    CHECK(rename(P("m"), P("other/m2")) == 0);
    from = expect_ev(wd, IN_MOVED_FROM, "m");
    to = expect_ev(wd2, IN_MOVED_TO, "m2");
    CHECK(from != 0 && from == to);
    CHECK(unlink(P("other/m2")) == 0);
    CHECK(expect_ev(wd2, IN_DELETE, "m2"));

    /* Removing a watched directory: DELETE_SELF, then the watch is gone (IGNORED). */
    CHECK(rmdir(P("other")) == 0);
    CHECK(expect_ev(wd2, IN_DELETE_SELF, NULL));
    CHECK(expect_ev(wd2, IN_IGNORED, NULL));
    errno = 0;
    CHECK(inotify_rm_watch(ifd, wd2) == -1 && errno == EINVAL);

    /* Removing a watch by hand: IN_IGNORED, and silence afterwards. */
    drain();
    CHECK(inotify_rm_watch(ifd, wd) == 0);
    CHECK(expect_ev(wd, IN_IGNORED, NULL));
    fd = open(P("unseen"), O_CREAT | O_WRONLY, 0644);
    close(fd);
    CHECK(unlink(P("unseen")) == 0);
    pump(50);
    CHECK(q_len == 0);
    drain();
}

static void test_file(void)
{
    int fd = open(P("f"), O_CREAT | O_WRONLY, 0644);
    REQUIRE(fd >= 0);
    int wd = inotify_add_watch(ifd, P("f"), IN_MODIFY | IN_CLOSE_WRITE | IN_ATTRIB | IN_DELETE_SELF);
    REQUIRE(wd >= 0);
    CHECK(write(fd, "data", 4) == 4);
    CHECK(expect_ev(wd, IN_MODIFY, ""));                    /* watching the file itself: no name */
    CHECK(fchmod(fd, 0640) == 0);
    CHECK(expect_ev(wd, IN_ATTRIB, ""));
    close(fd);
    CHECK(expect_ev(wd, IN_CLOSE_WRITE, ""));

    /* A mask limits what is reported: this watch only wants CLOSE_WRITE. */
    fd = open(P("g"), O_CREAT | O_WRONLY, 0644);
    REQUIRE(fd >= 0);
    int wd2 = inotify_add_watch(ifd, P("g"), IN_CLOSE_WRITE);
    REQUIRE(wd2 >= 0 && wd2 != wd);
    CHECK(write(fd, "data", 4) == 4);
    close(fd);
    CHECK(expect_ev(wd2, IN_CLOSE_WRITE, ""));
    CHECK(q_len == 0);                                      /* in particular no IN_MODIFY before it */
    CHECK(unlink(P("g")) == 0);
    CHECK(expect_ev(wd2, IN_IGNORED, NULL));                /* watch dies with the file */

    CHECK(unlink(P("f")) == 0);
    CHECK(expect_ev(wd, IN_DELETE_SELF, NULL));
    CHECK(expect_ev(wd, IN_IGNORED, NULL));

    errno = 0;
    CHECK(inotify_add_watch(ifd, P("does-not-exist"), IN_MODIFY) == -1 && errno == ENOENT);
    errno = 0;
    CHECK(inotify_add_watch(ifd, base, 0) == -1 && errno == EINVAL);
    errno = 0;
    CHECK(inotify_rm_watch(ifd, 12345) == -1 && errno == EINVAL);
    errno = 0;
    CHECK(inotify_add_watch(0x7ffe, base, IN_CREATE) == -1 && errno == EBADF);
}

int main(void)
{
    TEST_INIT("t_inotify");
    snprintf(base, sizeof base, "/tmp/t_inotify.%d", (int)getpid());
    REQUIRE(mkdir(base, 0755) == 0);
    ifd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    REQUIRE(ifd >= 0);
    CHECK(fcntl(ifd, F_GETFD) == FD_CLOEXEC && (fcntl(ifd, F_GETFL) & O_NONBLOCK));
    int plain = inotify_init();
    CHECK(plain >= 0 && fcntl(plain, F_GETFD) == 0);
    close(plain);

    test_directory();
    test_file();
    CHECK(malformed == 0);

    /* A blocking read is woken by an event. */
    int bfd = inotify_init1(0);
    REQUIRE(bfd >= 0);
    int wd = inotify_add_watch(bfd, base, IN_CREATE);
    pid_t pid = fork();
    REQUIRE(pid >= 0);
    if (pid == 0) {
        sleep_ms(30);
        int c = open(P("late"), O_CREAT | O_WRONLY, 0644);
        _exit(c >= 0 ? 0 : 10);
    }
    char buf[256] __attribute__((aligned(8)));
    ssize_t n;
    while ((n = read(bfd, buf, sizeof buf)) == -1 && errno == EINTR)
        ;
    struct inotify_event *e = (struct inotify_event *)buf;
    CHECK(n >= (ssize_t)sizeof *e && e->wd == wd && (e->mask & IN_CREATE) && strcmp(e->name, "late") == 0);
    CHECK(e->len % 4 == 0 || e->len >= 5);                  /* padded name, NULs after it */
    CHECK_CHILD_EXIT(pid, 0);
    close(bfd);
    close(ifd);
    CHECK(unlink(P("late")) == 0);
    CHECK(rmdir(base) == 0);
    TEST_DONE();
}
