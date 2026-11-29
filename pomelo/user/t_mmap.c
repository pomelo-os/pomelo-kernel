/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* File-backed and shared mappings: MAP_PRIVATE / MAP_SHARED on files, shared
 * anonymous memory, memfd, POSIX shm, madvise(MADV_DONTNEED), mprotect. */
#define _GNU_SOURCE
#include "test.h"
#include <fcntl.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/stat.h>

#define PG 4096
#define TAIL 100                                /* bytes in the file's last, partial page */
#define FILE_LEN (3 * PG + TAIL)

static char path[64];

static int all_eq(const unsigned char *p, size_t len, unsigned char v)
{
    for (size_t i = 0; i < len; i++)
        if (p[i] != v)
            return 0;
    return 1;
}

/* Fresh file: page i is filled with 'A' + i, the tail with 'T'. */
static int make_file(void)
{
    static unsigned char buf[FILE_LEN];
    for (int i = 0; i < 3; i++)
        memset(buf + i * PG, 'A' + i, PG);
    memset(buf + 3 * PG, 'T', TAIL);
    int fd = open(path, O_CREAT | O_TRUNC | O_RDWR, 0644);
    REQUIRE(fd >= 0);
    REQUIRE(write_all(fd, buf, sizeof buf) == (ssize_t)sizeof buf);
    return fd;
}

static void test_private(void)
{
    unsigned char buf[PG];
    int fd = make_file();

    unsigned char *ro = mmap(NULL, 4 * PG, PROT_READ, MAP_PRIVATE, fd, 0);
    REQUIRE(ro != MAP_FAILED);
    CHECK(all_eq(ro, PG, 'A') && all_eq(ro + PG, PG, 'B') && all_eq(ro + 2 * PG, PG, 'C'));
    CHECK(all_eq(ro + 3 * PG, TAIL, 'T'));
    CHECK(all_eq(ro + 3 * PG + TAIL, PG - TAIL, 0));        /* past EOF in the last page */

    /* Writes to a private mapping stay private: not in the file, not in other mappings. */
    unsigned char *rw = mmap(NULL, 4 * PG, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
    REQUIRE(rw != MAP_FAILED);
    CHECK(all_eq(rw + PG, PG, 'B'));
    memset(rw, 'x', 2 * PG);
    rw[3 * PG + TAIL + 5] = 'y';
    CHECK(pread(fd, buf, PG, 0) == PG && all_eq(buf, PG, 'A'));
    CHECK(pread(fd, buf, PG, PG) == PG && all_eq(buf, PG, 'B'));
    CHECK(all_eq(ro, PG, 'A') && all_eq(ro + PG, PG, 'B'));
    CHECK(all_eq(rw, 2 * PG, 'x') && all_eq(rw + 2 * PG, PG, 'C'));
    struct stat st;
    CHECK(fstat(fd, &st) == 0 && st.st_size == FILE_LEN);

    /* Copy-on-write across fork: the child's private writes are its own. */
    pid_t pid = fork();
    REQUIRE(pid >= 0);
    if (pid == 0) {
        CHILD_CHECK(all_eq(rw, 2 * PG, 'x') && all_eq(rw + 2 * PG, PG, 'C'), 10);
        memset(rw, 'z', 3 * PG);
        _exit(0);
    }
    CHECK_CHILD_EXIT(pid, 0);
    CHECK(all_eq(rw, 2 * PG, 'x') && all_eq(rw + 2 * PG, PG, 'C'));

    /* A read-only private mapping cannot be written, but can be made writable. */
    CHECK(mprotect(ro, PG, PROT_READ | PROT_WRITE) == 0);
    ro[0] = 'q';
    CHECK(pread(fd, buf, 1, 0) == 1 && buf[0] == 'A');
    CHECK(munmap(ro, 4 * PG) == 0 && munmap(rw, 4 * PG) == 0);

    /* Works from a read-only descriptor too. */
    int rfd = open(path, O_RDONLY);
    REQUIRE(rfd >= 0);
    rw = mmap(NULL, PG, PROT_READ | PROT_WRITE, MAP_PRIVATE, rfd, 0);
    CHECK(rw != MAP_FAILED);
    if (rw != MAP_FAILED) {
        rw[0] = '!';
        CHECK(rw[1] == 'A');
        CHECK(munmap(rw, PG) == 0);
    }
    /* ...but a writable *shared* mapping of a read-only descriptor is refused. */
    errno = 0;
    CHECK(mmap(NULL, PG, PROT_READ | PROT_WRITE, MAP_SHARED, rfd, 0) == MAP_FAILED && errno == EACCES);
    unsigned char *sro = mmap(NULL, PG, PROT_READ, MAP_SHARED, rfd, 0);
    CHECK(sro != MAP_FAILED && sro[0] == 'A');
    if (sro != MAP_FAILED)
        munmap(sro, PG);
    close(rfd);
    close(fd);
}

static void test_shared(void)
{
    unsigned char buf[PG];
    int fd = make_file();

    unsigned char *m = mmap(NULL, 4 * PG, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    REQUIRE(m != MAP_FAILED);
    CHECK(all_eq(m, PG, 'A') && all_eq(m + 3 * PG, TAIL, 'T'));

    /* mapping -> file */
    memset(m + PG, 'S', PG);
    CHECK(msync(m, 4 * PG, MS_SYNC) == 0);
    CHECK(pread(fd, buf, PG, PG) == PG && all_eq(buf, PG, 'S'));
    CHECK(lseek(fd, PG, SEEK_SET) == PG);
    CHECK(read(fd, buf, PG) == PG && all_eq(buf, PG, 'S'));

    /* file -> mapping, through pwrite() and through write() */
    memset(buf, 'W', PG);
    CHECK(pwrite(fd, buf, 100, 2 * PG + 50) == 100);
    CHECK(all_eq(m + 2 * PG, 50, 'C') && all_eq(m + 2 * PG + 50, 100, 'W') && m[2 * PG + 150] == 'C');
    CHECK(lseek(fd, 0, SEEK_SET) == 0);
    CHECK(write(fd, buf, 10) == 10);
    CHECK(all_eq(m, 10, 'W') && m[10] == 'A');

    /* A second mapping of the same file aliases the first. */
    unsigned char *m2 = mmap(NULL, PG, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    REQUIRE(m2 != MAP_FAILED && m2 != m);
    m2[20] = '2';
    CHECK(m[20] == '2');
    m[21] = '1';
    CHECK(m2[21] == '1');
    CHECK(munmap(m2, PG) == 0);

    /* Another process, mapping the file by name, sees the same pages both ways. */
    int go[2], done[2];
    char c;
    REQUIRE(pipe(go) == 0 && pipe(done) == 0);
    pid_t pid = fork();
    REQUIRE(pid >= 0);
    if (pid == 0) {
        close(go[1]);
        close(done[0]);
        int cfd = open(path, O_RDWR);
        CHILD_CHECK(cfd >= 0, 10);
        unsigned char *cm = mmap(NULL, 4 * PG, PROT_READ | PROT_WRITE, MAP_SHARED, cfd, 0);
        CHILD_CHECK(cm != MAP_FAILED, 11);
        close(cfd);
        CHILD_CHECK(all_eq(cm + PG, PG, 'S') && cm[20] == '2', 12);
        memset(cm + PG, 'K', PG);                           /* child -> parent */
        CHILD_CHECK(write(done[1], "1", 1) == 1, 13);
        CHILD_CHECK(read(go[0], &c, 1) == 1, 14);
        CHILD_CHECK(cm[0] == 'P' && all_eq(m, 1, 'P'), 15); /* parent -> child, both views */
        _exit(0);
    }
    close(go[0]);
    close(done[1]);
    CHECK(read(done[0], &c, 1) == 1);
    CHECK(all_eq(m + PG, PG, 'K'));
    CHECK(pread(fd, buf, PG, PG) == PG && all_eq(buf, PG, 'K'));
    m[0] = 'P';
    CHECK(write(go[1], "g", 1) == 1);
    CHECK_CHILD_EXIT(pid, 0);
    close(go[1]);
    close(done[0]);

    /* Bytes stored past EOF in the last page do not grow the file. */
    m[3 * PG + TAIL + 1] = 'e';
    struct stat st;
    CHECK(fstat(fd, &st) == 0 && st.st_size == FILE_LEN);

    /* The mapping outlives the descriptor and even the name. */
    CHECK(close(fd) == 0);
    CHECK(unlink(path) == 0);
    CHECK(all_eq(m + PG, PG, 'K'));
    memset(m + PG, 'L', PG);
    CHECK(all_eq(m + PG, PG, 'L'));
    CHECK(munmap(m, 4 * PG) == 0);
}

static void test_offsets(void)
{
    int fd = make_file();

    unsigned char *m = mmap(NULL, PG, PROT_READ, MAP_PRIVATE, fd, 2 * PG);
    REQUIRE(m != MAP_FAILED);
    CHECK(all_eq(m, PG, 'C'));
    CHECK(munmap(m, PG) == 0);
    m = mmap(NULL, 2 * PG, PROT_READ | PROT_WRITE, MAP_SHARED, fd, PG);
    REQUIRE(m != MAP_FAILED);
    CHECK(all_eq(m, PG, 'B') && all_eq(m + PG, PG, 'C'));
    m[PG] = 'o';
    unsigned char c = 0;
    CHECK(pread(fd, &c, 1, 2 * PG) == 1 && c == 'o');
    CHECK(munmap(m, 2 * PG) == 0);

    errno = 0;
    CHECK(mmap(NULL, PG, PROT_READ, MAP_PRIVATE, fd, 100) == MAP_FAILED && errno == EINVAL);
    errno = 0;
    CHECK(mmap(NULL, 0, PROT_READ, MAP_PRIVATE, fd, 0) == MAP_FAILED && errno == EINVAL);
    errno = 0;
    CHECK(mmap(NULL, PG, PROT_READ, MAP_PRIVATE, 12345, 0) == MAP_FAILED && errno == EBADF);
    errno = 0;                                              /* neither private nor shared */
    CHECK(mmap(NULL, PG, PROT_READ, 0, fd, 0) == MAP_FAILED && errno == EINVAL);

    /* MAP_FIXED file mapping over part of an anonymous one. */
    unsigned char *area = mmap(NULL, 3 * PG, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    REQUIRE(area != MAP_FAILED);
    memset(area, 0x7e, 3 * PG);
    m = mmap(area + PG, PG, PROT_READ, MAP_PRIVATE | MAP_FIXED, fd, 0);
    CHECK(m == area + PG);
    CHECK(area[PG - 1] == 0x7e && area[PG] == 'A' && area[2 * PG - 1] == 'A' && area[2 * PG] == 0x7e);
    /* Unmapping the middle of a file mapping leaves both sides intact. */
    CHECK(munmap(area, 3 * PG) == 0);
    m = mmap(NULL, 3 * PG, PROT_READ, MAP_PRIVATE, fd, 0);
    REQUIRE(m != MAP_FAILED);
    CHECK(munmap(m + PG, PG) == 0);
    CHECK(m[0] == 'A' && m[2 * PG] == 'o' && m[3 * PG - 1] == 'C');   /* 'o' stored above */
    CHECK(munmap(m, PG) == 0 && munmap(m + 2 * PG, PG) == 0);
    close(fd);

    /* A file much shorter than a page: the rest of the page is zero. */
    fd = open(path, O_CREAT | O_TRUNC | O_RDWR, 0644);
    REQUIRE(fd >= 0);
    CHECK(write(fd, "tiny file!", 10) == 10);
    m = mmap(NULL, PG, PROT_READ, MAP_PRIVATE, fd, 0);
    REQUIRE(m != MAP_FAILED);
    CHECK(memcmp(m, "tiny file!", 10) == 0 && all_eq(m + 10, PG - 10, 0));
    CHECK(munmap(m, PG) == 0);
    /* Growing the file with ftruncate makes the new range mappable (zeros). */
    CHECK(ftruncate(fd, 2 * PG) == 0);
    m = mmap(NULL, 2 * PG, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    REQUIRE(m != MAP_FAILED);
    CHECK(memcmp(m, "tiny file!", 10) == 0 && all_eq(m + 10, 2 * PG - 10, 0));
    m[2 * PG - 1] = 'E';
    CHECK(pread(fd, &c, 1, 2 * PG - 1) == 1 && c == 'E');
    CHECK(munmap(m, 2 * PG) == 0);
    close(fd);
    CHECK(unlink(path) == 0);
}

static void test_shared_anon(void)
{
    enum { ROUNDS = 1000 };
    volatile long *counter = mmap(NULL, PG, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    long *private = mmap(NULL, PG, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    REQUIRE(counter != MAP_FAILED && private != MAP_FAILED);
    CHECK(counter[0] == 0);
    counter[0] = 5;
    private[0] = 5;

    pid_t pid = fork();
    REQUIRE(pid >= 0);
    if (pid == 0) {
        for (int i = 0; i < ROUNDS; i++)
            counter[0]++;
        private[0] = 999;
        _exit(0);
    }
    CHECK_CHILD_EXIT(pid, 0);
    CHECK(counter[0] == 5 + ROUNDS);                        /* shared with the child */
    CHECK(private[0] == 5);                                 /* this one is not */

    /* Strict alternation through the shared page, two generations deep. */
    int a[2], b[2];
    char c;
    REQUIRE(pipe(a) == 0 && pipe(b) == 0);
    counter[1] = 0;
    pid = fork();
    REQUIRE(pid >= 0);
    if (pid == 0) {
        pid_t grand = fork();                               /* the grandchild shares it too */
        if (grand == 0) {
            counter[2] = 77;
            _exit(0);
        }
        CHILD_CHECK(grand > 0 && exited_with(wait_for(grand), 0), 10);
        for (int i = 0; i < 20; i++) {
            CHILD_CHECK(read(a[0], &c, 1) == 1, 11);
            CHILD_CHECK(counter[1] == 2 * i + 1, 12);
            counter[1]++;
            CHILD_CHECK(write(b[1], "c", 1) == 1, 13);
        }
        _exit(0);
    }
    for (int i = 0; i < 20; i++) {
        counter[1]++;
        CHECK(write(a[1], "p", 1) == 1);
        CHECK(read(b[0], &c, 1) == 1);
        if (counter[1] != 2 * i + 2) {
            CHECK(counter[1] == 2 * i + 2);
            break;
        }
    }
    close(a[1]);                                            /* unblocks the child if we bailed out */
    CHECK_CHILD_EXIT(pid, 0);
    CHECK(counter[1] == 40 && counter[2] == 77);
    close(a[0]), close(b[0]), close(b[1]);
    CHECK(munmap((void *)counter, PG) == 0 && munmap(private, PG) == 0);
}

static void test_memfd(void)
{
    unsigned char buf[16];
    int fd = memfd_create("t_mmap", MFD_CLOEXEC);
    REQUIRE(fd >= 0);
    CHECK(fcntl(fd, F_GETFD) == FD_CLOEXEC);
    struct stat st;
    CHECK(fstat(fd, &st) == 0 && st.st_size == 0);
    CHECK(ftruncate(fd, 2 * PG) == 0);
    CHECK(fstat(fd, &st) == 0 && st.st_size == 2 * PG);

    unsigned char *m1 = mmap(NULL, 2 * PG, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    unsigned char *m2 = mmap(NULL, 2 * PG, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    unsigned char *m3 = mmap(NULL, PG, PROT_READ, MAP_SHARED, fd, PG);
    REQUIRE(m1 != MAP_FAILED && m2 != MAP_FAILED && m3 != MAP_FAILED);
    CHECK(m1 != m2 && all_eq(m1, 2 * PG, 0));
    memset(m1, 'm', 2 * PG);
    CHECK(all_eq(m2, 2 * PG, 'm') && all_eq(m3, PG, 'm'));
    m2[PG + 7] = 'M';
    CHECK(m1[PG + 7] == 'M' && m3[7] == 'M');
    /* The descriptor is an ordinary file as well. */
    CHECK(pread(fd, buf, 8, PG) == 8 && memcmp(buf, "mmmmmmmM", 8) == 0);
    CHECK(pwrite(fd, "fd", 2, 0) == 2);
    CHECK(m1[0] == 'f' && m2[1] == 'd');

    /* Shared with a child through the inherited mapping; survives close(fd). */
    CHECK(close(fd) == 0);
    pid_t pid = fork();
    REQUIRE(pid >= 0);
    if (pid == 0) {
        CHILD_CHECK(m1[0] == 'f', 10);
        m2[100] = 'c';
        _exit(0);
    }
    CHECK_CHILD_EXIT(pid, 0);
    CHECK(m1[100] == 'c');
    CHECK(munmap(m1, 2 * PG) == 0 && munmap(m2, 2 * PG) == 0 && munmap(m3, PG) == 0);
}

static void test_shm(void)
{
    char name[64];
    snprintf(name, sizeof name, "/t_mmap.%d", (int)getpid());
    shm_unlink(name);

    int fd = shm_open(name, O_CREAT | O_EXCL | O_RDWR, 0600);
    REQUIRE(fd >= 0);
    errno = 0;
    CHECK(shm_open(name, O_CREAT | O_EXCL | O_RDWR, 0600) == -1 && errno == EEXIST);
    CHECK(ftruncate(fd, PG) == 0);
    char *m = mmap(NULL, PG, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    REQUIRE(m != MAP_FAILED);
    strcpy(m, "posix shared memory");
    CHECK(munmap(m, PG) == 0);
    close(fd);

    /* A different process opens it by name and finds the data. */
    pid_t pid = fork();
    REQUIRE(pid >= 0);
    if (pid == 0) {
        int cfd = shm_open(name, O_RDWR, 0);
        CHILD_CHECK(cfd >= 0, 10);
        char *cm = mmap(NULL, PG, PROT_READ | PROT_WRITE, MAP_SHARED, cfd, 0);
        CHILD_CHECK(cm != MAP_FAILED, 11);
        CHILD_CHECK(strcmp(cm, "posix shared memory") == 0, 12);
        strcpy(cm, "reply from the child");
        _exit(0);
    }
    CHECK_CHILD_EXIT(pid, 0);
    fd = shm_open(name, O_RDONLY, 0);
    REQUIRE(fd >= 0);
    m = mmap(NULL, PG, PROT_READ, MAP_SHARED, fd, 0);
    REQUIRE(m != MAP_FAILED);
    CHECK(strcmp(m, "reply from the child") == 0);
    close(fd);
    CHECK(shm_unlink(name) == 0);
    CHECK(strcmp(m, "reply from the child") == 0);          /* still mapped after unlink */
    CHECK(munmap(m, PG) == 0);
    errno = 0;
    CHECK(shm_open(name, O_RDWR, 0) == -1 && errno == ENOENT);
    errno = 0;
    CHECK(shm_unlink(name) == -1 && errno == ENOENT);
}

static void test_madvise(void)
{
    unsigned char *p = mmap(NULL, 8 * PG, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    REQUIRE(p != MAP_FAILED);
    memset(p, 0xd7, 8 * PG);
    CHECK(madvise(p + 2 * PG, 4 * PG, MADV_DONTNEED) == 0);
    CHECK(all_eq(p, 2 * PG, 0xd7));                         /* outside the range: untouched */
    CHECK(all_eq(p + 2 * PG, 4 * PG, 0));                   /* inside: fresh zero pages */
    CHECK(all_eq(p + 6 * PG, 2 * PG, 0xd7));
    memset(p + 2 * PG, 0x11, 4 * PG);                       /* and usable again */
    CHECK(all_eq(p + 2 * PG, 4 * PG, 0x11));
    CHECK(madvise(p, 8 * PG, MADV_DONTNEED) == 0);
    CHECK(all_eq(p, 8 * PG, 0));
    /* Never-touched pages are fine too. */
    CHECK(madvise(p, 8 * PG, MADV_DONTNEED) == 0);
    CHECK(munmap(p, 8 * PG) == 0);
}

/* Runs `fn` in a child and reports how it ended. */
static int child_status(void (*fn)(unsigned char *), unsigned char *arg)
{
    pid_t pid = fork();
    REQUIRE(pid >= 0);
    if (pid == 0) {
        signal(SIGSEGV, SIG_DFL);
        fn(arg);
        _exit(0);
    }
    return wait_for(pid);
}

static void poke(unsigned char *p)
{
    *(volatile unsigned char *)p = 'X';
}

static void peek(unsigned char *p)
{
    volatile unsigned char c = *(volatile unsigned char *)p;
    (void)c;
}

static void test_mprotect(void)
{
    unsigned char c = 0;
    int fd = make_file();
    unsigned char *m = mmap(NULL, 3 * PG, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    REQUIRE(m != MAP_FAILED);

    CHECK(exited_with(child_status(poke, m + PG), 0));      /* writable: child stores 'X' */
    CHECK(m[PG] == 'X');
    CHECK(mprotect(m + PG, PG, PROT_READ) == 0);
    CHECK(killed_by(child_status(poke, m + PG), SIGSEGV));  /* read-only: write faults */
    CHECK(exited_with(child_status(peek, m + PG), 0));
    CHECK(m[PG] == 'X' && m[PG + 1] == 'B');                /* contents survive the change */
    CHECK(exited_with(child_status(poke, m), 0));           /* neighbours are still writable */
    CHECK(exited_with(child_status(poke, m + 2 * PG), 0));
    CHECK(mprotect(m + PG, PG, PROT_NONE) == 0);
    CHECK(killed_by(child_status(peek, m + PG), SIGSEGV));
    CHECK(mprotect(m + PG, PG, PROT_READ | PROT_WRITE) == 0);
    m[PG + 2] = 'w';
    CHECK(pread(fd, &c, 1, PG + 2) == 1 && c == 'w');       /* still the shared file page */
    CHECK(munmap(m, 3 * PG) == 0);

    /* A read-only mapping faults on write from the start; unmapped memory on any access. */
    m = mmap(NULL, PG, PROT_READ, MAP_PRIVATE, fd, 0);
    REQUIRE(m != MAP_FAILED);
    CHECK(killed_by(child_status(poke, m), SIGSEGV));
    CHECK(munmap(m, PG) == 0);
    CHECK(killed_by(child_status(peek, m), SIGSEGV));

    /* Executable file mappings are what ld.so relies on: read+exec must work. */
    m = mmap(NULL, PG, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, 0);
    CHECK(m != MAP_FAILED);
    if (m != MAP_FAILED) {
        CHECK(m[0] == 'X' || m[0] == 'A');
        /* ld.so's sequence: map a segment, then mprotect part of it to another mode. */
        CHECK(mprotect(m, PG, PROT_READ) == 0);
        CHECK(munmap(m, PG) == 0);
    }

    if (on_pomelo()) {
        /* Pomelo policy (not stock Linux): nothing is ever writable and executable. */
        errno = 0;
        CHECK(mmap(NULL, PG, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE, fd, 0) == MAP_FAILED);
        CHECK(mmap(NULL, PG, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_SHARED, fd, 0) == MAP_FAILED);
        m = mmap(NULL, PG, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
        CHECK(m != MAP_FAILED && mprotect(m, PG, PROT_READ | PROT_WRITE | PROT_EXEC) == -1);
        if (m != MAP_FAILED)
            munmap(m, PG);
    } else {
        printf("t_mmap: [host] skipping the W^X file-mapping checks (Pomelo-only policy)\n");
    }
    close(fd);
    CHECK(unlink(path) == 0);
}

int main(void)
{
    TEST_INIT("t_mmap");
    snprintf(path, sizeof path, "/tmp/t_mmap.%d", (int)getpid());
    test_private();
    unlink(path);
    test_shared();
    test_offsets();
    test_shared_anon();
    test_memfd();
    test_shm();
    test_madvise();
    test_mprotect();
    CHECK(access(path, F_OK) == -1);
    unlink(path);
    TEST_DONE();
}
