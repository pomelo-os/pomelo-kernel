/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* DRM syncobj / sync_file / dma-buf fence interfaces (init=/bin/t_sync). */
#define _GNU_SOURCE
#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <sys/ioctl.h>
#include <xf86drm.h>
#include <drm.h>
#include <linux/sync_file.h>
#include <linux/dma-buf.h>
#include "test.h"

static int64_t now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000000000LL + ts.tv_nsec;
}

int main(void)
{
    TEST_INIT("t_sync");
    int fd = open("/dev/dri/card0", O_RDWR);
    REQUIRE(fd >= 0);
    int rfd = open("/dev/dri/renderD128", O_RDWR);
    uint64_t cap = 0;
    CHECK(drmGetCap(fd, DRM_CAP_SYNCOBJ, &cap) == 0 && cap == 1);
    CHECK(drmGetCap(fd, DRM_CAP_SYNCOBJ_TIMELINE, &cap) == 0 && cap == 1);

    /* binary: signalled at creation */
    uint32_t a, b, c;
    CHECK(drmSyncobjCreate(fd, DRM_SYNCOBJ_CREATE_SIGNALED, &a) == 0);
    CHECK(drmSyncobjWait(fd, &a, 1, 0, 0, NULL) == 0);
    /* empty: not waitable without WAIT_FOR_SUBMIT */
    CHECK(drmSyncobjCreate(fd, 0, &b) == 0);
    CHECK(drmSyncobjWait(fd, &b, 1, 0, 0, NULL) == -EINVAL);
    int64_t t0 = now_ns();
    CHECK(drmSyncobjWait(fd, &b, 1, t0 + 50000000, DRM_SYNCOBJ_WAIT_FLAGS_WAIT_FOR_SUBMIT, NULL) == -ETIME);
    int64_t waited = now_ns() - t0;
    CHECK(waited >= 45000000 && waited < 500000000);
    printf("t_sync: timed wait took %lld ms\n", (long long)(waited / 1000000));

    /* signalled by another process while we block */
    pid_t pid = fork();
    if (pid == 0) {
        usleep(150000);
        int cfd = open("/dev/dri/card0", O_RDWR);
        CHILD_CHECK(cfd >= 0, 2);
        /* share through an fd: export here, the parent cannot see our handles */
        _exit(0);
    }
    CHECK(wait_for(pid) == 0);
    /* cross-process: export as fd, signal through the imported handle */
    int sfd = -1;
    CHECK(drmSyncobjHandleToFD(fd, b, &sfd) == 0 && sfd >= 0);
    pid = fork();
    if (pid == 0) {
        usleep(200000);
        int cfd = open("/dev/dri/card0", O_RDWR);
        uint32_t h;
        CHILD_CHECK(drmSyncobjFDToHandle(cfd, sfd, &h) == 0, 3);
        CHILD_CHECK(drmSyncobjSignal(cfd, &h, 1) == 0, 4);
        _exit(0);
    }
    t0 = now_ns();
    CHECK(drmSyncobjWait(fd, &b, 1, t0 + 5000000000LL, DRM_SYNCOBJ_WAIT_FLAGS_WAIT_FOR_SUBMIT, NULL) == 0);
    waited = now_ns() - t0;
    CHECK(waited >= 150000000 && waited < 3000000000LL);
    printf("t_sync: cross-process wait took %lld ms\n", (long long)(waited / 1000000));
    CHECK(wait_for(pid) == 0);
    CHECK(drmSyncobjWait(fd, &b, 1, 0, 0, NULL) == 0);

    /* reset, wait-all/any with several */
    CHECK(drmSyncobjReset(fd, &b, 1) == 0);
    uint32_t two[2] = {a, b};
    uint32_t first = 99;
    CHECK(drmSyncobjWait(fd, two, 2, 0, 0, &first) == -EINVAL);  /* b has no fence now: EINVAL */
    CHECK(drmSyncobjSignal(fd, &b, 1) == 0);
    CHECK(drmSyncobjWait(fd, two, 2, 0, DRM_SYNCOBJ_WAIT_FLAGS_WAIT_ALL, &first) == 0);
    CHECK(drmSyncobjWait(fd, two, 2, 0, 0, &first) == 0 && first == 0);

    /* sync_file export / import / poll / merge / info */
    int sf1 = -1, sf2 = -1;
    CHECK(drmSyncobjExportSyncFile(fd, a, &sf1) == 0 && sf1 >= 0);
    CHECK(drmSyncobjExportSyncFile(fd, b, &sf2) == 0 && sf2 >= 0);
    struct pollfd p = {.fd = sf1, .events = POLLIN};
    CHECK(poll(&p, 1, 0) == 1 && (p.revents & POLLIN));
    struct sync_merge_data m = {.fd2 = sf2, .name = "merged"};
    CHECK(ioctl(sf1, SYNC_IOC_MERGE, &m) == 0 && m.fence >= 0);
    struct sync_file_info info = {0};
    CHECK(ioctl(m.fence, SYNC_IOC_FILE_INFO, &info) == 0 && info.num_fences == 2 && info.status == 1);
    struct sync_fence_info fi[2] = {{{0}}};
    info.sync_fence_info = (uintptr_t)fi;
    CHECK(ioctl(m.fence, SYNC_IOC_FILE_INFO, &info) == 0 && fi[0].status == 1 && fi[0].timestamp_ns != 0);
    CHECK(strcmp(info.name, "merged") == 0);
    CHECK(drmSyncobjCreate(fd, 0, &c) == 0);
    CHECK(drmSyncobjImportSyncFile(fd, c, m.fence) == 0);
    CHECK(drmSyncobjWait(fd, &c, 1, 0, 0, NULL) == 0);
    close(sf1); close(sf2); close(m.fence);

    /* timeline */
    uint32_t tl;
    uint64_t q0 = 0;
    CHECK(drmSyncobjCreate(fd, 0, &tl) == 0);
    uint64_t pt = 5;
    CHECK(drmSyncobjTimelineSignal(fd, &tl, &pt, 1) == 0);   /* the first point turns it into a timeline */
    CHECK(drmSyncobjQuery(fd, &tl, &q0, 1) == 0 && q0 == 5);
    int tfd = -1;
    CHECK(drmSyncobjExportSyncFile(fd, a, &tfd) == 0);
    uint32_t t2;
    CHECK(drmSyncobjCreate(fd, 0, &t2) == 0);
    struct drm_syncobj_handle h = {.handle = t2, .fd = tfd, .flags = DRM_SYNCOBJ_FD_TO_HANDLE_FLAGS_IMPORT_SYNC_FILE | DRM_SYNCOBJ_FD_TO_HANDLE_FLAGS_TIMELINE, .point = 1};
    CHECK(drmIoctl(fd, DRM_IOCTL_SYNCOBJ_FD_TO_HANDLE, &h) == 0);
    uint64_t pts[1] = {7};
    CHECK(drmSyncobjTimelineSignal(fd, &t2, pts, 1) == 0);
    uint64_t q = 0;
    CHECK(drmSyncobjQuery(fd, &t2, &q, 1) == 0 && q == 7);
    pts[0] = 6;
    CHECK(drmSyncobjTimelineWait(fd, &t2, pts, 1, 0, 0, NULL) == 0);       /* >= 6: point 7 covers it */
    pts[0] = 9;
    CHECK(drmSyncobjTimelineWait(fd, &t2, pts, 1, now_ns() + 20000000, DRM_SYNCOBJ_WAIT_FLAGS_WAIT_FOR_SUBMIT, NULL) == -ETIME);
    pts[0] = 9;
    CHECK(drmSyncobjTimelineSignal(fd, &t2, pts, 1) == 0);
    CHECK(drmSyncobjTimelineWait(fd, &t2, pts, 1, 0, 0, NULL) == 0);
    CHECK(drmSyncobjQuery2(fd, &t2, &q, 1, 0) == 0 && q == 9);
    /* transfer a point to a binary syncobj */
    CHECK(drmSyncobjTransfer(fd, c, 0, t2, 9, 0) == 0);
    CHECK(drmSyncobjWait(fd, &c, 1, 0, 0, NULL) == 0);
    close(tfd);

    /* render node: syncobj allowed, as in Linux */
    if (rfd >= 0) {
        uint32_t r;
        CHECK(drmSyncobjCreate(rfd, DRM_SYNCOBJ_CREATE_SIGNALED, &r) == 0);
        CHECK(drmSyncobjDestroy(rfd, r) == 0);
        CHECK(drmSyncobjDestroy(rfd, r) == -1);
    }

    /* dma-buf: DMA_BUF_IOCTL_SYNC + export of an (already signalled) fence */
    struct drm_mode_create_dumb cd = {.width = 64, .height = 64, .bpp = 32};
    CHECK(drmIoctl(fd, DRM_IOCTL_MODE_CREATE_DUMB, &cd) == 0);
    int dfd = -1;
    CHECK(drmPrimeHandleToFD(fd, cd.handle, DRM_CLOEXEC, &dfd) == 0);
    struct dma_buf_sync ds = {.flags = DMA_BUF_SYNC_START | DMA_BUF_SYNC_RW};
    CHECK(ioctl(dfd, DMA_BUF_IOCTL_SYNC, &ds) == 0);
    ds.flags = DMA_BUF_SYNC_END | DMA_BUF_SYNC_RW;
    CHECK(ioctl(dfd, DMA_BUF_IOCTL_SYNC, &ds) == 0);
    struct dma_buf_export_sync_file ex = {.flags = DMA_BUF_SYNC_READ};
    CHECK(ioctl(dfd, DMA_BUF_IOCTL_EXPORT_SYNC_FILE, &ex) == 0 && ex.fd >= 0);
    p.fd = ex.fd;
    CHECK(poll(&p, 1, 0) == 1);
    struct dma_buf_import_sync_file im = {.flags = DMA_BUF_SYNC_WRITE, .fd = ex.fd};
    CHECK(ioctl(dfd, DMA_BUF_IOCTL_IMPORT_SYNC_FILE, &im) == 0);
    close(ex.fd); close(dfd);

    /* a bogus handle and a wild array length are refused */
    uint32_t bad = 0xdead;
    CHECK(drmSyncobjWait(fd, &bad, 1, 0, 0, NULL) == -ENOENT);
    struct drm_syncobj_wait w = {.handles = 1, .count_handles = 100000};
    CHECK(drmIoctl(fd, DRM_IOCTL_SYNCOBJ_WAIT, &w) == -1 && errno == EINVAL);
    w = (struct drm_syncobj_wait){.handles = 0x10, .count_handles = 1};
    CHECK(drmIoctl(fd, DRM_IOCTL_SYNCOBJ_WAIT, &w) == -1 && errno == EFAULT);

    close(sfd);
    TEST_DONE();
}
