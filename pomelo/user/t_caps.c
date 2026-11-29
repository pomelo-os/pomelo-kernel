/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* capget / capset (libcap's cap_get_proc / cap_set_proc; PulseAudio calls cap_set_proc at start and aborts when it fails).
 * Privilege here is euid == 0: root reports all capabilities and may set any set, others hold none and may only set the empty set. */
#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>
#include "test.h"

struct hdr { uint32_t version; int pid; };
struct dat { uint32_t eff, perm, inh; };
#define V3 0x20080522u

int main(void)
{
    TEST_INIT("t_caps");
    struct hdr h = { V3, 0 };
    struct dat d[2];
    memset(d, 0xaa, sizeof d);
    CHECK(syscall(SYS_capget, &h, d) == 0);
    CHECK(d[0].eff == 0xffffffffu && d[0].perm == 0xffffffffu && d[1].eff == 0x1ff && d[1].perm == 0x1ff);   /* root */
    CHECK(syscall(SYS_capget, &h, NULL) == 0);                                    /* version probe style call */
    struct hdr bad = { 0x12345678, 0 };
    errno = 0;
    CHECK(syscall(SYS_capget, &bad, d) == -1 && errno == EINVAL && bad.version == V3);   /* kernel tells its version */
    struct hdr other = { V3, 99999 };
    errno = 0;
    CHECK(syscall(SYS_capget, &other, d) == -1 && errno == ESRCH);
    memset(d, 0, sizeof d);
    CHECK(syscall(SYS_capset, &h, d) == 0);                                       /* what pa_drop_caps does (as root) */
    if (setuid(1000) == 0) {
        memset(d, 0xaa, sizeof d);
        CHECK(syscall(SYS_capget, &h, d) == 0 && d[0].eff == 0 && d[1].eff == 0 && d[0].perm == 0);
        memset(d, 0, sizeof d);
        CHECK(syscall(SYS_capset, &h, d) == 0);                                   /* PulseAudio as a normal user */
        d[0].eff = 1;
        errno = 0;
        CHECK(syscall(SYS_capset, &h, d) == -1 && errno == EPERM);                /* cannot gain one */
    } else {
        printf("t_caps: setuid failed, unprivileged part skipped\n");
        t_failures++;
    }
    if (t_failures == 0) printf("t_caps: all passed\n");
    return t_failures ? 1 : 0;
}
