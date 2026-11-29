/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* Print the answers of /dev/input/eventN to the ioctl sequence libevdev/libinput use at device start (debugging aid). */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/input.h>
#include <stdio.h>
#include <time.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#define T(expr) do { errno = 0; long r_ = (long)(expr); printf("  %-52s = %ld%s%s\n", #expr, r_, r_ < 0 ? " " : "", r_ < 0 ? strerror(errno) : ""); } while (0)

int main(int argc, char **argv)
{
    for (int a = 1; a < argc; a++) {
        int fd = open(argv[a], O_RDWR | O_NONBLOCK);
        printf("%s fd=%d\n", argv[a], fd);
        if (fd < 0) continue;
        int ver; char name[64], phys[64], uniq[64]; struct input_id id; unsigned long b[16]; unsigned char big[96]; int rep[2]; struct input_absinfo ai;
        T(ioctl(fd, EVIOCGVERSION, &ver));
        T(ioctl(fd, EVIOCGID, &id));
        T(ioctl(fd, EVIOCGNAME(sizeof name), name));
        T(ioctl(fd, EVIOCGPHYS(sizeof phys), phys));
        T(ioctl(fd, EVIOCGUNIQ(sizeof uniq), uniq));
        T(ioctl(fd, EVIOCGPROP(sizeof b), b));
        T(ioctl(fd, EVIOCGBIT(0, sizeof b), b));
        printf("  ev bits %lx\n", b[0]);
        unsigned long ev = b[0];
        for (int t = 1; t < 0x20; t++) if (ev >> t & 1) {
            errno = 0; long r = ioctl(fd, EVIOCGBIT(t, sizeof big), big);
            printf("  EVIOCGBIT(%d) = %ld %s\n", t, r, r < 0 ? strerror(errno) : "");
        }
        T(ioctl(fd, EVIOCGKEY(sizeof big), big));
        T(ioctl(fd, EVIOCGLED(sizeof big), big));
        T(ioctl(fd, EVIOCGSW(sizeof big), big));
        T(ioctl(fd, EVIOCGREP, rep));
        T(ioctl(fd, EVIOCGABS(0), &ai));
        int clk = CLOCK_MONOTONIC;
        T(ioctl(fd, EVIOCSCLOCKID, &clk));
        T(ioctl(fd, EVIOCGRAB, (void *)1));
        T(ioctl(fd, EVIOCGRAB, (void *)0));
        T(ioctl(fd, EVIOCREVOKE, (void *)0));
        close(fd);
    }
    return 0;
}
