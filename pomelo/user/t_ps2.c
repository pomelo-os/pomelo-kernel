/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* PS/2 (i8042) keyboard and mouse as evdev devices.  Runs as PID 1 (init=/bin/t_ps2 ps2=kbd|mouse|console);
 * tools/ps2-test.py injects keys / mouse input through the QEMU monitor at each "PS2-READY <phase>" line
 * and this program checks the exact event codes. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/input.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>
#include "test.h"

struct ev {
    uint16_t type, code;
    int32_t value;
};

static int open_named(const char *want)
{
    for (int i = 0; i < 16; i++) {
        char path[64], name[128] = "";
        snprintf(path, sizeof path, "/dev/input/event%d", i);
        int fd = open(path, O_RDWR | O_CLOEXEC);
        if (fd < 0)
            continue;
        if (ioctl(fd, EVIOCGNAME(sizeof name), name) > 0 && strstr(name, want)) {
            printf("t_ps2: %s is \"%s\"\n", path, name);
            return fd;
        }
        close(fd);
    }
    return -1;
}

static int collect(int fd, struct ev *out, int max, int ms, int *syns)
{
    int n = 0;
    *syns = 0;
    struct pollfd p = {.fd = fd, .events = POLLIN};
    while (poll(&p, 1, ms) == 1) {
        struct input_event ie[16];
        ssize_t r = read(fd, ie, sizeof ie);
        if (r <= 0 || r % sizeof(struct input_event))
            break;
        for (ssize_t i = 0; i < r / (ssize_t)sizeof(struct input_event); i++) {
            if (ie[i].type == EV_SYN) {
                (*syns)++;
            } else if (n < max) {
                out[n].type = ie[i].type;
                out[n].code = ie[i].code;
                out[n].value = ie[i].value;
                n++;
            }
        }
        ms = 700;
    }
    return n;
}

static void dump(const struct ev *e, int n)
{
    for (int i = 0; i < n; i++)
        printf("t_ps2:   ev type=%u code=%u value=%d\n", e[i].type, e[i].code, e[i].value);
}

static int idx(const struct ev *e, int n, int type, int code, int value)
{
    for (int i = 0; i < n; i++)
        if (e[i].type == type && e[i].code == code && e[i].value == value)
            return i;
    return -1;
}

static int bit(const unsigned char *b, int n)
{
    return b[n / 8] >> (n % 8) & 1;
}

static void test_kbd(void)
{
    int fd = open_named("AT ");
    REQUIRE(fd >= 0);
    struct input_id id;
    CHECK(ioctl(fd, EVIOCGID, &id) == 0 && id.bustype == BUS_I8042 && id.vendor == 1 && id.product == 1);
    char s[64] = "";
    CHECK(ioctl(fd, EVIOCGPHYS(sizeof s), s) > 0 && !strncmp(s, "isa0060/serio0", 14));
    unsigned char ev[8] = {0}, key[96] = {0}, led[8] = {0};
    ioctl(fd, EVIOCGBIT(0, sizeof ev), ev);
    ioctl(fd, EVIOCGBIT(EV_KEY, sizeof key), key);
    ioctl(fd, EVIOCGBIT(EV_LED, sizeof led), led);
    CHECK(bit(ev, EV_KEY) && bit(ev, EV_LED) && bit(ev, EV_REP));
    CHECK(bit(led, LED_NUML) && bit(led, LED_CAPSL) && bit(led, LED_SCROLLL));
    for (int k = KEY_ESC; k <= KEY_D; k++) /* udev classifies a keyboard by ESC..D */
        CHECK(bit(key, k));
    CHECK(bit(key, KEY_RIGHTCTRL) && bit(key, KEY_KPENTER) && bit(key, KEY_HOME) && bit(key, KEY_LEFTMETA) && bit(key, KEY_F12));
    CHECK(!bit(key, BTN_LEFT));
    printf("PS2-READY kbd\n");
    struct ev e[96];
    int syns, n = collect(fd, e, 96, 12000, &syns);
    dump(e, n);
    /* a; shift-b; ctrl-esc; right; home; kp_enter; delete; f11; f7; alt_r; ctrl_r; meta_l; ret; insert */
    CHECK(idx(e, n, EV_KEY, KEY_A, 1) >= 0 && idx(e, n, EV_KEY, KEY_A, 0) > idx(e, n, EV_KEY, KEY_A, 1));
    int sd = idx(e, n, EV_KEY, KEY_LEFTSHIFT, 1), bd = idx(e, n, EV_KEY, KEY_B, 1);
    CHECK(sd >= 0 && bd > sd);
    CHECK(idx(e, n, EV_KEY, KEY_B, 0) > bd && idx(e, n, EV_KEY, KEY_LEFTSHIFT, 0) > idx(e, n, EV_KEY, KEY_B, 0));
    CHECK(idx(e, n, EV_KEY, KEY_LEFTCTRL, 1) >= 0 && idx(e, n, EV_KEY, KEY_ESC, 1) >= 0 && idx(e, n, EV_KEY, KEY_LEFTCTRL, 0) >= 0);
    static const int ext[] = {KEY_RIGHT, KEY_HOME, KEY_KPENTER, KEY_DELETE, KEY_F11, KEY_F7, KEY_RIGHTALT, KEY_RIGHTCTRL,
                              KEY_LEFTMETA, KEY_ENTER, KEY_INSERT, KEY_UP, KEY_PAGEDOWN, KEY_KPSLASH, KEY_F12};
    for (unsigned i = 0; i < sizeof ext / sizeof *ext; i++) {
        CHECK(idx(e, n, EV_KEY, ext[i], 1) >= 0);
        CHECK(idx(e, n, EV_KEY, ext[i], 0) > idx(e, n, EV_KEY, ext[i], 1));
    }
    CHECK(syns >= n / 2 && syns > 10);
    unsigned char st[96] = {0};
    CHECK(ioctl(fd, EVIOCGKEY(sizeof st), st) > 0);
    for (int i = 0; i < 96; i++)
        CHECK(st[i] == 0); /* every key came back up */
    /* LED write from the client */
    struct input_event le = {.type = EV_LED, .code = LED_CAPSL, .value = 1};
    CHECK(write(fd, &le, sizeof le) == sizeof le);
    unsigned char leds[8] = {0};
    CHECK(ioctl(fd, EVIOCGLED(sizeof leds), leds) > 0 && bit(leds, LED_CAPSL));
    printf("PS2-READY led\n");
    usleep(500000);
    le.value = 0;
    CHECK(write(fd, &le, sizeof le) == sizeof le);
    close(fd);
}

static void test_mouse(void)
{
    int fd = open_named("Mouse");
    REQUIRE(fd >= 0);
    struct input_id id;
    CHECK(ioctl(fd, EVIOCGID, &id) == 0 && id.bustype == BUS_I8042 && id.vendor == 2);
    char name[64] = "";
    ioctl(fd, EVIOCGNAME(sizeof name), name);
    CHECK(!strcmp(name, "ImPS/2 Generic Wheel Mouse") || !strcmp(name, "ImExPS/2 Generic Explorer Mouse"));
    unsigned char ev[8] = {0}, rel[8] = {0}, key[96] = {0};
    ioctl(fd, EVIOCGBIT(0, sizeof ev), ev);
    ioctl(fd, EVIOCGBIT(EV_REL, sizeof rel), rel);
    ioctl(fd, EVIOCGBIT(EV_KEY, sizeof key), key);
    CHECK(bit(ev, EV_REL) && bit(rel, REL_X) && bit(rel, REL_Y) && bit(rel, REL_WHEEL));
    CHECK(bit(key, BTN_LEFT) && bit(key, BTN_RIGHT) && bit(key, BTN_MIDDLE));
    printf("PS2-READY mouse\n");
    struct ev e[64];
    int syns, n = collect(fd, e, 64, 12000, &syns);
    dump(e, n);
    CHECK(idx(e, n, EV_REL, REL_X, 10) >= 0 && idx(e, n, EV_REL, REL_Y, -5) >= 0);
    CHECK(idx(e, n, EV_REL, REL_X, -3) >= 0 && idx(e, n, EV_REL, REL_Y, 4) >= 0);
    CHECK(idx(e, n, EV_REL, REL_X, 10) < idx(e, n, EV_REL, REL_X, -3));
    CHECK(idx(e, n, EV_KEY, BTN_LEFT, 1) >= 0 && idx(e, n, EV_KEY, BTN_LEFT, 0) > idx(e, n, EV_KEY, BTN_LEFT, 1));
    CHECK(idx(e, n, EV_KEY, BTN_RIGHT, 1) >= 0 && idx(e, n, EV_KEY, BTN_RIGHT, 0) > idx(e, n, EV_KEY, BTN_RIGHT, 1));
    CHECK(idx(e, n, EV_KEY, BTN_MIDDLE, 1) >= 0 && idx(e, n, EV_KEY, BTN_MIDDLE, 0) >= 0);
    /* large movement: QEMU splits or clamps, the sum must be preserved */
    int sx = 0;
    for (int i = 0; i < n; i++)
        if (e[i].type == EV_REL && e[i].code == REL_X)
            sx += e[i].value;
    CHECK(sx == 10 - 3 + 200);
    int w = 0;
    for (int i = 0; i < n; i++)
        if (e[i].type == EV_REL && e[i].code == REL_WHEEL)
            w += e[i].value;
    printf("t_ps2: wheel sum %d\n", w);
    CHECK(w == -1 + 1 || w == -1 || w == 1); /* one notch each way or one of them (sign is host dependent) */
    close(fd);
}

static void test_console(void)
{
    printf("PS2-READY console\n");
    char line[64] = "";
    if (!fgets(line, sizeof line, stdin))
        line[0] = 0;
    printf("t_ps2: console line \"%.*s\"\n", (int)strcspn(line, "\r\n"), line);
    CHECK(!strncmp(line, "hi\n", 3));
}

int main(void)
{
    TEST_INIT("t_ps2");
    char cmdline[1024] = "";
    int fd = open("/proc/cmdline", O_RDONLY);
    if (fd >= 0) {
        ssize_t n = read(fd, cmdline, sizeof cmdline - 1);
        cmdline[n > 0 ? n : 0] = 0;
        close(fd);
    }
    char *m = strstr(cmdline, "ps2=");
    if (!m) {
        printf("t_ps2: no ps2= argument\n");
        return 2;
    }
    m += 4;
    if (!strncmp(m, "kbd", 3))
        test_kbd();
    else if (!strncmp(m, "mouse", 5))
        test_mouse();
    else if (!strncmp(m, "console", 7))
        test_console();
    TEST_DONE();
}
