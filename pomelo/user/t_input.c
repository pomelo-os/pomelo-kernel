/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* evdev test: /dev/input/event* backed by virtio-input devices.
 *
 * The host (tools/gpu-test.py) injects keys / mouse movement through the QEMU
 * monitor when this program prints "INPUT-READY <phase>"; the exact event
 * codes that arrive are checked here.  Runs as PID 1 (init=/bin/t_input
 * input=keyboard|mouse|tablet|console).
 */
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
#include <time.h>
#include <unistd.h>
#include "test.h"

static int open_named(const char *want, char *name_out, size_t n)
{
    for (int i = 0; i < 16; i++) {
        char path[64];
        snprintf(path, sizeof path, "/dev/input/event%d", i);
        int fd = open(path, O_RDWR | O_CLOEXEC);
        if (fd < 0)
            continue;
        char name[128] = "";
        if (ioctl(fd, EVIOCGNAME(sizeof name), name) > 0 && strstr(name, want)) {
            snprintf(name_out, n, "%s", name);
            return fd;
        }
        close(fd);
    }
    return -1;
}

struct ev {
    uint16_t type, code;
    int32_t value;
};

/* Read events until `n` non-SYN events or a timeout; SYN_REPORT must follow every packet. */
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
                continue;
            }
            if (n < max) {
                out[n].type = ie[i].type;
                out[n].code = ie[i].code;
                out[n].value = ie[i].value;
                n++;
            }
        }
        ms = 700; /* a gap: the sequence is over */
    }
    return n;
}

static void dump(const struct ev *e, int n)
{
    for (int i = 0; i < n; i++)
        printf("t_input:   ev type=%u code=%u value=%d\n", e[i].type, e[i].code, e[i].value);
}

static int has(const struct ev *e, int n, int type, int code, int value)
{
    for (int i = 0; i < n; i++)
        if (e[i].type == type && e[i].code == code && e[i].value == value)
            return 1;
    return 0;
}

static int index_of(const struct ev *e, int n, int type, int code, int value)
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

static void common_ioctls(int fd, const char *kind)
{
    int ver = 0;
    CHECK(ioctl(fd, EVIOCGVERSION, &ver) == 0 && ver == EV_VERSION);
    struct input_id id;
    CHECK(ioctl(fd, EVIOCGID, &id) == 0);
    printf("t_input: id bus=%#x vendor=%#x product=%#x version=%#x\n", id.bustype, id.vendor, id.product, id.version);
    CHECK(id.bustype == BUS_VIRTUAL);
    char s[64];
    int n = ioctl(fd, EVIOCGNAME(sizeof s), s);
    CHECK(n == (int)strlen(s) + 1);
    n = ioctl(fd, EVIOCGPHYS(sizeof s), s);
    printf("t_input: phys=%s\n", n > 0 ? s : "(none)");
    CHECK(n > 0 && strstr(s, "virtio"));
    n = ioctl(fd, EVIOCGUNIQ(sizeof s), s);
    CHECK(n > 0 || errno == ENOENT);
    char small[5];
    CHECK(ioctl(fd, EVIOCGNAME(sizeof small), small) == 5 && small[4] == 0);
    unsigned char ev[8] = {0};
    CHECK(ioctl(fd, EVIOCGBIT(0, sizeof ev), ev) > 0);
    CHECK(bit(ev, EV_SYN) && bit(ev, EV_KEY));
    unsigned char key[96] = {0};
    CHECK(ioctl(fd, EVIOCGBIT(EV_KEY, sizeof key), key) > 0);
    unsigned char state[96] = {0};
    CHECK(ioctl(fd, EVIOCGKEY(sizeof state), state) > 0);
    for (int i = 0; i < 96; i++)
        CHECK(state[i] == 0);
    unsigned long prop = 0;
    CHECK(ioctl(fd, EVIOCGPROP(sizeof prop), &prop) >= 0);
    int rep[2] = {0, 0};
    CHECK(ioctl(fd, EVIOCGREP, rep) == 0 && rep[0] > 0 && rep[1] > 0);
    int clk = CLOCK_MONOTONIC;
    CHECK(ioctl(fd, EVIOCSCLOCKID, &clk) == 0);
    clk = CLOCK_REALTIME;
    CHECK(ioctl(fd, EVIOCSCLOCKID, &clk) == 0);
    clk = 42;
    CHECK(ioctl(fd, EVIOCSCLOCKID, &clk) == -1 && errno == EINVAL);
    /* unknown ioctl, and a bad user pointer */
    CHECK(ioctl(fd, _IO('E', 0x7e), 0) == -1);
    CHECK(ioctl(fd, EVIOCGID, (void *)8) == -1 && errno == EFAULT);
    /* a read buffer smaller than one event */
    char tiny[4];
    CHECK(read(fd, tiny, sizeof tiny) == -1 && errno == EINVAL);
    int fl = fcntl(fd, F_GETFL);
    fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    struct input_event one;
    CHECK(read(fd, &one, sizeof one) == -1 && errno == EAGAIN);
    fcntl(fd, F_SETFL, fl);
    printf("t_input: %s common ioctls done\n", kind);
}

static void test_keyboard(void)
{
    char name[128];
    int fd = open_named("Virtio Keyboard", name, sizeof name);
    REQUIRE(fd >= 0);
    printf("t_input: keyboard \"%s\"\n", name);
    common_ioctls(fd, "keyboard");
    unsigned char key[96] = {0};
    ioctl(fd, EVIOCGBIT(EV_KEY, sizeof key), key);
    CHECK(bit(key, KEY_A) && bit(key, KEY_ENTER) && bit(key, KEY_LEFTSHIFT) && bit(key, KEY_ESC));
    CHECK(!bit(key, BTN_LEFT));
    int fd2 = open("/dev/input/event0", O_RDONLY);
    char n2[128];
    ioctl(fd, EVIOCGNAME(sizeof n2), n2);
    close(fd2);

    int second = open_named("Virtio Keyboard", name, sizeof name);
    REQUIRE(second >= 0);

    printf("INPUT-READY keyboard\n");
    struct ev e[32];
    int syns;
    int n = collect(fd, e, 32, 8000, &syns);
    dump(e, n);
    /* sendkey a ; sendkey shift-b ; sendkey ctrl-esc */
    CHECK(index_of(e, n, EV_KEY, KEY_A, 1) >= 0 && index_of(e, n, EV_KEY, KEY_A, 0) > index_of(e, n, EV_KEY, KEY_A, 1));
    int sd = index_of(e, n, EV_KEY, KEY_LEFTSHIFT, 1), bd = index_of(e, n, EV_KEY, KEY_B, 1);
    CHECK(sd >= 0 && bd > sd);
    CHECK(index_of(e, n, EV_KEY, KEY_B, 0) > bd && index_of(e, n, EV_KEY, KEY_LEFTSHIFT, 0) > index_of(e, n, EV_KEY, KEY_B, 0));
    CHECK(has(e, n, EV_KEY, KEY_LEFTCTRL, 1) && has(e, n, EV_KEY, KEY_ESC, 1) && has(e, n, EV_KEY, KEY_ESC, 0) && has(e, n, EV_KEY, KEY_LEFTCTRL, 0));
    CHECK(n == 10);
    CHECK(syns >= 6);
    /* the second reader got the same events */
    struct ev e2[32];
    int syns2, n2e = collect(second, e2, 32, 300, &syns2);
    CHECK(n2e == n);
    /* after the key releases the state is empty */
    unsigned char st[96] = {0};
    CHECK(ioctl(fd, EVIOCGKEY(sizeof st), st) > 0 && !bit(st, KEY_A) && !bit(st, KEY_LEFTSHIFT));

    /* Timestamps are real time (default) */
    /* grab: only the grabbing reader sees events */
    CHECK(ioctl(second, EVIOCGRAB, (void *)1) == 0);
    CHECK(ioctl(fd, EVIOCGRAB, (void *)1) == -1 && errno == EBUSY);
    printf("INPUT-READY keyboard-grab\n");
    n = collect(second, e, 32, 8000, &syns);
    CHECK(has(e, n, EV_KEY, KEY_A, 1) && has(e, n, EV_KEY, KEY_A, 0));
    struct ev none[4];
    CHECK(collect(fd, none, 4, 300, &syns2) == 0);
    CHECK(ioctl(second, EVIOCGRAB, (void *)0) == 0);
    CHECK(ioctl(second, EVIOCGRAB, (void *)0) == -1);
    /* LED state written by the client is reported back */
    struct input_event led = {.type = EV_LED, .code = LED_CAPSL, .value = 1};
    CHECK(write(fd, &led, sizeof led) == sizeof led);
    unsigned char leds[8] = {0};
    CHECK(ioctl(fd, EVIOCGLED(sizeof leds), leds) > 0 && bit(leds, LED_CAPSL));
    led.value = 0;
    CHECK(write(fd, &led, sizeof led) == sizeof led);
    /* revoked descriptors fail with ENODEV */
    CHECK(ioctl(second, EVIOCREVOKE, (void *)0) == 0);
    char buf[24];
    CHECK(read(second, buf, sizeof buf) == -1 && errno == ENODEV);
    close(fd);
    close(second);
}

static void test_mouse(void)
{
    char name[128];
    int fd = open_named("Virtio Mouse", name, sizeof name);
    REQUIRE(fd >= 0);
    printf("t_input: mouse \"%s\"\n", name);
    common_ioctls(fd, "mouse");
    unsigned char ev[8] = {0}, rel[8] = {0}, key[96] = {0};
    ioctl(fd, EVIOCGBIT(0, sizeof ev), ev);
    ioctl(fd, EVIOCGBIT(EV_REL, sizeof rel), rel);
    ioctl(fd, EVIOCGBIT(EV_KEY, sizeof key), key);
    CHECK(bit(ev, EV_REL) && bit(rel, REL_X) && bit(rel, REL_Y) && bit(rel, REL_WHEEL));
    CHECK(bit(key, BTN_LEFT) && bit(key, BTN_RIGHT) && bit(key, BTN_MIDDLE));
    printf("INPUT-READY mouse\n");
    struct ev e[32];
    int syns;
    int n = collect(fd, e, 32, 8000, &syns);
    dump(e, n);
    CHECK(has(e, n, EV_REL, REL_X, 10) && has(e, n, EV_REL, REL_Y, -5));
    CHECK(has(e, n, EV_REL, REL_X, -3) && has(e, n, EV_REL, REL_Y, 4));
    CHECK(has(e, n, EV_KEY, BTN_LEFT, 1) && has(e, n, EV_KEY, BTN_LEFT, 0));
    CHECK(has(e, n, EV_KEY, BTN_RIGHT, 1) && has(e, n, EV_KEY, BTN_RIGHT, 0));
    int wheel = 0;
    for (int i = 0; i < n; i++)
        wheel += e[i].type == EV_REL && e[i].code == REL_WHEEL;
    CHECK(wheel >= 1);
    /* the first move came before the second */
    CHECK(index_of(e, n, EV_REL, REL_X, 10) < index_of(e, n, EV_REL, REL_X, -3));
    close(fd);
}

static void test_tablet(void)
{
    char name[128];
    int fd = open_named("Virtio Tablet", name, sizeof name);
    REQUIRE(fd >= 0);
    printf("t_input: tablet \"%s\"\n", name);
    common_ioctls(fd, "tablet");
    unsigned char ev[8] = {0}, abs[8] = {0};
    ioctl(fd, EVIOCGBIT(0, sizeof ev), ev);
    ioctl(fd, EVIOCGBIT(EV_ABS, sizeof abs), abs);
    CHECK(bit(ev, EV_ABS) && bit(abs, ABS_X) && bit(abs, ABS_Y));
    struct input_absinfo ax, ay;
    CHECK(ioctl(fd, EVIOCGABS(ABS_X), &ax) == 0 && ioctl(fd, EVIOCGABS(ABS_Y), &ay) == 0);
    printf("t_input: ABS_X %d..%d  ABS_Y %d..%d\n", ax.minimum, ax.maximum, ay.minimum, ay.maximum);
    CHECK(ax.minimum == 0 && ax.maximum == 0x7fff && ay.minimum == 0 && ay.maximum == 0x7fff);
    CHECK(ioctl(fd, EVIOCGABS(ABS_Z), &ax) == -1 && errno == EINVAL);
    printf("INPUT-READY tablet\n");
    struct ev e[32];
    int syns;
    int n = collect(fd, e, 32, 8000, &syns);
    dump(e, n);
    int xs = 0, ys = 0;
    for (int i = 0; i < n; i++) {
        if (e[i].type == EV_ABS && e[i].code == ABS_X && e[i].value >= 0 && e[i].value <= 0x7fff)
            xs++;
        if (e[i].type == EV_ABS && e[i].code == ABS_Y && e[i].value >= 0 && e[i].value <= 0x7fff)
            ys++;
    }
    CHECK(xs >= 1 && ys >= 1);
    CHECK(has(e, n, EV_KEY, BTN_LEFT, 1) && has(e, n, EV_KEY, BTN_LEFT, 0));
    /* the current position is available through EVIOCGABS */
    CHECK(ioctl(fd, EVIOCGABS(ABS_X), &ax) == 0 && ax.value >= 0);
    close(fd);
}

static void test_console(void)
{
    printf("INPUT-READY console\n");
    char line[64] = "";
    if (!fgets(line, sizeof line, stdin))
        line[0] = 0;
    printf("t_input: console line \"%.*s\"\n", (int)strcspn(line, "\r\n"), line);
    CHECK(!strncmp(line, "hi\n", 3));
}

int main(void)
{
    TEST_INIT("t_input");
    char cmdline[1024] = "";
    int fd = open("/proc/cmdline", O_RDONLY);
    if (fd >= 0) {
        ssize_t n = read(fd, cmdline, sizeof cmdline - 1);
        cmdline[n > 0 ? n : 0] = 0;
        close(fd);
    }
    char *m = strstr(cmdline, "input=");
    if (!m) {
        printf("t_input: no input= argument\n");
        return 2;
    }
    m += 6;
    if (!strncmp(m, "keyboard", 8))
        test_keyboard();
    else if (!strncmp(m, "mouse", 5))
        test_mouse();
    else if (!strncmp(m, "tablet", 6))
        test_tablet();
    else if (!strncmp(m, "console", 7))
        test_console();
    TEST_DONE();
}
