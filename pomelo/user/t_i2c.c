/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/*
 * t_i2c: /dev/i2c-N against QEMU's ICH9 SMBus (SPD EEPROMs at 0x50..0x57) and, with i2c.selftest=1,
 * the HID-over-I2C touchpad model: its evdev output is compared event for event.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <dirent.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <unistd.h>
#include <linux/i2c.h>
#include <linux/i2c-dev.h>
#include <linux/input.h>
#include "test.h"

static int run(const char *const argv[])
{
    pid_t pid = fork();
    if (pid == 0) { execv("/bin/busybox", (char *const *)argv); _exit(127); }
    int st = 0;
    waitpid(pid, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : 128;
}

static int smbus(int fd, char rw, uint8_t cmd, int size, union i2c_smbus_data *d)
{
    struct i2c_smbus_ioctl_data a = {.read_write = rw, .command = cmd, .size = size, .data = d};
    return ioctl(fd, I2C_SMBUS, &a);
}

struct ev { uint16_t t, c; int32_t v; };
#define SYN {EV_SYN, SYN_REPORT, 0}
#define A(c, v) {EV_ABS, c, v}
#define K(c, v) {EV_KEY, c, v}
#define SLOT(n) A(ABS_MT_SLOT, n)
#define TID(n) A(ABS_MT_TRACKING_ID, n)
#define MX(v) A(ABS_MT_POSITION_X, v)
#define MY(v) A(ABS_MT_POSITION_Y, v)
static const struct ev expect[] = {
    /* F1 */ TID(0), MX(1000), MY(800), K(BTN_TOUCH, 1), K(BTN_TOOL_FINGER, 1), A(ABS_X, 1000), A(ABS_Y, 800), SYN,
    /* F2 */ MX(1100), MY(820), A(ABS_X, 1100), A(ABS_Y, 820), SYN,
    /* F3 */ SLOT(1), TID(1), MX(2000), MY(1500), K(BTN_TOOL_FINGER, 0), K(BTN_TOOL_DOUBLETAP, 1), SYN,
    /* F4 */ SLOT(0), MX(1200), MY(830), SLOT(1), A(ABS_X, 1200), A(ABS_Y, 830), K(BTN_LEFT, 1), SYN,
    /* F5 */ SLOT(0), TID(-1), SLOT(1), K(BTN_TOOL_FINGER, 1), K(BTN_TOOL_DOUBLETAP, 0), A(ABS_X, 2000), A(ABS_Y, 1500), K(BTN_LEFT, 0), SYN,
    /* F6 */ TID(-1), K(BTN_TOUCH, 0), K(BTN_TOOL_FINGER, 0), SYN,
    /* F7 */ SLOT(0), TID(2), MX(500), MY(500), SLOT(1), TID(3), MX(600), MY(600), SLOT(2), TID(4), MX(700), MY(700),
             SLOT(3), TID(5), MX(800), MY(800), K(BTN_TOUCH, 1), K(BTN_TOOL_QUADTAP, 1), A(ABS_X, 500), A(ABS_Y, 500), SYN,
    /* F8 */ SLOT(0), TID(-1), SLOT(1), TID(-1), SLOT(2), TID(-1), SLOT(3), TID(-1), K(BTN_TOUCH, 0), K(BTN_TOOL_QUADTAP, 0), SYN,
    /* F10 */ SLOT(0), TID(6), MX(300), MY(300), K(BTN_TOUCH, 1), K(BTN_TOOL_FINGER, 1), A(ABS_X, 300), A(ABS_Y, 300), SYN,
};

static void touchpad(void)
{
    char path[64], name[128];
    int fd = -1;
    for (int i = 0; i < 16 && fd < 0; i++) {
        snprintf(path, sizeof path, "/dev/input/event%d", i);
        int f = open(path, O_RDONLY | O_NONBLOCK);
        if (f < 0) continue;
        if (ioctl(f, EVIOCGNAME(sizeof name), name) > 0 && strstr(name, "Touchpad")) fd = f; else close(f);
    }
    if (fd < 0) { printf("t_i2c: no touchpad (no i2c.selftest=1?)\n"); return; }
    printf("t_i2c: touchpad %s is %s\n", path, name);
    uint8_t bits[64] = {0};
    CHECK(ioctl(fd, EVIOCGBIT(0, sizeof bits), bits) >= 0 && (bits[0] & (1 << EV_ABS)) && (bits[0] & (1 << EV_KEY)));
    unsigned long props = 0;
    CHECK(ioctl(fd, EVIOCGPROP(sizeof props), &props) >= 0 && (props & (1 << INPUT_PROP_POINTER)) && (props & (1 << INPUT_PROP_BUTTONPAD)) && !(props & (1 << INPUT_PROP_DIRECT)));
    struct input_absinfo ai;
    CHECK(ioctl(fd, EVIOCGABS(ABS_MT_POSITION_X), &ai) == 0 && ai.minimum == 0 && ai.maximum == 3000 && ai.resolution == 30);
    CHECK(ioctl(fd, EVIOCGABS(ABS_MT_POSITION_Y), &ai) == 0 && ai.maximum == 2000 && ai.resolution == 28);
    CHECK(ioctl(fd, EVIOCGABS(ABS_MT_SLOT), &ai) == 0 && ai.maximum == 4);
    CHECK(ioctl(fd, EVIOCGABS(ABS_MT_TRACKING_ID), &ai) == 0 && ai.maximum == 65535);
    CHECK(ioctl(fd, EVIOCGABS(ABS_X), &ai) == 0 && ai.maximum == 3000);
    struct input_id id;
    CHECK(ioctl(fd, EVIOCGID, &id) == 0 && id.bustype == BUS_I2C && id.vendor == 0x1234 && id.product == 0x5678);
    size_t n = sizeof expect / sizeof *expect, got = 0;
    int bad = 0;
    for (int spins = 0; got < n && spins < 100; spins++) {
        struct pollfd p = {fd, POLLIN, 0};
        if (poll(&p, 1, 100) <= 0) continue;
        struct input_event ie;
        while (got < n && read(fd, &ie, sizeof ie) == sizeof ie) {
            if (ie.type != expect[got].t || ie.code != expect[got].c || ie.value != expect[got].v) {
                if (!bad++) printf("t_i2c: event %zu: got type %u code %#x value %d, want %u %#x %d\n", got, ie.type, ie.code, ie.value, expect[got].t, expect[got].c, expect[got].v);
            }
            got++;
        }
    }
    printf("t_i2c: %zu of %zu touchpad events seen, %d wrong\n", got, n, bad);
    CHECK(got == n && bad == 0);
    struct input_event ie;
    usleep(300000);
    CHECK(read(fd, &ie, sizeof ie) == -1 && errno == EAGAIN);   /* the hostile reports produced nothing */
    close(fd);
}

int main(void)
{
    TEST_INIT("t_i2c");
    int fd = open("/dev/i2c-0", O_RDWR);
    REQUIRE(fd >= 0);
    unsigned long funcs = 0;
    CHECK(ioctl(fd, I2C_FUNCS, &funcs) == 0 && (funcs & I2C_FUNC_SMBUS_QUICK) && (funcs & I2C_FUNC_SMBUS_BYTE_DATA) && (funcs & I2C_FUNC_I2C));
    printf("t_i2c: i2c-0 functionality %#lx\n", funcs);
    char buf[128];
    int sf = open("/sys/class/i2c-dev/i2c-0/name", O_RDONLY);
    CHECK(sf >= 0 && read(sf, buf, sizeof buf) > 0 && strstr(buf, "SMBus"));
    if (sf >= 0) close(sf);
    CHECK(access("/sys/bus/i2c/devices/i2c-0", F_OK) == 0);

    errno = 0; CHECK(ioctl(fd, I2C_SLAVE, 0x80) == -1 && errno == EINVAL);
    union i2c_smbus_data d;
    errno = 0; CHECK(smbus(fd, I2C_SMBUS_READ, 0, I2C_SMBUS_BYTE_DATA, &d) == -1 && errno == EINVAL);   /* no address yet */
    CHECK(ioctl(fd, I2C_SLAVE, 0x50) == 0);
    errno = 0; CHECK(smbus(fd, 5, 0, I2C_SMBUS_BYTE_DATA, &d) == -1 && errno == EINVAL);
    errno = 0; CHECK(smbus(fd, I2C_SMBUS_READ, 0, 99, &d) == -1 && errno == EINVAL);
    errno = 0; CHECK(smbus(fd, I2C_SMBUS_READ, 0, I2C_SMBUS_BYTE_DATA, NULL) == -1 && errno == EINVAL);
    errno = 0; CHECK(smbus(fd, I2C_SMBUS_READ, 0, I2C_SMBUS_BYTE_DATA, (void *)8) == -1 && errno == EFAULT);
    d.byte = 0x5a;
    CHECK(smbus(fd, I2C_SMBUS_WRITE, 0x10, I2C_SMBUS_BYTE_DATA, &d) == 0);
    d.byte = 0;
    CHECK(smbus(fd, I2C_SMBUS_READ, 0x10, I2C_SMBUS_BYTE_DATA, &d) == 0 && d.byte == 0x5a);
    d.word = 0xbeef;
    CHECK(smbus(fd, I2C_SMBUS_WRITE, 0x20, I2C_SMBUS_WORD_DATA, &d) == 0);
    d.word = 0;
    CHECK(smbus(fd, I2C_SMBUS_READ, 0x20, I2C_SMBUS_WORD_DATA, &d) == 0 && d.word == 0xbeef);
    d.block[0] = 40;
    errno = 0; CHECK(smbus(fd, I2C_SMBUS_WRITE, 0x30, I2C_SMBUS_I2C_BLOCK_DATA, &d) == -1 && errno == EINVAL);
    d.block[0] = 4; d.block[1] = 1; d.block[2] = 2; d.block[3] = 3; d.block[4] = 4;
    int r = smbus(fd, I2C_SMBUS_WRITE, 0x30, I2C_SMBUS_I2C_BLOCK_DATA, &d);
    printf("t_i2c: I2C block write -> %d (errno %d)\n", r, r ? errno : 0);
    CHECK(smbus(fd, I2C_SMBUS_WRITE, 0, I2C_SMBUS_QUICK, NULL) == 0);
    /* an absent device */
    CHECK(ioctl(fd, I2C_SLAVE, 0x23) == 0);
    errno = 0; CHECK(smbus(fd, I2C_SMBUS_READ, 0, I2C_SMBUS_BYTE_DATA, &d) == -1 && errno == ENXIO);
    CHECK(ioctl(fd, I2C_SLAVE, 0x50) == 0);
    /* PEC flag accepted (the controller computes it) */
    CHECK(ioctl(fd, I2C_PEC, 0) == 0);

    /* I2C_RDWR: write the pointer, read back what was written above */
    uint8_t wbuf[1] = {0x10}, rbuf[1] = {0};
    struct i2c_msg msgs[2] = {{.addr = 0x50, .flags = 0, .len = 1, .buf = wbuf}, {.addr = 0x50, .flags = I2C_M_RD, .len = 1, .buf = rbuf}};
    struct i2c_rdwr_ioctl_data rd = {.msgs = msgs, .nmsgs = 2};
    CHECK(ioctl(fd, I2C_RDWR, &rd) == 2 && rbuf[0] == 0x5a);
    rd.nmsgs = 0;
    errno = 0; CHECK(ioctl(fd, I2C_RDWR, &rd) == -1 && errno == EINVAL);
    rd.nmsgs = 43;
    errno = 0; CHECK(ioctl(fd, I2C_RDWR, &rd) == -1 && errno == EINVAL);
    rd.nmsgs = 2; msgs[0].flags = 0x0002;
    errno = 0; CHECK(ioctl(fd, I2C_RDWR, &rd) == -1 && errno == EINVAL);
    msgs[0].flags = 0; msgs[0].len = 60000;
    errno = 0; CHECK(ioctl(fd, I2C_RDWR, &rd) == -1 && errno == EINVAL);
    msgs[0].len = 1; msgs[1].buf = (void *)8;
    errno = 0; CHECK(ioctl(fd, I2C_RDWR, &rd) == -1);
    close(fd);

    /* root only */
    pid_t pid = fork();
    if (pid == 0) { setuid(1000); int f = open("/dev/i2c-0", O_RDWR); _exit(f < 0 && errno == EACCES ? 0 : 1); }
    int st = 0; waitpid(pid, &st, 0);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);

    /* the unmodified busybox tools */
    const char *const detect[] = {"busybox", "i2cdetect", "-y", "0", NULL};
    CHECK(run(detect) == 0);
    const char *const get[] = {"busybox", "i2cget", "-y", "0", "0x50", "0x10", NULL};
    CHECK(run(get) == 0);
    const char *const set[] = {"busybox", "i2cset", "-y", "0", "0x51", "0x05", "0x77", NULL};
    CHECK(run(set) == 0);
    const char *const get2[] = {"busybox", "i2cget", "-y", "0", "0x51", "0x05", NULL};
    CHECK(run(get2) == 0);
    const char *const dump[] = {"busybox", "i2cdump", "-y", "0", "0x50", "b", NULL};
    CHECK(run(dump) == 0);
    const char *const absent[] = {"busybox", "i2cget", "-y", "0", "0x23", "0x00", NULL};
    CHECK(run(absent) != 0);

    touchpad();
    TEST_DONE();
}
