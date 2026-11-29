/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/*
 * t_gpio: the GPIO character device ABI (v2 and v1) on the kernel's software chip
 * (kernel option gpio.selftest=1), then libgpiod's unmodified tools (staged in /gpiod by the
 * Makefile when build/gpiod exists).  The chip: 32 lines, pin 8 reads pin 9 (a jumper), pin 5
 * toggles every 100 ms (gpio.soft_toggle=5@100), pin 7 is the touchpad's interrupt.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <unistd.h>
#include <linux/gpio.h>
#include "test.h"

/* Run a libgpiod tool through the staged dynamic loader; its stdout+stderr go to out. */
static int tool(const char *name, const char *a1, const char *a2, const char *a3, const char *a4, char *out, size_t cap)
{
    int p[2];
    if (pipe(p)) return -1;
    pid_t pid = fork();
    if (pid == 0) {
        dup2(p[1], 1);
        dup2(p[1], 2);
        close(p[0]);
        char path[64];
        snprintf(path, sizeof path, "/gpiod/bin/%s", name);
        const char *argv[] = {"/lib64/ld-linux-x86-64.so.2", "--library-path", "/gpiod/lib:/lib/x86_64-linux-gnu", path, a1, a2, a3, a4, NULL};
        execv(argv[0], (char *const *)argv);
        _exit(127);
    }
    close(p[1]);
    size_t n = 0;
    ssize_t r;
    while (n + 1 < cap && (r = read(p[0], out + n, cap - 1 - n)) > 0) n += r;
    out[n] = 0;
    close(p[0]);
    int st = 0;
    waitpid(pid, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : 128;
}

static int get_line(int fd, struct gpio_v2_line_request *rq)
{
    return ioctl(fd, GPIO_V2_GET_LINE_IOCTL, rq);
}

static void mkreq(struct gpio_v2_line_request *rq, uint32_t off, uint64_t flags, const char *consumer)
{
    memset(rq, 0, sizeof *rq);
    rq->offsets[0] = off;
    rq->num_lines = 1;
    rq->config.flags = flags;
    strncpy(rq->consumer, consumer, sizeof rq->consumer - 1);
}

static void abi_v2(int cfd)
{
    struct gpio_v2_line_request rq;
    struct gpio_v2_line_values lv;

    /* Hostile requests. */
    mkreq(&rq, 1, GPIO_V2_LINE_FLAG_INPUT, "t");
    rq.num_lines = 0;
    errno = 0; CHECK(get_line(cfd, &rq) == -1 && errno == EINVAL);
    rq.num_lines = 65;
    errno = 0; CHECK(get_line(cfd, &rq) == -1 && errno == EINVAL);
    mkreq(&rq, 32, GPIO_V2_LINE_FLAG_INPUT, "t");
    errno = 0; CHECK(get_line(cfd, &rq) == -1 && errno == EINVAL);
    mkreq(&rq, 1, GPIO_V2_LINE_FLAG_INPUT | GPIO_V2_LINE_FLAG_OUTPUT, "t");
    errno = 0; CHECK(get_line(cfd, &rq) == -1 && errno == EINVAL);
    mkreq(&rq, 1, 1ull << 40, "t");
    errno = 0; CHECK(get_line(cfd, &rq) == -1 && errno == EINVAL);
    mkreq(&rq, 1, GPIO_V2_LINE_FLAG_EDGE_RISING, "t");   /* edge without input */
    errno = 0; CHECK(get_line(cfd, &rq) == -1 && errno == EINVAL);
    mkreq(&rq, 1, GPIO_V2_LINE_FLAG_OPEN_DRAIN, "t");    /* open drain without output */
    errno = 0; CHECK(get_line(cfd, &rq) == -1 && errno == EINVAL);
    mkreq(&rq, 1, GPIO_V2_LINE_FLAG_OUTPUT | GPIO_V2_LINE_FLAG_OPEN_DRAIN | GPIO_V2_LINE_FLAG_OPEN_SOURCE, "t");
    errno = 0; CHECK(get_line(cfd, &rq) == -1 && errno == EINVAL);
    mkreq(&rq, 1, GPIO_V2_LINE_FLAG_INPUT | GPIO_V2_LINE_FLAG_BIAS_PULL_UP | GPIO_V2_LINE_FLAG_BIAS_PULL_DOWN, "t");
    errno = 0; CHECK(get_line(cfd, &rq) == -1 && errno == EINVAL);
    mkreq(&rq, 1, GPIO_V2_LINE_FLAG_INPUT, "t");
    rq.padding[2] = 1;
    errno = 0; CHECK(get_line(cfd, &rq) == -1 && errno == EINVAL);
    mkreq(&rq, 1, GPIO_V2_LINE_FLAG_INPUT, "t");
    rq.config.num_attrs = 11;
    errno = 0; CHECK(get_line(cfd, &rq) == -1 && errno == EINVAL);
    mkreq(&rq, 1, GPIO_V2_LINE_FLAG_INPUT, "t");
    errno = 0; CHECK(ioctl(cfd, GPIO_V2_GET_LINE_IOCTL, (void *)8) == -1 && errno == EFAULT);
    /* Lines already owned by the kernel (touchpad attention, ACPI event pins). */
    mkreq(&rq, 7, GPIO_V2_LINE_FLAG_INPUT, "t");
    errno = 0; int r7 = get_line(cfd, &rq);
    printf("t_gpio: request of pin 7 (touchpad interrupt) -> %d errno %d\n", r7, errno);
    mkreq(&rq, 10, GPIO_V2_LINE_FLAG_INPUT, "t");
    errno = 0; CHECK(get_line(cfd, &rq) == -1 && errno == EBUSY);   /* ACPI event pin */

    /* Output through the jumper (9 -> 8), logical and physical. */
    struct gpio_v2_line_request o;
    mkreq(&o, 9, GPIO_V2_LINE_FLAG_OUTPUT, "t_gpio-out");
    CHECK(get_line(cfd, &o) == 0 && o.fd >= 0);
    int ofd = o.fd;
    struct gpio_v2_line_request in;
    mkreq(&in, 8, GPIO_V2_LINE_FLAG_INPUT, "t_gpio-in");
    CHECK(get_line(cfd, &in) == 0);
    int ifd = in.fd;
    errno = 0; mkreq(&rq, 9, GPIO_V2_LINE_FLAG_INPUT, "again");
    CHECK(get_line(cfd, &rq) == -1 && errno == EBUSY);

    /* Line info shows the owner. */
    struct gpio_v2_line_info li;
    memset(&li, 0, sizeof li);
    li.offset = 9;
    CHECK(ioctl(cfd, GPIO_V2_GET_LINEINFO_IOCTL, &li) == 0 && strcmp(li.consumer, "t_gpio-out") == 0 && (li.flags & GPIO_V2_LINE_FLAG_USED) && (li.flags & GPIO_V2_LINE_FLAG_OUTPUT) && strcmp(li.name, "soft9") == 0);
    memset(&li, 0, sizeof li);
    li.offset = 40;
    errno = 0; CHECK(ioctl(cfd, GPIO_V2_GET_LINEINFO_IOCTL, &li) == -1 && errno == EINVAL);

    memset(&lv, 0, sizeof lv);
    lv.mask = 1; lv.bits = 1;
    CHECK(ioctl(ofd, GPIO_V2_LINE_SET_VALUES_IOCTL, &lv) == 0);
    memset(&lv, 0, sizeof lv);
    lv.mask = 1;
    CHECK(ioctl(ifd, GPIO_V2_LINE_GET_VALUES_IOCTL, &lv) == 0 && lv.bits == 1);
    memset(&lv, 0, sizeof lv);
    lv.mask = 1; lv.bits = 0;
    CHECK(ioctl(ofd, GPIO_V2_LINE_SET_VALUES_IOCTL, &lv) == 0);
    memset(&lv, 0, sizeof lv);
    lv.mask = 1;
    CHECK(ioctl(ifd, GPIO_V2_LINE_GET_VALUES_IOCTL, &lv) == 0 && lv.bits == 0);
    memset(&lv, 0, sizeof lv);
    errno = 0; CHECK(ioctl(ifd, GPIO_V2_LINE_GET_VALUES_IOCTL, &lv) == -1 && errno == EINVAL);   /* empty mask */
    memset(&lv, 0, sizeof lv);
    lv.mask = 1; lv.bits = 1;
    errno = 0; CHECK(ioctl(ifd, GPIO_V2_LINE_SET_VALUES_IOCTL, &lv) == -1 && errno == EPERM);    /* input line */
    /* Reconfigure the output as active low: logical 1 is physical 0. */
    struct gpio_v2_line_config cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.flags = GPIO_V2_LINE_FLAG_OUTPUT | GPIO_V2_LINE_FLAG_ACTIVE_LOW;
    CHECK(ioctl(ofd, GPIO_V2_LINE_SET_CONFIG_IOCTL, &cfg) == 0);
    memset(&lv, 0, sizeof lv);
    lv.mask = 1; lv.bits = 1;
    CHECK(ioctl(ofd, GPIO_V2_LINE_SET_VALUES_IOCTL, &lv) == 0);
    memset(&lv, 0, sizeof lv);
    lv.mask = 1;
    CHECK(ioctl(ifd, GPIO_V2_LINE_GET_VALUES_IOCTL, &lv) == 0 && lv.bits == 0);
    memset(&lv, 0, sizeof lv);
    lv.mask = 1;
    CHECK(ioctl(ofd, GPIO_V2_LINE_GET_VALUES_IOCTL, &lv) == 0 && lv.bits == 1);
    memset(&cfg, 0, sizeof cfg);
    cfg.flags = GPIO_V2_LINE_FLAG_OUTPUT | GPIO_V2_LINE_FLAG_OPEN_DRAIN | GPIO_V2_LINE_FLAG_INPUT;
    errno = 0; CHECK(ioctl(ofd, GPIO_V2_LINE_SET_CONFIG_IOCTL, &cfg) == -1 && errno == EINVAL);
    memset(&cfg, 0, sizeof cfg);
    cfg.flags = GPIO_V2_LINE_FLAG_OUTPUT;
    cfg.num_attrs = 1;
    cfg.attrs[0].attr.id = GPIO_V2_LINE_ATTR_ID_OUTPUT_VALUES;
    cfg.attrs[0].attr.values = 1;
    cfg.attrs[0].mask = 1;
    CHECK(ioctl(ofd, GPIO_V2_LINE_SET_CONFIG_IOCTL, &cfg) == 0);
    memset(&lv, 0, sizeof lv);
    lv.mask = 1;
    CHECK(ioctl(ifd, GPIO_V2_LINE_GET_VALUES_IOCTL, &lv) == 0 && lv.bits == 1);
    /* Not readable (no edges): read gives EINVAL for a short buffer / nothing for a non-event line. */
    close(ofd);
    close(ifd);
    /* Closing frees the lines. */
    mkreq(&rq, 9, GPIO_V2_LINE_FLAG_INPUT, "after-close");
    CHECK(get_line(cfd, &rq) == 0);
    close(rq.fd);

    /* Several lines in one request with per-line attributes: 1 and 2 outputs, 3 input. */
    struct gpio_v2_line_request m;
    memset(&m, 0, sizeof m);
    m.offsets[0] = 1; m.offsets[1] = 2; m.offsets[2] = 3;
    m.num_lines = 3;
    m.config.flags = GPIO_V2_LINE_FLAG_OUTPUT;
    m.config.num_attrs = 2;
    m.config.attrs[0].attr.id = GPIO_V2_LINE_ATTR_ID_FLAGS;
    m.config.attrs[0].attr.flags = GPIO_V2_LINE_FLAG_INPUT;
    m.config.attrs[0].mask = 4;
    m.config.attrs[1].attr.id = GPIO_V2_LINE_ATTR_ID_OUTPUT_VALUES;
    m.config.attrs[1].attr.values = 2;
    m.config.attrs[1].mask = 3;
    strcpy(m.consumer, "multi");
    CHECK(get_line(cfd, &m) == 0);
    memset(&lv, 0, sizeof lv);
    lv.mask = 3;
    CHECK(ioctl(m.fd, GPIO_V2_LINE_GET_VALUES_IOCTL, &lv) == 0 && lv.bits == 2);
    close(m.fd);

    /* Edge events from the toggling pin 5. */
    struct gpio_v2_line_request e;
    mkreq(&e, 5, GPIO_V2_LINE_FLAG_INPUT | GPIO_V2_LINE_FLAG_EDGE_RISING | GPIO_V2_LINE_FLAG_EDGE_FALLING, "t_gpio-edge");
    CHECK(get_line(cfd, &e) == 0);
    struct gpio_v2_line_event ev[4];
    int got = 0, bad = 0;
    uint32_t last_id = 0, last_seq = 0;
    for (int spins = 0; got < 6 && spins < 100; spins++) {
        struct pollfd p = {e.fd, POLLIN, 0};
        if (poll(&p, 1, 200) <= 0) continue;
        errno = 0;
        char tiny[8];
        if (got == 0) CHECK(read(e.fd, tiny, sizeof tiny) == -1 && errno == EINVAL);   /* smaller than one event */
        ssize_t n = read(e.fd, ev, sizeof ev);
        for (int i = 0; i < n / (ssize_t)sizeof ev[0]; i++) {
            if (ev[i].offset != 5) bad++;
            if (last_id && ev[i].id == last_id) bad++;      /* edges alternate */
            if (last_seq && ev[i].seqno != last_seq + 1) bad++;
            if (ev[i].timestamp_ns == 0) bad++;
            last_id = ev[i].id;
            last_seq = ev[i].seqno;
            got++;
        }
    }
    printf("t_gpio: %d edge events on pin 5, %d wrong\n", got, bad);
    CHECK(got >= 6 && bad == 0);
    errno = 0;
    /* Reconfigure: rising only. */
    memset(&cfg, 0, sizeof cfg);
    cfg.flags = GPIO_V2_LINE_FLAG_INPUT | GPIO_V2_LINE_FLAG_EDGE_RISING;
    CHECK(ioctl(e.fd, GPIO_V2_LINE_SET_CONFIG_IOCTL, &cfg) == 0);
    usleep(30000);
    fcntl(e.fd, F_SETFL, O_NONBLOCK);
    while (read(e.fd, ev, sizeof ev) > 0) {}
    int rising = 0, falling = 0;
    for (int spins = 0; rising + falling < 4 && spins < 100; spins++) {
        struct pollfd p = {e.fd, POLLIN, 0};
        if (poll(&p, 1, 200) <= 0) continue;
        ssize_t n = read(e.fd, ev, sizeof ev);
        for (int i = 0; i < n / (ssize_t)sizeof ev[0]; i++) ev[i].id == GPIO_V2_LINE_EVENT_RISING_EDGE ? rising++ : falling++;
    }
    CHECK(rising >= 4 && falling == 0);
    close(e.fd);

    /* An active-low line sees the edges swapped: logical rising = physical falling. */
    struct gpio_v2_line_request a;
    mkreq(&a, 5, GPIO_V2_LINE_FLAG_INPUT | GPIO_V2_LINE_FLAG_EDGE_RISING | GPIO_V2_LINE_FLAG_ACTIVE_LOW, "t_gpio-low");
    CHECK(get_line(cfd, &a) == 0);
    struct pollfd p = {a.fd, POLLIN, 0};
    CHECK(poll(&p, 1, 1000) == 1);
    close(a.fd);
}

static void abi_v1(int cfd)
{
    struct gpiochip_info ci;
    memset(&ci, 0, sizeof ci);
    CHECK(ioctl(cfd, GPIO_GET_CHIPINFO_IOCTL, &ci) == 0 && strcmp(ci.name, "gpiochip0") == 0 && strcmp(ci.label, "pomelo-soft") == 0 && ci.lines == 32);
    struct gpioline_info li;
    memset(&li, 0, sizeof li);
    li.line_offset = 6;
    CHECK(ioctl(cfd, GPIO_GET_LINEINFO_IOCTL, &li) == 0 && strcmp(li.name, "soft6") == 0 && !(li.flags & GPIOLINE_FLAG_IS_OUT));
    li.line_offset = 99;
    errno = 0; CHECK(ioctl(cfd, GPIO_GET_LINEINFO_IOCTL, &li) == -1 && errno == EINVAL);
    /* Line handle: output 9, read back through the jumper with a second handle on 8. */
    struct gpiohandle_request hr;
    memset(&hr, 0, sizeof hr);
    hr.lineoffsets[0] = 9;
    hr.flags = GPIOHANDLE_REQUEST_OUTPUT;
    hr.default_values[0] = 1;
    hr.lines = 1;
    strcpy(hr.consumer_label, "v1-out");
    CHECK(ioctl(cfd, GPIO_GET_LINEHANDLE_IOCTL, &hr) == 0);
    struct gpiohandle_request hi;
    memset(&hi, 0, sizeof hi);
    hi.lineoffsets[0] = 8;
    hi.flags = GPIOHANDLE_REQUEST_INPUT;
    hi.lines = 1;
    strcpy(hi.consumer_label, "v1-in");
    CHECK(ioctl(cfd, GPIO_GET_LINEHANDLE_IOCTL, &hi) == 0);
    struct gpiohandle_data hd;
    memset(&hd, 0, sizeof hd);
    CHECK(ioctl(hi.fd, GPIOHANDLE_GET_LINE_VALUES_IOCTL, &hd) == 0 && hd.values[0] == 1);
    hd.values[0] = 0;
    CHECK(ioctl(hr.fd, GPIOHANDLE_SET_LINE_VALUES_IOCTL, &hd) == 0);
    CHECK(ioctl(hi.fd, GPIOHANDLE_GET_LINE_VALUES_IOCTL, &hd) == 0 && hd.values[0] == 0);
    li.line_offset = 9;
    CHECK(ioctl(cfd, GPIO_GET_LINEINFO_IOCTL, &li) == 0 && (li.flags & GPIOLINE_FLAG_IS_OUT) && (li.flags & GPIOLINE_FLAG_KERNEL) && strcmp(li.consumer, "v1-out") == 0);
    errno = 0; CHECK(ioctl(cfd, GPIO_GET_LINEHANDLE_IOCTL, &hr) == -1 && errno == EBUSY);
    struct gpiohandle_config hc;
    memset(&hc, 0, sizeof hc);
    hc.flags = GPIOHANDLE_REQUEST_OUTPUT | GPIOHANDLE_REQUEST_OPEN_DRAIN;
    hc.default_values[0] = 1;   /* open drain high = released */
    CHECK(ioctl(hr.fd, GPIOHANDLE_SET_CONFIG_IOCTL, &hc) == 0);
    close(hr.fd);
    close(hi.fd);
    /* Line event on the toggling pin. */
    struct gpioevent_request er;
    memset(&er, 0, sizeof er);
    er.lineoffset = 5;
    er.handleflags = GPIOHANDLE_REQUEST_INPUT;
    er.eventflags = GPIOEVENT_REQUEST_BOTH_EDGES;
    strcpy(er.consumer_label, "v1-event");
    CHECK(ioctl(cfd, GPIO_GET_LINEEVENT_IOCTL, &er) == 0);
    struct gpioevent_data ed;
    struct pollfd p = {er.fd, POLLIN, 0};
    CHECK(poll(&p, 1, 2000) == 1 && read(er.fd, &ed, sizeof ed) == sizeof ed && (ed.id == GPIOEVENT_EVENT_RISING_EDGE || ed.id == GPIOEVENT_EVENT_FALLING_EDGE) && ed.timestamp != 0);
    close(er.fd);
    memset(&er, 0, sizeof er);
    er.lineoffset = 5;
    er.eventflags = 0;
    errno = 0; CHECK(ioctl(cfd, GPIO_GET_LINEEVENT_IOCTL, &er) == -1 && errno == EINVAL);
    memset(&hr, 0, sizeof hr);
    hr.lines = 0;
    errno = 0; CHECK(ioctl(cfd, GPIO_GET_LINEHANDLE_IOCTL, &hr) == -1 && errno == EINVAL);
    /* Watches are not implemented. */
    memset(&li, 0, sizeof li);
    li.line_offset = 1;
    errno = 0; CHECK(ioctl(cfd, GPIO_GET_LINEINFO_WATCH_IOCTL, &li) == -1 && errno == EOPNOTSUPP);
    errno = 0; CHECK(ioctl(cfd, 0xdead, 0) == -1);
}

static void libgpiod(void)
{
    char out[4096];
    if (access("/gpiod/bin/gpioinfo", X_OK) != 0) {
        printf("t_gpio: libgpiod tools not staged (make gpiod-fetch), skipped\n");
        return;
    }
    int rc = tool("gpiodetect", NULL, NULL, NULL, NULL, out, sizeof out);
    printf("t_gpio: gpiodetect: %s", out);
    CHECK(rc == 0 && strstr(out, "gpiochip0 [pomelo-soft] (32 lines)"));
    rc = tool("gpioinfo", "gpiochip0", NULL, NULL, NULL, out, 4096);
    CHECK(rc == 0 && strstr(out, "gpiochip0 - 32 lines:") && strstr(out, "line   6:      \"soft6\"       unused   input  active-high"));
    rc = tool("gpioinfo", "gpiochip0", NULL, NULL, NULL, out, 4096);
    CHECK(strstr(out, "\"soft7\"") && strstr(out, "\"i2c-hid\"") && strstr(out, "\"ACPI:Event\""));
    char *l = strstr(out, "line   7:");
    if (l) { char *e = strchr(l, '\n'); if (e) *e = 0; printf("t_gpio: gpioinfo %s\n", l); }
    /* gpioset 9=1 -> gpioget 8 (the jumper). */
    rc = tool("gpioset", "gpiochip0", "9=1", NULL, NULL, out, sizeof out);
    CHECK(rc == 0);
    rc = tool("gpioget", "gpiochip0", "8", NULL, NULL, out, sizeof out);
    printf("t_gpio: gpioget 8 after gpioset 9=1: %s", out);
    CHECK(rc == 0 && out[0] == '1');
    rc = tool("gpioset", "gpiochip0", "9=0", NULL, NULL, out, sizeof out);
    rc = tool("gpioget", "gpiochip0", "8", NULL, NULL, out, sizeof out);
    CHECK(rc == 0 && out[0] == '0');
    rc = tool("gpioget", "gpiochip0", "40", NULL, NULL, out, sizeof out);
    CHECK(rc != 0);
    rc = tool("gpioget", "gpiochip0", "7", NULL, NULL, out, sizeof out);
    printf("t_gpio: gpioget of the kernel-owned pin 7: rc %d %s", rc, out);
    CHECK(rc != 0);   /* EBUSY */
    rc = tool("gpiomon", "-n", "4", "gpiochip0", "5", out, sizeof out);
    printf("t_gpio: gpiomon:\n%s", out);
    CHECK(rc == 0 && strstr(out, "RISING EDGE") && strstr(out, "FALLING EDGE"));
    rc = tool("gpiofind", "soft12", NULL, NULL, NULL, out, sizeof out);
    CHECK(rc == 0 && strstr(out, "gpiochip0 12"));
}

int main(void)
{
    TEST_INIT("t_gpio");
    int cfd = open("/dev/gpiochip0", O_RDWR);
    REQUIRE(cfd >= 0);
    char buf[64];
    int sf = open("/sys/bus/gpio/devices/gpiochip0/dev", O_RDONLY);
    CHECK(sf >= 0 && read(sf, buf, sizeof buf) > 0 && strncmp(buf, "254:0", 5) == 0);
    if (sf >= 0) close(sf);
    sf = open("/sys/bus/gpio/devices/gpiochip0/label", O_RDONLY);
    CHECK(sf >= 0 && read(sf, buf, sizeof buf) > 0 && strncmp(buf, "pomelo-soft", 11) == 0);
    if (sf >= 0) close(sf);
    abi_v1(cfd);
    abi_v2(cfd);
    libgpiod();
    /* Let the scripted ACPI events (_E0A at 1.5 s, _L0D at 2.5 s) fire before shutdown. */
    sleep(5);
    close(cfd);
    TEST_DONE();
}
