/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* USB test program, driven by tools/usb-test.py.  Kernel command line: usbtest=<mode>
 *
 *   evdev     input devices: ioctls, poll/select/epoll/blocking reads of injected key,
 *             mouse and tablet events (handshake lines "READY <phase>" tell the host when to inject)
 *   console   read one line from the console (typed on the USB keyboard)
 *   serial    NMEA from /dev/ttyUSB0, and a reply written to it
 *   disk      hash of the whole USB disk, then a write pattern; "ro" skips the write
 *   hotplug   wait for /dev/input/event0, report events, survive its removal
 *   list      print /dev entries
 *
 * Output lines are parsed by the host; keep their format stable. */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/select.h>
#include <sys/stat.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>
#include <linux/input.h>
#include <linux/usbdevice_fs.h>

static int failures;
#define CHECK(c) do { int ok_ = !!(c); int e_ = errno; if (!ok_) { printf("t_usb: FAILED %s (line %d, errno %d %s)\n", #c, __LINE__, e_, strerror(e_)); failures++; } } while (0)

static void msleep(int ms) { struct timespec t = { ms / 1000, (ms % 1000) * 1000000L }; nanosleep(&t, NULL); }

static uint64_t fnv(uint64_t h, const unsigned char *p, size_t n)
{
    for (size_t i = 0; i < n; i++)
        h = (h ^ p[i]) * 0x100000001b3ULL;
    return h;
}

/* ---- evdev -------------------------------------------------------------------------------- */

struct dev { int fd; char path[32]; char name[80]; int kbd, mouse, tablet; };
static struct dev devs[8];
static int ndevs;

static int bit(const unsigned char *bits, int n) { return bits[n / 8] >> (n % 8) & 1; }

static void scan_devices(void)
{
    ndevs = 0;
    for (int i = 0; i < 8; i++) {
        struct dev *d = &devs[ndevs];
        snprintf(d->path, sizeof d->path, "/dev/input/event%d", i);
        d->fd = open(d->path, O_RDONLY | O_NONBLOCK);
        if (d->fd < 0)
            continue;
        int version = 0;
        struct input_id id;
        unsigned char evbits[8] = {0}, keybits[96] = {0}, relbits[4] = {0}, absbits[8] = {0}, props[4] = {0};
        CHECK(ioctl(d->fd, EVIOCGVERSION, &version) == 0 && version == EV_VERSION);
        CHECK(ioctl(d->fd, EVIOCGID, &id) == 0);
        int n = ioctl(d->fd, EVIOCGNAME(sizeof d->name), d->name);
        CHECK(n > 1 && n <= (int)sizeof d->name);
        CHECK(ioctl(d->fd, EVIOCGBIT(0, sizeof evbits), evbits) > 0);
        CHECK(ioctl(d->fd, EVIOCGBIT(EV_KEY, sizeof keybits), keybits) > 0);
        CHECK(ioctl(d->fd, EVIOCGBIT(EV_REL, sizeof relbits), relbits) > 0);
        CHECK(ioctl(d->fd, EVIOCGBIT(EV_ABS, sizeof absbits), absbits) > 0);
        CHECK(ioctl(d->fd, EVIOCGPROP(sizeof props), props) >= 0);
        int grab = 1;
        CHECK(ioctl(d->fd, EVIOCGRAB, (void *)(long)grab) == 0);
        grab = 0;
        CHECK(ioctl(d->fd, EVIOCGRAB, (void *)(long)grab) == 0);
        d->kbd = bit(keybits, KEY_A) && bit(keybits, KEY_ENTER);
        d->mouse = bit(relbits, REL_X) && bit(relbits, REL_Y) && bit(keybits, BTN_LEFT);
        d->tablet = bit(absbits, ABS_X) && bit(absbits, ABS_Y);
        printf("DEV %s name=\"%s\" bus=%d vendor=%04x product=%04x ev=%02x kbd=%d mouse=%d tablet=%d wheel=%d\n", d->path, d->name,
               id.bustype, id.vendor, id.product, evbits[0], d->kbd, d->mouse, d->tablet, bit(relbits, REL_WHEEL));
        if (d->tablet) {
            struct input_absinfo ai;
            CHECK(ioctl(d->fd, EVIOCGABS(ABS_X), &ai) == 0);
            printf("ABS x min=%d max=%d\n", ai.minimum, ai.maximum);
            CHECK(ioctl(d->fd, EVIOCGABS(ABS_Y), &ai) == 0);
            printf("ABS y min=%d max=%d\n", ai.minimum, ai.maximum);
            CHECK(ioctl(d->fd, EVIOCGABS(ABS_Z), &ai) < 0);
        }
        ndevs++;
    }
}

/* Print every queued event of one device (label = path suffix).  Returns the number printed. */
static int drain(struct dev *d)
{
    struct input_event ev[32];
    int total = 0;
    for (;;) {
        ssize_t n = read(d->fd, ev, sizeof ev);
        if (n < 0)
            break;
        CHECK(n % sizeof(struct input_event) == 0);
        for (size_t i = 0; i < n / sizeof ev[0]; i++, total++)
            printf("EV %s %d %d %d\n", d->path + 11, ev[i].type, ev[i].code, ev[i].value);
    }
    return total;
}

static struct dev *find(int want_kbd, int want_mouse, int want_tablet)
{
    for (int i = 0; i < ndevs; i++)
        if ((want_kbd && devs[i].kbd) || (want_mouse && devs[i].mouse) || (want_tablet && devs[i].tablet))
            return &devs[i];
    return NULL;
}

static void evdev_test(int tablet_mode)
{
    /* The USB keyboard also feeds the console: keep the typed characters out of our output. */
    struct termios raw;
    if (tcgetattr(0, &raw) == 0) {
        raw.c_lflag &= ~(ECHO | ICANON);
        tcsetattr(0, TCSANOW, &raw);
    }
    scan_devices();
    struct dev *kbd = find(1, 0, 0);
    CHECK(kbd);
    if (!kbd)
        return;
    struct input_event one;
    CHECK(read(kbd->fd, &one, 3) < 0 && errno == EINVAL); /* buffer smaller than one event */
    CHECK(read(kbd->fd, &one, sizeof one) < 0 && errno == EAGAIN); /* nothing queued */

    /* poll() */
    struct pollfd pfd = { kbd->fd, POLLIN, 0 };
    CHECK(poll(&pfd, 1, 0) == 0);
    printf("READY poll\n");
    CHECK(poll(&pfd, 1, 20000) == 1 && (pfd.revents & POLLIN));
    msleep(500);
    drain(kbd);
    printf("DONE poll\n");

    /* select() */
    fd_set rs;
    FD_ZERO(&rs);
    FD_SET(kbd->fd, &rs);
    struct timeval tv = { 0, 0 };
    CHECK(select(kbd->fd + 1, &rs, NULL, NULL, &tv) == 0);
    printf("READY select\n");
    FD_ZERO(&rs);
    FD_SET(kbd->fd, &rs);
    tv.tv_sec = 20;
    CHECK(select(kbd->fd + 1, &rs, NULL, NULL, &tv) == 1 && FD_ISSET(kbd->fd, &rs));
    msleep(500);
    drain(kbd);
    printf("DONE select\n");

    /* epoll */
    int ep = epoll_create1(0);
    struct epoll_event ee = { .events = EPOLLIN, .data.fd = kbd->fd }, out;
    CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, kbd->fd, &ee) == 0);
    CHECK(epoll_wait(ep, &out, 1, 0) == 0);
    printf("READY epoll\n");
    CHECK(epoll_wait(ep, &out, 1, 20000) == 1 && out.data.fd == kbd->fd);
    msleep(500);
    drain(kbd);
    close(ep);
    printf("DONE epoll\n");

    /* blocking read on a second descriptor; FIONREAD on the first */
    int bfd = open(kbd->path, O_RDONLY);
    CHECK(bfd >= 0);
    printf("READY block\n");
    struct input_event ev;
    CHECK(read(bfd, &ev, sizeof ev) == sizeof ev);
    printf("EV %s %d %d %d\n", kbd->path + 11, ev.type, ev.code, ev.value);
    msleep(500);
    int pending = 0;
    int fr = ioctl(kbd->fd, FIONREAD, &pending);
    printf("FIONREAD ret=%d pending=%d errno=%d\n", fr, pending, errno);
    CHECK(fr == 0 && pending > 0 && pending % sizeof ev == 0);
    unsigned char keystate[96] = {0};
    CHECK(ioctl(kbd->fd, EVIOCGKEY(sizeof keystate), keystate) > 0);
    drain(kbd);
    /* the second reader got its own copy of everything */
    fcntl(bfd, F_SETFL, O_NONBLOCK);
    int copies = 0;
    for (;;) {
        ssize_t n = read(bfd, &ev, sizeof ev);
        if (n != sizeof ev)
            break;
        copies++;
    }
    CHECK(copies >= 3);
    close(bfd);
    printf("DONE block\n");

    /* key sequences until F12 is released */
    printf("READY keys\n");
    int done = 0;
    for (int i = 0; i < 400 && !done; i++) {
        pfd.revents = 0;
        poll(&pfd, 1, 100);
        struct input_event e[32];
        ssize_t n;
        while ((n = read(kbd->fd, e, sizeof e)) > 0)
            for (size_t k = 0; k < n / sizeof e[0]; k++) {
                printf("EV %s %d %d %d\n", kbd->path + 11, e[k].type, e[k].code, e[k].value);
                if (e[k].type == EV_KEY && e[k].code == KEY_F12 && e[k].value == 0)
                    done = 1;
            }
    }
    CHECK(done);
    printf("DONE keys\n");

    struct dev *ptr = tablet_mode ? find(0, 0, 1) : find(0, 1, 0);
    CHECK(ptr);
    if (!ptr)
        return;
    printf("READY pointer\n");
    /* until the keyboard sees Escape released (the host's end marker) */
    int fin = 0;
    for (int i = 0; i < 1500 && !fin; i++) {
        struct pollfd two[2] = { { ptr->fd, POLLIN, 0 }, { kbd->fd, POLLIN, 0 } };
        poll(two, 2, 100);
        drain(ptr);
        struct input_event e[16];
        ssize_t n;
        while ((n = read(kbd->fd, e, sizeof e)) > 0)
            for (size_t k = 0; k < n / sizeof e[0]; k++)
                if (e[k].type == EV_KEY && e[k].code == KEY_ESC && e[k].value == 0)
                    fin = 1;
    }
    CHECK(fin);
    printf("DONE pointer\n");
}

/* ---- console ---------------------------------------------------------------------------- */

static void console_test(void)
{
    char line[256];
    printf("READY console\n");
    if (!fgets(line, sizeof line, stdin)) {
        printf("t_usb: FAILED no line\n");
        failures++;
        return;
    }
    line[strcspn(line, "\n")] = 0;
    printf("LINE <%s>\n", line);
}

/* ---- serial ----------------------------------------------------------------------------- */

static int nmea_ok(const char *s)
{
    if (s[0] != '$')
        return 0;
    const char *star = strchr(s, '*');
    if (!star)
        return 0;
    unsigned sum = 0;
    for (const char *p = s + 1; p < star; p++)
        sum ^= (unsigned char)*p;
    unsigned want;
    return sscanf(star + 1, "%2x", &want) == 1 && want == sum;
}

static void serial_test(void)
{
    /* QEMU attaches usb-serial when the host connects to the chardev: wait for the hot-plug. */
    int fd = -1;
    for (int i = 0; i < 400 && fd < 0; i++) {
        fd = open("/dev/ttyUSB0", O_RDWR | O_NOCTTY);
        if (fd < 0)
            msleep(100);
    }
    CHECK(fd >= 0);
    if (fd < 0)
        return;
    struct termios t;
    CHECK(tcgetattr(fd, &t) == 0);
    cfmakeraw(&t);
    cfsetispeed(&t, B4800);
    cfsetospeed(&t, B4800);
    CHECK(tcsetattr(fd, TCSANOW, &t) == 0);
    CHECK(tcgetattr(fd, &t) == 0);
    int modem = 0;
    CHECK(ioctl(fd, TIOCMGET, &modem) == 0);
    struct pollfd pfd = { fd, POLLIN, 0 };
    CHECK(poll(&pfd, 1, 0) == 0);
    printf("READY serial\n");
    char buf[4096];
    size_t have = 0;
    int good = 0, bad = 0;
    for (int i = 0; i < 200 && good < 5; i++) {
        if (poll(&pfd, 1, 200) > 0 && (pfd.revents & POLLIN)) {
            ssize_t n = read(fd, buf + have, sizeof buf - 1 - have);
            if (n > 0)
                have += n;
        }
        buf[have] = 0;
        char *nl;
        while ((nl = memchr(buf, '\n', have))) {
            *nl = 0;
            char *line = buf;
            size_t l = strlen(line);
            if (l && line[l - 1] == '\r')
                line[l - 1] = 0;
            if (nmea_ok(line)) {
                good++;
                printf("NMEA %s\n", line);
            } else {
                bad++;
                printf("BAD <%s>\n", line);
            }
            size_t rest = have - (nl + 1 - buf);
            memmove(buf, nl + 1, rest);
            have = rest;
        }
    }
    printf("NMEA-SUMMARY good=%d bad=%d\n", good, bad);
    CHECK(good >= 5 && bad == 0);
    const char *msg = "$PQEMU,hello from pomelo*";
    unsigned sum = 0;
    for (const char *p = msg + 1; *p != '*'; p++)
        sum ^= (unsigned char)*p;
    char out[128];
    int len = snprintf(out, sizeof out, "%s%02X\r\n", msg, sum);
    CHECK(write(fd, out, len) == len);
    char big[3000];
    for (int i = 0; i < (int)sizeof big; i++)
        big[i] = 'A' + i % 26;
    CHECK(write(fd, big, sizeof big) == (ssize_t)sizeof big);
    printf("WROTE %d %016llx\n", len + (int)sizeof big, (unsigned long long)fnv(fnv(0xcbf29ce484222325ULL, (unsigned char *)out, len), (unsigned char *)big, sizeof big));
    close(fd);
}

static ssize_t pwrite_full(int fd, const void *b, size_t n, off_t at)
{
    size_t done = 0;
    while (done < n) {
        ssize_t r = pwrite(fd, (const char *)b + done, n - done, at + done);
        if (r <= 0)
            return r;
        done += r;
    }
    return done;
}

static ssize_t pread_full(int fd, void *b, size_t n, off_t at)
{
    size_t done = 0;
    while (done < n) {
        ssize_t r = pread(fd, (char *)b + done, n - done, at + done);
        if (r <= 0)
            return r;
        done += r;
    }
    return done;
}

/* ---- disk ------------------------------------------------------------------------------- */

static void disk_test(const char *dev, int write_too)
{
    int fd = open(dev, O_RDWR);
    if (fd < 0)
        fd = open(dev, O_RDONLY);
    CHECK(fd >= 0);
    if (fd < 0)
        return;
    off_t size = lseek(fd, 0, SEEK_END);
    lseek(fd, 0, SEEK_SET);
    static unsigned char buf[1 << 18];
    uint64_t h = 0xcbf29ce484222325ULL;
    off_t total = 0;
    ssize_t n;
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    while ((n = read(fd, buf, sizeof buf)) > 0) {
        h = fnv(h, buf, n);
        total += n;
    }
    clock_gettime(CLOCK_MONOTONIC, &t1);
    printf("DISKSPEED %lld bytes in %lld us\n", (long long)total, (long long)((t1.tv_sec - t0.tv_sec) * 1000000LL + (t1.tv_nsec - t0.tv_nsec) / 1000));
    printf("DISK %lld %lld %016llx\n", (long long)size, (long long)total, (unsigned long long)h);
    CHECK(total == size);
    /* unaligned reads around block boundaries */
    unsigned char a[1000], b[1000];
    CHECK(pread(fd, a, sizeof a, 12345) == (ssize_t)sizeof a);
    lseek(fd, 12345, SEEK_SET);
    CHECK(read(fd, b, sizeof b) == (ssize_t)sizeof b && !memcmp(a, b, sizeof a));
    if (write_too) {
        for (size_t i = 0; i < sizeof buf; i++)
            buf[i] = (unsigned char)(i * 7 + (i >> 8) + 3);
        CHECK(pwrite_full(fd, buf, 100000, 4096 * 5 + 17) == 100000); /* unaligned start and end: read-modify-write */
        CHECK(pwrite_full(fd, buf, 4096, 4096 * 200) == 4096);
        CHECK(fsync(fd) == 0);
        unsigned char back[100000];
        CHECK(pread_full(fd, back, sizeof back, 4096 * 5 + 17) == (ssize_t)sizeof back && !memcmp(back, buf, sizeof back));
        printf("DISKWRITE ok\n");
    }
    close(fd);
}

static void diskloop_test(void)
{
    int fd = open("/dev/sda", O_RDONLY);
    CHECK(fd >= 0);
    if (fd < 0)
        return;
    static unsigned char buf[1 << 16];
    for (int round = 0; round < 100000; round++) {
        off_t pos = 0;
        for (;;) {
            ssize_t n = pread(fd, buf, sizeof buf, pos);
            if (n < 0) {
                printf("LOOP-ERROR errno=%d\n", errno);
                close(fd);
                return;
            }
            if (n == 0)
                break;
            pos += n;
        }
        printf("LOOP %d\n", round);
    }
    close(fd);
}

/* ---- hotplug ---------------------------------------------------------------------------- */

static void hotplug_test(void)
{
    struct termios raw;
    if (tcgetattr(0, &raw) == 0) {
        raw.c_lflag &= ~(ECHO | ICANON);
        tcsetattr(0, TCSANOW, &raw);
    }
    for (int round = 0; round < 3; round++) {
        printf("WAIT device %d\n", round);
        int fd = -1;
        for (int i = 0; i < 300 && fd < 0; i++) {
            fd = open("/dev/input/event0", O_RDONLY);
            if (fd < 0)
                msleep(100);
        }
        CHECK(fd >= 0);
        if (fd < 0)
            return;
        printf("READY hotplug %d\n", round);
        struct input_event ev;
        int seen = 0, removed = 0;
        for (int i = 0; i < 400 && !removed; i++) {
            struct pollfd pfd = { fd, POLLIN, 0 };
            int r = poll(&pfd, 1, 100);
            if (r > 0 && (pfd.revents & (POLLHUP | POLLERR)))
                removed = 1;
            if (r > 0 && (pfd.revents & POLLIN)) {
                ssize_t n = read(fd, &ev, sizeof ev);
                if (n == sizeof ev && ev.type == EV_KEY) {
                    printf("EV event0 %d %d %d\n", ev.type, ev.code, ev.value);
                    seen++;
                } else if (n < 0 && errno == ENODEV)
                    removed = 1;
            }
        }
        printf("REMOVED %d seen=%d\n", round, seen);
        close(fd);
    }
}

/* ---- usbfs: a tiny libusb-style user-space driver ------------------------------------------- */

struct ufs { int fd; unsigned char desc[512]; int dlen; unsigned vid, pid; };

static int ufs_open(struct ufs *u, unsigned want_vid)
{
    for (int dev = 1; dev < 16; dev++) {
        char path[64];
        snprintf(path, sizeof path, "/dev/bus/usb/001/%03d", dev);
        int fd = open(path, O_RDWR);
        if (fd < 0)
            continue;
        u->dlen = read(fd, u->desc, sizeof u->desc);
        if (u->dlen >= 18) {
            u->vid = u->desc[8] | u->desc[9] << 8;
            u->pid = u->desc[10] | u->desc[11] << 8;
            if (u->vid == want_vid) {
                u->fd = fd;
                printf("USBFS %s vid=%04x pid=%04x desc=%d\n", path, u->vid, u->pid, u->dlen);
                return 0;
            }
        }
        close(fd);
    }
    return -1;
}

/* Find the interface descriptor of class `cls` (or the first, if cls < 0): returns its number, fills endpoints. */
static int ufs_iface(struct ufs *u, int cls, int *ep_in, int *ep_out)
{
    int pos = 18, iface = -1;
    *ep_in = *ep_out = -1;
    while (pos + 2 <= u->dlen && u->desc[pos] >= 2 && pos + u->desc[pos] <= u->dlen) {
        unsigned char *d = u->desc + pos;
        if (d[1] == 4 && d[3] == 0 && (cls < 0 || d[5] == cls) && iface < 0)
            iface = d[2];
        else if (d[1] == 4 && iface >= 0)
            break;
        else if (d[1] == 5 && iface >= 0) {
            if (d[2] & 0x80)
                *ep_in = d[2];
            else
                *ep_out = d[2];
        }
        pos += d[0];
    }
    return iface;
}

static int bulk(int fd, int ep, void *buf, int len)
{
    struct usbdevfs_bulktransfer b = { .ep = ep, .len = len, .timeout = 3000, .data = buf };
    return ioctl(fd, USBDEVFS_BULK, &b);
}

/* Submit one URB and reap it the way libusb does: poll for POLLOUT, REAPURBNDELAY. */
static int urb_sync(int fd, struct usbdevfs_urb *urb)
{
    CHECK(ioctl(fd, USBDEVFS_SUBMITURB, urb) == 0);
    struct pollfd p = { fd, POLLOUT, 0 };
    CHECK(poll(&p, 1, 10000) == 1 && (p.revents & POLLOUT));
    struct usbdevfs_urb *done = NULL;
    CHECK(ioctl(fd, USBDEVFS_REAPURBNDELAY, &done) == 0 && done == urb);
    return urb->status;
}

static void usbfs_storage_test(void)
{
    struct ufs u;
    CHECK(ufs_open(&u, 0x46f4) == 0);
    if (u.fd <= 0)
        return;
    unsigned caps = 0;
    CHECK(ioctl(u.fd, USBDEVFS_GET_CAPABILITIES, &caps) == 0 && (caps & USBDEVFS_CAP_NO_PACKET_SIZE_LIM));
    struct usbdevfs_connectinfo ci;
    CHECK(ioctl(u.fd, USBDEVFS_CONNECTINFO, &ci) == 0 && ci.devnum > 0);
    int speed = ioctl(u.fd, USBDEVFS_GET_SPEED, 0);
    printf("USBFS speed=%d\n", speed);
    CHECK(speed >= 1);
    int ep_in, ep_out;
    int iface = ufs_iface(&u, 8, &ep_in, &ep_out);
    CHECK(iface >= 0 && ep_in > 0 && ep_out > 0);
    struct usbdevfs_getdriver gd = { .interface = iface };
    CHECK(ioctl(u.fd, USBDEVFS_GETDRIVER, &gd) == 0);
    printf("USBFS driver=%s\n", gd.driver);
    unsigned ifn = iface;
    CHECK(ioctl(u.fd, USBDEVFS_CLAIMINTERFACE, &ifn) < 0 && errno == EBUSY); /* the kernel driver owns it */
    struct usbdevfs_disconnect_claim dc = { .interface = iface };
    strcpy(dc.driver, "usb-storage");
    CHECK(ioctl(u.fd, USBDEVFS_DISCONNECT_CLAIM, &dc) == 0);
    CHECK(ioctl(u.fd, USBDEVFS_CLAIMINTERFACE, &ifn) < 0 && errno == EBUSY); /* now claimed by us */

    /* String descriptor through the CONTROL ioctl. */
    unsigned char str[64] = {0};
    struct usbdevfs_ctrltransfer ct = { .bRequestType = 0x80, .bRequest = 6, .wValue = 0x0300 | u.desc[15], .wIndex = 0x0409, .wLength = sizeof str, .timeout = 2000, .data = str };
    int n = ioctl(u.fd, USBDEVFS_CONTROL, &ct);
    CHECK(n > 2 && str[1] == 3);
    char name[40] = {0};
    for (int i = 0; i < (str[0] - 2) / 2 && i < 39; i++)
        name[i] = str[2 + 2 * i];
    printf("USBFS product=%s\n", name);
    /* An invalid request stalls: the error must come back as EPIPE, not a hang. */
    ct.bRequest = 0xf5;
    ct.wLength = 0;
    ct.bRequestType = 0x80;
    ct.wLength = 8;
    unsigned char junk[8];
    ct.data = junk;
    CHECK(ioctl(u.fd, USBDEVFS_CONTROL, &ct) < 0);
    printf("USBFS bad-request errno=%d\n", errno);

    /* Bulk-only INQUIRY with synchronous bulk ioctls. */
    unsigned char cbw[31] = { 'U', 'S', 'B', 'C', 1, 0, 0, 0, 36, 0, 0, 0, 0x80, 0, 6, 0x12, 0, 0, 0, 36, 0 };
    unsigned char inq[36], csw[13];
    CHECK(bulk(u.fd, ep_out, cbw, 31) == 31);
    CHECK(bulk(u.fd, ep_in, inq, 36) == 36);
    CHECK(bulk(u.fd, ep_in, csw, 13) == 13 && !memcmp(csw, "USBS", 4) && csw[12] == 0);
    printf("USBFS inquiry=%.8s|%.16s\n", inq + 8, inq + 16);

    /* READ(10) of sector 0 with asynchronous URBs. */
    unsigned char cbw2[31] = { 'U', 'S', 'B', 'C', 2, 0, 0, 0, 0, 2, 0, 0, 0x80, 0, 10, 0x28, 0, 0, 0, 0, 0, 0, 0, 1, 0 };
    unsigned char sector[512];
    struct usbdevfs_urb a = { .type = USBDEVFS_URB_TYPE_BULK, .endpoint = ep_out, .buffer = cbw2, .buffer_length = 31 };
    struct usbdevfs_urb b = { .type = USBDEVFS_URB_TYPE_BULK, .endpoint = ep_in, .buffer = sector, .buffer_length = 512 };
    struct usbdevfs_urb c = { .type = USBDEVFS_URB_TYPE_BULK, .endpoint = ep_in, .buffer = csw, .buffer_length = 13 };
    CHECK(urb_sync(u.fd, &a) == 0 && a.actual_length == 31);
    CHECK(urb_sync(u.fd, &b) == 0 && b.actual_length == 512);
    CHECK(urb_sync(u.fd, &c) == 0 && c.actual_length == 13 && !memcmp(csw, "USBS", 4));
    printf("USBFS sector0 %016llx\n", (unsigned long long)fnv(0xcbf29ce484222325ULL, sector, 512));

    /* Two URBs in flight: queued by the kernel, completed in order. */
    unsigned char cbw3[31];
    memcpy(cbw3, cbw2, 31);
    cbw3[4] = 3;
    cbw3[8] = 0; cbw3[9] = 4; /* 1024 bytes */
    cbw3[23] = 2;
    unsigned char two[1024], csw3[13];
    struct usbdevfs_urb o1 = { .type = USBDEVFS_URB_TYPE_BULK, .endpoint = ep_out, .buffer = cbw3, .buffer_length = 31 };
    struct usbdevfs_urb i1 = { .type = USBDEVFS_URB_TYPE_BULK, .endpoint = ep_in, .buffer = two, .buffer_length = 1024 };
    struct usbdevfs_urb i2 = { .type = USBDEVFS_URB_TYPE_BULK, .endpoint = ep_in, .buffer = csw3, .buffer_length = 13 };
    CHECK(ioctl(u.fd, USBDEVFS_SUBMITURB, &o1) == 0);
    CHECK(ioctl(u.fd, USBDEVFS_SUBMITURB, &i1) == 0);
    CHECK(ioctl(u.fd, USBDEVFS_SUBMITURB, &i2) == 0);
    struct usbdevfs_urb *r[3];
    for (int k = 0; k < 3; k++)
        CHECK(ioctl(u.fd, USBDEVFS_REAPURB, &r[k]) == 0);
    CHECK(r[0] == &o1 && r[1] == &i1 && r[2] == &i2 && i1.actual_length == 1024 && i2.actual_length == 13 && !memcmp(csw3, "USBS", 4));
    CHECK(!memcmp(two, sector, 512));

    /* A URB that cannot complete (no command outstanding) is cancelled by DISCARDURB. */
    unsigned char idle[64];
    struct usbdevfs_urb d = { .type = USBDEVFS_URB_TYPE_BULK, .endpoint = ep_in, .buffer = idle, .buffer_length = 64 };
    CHECK(ioctl(u.fd, USBDEVFS_SUBMITURB, &d) == 0);
    struct usbdevfs_urb *none = NULL;
    CHECK(ioctl(u.fd, USBDEVFS_REAPURBNDELAY, &none) < 0 && errno == EAGAIN);
    CHECK(ioctl(u.fd, USBDEVFS_DISCARDURB, &d) == 0);
    CHECK(ioctl(u.fd, USBDEVFS_REAPURBNDELAY, &none) == 0 && none == &d && d.status == -ENOENT);
    CHECK(ioctl(u.fd, USBDEVFS_CLEAR_HALT, &ep_in) == 0);
    CHECK(ioctl(u.fd, USBDEVFS_RELEASEINTERFACE, &ifn) == 0);
    CHECK(ioctl(u.fd, USBDEVFS_RELEASEINTERFACE, &ifn) < 0);
    unsigned bogus = 7;
    CHECK(ioctl(u.fd, USBDEVFS_CLAIMINTERFACE, &bogus) < 0);
    close(u.fd);
}

static void usbfs_hid_test(void)
{
    struct ufs u;
    CHECK(ufs_open(&u, 0x0627) == 0);
    if (u.fd <= 0)
        return;
    int ep_in, ep_out;
    int iface = ufs_iface(&u, 3, &ep_in, &ep_out);
    CHECK(iface >= 0 && ep_in > 0);
    struct usbdevfs_disconnect_claim dc = { .interface = iface };
    CHECK(ioctl(u.fd, USBDEVFS_DISCONNECT_CLAIM, &dc) == 0);
    unsigned char report[8] = {0};
    struct usbdevfs_urb urb = { .type = USBDEVFS_URB_TYPE_INTERRUPT, .endpoint = ep_in, .buffer = report, .buffer_length = 8 };
    CHECK(ioctl(u.fd, USBDEVFS_SUBMITURB, &urb) == 0);
    printf("READY usbfs-hid\n");
    struct pollfd p = { u.fd, POLLOUT, 0 };
    CHECK(poll(&p, 1, 30000) == 1);
    struct usbdevfs_urb *done = NULL;
    CHECK(ioctl(u.fd, USBDEVFS_REAPURBNDELAY, &done) == 0 && done == &urb);
    printf("USBFS report %02x %02x %02x %02x status=%d len=%d\n", report[0], report[1], report[2], report[3], urb.status, urb.actual_length);
    close(u.fd);
}

static void list_test(void)
{
    const char *dirs[] = { "/dev", "/dev/input", "/dev/bus/usb/001" };
    for (int k = 0; k < 3; k++) {
        DIR *d = opendir(dirs[k]);
        if (!d)
            continue;
        struct dirent *e;
        while ((e = readdir(d))) {
            char p[300];
            snprintf(p, sizeof p, "%s/%s", dirs[k], e->d_name);
            struct stat st;
            if (!stat(p, &st) && (S_ISCHR(st.st_mode) || S_ISBLK(st.st_mode)))
                printf("NODE %s %c %u:%u\n", p, S_ISCHR(st.st_mode) ? 'c' : 'b', (unsigned)(st.st_rdev >> 8) & 0xfff, (unsigned)(st.st_rdev & 0xff));
        }
        closedir(d);
    }
}

int main(void)
{
    setvbuf(stdout, NULL, _IOLBF, 0);
    char cmdline[1024] = "";
    int fd = open("/proc/cmdline", O_RDONLY);
    if (fd >= 0) {
        ssize_t n = read(fd, cmdline, sizeof cmdline - 1);
        cmdline[n > 0 ? n : 0] = 0;
        close(fd);
    }
    char *spec = strstr(cmdline, "usbtest=");
    char mode[32] = "";
    if (!spec || sscanf(spec + 8, "%31[^ \n]", mode) != 1) {
        printf("t_usb: no usbtest= on the command line (skipped)\n");
        return 0;
    }
    if (!strcmp(mode, "evdev"))
        evdev_test(0);
    else if (!strcmp(mode, "evdev-tablet"))
        evdev_test(1);
    else if (!strcmp(mode, "console"))
        console_test();
    else if (!strcmp(mode, "serial"))
        serial_test();
    else if (!strcmp(mode, "disk"))
        disk_test("/dev/sda", strstr(cmdline, "usbro") == NULL);
    else if (!strcmp(mode, "usbfs"))
        usbfs_storage_test();
    else if (!strcmp(mode, "usbfs-hid"))
        usbfs_hid_test();
    else if (!strcmp(mode, "diskloop"))
        diskloop_test();
    else if (!strcmp(mode, "hotplug"))
        hotplug_test();
    else if (!strcmp(mode, "list"))
        list_test();
    else {
        printf("t_usb: unknown mode %s\n", mode);
        return 1;
    }
    printf(failures ? "t_usb: %d check(s) failed\n" : "t_usb: ok\n", failures);
    return failures != 0;
}
