/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* USB test program for the second batch of classes, driven by tools/usb2-test.py.
 * Kernel command line: usb2test=<mode>
 *
 *   acm    /dev/ttyACM0 (CDC-ACM): termios, echo of a message and of a large burst
 *   bt     raw HCI socket (AF_BLUETOOTH) against a scripted controller: device list/info/up/down, filter,
 *          commands and events (also events longer than a USB packet), inquiry, connection, ACL data
 *   v4l2   /dev/video0 (UVC camera, virtual or behind usb-redir): the V4L2 capture API end to end
 *
 * Output lines are parsed by the host; keep their format stable. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>
#include <linux/videodev2.h>

static int failures;
#define CHECK(c) do { int ok_ = !!(c); int e_ = errno; if (!ok_) { printf("t_usb2: FAILED %s (line %d, errno %d %s)\n", #c, __LINE__, e_, strerror(e_)); failures++; } } while (0)

static void msleep(int ms) { struct timespec t = { ms / 1000, (ms % 1000) * 1000000L }; nanosleep(&t, NULL); }

static int open_wait(const char *path, int flags, int tries)
{
    int fd = -1;
    for (int i = 0; i < tries && fd < 0; i++) {
        fd = open(path, flags);
        if (fd < 0)
            msleep(100);
    }
    return fd;
}

/* ---- CDC-ACM ------------------------------------------------------------------------------ */

static size_t read_full(int fd, unsigned char *buf, size_t want, int timeout_ms)
{
    size_t have = 0;
    for (int waited = 0; have < want && waited < timeout_ms;) {
        struct pollfd p = { fd, POLLIN, 0 };
        if (poll(&p, 1, 100) > 0) {
            ssize_t n = read(fd, buf + have, want - have);
            if (n > 0)
                have += n;
        } else
            waited += 100;
    }
    return have;
}

static void acm_test(void)
{
    int fd = open_wait("/dev/ttyACM0", O_RDWR | O_NOCTTY, 300);
    CHECK(fd >= 0);
    if (fd < 0)
        return;
    struct termios t;
    CHECK(tcgetattr(fd, &t) == 0);
    cfmakeraw(&t);
    cfsetispeed(&t, B115200);
    cfsetospeed(&t, B115200);
    CHECK(tcsetattr(fd, TCSANOW, &t) == 0);
    struct termios u;
    CHECK(tcgetattr(fd, &u) == 0);
    CHECK(cfgetospeed(&u) == B115200);
    printf("READY acm\n");
    const char *msg = "hello acm\n";
    CHECK(write(fd, msg, strlen(msg)) == (ssize_t)strlen(msg));
    unsigned char buf[8192];
    size_t n = read_full(fd, buf, strlen(msg), 20000);
    CHECK(n == strlen(msg));
    /* the device answers with the opposite letter case */
    CHECK(n == strlen(msg) && memcmp(buf, "HELLO ACM\n", n) == 0);
    /* a burst bigger than any packet or transfer buffer, in awkward pieces */
    static unsigned char out[6000], in[6000];
    for (size_t i = 0; i < sizeof out; i++)
        out[i] = 'a' + (i * 7) % 26;
    size_t sent = 0;
    for (int k = 0; sent < sizeof out; k++) {
        size_t chunk = 1 + (k * 131) % 700;
        if (chunk > sizeof out - sent)
            chunk = sizeof out - sent;
        CHECK(write(fd, out + sent, chunk) == (ssize_t)chunk);
        sent += chunk;
    }
    size_t got = read_full(fd, in, sizeof in, 30000);
    CHECK(got == sizeof in);
    int bad = 0;
    for (size_t i = 0; i < got; i++)
        bad += in[i] != out[i] - 32;
    printf("ACM-BURST got=%zu bad=%d\n", got, bad);
    CHECK(bad == 0);
    int modem = 0;
    CHECK(ioctl(fd, TIOCMGET, &modem) == 0);
    close(fd);
}


/* ---- V4L2 capture ------------------------------------------------------------------------- */

static int xioctl(int fd, unsigned long req, void *arg)
{
    int r;
    do
        r = ioctl(fd, req, arg);
    while (r < 0 && errno == EINTR);
    return r;
}

/* Byte i of the synthetic frame `seq`: the first four bytes are the sequence number. */
static uint8_t pat(uint32_t seq, size_t i)
{
    if (i < 4)
        return (seq >> (8 * i)) & 0xff;
    return (uint8_t)(i * 7 + (size_t)seq * 13);
}

struct vbuf { void *p; size_t len; };

/* Capture `want` frames in the current format; returns the number delivered.  The frame
 * numbers (and error flags) are printed as "V4L2-SEQS <tag>: 3 4e 5 ...". */
static int capture(int fd, const char *tag, int mjpeg, size_t sizeimage, int want, int *good_out, int *err_out)
{
    struct v4l2_requestbuffers rb = { .count = 4, .type = V4L2_BUF_TYPE_VIDEO_CAPTURE, .memory = V4L2_MEMORY_MMAP };
    CHECK(xioctl(fd, VIDIOC_REQBUFS, &rb) == 0);
    CHECK(rb.count >= 2);
    struct vbuf bufs[16];
    memset(bufs, 0, sizeof bufs);
    for (unsigned i = 0; i < rb.count; i++) {
        struct v4l2_buffer b = { .type = V4L2_BUF_TYPE_VIDEO_CAPTURE, .memory = V4L2_MEMORY_MMAP, .index = i };
        CHECK(xioctl(fd, VIDIOC_QUERYBUF, &b) == 0);
        CHECK(b.length >= sizeimage);
        bufs[i].len = b.length;
        bufs[i].p = mmap(NULL, b.length, PROT_READ, MAP_SHARED, fd, b.m.offset);
        CHECK(bufs[i].p != MAP_FAILED);
        CHECK(xioctl(fd, VIDIOC_QBUF, &b) == 0);
    }
    struct v4l2_buffer bad = { .type = V4L2_BUF_TYPE_VIDEO_CAPTURE, .memory = V4L2_MEMORY_MMAP, .index = 99 };
    CHECK(xioctl(fd, VIDIOC_QBUF, &bad) < 0 && errno == EINVAL);
    int type = V4L2_BUF_TYPE_VIDEO_CAPTURE;
    CHECK(xioctl(fd, VIDIOC_STREAMON, &type) == 0);
    int got = 0, good = 0, errs = 0, wrong = 0, seq_gaps = 0;
    uint32_t last_seq = 0;
    char seqs[1500];
    size_t sl = 0;
    seqs[0] = 0;
    for (int tries = 0; got < want && tries < want * 4; tries++) {
        struct pollfd p = { fd, POLLIN, 0 };
        if (poll(&p, 1, 5000) <= 0)
            break;
        struct v4l2_buffer b = { .type = V4L2_BUF_TYPE_VIDEO_CAPTURE, .memory = V4L2_MEMORY_MMAP };
        if (xioctl(fd, VIDIOC_DQBUF, &b) < 0) {
            CHECK(0);
            break;
        }
        if (got > 0 && b.sequence != last_seq + 1)
            seq_gaps++;
        last_seq = b.sequence;
        const unsigned char *d = bufs[b.index].p;
        uint32_t fseq = d[0] | d[1] << 8 | d[2] << 16 | (uint32_t)d[3] << 24;
        if (mjpeg)
            fseq = d[2] | d[3] << 8 | d[4] << 16 | (uint32_t)d[5] << 24;
        if (b.flags & V4L2_BUF_FLAG_ERROR) {
            errs++;
            sl += snprintf(seqs + sl, sizeof seqs - sl > 0 ? sizeof seqs - sl : 0, " %ue", (unsigned)fseq);
        } else {
            int ok = 1;
            if (!mjpeg) {
                ok = b.bytesused == sizeimage;
                for (size_t i = 0; ok && i < b.bytesused; i++)
                    ok = d[i] == pat(fseq, i);
            } else {
                size_t n = b.bytesused;
                ok = n > 8 && d[0] == 0xff && d[1] == 0xd8 && d[n - 2] == 0xff && d[n - 1] == 0xd9 && d[6] == 0;
                for (size_t i = 5; ok && i + 2 < n - 2; i++)
                    ok = d[2 + i] == pat(fseq, i);
            }
            if (ok)
                good++;
            else if (!mjpeg)
                wrong++; /* compressed frames with a lost packet cannot be detected by anyone: tolerated, shown as BAD */
            sl += snprintf(seqs + sl, sizeof seqs - sl > 0 ? sizeof seqs - sl : 0, " %u%s", (unsigned)fseq, ok ? "" : "BAD");
        }
        got++;
        CHECK(b.flags & V4L2_BUF_FLAG_TIMESTAMP_MONOTONIC);
        CHECK(xioctl(fd, VIDIOC_QBUF, &b) == 0);
    }
    /* changing the format while streaming is refused */
    struct v4l2_format f = { .type = V4L2_BUF_TYPE_VIDEO_CAPTURE };
    CHECK(xioctl(fd, VIDIOC_G_FMT, &f) == 0);
    CHECK(xioctl(fd, VIDIOC_S_FMT, &f) < 0 && errno == EBUSY);
    CHECK(xioctl(fd, VIDIOC_STREAMOFF, &type) == 0);
    struct v4l2_buffer b = { .type = V4L2_BUF_TYPE_VIDEO_CAPTURE, .memory = V4L2_MEMORY_MMAP };
    CHECK(xioctl(fd, VIDIOC_DQBUF, &b) < 0);
    for (unsigned i = 0; i < rb.count; i++)
        if (bufs[i].p && bufs[i].p != MAP_FAILED)
            munmap(bufs[i].p, bufs[i].len);
    rb.count = 0;
    CHECK(xioctl(fd, VIDIOC_REQBUFS, &rb) == 0);
    printf("V4L2-SEQS %s:%s\n", tag, seqs);
    printf("V4L2-STREAM %s got=%d good=%d err=%d wrong=%d seqgaps=%d\n", tag, got, good, errs, wrong, seq_gaps);
    CHECK(wrong == 0);
    *good_out = good;
    *err_out = errs;
    return got;
}

static void v4l2_test(void)
{
    int fd = open_wait("/dev/video0", O_RDWR, 300);
    CHECK(fd >= 0);
    if (fd < 0)
        return;
    int fd2 = open("/dev/video0", O_RDWR);
    CHECK(fd2 < 0 && errno == EBUSY);
    struct v4l2_capability cap;
    CHECK(xioctl(fd, VIDIOC_QUERYCAP, &cap) == 0);
    CHECK((cap.capabilities & V4L2_CAP_VIDEO_CAPTURE) && (cap.capabilities & V4L2_CAP_STREAMING));
    CHECK((cap.device_caps & V4L2_CAP_VIDEO_CAPTURE) != 0);
    printf("V4L2-CAP driver=%s card=%s\n", cap.driver, cap.card);
    struct v4l2_input in = { .index = 0 };
    CHECK(xioctl(fd, VIDIOC_ENUMINPUT, &in) == 0 && in.type == V4L2_INPUT_TYPE_CAMERA);
    int input = -1;
    CHECK(xioctl(fd, VIDIOC_G_INPUT, &input) == 0 && input == 0);
    /* formats */
    uint32_t fmts[8];
    unsigned sizes[8][4][2]; /* [format][frame] = width, height */
    int nsizes[8] = { 0 };
    int nfmt = 0;
    for (int i = 0;; i++) {
        struct v4l2_fmtdesc d = { .index = i, .type = V4L2_BUF_TYPE_VIDEO_CAPTURE };
        if (xioctl(fd, VIDIOC_ENUM_FMT, &d) < 0) {
            CHECK(errno == EINVAL);
            break;
        }
        if (nfmt < 8)
            fmts[nfmt++] = d.pixelformat;
        printf("V4L2-FMT %d %.4s %s%s\n", i, (char *)&d.pixelformat, d.description, (d.flags & V4L2_FMT_FLAG_COMPRESSED) ? " compressed" : "");
        for (int k = 0;; k++) {
            struct v4l2_frmsizeenum fs = { .index = k, .pixel_format = d.pixelformat };
            if (xioctl(fd, VIDIOC_ENUM_FRAMESIZES, &fs) < 0)
                break;
            if (nfmt > 0 && nfmt <= 8 && k < 4) {
                sizes[nfmt - 1][k][0] = fs.discrete.width;
                sizes[nfmt - 1][k][1] = fs.discrete.height;
                nsizes[nfmt - 1] = k + 1;
            }
            printf("V4L2-SIZE %.4s %ux%u", (char *)&d.pixelformat, fs.discrete.width, fs.discrete.height);
            for (int m = 0;; m++) {
                struct v4l2_frmivalenum fi = { .index = m, .pixel_format = d.pixelformat, .width = fs.discrete.width, .height = fs.discrete.height };
                if (xioctl(fd, VIDIOC_ENUM_FRAMEINTERVALS, &fi) < 0)
                    break;
                printf(" %u/%u", fi.discrete.numerator, fi.discrete.denominator);
            }
            printf("\n");
        }
    }
    CHECK(nfmt == 2 && fmts[0] == V4L2_PIX_FMT_YUYV && fmts[1] == V4L2_PIX_FMT_MJPEG);
    /* YUYV 320x240 */
    struct v4l2_format f = { .type = V4L2_BUF_TYPE_VIDEO_CAPTURE };
    unsigned w1 = sizes[0][0][0], h1 = sizes[0][0][1];
    f.fmt.pix.width = w1 + 10; /* not offered: the nearest size is chosen */
    f.fmt.pix.height = h1 + 10;
    f.fmt.pix.pixelformat = V4L2_PIX_FMT_YUYV;
    CHECK(xioctl(fd, VIDIOC_TRY_FMT, &f) == 0);
    CHECK(f.fmt.pix.width == w1 && f.fmt.pix.height == h1);
    CHECK(xioctl(fd, VIDIOC_S_FMT, &f) == 0);
    CHECK(f.fmt.pix.sizeimage == w1 * h1 * 2 && f.fmt.pix.bytesperline == w1 * 2);
    struct v4l2_format g = { .type = V4L2_BUF_TYPE_VIDEO_CAPTURE };
    CHECK(xioctl(fd, VIDIOC_G_FMT, &g) == 0 && g.fmt.pix.pixelformat == V4L2_PIX_FMT_YUYV && g.fmt.pix.width == w1);
    struct v4l2_streamparm sp = { .type = V4L2_BUF_TYPE_VIDEO_CAPTURE };
    sp.parm.capture.timeperframe.numerator = 1;
    sp.parm.capture.timeperframe.denominator = 15;
    CHECK(xioctl(fd, VIDIOC_S_PARM, &sp) == 0);
    printf("V4L2-PARM %u/%u\n", sp.parm.capture.timeperframe.numerator, sp.parm.capture.timeperframe.denominator);
    sp.parm.capture.timeperframe.numerator = 0;
    CHECK(xioctl(fd, VIDIOC_G_PARM, &sp) == 0 && sp.parm.capture.timeperframe.denominator == 10000000);
    struct v4l2_buffer none = { .type = V4L2_BUF_TYPE_VIDEO_CAPTURE, .memory = V4L2_MEMORY_MMAP };
    CHECK(xioctl(fd, VIDIOC_DQBUF, &none) < 0);
    struct v4l2_requestbuffers up = { .count = 2, .type = V4L2_BUF_TYPE_VIDEO_CAPTURE, .memory = V4L2_MEMORY_USERPTR };
    CHECK(xioctl(fd, VIDIOC_REQBUFS, &up) < 0 && errno == EINVAL);
    struct v4l2_queryctrl qc = { .id = V4L2_CTRL_FLAG_NEXT_CTRL };
    CHECK(xioctl(fd, VIDIOC_QUERYCTRL, &qc) < 0 && errno == EINVAL);
    int good1 = 0, err1 = 0, good2 = 0, err2 = 0, good3 = 0, err3 = 0;
    printf("READY v4l2\n");
    int n1 = capture(fd, "yuyv", 0, w1 * h1 * 2, 30, &good1, &err1);
    CHECK(n1 >= 20);
    /* a second format and size on the same open file */
    memset(&f, 0, sizeof f);
    f.type = V4L2_BUF_TYPE_VIDEO_CAPTURE;
    unsigned w2 = sizes[0][1][0], h2 = sizes[0][1][1];
    f.fmt.pix.width = w2;
    f.fmt.pix.height = h2;
    f.fmt.pix.pixelformat = V4L2_PIX_FMT_YUYV;
    CHECK(nsizes[0] >= 2);
    CHECK(xioctl(fd, VIDIOC_S_FMT, &f) == 0 && f.fmt.pix.width == w2 && f.fmt.pix.sizeimage == w2 * h2 * 2);
    int n2 = capture(fd, "yuyv2", 0, w2 * h2 * 2, 15, &good2, &err2);
    CHECK(n2 >= 10);
    memset(&f, 0, sizeof f);
    f.type = V4L2_BUF_TYPE_VIDEO_CAPTURE;
    f.fmt.pix.width = sizes[1][0][0];
    f.fmt.pix.height = sizes[1][0][1];
    f.fmt.pix.pixelformat = V4L2_PIX_FMT_MJPEG;
    CHECK(xioctl(fd, VIDIOC_S_FMT, &f) == 0 && f.fmt.pix.pixelformat == V4L2_PIX_FMT_MJPEG);
    int n3 = capture(fd, "mjpg", 1, f.fmt.pix.sizeimage, 15, &good3, &err3);
    CHECK(n3 >= 10);
    close(fd);
    /* a non-blocking open sees EAGAIN while nothing is queued or streaming... */
    fd = open("/dev/video0", O_RDWR | O_NONBLOCK);
    CHECK(fd >= 0);
    struct v4l2_requestbuffers rb = { .count = 2, .type = V4L2_BUF_TYPE_VIDEO_CAPTURE, .memory = V4L2_MEMORY_MMAP };
    CHECK(xioctl(fd, VIDIOC_REQBUFS, &rb) == 0);
    for (unsigned i = 0; i < rb.count; i++) {
        struct v4l2_buffer b = { .type = V4L2_BUF_TYPE_VIDEO_CAPTURE, .memory = V4L2_MEMORY_MMAP, .index = i };
        CHECK(xioctl(fd, VIDIOC_QBUF, &b) == 0);
    }
    int type = V4L2_BUF_TYPE_VIDEO_CAPTURE;
    CHECK(xioctl(fd, VIDIOC_STREAMON, &type) == 0);
    struct v4l2_buffer b = { .type = V4L2_BUF_TYPE_VIDEO_CAPTURE, .memory = V4L2_MEMORY_MMAP };
    CHECK(xioctl(fd, VIDIOC_DQBUF, &b) < 0 && errno == EAGAIN);
    close(fd); /* closing while streaming must stop the camera cleanly */
    printf("V4L2-SUMMARY good=%d,%d,%d err=%d,%d,%d\n", good1, good2, good3, err1, err2, err3);
}

/* ---- Bluetooth HCI socket ---------------------------------------------------------------- */
/* The BlueZ headers are not installed here: the few structures are spelled out (BlueZ ABI). */

#ifndef AF_BLUETOOTH
#define AF_BLUETOOTH 31
#endif
#define BTPROTO_HCI 1
#define HCIDEVUP _IOW('H', 201, int)
#define HCIDEVDOWN _IOW('H', 202, int)
#define HCIGETDEVLIST _IOR('H', 210, int)
#define HCIGETDEVINFO _IOR('H', 211, int)
#define SOL_HCI 0
#define HCI_FILTER 2

struct sockaddr_hci_ { sa_family_t family; unsigned short dev; unsigned short channel; };
struct hci_dev_req_ { uint16_t dev_id; uint32_t dev_opt; };
struct hci_dev_list_req_ { uint16_t dev_num; struct hci_dev_req_ dev_req[8]; };
struct hci_filter_ { uint32_t type_mask; uint32_t event_mask[2]; uint16_t opcode; };
struct hci_dev_info_ {
    uint16_t dev_id; char name[8]; uint8_t bdaddr[6]; uint32_t flags; uint8_t type; uint8_t features[8];
    uint32_t pkt_type; uint32_t link_policy; uint32_t link_mode;
    uint16_t acl_mtu, acl_pkts, sco_mtu, sco_pkts; uint32_t stat[10];
};

/* Read one packet from the socket within `ms`; returns its length (0: nothing arrived). */
static ssize_t hci_read(int fd, unsigned char *buf, size_t max, int ms)
{
    struct pollfd p = { fd, POLLIN, 0 };
    if (poll(&p, 1, ms) <= 0)
        return 0;
    return read(fd, buf, max);
}

/* Wait for the next event with this event code; other events are ignored. */
static ssize_t hci_wait_event(int fd, unsigned char code, unsigned char *buf, size_t max)
{
    for (int i = 0; i < 20; i++) {
        ssize_t n = hci_read(fd, buf, max, 5000);
        if (n <= 0)
            return 0;
        if (buf[0] == 4 && n >= 3 && buf[1] == code)
            return n;
    }
    return 0;
}

static void bt_test(void)
{
    int fd = socket(AF_BLUETOOTH, SOCK_RAW | SOCK_CLOEXEC, BTPROTO_HCI);
    CHECK(fd >= 0);
    if (fd < 0)
        return;
    CHECK(socket(AF_BLUETOOTH, SOCK_STREAM, BTPROTO_HCI) < 0);
    struct hci_dev_list_req_ dl;
    int tries = 0;
    do {
        memset(&dl, 0, sizeof dl);
        dl.dev_num = 8;
        CHECK(ioctl(fd, HCIGETDEVLIST, &dl) == 0);
        if (dl.dev_num == 0)
            msleep(200);
    } while (dl.dev_num == 0 && ++tries < 200);
    CHECK(dl.dev_num == 1 && dl.dev_req[0].dev_id == 0);
    printf("BT-DEVLIST num=%d id=%d opt=%#x\n", dl.dev_num, dl.dev_req[0].dev_id, dl.dev_req[0].dev_opt);
    struct hci_dev_info_ di;
    memset(&di, 0, sizeof di);
    di.dev_id = 0;
    CHECK(ioctl(fd, HCIGETDEVINFO, &di) == 0);
    CHECK(!strcmp(di.name, "hci0") && (di.flags & 1) == 0);
    di.dev_id = 7;
    CHECK(ioctl(fd, HCIGETDEVINFO, &di) < 0 && errno == ENODEV);
    struct sockaddr_hci_ sa = { AF_BLUETOOTH, 5, 0 };
    CHECK(bind(fd, (struct sockaddr *)&sa, sizeof sa) < 0 && errno == ENODEV);
    sa.dev = 0;
    sa.channel = 3; /* HCI_CHANNEL_CONTROL: management is not implemented */
    CHECK(bind(fd, (struct sockaddr *)&sa, sizeof sa) < 0);
    sa.channel = 0;
    CHECK(bind(fd, (struct sockaddr *)&sa, sizeof sa) == 0);
    unsigned char cmd_read_name[] = { 1, 0x14, 0x0c, 0 };
    CHECK(write(fd, cmd_read_name, sizeof cmd_read_name) < 0 && errno == ENETDOWN);
    /* bring-up runs Reset, Read Local Version, Read BD_ADDR, Read Buffer Size, Read Local Features */
    CHECK(ioctl(fd, HCIDEVUP, 0) == 0);
    CHECK(ioctl(fd, HCIDEVUP, 0) < 0 && errno == EALREADY);
    memset(&di, 0, sizeof di);
    CHECK(ioctl(fd, HCIGETDEVINFO, &di) == 0);
    printf("BT-INFO flags=%#x bdaddr=%02x:%02x:%02x:%02x:%02x:%02x acl=%u/%u sco=%u/%u feat0=%02x type=%u\n", di.flags,
           di.bdaddr[5], di.bdaddr[4], di.bdaddr[3], di.bdaddr[2], di.bdaddr[1], di.bdaddr[0], di.acl_mtu, di.acl_pkts, di.sco_mtu, di.sco_pkts, di.features[0], di.type);
    CHECK((di.flags & 5) == 5);
    /* nothing arrives until a filter is set */
    unsigned char buf[1500];
    CHECK(write(fd, cmd_read_name, sizeof cmd_read_name) == sizeof cmd_read_name);
    CHECK(hci_read(fd, buf, sizeof buf, 1500) == 0);
    struct hci_filter_ flt;
    memset(&flt, 0, sizeof flt);
    flt.type_mask = (1 << 4) | (1 << 2);
    flt.event_mask[0] = flt.event_mask[1] = 0xffffffff;
    CHECK(setsockopt(fd, SOL_HCI, HCI_FILTER, &flt, sizeof flt) == 0);
    struct hci_filter_ back;
    socklen_t bl = sizeof back;
    CHECK(getsockopt(fd, SOL_HCI, HCI_FILTER, &back, &bl) == 0 && bl == sizeof back && memcmp(&back, &flt, sizeof back) == 0);
    /* Read Local Name: a 254-byte event, sent over a 16-byte interrupt endpoint in 16 pieces */
    CHECK(write(fd, cmd_read_name, sizeof cmd_read_name) == sizeof cmd_read_name);
    ssize_t n = hci_wait_event(fd, 0x0e, buf, sizeof buf);
    CHECK(n == 1 + 2 + 252 && buf[3] == 1 && buf[4] == 0x14 && buf[5] == 0x0c && buf[6] == 0);
    printf("BT-NAME len=%zd name=%.9s\n", n, n > 7 ? (char *)buf + 7 : "");
    CHECK(n > 7 && !strncmp((char *)buf + 7, "Pomelo-BT", 9));
    /* garbage and wrong packet types are refused */
    unsigned char junk[] = { 1, 0x14, 0x0c, 9 };
    CHECK(write(fd, junk, sizeof junk) < 0 && errno == EINVAL);
    unsigned char evt[] = { 4, 1, 0 };
    CHECK(write(fd, evt, sizeof evt) < 0 && errno == EINVAL);
    /* inquiry (GIAC, 5 x 1.28 s): command status, one result, completion */
    unsigned char inq[] = { 1, 0x01, 0x04, 5, 0x33, 0x8b, 0x9e, 5, 0 };
    CHECK(write(fd, inq, sizeof inq) == sizeof inq);
    n = hci_wait_event(fd, 0x0f, buf, sizeof buf);
    CHECK(n == 1 + 2 + 4 && buf[3] == 0);
    n = hci_wait_event(fd, 0x02, buf, sizeof buf);
    CHECK(n >= 1 + 2 + 1 + 6 && buf[3] == 1);
    printf("BT-INQ %02x:%02x:%02x:%02x:%02x:%02x\n", buf[9], buf[8], buf[7], buf[6], buf[5], buf[4]);
    n = hci_wait_event(fd, 0x01, buf, sizeof buf);
    CHECK(n == 1 + 2 + 1 && buf[3] == 0);
    /* connection */
    unsigned char conn[] = { 1, 0x05, 0x04, 13, 0x01, 0xee, 0xdd, 0xcc, 0xbb, 0xaa, 0x18, 0xcc, 1, 0, 0, 0, 1 };
    CHECK(write(fd, conn, sizeof conn) == sizeof conn);
    n = hci_wait_event(fd, 0x03, buf, sizeof buf);
    CHECK(n == 1 + 2 + 11 && buf[3] == 0 && (buf[4] | buf[5] << 8) == 0x42);
    /* ACL data to that handle: the controller loops it back reversed (and with a completed-packets event) */
    unsigned char acl[1 + 4 + 300];
    acl[0] = 2;
    acl[1] = 0x42;
    acl[2] = 0x20;
    acl[3] = 300 & 0xff;
    acl[4] = 300 >> 8;
    for (int i = 0; i < 300; i++)
        acl[5 + i] = (unsigned char)(i * 5 + 1);
    CHECK(write(fd, acl, sizeof acl) == sizeof acl);
    unsigned char ain[1500];
    int got_acl = 0;
    for (int i = 0; i < 10 && !got_acl; i++) {
        n = hci_read(fd, ain, sizeof ain, 5000);
        if (n > 0 && ain[0] == 2)
            got_acl = 1;
    }
    CHECK(got_acl && n == (ssize_t)sizeof acl);
    int rev_ok = got_acl && n == (ssize_t)sizeof acl;
    for (int i = 0; rev_ok && i < 300; i++)
        rev_ok = ain[5 + i] == acl[5 + 299 - i];
    CHECK(rev_ok);
    printf("BT-ACL n=%zd reversed=%d\n", n, rev_ok);
    /* a filter that excludes ACL keeps it out */
    flt.type_mask = 1 << 4;
    flt.event_mask[0] = 1 << 0x0e;
    flt.event_mask[1] = 0;
    CHECK(setsockopt(fd, SOL_HCI, HCI_FILTER, &flt, sizeof flt) == 0);
    while (hci_read(fd, buf, sizeof buf, 300) > 0) /* packets queued under the old filter */
        ;
    CHECK(write(fd, acl, sizeof acl) == sizeof acl);
    CHECK(hci_read(fd, buf, sizeof buf, 1500) == 0);
    /* down: sockets keep working but commands are refused */
    CHECK(ioctl(fd, HCIDEVDOWN, 0) == 0);
    CHECK(ioctl(fd, HCIDEVDOWN, 0) < 0 && errno == ENETDOWN);
    CHECK(write(fd, cmd_read_name, sizeof cmd_read_name) < 0 && errno == ENETDOWN);
    memset(&di, 0, sizeof di);
    CHECK(ioctl(fd, HCIGETDEVINFO, &di) == 0 && (di.flags & 1) == 0);
    /* and up again */
    CHECK(ioctl(fd, HCIDEVUP, 0) == 0);
    close(fd);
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
    char *spec = strstr(cmdline, "usb2test=");
    char mode[32] = "";
    if (!spec || sscanf(spec + 9, "%31[^ \n]", mode) != 1) {
        printf("t_usb2: no usb2test= on the command line (skipped)\n");
        return 0;
    }
    if (!strcmp(mode, "acm"))
        acm_test();
    else if (!strcmp(mode, "bt"))
        bt_test();
    else if (!strcmp(mode, "v4l2"))
        v4l2_test();
    else {
        printf("t_usb2: unknown mode %s\n", mode);
        return 1;
    }
    printf(failures ? "t_usb2: %d check(s) failed\n" : "t_usb2: ok\n", failures);
    return failures != 0;
}
