/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* NIC stress helper (tools/nic-stress.py): with flood.host=<port> on the kernel
 * command line, wait for the DHCP address, blast UDP datagrams at the host
 * as fast as the interface takes them (the transmit ring runs full again and
 * again; excess frames are dropped by the driver), then prove that both
 * directions still work by exchanging a datagram with the host. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

static void msleep(int ms)
{
    struct timespec ts = { ms / 1000, (ms % 1000) * 1000000L };
    nanosleep(&ts, NULL);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    char cmdline[2048] = "";
    int fd = open("/proc/cmdline", O_RDONLY);
    if (fd >= 0) {
        ssize_t n = read(fd, cmdline, sizeof cmdline - 1);
        cmdline[n > 0 ? n : 0] = 0;
        close(fd);
    }
    char *p = strstr(cmdline, "flood.host=");
    if (!p) {
        printf("t_flood: no flood.host\n");
        return 1;
    }
    int port = atoi(p + 11);
    int configured = 0;
    for (int i = 0; i < 1200 && !configured; i++) {
        FILE *f = fopen("/proc/net/route", "r");
        int lines = 0;
        char l[256];
        while (f && fgets(l, sizeof l, f))
            lines++;
        if (f)
            fclose(f);
        configured = lines > 1;
        if (!configured)
            msleep(50);
    }
    if (!configured) {
        printf("t_flood: FAILED no address\n");
        return 1;
    }
    int u = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in h = { .sin_family = AF_INET, .sin_port = htons((uint16_t)port) };
    inet_pton(AF_INET, "10.0.2.2", &h.sin_addr);
    fcntl(u, F_SETFL, fcntl(u, F_GETFL) | O_NONBLOCK);
    static char buf[200];
    int sent = 0, refused = 0;
    /* 10 s of wall-clock time: long enough for the host to start its hostile traffic meanwhile */
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (int i = 0;; i++) {
        if ((i & 255) == 0) {
            clock_gettime(CLOCK_MONOTONIC, &t1);
            if (t1.tv_sec - t0.tv_sec >= 10)
                break;
        }
        if ((i & 255) == 255)
            msleep(2); /* bursts of 256: far more than any transmit ring holds, but not more than the host's capture of it can drain */
        memset(buf, i & 0xff, sizeof buf);
        memcpy(buf, &i, sizeof i);
        if (sendto(u, buf, sizeof buf, 0, (void *)&h, sizeof h) == (ssize_t)sizeof buf)
            sent++;
        else
            refused++;
    }
    printf("t_flood: flood done, %d accepted by the stack, %d refused\n", sent, refused);
    /* both directions must still work: FIN is answered with the host's count */
    fcntl(u, F_SETFL, fcntl(u, F_GETFL) & ~O_NONBLOCK);
    struct timeval tv = { 0, 300000 };
    setsockopt(u, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    char reply[64] = "";
    for (int tries = 0; tries < 40; tries++) {
        sendto(u, "FIN", 3, 0, (void *)&h, sizeof h);
        ssize_t n = recv(u, reply, sizeof reply - 1, 0);
        if (n > 0) {
            reply[n] = 0;
            printf("t_flood: ok %s\n", reply);
            return 0;
        }
    }
    printf("t_flood: FAILED no reply after the flood\n");
    return 1;
}
