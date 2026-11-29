/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* NIC stress: after DHCP, flood the host with UDP datagrams (the NIC's transmit
 * ring runs full again and again), then check the network still works by
 * exchanging one datagram with an echo server (net.host=<port> as in t_net),
 * and print the interface counters.  tools/nic-stress.py runs it. */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static void msleep(int ms) { struct timespec t = { ms / 1000, (ms % 1000) * 1000000L }; nanosleep(&t, 0); }

int main(void)
{
    char cmdline[2048] = "";
    int fd = open("/proc/cmdline", O_RDONLY);
    if (fd >= 0) {
        ssize_t n = read(fd, cmdline, sizeof cmdline - 1);
        cmdline[n > 0 ? n : 0] = 0;
        close(fd);
    }
    char *p = strstr(cmdline, "net.host=");
    int port = p ? atoi(p + 9) : 0;
    int ok = 0;
    for (int i = 0; i < 200 && !ok; i++) {
        FILE *f = fopen("/proc/net/route", "r");
        int lines = 0;
        char l[256];
        while (f && fgets(l, sizeof l, f))
            lines++;
        if (f)
            fclose(f);
        ok = lines > 1;
        if (!ok)
            msleep(50);
    }
    if (!ok || !port) {
        printf("t_nicflood: FAILED no network\n");
        return 1;
    }
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in h = { .sin_family = AF_INET, .sin_port = htons((uint16_t)port), .sin_addr.s_addr = inet_addr("10.0.2.2") };
    static char pkt[1472];
    memset(pkt, 0x5a, sizeof pkt);
    int sent = 0, failed = 0;
    for (int i = 0; i < 60000; i++) {
        if (sendto(s, pkt, i % 3 ? sizeof pkt : 18, MSG_DONTWAIT, (void *)&h, sizeof h) < 0)
            failed++;
        else
            sent++;
        if (i % 20000 == 0) {
            struct timespec now;
            clock_gettime(CLOCK_MONOTONIC, &now);
            printf("t_nicflood: %d sent at %ld ms\n", i, now.tv_sec * 1000 + now.tv_nsec / 1000000);
        }
    }
    printf("t_nicflood: flood done: %d accepted, %d refused\n", sent, failed);
    /* The link must still work: ask the echo server (retries: frames may be lost). */
    struct timespec tv = { 0, 0 };
    (void)tv;
    int got = 0;
    for (int tries = 0; tries < 20 && !got; tries++) {
        char reply[32];
        sendto(s, "echo?", 5, 0, (void *)&h, sizeof h);
        for (int w = 0; w < 40 && !got; w++) {
            ssize_t n = recv(s, reply, sizeof reply, MSG_DONTWAIT);
            if (n == 5 && !memcmp(reply, "echo?", 5))
                got = 1;
            else
                msleep(25);
        }
    }
    printf("t_nicflood: %s\n", got ? "echo ok" : "FAILED no echo");
    FILE *f = fopen("/proc/net/dev", "r");
    char l[256];
    while (f && fgets(l, sizeof l, f))
        if (strstr(l, "eth"))
            printf("t_nicflood: %s", l);
    if (f)
        fclose(f);
    return got ? 0 : 1;
}
