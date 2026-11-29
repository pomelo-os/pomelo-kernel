// SPDX-License-Identifier: GPL-2.0
/* Client side of the simulated-radio data test (the peer is t_apd, behind the access point):
 * UDP echo, TCP upload (port 5001) and TCP download (port 5002) with hashes and throughput. */
#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec / 1e9; }
static uint8_t pat(size_t i) { return (i * 131 + (i >> 8)) & 0xff; }
static uint64_t fnv(uint64_t h, const uint8_t *p, size_t n) { while (n--) { h ^= *p++; h *= 0x100000001b3ULL; } return h; }

static int conn(int port)
{
	int s = socket(AF_INET, SOCK_STREAM, 0);
	struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(port) };
	inet_pton(AF_INET, "192.168.50.1", &a.sin_addr);
	if (connect(s, (void *)&a, sizeof a) != 0) { printf("xfer: connect %d failed: %s\n", port, strerror(errno)); close(s); return -1; }
	return s;
}

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	size_t up = (argc > 1 ? atoi(argv[1]) : 4) << 20, down = 4u << 20;
	int fails = 0;

	/* UDP echo */
	int u = socket(AF_INET, SOCK_DGRAM, 0);
	struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(7) };
	inet_pton(AF_INET, "192.168.50.1", &a.sin_addr);
	int echoed = 0;
	for (int i = 0; i < 50; i++) {
		uint8_t m[512], r[512];
		for (int k = 0; k < 512; k++) m[k] = i + k;
		sendto(u, m, sizeof m, 0, (void *)&a, sizeof a);
		struct pollfd p = { .fd = u, .events = POLLIN };
		if (poll(&p, 1, 2000) == 1 && recv(u, r, sizeof r, 0) == sizeof r && !memcmp(m, r, sizeof m)) echoed++;
	}
	printf("xfer: UDP echo %d/50\n", echoed);
	if (echoed < 48) fails++;

	/* TCP upload */
	int s = conn(5001);
	if (s >= 0) {
		static uint8_t buf[16384];
		uint64_t h = 0xcbf29ce484222325ULL;
		size_t sent = 0;
		double t0 = now();
		while (sent < up) {
			size_t n = sizeof buf < up - sent ? sizeof buf : up - sent;
			for (size_t i = 0; i < n; i++) buf[i] = pat(sent + i);
			ssize_t w = write(s, buf, n);
			if (w <= 0) break;
			h = fnv(h, buf, w);
			sent += w;
			if (w < (ssize_t)n) sent -= 0; /* partial write: the pattern is regenerated from `sent` next round */
		}
		shutdown(s, SHUT_WR);
		char rep[64] = { 0 };
		ssize_t r = 0;
		struct pollfd p = { .fd = s, .events = POLLIN };
		if (poll(&p, 1, 30000) == 1) r = read(s, rep, sizeof rep - 1);
		double dt = now() - t0;
		char want[64];
		snprintf(want, sizeof want, "OK %llu %016llx\n", (unsigned long long)sent, (unsigned long long)h);
		printf("xfer: TCP upload %zu bytes in %.2f s = %.2f MiB/s, peer says: %s", sent, dt, sent / 1048576.0 / dt, r > 0 ? rep : "(nothing)\n");
		if (r <= 0 || strcmp(rep, want)) { printf("xfer: upload hash mismatch (expected %s)", want); fails++; }
		close(s);
	} else fails++;

	/* TCP download */
	s = conn(5002);
	if (s >= 0) {
		static uint8_t buf[16384];
		uint64_t h = 0xcbf29ce484222325ULL, hw = 0xcbf29ce484222325ULL;
		size_t got = 0;
		double t0 = now();
		for (;;) {
			struct pollfd p = { .fd = s, .events = POLLIN };
			if (poll(&p, 1, 20000) != 1) { printf("xfer: download stalled at %zu\n", got); break; }
			ssize_t n = read(s, buf, sizeof buf);
			if (n <= 0) break;
			h = fnv(h, buf, n);
			got += n;
		}
		for (size_t i = 0; i < down; i++) { uint8_t b = pat(i); hw ^= b; hw *= 0x100000001b3ULL; }
		double dt = now() - t0;
		printf("xfer: TCP download %zu bytes in %.2f s = %.2f MiB/s, hash %s\n", got, dt, got / 1048576.0 / dt, got == down && h == hw ? "ok" : "MISMATCH");
		if (got != down || h != hw) fails++;
		close(s);
	} else fails++;
	printf("xfer: %s\n", fails ? "FAILED" : "ok");
	return fails != 0;
}
