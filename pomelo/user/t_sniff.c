// SPDX-License-Identifier: GPL-2.0
/* A tiny frame logger on an AF_PACKET socket (diagnostics for the Wi-Fi tests): t_sniff <ifname> [seconds] */
#include <arpa/inet.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	int fd = socket(AF_PACKET, SOCK_RAW, htons(3));
	struct ifreq ifr = { 0 };
	strncpy(ifr.ifr_name, argc > 1 ? argv[1] : "wlan0", IFNAMSIZ - 1);
	if (fd < 0 || ioctl(fd, SIOCGIFINDEX, &ifr) < 0) { perror("sniff"); return 1; }
	struct sockaddr_ll sll = { .sll_family = AF_PACKET, .sll_protocol = htons(3), .sll_ifindex = ifr.ifr_ifindex };
	bind(fd, (void *)&sll, sizeof sll);
	int secs = argc > 2 ? atoi(argv[2]) : 60;
	time_t end = time(NULL) + secs;
	uint8_t b[2048];
	while (time(NULL) < end) {
		struct pollfd p = { .fd = fd, .events = POLLIN };
		if (poll(&p, 1, 500) != 1) continue;
		ssize_t n = recv(fd, b, sizeof b, 0);
		if (n < 14) continue;
		unsigned et = b[12] << 8 | b[13];
		printf("sniff: len %zd et %04x %02x:%02x:%02x:%02x:%02x:%02x > %02x:%02x:%02x:%02x:%02x:%02x", n, et, b[6], b[7], b[8], b[9], b[10], b[11], b[0], b[1], b[2], b[3], b[4], b[5]);
		if (et == 0x0800 && n >= 34) {
			printf(" ip proto %u %u.%u.%u.%u > %u.%u.%u.%u", b[23], b[26], b[27], b[28], b[29], b[30], b[31], b[32], b[33]);
			if (b[23] == 17) printf(" udp %u > %u", b[34] << 8 | b[35], b[36] << 8 | b[37]);
		}
		printf("\n");
		if (et == 0x0800 && n > 60 && b[23] == 17 && (b[36] << 8 | b[37]) == 68) {
			printf("sniff:   dhcp:");
			for (int i = 42; i < n && i < 42 + 64; i++) printf(" %02x", b[i]);
			printf(" ...\n");
		}
	}
	return 0;
}
