// SPDX-License-Identifier: GPL-2.0
/*
 * The "network behind the access point" for the simulated-radio test: a raw-Ethernet responder on one
 * interface (AF_PACKET), because the kernel's TCP/IP stack serves a single interface and that is the
 * station.  It answers ARP, DHCP (192.168.50.10/24 via 192.168.50.1), ICMP echo, UDP echo (port 7)
 * and a small TCP server: port 5001 sinks what the client sends and answers "OK <bytes> <fnv>";
 * port 5002 sends 4 MiB of a known pattern.  A test tool, not a TCP implementation: in-order data
 * only, go-back-N after a timeout.
 *   usage: t_apd <ifname>
 */
#include <arpa/inet.h>
#include <errno.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static int fd, ifindex;
static uint8_t me[6];
static const uint8_t SRV_IP[4] = { 192, 168, 50, 1 }, CLI_IP[4] = { 192, 168, 50, 10 };
static unsigned long n_arp, n_dhcp, n_icmp, n_udp, n_tcp, n_tx;

static uint16_t csum(const void *p, size_t n, uint32_t sum)
{
	const uint8_t *b = p;
	while (n > 1) { sum += b[0] << 8 | b[1]; b += 2; n -= 2; }
	if (n) sum += b[0] << 8;
	while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
	return ~sum;
}

static void xmit(const uint8_t *f, size_t n)
{
	struct sockaddr_ll sll = { .sll_family = AF_PACKET, .sll_ifindex = ifindex };
	if (sendto(fd, f, n, 0, (void *)&sll, sizeof sll) < 0) {
		static int warned;
		if (warned++ < 5) printf("apd: send failed: %s\n", strerror(errno));
	}
	n_tx++;
}

/* Build an IPv4 packet in `out` (Ethernet + IP header), payload already at out+14+20; returns the frame length. */
static size_t ip_wrap(uint8_t *out, const uint8_t *dmac, const uint8_t *dip, uint8_t proto, size_t paylen)
{
	memcpy(out, dmac, 6); memcpy(out + 6, me, 6); out[12] = 8; out[13] = 0;
	uint8_t *ip = out + 14;
	ip[0] = 0x45; ip[1] = 0; ip[2] = (20 + paylen) >> 8; ip[3] = (20 + paylen) & 0xff;
	ip[4] = ip[5] = 0; ip[6] = 0x40; ip[7] = 0; ip[8] = 64; ip[9] = proto; ip[10] = ip[11] = 0;
	memcpy(ip + 12, SRV_IP, 4); memcpy(ip + 16, dip, 4);
	uint16_t c = csum(ip, 20, 0);
	ip[10] = c >> 8; ip[11] = c & 0xff;
	return 14 + 20 + paylen;
}

static void arp_reply(const uint8_t *req)
{
	uint8_t f[60] = { 0 };
	memcpy(f, req + 6, 6); memcpy(f + 6, me, 6); f[12] = 8; f[13] = 6;
	static const uint8_t hdr[] = { 0, 1, 8, 0, 6, 4, 0, 2 };
	memcpy(f + 14, hdr, 8);
	memcpy(f + 22, me, 6); memcpy(f + 28, SRV_IP, 4);
	memcpy(f + 32, req + 22, 6); memcpy(f + 38, req + 28, 4);
	xmit(f, 60);
}

static void dhcp(const uint8_t *fr, size_t n)
{
	const uint8_t *ip = fr + 14, *udp = ip + 20, *b = udp + 8;
	if (n < 14 + 20 + 8 + 240 || b[0] != 1) return;
	uint8_t type = 0;
	for (const uint8_t *o = b + 240; o < fr + n && *o != 255;) {
		if (*o == 0) { o++; continue; }
		if (o[0] == 53) type = o[2];
		o += 2 + o[1];
	}
	if (type != 1 && type != 3) return;
	n_dhcp++;
	printf("apd: DHCP %s from %02x:%02x:%02x:%02x:%02x:%02x\n", type == 1 ? "DISCOVER" : "REQUEST", fr[6], fr[7], fr[8], fr[9], fr[10], fr[11]);
	uint8_t out[600] = { 0 };
	uint8_t *u = out + 14 + 20, *r = u + 8;
	r[0] = 2; r[1] = 1; r[2] = 6; r[3] = 0;
	memcpy(r + 4, b + 4, 4);          /* xid */
	memcpy(r + 10, b + 10, 2);        /* flags */
	memcpy(r + 16, CLI_IP, 4);        /* yiaddr */
	memcpy(r + 20, SRV_IP, 4);        /* siaddr */
	memcpy(r + 28, b + 28, 16);       /* chaddr */
	r[236] = 99; r[237] = 130; r[238] = 83; r[239] = 99;
	uint8_t *o = r + 240;
	*o++ = 53; *o++ = 1; *o++ = type == 1 ? 2 : 5;
	*o++ = 54; *o++ = 4; memcpy(o, SRV_IP, 4); o += 4;
	*o++ = 51; *o++ = 4; *o++ = 0; *o++ = 0; *o++ = 0x0e; *o++ = 0x10;
	*o++ = 58; *o++ = 4; *o++ = 0; *o++ = 0; *o++ = 0x07; *o++ = 0x08;
	*o++ = 59; *o++ = 4; *o++ = 0; *o++ = 0; *o++ = 0x0c; *o++ = 0x4e;
	*o++ = 1; *o++ = 4; *o++ = 255; *o++ = 255; *o++ = 255; *o++ = 0;
	*o++ = 3; *o++ = 4; memcpy(o, SRV_IP, 4); o += 4;
	*o++ = 6; *o++ = 4; memcpy(o, SRV_IP, 4); o += 4;
	*o++ = 255;
	size_t blen = o - r;
	u[0] = 0; u[1] = 67; u[2] = 0; u[3] = 68;
	u[4] = (8 + blen) >> 8; u[5] = (8 + blen) & 0xff; u[6] = u[7] = 0;
	static const uint8_t bc[6] = { 255, 255, 255, 255, 255, 255 }, bip[4] = { 255, 255, 255, 255 };
	size_t len = ip_wrap(out, bc, bip, 17, 8 + blen);
	xmit(out, len);
}

/* ---- tiny TCP ---------------------------------------------------------------------------------- */
#define MSS 1400
struct conn {
	int used;
	uint8_t cmac[6], cip[4];
	uint16_t cport, sport;
	uint32_t iss, snd_una, snd_nxt, rcv_nxt;
	int state; /* 1 syn-rcvd, 2 established, 3 fin-wait (we sent FIN), 4 closed */
	uint64_t bytes, hash;
	size_t total_to_send, sent_base;
	uint16_t peer_win;
	double last_progress;
	int fin_sent;
	char reply[64];
	size_t reply_len;
};
static struct conn conns[8];
static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec / 1e9; }

static uint8_t pat(size_t i) { return (i * 131 + (i >> 8)) & 0xff; }

static void tcp_send(struct conn *c, uint32_t seq, uint8_t flags, const uint8_t *data, size_t len, int mss_opt)
{
	uint8_t out[14 + 20 + 24 + MSS + 8] = { 0 };
	uint8_t *t = out + 14 + 20;
	size_t hl = mss_opt ? 24 : 20;
	t[0] = c->sport >> 8; t[1] = c->sport & 0xff; t[2] = c->cport >> 8; t[3] = c->cport & 0xff;
	t[4] = seq >> 24; t[5] = seq >> 16; t[6] = seq >> 8; t[7] = seq;
	uint32_t ack = c->rcv_nxt;
	t[8] = ack >> 24; t[9] = ack >> 16; t[10] = ack >> 8; t[11] = ack;
	t[12] = (hl / 4) << 4; t[13] = flags;
	t[14] = 0xff; t[15] = 0xff; /* window 65535 */
	if (mss_opt) { t[20] = 2; t[21] = 4; t[22] = MSS >> 8; t[23] = MSS & 0xff; }
	if (len) memcpy(t + hl, data, len);
	size_t tl = hl + len;
	uint32_t ps = 0;
	ps += SRV_IP[0] << 8 | SRV_IP[1]; ps += SRV_IP[2] << 8 | SRV_IP[3];
	ps += c->cip[0] << 8 | c->cip[1]; ps += c->cip[2] << 8 | c->cip[3];
	ps += 6; ps += tl;
	uint16_t cs = csum(t, tl, ps);
	t[16] = cs >> 8; t[17] = cs & 0xff;
	size_t n = ip_wrap(out, c->cmac, c->cip, 6, tl);
	xmit(out, n);
}

static void download_pump(struct conn *c)
{
	/* send up to 8 segments beyond snd_una */
	while (c->state == 2 && (c->snd_nxt - c->iss - 1) < c->total_to_send && c->snd_nxt - c->snd_una < 8 * MSS) {
		size_t off = c->snd_nxt - c->iss - 1;
		size_t n = c->total_to_send - off;
		if (n > MSS) n = MSS;
		uint8_t buf[MSS];
		for (size_t i = 0; i < n; i++) buf[i] = pat(off + i);
		tcp_send(c, c->snd_nxt, 0x18 /* PSH|ACK */, buf, n, 0);
		c->snd_nxt += n;
	}
	if (c->state == 2 && (c->snd_nxt - c->iss - 1) >= c->total_to_send && c->snd_una == c->snd_nxt && !c->fin_sent) {
		tcp_send(c, c->snd_nxt, 0x11 /* FIN|ACK */, NULL, 0, 0);
		c->snd_nxt++;
		c->fin_sent = 1;
		c->state = 3;
	}
}

static void tcp_in(const uint8_t *fr, size_t n)
{
	const uint8_t *ip = fr + 14;
	size_t ihl = (ip[0] & 15) * 4, iplen = ip[2] << 8 | ip[3];
	if (14 + iplen > n || ihl < 20) return;
	const uint8_t *t = ip + ihl;
	size_t tl = iplen - ihl;
	if (tl < 20) return;
	uint16_t sport = t[0] << 8 | t[1], dport = t[2] << 8 | t[3];
	uint32_t seq = (uint32_t)t[4] << 24 | t[5] << 16 | t[6] << 8 | t[7], ack = (uint32_t)t[8] << 24 | t[9] << 16 | t[10] << 8 | t[11];
	uint8_t fl = t[13];
	size_t hl = (t[12] >> 4) * 4;
	if (hl > tl) return;
	size_t dl = tl - hl;
	const uint8_t *d = t + hl;
	if (dport != 5001 && dport != 5002) return;
	n_tcp++;
	struct conn *c = NULL;
	for (int i = 0; i < 8; i++)
		if (conns[i].used && conns[i].cport == sport && conns[i].sport == dport && !memcmp(conns[i].cip, ip + 12, 4)) c = &conns[i];
	if (fl & 0x02) { /* SYN */
		if (c && c->state != 4) { return; }
		if (!c) for (int i = 0; i < 8; i++) if (!conns[i].used || conns[i].state == 4) { c = &conns[i]; break; }
		if (!c) return;
		memset(c, 0, sizeof *c);
		c->used = 1; memcpy(c->cmac, fr + 6, 6); memcpy(c->cip, ip + 12, 4); c->cport = sport; c->sport = dport;
		c->iss = random(); c->snd_una = c->snd_nxt = c->iss;
		c->rcv_nxt = seq + 1; c->state = 1; c->hash = 0xcbf29ce484222325ULL;
		c->total_to_send = dport == 5002 ? 4u << 20 : 0;
		tcp_send(c, c->iss, 0x12, NULL, 0, 1);
		c->snd_nxt = c->iss + 1;
		c->last_progress = now();
		printf("apd: TCP SYN to port %u from port %u\n", dport, sport);
		return;
	}
	if (!c || c->state == 4) return;
	c->peer_win = t[14] << 8 | t[15];
	if (fl & 0x10) {
		if ((int32_t)(ack - c->snd_una) > 0 && (int32_t)(ack - c->snd_nxt) <= 0) { c->snd_una = ack; c->last_progress = now(); }
		if (c->state == 1 && ack == c->iss + 1) c->state = 2;
		if (c->state == 3 && c->snd_una == c->snd_nxt && c->sport == 5001) { c->state = 4; printf("apd: TCP port 5001 connection closed, %llu bytes, hash %016llx\n", (unsigned long long)c->bytes, (unsigned long long)c->hash); }
	}
	if (c->sport == 5001 && dl && seq == c->rcv_nxt) {
		for (size_t i = 0; i < dl; i++) { c->hash ^= d[i]; c->hash *= 0x100000001b3ULL; }
		c->bytes += dl; c->rcv_nxt += dl;
		tcp_send(c, c->snd_nxt, 0x10, NULL, 0, 0);
	} else if (dl && seq != c->rcv_nxt) {
		tcp_send(c, c->snd_nxt, 0x10, NULL, 0, 0); /* duplicate ACK: we only take in-order data */
	}
	if ((fl & 0x01) && seq + dl == c->rcv_nxt) { /* FIN in order */
		c->rcv_nxt++;
		if (c->sport == 5001) {
			c->reply_len = snprintf(c->reply, sizeof c->reply, "OK %llu %016llx\n", (unsigned long long)c->bytes, (unsigned long long)c->hash);
			tcp_send(c, c->snd_nxt, 0x19, (uint8_t *)c->reply, c->reply_len, 0);
			c->snd_nxt += c->reply_len + 1;
			c->state = 3;
		} else {
			tcp_send(c, c->snd_nxt, 0x10, NULL, 0, 0);
			c->state = 4;
			printf("apd: TCP port 5002 connection closed by the client\n");
		}
	}
	if (c->sport == 5002 && c->state >= 2) download_pump(c);
}

static void handle(const uint8_t *fr, size_t n)
{
	if (n < 14) return;
	uint16_t et = fr[12] << 8 | fr[13];
	if (et == 0x0806 && n >= 42 && fr[20] == 0 && fr[21] == 1 && !memcmp(fr + 38, SRV_IP, 4)) { n_arp++; arp_reply(fr); return; }
	if (et != 0x0800 || n < 34) return;
	const uint8_t *ip = fr + 14;
	size_t ihl = (ip[0] & 15) * 4;
	if (ihl < 20 || (ip[0] >> 4) != 4) return;
	uint8_t proto = ip[9];
	const uint8_t *l4 = ip + ihl;
	int to_me = !memcmp(ip + 16, SRV_IP, 4), bcast = !memcmp(ip + 16, "\xff\xff\xff\xff", 4);
	if (proto == 17 && n >= 14 + ihl + 8) {
		uint16_t dport = l4[2] << 8 | l4[3];
		if (dport == 67 && (bcast || to_me)) { dhcp(fr, n); return; }
		if (dport == 7 && to_me) { /* UDP echo */
			size_t ul = (l4[4] << 8 | l4[5]);
			uint8_t out[1600] = { 0 };
			if (ul < 8 || ul > 1500) return;
			memcpy(out + 14 + 20, l4, ul);
			uint8_t *u = out + 14 + 20;
			u[0] = l4[2]; u[1] = l4[3]; u[2] = l4[0]; u[3] = l4[1]; u[6] = u[7] = 0;
			size_t len = ip_wrap(out, fr + 6, ip + 12, 17, ul);
			xmit(out, len);
			n_udp++;
		}
	} else if (proto == 1 && to_me && l4[0] == 8) { /* ICMP echo */
		size_t il = (ip[2] << 8 | ip[3]) - ihl;
		uint8_t out[1600] = { 0 };
		if (il > 1500) return;
		memcpy(out + 14 + 20, l4, il);
		uint8_t *ic = out + 14 + 20;
		ic[0] = 0; ic[2] = ic[3] = 0;
		uint16_t c = csum(ic, il, 0);
		ic[2] = c >> 8; ic[3] = c & 0xff;
		size_t len = ip_wrap(out, fr + 6, ip + 12, 1, il);
		xmit(out, len);
		n_icmp++;
	} else if (proto == 6 && to_me) {
		tcp_in(fr, n);
	}
}

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	if (argc < 2) { fprintf(stderr, "usage: t_apd <ifname>\n"); return 2; }
	fd = socket(AF_PACKET, SOCK_RAW, htons(3 /* ETH_P_ALL */));
	if (fd < 0) { perror("apd: socket(AF_PACKET)"); return 1; }
	struct ifreq ifr;
	memset(&ifr, 0, sizeof ifr);
	strncpy(ifr.ifr_name, argv[1], IFNAMSIZ - 1);
	if (ioctl(fd, SIOCGIFINDEX, &ifr) < 0) { perror("apd: SIOCGIFINDEX"); return 1; }
	ifindex = ifr.ifr_ifindex;
	if (ioctl(fd, SIOCGIFHWADDR, &ifr) < 0) { perror("apd: SIOCGIFHWADDR"); return 1; }
	memcpy(me, ifr.ifr_hwaddr.sa_data, 6);
	struct sockaddr_ll sll = { .sll_family = AF_PACKET, .sll_protocol = htons(3), .sll_ifindex = ifindex };
	if (bind(fd, (void *)&sll, sizeof sll) < 0) { perror("apd: bind"); return 1; }
	printf("apd: serving 192.168.50.0/24 on %s (ifindex %d, %02x:%02x:%02x:%02x:%02x:%02x)\n", argv[1], ifindex, me[0], me[1], me[2], me[3], me[4], me[5]);
	srandom(time(NULL));
	static uint8_t buf[2048];
	if (argc > 2 && !strcmp(argv[2], "sniff")) { /* debugging aid: one line per frame */
		for (;;) {
			ssize_t n = recv(fd, buf, sizeof buf, 0);
			if (n < 14) continue;
			printf("sniff: len %zd ethertype %02x%02x dst %02x:%02x:%02x:%02x:%02x:%02x", n, buf[12], buf[13], buf[0], buf[1], buf[2], buf[3], buf[4], buf[5]);
			if (buf[12] == 8 && buf[13] == 0 && n > 34) printf(" ip proto %u len %u sport %u dport %u", buf[23], buf[16] << 8 | buf[17], buf[34] << 8 | buf[35], buf[36] << 8 | buf[37]);
			printf("\n");
		}
	}
	double last_stat = now();
	for (;;) {
		struct pollfd p = { .fd = fd, .events = POLLIN };
		poll(&p, 1, 50);
		for (int k = 0; k < 64 && (p.revents & POLLIN); k++) {
			ssize_t n = recv(fd, buf, sizeof buf, MSG_DONTWAIT);
			if (n < 0) break;
			handle(buf, n);
		}
		double t = now();
		for (int i = 0; i < 8; i++) {
			struct conn *c = &conns[i];
			if (!c->used || c->state == 4) continue;
			if (c->sport == 5002 && c->state >= 2 && t - c->last_progress > 0.3 && c->snd_una != c->snd_nxt) {
				c->snd_nxt = c->snd_una; /* go back N */
				if (c->fin_sent && c->snd_una - c->iss - 1 >= c->total_to_send) { c->fin_sent = 0; c->state = 2; }
				c->last_progress = t;
				download_pump(c);
			}
			if (c->sport == 5002 && c->state == 3 && c->snd_una == c->snd_nxt) { c->state = 4; printf("apd: TCP port 5002 transfer done\n"); }
		}
		if (t - last_stat > 5) {
			printf("apd: arp %lu dhcp %lu icmp %lu udp %lu tcp %lu tx %lu\n", n_arp, n_dhcp, n_icmp, n_udp, n_tcp, n_tx);
			last_stat = t;
		}
	}
}
