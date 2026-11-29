// SPDX-License-Identifier: GPL-2.0
/* Native test double of hl_np.c: instead of /dev/netproxy it plays the Pomelo kernel itself, so the
 * Wi-Fi host can be developed and smoke-tested on an ordinary Linux machine (no QEMU).  It sends
 * a few nl80211 requests the way `iw` would and prints a summary of what comes back. */
#define _GNU_SOURCE
#include "hl.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <linux/netlink.h>
#include <linux/genetlink.h>

static unsigned fam_id, groups[16];
static char fam_name[32];
static int ng;
static struct { int ifindex; char name[16]; uint8_t mac[6]; } nics[8];
static int nnics;
static unsigned long rxframes;
static int step, waiting;
static unsigned cur_req, req_counter = 100;
static int done_msgs, total_msgs;
static int up_done;

int hl_np_open(void) { return 0; }
int hl_np_fd(void) { return -1; }

int hl_np_genl_register(const char *name, unsigned version, unsigned hdrsize, unsigned maxattr, const char *const *g, unsigned n, unsigned *ids)
{
	static unsigned next_group = 2, next_fam = 0x11;
	fprintf(stderr, "[mock] genl family %s v%u hdrsize %u maxattr %u, %u groups\n", name, version, hdrsize, maxattr, n);
	for (unsigned i = 0; i < n; i++) { ids[i] = next_group++; if (i < 16) groups[i] = ids[i]; }
	if (!strcmp(name, "nl80211")) { fam_id = next_fam; ng = n; strcpy(fam_name, name); }
	return next_fam++;
}
void hl_np_genl_unregister(void) {}

static void summarise(const unsigned char *b, size_t len, const char *what)
{
	size_t off = 0;
	while (off + 16 <= len) {
		const struct nlmsghdr *h = (const void *)(b + off);
		if (h->nlmsg_len < 16 || off + h->nlmsg_len > len) { fprintf(stderr, "[mock] %s: truncated message at %zu\n", what, off); return; }
		if (h->nlmsg_type == NLMSG_ERROR) fprintf(stderr, "[mock] %s: NLMSG_ERROR %d\n", what, *(int *)(b + off + 16));
		else if (h->nlmsg_type == NLMSG_DONE) { fprintf(stderr, "[mock] %s: DONE\n", what); }
		else {
			unsigned cmd = h->nlmsg_len >= 20 ? b[off + 16] : 0;
			if (total_msgs < 3 || h->nlmsg_len > 2000) fprintf(stderr, "[mock] %s: family msg cmd %u len %u\n", what, cmd, h->nlmsg_len);
			total_msgs++;
		}
		off += NLMSG_ALIGN(h->nlmsg_len);
	}
}

void hl_np_reply(unsigned req_id, unsigned final, const void *buf, size_t len)
{
	summarise(buf, len, "reply");
	if (req_id != cur_req) return;
	if (final) { fprintf(stderr, "[mock] request %u finished: %d message(s)\n", req_id, total_msgs); waiting = 0; step++; }
	else done_msgs++; /* parked: the "kernel" asks for the next chunk when its reader has drained */
}
void hl_np_mcast(unsigned group, unsigned except, const void *buf, size_t len)
{
	const struct nlmsghdr *h = buf;
	fprintf(stderr, "[mock] multicast group %u: nlmsg type %u len %u cmd %u\n", group, h->nlmsg_type, h->nlmsg_len, len >= 17 ? ((unsigned char *)buf)[16] : 0);
}
void hl_np_unicast(unsigned portid, const void *buf, size_t len) { fprintf(stderr, "[mock] unicast to %u (%zu bytes)\n", portid, len); }

int hl_np_netdev_register(char *name, const uint8_t mac[6], int wireless)
{
	int i = nnics++;
	snprintf(nics[i].name, sizeof nics[i].name, "wlan%d", i);
	memcpy(nics[i].mac, mac, 6);
	nics[i].ifindex = 2 + i;
	strcpy(name, nics[i].name);
	fprintf(stderr, "[mock] netdev %s ifindex %d %02x:%02x:%02x:%02x:%02x:%02x\n", name, nics[i].ifindex, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
	return nics[i].ifindex;
}
void hl_np_netdev_unregister(int ifindex) { fprintf(stderr, "[mock] netdev %d removed\n", ifindex); }
void hl_np_set_carrier(int ifindex, int on) { fprintf(stderr, "[mock] carrier %d %s\n", ifindex, on ? "on" : "off"); }
int hl_np_rx(int ifindex, const void *frame, size_t len) { rxframes++; return 0; }
unsigned long hl_np_stat(int w) { return rxframes; }

static void send_req(unsigned cmd, int dump, int ifindex)
{
	unsigned char m[256];
	memset(m, 0, sizeof m);
	struct nlmsghdr *h = (void *)m;
	h->nlmsg_type = fam_id;
	h->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | (dump ? NLM_F_DUMP : 0);
	h->nlmsg_seq = ++req_counter;
	m[16] = cmd; m[17] = 1;
	size_t len = 20;
	if (ifindex) {
		struct nlattr *a = (void *)(m + len);
		a->nla_len = 8; a->nla_type = 3 /* NL80211_ATTR_IFINDEX */;
		*(uint32_t *)(m + len + 4) = ifindex;
		len += 8;
	}
	h->nlmsg_len = len;
	cur_req = req_counter;
	total_msgs = 0;
	waiting = 1;
	fprintf(stderr, "[mock] -> nl80211 cmd %u%s%s ifindex %d\n", cmd, dump ? " (dump)" : "", "", ifindex);
	ksvc_genl_request(cur_req, fam_id, 1000, 0, 0, 1, m, len);
}

void hl_np_poll_io(int timeout_ms)
{
	struct timespec t = { 0, (timeout_ms > 20 ? 20 : timeout_ms) * 1000000L };
	nanosleep(&t, NULL);
	if (!fam_id || nnics < 2) return;
	if (waiting) {
		if (done_msgs) { done_msgs = 0; ksvc_genl_continue(cur_req); }
		return;
	}
	switch (step) {
	case 0: send_req(1, 1, 0); break;      /* NL80211_CMD_GET_WIPHY dump */
	case 1: send_req(5, 1, 0); break;      /* NL80211_CMD_GET_INTERFACE dump */
	case 2: send_req(31, 0, 0); break;     /* NL80211_CMD_GET_REG */
	case 3:
		fprintf(stderr, "[mock] bringing wlan0 and wlan1 up\n");
		ksvc_netdev_event(nics[0].ifindex, 1, 0, 0);
		ksvc_netdev_event(nics[1].ifindex, 1, 0, 0);
		step++;
		break;
	case 4: send_req(33, 0, nics[0].ifindex); break; /* NL80211_CMD_TRIGGER_SCAN */
	case 5: {
		static int waits;
		if (++waits > 300) step++;
		break;
	}
	default: fprintf(stderr, "[mock] script finished\n"); hl_stop = 1;
	}
}
