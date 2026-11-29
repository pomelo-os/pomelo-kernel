// SPDX-License-Identifier: GPL-2.0
/* /dev/netproxy client: generic netlink relay and network interface rings. */
#define _GNU_SOURCE
#include "hl.h"
#include "../drvhost/netproxy_abi.h"
#include "../drvhost/devhost_abi.h"
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>

static int fd = -1;
static unsigned long stat_req, stat_tx, stat_rx, stat_rx_drop, stat_rsp_err;

struct nic { int ifindex; volatile uint8_t *ring; uint32_t tx_cons, rx_prod; int used; };
#define MAXNIC 16
static struct nic nics[MAXNIC];

static inline uint32_t r32(struct nic *n, int off) { return *(volatile uint32_t *)(n->ring + off); }
static inline void w32(struct nic *n, int off, uint32_t v) { *(volatile uint32_t *)(n->ring + off) = v; }

int hl_np_fd(void) { return fd; }

int hl_np_open(void)
{
	fd = open("/dev/netproxy", O_RDWR | O_CLOEXEC | O_NONBLOCK);
	return fd < 0 ? -errno : 0;
}

unsigned long hl_np_stat(int which)
{
	switch (which) { case 0: return stat_req; case 1: return stat_tx; case 2: return stat_rx; case 3: return stat_rx_drop; default: return stat_rsp_err; }
}

int hl_np_genl_register(const char *name, unsigned version, unsigned hdrsize, unsigned maxattr, const char *const *groups, unsigned ngroups, unsigned *ids)
{
	struct np_family f;
	memset(&f, 0, sizeof f);
	strncpy(f.name, name, sizeof f.name - 1);
	f.version = version; f.hdrsize = hdrsize; f.maxattr = maxattr; f.ngroups = ngroups;
	for (unsigned i = 0; i < ngroups && i < NP_MAX_GROUPS; i++) strncpy(f.group[i], groups[i], 23);
	struct np_ioc io = { .a = { (uint64_t)(uintptr_t)&f } };
	if (ioctl(fd, NP_GENL_REGISTER, &io) != 0) return -errno;
	for (unsigned i = 0; i < ngroups && i < NP_MAX_GROUPS; i++) ids[i] = f.group_id[i];
	return f.id;
}

void hl_np_genl_unregister(void)
{
	struct np_ioc io = { { 0 } };
	ioctl(fd, NP_GENL_UNREGISTER, &io);
}

static void write_rsp(unsigned kind, unsigned req, unsigned group, unsigned flags, unsigned portid, const void *buf, size_t len)
{
	if (len > NP_MAX_PAYLOAD) { stat_rsp_err++; return; }
	struct { struct np_rsp h; } *p;
	static unsigned char *tmp;
	if (!tmp) tmp = malloc(sizeof(struct np_rsp) + NP_MAX_PAYLOAD);
	p = (void *)tmp;
	p->h.kind = kind; p->h.req_id = req; p->h.group = group; p->h.flags = flags; p->h.portid = portid; p->h.len = len;
	if (len) memcpy(tmp + sizeof(struct np_rsp), buf, len);
	ssize_t w = write(fd, tmp, sizeof(struct np_rsp) + len);
	if (w != (ssize_t)(sizeof(struct np_rsp) + len)) {
		stat_rsp_err++;
		if (hl_verbose()) fprintf(stderr, "wifihost: netproxy write failed (kind %u, %zu bytes): %s\n", kind, len, strerror(errno));
	}
}

void hl_np_reply(unsigned req_id, unsigned final, const void *buf, size_t len) { write_rsp(NP_RSP_REPLY, req_id, 0, final ? NP_RSP_F_FINAL : 0, 0, buf, len); }
void hl_np_mcast(unsigned group, unsigned except_portid, const void *buf, size_t len) { write_rsp(NP_RSP_MCAST, 0, group, 0, except_portid, buf, len); }
void hl_np_unicast(unsigned portid, const void *buf, size_t len) { write_rsp(NP_RSP_UNICAST, 0, 0, 0, portid, buf, len); }

int hl_np_netdev_register(char *name, const uint8_t mac[6], int wireless)
{
	int slot;
	for (slot = 0; slot < MAXNIC && nics[slot].used; slot++) ;
	if (slot == MAXNIC) return -ENOSPC;
	uint64_t m = 0;
	for (int i = 5; i >= 0; i--) m = m << 8 | mac[i];
	char nm[16];
	memset(nm, 0, sizeof nm);
	strncpy(nm, name, 15);
	struct np_ioc io = { .a = { m, (uint64_t)(uintptr_t)nm, wireless ? NP_NDF_WIRELESS : 0 } };
	if (ioctl(fd, NP_NETDEV_REGISTER, &io) != 0) return -errno;
	void *r = mmap(NULL, io.a[5], PROT_READ | PROT_WRITE, MAP_SHARED, fd, io.a[4]);
	if (r == MAP_FAILED) { int e = errno; struct np_ioc u = { .a = { io.a[3] } }; ioctl(fd, NP_NETDEV_UNREGISTER, &u); return -e; }
	memcpy(name, nm, 16);
	nics[slot] = (struct nic){ .ifindex = io.a[3], .ring = r, .used = 1 };
	return io.a[3];
}

static struct nic *nic_of(int ifindex)
{
	for (int i = 0; i < MAXNIC; i++) if (nics[i].used && nics[i].ifindex == ifindex) return &nics[i];
	return NULL;
}

void hl_np_netdev_unregister(int ifindex)
{
	struct nic *n = nic_of(ifindex);
	if (!n) return;
	struct np_ioc io = { .a = { (uint64_t)ifindex } };
	ioctl(fd, NP_NETDEV_UNREGISTER, &io);
	munmap((void *)n->ring, RING_BYTES);
	n->used = 0;
}

void hl_np_set_carrier(int ifindex, int on)
{
	struct nic *n = nic_of(ifindex);
	if (n) w32(n, H_LINK, on ? 1 : 0);
}

int hl_np_rx(int ifindex, const void *frame, size_t len)
{
	struct nic *n = nic_of(ifindex);
	if (!n || len < 14 || len > 1514) return -1;
	if (n->rx_prod - r32(n, H_RX_CONS) >= RING_SLOTS) { stat_rx_drop++; return -1; }
	volatile uint8_t *slot = n->ring + RING_RX + (n->rx_prod % RING_SLOTS) * RING_SLOT;
	memcpy((void *)(slot + 4), frame, len);
	*(volatile uint32_t *)slot = len;
	__sync_synchronize();
	n->rx_prod++;
	w32(n, H_RX_PROD, n->rx_prod);
	stat_rx++;
	if (hl_verbose() && stat_rx < 40) fprintf(stderr, "np: rx frame %lu len %zu\n", stat_rx, len);
	return 0;
}

/* Frames the kernel queued for us. */
static int pump_tx(void)
{
	int did = 0;
	for (int i = 0; i < MAXNIC; i++) {
		struct nic *n = &nics[i];
		if (!n->used) continue;
		for (int k = 0; k < 64; k++) {
			uint32_t prod = r32(n, H_TX_PROD);
			if (prod == n->tx_cons) break;
			if (prod - n->tx_cons > RING_SLOTS) { n->tx_cons = prod; break; }
			volatile uint8_t *slot = n->ring + RING_TX + (n->tx_cons % RING_SLOTS) * RING_SLOT;
			uint32_t len = *(volatile uint32_t *)slot;
			static uint8_t copy[1536];
			if (len >= 14 && len <= 1514) {
				memcpy(copy, (void *)(slot + 4), len);
				n->tx_cons++;
				w32(n, H_TX_CONS, n->tx_cons);
				stat_tx++;
				if (hl_verbose() && stat_tx < 40) fprintf(stderr, "np: tx frame %u len %u ethertype %02x%02x\n", (unsigned)stat_tx, len, copy[12], copy[13]);
				ksvc_net_tx(n->ifindex, copy, len);
			} else {
				n->tx_cons++;
				w32(n, H_TX_CONS, n->tx_cons);
			}
			did = 1;
		}
	}
	return did;
}

void hl_np_poll_io(int timeout_ms)
{
	static unsigned char *buf;
	if (!buf) buf = malloc(NP_REC_HDR + NP_MAX_PAYLOAD);
	if (pump_tx()) timeout_ms = 0;
	struct pollfd p = { .fd = fd, .events = POLLIN };
	struct pollfd pp[2] = { { .fd = fd, .events = POLLIN }, { .fd = hl_pci_fd(), .events = POLLIN } };
	if (pp[1].fd >= 0) {
		if (poll(pp, 2, timeout_ms) < 0) return;
		hl_pci_service();   /* MSI-X vectors of the bound function (the bridge counts them in the kernel) */
		p.revents = pp[0].revents;
	} else if (poll(&p, 1, timeout_ms) < 0) return;
	for (int k = 0; k < 64; k++) {
		pump_tx();
		if (!(p.revents & POLLIN)) break;
		ssize_t n = read(fd, buf, NP_REC_HDR + NP_MAX_PAYLOAD);
		if (n < (ssize_t)NP_REC_HDR) break;
		struct np_rec *r = (void *)buf;
		if (hl_verbose()) fprintf(stderr, "np: record kind %u req %u family %x len %u\n", r->kind, r->req_id, r->family, r->len);
		switch (r->kind) {
		case NP_REC_REQUEST:
			stat_req++;
			if (r->len + NP_REC_HDR <= (size_t)n)
				ksvc_genl_request(r->req_id, r->family, r->portid, r->uid, r->gid, r->pid, buf + NP_REC_HDR, r->len);
			break;
		case NP_REC_CONTINUE: ksvc_genl_continue(r->req_id); break;
		case NP_REC_ABORT: ksvc_genl_abort(r->req_id); break;
		case NP_REC_NETDEV: ksvc_netdev_event(r->req_id, r->family, r->portid, r->uid); break;
		}
		p.revents = 0;
		struct pollfd q = { .fd = fd, .events = POLLIN };
		if (poll(&q, 1, 0) <= 0) break;
		p.revents = q.revents;
	}
}
