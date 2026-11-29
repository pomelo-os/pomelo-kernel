#define _GNU_SOURCE
// SPDX-License-Identifier: GPL-2.0
/* Pomelo driver host: runs one unmodified Linux PCI network driver for one device. */
#include <linux/shim.h>
#include "shim.h"
#include "devhost_abi.h"
#include <sys/mman.h>
#include <fcntl.h>
#include <unistd.h>
#include <signal.h>
#include <ucontext.h>

#include "module_load.h"
/* Present when the driver is linked in statically; a prebuilt module brings its own through the loader. */
extern int init_module(void) __attribute__((weak));
extern void cleanup_module(void) __attribute__((weak));
extern const struct shim_param __start___param[] __attribute__((weak));
extern const struct shim_param __stop___param[] __attribute__((weak));

static volatile u8 *ring;
static u32 tx_cons, rx_prod;
static unsigned long rx_drop, tx_pkts, rx_pkts;
static volatile int stop;

static inline u32 r32(int off) { return *(volatile u32 *)(ring + off); }
static inline void w32(int off, u32 v) { *(volatile u32 *)(ring + off) = v; }

static void rx_to_kernel(struct sk_buff *s)
{
	/* eth_type_trans() pulled the Ethernet header: put it back in front of the payload. */
	u8 *frame = s->data - ETH_HLEN;
	u32 len = s->len + ETH_HLEN;
	u32 cons = r32(H_RX_CONS);
	if (len > 1514 || rx_prod - cons >= RING_SLOTS) { rx_drop++; return; }
	volatile u8 *slot = ring + RING_RX + (rx_prod % RING_SLOTS) * RING_SLOT;
	memcpy((void *)(slot + 4), frame, len);
	*(volatile u32 *)slot = len;
	__sync_synchronize();
	rx_prod++;
	w32(H_RX_PROD, rx_prod);
	rx_pkts++;
}

static struct sk_buff *pending;

static void pump_tx(struct net_device *d)
{
	for (int n = 0; n < 64; n++) {
		if (!pending) {
			if (r32(H_TX_PROD) == tx_cons) return;
			u32 avail = r32(H_TX_PROD) - tx_cons;
			if (avail > RING_SLOTS) { tx_cons = r32(H_TX_PROD); return; }
			volatile u8 *slot = ring + RING_TX + (tx_cons % RING_SLOTS) * RING_SLOT;
			u32 len = *(volatile u32 *)slot;
			tx_cons++;
			w32(H_TX_CONS, tx_cons);
			if (len < 14 || len > 1514) continue;
			struct sk_buff *s = shim_alloc_skb(len + 64);
			if (!s) continue;
			memcpy(skb_put(s, len), (void *)(slot + 4), len);
			s->dev = d;
			s->protocol = *(__be16 *)(s->data + 12);
			s->network_header = ETH_HLEN;
			pending = s;
		}
		if (d->tx_queue_stopped) return;
		struct sk_buff *s = pending;
		pending = NULL;
		int r = d->netdev_ops->ndo_start_xmit(s, d);
		if (r == NETDEV_TX_BUSY) { pending = s; return; }
		tx_pkts++;
	}
}

static void on_term(int sig) { stop = 1; }

/* A crashing driver reports where before it dies: the kernel only sees a signalled exit. */
static void on_fault(int sig, siginfo_t *si, void *ctx)
{
	ucontext_t *uc = ctx;
	fprintf(stderr, "drvhost: FATAL signal %d at rip %#llx, address %p\n", sig, (unsigned long long)uc->uc_mcontext.gregs[REG_RIP], si->si_addr);
	_exit(128 + sig);
}

int main(int argc, char **argv)
{
	const char *modpath = NULL, *bdfarg = NULL;
	int spin = 0;
	unsigned long limit = 0;
	for (int i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "-m") && i + 1 < argc) modpath = argv[++i];
		else if (!strcmp(argv[i], "-s")) spin = 1;
		else if (!strcmp(argv[i], "-t") && i + 1 < argc) limit = strtoul(argv[++i], NULL, 10) * 1000;
		else if (!bdfarg) bdfarg = argv[i];
	}
	if (!bdfarg) { fprintf(stderr, "usage: %s [-m module.ko] [-t seconds] <bus:dev.fn> [param=value ...]\n", argv[0]); return 2; }
	unsigned b, dv, fn;
	if (sscanf(bdfarg, "%x:%x.%u", &b, &dv, &fn) != 3) return 2;
	int fd = open("/dev/drvhost", O_RDWR);
	if (fd < 0) { perror("open /dev/drvhost"); return 1; }
	setvbuf(stdout, NULL, _IOLBF, 0);
	int r = shim_bind(fd, b << 8 | dv << 3 | fn);
	if (r) { fprintf(stderr, "drvhost: bind failed: %s\n", strerror(-r)); return 1; }
	int (*init)(void) = init_module;
	const struct shim_param *params = __start___param;
	unsigned nparams = __stop___param - __start___param;
	struct loaded_module mod;
	if (modpath) {
		/* A prebuilt module: load it, match its PCI id table against the bound function, then run it. */
		if (module_load(modpath, &mod)) return 1;
		printf("drvhost: module %s loaded: %lu KiB, %u relocations, %u imported symbols, %u PCI ids, %u parameters, license \"%s\"\n",
		       modpath, mod.size / 1024, mod.nreloc, mod.nimported, mod.nids, mod.nparams, mod.license ? mod.license : "?");
		if (!module_matches(&mod, shim_pdev())) { fprintf(stderr, "drvhost: no PCI id of the module matches %04x:%04x\n", shim_pdev()->vendor, shim_pdev()->device); return 1; }
		printf("drvhost: modalias match: pci:v%08Xd%08X\n", shim_pdev()->vendor, shim_pdev()->device);
		init = mod.init; params = mod.params; nparams = mod.nparams;
	}
	for (int i = 1; i < argc; i++) {
		char *eq = strchr(argv[i], '=');
		if (!eq || argv[i][0] == '-') continue;
		*eq = 0;
		int pr = module_set_param(params, nparams, argv[i], eq + 1);
		printf("drvhost: parameter %s=%s %s\n", argv[i], eq + 1, pr ? "REJECTED" : "set");
		*eq = '=';
	}
	if (!init) { fprintf(stderr, "drvhost: no driver linked in and no module given\n"); return 1; }
	signal(SIGTERM, on_term);
	struct sigaction sa = { .sa_sigaction = on_fault, .sa_flags = SA_SIGINFO };
	sigaction(SIGSEGV, &sa, NULL); sigaction(SIGILL, &sa, NULL); sigaction(SIGBUS, &sa, NULL); sigaction(SIGFPE, &sa, NULL);
	r = init();
	if (r || !shim_netdev) { fprintf(stderr, "drvhost: driver init failed (%d)\n", r); return 1; }
	struct net_device *d = shim_netdev;
	r = d->netdev_ops->ndo_open(d);
	if (r) { fprintf(stderr, "drvhost: ndo_open failed (%d)\n", r); return 1; }
	uint64_t mac = 0;
	memcpy(&mac, d->dev_addr, 6);
	uint64_t a[8] = { mac };
	if (dh_ioctl(fd, DH_NIC_REGISTER, a)) { perror("DH_NIC_REGISTER"); return 1; }
	ring = mmap(NULL, a[2], PROT_READ | PROT_WRITE, MAP_SHARED, fd, a[1]);
	if (ring == MAP_FAILED) { perror("mmap ring"); return 1; }
	shim_rx_hook = rx_to_kernel;
	printf("drvhost: %s up, MAC %02x:%02x:%02x:%02x:%02x:%02x, serving the kernel network stack\n", d->name,
	       d->dev_addr[0], d->dev_addr[1], d->dev_addr[2], d->dev_addr[3], d->dev_addr[4], d->dev_addr[5]);
	u64 t0 = shim_now_ns();
	int last_link = -1;
	while (!stop) {
		int link = netif_carrier_ok(d);
		if (link != last_link) { w32(H_LINK, link); last_link = link; printf("drvhost: link %s\n", link ? "up" : "down"); }
		pump_tx(d);
		long t = shim_next_timer_ms();
		int wait = spin ? 0 : (t < 0 || t > 20 ? 20 : (int)t);
		shim_run_once(wait);
		if (limit && (shim_now_ns() - t0) / 1000000 > limit) break;
	}
	/* Graceful stop: let frames the kernel already queued reach the wire before the interface goes down. */
	for (u64 t1 = shim_now_ns(); shim_now_ns() - t1 < 500000000ull; ) {
		pump_tx(d);
		shim_run_once(5);
		if (r32(H_TX_PROD) == tx_cons && !pending) { u64 t2 = shim_now_ns(); while (shim_now_ns() - t2 < 100000000ull) shim_run_once(5); break; }
	}
	d->netdev_ops->ndo_stop(d);
	uint64_t z[8] = { 0 };
	dh_ioctl(fd, DH_NIC_UNREGISTER, z);
	{ extern unsigned long st_irq, st_napi, st_poll; printf("drvhost: loop stats: irq handler calls %lu, napi polls %lu, poll() calls %lu\n", st_irq, st_napi, st_poll); }
	printf("drvhost: stopped (tx %lu, rx %lu, rx dropped %lu)\n", tx_pkts, rx_pkts, rx_drop);
	return 0;
}
