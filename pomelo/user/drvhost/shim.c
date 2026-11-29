// SPDX-License-Identifier: GPL-2.0
/* Pomelo driver-host shim runtime (see include/linux/shim.h). */
#include <linux/shim.h>
#include "shim.h"
#include "devhost_abi.h"
#include <sys/mman.h>
#include <sys/ioctl.h>
#include <poll.h>
#include <time.h>
#include <unistd.h>
#include <fcntl.h>

int shim_fd = -1;
int dh_ioctl(int fd, unsigned req, uint64_t a[8]) { return ioctl(fd, req, a); }
static int dh(unsigned req, uint64_t a[8]) { return ioctl(shim_fd, req, a) < 0 ? -errno : 0; }

/* ---- logging and time ------------------------------------------------ */
/* printf with the kernel's %pM (MAC address) extension; piecewise so each argument is consumed by type. */
static void kvformat(char *out, size_t n, const char *fmt, va_list ap)
{
	size_t o = 0;
	while (*fmt && o + 1 < n) {
		if (*fmt != '%') { out[o++] = *fmt++; continue; }
		if (fmt[1] == '%') { out[o++] = '%'; fmt += 2; continue; }
		if (fmt[1] == 'p' && fmt[2] == 'M') {
			const u8 *m = va_arg(ap, const u8 *);
			o += snprintf(out + o, n - o, "%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3], m[4], m[5]);
			fmt += 3; continue;
		}
		char spec[32]; size_t k = 0; int longs = 0, size_t_ = 0;
		spec[k++] = *fmt++;
		while (*fmt && k < sizeof spec - 2 && strchr("-+ #0123456789.lhzt*", *fmt)) {
			if (*fmt == 'l') longs++;
			if (*fmt == 'z' || *fmt == 't') size_t_ = 1;
			spec[k++] = *fmt++;
		}
		char c = *fmt ? *fmt++ : 0;
		spec[k++] = c; spec[k] = 0;
		char tmp[256];
		if (c == 's') snprintf(tmp, sizeof tmp, spec, va_arg(ap, const char *));
		else if (c == 'p') snprintf(tmp, sizeof tmp, spec, va_arg(ap, void *));
		else if (c == 'f' || c == 'g' || c == 'e') snprintf(tmp, sizeof tmp, spec, va_arg(ap, double));
		else if (longs >= 2) snprintf(tmp, sizeof tmp, spec, va_arg(ap, long long));
		else if (longs == 1 || size_t_) snprintf(tmp, sizeof tmp, spec, va_arg(ap, long));
		else snprintf(tmp, sizeof tmp, spec, va_arg(ap, int));
		o += snprintf(out + o, n - o, "%s", tmp);
	}
	out[o < n ? o : n - 1] = 0;
}

int shim_log(int level, const char *prefix, const char *fmt, ...)
{
	va_list ap; char buf[512];
	va_start(ap, fmt); kvformat(buf, sizeof buf, fmt, ap); va_end(ap);
	if (buf[0] == '<' && buf[2] == '>') memmove(buf, buf + 3, strlen(buf + 3) + 1);
	if (level <= 7) printf("%s%s%s", prefix, *prefix ? ": " : "", buf);
	return 0;
}
u64 shim_now_ns(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (u64)t.tv_sec * 1000000000ull + t.tv_nsec; }
unsigned long shim_jiffies(void) { return (unsigned long)(shim_now_ns() / (1000000000ull / HZ)); }
void shim_udelay(unsigned long us)
{
	u64 end = shim_now_ns() + us * 1000ull;
	while (shim_now_ns() < end) cpu_relax();
}
void shim_msleep(unsigned int ms) { struct timespec t = { ms / 1000, (ms % 1000) * 1000000L }; nanosleep(&t, NULL); }

/* ---- timers, work ---------------------------------------------------- */
static LIST_HEAD(g_timers);
static LIST_HEAD(g_work);
void timer_setup(struct timer_list *t, void (*fn)(struct timer_list *), unsigned int flags)
{ t->function = fn; t->pending = 0; t->expires = 0; INIT_LIST_HEAD(&t->entry); }
int mod_timer(struct timer_list *t, unsigned long expires)
{
	int was = t->pending;
	t->expires = expires;
	if (!was) { list_add_tail(&t->entry, &g_timers); t->pending = 1; }
	return was;
}
int del_timer(struct timer_list *t)
{
	int was = t->pending;
	if (was) { list_del_init(&t->entry); t->pending = 0; }
	return was;
}
int del_timer_sync(struct timer_list *t) { return del_timer(t); }
static void dwork_fn(struct timer_list *t) { schedule_work(&container_of(t, struct delayed_work, timer)->work); }
void shim_delayed_work_init(struct delayed_work *w, void (*f)(struct work_struct *))
{ INIT_WORK(&w->work, f); timer_setup(&w->timer, dwork_fn, 0); }
int schedule_work(struct work_struct *w)
{
	if (w->pending) return 0;
	w->pending = 1; list_add_tail(&w->entry, &g_work);
	return 1;
}
int schedule_delayed_work(struct delayed_work *w, unsigned long delay)
{
	if (!delay) return schedule_work(&w->work);
	if (w->work.pending || w->timer.pending) return 0;
	mod_timer(&w->timer, jiffies + delay);
	return 1;
}
int cancel_work_sync(struct work_struct *w)
{
	int was = w->pending;
	if (was) { list_del_init(&w->entry); w->pending = 0; }
	return was;
}
int cancel_delayed_work_sync(struct delayed_work *w) { int a = del_timer(&w->timer); return cancel_work_sync(&w->work) | a; }

/* ---- DMA arena -------------------------------------------------------- */
#define CHUNK (2u << 20)
#define MAXCHUNK 24
#define NCLASS 6 /* 64 .. 2048 */
struct chunk { u8 *va; u64 iova; size_t len; unsigned pages; u8 *cls; u16 *npg; unsigned long handle; };
static struct chunk chunks[MAXCHUNK]; static int nchunks;
static void *freelist[NCLASS];
static unsigned long arena_bytes;

static int chunk_new(size_t len)
{
	if (nchunks >= MAXCHUNK) return -1;
	uint64_t a[8] = { len };
	if (dh(DH_DMA_ALLOC, a)) return -1;
	void *va = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_SHARED, shim_fd, a[3]);
	if (va == MAP_FAILED) { uint64_t f[8] = { a[1] }; dh(DH_DMA_FREE, f); return -1; }
	struct chunk *c = &chunks[nchunks];
	c->va = va; c->iova = a[2]; c->len = len; c->handle = a[1]; c->pages = len / PAGE_SIZE;
	c->cls = calloc(c->pages, 1); c->npg = calloc(c->pages, 2);
	arena_bytes += len;
	return nchunks++;
}
static void *pages_alloc(unsigned n)
{
	for (int pass = 0; pass < 2; pass++) {
		for (int i = 0; i < nchunks; i++) {
			struct chunk *c = &chunks[i];
			unsigned run = 0;
			for (unsigned p = 0; p < c->pages; p++) {
				run = c->cls[p] ? 0 : run + 1;
				if (run == n) {
					unsigned s = p + 1 - n;
					c->cls[s] = 0x80; c->npg[s] = n;
					for (unsigned k = 1; k < n; k++) c->cls[s + k] = 0x81;
					memset(c->va + (size_t)s * PAGE_SIZE, 0, (size_t)n * PAGE_SIZE);
					return c->va + (size_t)s * PAGE_SIZE;
				}
			}
		}
		if (pass == 0 && chunk_new(n * PAGE_SIZE > CHUNK ? n * PAGE_SIZE : CHUNK) < 0) return NULL;
	}
	return NULL;
}
static struct chunk *chunk_of(const void *p)
{
	for (int i = 0; i < nchunks; i++)
		if ((const u8 *)p >= chunks[i].va && (const u8 *)p < chunks[i].va + chunks[i].len) return &chunks[i];
	return NULL;
}
static void *arena_alloc(size_t n)
{
	if (n <= 2048) {
		int c = 0; size_t sz = 64;
		while (sz < n) { sz <<= 1; c++; }
		if (!freelist[c]) {
			u8 *pg = pages_alloc(1);
			if (!pg) return NULL;
			struct chunk *ch = chunk_of(pg);
			ch->cls[(pg - ch->va) / PAGE_SIZE] = 1 + c;
			for (size_t o = 0; o + sz <= PAGE_SIZE; o += sz) { *(void **)(pg + o) = freelist[c]; freelist[c] = pg + o; }
		}
		void *r = freelist[c]; freelist[c] = *(void **)r;
		memset(r, 0, sz);
		return r;
	}
	return pages_alloc((n + PAGE_SIZE - 1) / PAGE_SIZE);
}
static void arena_free(void *p)
{
	struct chunk *c = chunk_of(p);
	if (!c) return;
	unsigned pg = ((u8 *)p - c->va) / PAGE_SIZE;
	u8 cl = c->cls[pg];
	if (cl >= 1 && cl < 0x80) { int k = cl - 1; *(void **)p = freelist[k]; freelist[k] = p; return; }
	if (cl == 0x80 && ((u8 *)p - c->va) % PAGE_SIZE == 0) {
		unsigned n = c->npg[pg];
		for (unsigned k = 0; k < n; k++) c->cls[pg + k] = 0;
	}
}
static dma_addr_t arena_iova(const void *p)
{
	struct chunk *c = chunk_of(p);
	return c ? c->iova + ((const u8 *)p - c->va) : 0;
}
void shim_dma_stats(unsigned long *n, unsigned long *b) { *n = nchunks; *b = arena_bytes; }

void *kmalloc(size_t n, gfp_t f) { return malloc(n ? n : 1); }
void *kzalloc(size_t n, gfp_t f) { return calloc(1, n ? n : 1); }
void *kcalloc(size_t n, size_t s, gfp_t f) { return calloc(n ? n : 1, s ? s : 1); }
void kfree(const void *p) { free((void *)p); }
struct page *alloc_page(gfp_t f)
{
	struct page *p = malloc(sizeof *p);
	p->addr = pages_alloc(1); p->refs = 1;
	if (!p->addr) { free(p); return NULL; }
	return p;
}
void put_page(struct page *p) { if (--p->refs == 0) { arena_free(p->addr); free(p); } }
void *netdev_alloc_frag(unsigned int sz) { return arena_alloc(sz); }
void skb_free_frag(void *p) { arena_free(p); }

int dma_set_mask_and_coherent(struct device *d, u64 m) { return m >= DMA_BIT_MASK(32) ? 0 : -EIO; }
void *dma_alloc_coherent(struct device *d, size_t n, dma_addr_t *h, gfp_t f)
{
	void *p = arena_alloc(n < PAGE_SIZE ? PAGE_SIZE : n);
	if (p) *h = arena_iova(p);
	return p;
}
void dma_free_coherent(struct device *d, size_t n, void *p, dma_addr_t h) { arena_free(p); }
/* Memory outside the arena is invisible to the device: bounce it. */
static struct bounce { void *orig; void *buf; size_t n; int dir; dma_addr_t iova; } bounces[64];
dma_addr_t dma_map_single(struct device *d, void *p, size_t n, enum dma_data_direction dir)
{
	dma_addr_t a = arena_iova(p);
	if (a) return a;
	for (int i = 0; i < 64; i++) if (!bounces[i].buf) {
		void *b = arena_alloc(n);
		if (!b) return 0;
		if (dir != DMA_FROM_DEVICE) memcpy(b, p, n);
		bounces[i] = (struct bounce){ p, b, n, dir, arena_iova(b) };
		return bounces[i].iova;
	}
	return 0;
}
void dma_unmap_single(struct device *d, dma_addr_t a, size_t n, enum dma_data_direction dir)
{
	for (int i = 0; i < 64; i++) if (bounces[i].buf && bounces[i].iova == a) {
		if (bounces[i].dir != DMA_TO_DEVICE) memcpy(bounces[i].orig, bounces[i].buf, bounces[i].n);
		arena_free(bounces[i].buf); bounces[i].buf = NULL;
		return;
	}
}
dma_addr_t dma_map_page(struct device *d, struct page *pg, size_t off, size_t n, enum dma_data_direction dir)
{ return arena_iova((u8 *)pg->addr + off); }
void dma_unmap_page(struct device *d, dma_addr_t a, size_t n, enum dma_data_direction dir) { }
void dma_sync_single_for_cpu(struct device *d, dma_addr_t a, size_t n, enum dma_data_direction dir) { __sync_synchronize(); }
void dma_sync_single_for_device(struct device *d, dma_addr_t a, size_t n, enum dma_data_direction dir) { __sync_synchronize(); }
int dma_mapping_error(struct device *d, dma_addr_t a) { return a == 0; }
dma_addr_t skb_frag_dma_map(struct device *dev, const skb_frag_t *f, size_t off, size_t n, enum dma_data_direction dir)
{ return arena_iova((u8 *)f->page->addr + f->page_offset + off); }

/* ---- pci -------------------------------------------------------------- */
static struct pci_dev g_pdev; static struct pci_driver *g_drv; static char g_pcinames[16];
static u8 *bar_va[6]; static unsigned bar_kind[6]; static uint64_t bar_size[6], bar_port[6];
struct pci_dev *shim_pdev(void) { return &g_pdev; }
const char *shim_pci_name(struct pci_dev *p) { return g_pcinames; }
int shim_bind(int fd, unsigned bdf)
{
	uint64_t a[8] = { bdf };
	shim_fd = fd;
	if (dh(DH_BIND, a)) return -errno;
	g_pdev.vendor = a[1] & 0xffff; g_pdev.device = a[1] >> 16; g_pdev.class = a[2]; g_pdev.revision = a[3];
	g_pdev.devfn = bdf & 0xff; g_pdev.busobj.number = bdf >> 8; g_pdev.bus_ = &g_pdev.busobj;
	snprintf(g_pcinames, sizeof g_pcinames, "%02x:%02x.%u", bdf >> 8, (bdf >> 3) & 31, bdf & 7);
	g_pdev.dev.name = g_pcinames; g_pdev.irq = 11;
	for (int i = 0; i < 6; i++) {
		uint64_t b[8] = { i };
		if (dh(DH_BAR_INFO, b)) continue;
		bar_kind[i] = b[1]; bar_size[i] = b[2]; bar_port[i] = b[4];
		if (b[1] == 1) { g_pdev.resource[i].start = 0x10000000ul * (i + 1); g_pdev.resource[i].end = g_pdev.resource[i].start + b[2] - 1; g_pdev.resource[i].flags = IORESOURCE_MEM; }
		if (b[1] == 2) { g_pdev.resource[i].start = b[4]; g_pdev.resource[i].end = b[4] + b[2] - 1; g_pdev.resource[i].flags = IORESOURCE_IO; }
	}
	uint64_t c[8] = { 0x2c, 2 };
	if (!dh(DH_CFG_READ, c)) g_pdev.subsystem_vendor = c[2];
	c[0] = 0x2e; c[1] = 2;
	if (!dh(DH_CFG_READ, c)) g_pdev.subsystem_device = c[2];
	return 0;
}
static int cfg_rd(int off, int sz, u32 *v) { uint64_t a[8] = { off, sz }; int r = dh(DH_CFG_READ, a); *v = a[2]; return r; }
static int cfg_wr(int off, int sz, u32 v) { uint64_t a[8] = { off, sz, v }; return dh(DH_CFG_WRITE, a); }
int pci_read_config_word(struct pci_dev *p, int off, u16 *v) { u32 x; int r = cfg_rd(off, 2, &x); *v = x; return r; }
int pci_read_config_dword(struct pci_dev *p, int off, u32 *v) { return cfg_rd(off, 4, v); }
int pci_read_config_byte(struct pci_dev *p, int off, u8 *v) { u32 x; int r = cfg_rd(off, 1, &x); *v = x; return r; }
int pci_write_config_word(struct pci_dev *p, int off, u16 v) { return cfg_wr(off, 2, v); }
int pci_write_config_dword(struct pci_dev *p, int off, u32 v) { return cfg_wr(off, 4, v); }
int pci_write_config_byte(struct pci_dev *p, int off, u8 v) { return cfg_wr(off, 1, v); }
static int cmd_set(u16 bits, u16 clear)
{
	u32 c; if (cfg_rd(4, 2, &c)) return -EIO;
	return cfg_wr(4, 2, (c | bits) & ~clear);
}
int pci_enable_device_mem(struct pci_dev *p) { return cmd_set(PCI_COMMAND_MEMORY, 1 << 10); }
int pci_enable_device(struct pci_dev *p) { return cmd_set(PCI_COMMAND_MEMORY | PCI_COMMAND_IO, 1 << 10); }
void pci_disable_device(struct pci_dev *p) { cmd_set(0, PCI_COMMAND_MASTER); }
void pci_set_master(struct pci_dev *p) { cmd_set(PCI_COMMAND_MASTER, 0); }
int pci_select_bars(struct pci_dev *p, unsigned long flags)
{
	int m = 0;
	for (int i = 0; i < 6; i++) if (p->resource[i].flags & flags) m |= 1 << i;
	return m;
}
int pci_request_selected_regions(struct pci_dev *p, int b, const char *n) { return 0; }
void pci_release_selected_regions(struct pci_dev *p, int b) { }
void __iomem *pci_ioremap_bar(struct pci_dev *p, int bar)
{
	if (bar_kind[bar] != 1) return NULL;
	if (!bar_va[bar]) {
		void *v = mmap(NULL, (bar_size[bar] + 4095) & ~4095ull, PROT_READ | PROT_WRITE, MAP_SHARED, shim_fd, (uint64_t)(bar + 1) << 40);
		if (v == MAP_FAILED) return NULL;
		bar_va[bar] = v;
	}
	return bar_va[bar];
}
void __iomem *ioremap(phys_addr_t a, size_t n)
{
	for (int i = 0; i < 6; i++) if (bar_kind[i] == 1 && a >= g_pdev.resource[i].start && a - g_pdev.resource[i].start < bar_size[i]) return pci_ioremap_bar(&g_pdev, i) + (a - g_pdev.resource[i].start);
	return NULL;
}
void iounmap(void __iomem *a) { }
static int io_bar(unsigned long port)
{
	for (int i = 0; i < 6; i++) if (bar_kind[i] == 2 && port >= bar_port[i] && port < bar_port[i] + bar_size[i]) return i;
	return -1;
}
void shim_outl(u32 v, unsigned long port)
{
	int b = io_bar(port); if (b < 0) return;
	uint64_t a[8] = { b, port - bar_port[b], 4, 1, v }; dh(DH_IO, a);
}
u32 shim_inl(unsigned long port)
{
	int b = io_bar(port); if (b < 0) return ~0u;
	uint64_t a[8] = { b, port - bar_port[b], 4, 0, 0 };
	return dh(DH_IO, a) ? ~0u : (u32)a[4];
}
int (*shim_module_init_fn)(void);
int pci_register_driver(struct pci_driver *d)
{
	const struct pci_device_id *id;
	for (id = d->id_table; id->vendor || id->device; id++)
		if (id->vendor == g_pdev.vendor && id->device == g_pdev.device &&
		    (id->subvendor == (u32)PCI_ANY_ID || id->subvendor == g_pdev.subsystem_vendor) &&
		    (id->subdevice == (u32)PCI_ANY_ID || id->subdevice == g_pdev.subsystem_device)) {
			g_drv = d;
			return d->probe(&g_pdev, id);
		}
	return -ENODEV;
}
void pci_unregister_driver(struct pci_driver *d) { if (g_drv == d) { d->remove(&g_pdev); g_drv = NULL; } }

/* MSI: the kernel programs the capability (the host may not); the interrupt then shows up as POLLIN like INTx. */
int pci_enable_msi(struct pci_dev *p)
{
	uint64_t a[8] = { 0 };
	if (dh(DH_MSI_ENABLE, a)) return -ENODEV;
	p->irq = a[0];
	return 0;
}
void pci_disable_msi(struct pci_dev *p) { }

/* ---- irq -------------------------------------------------------------- */
static irq_handler_t g_irq_h; static void *g_irq_dev; static int g_irq_disabled;
int request_irq(unsigned int irq, irq_handler_t h, unsigned long flags, const char *name, void *dev)
{ g_irq_h = h; g_irq_dev = dev; return 0; }
void free_irq(unsigned int irq, void *dev) { g_irq_h = NULL; }
void enable_irq(unsigned int irq) { g_irq_disabled = 0; }
void disable_irq(unsigned int irq) { g_irq_disabled = 1; }
void synchronize_irq(unsigned int irq) { }

/* ---- netdev, skb, napi -------------------------------------------------- */
struct net_device *shim_netdev;
void (*shim_rx_hook)(struct sk_buff *);
static LIST_HEAD(g_napi);
struct net_device *alloc_etherdev_mqs(int sz, unsigned int t, unsigned int r)
{
	struct net_device *d = calloc(1, ALIGN(sizeof *d, 32) + sz);
	if (!d) return NULL;
	d->dev_addr = d->_addr; d->addr_len = 6; d->mtu = 1500; d->real_num_tx_queues = 1;
	INIT_LIST_HEAD(&d->mc_list); INIT_LIST_HEAD(&d->uc_list);
	set_bit(__LINK_STATE_NOCARRIER, &d->state);
	return d;
}
void free_netdev(struct net_device *d) { free(d); }
int register_netdev(struct net_device *d) { snprintf(d->name, sizeof d->name, "eth0"); shim_netdev = d; return 0; }
void unregister_netdev(struct net_device *d) { shim_netdev = NULL; }
void netif_carrier_on(struct net_device *d) { clear_bit(__LINK_STATE_NOCARRIER, &d->state); }
void netif_carrier_off(struct net_device *d) { set_bit(__LINK_STATE_NOCARRIER, &d->state); }
void netif_napi_add(struct net_device *d, struct napi_struct *n, int (*poll)(struct napi_struct *, int))
{ memset(n, 0, sizeof *n); n->dev = d; n->poll = poll; n->weight = 64; n->state = 1; /* disabled until napi_enable */ INIT_LIST_HEAD(&n->poll_list); }
int napi_schedule_prep(struct napi_struct *n) { return !(n->state & 1) && !n->scheduled; }
void __napi_schedule(struct napi_struct *n) { if (!n->scheduled) { n->scheduled = 1; list_add_tail(&n->poll_list, &g_napi); } }
bool napi_complete_done(struct napi_struct *n, int w) { if (n->scheduled) { list_del_init(&n->poll_list); n->scheduled = 0; } return true; }
void napi_enable(struct napi_struct *n) { n->state &= ~1ul; }
void napi_disable(struct napi_struct *n) { n->state |= 1; if (n->scheduled) { list_del_init(&n->poll_list); n->scheduled = 0; } }
struct sk_buff *napi_get_frags(struct napi_struct *n) { return NULL; }

static struct sk_buff *skb_new(u8 *head, unsigned int room)
{
	struct sk_buff *s = calloc(1, sizeof *s);
	s->head = s->data = s->tail = head; s->end = head + room;
	memset(skb_shinfo(s), 0, sizeof(struct skb_shared_info));
	return s;
}
struct sk_buff *shim_alloc_skb(unsigned int size)
{
	unsigned int room = SKB_DATA_ALIGN(size);
	u8 *b = arena_alloc(room + SKB_DATA_ALIGN(sizeof(struct skb_shared_info)));
	return b ? skb_new(b, room) : NULL;
}
struct sk_buff *napi_alloc_skb(struct napi_struct *n, unsigned int len) { return shim_alloc_skb(len); }
struct sk_buff *napi_build_skb(void *data, unsigned int frag_size) { return data ? skb_new(data, SKB_WITH_OVERHEAD(frag_size)) : NULL; }
void dev_kfree_skb(struct sk_buff *s)
{
	if (!s) return;
	for (int i = 0; i < skb_shinfo(s)->nr_frags; i++) put_page(skb_shinfo(s)->frags[i].page);
	arena_free(s->head);
	free(s);
}
__be16 eth_type_trans(struct sk_buff *s, struct net_device *d)
{
	s->dev = d; s->mac_header = s->data - s->head;
	s->protocol = *(__be16 *)(s->data + 12);
	skb_pull(s, ETH_HLEN); s->network_header = s->data - s->head;
	return s->protocol;
}
int netif_receive_skb(struct sk_buff *s)
{
	if (shim_rx_hook) shim_rx_hook(s);
	dev_kfree_skb(s);
	return 0;
}

/* ---- run loop ---------------------------------------------------------- */
long shim_next_timer_ms(void)
{
	struct list_head *p; long best = -1; unsigned long now = jiffies;
	list_for_each(p, &g_timers) {
		struct timer_list *t = list_entry(p, struct timer_list, entry);
		long d = (long)(t->expires - now); if (d < 0) d = 0;
		d = d * 1000 / HZ;
		if (best < 0 || d < best) best = d;
	}
	return best;
}
unsigned long st_irq, st_napi, st_wake, st_poll;
int shim_run_once(int wait_ms)
{
	int did = 0;
	struct list_head *p, *n;
	unsigned long now = jiffies;
	list_for_each_safe(p, n, &g_timers) {
		struct timer_list *t = list_entry(p, struct timer_list, entry);
		if (time_after_eq(now, t->expires)) { del_timer(t); t->function(t); did = 1; }
	}
	while (!list_empty(&g_work)) {
		struct work_struct *w = list_first_entry(&g_work, struct work_struct, entry);
		list_del_init(&w->entry); w->pending = 0; w->func(w); did = 1;
	}
	list_for_each_safe(p, n, &g_napi) {
		struct napi_struct *nap = list_entry(p, struct napi_struct, poll_list);
		nap->poll(nap, nap->weight); did = 1; st_napi++;
	}
	struct pollfd pf = { shim_fd, POLLIN, 0 };
	int r = poll(&pf, 1, did ? 0 : wait_ms); st_poll++;
	if (r > 0 && (pf.revents & POLLIN) && g_irq_h && !g_irq_disabled) { g_irq_h(g_pdev.irq, g_irq_dev); did = 1; st_irq++; }
	return did || (r > 0 && (pf.revents & POLLIN));
}
int system_state;
