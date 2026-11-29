/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 The Pomelo OS authors
 */
/* See pcibridge.h.  Plain libc; no Linux headers. */
#define _GNU_SOURCE
#include "pcibridge.h"
#include "devhost_abi.h"
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>

#define PAGE 4096u
#define CHUNK_PAGES 512u         /* 2 MiB */
#define DIRECT_MIN (1u << 20)    /* allocations this big get a buffer of their own */
#define OFF_SHIFT 40

struct pb_chunk {
	struct pb_chunk *next;
	struct pb_dma buf;
	int direct, high;
	uint64_t used[CHUNK_PAGES / 64];
	unsigned free_pages;
};

static int io(struct pb_dev *d, unsigned req, uint64_t a[8])
{
	if (ioctl(d->fd, req, a) < 0) return -errno;
	return 0;
}

int pb_refresh_info(struct pb_dev *d)
{
	uint64_t a[8] = { 0 };
	int r = io(d, DH_INFO, a);
	if (r) return r;
	d->info = (unsigned)a[0];
	d->msix_size = (unsigned)a[1];
	d->msix_table_bar = (unsigned)a[2];
	d->msix_table_off = a[3];
	d->msix_hole_off = a[6];
	d->msix_hole_len = a[7];
	return (d->info & DH_INFO_REMOVED) ? 1 : 0;
}

int pb_open(struct pb_dev *d, unsigned bdf)
{
	memset(d, 0, sizeof *d);
	d->bdf = bdf;
	d->fd = open("/dev/drvhost", O_RDWR | O_CLOEXEC);
	if (d->fd < 0) return -errno;
	uint64_t a[8] = { bdf };
	int r = io(d, DH_BIND, a);
	if (r) { close(d->fd); d->fd = -1; return r; }
	d->vendor = a[1] & 0xffff;
	d->device = a[1] >> 16;
	d->class_code = (uint32_t)a[2];
	d->revision = (uint8_t)a[3];
	for (int i = 0; i < PB_MAX_BARS; i++) {
		uint64_t b[8] = { (uint64_t)i };
		if (io(d, DH_BAR_INFO, b)) continue;
		d->bar[i].kind = (int)b[1];
		d->bar[i].size = b[2];
		d->bar[i].port = (uint32_t)b[4];
	}
	pb_refresh_info(d);
	return 0;
}

void pb_close(struct pb_dev *d)
{
	if (d->fd < 0) return;
	struct pb_chunk *c = d->chunks;
	while (c) { struct pb_chunk *n = c->next; munmap(c->buf.va, c->buf.len); free(c); c = n; }
	d->chunks = NULL;
	for (int i = 0; i < PB_MAX_BARS; i++)
		if (d->bar[i].va) { munmap((void *)d->bar[i].va, d->bar[i].mapped); d->bar[i].va = NULL; }
	close(d->fd);
	d->fd = -1;
}

volatile uint8_t *pb_map_bar(struct pb_dev *d, int i, uint64_t off, uint64_t len)
{
	if (i < 0 || i >= PB_MAX_BARS || d->bar[i].kind != 1) { errno = EINVAL; return NULL; }
	uint64_t size = (d->bar[i].size + PAGE - 1) & ~(uint64_t)(PAGE - 1);
	if (off % PAGE || off >= size) { errno = EINVAL; return NULL; }
	if (!len) len = size - off;
	len = (len + PAGE - 1) & ~(uint64_t)(PAGE - 1);
	if (len > size - off) { errno = EINVAL; return NULL; }
	/* One contiguous reservation; the kernel-owned MSI-X table pages stay inaccessible inside it. */
	uint8_t *base = mmap(NULL, len, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (base == MAP_FAILED) return NULL;
	uint64_t hs = 0, he = 0;
	if ((d->info & DH_INFO_MSIX) && d->msix_table_bar == (unsigned)i && d->msix_hole_len) { hs = d->msix_hole_off; he = hs + d->msix_hole_len; }
	uint64_t pieces[2][2]; int np = 0;
	if (he > off && hs < off + len) {
		if (hs > off) { pieces[np][0] = off; pieces[np][1] = hs - off; np++; }
		if (he < off + len) { pieces[np][0] = he; pieces[np][1] = off + len - he; np++; }
	} else { pieces[0][0] = off; pieces[0][1] = len; np = 1; }
	for (int k = 0; k < np; k++) {
		void *r = mmap(base + (pieces[k][0] - off), pieces[k][1], PROT_READ | PROT_WRITE, MAP_SHARED | MAP_FIXED, d->fd,
			       (off_t)(((uint64_t)(i + 1) << OFF_SHIFT) | pieces[k][0]));
		if (r == MAP_FAILED) { int e = errno; munmap(base, len); errno = e; return NULL; }
	}
	if (d->bar[i].va) munmap((void *)d->bar[i].va, d->bar[i].mapped);
	d->bar[i].va = base;
	d->bar[i].mapped = len;
	return base;
}

int pb_bar_rw(struct pb_dev *d, int i, uint64_t off, int size, int write, uint64_t *val)
{
	uint64_t a[8] = { (uint64_t)i, off, (uint64_t)size, (uint64_t)write, *val };
	int r = io(d, DH_BAR_RW, a);
	if (!r && !write) *val = a[4];
	return r;
}

int pb_cfg_read(struct pb_dev *d, unsigned off, int size, uint32_t *val)
{
	uint64_t a[8] = { off, (uint64_t)size };
	int r = io(d, DH_CFG_READ, a);
	if (r) { *val = ~0u; return r; }
	*val = (uint32_t)a[2];
	return 0;
}

int pb_cfg_write(struct pb_dev *d, unsigned off, int size, uint32_t val)
{
	uint64_t a[8] = { off, (uint64_t)size, val };
	return io(d, DH_CFG_WRITE, a);
}

int pb_find_cap(struct pb_dev *d, int id)
{
	uint32_t v;
	if (pb_cfg_read(d, 6, 2, &v) || !(v & 0x10)) return 0;
	if (pb_cfg_read(d, 0x34, 1, &v)) return 0;
	unsigned p = v & ~3u;
	for (int guard = 0; p >= 0x40 && guard < 48; guard++) {
		uint32_t h;
		if (pb_cfg_read(d, p, 2, &h)) return 0;
		if ((h & 0xff) == (unsigned)id) return (int)p;
		p = (h >> 8) & ~3u;
	}
	return 0;
}

int pb_find_ext_cap(struct pb_dev *d, int id)
{
	unsigned p = 0x100;
	for (int guard = 0; p >= 0x100 && p < 4096 && guard < 64; guard++) {
		uint32_t h;
		if (pb_cfg_read(d, p, 4, &h) || h == 0 || h == ~0u) return 0;
		if ((h & 0xffff) == (unsigned)id) return (int)p;
		p = (h >> 20) & ~3u;
	}
	return 0;
}

int pb_set_master(struct pb_dev *d, int on)
{
	uint32_t v;
	int r = pb_cfg_read(d, 4, 2, &v);
	if (r) return r;
	v = on ? (v | 4) : (v & ~4u);
	return pb_cfg_write(d, 4, 2, v);
}

int pb_dma_alloc(struct pb_dev *d, size_t len, int high, struct pb_dma *out)
{
	uint64_t a[8] = { len, high ? DMA_HIGH : 0 };
	int r = io(d, DH_DMA_ALLOC, a);
	if (r) return r;
	size_t map = (len + PAGE - 1) & ~(size_t)(PAGE - 1);
	void *va = mmap(NULL, map, PROT_READ | PROT_WRITE, MAP_SHARED, d->fd, (off_t)a[3]);
	if (va == MAP_FAILED) {
		int e = errno;
		uint64_t f[8] = { a[1] };
		io(d, DH_DMA_FREE, f);
		return -e;
	}
	out->va = va;
	out->iova = a[2];
	out->len = map;
	out->handle = (int)a[1];
	d->dma_total += map;
	return 0;
}

void pb_dma_free(struct pb_dev *d, struct pb_dma *b)
{
	if (!b->va || b->handle < 0) return;
	uint64_t f[8] = { (uint64_t)b->handle };
	io(d, DH_DMA_FREE, f);
	munmap(b->va, b->len);
	d->dma_total -= b->len;
	b->va = NULL;
}

static int run_find(struct pb_chunk *c, unsigned n)
{
	unsigned run = 0;
	for (unsigned p = 0; p < CHUNK_PAGES; p++) {
		if (c->used[p / 64] >> (p % 64) & 1) run = 0;
		else if (++run == n) return (int)(p + 1 - n);
	}
	return -1;
}

static void run_mark(struct pb_chunk *c, unsigned at, unsigned n, int on)
{
	for (unsigned p = at; p < at + n; p++) {
		if (on) c->used[p / 64] |= 1ull << (p % 64);
		else c->used[p / 64] &= ~(1ull << (p % 64));
	}
	c->free_pages = on ? c->free_pages - n : c->free_pages + n;
}

int pb_arena_alloc(struct pb_dev *d, size_t len, int high, struct pb_dma *out)
{
	if (!len) return -EINVAL;
	unsigned n = (len + PAGE - 1) / PAGE;
	if (len >= DIRECT_MIN) {
		struct pb_chunk *c = calloc(1, sizeof *c);
		if (!c) return -ENOMEM;
		int r = pb_dma_alloc(d, len, high, &c->buf);
		if (r) { free(c); return r; }
		c->direct = 1; c->high = high;
		c->next = d->chunks; d->chunks = c;
		*out = c->buf;
		return 0;
	}
	for (struct pb_chunk *c = d->chunks; c; c = c->next) {
		if (c->direct || c->high != !!high || c->free_pages < n) continue;
		int at = run_find(c, n);
		if (at < 0) continue;
		run_mark(c, at, n, 1);
		out->va = (uint8_t *)c->buf.va + (size_t)at * PAGE;
		out->iova = c->buf.iova + (uint64_t)at * PAGE;
		out->len = (size_t)n * PAGE;
		out->handle = -1;
		memset(out->va, 0, out->len);
		return 0;
	}
	struct pb_chunk *c = calloc(1, sizeof *c);
	if (!c) return -ENOMEM;
	int r = pb_dma_alloc(d, (size_t)CHUNK_PAGES * PAGE, high, &c->buf);
	if (r) { free(c); return r; }
	c->high = !!high; c->free_pages = CHUNK_PAGES;
	c->next = d->chunks; d->chunks = c;
	run_mark(c, 0, n, 1);
	out->va = c->buf.va;
	out->iova = c->buf.iova;
	out->len = (size_t)n * PAGE;
	out->handle = -1;
	return 0;
}

void pb_arena_free(struct pb_dev *d, struct pb_dma *b)
{
	for (struct pb_chunk **pp = &d->chunks; *pp; pp = &(*pp)->next) {
		struct pb_chunk *c = *pp;
		if (c->direct) {
			if (c->buf.va == b->va) { pb_dma_free(d, &c->buf); *pp = c->next; free(c); b->va = NULL; return; }
			continue;
		}
		uint8_t *lo = c->buf.va, *hi = lo + c->buf.len;
		if ((uint8_t *)b->va >= lo && (uint8_t *)b->va < hi) {
			run_mark(c, (unsigned)(((uint8_t *)b->va - lo) / PAGE), (unsigned)(b->len / PAGE), 0);
			b->va = NULL;
			if (c->free_pages == CHUNK_PAGES && d->chunks != c) { pb_dma_free(d, &c->buf); *pp = c->next; free(c); }
			return;
		}
	}
}

uint64_t pb_iova_of(struct pb_dev *d, const void *p)
{
	for (struct pb_chunk *c = d->chunks; c; c = c->next) {
		const uint8_t *lo = c->buf.va;
		if ((const uint8_t *)p >= lo && (const uint8_t *)p < lo + c->buf.len) return c->buf.iova + (uint64_t)((const uint8_t *)p - lo);
	}
	return 0;
}

int pb_msix_enable(struct pb_dev *d, int want)
{
	uint64_t a[8] = { (uint64_t)want };
	int r = io(d, DH_MSIX_ENABLE, a);
	if (r) return r;
	d->msix_n = (int)a[0];
	return d->msix_n;
}

int pb_msix_disable(struct pb_dev *d)
{
	uint64_t a[8] = { 0 };
	d->msix_n = 0;
	return io(d, DH_MSIX_DISABLE, a);
}

int pb_msix_mask(struct pb_dev *d, int vec, int masked)
{
	uint64_t a[8] = { (uint64_t)vec, (uint64_t)masked };
	return io(d, DH_MSIX_MASK, a);
}

int pb_irq_poll(struct pb_dev *d, uint64_t counts[16])
{
	uint64_t a[8] = { ~0ull };
	int r = io(d, DH_MSIX_ACK, a);
	if (r) return r;
	uint64_t mask = a[1];
	int fired = 0;
	for (int v = 0; v < 16 && v < d->msix_n; v++) {
		if (!(mask >> v & 1)) continue;
		uint64_t b[8] = { (uint64_t)v };
		if (io(d, DH_MSIX_ACK, b)) continue;
		if (counts) counts[v] = b[1];
		if (b[1]) fired |= 1 << v;
	}
	return fired;
}

int pb_irq_wait(struct pb_dev *d, int timeout_ms, uint64_t counts[16])
{
	struct pollfd p = { .fd = d->fd, .events = POLLIN };
	int r = poll(&p, 1, timeout_ms);
	if (r < 0) return -errno;
	if (p.revents & (POLLERR | POLLHUP | POLLNVAL)) return -ENODEV;
	if (r == 0) return 0;
	return pb_irq_poll(d, counts);
}

int pb_reset(struct pb_dev *d)
{
	uint64_t a[8] = { 0 };
	int r = io(d, DH_RESET, a);
	if (r) return r;
	return (int)a[0];
}

int pb_pm_set(struct pb_dev *d, int state)
{
	int cap = pb_find_cap(d, 1);
	if (!cap) return -ENODEV;
	uint32_t v;
	int r = pb_cfg_read(d, cap + 4, 2, &v);
	if (r) return r;
	return pb_cfg_write(d, cap + 4, 2, (v & ~3u) | (state & 3));
}

int pb_faults(struct pb_dev *d)
{
	uint64_t a[8] = { 0 };
	if (io(d, DH_FAULTS, a)) return -1;
	return (int)a[0];
}
