/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 The Pomelo OS authors
 */
/* PCIe bridge for driver hosts: everything a Linux PCI driver needs from a bound function, over /dev/drvhost.
 *
 * libc-only (no Linux headers), so the same code is used by the test program (user/t_wifibridge.c) and by the
 * Linux-API shim of the Wi-Fi host (user/wifihost/ksvc_pci.c).  Kernel side: src/drivers/devhost.rs.
 *
 *   BARs        pb_map_bar: mmap of a BAR or a slice of it, around the MSI-X table pages the kernel owns
 *   config      pb_cfg_read/write: 4 KiB reads, whitelisted writes (the kernel forces ASPM off)
 *   DMA         pb_dma_alloc/free: coherent buffers in the device's private IOMMU domain (optionally above 4 GiB),
 *               pb_arena_*: sub-allocator over 2 MiB chunks for dma_alloc_coherent-style users
 *   interrupts  pb_msix_enable / pb_irq_wait: per-vector counters (eventfd-like), kernel programs the table
 *   reset       pb_reset (FLR), pb_pm_d3/d0 (power state round trip), pb_removed (hot-unplug)
 */
#ifndef PCIBRIDGE_H
#define PCIBRIDGE_H
#include <stddef.h>
#include <stdint.h>

#define PB_MAX_BARS 6

struct pb_bar {
	int kind;          /* 0 none, 1 memory, 2 I/O */
	uint64_t size;
	uint32_t port;
	volatile uint8_t *va; /* after pb_map_bar */
	size_t mapped;
};

struct pb_dma {
	void *va;
	uint64_t iova;     /* what the device uses */
	size_t len;
	int handle;        /* -1: part of the arena */
};

struct pb_chunk;

struct pb_dev {
	int fd;
	unsigned bdf;
	uint16_t vendor, device;
	uint32_t class_code;
	uint8_t revision;
	unsigned info;     /* DH_INFO_* */
	unsigned msix_size, msix_table_bar;
	uint64_t msix_table_off, msix_hole_off, msix_hole_len;
	struct pb_bar bar[PB_MAX_BARS];
	int msix_n;
	struct pb_chunk *chunks;
	size_t dma_total;
};

int pb_open(struct pb_dev *d, unsigned bdf);            /* 0 / -errno (bind + info + BAR table) */
void pb_close(struct pb_dev *d);
int pb_refresh_info(struct pb_dev *d);                  /* re-read DH_INFO; returns 1 if the function is gone */
/* Map [off, off+len) of memory BAR i (len 0 = all of it).  The MSI-X table pages are left as PROT_NONE holes
 * inside one contiguous virtual range, so register offsets stay valid.  Returns the base or NULL (errno). */
volatile uint8_t *pb_map_bar(struct pb_dev *d, int i, uint64_t off, uint64_t len);
int pb_bar_rw(struct pb_dev *d, int i, uint64_t off, int size, int write, uint64_t *val); /* kernel-mediated */
int pb_cfg_read(struct pb_dev *d, unsigned off, int size, uint32_t *val);
int pb_cfg_write(struct pb_dev *d, unsigned off, int size, uint32_t val);
int pb_find_cap(struct pb_dev *d, int id);              /* standard capability offset or 0 */
int pb_find_ext_cap(struct pb_dev *d, int id);          /* extended capability offset or 0 */
int pb_set_master(struct pb_dev *d, int on);
int pb_dma_alloc(struct pb_dev *d, size_t len, int high, struct pb_dma *out);   /* zeroed, page aligned */
void pb_dma_free(struct pb_dev *d, struct pb_dma *b);
/* Arena: dma_alloc_coherent(size, align) from chunks (pages granularity; >= 1 MiB gets its own buffer). */
int pb_arena_alloc(struct pb_dev *d, size_t len, int high, struct pb_dma *out);
void pb_arena_free(struct pb_dev *d, struct pb_dma *b);
/* Translate a CPU pointer inside an arena buffer to the device address (0 if not ours). */
uint64_t pb_iova_of(struct pb_dev *d, const void *p);
int pb_msix_enable(struct pb_dev *d, int want);         /* vectors granted or -errno */
int pb_msix_disable(struct pb_dev *d);
int pb_msix_mask(struct pb_dev *d, int vec, int masked);
/* Wait up to timeout_ms (-1 forever) for any vector; returns the bitmask of vectors that fired (counts to counts[]), 0 on timeout, -errno. */
int pb_irq_wait(struct pb_dev *d, int timeout_ms, uint64_t counts[16]);
int pb_irq_poll(struct pb_dev *d, uint64_t counts[16]);  /* non-blocking variant */
int pb_reset(struct pb_dev *d);                         /* FLR; 1 done, 0 not supported, -errno */
int pb_pm_set(struct pb_dev *d, int state);             /* 0 = D0, 3 = D3hot (PMCSR) */
int pb_faults(struct pb_dev *d);
#endif
