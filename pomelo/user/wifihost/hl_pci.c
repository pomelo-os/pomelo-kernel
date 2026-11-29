// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 The Pomelo OS authors
/* libc side of the PCIe bridge of the Wi-Fi host: thin wrappers over user/drvhost/pcibridge.c with plain C types,
 * so the kernel-side shim (ksvc_pci.c, compiled against the Linux headers) can call them. */
#define _GNU_SOURCE
#include "hl.h"
#include "../drvhost/pcibridge.h"
#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>

static struct pb_dev dev;
static int is_open;

int hl_pci_open(unsigned bdf, unsigned *ids, unsigned *class_rev)
{
	int r = pb_open(&dev, bdf);
	if (r) return r;
	is_open = 1;
	ids[0] = dev.vendor; ids[1] = dev.device;
	class_rev[0] = dev.class_code; class_rev[1] = dev.revision;
	return 0;
}
void hl_pci_close(void) { if (is_open) { pb_close(&dev); is_open = 0; } }
int hl_pci_is_open(void) { return is_open; }
int hl_pci_fd(void) { return is_open ? dev.fd : -1; }
int hl_pci_bar(int i, uint64_t *size, int *kind) { *size = dev.bar[i].size; *kind = dev.bar[i].kind; return 0; }
unsigned hl_pci_info(unsigned *msix_size) { pb_refresh_info(&dev); *msix_size = dev.msix_size; return dev.info; }
void *hl_pci_map_bar(int i, uint64_t len) { return (void *)pb_map_bar(&dev, i, 0, len); }
int hl_pci_cfg_read(unsigned off, int size, uint32_t *v) { return pb_cfg_read(&dev, off, size, v); }
int hl_pci_cfg_write(unsigned off, int size, uint32_t v) { return pb_cfg_write(&dev, off, size, v); }
int hl_pci_find_cap(int id) { return pb_find_cap(&dev, id); }
int hl_pci_find_ext_cap(int id) { return pb_find_ext_cap(&dev, id); }
int hl_pci_set_master(int on) { return pb_set_master(&dev, on); }
int hl_pci_dma_alloc(size_t len, int high, void **va, uint64_t *iova, size_t *got)
{
	struct pb_dma b;
	int r = pb_arena_alloc(&dev, len, high, &b);
	if (r) return r;
	*va = b.va; *iova = b.iova; *got = b.len;
	return 0;
}
void hl_pci_dma_free(void *va, size_t len)
{
	struct pb_dma b = { .va = va, .len = len, .handle = -1 };
	pb_arena_free(&dev, &b);
}
uint64_t hl_pci_iova_of(const void *p) { return pb_iova_of(&dev, p); }
int hl_pci_msix_enable(int n) { return pb_msix_enable(&dev, n); }
int hl_pci_msix_disable(void) { return pb_msix_disable(&dev); }
int hl_pci_msix_mask(int v, int m) { return pb_msix_mask(&dev, v, m); }
int hl_pci_reset(void) { return pb_reset(&dev); }
int hl_pci_removed(void) { return is_open && pb_refresh_info(&dev) == 1; }

/* dispatch interrupts: called from the event loop after poll() */
void ksvc_pci_irq(int vec, unsigned long count);
void ksvc_pci_removed(void);
void hl_pci_service(void)
{
	if (!is_open || !dev.msix_n) return;
	uint64_t counts[16] = { 0 };
	int m = pb_irq_poll(&dev, counts);
	if (m == -ENODEV) { ksvc_pci_removed(); pb_close(&dev); is_open = 0; return; }   /* hot-unplug: stop polling a dead function */
	if (m < 0) return;
	for (int v = 0; v < 16; v++)
		if (m >> v & 1) ksvc_pci_irq(v, (unsigned long)counts[v]);
}
int hl_pci_pm_set(int state) { return pb_pm_set(&dev, state); }
