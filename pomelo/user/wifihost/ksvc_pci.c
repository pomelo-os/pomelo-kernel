// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 The Pomelo OS authors
/* Kernel services part 5: the PCI layer of the Wi-Fi host.  Linux PCI drivers (iwlwifi, rtw88, rtw89, ...) find here what
 * they expect from the PCI core, the DMA API, the IRQ core and the device model, implemented on the PCIe bridge of
 * /dev/drvhost (user/drvhost/pcibridge.c through hl_pci.c):
 *
 *   one bound function         pci_register_driver() probes the driver against the function named by pci=BB:DD.F
 *   BARs                       pci_iomap()/pcim_iomap*() map the BAR (MSI-X table pages stay out: the kernel owns them)
 *   configuration space        pci_read/write_config_*(), pcie_capability_*(), pci_find_(ext_)capability()
 *   DMA                        coherent memory, dma pools and bounce buffers for streaming mappings, all inside the
 *                              device's private IOMMU domain; masks above 32 bits get addresses above 4 GiB
 *   interrupts                 pci_alloc_irq_vectors(MSIX | MSI) -> kernel-programmed MSI-X; request_irq() handlers run
 *                              from the event loop, threaded handlers on a coroutine; INTx/MSI single-vector fall back to vector 0
 *   power / reset              pci_set_power_state(), pci_reset_function() (FLR), surprise removal calls ->remove()
 *
 * Written from the documented behaviour of these APIs.  NOT exercised with a real Wi-Fi chip. */
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/pci.h>
#include <linux/pci_ids.h>
#include <linux/dma-mapping.h>
#include <linux/dmapool.h>
#include <linux/interrupt.h>
#include <linux/irqreturn.h>
#include <linux/device.h>
#include <linux/module.h>
#include <linux/completion.h>
#include <linux/iommu.h>
#include <linux/io.h>
#include "hl.h"
#include "ksvc.h"

#define MAX_VEC 16
#define IRQ_BASE 100

static struct pci_dev pdev_storage;
static struct pci_dev *the_pdev;
static struct pci_driver *the_drv;
static struct pci_bus the_bus;
static const char *bdf_text;
static void __iomem *bar_va[PCI_STD_NUM_BARS];
static void __iomem *iomap_table[PCI_STD_NUM_BARS];
static int nvec;                 /* vectors allocated with pci_alloc_irq_vectors */
static bool msix_on;
static unsigned long irq_counts[MAX_VEC];

/* ---- driver registration ------------------------------------------------------------------------- */
static const struct pci_device_id *match_id(const struct pci_device_id *ids, struct pci_dev *d)
{
	for (; ids && (ids->vendor || ids->subvendor || ids->class_mask); ids++) {
		if ((ids->vendor == PCI_ANY_ID || ids->vendor == d->vendor) &&
		    (ids->device == PCI_ANY_ID || ids->device == d->device) &&
		    (ids->subvendor == PCI_ANY_ID || ids->subvendor == d->subsystem_vendor) &&
		    (ids->subdevice == PCI_ANY_ID || ids->subdevice == d->subsystem_device) &&
		    !((ids->class ^ d->class) & ids->class_mask))
			return ids;
	}
	return NULL;
}
const struct pci_device_id *pci_match_id(const struct pci_device_id *ids, struct pci_dev *dev) { return match_id(ids, dev); }

static int fill_pdev(unsigned bdf)
{
	unsigned ids[2], cr[2];
	struct pci_dev *d = &pdev_storage;
	pr_info("pci: opening %02x:%02x.%d\n", bdf >> 8, (bdf >> 3) & 31, bdf & 7);
	int r = hl_pci_open(bdf, ids, cr);
	if (r) return r;
	pr_info("pci: bound, reading config\n");
	memset(d, 0, sizeof *d);
	d->vendor = ids[0]; d->device = ids[1]; d->class = cr[0]; d->revision = cr[1];
	d->devfn = bdf & 0xff; d->bus = &the_bus; the_bus.number = bdf >> 8;
	d->hdr_type = 0;
	uint32_t v;
	if (!hl_pci_cfg_read(0x2c, 4, &v)) { d->subsystem_vendor = v & 0xffff; d->subsystem_device = v >> 16; }
	d->cfg_size = 4096;
	d->msi_cap = hl_pci_find_cap(PCI_CAP_ID_MSI);
	d->msix_cap = hl_pci_find_cap(PCI_CAP_ID_MSIX);
	d->pcie_cap = hl_pci_find_cap(PCI_CAP_ID_EXP);
	d->pm_cap = hl_pci_find_cap(PCI_CAP_ID_PM);
	d->current_state = PCI_D0;
	if (d->pcie_cap && !hl_pci_cfg_read(d->pcie_cap + 2, 2, &v)) d->pcie_flags_reg = v;
	for (int i = 0; i < PCI_STD_NUM_BARS; i++) {
		uint64_t size; int kind;
		hl_pci_bar(i, &size, &kind);
		if (!kind) continue;
		d->resource[i].start = ((u64)(i + 1) << 40);   /* bus addresses are not visible to a driver host: a tag */
		d->resource[i].end = d->resource[i].start + size - 1;
		d->resource[i].flags = kind == 1 ? IORESOURCE_MEM : IORESOURCE_IO;
	}
	pr_info("pci: caps found\n");
	device_initialize(&d->dev);
	dev_set_name(&d->dev, "0000:%02x:%02x.%d", bdf >> 8, (bdf >> 3) & 31, bdf & 7);
	d->dev.coherent_dma_mask = DMA_BIT_MASK(32);
	d->dma_mask = DMA_BIT_MASK(32);
	d->dev.dma_mask = &d->dev.coherent_dma_mask;
	d->dev.bus = NULL;
	the_pdev = d;
	return 0;
}

int __pci_register_driver(struct pci_driver *drv, struct module *owner, const char *mod_name)
{
	if (!the_pdev) { pr_info("pci: driver %s registered, no function bound (pci=BB:DD.F missing)\n", drv->name); return 0; }
	const struct pci_device_id *id = match_id(drv->id_table, the_pdev);
	if (!id && hl_param("force_match") && drv->id_table) {
		/* development aid: run the driver's probe on a function it does not claim (what happens then is the driver's business) */
		id = drv->id_table;
		pr_warn("pci: force_match=1: probing %s on %04x:%04x with its first id table entry\n", drv->name, the_pdev->vendor, the_pdev->device);
	}
	if (!id) {
		pr_info("pci: %s: no id match for %04x:%04x\n", drv->name, the_pdev->vendor, the_pdev->device);
		return 0;
	}
	the_drv = drv;
	the_pdev->driver = drv;
	pr_info("pci: %s binds 0000:%02x:%02x.%d [%04x:%04x] (id table entry driver_data %lu)\n", drv->name, the_bus.number,
		PCI_SLOT(the_pdev->devfn), PCI_FUNC(the_pdev->devfn), the_pdev->vendor, the_pdev->device, id->driver_data);
	int r = drv->probe(the_pdev, id);
	if (r) { pr_err("pci: %s probe failed: %d\n", drv->name, r); the_pdev->driver = NULL; the_drv = NULL; }
	return 0;
}
void pci_unregister_driver(struct pci_driver *drv)
{
	if (the_drv == drv && the_pdev) {
		if (drv->remove) drv->remove(the_pdev);
		the_pdev->driver = NULL;
		the_drv = NULL;
	}
}

/* surprise removal: the bridge saw the function vanish */
void ksvc_pci_removed(void)
{
	pr_warn("pci: function removed (hot-unplug): calling the driver's remove()\n");
	if (the_drv && the_pdev) {
		if (the_drv->remove) the_drv->remove(the_pdev);
		the_pdev->driver = NULL;
		the_drv = NULL;
	}
}

/* ---- enabling, config space ------------------------------------------------------------------------- */
int pci_enable_device(struct pci_dev *d) { atomic_inc(&d->enable_cnt); return 0; }
int pci_enable_device_mem(struct pci_dev *d) { atomic_inc(&d->enable_cnt); return 0; }
int pcim_enable_device(struct pci_dev *d) { atomic_inc(&d->enable_cnt); return 0; }
void pci_disable_device(struct pci_dev *d) { if (atomic_read(&d->enable_cnt)) atomic_dec(&d->enable_cnt); hl_pci_set_master(0); d->is_busmaster = 0; }
void pci_set_master(struct pci_dev *d) { hl_pci_set_master(1); d->is_busmaster = 1; }
void pci_clear_master(struct pci_dev *d) { hl_pci_set_master(0); d->is_busmaster = 0; }
int pci_request_regions(struct pci_dev *d, const char *n) { return 0; }
int pci_request_selected_regions(struct pci_dev *d, int mask, const char *n) { return 0; }
void pci_release_regions(struct pci_dev *d) {}
void pci_release_selected_regions(struct pci_dev *d, int mask) {}
int pci_request_region(struct pci_dev *d, int bar, const char *n) { return 0; }
void pci_release_region(struct pci_dev *d, int bar) {}
int pcim_request_all_regions(struct pci_dev *d, const char *n) { return 0; }
int pcim_request_region(struct pci_dev *d, int bar, const char *n) { return 0; }
int pcim_set_mwi(struct pci_dev *d) { return 0; }
int pci_try_set_mwi(struct pci_dev *d) { return 0; }
void pci_clear_mwi(struct pci_dev *d) {}
int pci_set_mwi(struct pci_dev *d) { return 0; }
void pci_intx(struct pci_dev *d, int enable) {}
int pcim_intx(struct pci_dev *d, int enable) { return 0; }
int pci_save_state(struct pci_dev *d) { return 0; }
void pci_restore_state(struct pci_dev *d) {}
int pci_disable_link_state(struct pci_dev *d, int state) { return 0; }
int pci_disable_link_state_locked(struct pci_dev *d, int state) { return 0; }
int pci_enable_link_state(struct pci_dev *d, int state) { return 0; }
int pci_enable_wake(struct pci_dev *d, pci_power_t s, bool en) { return 0; }
int pci_wake_from_d3(struct pci_dev *d, bool en) { return 0; }
struct pci_dev *pci_dev_get(struct pci_dev *d) { return d; }
void pci_dev_put(struct pci_dev *d) {}
u8 pci_find_capability(struct pci_dev *d, int cap) { return hl_pci_find_cap(cap); }
u16 pci_find_ext_capability(struct pci_dev *d, int cap) { return hl_pci_find_ext_cap(cap); }

static int cfg_rd(struct pci_dev *d, int off, int size, u32 *v)
{
	int r = hl_pci_cfg_read(off, size, v);
	return r ? PCIBIOS_DEVICE_NOT_FOUND : PCIBIOS_SUCCESSFUL;
}
static int cfg_wr(struct pci_dev *d, int off, int size, u32 v)
{
	int r = hl_pci_cfg_write(off, size, v);
	if (r == -EPERM) { if (hl_verbose()) pr_info("pci: config write %#x/%d refused by the bridge policy\n", off, size); return PCIBIOS_SUCCESSFUL; }
	return r ? PCIBIOS_DEVICE_NOT_FOUND : PCIBIOS_SUCCESSFUL;
}
int pci_read_config_byte(const struct pci_dev *d, int w, u8 *v) { u32 x; int r = cfg_rd((void *)d, w, 1, &x); *v = x; return r; }
int pci_read_config_word(const struct pci_dev *d, int w, u16 *v) { u32 x; int r = cfg_rd((void *)d, w, 2, &x); *v = x; return r; }
int pci_read_config_dword(const struct pci_dev *d, int w, u32 *v) { return cfg_rd((void *)d, w, 4, v); }
int pci_write_config_byte(const struct pci_dev *d, int w, u8 v) { return cfg_wr((void *)d, w, 1, v); }
int pci_write_config_word(const struct pci_dev *d, int w, u16 v) { return cfg_wr((void *)d, w, 2, v); }
int pci_write_config_dword(const struct pci_dev *d, int w, u32 v) { return cfg_wr((void *)d, w, 4, v); }
int pcie_capability_read_word(struct pci_dev *d, int pos, u16 *v) { u32 x = 0; *v = 0; if (!d->pcie_cap) return PCIBIOS_FUNC_NOT_SUPPORTED; int r = cfg_rd(d, d->pcie_cap + pos, 2, &x); *v = x; return r; }
int pcie_capability_read_dword(struct pci_dev *d, int pos, u32 *v) { *v = 0; if (!d->pcie_cap) return PCIBIOS_FUNC_NOT_SUPPORTED; return cfg_rd(d, d->pcie_cap + pos, 4, v); }
int pcie_capability_write_word(struct pci_dev *d, int pos, u16 v) { if (!d->pcie_cap) return PCIBIOS_FUNC_NOT_SUPPORTED; return cfg_wr(d, d->pcie_cap + pos, 2, v); }
int pcie_capability_write_dword(struct pci_dev *d, int pos, u32 v) { if (!d->pcie_cap) return PCIBIOS_FUNC_NOT_SUPPORTED; return cfg_wr(d, d->pcie_cap + pos, 4, v); }
int pcie_capability_clear_and_set_word_unlocked(struct pci_dev *d, int pos, u16 clear, u16 set)
{
	u16 v; int r = pcie_capability_read_word(d, pos, &v);
	if (r) return r;
	return pcie_capability_write_word(d, pos, (v & ~clear) | set);
}
int pcie_capability_clear_and_set_word_locked(struct pci_dev *d, int pos, u16 clear, u16 set) { return pcie_capability_clear_and_set_word_unlocked(d, pos, clear, set); }
int pcie_capability_clear_and_set_dword(struct pci_dev *d, int pos, u32 clear, u32 set)
{
	u32 v; int r = pcie_capability_read_dword(d, pos, &v);
	if (r) return r;
	return pcie_capability_write_dword(d, pos, (v & ~clear) | set);
}
int pcie_set_readrq(struct pci_dev *d, int rq) { return 0; }
int pcie_get_readrq(struct pci_dev *d) { return 512; }
int pcie_set_mps(struct pci_dev *d, int mps) { return 0; }
int pci_set_power_state(struct pci_dev *d, pci_power_t state)
{
	if (state == PCI_D3hot || state == PCI_D0) {
		extern int hl_pci_pm_set(int);
		int r = hl_pci_pm_set(state == PCI_D0 ? 0 : 3);
		if (!r) d->current_state = state;
		return r ? -EIO : 0;
	}
	return 0;
}
int pci_reset_function(struct pci_dev *d)
{
	int r = hl_pci_reset();
	pr_info("pci: function-level reset: %s\n", r == 1 ? "done" : r == 0 ? "not supported" : "failed");
	return r == 1 ? 0 : -ENOTTY;
}
int pci_reset_function_locked(struct pci_dev *d) { return pci_reset_function(d); }
int pci_try_reset_function(struct pci_dev *d) { return pci_reset_function(d); }
int pcie_reset_flr(struct pci_dev *d, bool probe) { return probe ? 0 : pci_reset_function(d); }

/* ---- BARs --------------------------------------------------------------------------------------------- */
void __iomem *pci_iomap(struct pci_dev *d, int bar, unsigned long maxlen)
{
	if (bar < 0 || bar >= PCI_STD_NUM_BARS || !(d->resource[bar].flags & IORESOURCE_MEM)) return NULL;
	if (!bar_va[bar]) {
		bar_va[bar] = hl_pci_map_bar(bar, 0);
		if (!bar_va[bar]) { pr_err("pci: cannot map BAR %d\n", bar); return NULL; }
		pr_info("pci: BAR %d mapped (%llu bytes)\n", bar, (unsigned long long)resource_size(&d->resource[bar]));
	}
	iomap_table[bar] = bar_va[bar];
	return bar_va[bar];
}
void __iomem *pci_iomap_range(struct pci_dev *d, int bar, unsigned long off, unsigned long len)
{
	void __iomem *b = pci_iomap(d, bar, 0);
	return b ? b + off : NULL;
}
void pci_iounmap(struct pci_dev *d, void __iomem *p) {}
void __iomem *pcim_iomap(struct pci_dev *d, int bar, unsigned long maxlen) { return pci_iomap(d, bar, maxlen); }
void pcim_iounmap(struct pci_dev *d, void __iomem *p) {}
void __iomem *pcim_iomap_region(struct pci_dev *d, int bar, const char *name) { return pci_iomap(d, bar, 0); }
void pcim_iounmap_region(struct pci_dev *d, int bar) {}
void __iomem *const *pcim_iomap_table(struct pci_dev *d) { return iomap_table; }
int pcim_iomap_regions(struct pci_dev *d, int mask, const char *name)
{
	for (int i = 0; i < PCI_STD_NUM_BARS; i++)
		if ((mask & (1 << i)) && !pci_iomap(d, i, 0)) return -ENOMEM;
	return 0;
}
int pcim_iomap_regions_request_all(struct pci_dev *d, int mask, const char *name) { return pcim_iomap_regions(d, mask, name); }
resource_size_t pci_resource_len_ksvc(struct pci_dev *d, int bar) { return resource_size(&d->resource[bar]); }

/* ---- interrupts ---------------------------------------------------------------------------------------- */
struct irq_action { int irq; irq_handler_t handler, thread_fn; void *dev_id; unsigned long flags; const char *name; unsigned long count; bool used, wake; struct completion thread_done; };
static struct irq_action actions[MAX_VEC * 2];

int pci_msix_vec_count(struct pci_dev *d) { unsigned sz; hl_pci_info(&sz); return d->msix_cap ? (int)sz : -EINVAL; }
int pci_msi_vec_count(struct pci_dev *d) { return d->msi_cap ? 1 : -EINVAL; }
int pci_alloc_irq_vectors_affinity(struct pci_dev *d, unsigned int min_vecs, unsigned int max_vecs, unsigned int flags, struct irq_affinity *affd)
{
	if (nvec) return -EBUSY;
	if ((flags & PCI_IRQ_MSIX) && d->msix_cap) {
		int want = max_vecs > MAX_VEC ? MAX_VEC : max_vecs;
		int got = hl_pci_msix_enable(want);
		if (got >= (int)min_vecs && got > 0) {
			nvec = got; msix_on = true; d->msix_enabled = 1;
			pr_info("pci: MSI-X enabled, %d vector(s) (kernel-programmed table)\n", got);
			return got;
		}
		if (got > 0) hl_pci_msix_disable();
		pr_warn("pci: MSI-X enable failed (%d), trying fallbacks\n", got);
	}
	/* MSI / INTx are served by one MSI-X vector as well (the bridge never lets the host program MSI itself) */
	if ((flags & (PCI_IRQ_MSI | PCI_IRQ_INTX)) && min_vecs <= 1 && d->msix_cap) {
		int got = hl_pci_msix_enable(1);
		if (got == 1) { nvec = 1; msix_on = true; pr_info("pci: single vector served through MSI-X entry 0 (MSI/INTx fallback)\n"); return 1; }
	}
	return -ENOSPC;
}
int pci_alloc_irq_vectors(struct pci_dev *d, unsigned int min_vecs, unsigned int max_vecs, unsigned int flags)
{
	return pci_alloc_irq_vectors_affinity(d, min_vecs, max_vecs, flags, NULL);
}
void pci_free_irq_vectors(struct pci_dev *d)
{
	if (msix_on) hl_pci_msix_disable();
	msix_on = false; nvec = 0; d->msix_enabled = 0;
}
int pci_irq_vector(struct pci_dev *d, unsigned int nr) { return nr < (unsigned)nvec ? IRQ_BASE + (int)nr : -EINVAL; }
const struct cpumask *pci_irq_get_affinity(struct pci_dev *d, int nr) { return NULL; }
bool pci_msi_enabled(void) { return true; }

static void thread_main(void *arg)
{
	struct irq_action *a = arg;
	for (;;) {
		wait_for_completion(&a->thread_done);
		reinit_completion(&a->thread_done);
		if (!a->used) return;
		a->thread_fn(a->irq, a->dev_id);
	}
}

int request_threaded_irq(unsigned int irq, irq_handler_t handler, irq_handler_t thread_fn, unsigned long flags, const char *name, void *dev)
{
	if (irq < IRQ_BASE || irq >= IRQ_BASE + MAX_VEC) return -EINVAL;
	for (unsigned i = 0; i < ARRAY_SIZE(actions); i++) {
		if (actions[i].used) continue;
		struct irq_action *a = &actions[i];
		memset(a, 0, sizeof *a);
		a->irq = irq; a->handler = handler; a->thread_fn = thread_fn; a->dev_id = dev; a->flags = flags; a->name = name; a->used = true;
		init_completion(&a->thread_done);
		if (thread_fn) hl_co_spawn(thread_main, a, ksvc_new_task());
		hl_pci_msix_mask(irq - IRQ_BASE, 0);
		if (hl_verbose()) pr_info("pci: irq %d (vector %d) -> %s\n", irq, irq - IRQ_BASE, name ? name : "?");
		return 0;
	}
	return -ENOMEM;
}
int request_irq_ksvc(unsigned int irq, irq_handler_t h, unsigned long f, const char *n, void *d) { return request_threaded_irq(irq, h, NULL, f, n, d); }
const void *free_irq(unsigned int irq, void *dev)
{
	for (unsigned i = 0; i < ARRAY_SIZE(actions); i++) {
		struct irq_action *a = &actions[i];
		if (a->used && a->irq == irq && a->dev_id == dev) {
			a->used = false;
			if (a->thread_fn) complete(&a->thread_done);
			return a->name;
		}
	}
	return NULL;
}
void synchronize_irq(unsigned int irq) {}
void disable_irq(unsigned int irq) { if (irq >= IRQ_BASE) hl_pci_msix_mask(irq - IRQ_BASE, 1); }
void disable_irq_nosync(unsigned int irq) { disable_irq(irq); }
void enable_irq(unsigned int irq) { if (irq >= IRQ_BASE) hl_pci_msix_mask(irq - IRQ_BASE, 0); }
int __irq_apply_affinity_hint(unsigned int irq, const struct cpumask *m, bool setaffinity) { return 0; }

struct devm_irq { unsigned int irq; void *id; };
static void devm_irq_release(struct device *dev, void *res) { struct devm_irq *r = res; free_irq(r->irq, r->id); }
int devm_request_threaded_irq(struct device *dev, unsigned int irq, irq_handler_t h, irq_handler_t t, unsigned long f, const char *n, void *id)
{
	int r = request_threaded_irq(irq, h, t, f, n, id);
	if (r) return r;
	struct devm_irq *res = __devres_alloc_node(devm_irq_release, sizeof *res, GFP_KERNEL, NUMA_NO_NODE, "irq");
	if (!res) { free_irq(irq, id); return -ENOMEM; }
	res->irq = irq; res->id = id;
	devres_add(dev, res);
	return 0;
}

/* called by hl_pci_service() for every vector that fired: run handlers on the scheduler context, wake thread fns */
void ksvc_pci_irq(int vec, unsigned long count)
{
	irq_counts[vec] += count;
	for (unsigned i = 0; i < ARRAY_SIZE(actions); i++) {
		struct irq_action *a = &actions[i];
		if (!a->used || a->irq != IRQ_BASE + vec) continue;
		a->count += count;
		irqreturn_t r = a->handler ? a->handler(a->irq, a->dev_id) : IRQ_WAKE_THREAD;
		if (r == IRQ_WAKE_THREAD && a->thread_fn) complete(&a->thread_done);
	}
}

/* ---- DMA ------------------------------------------------------------------------------------------------ */
#define MAX_BOUNCE 4096
struct bounce { dma_addr_t iova; void *orig; void *va; size_t len; size_t arena_len; enum dma_data_direction dir; bool used; };
static struct bounce bounces[MAX_BOUNCE];
static unsigned long dma_coherent_bytes, dma_map_count, dma_bounce_bytes;
static bool dma_high(struct device *dev) { return dev->coherent_dma_mask > DMA_BIT_MASK(32); }

int dma_set_mask(struct device *dev, u64 mask)
{
	if (mask < DMA_BIT_MASK(32)) return -EIO;
	if (dev->dma_mask) *dev->dma_mask = mask;
	if (the_pdev) the_pdev->dma_mask = mask;
	return 0;
}
int dma_set_coherent_mask(struct device *dev, u64 mask)
{
	if (mask < DMA_BIT_MASK(32)) return -EIO;
	dev->coherent_dma_mask = mask;
	return 0;
}
bool dma_supported(struct device *dev, u64 mask) { return mask >= DMA_BIT_MASK(32); }
u64 dma_get_required_mask(struct device *dev) { return DMA_BIT_MASK(64); }
size_t dma_max_mapping_size(struct device *dev) { return 1 << 20; }
bool dma_addressing_limited(struct device *dev) { return false; }

void *dma_alloc_attrs(struct device *dev, size_t size, dma_addr_t *dma, gfp_t gfp, unsigned long attrs)
{
	void *va; uint64_t iova; size_t got;
	if (hl_pci_dma_alloc(size, dma_high(dev), &va, &iova, &got)) { pr_err("dma_alloc_coherent(%zu) failed (per-device DMA quota?)\n", size); return NULL; }
	*dma = iova;
	dma_coherent_bytes += got;
	return va;
}
void dma_free_attrs(struct device *dev, size_t size, void *va, dma_addr_t dma, unsigned long attrs)
{
	hl_pci_dma_free(va, (size + 4095) & ~4095ul);
	dma_coherent_bytes -= (size + 4095) & ~4095ul;
}
void *dmam_alloc_attrs(struct device *dev, size_t size, dma_addr_t *dma, gfp_t gfp, unsigned long attrs) { return dma_alloc_attrs(dev, size, dma, gfp, attrs); }
void dmam_free_coherent(struct device *dev, size_t size, void *va, dma_addr_t dma) { dma_free_attrs(dev, size, va, dma, 0); }

/* streaming mappings: bounce buffers in the device's domain (the host's own memory is not mapped there) */
static void *page_virt(struct page *page, unsigned long off) { return (char *)page_address(page) + off; }
dma_addr_t dma_map_page_attrs(struct device *dev, struct page *page, size_t off, size_t size, enum dma_data_direction dir, unsigned long attrs)
{
	void *p = page_virt(page, off), *va; uint64_t iova; size_t got;
	if (!size) return DMA_MAPPING_ERROR;
	if (hl_pci_dma_alloc(size, dma_high(dev), &va, &iova, &got)) return DMA_MAPPING_ERROR;
	for (int i = 0; i < MAX_BOUNCE; i++) {
		if (bounces[i].used) continue;
		bounces[i] = (struct bounce){ .iova = iova, .orig = p, .va = va, .len = size, .arena_len = got, .dir = dir, .used = true };
		if (dir == DMA_TO_DEVICE || dir == DMA_BIDIRECTIONAL) memcpy(va, p, size);
		dma_map_count++; dma_bounce_bytes += got;
		return iova;
	}
	hl_pci_dma_free(va, got);
	return DMA_MAPPING_ERROR;
}
static struct bounce *find_bounce(dma_addr_t addr)
{
	for (int i = 0; i < MAX_BOUNCE; i++)
		if (bounces[i].used && addr >= bounces[i].iova && addr < bounces[i].iova + bounces[i].arena_len) return &bounces[i];
	return NULL;
}
void dma_unmap_page_attrs(struct device *dev, dma_addr_t addr, size_t size, enum dma_data_direction dir, unsigned long attrs)
{
	struct bounce *b = find_bounce(addr);
	if (!b) { pr_warn("dma_unmap of %#llx: not a mapping of this host\n", (unsigned long long)addr); return; }
	if (b->dir == DMA_FROM_DEVICE || b->dir == DMA_BIDIRECTIONAL) memcpy(b->orig, b->va, b->len);
	hl_pci_dma_free(b->va, b->arena_len);
	dma_bounce_bytes -= b->arena_len;
	b->used = false;
}
dma_addr_t dma_map_phys(struct device *dev, phys_addr_t phys, size_t size, enum dma_data_direction dir, unsigned long attrs) { return DMA_MAPPING_ERROR; }
void __dma_sync_single_for_cpu(struct device *dev, dma_addr_t addr, size_t size, enum dma_data_direction dir)
{
	struct bounce *b = find_bounce(addr);
	if (b && (b->dir == DMA_FROM_DEVICE || b->dir == DMA_BIDIRECTIONAL)) memcpy((char *)b->orig + (addr - b->iova), (char *)b->va + (addr - b->iova), size);
}
void __dma_sync_single_for_device(struct device *dev, dma_addr_t addr, size_t size, enum dma_data_direction dir)
{
	struct bounce *b = find_bounce(addr);
	if (b && (b->dir == DMA_TO_DEVICE || b->dir == DMA_BIDIRECTIONAL)) memcpy((char *)b->va + (addr - b->iova), (char *)b->orig + (addr - b->iova), size);
}
bool __dma_need_sync(struct device *dev, dma_addr_t a) { return true; }
bool dma_need_unmap(struct device *dev) { return true; }

/* dma pools: blocks carved from page-sized coherent slabs */
struct dma_pool { size_t size, align; struct list_head slabs; };
struct pool_slab { struct list_head node; void *va; dma_addr_t iova; unsigned long used[(4096 / 16 + 63) / 64]; };
struct dma_pool *dma_pool_create_node(const char *name, struct device *dev, size_t size, size_t align, size_t boundary, int node)
{
	struct dma_pool *p = kzalloc(sizeof *p, GFP_KERNEL);
	if (!p) return NULL;
	if (!align) align = 16;
	p->align = max_t(size_t, align, 16);
	p->size = ALIGN(size, p->align);
	INIT_LIST_HEAD(&p->slabs);
	return p;
}
static struct device *pool_dev(void) { return &pdev_storage.dev; }
void *dma_pool_alloc(struct dma_pool *p, gfp_t gfp, dma_addr_t *handle)
{
	unsigned per = 4096 / p->size, units = p->size / 16;
	struct pool_slab *s;
	if (p->size > 4096) return NULL;
	list_for_each_entry(s, &p->slabs, node) {
		for (unsigned i = 0; i < per; i++) {
			unsigned u = i * units;
			if (s->used[u / 64] >> (u % 64) & 1) continue;
			s->used[u / 64] |= 1ul << (u % 64);
			void *v = (char *)s->va + i * p->size;
			*handle = s->iova + i * p->size;
			if (gfp & __GFP_ZERO) memset(v, 0, p->size);
			return v;
		}
	}
	s = kzalloc(sizeof *s, GFP_KERNEL);
	if (!s) return NULL;
	s->va = dma_alloc_attrs(pool_dev(), 4096, &s->iova, GFP_KERNEL, 0);
	if (!s->va) { kfree(s); return NULL; }
	list_add(&s->node, &p->slabs);
	s->used[0] = 1;
	*handle = s->iova;
	if (gfp & __GFP_ZERO) memset(s->va, 0, p->size);
	return s->va;
}
void dma_pool_free(struct dma_pool *p, void *v, dma_addr_t h)
{
	struct pool_slab *s;
	unsigned units = p->size / 16;
	list_for_each_entry(s, &p->slabs, node) {
		if ((char *)v >= (char *)s->va && (char *)v < (char *)s->va + 4096) {
			unsigned u = ((char *)v - (char *)s->va) / p->size * units;
			s->used[u / 64] &= ~(1ul << (u % 64));
			return;
		}
	}
}
void dma_pool_destroy(struct dma_pool *p)
{
	struct pool_slab *s, *n;
	list_for_each_entry_safe(s, n, &p->slabs, node) { dma_free_attrs(pool_dev(), 4096, s->va, s->iova, 0); kfree(s); }
	kfree(p);
}
struct dma_pool *dmam_pool_create(const char *name, struct device *dev, size_t size, size_t align, size_t allocation) { return dma_pool_create_node(name, dev, size, align, allocation, NUMA_NO_NODE); }
void dmam_pool_destroy(struct dma_pool *p) { dma_pool_destroy(p); }

/* ---- statistics for drvhost-diag / the status file ---------------------------------------------------- */
void ksvc_pci_stats(char *out, size_t n)
{
	snprintf(out, n, "pci: %s, MSI-X vectors %d, interrupts [%lu %lu %lu %lu ...], coherent DMA %lu KiB, streaming mappings %lu (bounced bytes now %lu)",
		 the_pdev ? dev_name(&the_pdev->dev) : "no function", nvec, irq_counts[0], irq_counts[1], irq_counts[2], irq_counts[3], dma_coherent_bytes >> 10, dma_map_count, dma_bounce_bytes);
}

int ksvc_pci_boot(const char *bdf, const char *mode)
{
	unsigned b, d, f;
	if (sscanf(bdf, "%x:%x.%u", &b, &d, &f) != 3) return -EINVAL;
	int r = fill_pdev(b << 8 | d << 3 | f);
	if (r) { pr_err("pci: cannot bind %s: %d (is /dev/drvhost there, and an IOMMU?)\n", bdf, r); return r; }
	pr_info("pci: bound %s [%04x:%04x] class %06x rev %02x, MSI-X cap %#x PCIe cap %#x\n", bdf, the_pdev->vendor, the_pdev->device, the_pdev->class, the_pdev->revision, the_pdev->msix_cap, the_pdev->pcie_cap);
	return 0;
}

/* ---- leftovers: honest stubs for what a host without a PCI bus tree, udev or module loader cannot do ---------- */
#include <linux/scatterlist.h>
#include <linux/kobject.h>
#include <linux/bsearch.h>
#include <linux/time64.h>
int pci_enable_msi(struct pci_dev *d) { return -ENOSPC; }                       /* MSI/MSI-X are enabled through pci_alloc_irq_vectors() */
int pci_enable_msix_range(struct pci_dev *d, struct msix_entry *e, int minv, int maxv) { return -ENOSPC; }
int pci_assign_resource(struct pci_dev *d, int i) { return -ENODEV; }           /* the kernel owns BAR placement */
struct pci_dev *pci_get_device(unsigned int v, unsigned int dv, struct pci_dev *from) { return NULL; }   /* no bus tree: no root port to look at */
struct pci_dev *pci_get_slot(struct pci_bus *bus, unsigned int devfn) { return NULL; }
void pci_lock_rescan_remove(void) {}
void pci_unlock_rescan_remove(void) {}
void pci_stop_and_remove_bus_device(struct pci_dev *d) { pr_warn("pci: driver asked to remove the device from the bus (surprise-removal recovery): not possible from a driver host\n"); }
unsigned int pci_rescan_bus(struct pci_bus *b) { return 0; }
bool pci_pme_capable(struct pci_dev *d, pci_power_t s) { return false; }
int device_reprobe(struct device *dev) { return -ENODEV; }
int kobject_uevent_env(struct kobject *kobj, enum kobject_action a, char *envp[]) { return 0; }
int __request_module(bool wait, const char *fmt, ...) { return -ENOENT; }       /* iwlmvm is linked in; no module loader exists */
void *devm_kmalloc(struct device *dev, size_t size, gfp_t gfp) { void *p = __devres_alloc_node(NULL, size, gfp, NUMA_NO_NODE, "kmalloc"); if (p) devres_add(dev, p); return p; }
char *devm_kasprintf(struct device *dev, gfp_t gfp, const char *fmt, ...)
{
	va_list ap, ap2;
	va_start(ap, fmt); va_copy(ap2, ap);
	int n = vsnprintf(NULL, 0, fmt, ap);
	va_end(ap);
	char *p = devm_kmalloc(dev, n + 1, gfp);
	if (p) vsnprintf(p, n + 1, fmt, ap2);
	va_end(ap2);
	return p;
}
void *kvmemdup(const void *src, size_t len, gfp_t gfp) { void *p = kvmalloc(len, gfp); if (p) memcpy(p, src, len); return p; }
void *bsearch(const void *key, const void *base, size_t num, size_t size, cmp_func_t cmp)
{
	size_t lo = 0, hi = num;
	while (lo < hi) {
		size_t mid = (lo + hi) / 2;
		int c = cmp(key, (const char *)base + mid * size);
		if (c == 0) return (void *)((const char *)base + mid * size);
		if (c < 0) hi = mid; else lo = mid + 1;
	}
	return NULL;
}
struct timespec64 ns_to_timespec64(const s64 nsec) { struct timespec64 t = { .tv_sec = div_s64(nsec, NSEC_PER_SEC), .tv_nsec = nsec - div_s64(nsec, NSEC_PER_SEC) * NSEC_PER_SEC }; return t; }
int sg_nents(struct scatterlist *sg) { int n = 0; for (; sg; sg = sg_next(sg)) n++; return n; }
size_t sg_pcopy_from_buffer(struct scatterlist *sgl, unsigned int nents, const void *buf, size_t buflen, off_t skip)
{
	size_t done = 0;
	for (struct scatterlist *sg = sgl; sg && done < buflen; sg = sg_next(sg)) {
		size_t len = sg->length;
		if (skip >= len) { skip -= len; continue; }
		size_t n = min(len - skip, buflen - done);
		memcpy((char *)sg_virt(sg) + skip, (const char *)buf + done, n);
		done += n; skip = 0;
	}
	return done;
}
int dma_map_sgtable(struct device *dev, struct sg_table *sgt, enum dma_data_direction dir, unsigned long attrs)
{
	struct scatterlist *sg; int i;
	for_each_sgtable_sg(sgt, sg, i) {
		sg->dma_address = dma_map_page_attrs(dev, sg_page(sg), sg->offset, sg->length, dir, attrs);
		if (sg->dma_address == DMA_MAPPING_ERROR) return -ENOMEM;
		sg_dma_len(sg) = sg->length;
	}
	sgt->nents = sgt->orig_nents;
	return 0;
}
void dma_unmap_sg_attrs(struct device *dev, struct scatterlist *sgl, int nents, enum dma_data_direction dir, unsigned long attrs)
{
	struct scatterlist *sg; int i;
	for_each_sg(sgl, sg, nents, i) dma_unmap_page_attrs(dev, sg->dma_address, sg->length, dir, attrs);
}
void dma_unmap_phys(struct device *dev, dma_addr_t addr, size_t size, enum dma_data_direction dir, unsigned long attrs) { dma_unmap_page_attrs(dev, addr, size, dir, attrs); }
