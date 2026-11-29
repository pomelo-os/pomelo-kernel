// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 The Pomelo OS authors
/* "brdrv": a small Linux-style PCI driver written only to exercise the PCI/DMA/IRQ/firmware shim (ksvc_pci.c) of the
 * Wi-Fi host through the normal Linux APIs.  It drives QEMU's emulated NVMe controller (the stand-in for a chip: QEMU has no
 * Wi-Fi PCIe device).  It is NOT a Wi-Fi driver and NOT iwlwifi; it proves the shim, nothing about any real chip. */
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/pci.h>
#include <linux/slab.h>
#include <linux/delay.h>
#include <linux/dma-mapping.h>
#include <linux/dmapool.h>
#include <linux/interrupt.h>
#include <linux/completion.h>
#include <linux/firmware.h>
#include <linux/workqueue.h>
#include <linux/timer.h>
#include <linux/io.h>
#include "hl.h"
#include "ksvc.h"

static int fails;
#define BCHECK(cond) do { if (!(cond)) { pr_err("brdrv: FAILED %s (%s:%d)\n", #cond, __FILE__, __LINE__); fails++; } } while (0)

struct nq { void *sq, *cq; dma_addr_t sq_dma, cq_dma; unsigned qid, depth, tail, head, phase; u16 cid; };
struct bd {
	struct pci_dev *pdev;
	void __iomem *regs;
	struct completion done[2];
	unsigned long irqs[2];
	unsigned stride;
	struct nq admin, io;
	int nvec;
};
static struct bd *bd;
static struct work_struct test_work;
static struct completion work_done, timer_done;
static struct timer_list test_timer;

static irqreturn_t bd_irq(int irq, void *id)
{
	int v = irq - pci_irq_vector(bd->pdev, 0);
	bd->irqs[v]++;
	complete(&bd->done[v]);
	return IRQ_HANDLED;
}
static void work_fn(struct work_struct *w) { complete(&work_done); }
static void timer_fn(struct timer_list *t) { complete(&timer_done); }

static void db(struct nq *q, int cq, u32 v) { writel(v, bd->regs + 0x1000 + (2 * q->qid + cq) * bd->stride); }
static int qalloc(struct nq *q, unsigned qid, unsigned depth)
{
	struct device *dev = &bd->pdev->dev;
	memset(q, 0, sizeof *q);
	q->qid = qid; q->depth = depth; q->phase = 1;
	q->sq = dma_alloc_coherent(dev, depth * 64, &q->sq_dma, GFP_KERNEL);
	q->cq = dma_alloc_coherent(dev, depth * 16, &q->cq_dma, GFP_KERNEL);
	return q->sq && q->cq ? 0 : -ENOMEM;
}
static int submit(struct nq *q, u32 opc, u32 nsid, u64 prp1, u64 prp2, u32 c10, u32 c11, u32 c12, int vec)
{
	u32 *e = (u32 *)((u8 *)q->sq + q->tail * 64);
	memset(e, 0, 64);
	u16 cid = ++q->cid;
	e[0] = opc | (u32)cid << 16; e[1] = nsid;
	e[6] = prp1; e[7] = prp1 >> 32; e[8] = prp2; e[9] = prp2 >> 32;
	e[10] = c10; e[11] = c11; e[12] = c12;
	wmb();
	reinit_completion(&bd->done[vec]);
	q->tail = (q->tail + 1) % q->depth;
	db(q, 0, q->tail);
	unsigned long j0 = jiffies;
	if (!wait_for_completion_timeout(&bd->done[vec], 2 * HZ)) { pr_err("brdrv: timeout after %lu jiffies, irq counts %lu %lu\n", jiffies - j0, bd->irqs[0], bd->irqs[1]); return -ETIMEDOUT; }
	volatile u32 *c = (volatile u32 *)((u8 *)q->cq + q->head * 16);
	if (((c[3] >> 16) & 1) != q->phase) return -EIO;
	int status = (c[3] >> 17) & 0x7fff;
	q->head = (q->head + 1) % q->depth;
	if (!q->head) q->phase ^= 1;
	db(q, 1, q->head);
	return status;
}

static int bd_probe(struct pci_dev *pdev, const struct pci_device_id *id)
{
	struct device *dev = &pdev->dev;
	int r;
	bd = kzalloc(sizeof *bd, GFP_KERNEL);
	bd->pdev = pdev;
	pci_set_drvdata(pdev, bd);
	{ unsigned long j0 = jiffies; msleep(20); pr_info("brdrv: msleep(20) took %lu jiffies\n", jiffies - j0); }
	BCHECK(pci_enable_device(pdev) == 0);
	pci_set_master(pdev);
	r = dma_set_mask_and_coherent(dev, DMA_BIT_MASK(64));
	BCHECK(r == 0);
	BCHECK(pci_request_regions(pdev, "brdrv") == 0);
	bd->regs = pci_iomap(pdev, 0, 0);
	BCHECK(bd->regs != NULL);
	if (!bd->regs) return -ENODEV;
	u32 vs = readl(bd->regs + 8);
	pr_info("brdrv: BAR0 mapped, VS %#x, BAR0 len %llu, subsystem %04x:%04x, PCIe cap %d MSI-X cap %d\n", vs, (unsigned long long)pci_resource_len(pdev, 0), pdev->subsystem_vendor, pdev->subsystem_device, pdev->pcie_cap, pdev->msix_cap);
	BCHECK(vs >= 0x10200);
	/* config space through the Linux accessors */
	u16 vid; u32 ext;
	pci_read_config_word(pdev, PCI_VENDOR_ID, &vid);
	BCHECK(vid == 0x1b36);
	u16 lnk;
	pcie_capability_read_word(pdev, PCI_EXP_LNKCTL, &lnk);
	pcie_capability_set_word(pdev, PCI_EXP_LNKCTL, PCI_EXP_LNKCTL_ASPMC);   /* a driver asking for L0s/L1: refused by policy */
	pcie_capability_read_word(pdev, PCI_EXP_LNKCTL, &lnk);
	pr_info("brdrv: link control after requesting ASPM: %#x\n", lnk);
	BCHECK((lnk & PCI_EXP_LNKCTL_ASPMC) == 0);
	BCHECK(pci_read_config_dword(pdev, 0x100, &ext) == 0);
	init_completion(&bd->done[0]); init_completion(&bd->done[1]);
	bd->nvec = pci_alloc_irq_vectors(pdev, 2, 2, PCI_IRQ_MSIX);
	BCHECK(bd->nvec == 2);
	if (bd->nvec != 2) return -ENOSPC;
	BCHECK(request_irq(pci_irq_vector(pdev, 0), bd_irq, 0, "brdrv-admin", bd) == 0);
	BCHECK(request_irq(pci_irq_vector(pdev, 1), bd_irq, 0, "brdrv-io", bd) == 0);

	u64 cap = readl(bd->regs) | (u64)readl(bd->regs + 4) << 32;
	bd->stride = 4u << ((cap >> 32) & 0xf);
	writel(0, bd->regs + 0x14);
	for (int i = 0; i < 200 && (readl(bd->regs + 0x1c) & 1); i++) msleep(5);
	BCHECK(!(readl(bd->regs + 0x1c) & 1));
	BCHECK(qalloc(&bd->admin, 0, 16) == 0);
	BCHECK(qalloc(&bd->io, 1, 16) == 0);
	pr_info("brdrv: admin queues at I/O address %#llx / %#llx (above 4 GiB: %s)\n", (unsigned long long)bd->admin.sq_dma, (unsigned long long)bd->admin.cq_dma, bd->admin.sq_dma >> 32 ? "yes" : "NO");
	BCHECK(bd->admin.sq_dma >> 32);
	writel(15 | 15 << 16, bd->regs + 0x24);
	writel(bd->admin.sq_dma, bd->regs + 0x28); writel(bd->admin.sq_dma >> 32, bd->regs + 0x2c);
	writel(bd->admin.cq_dma, bd->regs + 0x30); writel(bd->admin.cq_dma >> 32, bd->regs + 0x34);
	writel(1 | 6 << 16 | 4 << 20, bd->regs + 0x14);
	pr_info("brdrv: controller enable written, waiting for CSTS.RDY (jiffies %lu)\n", jiffies);
	for (int i = 0; i < 400 && !(readl(bd->regs + 0x1c) & 1); i++) msleep(5);
	pr_info("brdrv: CSTS %#x (jiffies %lu)\n", readl(bd->regs + 0x1c), jiffies);
	BCHECK(readl(bd->regs + 0x1c) & 1);

	dma_addr_t idbuf_dma;
	u8 *idbuf = dma_alloc_coherent(dev, 4096, &idbuf_dma, GFP_KERNEL);
	pr_info("brdrv: submitting Identify\n");
	r = submit(&bd->admin, 0x06, 0, idbuf_dma, 0, 1, 0, 0, 0);
	pr_info("brdrv: Identify status %d, vector 0 interrupts %lu, vendor %02x%02x, model \"%.20s\"\n", r, bd->irqs[0], idbuf[1], idbuf[0], idbuf + 24);
	BCHECK(r == 0 && bd->irqs[0] >= 1 && idbuf[0] == 0x36 && idbuf[1] == 0x1b);
	BCHECK(submit(&bd->admin, 0x05, 0, bd->io.cq_dma, 0, 1 | 15 << 16, 1 | 2 | 1 << 16, 0, 0) == 0);
	BCHECK(submit(&bd->admin, 0x01, 0, bd->io.sq_dma, 0, 1 | 15 << 16, 1 | 1 << 16, 0, 0) == 0);

	/* firmware: request_firmware, then the image goes to the device through a STREAMING mapping (bounce buffer) and comes back */
	const struct firmware *fw = NULL;
	r = request_firmware(&fw, "pomelo-bridge-test.fw", dev);
	BCHECK(r == 0);
	const struct firmware *missing = NULL;
	BCHECK(request_firmware(&missing, "pomelo-no-such-firmware.bin", dev) == -ENOENT);
	if (fw) {
		BCHECK(fw->size == 65536);
		u8 *src = kmalloc(fw->size, GFP_KERNEL), *dst = kzalloc(fw->size, GFP_KERNEL);
		memcpy(src, fw->data, fw->size);
		dma_addr_t sd = dma_map_single(dev, src, fw->size, DMA_TO_DEVICE);
		BCHECK(!dma_mapping_error(dev, sd));
		dma_addr_t list_dma; u64 *list = dma_alloc_coherent(dev, 4096, &list_dma, GFP_KERNEL);
		for (int i = 1; i < 16; i++) list[i - 1] = sd + i * 4096ull;
		r = submit(&bd->io, 0x01, 1, sd, list_dma, 0, 0, 127, 1);
		pr_info("brdrv: firmware image (%zu bytes) written through a streaming mapping at %#llx: status %d, vector 1 interrupts %lu\n", fw->size, (unsigned long long)sd, r, bd->irqs[1]);
		BCHECK(r == 0 && bd->irqs[1] >= 1);
		dma_unmap_single(dev, sd, fw->size, DMA_TO_DEVICE);
		dma_addr_t dd = dma_map_single(dev, dst, fw->size, DMA_FROM_DEVICE);
		for (int i = 1; i < 16; i++) list[i - 1] = dd + i * 4096ull;
		r = submit(&bd->io, 0x02, 1, dd, list_dma, 0, 0, 127, 1);
		BCHECK(r == 0);
		dma_unmap_single(dev, dd, fw->size, DMA_FROM_DEVICE);
		BCHECK(memcmp(dst, fw->data, fw->size) == 0);
		pr_info("brdrv: image read back through a FROM_DEVICE mapping: %s\n", memcmp(dst, fw->data, fw->size) ? "MISMATCH" : "identical");
		dma_free_coherent(dev, 4096, list, list_dma);
		kfree(src); kfree(dst);
		release_firmware(fw);
	}

	/* firmware shipped as NAME.zst (how every distribution packages linux-firmware) */
	const struct firmware *zfw = NULL;
	r = request_firmware(&zfw, "pomelo-zst-test.fw", dev);
	BCHECK(r == 0 && zfw && zfw->size == 65536);
	if (zfw && zfw->size == 65536) {
		static const char pat[] = "POMELO-ZST-TEST-0123456789\n";
		bool ok = true;
		for (size_t i = 0; i < zfw->size; i++) if (zfw->data[i] != pat[i % (sizeof pat - 1)]) { ok = false; break; }
		BCHECK(ok);
		pr_info("brdrv: NAME.zst firmware unpacked with the Linux zstd library: %zu bytes, content %s\n", zfw->size, ok ? "correct" : "WRONG");
		release_firmware(zfw);
	}

	/* struct page emulation (RX buffers of iwlwifi / rtw89 are whole pages) */
	struct page *pg = alloc_pages(GFP_KERNEL | __GFP_ZERO, 2);
	BCHECK(pg && page_address(pg));
	if (pg) {
		memset(page_address(pg), 0xa5, 16384);
		dma_addr_t pd = dma_map_page(dev, pg, 4096, 8192, DMA_TO_DEVICE);
		BCHECK(!dma_mapping_error(dev, pd));
		dma_unmap_page(dev, pd, 8192, DMA_TO_DEVICE);
		get_page(pg); put_page(pg);
		__free_pages(pg, 2);
		pr_info("brdrv: alloc_pages(order 2) + dma_map_page + page refcounts ok\n");
	}

	/* dma pool */
	struct dma_pool *pool = dma_pool_create("brdrv", dev, 64, 64, 0);
	void *blk[40]; dma_addr_t bh[40];
	int distinct = 1;
	for (int i = 0; i < 40; i++) {
		blk[i] = dma_pool_zalloc(pool, GFP_KERNEL, &bh[i]);
		BCHECK(blk[i] && !(bh[i] & 63));
		for (int j = 0; j < i; j++) if (bh[j] == bh[i]) distinct = 0;
	}
	BCHECK(distinct);
	for (int i = 0; i < 40; i++) dma_pool_free(pool, blk[i], bh[i]);
	dma_pool_destroy(pool);

	/* the rest of the compat layer iwlwifi/rtw use around the hardware: work, timers, completions */
	init_completion(&work_done); init_completion(&timer_done);
	INIT_WORK(&test_work, work_fn);
	schedule_work(&test_work);
	BCHECK(wait_for_completion_timeout(&work_done, HZ));
	timer_setup(&test_timer, timer_fn, 0);
	mod_timer(&test_timer, jiffies + msecs_to_jiffies(30));
	BCHECK(wait_for_completion_timeout(&timer_done, HZ));
	pr_info("brdrv: work item and timer ran\n");

	/* function-level reset through the Linux API: BARs and the MSI-X table come back, the interrupt still works */
	r = pci_reset_function(pdev);
	BCHECK(r == 0);
	BCHECK(readl(bd->regs + 8) == vs);
	BCHECK(!(readl(bd->regs + 0x1c) & 1));
	pci_set_master(pdev);
	memset(bd->admin.cq, 0, 16 * 16); bd->admin.tail = bd->admin.head = 0; bd->admin.phase = 1;
	writel(15 | 15 << 16, bd->regs + 0x24);
	writel(bd->admin.sq_dma, bd->regs + 0x28); writel(bd->admin.sq_dma >> 32, bd->regs + 0x2c);
	writel(bd->admin.cq_dma, bd->regs + 0x30); writel(bd->admin.cq_dma >> 32, bd->regs + 0x34);
	writel(1 | 6 << 16 | 4 << 20, bd->regs + 0x14);
	for (int i = 0; i < 400 && !(readl(bd->regs + 0x1c) & 1); i++) msleep(5);
	unsigned long before = bd->irqs[0];
	memset(idbuf, 0, 64);
	r = submit(&bd->admin, 0x06, 0, idbuf_dma, 0, 1, 0, 0, 0);
	pr_info("brdrv: after FLR: Identify status %d, vector 0 interrupts %lu -> %lu\n", r, before, bd->irqs[0]);
	BCHECK(r == 0 && bd->irqs[0] > before && idbuf[0] == 0x36);

	dma_free_coherent(dev, 4096, idbuf, idbuf_dma);
	return 0;
}

static void bd_remove(struct pci_dev *pdev)
{
	struct bd *b = pci_get_drvdata(pdev);
	struct device *dev = &pdev->dev;
	if (!b) return;
	writel(0, b->regs + 0x14);
	free_irq(pci_irq_vector(pdev, 0), b);
	free_irq(pci_irq_vector(pdev, 1), b);
	pci_free_irq_vectors(pdev);
	dma_free_coherent(dev, b->admin.depth * 64, b->admin.sq, b->admin.sq_dma);
	dma_free_coherent(dev, b->admin.depth * 16, b->admin.cq, b->admin.cq_dma);
	dma_free_coherent(dev, b->io.depth * 64, b->io.sq, b->io.sq_dma);
	dma_free_coherent(dev, b->io.depth * 16, b->io.cq, b->io.cq_dma);
	pci_release_regions(pdev);
	pci_disable_device(pdev);
	pr_info("brdrv: removed (interrupts: vec0 %lu vec1 %lu)\n", b->irqs[0], b->irqs[1]);
	kfree(b);
	bd = NULL;
}

static const struct pci_device_id bd_ids[] = { { PCI_DEVICE(0x1b36, 0x0010) }, { 0 } };
static struct pci_driver bd_driver = { .name = "brdrv", .id_table = bd_ids, .probe = bd_probe, .remove = bd_remove };

extern void ksvc_pci_stats(char *out, size_t n);
int brdrv_run(void)
{
	char st[300];
	pci_register_driver(&bd_driver);
	ksvc_pci_stats(st, sizeof st);
	pr_info("brdrv: %s\n", st);
	pci_unregister_driver(&bd_driver);
	pr_info("brdrv: %s\n", fails ? "FAILED" : "all checks passed");
	return fails;
}
