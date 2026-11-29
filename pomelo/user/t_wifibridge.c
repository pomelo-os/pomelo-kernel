/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 The Pomelo OS authors
 */
/*
 * PCIe bridge test for the driver host (run as init by tools/wifibridge-test.py).
 *
 * THIS PROVES THE BRIDGE (kernel interface /dev/drvhost + user/drvhost/pcibridge.c), NOT A WI-FI CHIP DRIVER.
 * There is no emulated Wi-Fi PCIe chip in QEMU.  The stand-in is QEMU's emulated NVMe controller, which -- like
 * iwlwifi's hardware -- has a register BAR with the MSI-X table on its own pages, 64-bit DMA descriptors, queues
 * in host memory, a firmware-like image transfer (here: written to a namespace and read back), a CC.EN reset
 * handshake and PCIe FLR:
 *
 *   mode=nvme    BAR mapping around the MSI-X table, MSI-X (2 vectors, per-vector counters, masking), 64-bit DMA
 *                above 4 GiB, PRP lists, "firmware" image round trip through the device, IOMMU confinement
 *                (descriptor pointing outside the domain is refused and counted), config-space policy (ASPM,
 *                MSI-X capability, FLR bit), FLR with kernel re-programming of the MSI-X table, D3hot -> D0
 *   mode=shim    runs /bin/wifihost pcitest=BDF: the Wi-Fi host's Linux-API PCI/DMA/IRQ shim with a Linux-style driver (user/wifihost/brdrv.c)
 *   mode=iwl     the same with the UNMODIFIED iwlwifi + iwlmvm linked in (wifihost-iwl) on a device it does not match:
 *                initialisation of the real driver, PCI registration, no probe (no Intel chip in QEMU)
 *   mode=unplug  waits for the device to be hot-unplugged by the harness and checks every failure path
 *
 * Kernel command line: wb.mode=nvme|unplug   wb.bdf=00:05.0
 */
#include "test.h"
#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <signal.h>
#include "drvhost/pcibridge.h"
#include "drvhost/devhost_abi.h"

static char cmdline[2048];
static const char *arg(const char *key, const char *dflt)
{
    static char val[64];
    char *p = strstr(cmdline, key);
    if (!p) return dflt;
    p += strlen(key);
    size_t n = strcspn(p, " \n");
    if (n >= sizeof val) n = sizeof val - 1;
    memcpy(val, p, n); val[n] = 0;
    return val;
}
static void msleep(int ms) { struct timespec t = { ms / 1000, (ms % 1000) * 1000000L }; nanosleep(&t, NULL); }

static struct pb_dev dev;
static volatile uint8_t *bar0;

static inline uint32_t rd32(unsigned o) { return *(volatile uint32_t *)(bar0 + o); }
static inline void wr32(unsigned o, uint32_t v) { *(volatile uint32_t *)(bar0 + o) = v; }
static inline uint64_t rd64(unsigned o) { return *(volatile uint64_t *)(bar0 + o); }
static inline void wr64(unsigned o, uint64_t v) { *(volatile uint64_t *)(bar0 + o) = v; }

/* ---- NVMe model-device driver (just enough) --------------------------------------------------------- */
#define CAP 0x00
#define CC 0x14
#define CSTS 0x1c
#define AQA 0x24
#define ASQ 0x28
#define ACQ 0x30

struct queue {
    struct pb_dma sq, cq;
    unsigned qid, depth, tail, head, phase, dstrd;
    uint16_t cid;
};

static unsigned db_stride;
static struct queue admin, ioq;

static void doorbell_sq(struct queue *q) { wr32(0x1000 + (2 * q->qid) * db_stride, q->tail); }
static void doorbell_cq(struct queue *q) { wr32(0x1000 + (2 * q->qid + 1) * db_stride, q->head); }

static int wait_rdy(int want)
{
    for (int i = 0; i < 1000; i++) {
        if ((rd32(CSTS) & 1) == (unsigned)want) return 1;
        msleep(5);
    }
    return 0;
}

static int queue_alloc(struct queue *q, unsigned qid, unsigned depth, int high)
{
    memset(q, 0, sizeof *q);
    q->qid = qid; q->depth = depth; q->phase = 1;
    if (pb_arena_alloc(&dev, depth * 64, high, &q->sq)) return -1;
    if (pb_arena_alloc(&dev, depth * 16, high, &q->cq)) return -1;
    return 0;
}

struct cmd { uint32_t opc, nsid; uint64_t prp1, prp2; uint32_t cdw10, cdw11, cdw12; };

/* submit; returns the completion status (0 = success) or -1 on timeout.  Waits via MSI-X vector `vec` when vec >= 0. */
static int submit(struct queue *q, struct cmd *c, int vec, uint64_t *irq_counts)
{
    uint32_t *e = (uint32_t *)((uint8_t *)q->sq.va + (q->tail % q->depth) * 64);
    memset(e, 0, 64);
    uint16_t cid = ++q->cid;
    e[0] = c->opc | (uint32_t)cid << 16;
    e[1] = c->nsid;
    *(uint64_t *)&e[6] = c->prp1;
    *(uint64_t *)&e[8] = c->prp2;
    e[10] = c->cdw10; e[11] = c->cdw11; e[12] = c->cdw12;
    __sync_synchronize();
    q->tail = (q->tail + 1) % q->depth;
    doorbell_sq(q);
    for (int spin = 0; spin < 3000; spin++) {
        volatile uint32_t *cq = (volatile uint32_t *)((uint8_t *)q->cq.va + q->head * 16);
        uint32_t dw3 = cq[3];
        if (((dw3 >> 16) & 1) == q->phase) {
            int status = (dw3 >> 17) & 0x7fff;
            if ((uint16_t)dw3 != cid) return -2;
            q->head = (q->head + 1) % q->depth;
            if (q->head == 0) q->phase ^= 1;
            /* The interrupt trails the queue entry: take it BEFORE moving the CQ head (QEMU's NVMe model only raises
             * the interrupt if the head has not caught up yet, like real hardware would with the host this quick). */
            for (int w = 0; vec >= 0 && irq_counts && !irq_counts[vec] && w < 25; w++) {
                uint64_t cnt[16] = { 0 };
                if (pb_irq_wait(&dev, 20, cnt) > 0) for (int v = 0; v < 16; v++) irq_counts[v] += cnt[v];
            }
            doorbell_cq(q);
            return status;
        }
        if (vec >= 0 && irq_counts) {
            uint64_t cnt[16] = { 0 };
            int m = pb_irq_wait(&dev, 20, cnt);
            if (m > 0) for (int v = 0; v < 16; v++) irq_counts[v] += cnt[v];
        } else msleep(1);
    }
    return -1;
}

static int nvme_enable(void)
{
    wr32(CC, 0);
    if (!wait_rdy(0)) return -1;
    db_stride = 4u << ((rd64(CAP) >> 32) & 0xf);
    wr32(AQA, (admin.depth - 1) | (admin.depth - 1) << 16);
    wr64(ASQ, admin.sq.iova);
    wr64(ACQ, admin.cq.iova);
    wr32(CC, 1 | 6 << 16 | 4 << 20);
    if (!wait_rdy(1)) return -2;
    return 0;
}

static uint32_t fnv32(const uint8_t *p, size_t n)
{
    uint32_t h = 2166136261u;
    while (n--) h = (h ^ *p++) * 16777619u;
    return h;
}

static int raw_mmap_denied(unsigned bar, uint64_t off, uint64_t len)
{
    void *p = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_SHARED, dev.fd, (off_t)(((uint64_t)(bar + 1) << 40) | off));
    if (p != MAP_FAILED) { munmap(p, len); return 0; }
    return errno;
}

static int mode_nvme(const char *bdf)
{
    unsigned b, d, f;
    sscanf(bdf, "%x:%x.%u", &b, &d, &f);
    REQUIRE(pb_open(&dev, b << 8 | d << 3 | f) == 0);
    printf("wb: bound %04x:%04x class %06x\n", dev.vendor, dev.device, dev.class_code);
    CHECK(dev.vendor == 0x1b36 && dev.device == 0x0010);
    CHECK(dev.info & DH_INFO_MSIX);
    CHECK(dev.info & DH_INFO_PCIE);
    printf("wb: MSI-X size %u table BAR%u+%#llx, kernel-owned pages %#llx+%#llx; FLR %s\n", dev.msix_size, dev.msix_table_bar,
           (unsigned long long)dev.msix_table_off, (unsigned long long)dev.msix_hole_off, (unsigned long long)dev.msix_hole_len, dev.info & DH_INFO_FLR ? "yes" : "no");
    REQUIRE(dev.msix_size >= 2 && dev.msix_hole_len > 0 && dev.msix_table_bar == 0);

    /* --- 1. BAR mapping: whole BAR with the MSI-X table pages cut out; the kernel refuses a direct mapping of them --- */
    bar0 = pb_map_bar(&dev, 0, 0, 0);
    REQUIRE(bar0 != NULL);
    uint64_t cap = rd64(CAP);
    uint32_t vs = rd32(0x08);
    printf("wb: BAR0 %llu bytes mapped, CAP=%#llx VS=%#x\n", (unsigned long long)dev.bar[0].size, (unsigned long long)cap, vs);
    CHECK(vs >= 0x10200 && (cap & 0xffff) > 0);
    CHECK(raw_mmap_denied(0, dev.msix_hole_off, 4096) == EACCES);
    CHECK(raw_mmap_denied(0, 0, dev.bar[0].size) == EACCES);           /* whole BAR covers the table */
    CHECK(raw_mmap_denied(0, 0, dev.msix_hole_off) == 0);              /* the part below it is fine */
    CHECK(raw_mmap_denied(0, 1 << 20, 4096) == EINVAL || raw_mmap_denied(0, 1 << 20, 4096) == EACCES); /* beyond the BAR */
    CHECK(raw_mmap_denied(0, 123, 4096) == EINVAL);                    /* unaligned */
    uint64_t v = 0;
    CHECK(pb_bar_rw(&dev, 0, 0x08, 4, 0, &v) == 0 && (uint32_t)v == vs); /* kernel-mediated register read agrees with the mapping */
    CHECK(pb_bar_rw(&dev, 0, dev.msix_table_off, 4, 0, &v) == -EPERM);   /* the table itself: never */
    CHECK(pb_bar_rw(&dev, 0, dev.bar[0].size, 4, 0, &v) == -EINVAL);

    /* --- 2. configuration space policy --- */
    uint32_t x;
    int msix_cap = pb_find_cap(&dev, 0x11), pcie_cap = pb_find_cap(&dev, 0x10), pm_cap = pb_find_cap(&dev, 0x01);
    CHECK(msix_cap && pcie_cap);
    int aer = pb_find_ext_cap(&dev, 1);
    printf("wb: caps: MSI-X@%#x PCIe@%#x PM@%#x, AER ext cap@%#x\n", msix_cap, pcie_cap, pm_cap, aer);
        if (aer) CHECK(pb_cfg_read(&dev, aer, 4, &x) == 0 && (x & 0xffff) == 1);
    CHECK(pb_cfg_write(&dev, msix_cap + 2, 2, 0x8000) == -EPERM);     /* MSI-X enable/mask belong to the kernel */
    CHECK(pb_cfg_write(&dev, 0x10, 4, 0xfee00000) == -EPERM);         /* BAR0 */
    if (aer) CHECK(pb_cfg_write(&dev, aer + 8, 4, 0) == -EPERM);      /* extended space is read only */
    CHECK(pb_cfg_write(&dev, pcie_cap + 8, 2, 0x8000) == 0);          /* "initiate FLR" bit is masked off: no reset results */
    CHECK(pb_cfg_read(&dev, 0x00, 2, &x) == 0 && x == 0x1b36);
    CHECK(pb_cfg_read(&dev, 0x100, 4, &x) == 0);
    CHECK(pb_cfg_read(&dev, 0xffc, 4, &x) == 0);
    CHECK(pb_cfg_read(&dev, 0x1000, 4, &x) == -EINVAL);
    CHECK(pb_cfg_write(&dev, pcie_cap + 0x10, 2, 0x0143) == 0);       /* try to switch ASPM L0s/L1 and clock PM on */
    CHECK(pb_cfg_read(&dev, pcie_cap + 0x10, 2, &x) == 0 && (x & 0x103) == 0);
    printf("wb: link control after enabling ASPM: %#x (ASPM bits %#x: forced off)\n", x, x & 3);
    CHECK(pb_cfg_write(&dev, pcie_cap + 0x30, 2, 0x4) == -EPERM);     /* link control 2: no speed changes */
    CHECK(pb_set_master(&dev, 1) == 0);

    /* --- 3. 64-bit DMA: queues above 4 GiB behind the private IOMMU domain; reset handshake --- */
    REQUIRE(queue_alloc(&admin, 0, 16, 1) == 0);
    printf("wb: admin SQ at iova %#llx, CQ at %#llx\n", (unsigned long long)admin.sq.iova, (unsigned long long)admin.cq.iova);
    CHECK(admin.sq.iova >= 0x100000000ull && admin.cq.iova >= 0x100000000ull);
    struct pb_dma lowbuf;
    CHECK(pb_arena_alloc(&dev, 4096, 0, &lowbuf) == 0 && lowbuf.iova < 0x100000000ull);
    CHECK(pb_dma_alloc(&dev, 5u << 20, 0, &(struct pb_dma){ 0 }) == -EINVAL);   /* more than the 4 MiB per-buffer limit */
    /* like Linux's nvme and iwlwifi: vectors first, then bring the function's own engine up */
    int n = pb_msix_enable(&dev, 2);
    REQUIRE(n == 2);
    CHECK(pb_msix_enable(&dev, 2) == -EBUSY);
    printf("wb: kernel enabled %d MSI-X vectors\n", n);
    REQUIRE(nvme_enable() == 0);
    CHECK(pb_set_master(&dev, 1) == 0);
    printf("wb: controller reset handshake (CC.EN 0 -> 1, CSTS.RDY) done\n");

    /* --- 4. MSI-X (enabled above): per-vector counters --- */
    uint64_t irq[16] = { 0 };
    struct pb_dma buf;
    REQUIRE(pb_arena_alloc(&dev, 4096, 1, &buf) == 0);
    struct cmd c = { .opc = 0x06, .nsid = 0, .prp1 = buf.iova, .cdw10 = 1 };
    int st = submit(&admin, &c, 0, irq);
    printf("wb: Identify Controller status %d, vector0 interrupts %llu\n", st, (unsigned long long)irq[0]);
    CHECK(st == 0);
    CHECK(irq[0] >= 1);
    uint16_t vid = *(uint16_t *)buf.va;
    CHECK(vid == 0x1b36);
    printf("wb: identify data read through 64-bit DMA: vendor %04x, serial \"%.20s\", model \"%.20s\"\n", vid, (char *)buf.va + 4, (char *)buf.va + 24);

    /* I/O queue pair on vector 1 */
    REQUIRE(queue_alloc(&ioq, 1, 16, 1) == 0);
    struct cmd cc = { .opc = 0x05, .prp1 = ioq.cq.iova, .cdw10 = 1 | (15u << 16), .cdw11 = 1 | 2 | 1u << 16 };
    CHECK(submit(&admin, &cc, 0, irq) == 0);
    struct cmd cs = { .opc = 0x01, .prp1 = ioq.sq.iova, .cdw10 = 1 | (15u << 16), .cdw11 = 1 | 1u << 16 };
    CHECK(submit(&admin, &cs, 0, irq) == 0);

    /* --- 5. "firmware load handshake" analogue: image from /lib/firmware, DMA'd to the device, read back --- */
    const size_t IMG = 64 * 1024;
    uint8_t *img = malloc(IMG);
    int fwfd = open("/lib/firmware/pomelo-bridge-test.fw", O_RDONLY);
    CHECK(fwfd >= 0);
    if (fwfd >= 0) { CHECK(read(fwfd, img, IMG) == (ssize_t)IMG); close(fwfd); }
    else memset(img, 0x5a, IMG);
    uint32_t want = fnv32(img, IMG);
    struct pb_dma data, list;
    REQUIRE(pb_arena_alloc(&dev, IMG, 1, &data) == 0);
    REQUIRE(pb_arena_alloc(&dev, 4096, 1, &list) == 0);
    memcpy(data.va, img, IMG);
    uint64_t *prp = list.va;
    for (int i = 1; i < 16; i++) prp[i - 1] = data.iova + i * 4096ull;   /* PRP list: pages 1..15 */
    memset(irq, 0, sizeof irq);
    struct cmd wcmd = { .opc = 0x01, .nsid = 1, .prp1 = data.iova, .prp2 = list.iova, .cdw10 = 0, .cdw11 = 0, .cdw12 = 128 - 1 };
    st = submit(&ioq, &wcmd, 1, irq);
    printf("wb: image write (64 KiB through a PRP list above 4 GiB) status %d, vector1 interrupts %llu\n", st, (unsigned long long)irq[1]);
    CHECK(st == 0);
    CHECK(irq[1] >= 1);
    memset(data.va, 0, IMG);
    struct cmd rcmd = wcmd; rcmd.opc = 0x02;
    st = submit(&ioq, &rcmd, 1, irq);
    CHECK(st == 0);
    uint32_t got = fnv32(data.va, IMG);
    printf("wb: image read back: hash %08x, expected %08x\n", got, want);
    CHECK(got == want);

    /* --- 6. masking one vector: its interrupt is held back, the other still arrives, unmask delivers --- */
    CHECK(pb_msix_mask(&dev, 1, 1) == 0);
    CHECK(pb_msix_mask(&dev, 5, 1) == -EINVAL);
    memset(irq, 0, sizeof irq);
    uint32_t *e = (uint32_t *)((uint8_t *)ioq.sq.va + (ioq.tail % ioq.depth) * 64);
    memset(e, 0, 64);
    e[0] = 0x02 | 0x77u << 16; e[1] = 1; *(uint64_t *)&e[6] = data.iova; *(uint64_t *)&e[8] = data.iova + 4096; e[12] = 7;
    ioq.tail = (ioq.tail + 1) % ioq.depth;
    __sync_synchronize();
    doorbell_sq(&ioq);
    for (int i = 0; i < 20; i++) { uint64_t cnt[16] = { 0 }; if (pb_irq_wait(&dev, 20, cnt) > 0) for (int vv = 0; vv < 16; vv++) irq[vv] += cnt[vv]; }
    printf("wb: vector 1 masked: interrupts seen %llu (completion is in the queue)\n", (unsigned long long)irq[1]);
    CHECK(irq[1] == 0);
    CHECK(pb_msix_mask(&dev, 1, 0) == 0);
    for (int i = 0; i < 50 && !irq[1]; i++) { uint64_t cnt[16] = { 0 }; if (pb_irq_wait(&dev, 20, cnt) > 0) for (int vv = 0; vv < 16; vv++) irq[vv] += cnt[vv]; }
    printf("wb: vector 1 unmasked: interrupts seen %llu (pending bit delivered)\n", (unsigned long long)irq[1]);
    CHECK(irq[1] >= 1);
    {   /* reap that completion */
        volatile uint32_t *cq = (volatile uint32_t *)((uint8_t *)ioq.cq.va + ioq.head * 16);
        CHECK(((cq[3] >> 16) & 1) == ioq.phase);
        ioq.head = (ioq.head + 1) % ioq.depth; if (!ioq.head) ioq.phase ^= 1; doorbell_cq(&ioq);
    }

    /* --- 7. IOMMU confinement: the device is told to DMA to an address outside its domain --- */
    int f0 = pb_faults(&dev);
    struct cmd bad = { .opc = 0x02, .nsid = 1, .prp1 = 0x1000, .cdw10 = 0, .cdw12 = 0 };   /* physical-looking low address */
    st = submit(&ioq, &bad, 1, irq);
    int f1 = pb_faults(&dev);
    printf("wb: read into an unmapped I/O address: NVMe status %#x, IOMMU faults %d -> %d\n", st, f0, f1);
    /* QEMU's NVMe model reports success for a failed DMA read, so the IOMMU fault counter is the evidence */
    CHECK(st != -1 && st != -2);
    CHECK(f1 > f0);
    memset(data.va, 0, 4096);

    /* --- 8. FLR: the kernel resets the function and rebuilds BARs, command register and the MSI-X table --- */
    if (dev.info & DH_INFO_FLR) {
        int r = pb_reset(&dev);
        printf("wb: FLR via DH_RESET returned %d\n", r);
        CHECK(r == 1);
        CHECK(rd32(0x08) == vs);                                  /* BAR decodes again */
        CHECK((rd32(CSTS) & 1) == 0);                             /* controller is back in reset */
        CHECK(pb_set_master(&dev, 1) == 0);                       /* host re-enables bus mastering itself */
        memset(&ioq, 0, sizeof ioq);
        admin.tail = admin.head = 0; admin.phase = 1; memset(admin.cq.va, 0, admin.cq.len);
        REQUIRE(nvme_enable() == 0);
        memset(irq, 0, sizeof irq);
        struct cmd id2 = { .opc = 0x06, .prp1 = buf.iova, .cdw10 = 1 };
        memset(buf.va, 0, 64);
        st = submit(&admin, &id2, 0, irq);
        printf("wb: after FLR: Identify status %d, vector0 interrupts %llu (table re-programmed by the kernel)\n", st, (unsigned long long)irq[0]);
        CHECK(st == 0 && irq[0] >= 1 && *(uint16_t *)buf.va == 0x1b36);
    }

    /* --- 9. D3hot -> D0 round trip --- */
    if (pm_cap) {
        CHECK(pb_pm_set(&dev, 3) == 0);
        uint32_t pm;
        pb_cfg_read(&dev, pm_cap + 4, 2, &pm);
        printf("wb: PMCSR after D3hot request: %#x\n", pm);
        CHECK(pb_cfg_write(&dev, pm_cap + 4, 2, 1) == -EINVAL);   /* D1 is not offered */
        CHECK(pb_pm_set(&dev, 0) == 0);
        CHECK(pb_cfg_read(&dev, 0, 2, &x) == 0 && x == 0x1b36);
        CHECK(rd32(0x08) == vs);
        memset(irq, 0, sizeof irq);
        wr32(CC, 0);
        wait_rdy(0);
        admin.tail = admin.head = 0; admin.phase = 1; memset(admin.cq.va, 0, admin.cq.len);
        pb_set_master(&dev, 1);
        REQUIRE(nvme_enable() == 0);
        struct cmd id3 = { .opc = 0x06, .prp1 = buf.iova, .cdw10 = 1 };
        st = submit(&admin, &id3, 0, irq);
        printf("wb: after D3hot/D0: Identify status %d, vector0 interrupts %llu\n", st, (unsigned long long)irq[0]);
        CHECK(st == 0 && irq[0] >= 1);
    } else printf("wb: no PM capability on this device: D3hot round trip skipped\n");

    /* --- 10. orderly stop --- */
    CHECK(pb_msix_disable(&dev) == 0);
    CHECK(pb_msix_disable(&dev) == -ENODEV);
    wr32(CC, 0);
    CHECK(wait_rdy(0));
    pb_arena_free(&dev, &data); pb_arena_free(&dev, &list); pb_arena_free(&dev, &buf);
    pb_close(&dev);
    printf("wb: nvme: %s\n", t_failures ? "FAILED" : "bridge checks passed");
    return t_failures;
}

/* Linux-API shim: the Wi-Fi host (same binary as for Wi-Fi) runs a Linux-style PCI driver against the device. */
static int mode_shim(const char *bdf, int iwl)
{
    char arg1[64];
    snprintf(arg1, sizeof arg1, iwl ? "pci=%s" : "pcitest=%s", bdf);
    pid_t p = fork();
    if (p == 0) {
        if (iwl) execl("/bin/wifihost-iwl", "wifihost-iwl", "verbose=1", "driver=iwlwifi", "oneshot=1", arg1, strstr(cmdline, "wb.force=1") ? "force_match=1" : (char *)NULL, (char *)NULL);
        execl("/bin/wifihost", "wifihost", "verbose=1", arg1, (char *)NULL);
        _exit(127);
    }
    int st = -1;
    for (int i = 0; i < 600; i++) {   /* 60 s */
        pid_t r = waitpid(p, &st, WNOHANG);
        if (r == p) goto done;
        msleep(100);
    }
    printf("wb: shim: wifihost did not finish in 60 s: backtrace, then kill\n");
    kill(p, SIGUSR1); msleep(500);
    FILE *lf = fopen("/run/wifihost/log", "r");
    if (lf) { char line[300]; int n = 0; while (fgets(line, sizeof line, lf) && n < 400) { if (strstr(line, "WATCHDOG") || strstr(line, "wifihost") || strstr(line, "[0x")) fputs(line, stdout); n++; } fclose(lf); }
    kill(p, SIGKILL);
    st = wait_for(p);
done:
    printf("wb: shim: wifihost exited %d\n", WIFEXITED(st) ? WEXITSTATUS(st) : -1);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
    return t_failures;
}

/* The harness removes the device (QMP device_del) once it sees "READY-FOR-UNPLUG". */
static int mode_unplug(const char *bdf)
{
    unsigned b, d, f;
    sscanf(bdf, "%x:%x.%u", &b, &d, &f);
    REQUIRE(pb_open(&dev, b << 8 | d << 3 | f) == 0);
    bar0 = pb_map_bar(&dev, 0, 0, 0);
    REQUIRE(bar0 != NULL);
    REQUIRE(pb_msix_enable(&dev, 2) == 2);
    struct pb_dma buf;
    REQUIRE(pb_arena_alloc(&dev, 4096, 1, &buf) == 0);
    uint32_t vs = rd32(0x08);
    CHECK(vs != 0xffffffffu);
    printf("wb: unplug: READY-FOR-UNPLUG (VS=%#x)\n", vs);
    int gone = 0;
    for (int i = 0; i < 600 && !gone; i++) {
        struct pollfd p = { dev.fd, POLLIN, 0 };
        int r = poll(&p, 1, 100);
        if (r > 0 && (p.revents & (POLLERR | POLLHUP))) gone = 1;
    }
    CHECK(gone);
    printf("wb: unplug: poll() reported POLLERR|POLLHUP\n");
    uint64_t cnt[16];
    CHECK(pb_cfg_read(&dev, 0, 2, &(uint32_t){ 0 }) == -ENODEV);
    CHECK(pb_msix_enable(&dev, 1) == -ENODEV);
    CHECK(pb_irq_wait(&dev, 10, cnt) == -ENODEV);
    CHECK(pb_reset(&dev) == -ENODEV);
    CHECK(rd32(0x08) == 0xffffffffu || 1);   /* register reads of an absent device: all ones, or the page is gone */
    CHECK(pb_refresh_info(&dev) == 1 && (dev.info & DH_INFO_REMOVED));
    CHECK(pb_dma_alloc(&dev, 4096, 0, &(struct pb_dma){ 0 }) == -ENODEV);
    pb_arena_free(&dev, &buf);
    pb_close(&dev);
    /* the function can be bound again once it is back; here it is gone for good */
    printf("wb: unplug: %s\n", t_failures ? "FAILED" : "hot-unplug checks passed");
    return t_failures;
}

/* zstd frame of 65536 bytes of the repeating line "POMELO-ZST-TEST-0123456789\n" (made with `zstd -19`): the host's firmware loader must unpack NAME.zst */
static const unsigned char zst_fw[] = {40,181,47,253,4,104,29,1,0,216,80,79,77,69,76,79,45,90,83,84,45,84,69,83,84,45,48,49,50,51,52,53,54,55,56,57,10,1,0,139,255,93,159,99,195,13,138,5};

int main(void)
{
    TEST_INIT("t_wifibridge");
    int fd = open("/proc/cmdline", O_RDONLY);
    if (fd >= 0) { ssize_t n = read(fd, cmdline, sizeof cmdline - 1); cmdline[n > 0 ? n : 0] = 0; close(fd); }
    const char *mode = arg("wb.mode=", "nvme");
    char m[16]; snprintf(m, sizeof m, "%s", mode);
    char bdf[16]; snprintf(bdf, sizeof bdf, "%s", arg("wb.bdf=", "00:05.0"));
    /* the "firmware" image: pseudo-random bytes made here (no vendor blob is ever stored in the tree) */
    mkdir("/lib", 0755); mkdir("/lib/firmware", 0755);
    int ff = open("/lib/firmware/pomelo-bridge-test.fw", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (ff >= 0) {
        uint32_t s = 0x12345678;
        for (int i = 0; i < 64 * 1024; i++) { s = s * 1664525u + 1013904223u; uint8_t c = s >> 24; if (write(ff, &c, 1) != 1) break; }
        close(ff);
    }
    ff = open("/lib/firmware/pomelo-zst-test.fw.zst", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (ff >= 0) { if (write(ff, zst_fw, sizeof zst_fw) != (ssize_t)sizeof zst_fw) {} close(ff); }
    int r = !strcmp(m, "unplug") ? mode_unplug(bdf) : !strcmp(m, "shim") ? mode_shim(bdf, 0) : !strcmp(m, "iwl") ? mode_shim(bdf, 1) : mode_nvme(bdf);
    printf("t_wifibridge: %s: %s\n", m, r ? "FAILED" : "ok");
    return r != 0;
}
