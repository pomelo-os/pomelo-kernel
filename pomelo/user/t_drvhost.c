/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/*
 * Driver-host tests (run as init by tools/drvhost-test.py).  Kernel command line:
 *   drvhost.mode=net|crash|dma|iso   drvhost.bdf=00:04.0   net.host=<port>
 * net:   start the e1000 host (unmodified Linux driver), run t_net through it.
 * crash: kill -9 the host in the middle of a TCP download, check the kernel and
 *        the stack, start the host again and transfer both ways.
 * dma:   program the e1000 directly through /dev/drvhost and prove its DMA is
 *        confined to the buffers the host was given.
 * iso:   check the kernel interface refuses what it must (bad requests,
 *        config space writes outside the whitelist, second bind, mmap abuse).
 */
#include "test.h"
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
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
static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec / 1e9; }

static int use_ko;
static size_t up_bytes = 2u << 20;

static pid_t start_host(const char *bdf)
{
    pid_t p = fork();
    if (p == 0) {
        if (use_ko) /* the generic host loads the prebuilt module at run time */
            execl("/bin/drvhost", "drvhost", "-m", "/lib/modules/e1000.ko", bdf, "copybreak=128", (char *)NULL);
        char prm[64];
        snprintf(prm, sizeof prm, "%s", arg("drvhost.param=", "debug=-1")); /* name=value for the driver, e.g. InterruptThrottleRate=0 */
        if (strstr(cmdline, "drvhost.spin=1")) execl("/bin/e1000_host", "e1000_host", "-s", bdf, prm, (char *)NULL);
        execl("/bin/e1000_host", "e1000_host", bdf, prm, (char *)NULL);
        _exit(127);
    }
    return p;
}

static int file_has(const char *path, const char *needle, int min_lines)
{
    FILE *f = fopen(path, "r");
    char l[256];
    int lines = 0, found = needle == NULL;
    while (f && fgets(l, sizeof l, f)) { lines++; if (needle && strstr(l, needle)) found = 1; }
    if (f) fclose(f);
    return found && lines >= min_lines;
}
static int wait_nic(void) { for (int i = 0; i < 400; i++) { if (file_has("/proc/net/dev", "eth0", 0)) return 0; msleep(50); } return -1; }
static int wait_address(void) { for (int i = 0; i < 400; i++) { if (file_has("/proc/net/route", NULL, 2)) return 0; msleep(50); } return -1; }

static uint64_t fnv(uint64_t h, const unsigned char *p, size_t n) { while (n--) { h ^= *p++; h *= 0x100000001b3ULL; } return h; }
static int read_full(int fd, void *b, size_t n) { size_t g = 0; while (g < n) { ssize_t r = read(fd, (char *)b + g, n - g); if (r <= 0) return -1; g += r; } return 0; }

static int connect_host(int port)
{
    int c = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(port) };
    inet_pton(AF_INET, "10.0.2.2", &a.sin_addr);
    if (connect(c, (void *)&a, sizeof a) != 0) { close(c); return -1; }
    return c;
}

/* One conversation: download everything the server sends (hash it), upload 2 MiB. */
static int transfer(int port, size_t stop_after, pid_t kill_pid, const char *tag)
{
    int c = connect_host(port);
    if (c < 0) { printf("%s: connect failed\n", tag); return -1; }
    char g[8];
    if (read_full(c, g, 8) || memcmp(g, "HOSTHELO", 8)) { printf("%s: bad greeting\n", tag); close(c); return -1; }
    if (write(c, "POMELO!!", 8) != 8) { close(c); return -1; }
    uint32_t want;
    if (read_full(c, &want, 4)) { close(c); return -1; }
    static unsigned char buf[65536];
    uint64_t h = 0xcbf29ce484222325ULL;
    size_t total = 0;
    double t0 = now();
    while (total < want) {
        ssize_t n = read(c, buf, sizeof buf);
        if (n <= 0) break;
        h = fnv(h, buf, n); total += n;
        if (stop_after && total >= stop_after) {
            printf("%s: killing the driver host (pid %d) after %zu bytes\n", tag, (int)kill_pid, total);
            kill(kill_pid, SIGKILL);
            close(c);
            return 1;
        }
    }
    double dt = now() - t0;
    printf("%s: RECV %zu %llx\n", tag, total, (unsigned long long)h);
    printf("%s: download %.2f MiB/s\n", tag, total / 1048576.0 / dt);
    h = 0xcbf29ce484222325ULL;
    size_t sent = 0;
    t0 = now();
    while (sent < up_bytes) {
        for (int i = 0; i < 65536; i++) buf[i] = (i * 131 + sent / 65536 * 7) & 0xff;
        h = fnv(h, buf, 65536);
        if (write(c, buf, 65536) != 65536) break;
        sent += 65536;
    }
    shutdown(c, SHUT_WR);
    dt = now() - t0;
    char done[4] = { 0 };
    read_full(c, done, 4);
    printf("%s: SENT %zu %llx\n", tag, sent, (unsigned long long)h);
    printf("%s: upload %.2f MiB/s\n", tag, sent / 1048576.0 / dt);
    close(c);
    return total == want && sent == up_bytes && !memcmp(done, "DONE", 4) ? 0 : -1;
}

static int mode_net(const char *bdf)
{
    pid_t host = start_host(bdf);
    REQUIRE(host > 0);
    CHECK(wait_nic() == 0);
    pid_t t = fork();
    if (t == 0) { execl("/bin/t_net", "t_net", (char *)NULL); _exit(127); }
    int st = 0;
    waitpid(t, &st, 0);
    printf("t_drvhost: t_net exit %d\n", WIFEXITED(st) ? WEXITSTATUS(st) : -1);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
    kill(host, SIGTERM);
    waitpid(host, &st, 0);
    printf("t_drvhost: host exit %d\n", WIFEXITED(st) ? WEXITSTATUS(st) : -1);
    return t_failures;
}

static int loopback_udp(void)
{
    int a = socket(AF_INET, SOCK_DGRAM, 0), b = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in sa = { .sin_family = AF_INET, .sin_port = htons(9099), .sin_addr.s_addr = htonl(0x7f000001) };
    char r[8] = { 0 };
    int ok = bind(b, (void *)&sa, sizeof sa) == 0 && sendto(a, "ping", 4, 0, (void *)&sa, sizeof sa) == 4 && recv(b, r, 8, MSG_DONTWAIT) == 4;
    close(a); close(b);
    return ok && !memcmp(r, "ping", 4);
}

static int mode_crash(const char *bdf, int port)
{
    pid_t h1 = start_host(bdf);
    CHECK(wait_nic() == 0 && wait_address() == 0);
    printf("crash: host 1 serving, address configured\n");
    int r = transfer(port, 1 << 20, h1, "crash1");
    CHECK(r == 1);
    int st;
    waitpid(h1, &st, 0);
    printf("crash: host 1 reaped, signalled=%d sig=%d\n", WIFSIGNALED(st), WIFSIGNALED(st) ? WTERMSIG(st) : 0);
    CHECK(WIFSIGNALED(st));
    msleep(200);
    printf("crash: kernel alive; loopback %s; nic %s\n", loopback_udp() ? "ok" : "BROKEN",
           file_has("/proc/net/dev", "eth0", 0) ? "STILL LISTED" : "gone from the stack");
    CHECK(loopback_udp());
    CHECK(!file_has("/proc/net/dev", "eth0", 0));
    unlink("/proc/net/route"); /* no-op, just keeps the compiler honest about unused */
    pid_t h2 = start_host(bdf);
    CHECK(h2 > 0 && wait_nic() == 0 && wait_address() == 0);
    printf("crash: host 2 up (restart worked)\n");
    CHECK(transfer(port, 0, 0, "crash2") == 0);
    kill(h2, SIGTERM);
    waitpid(h2, &st, 0);
    return t_failures;
}

/* ------------------------------------------------------------------ dma */
static int dfd;
static volatile uint8_t *bar0;
static uint32_t rd(int o) { return *(volatile uint32_t *)(bar0 + o); }
static void wr(int o, uint32_t v) { *(volatile uint32_t *)(bar0 + o) = v; }
static int dio(unsigned req, uint64_t a[8]) { return ioctl(dfd, req, a); }

struct buf { volatile uint8_t *va; uint64_t iova, handle; };
static struct buf alloc_buf(size_t n)
{
    uint64_t a[8] = { n };
    struct buf b = { 0 };
    if (dio(DH_DMA_ALLOC, a)) return b;
    b.handle = a[1]; b.iova = a[2];
    void *v = mmap(NULL, n, PROT_READ | PROT_WRITE, MAP_SHARED, dfd, a[3]);
    b.va = v == MAP_FAILED ? NULL : v;
    return b;
}
static uint64_t faults(void) { uint64_t a[8] = { 0 }; dio(DH_FAULTS, a); return a[0]; }

struct txd { uint64_t addr; uint16_t len; uint8_t cso, cmd, status, css; uint16_t special; };
struct rxd { uint64_t addr; uint16_t len, csum; uint8_t status, errors; uint16_t special; };

static __attribute__((unused)) void mdic_write(int reg, uint16_t v)
{
    wr(0x20, (v) | (reg << 16) | (1 << 21) | (1 << 26));
    for (int i = 0; i < 1000 && !(rd(0x20) & (1 << 28)); i++) msleep(1);
}

static int wait_dd(volatile uint8_t *status)
{
    for (int i = 0; i < 2000; i++) { if (*status & 1) return 1; msleep(1); }
    return 0;
}

/* Throughput through whatever NIC the stack has: with host=1 the Linux e1000 driver host, else the kernel's own driver. */
static int mode_bench(const char *bdf, int port, int with_host)
{
    up_bytes = 8u << 20;
    pid_t h = 0;
    if (with_host) h = start_host(bdf);
    CHECK(wait_nic() == 0 && wait_address() == 0);
    for (int i = 0; i < 2; i++) CHECK(transfer(port, 0, 0, "bench") == 0);
    if (h) { int st; kill(h, SIGTERM); waitpid(h, &st, 0); }
    return t_failures;
}

static int mode_dma(const char *bdf)
{
    unsigned b, d, f;
    sscanf(bdf, "%x:%x.%u", &b, &d, &f);
    dfd = open("/dev/drvhost", O_RDWR);
    REQUIRE(dfd >= 0);
    uint64_t a[8] = { b << 8 | d << 3 | f };
    REQUIRE(dio(DH_BIND, a) == 0);
    printf("dma: bound %04x:%04x\n", (unsigned)(a[1] & 0xffff), (unsigned)(a[1] >> 16));
    uint64_t bi[8] = { 0 };
    REQUIRE(dio(DH_BAR_INFO, bi) == 0 && bi[1] == 1);
    bar0 = mmap(NULL, bi[2], PROT_READ | PROT_WRITE, MAP_SHARED, dfd, bi[3]);
    REQUIRE(bar0 != MAP_FAILED);
    uint64_t c[8] = { 4, 2 };
    dio(DH_CFG_READ, c);
    uint64_t c2[8] = { 4, 2, c[2] | 4 }; /* bus master on: confined by the private domain */
    REQUIRE(dio(DH_CFG_WRITE, c2) == 0);
    struct buf A = alloc_buf(8192), B = alloc_buf(4096);
    REQUIRE(A.va && B.va);
    memset((void *)B.va, 0xAA, 4096); /* the "victim": memory the device must not touch */
    uint64_t p[8] = { B.handle };
    int have_phys = dio(DH_DBG_PHYS, p) == 0;
    uint64_t victim_phys = have_phys ? p[1] : 0;
    printf("dma: buffer A iova %#llx, victim B iova %#llx physical %#llx (iova != phys: %d)\n",
           (unsigned long long)A.iova, (unsigned long long)B.iova, (unsigned long long)victim_phys, A.iova != victim_phys && B.iova != victim_phys);
    CHECK(have_phys && B.iova != victim_phys);

    { double t0 = now(); volatile uint32_t sink = 0; for (int i = 0; i < 20000; i++) sink += rd(0x8); double dt = now() - t0;
      printf("dma: MMIO register read costs %.1f us each (%d reads)\n", dt / 20000 * 1e6, 20000); }
    wr(0xd8, 0xffffffff); /* mask interrupts */
    wr(0x00, rd(0x00) | (1 << 6)); /* set link up */
    struct txd *tx = (struct txd *)(A.va + 0);
    struct rxd *rx = (struct rxd *)(A.va + 256);
    volatile uint8_t *txdata = A.va + 1024, *rxdata = A.va + 2048;
    /* A DHCP DISCOVER (broadcast): QEMU's user-mode network answers it, so real receive DMA happens. */
    uint8_t fr[342] = { 0 };
    memset(fr, 0xff, 6);
    uint8_t smac[6] = { 0x52, 0x54, 0x00, 0xde, 0xad, 0x01 };
    memcpy(fr + 6, smac, 6);
    fr[12] = 0x08; fr[13] = 0x00;
    uint8_t *ip = fr + 14, *udp = fr + 34, *bp = fr + 42;
    ip[0] = 0x45; ip[2] = (328) >> 8; ip[3] = 328 & 0xff; ip[8] = 64; ip[9] = 17;
    memset(ip + 16, 0xff, 4);
    uint32_t sum = 0;
    for (int i = 0; i < 20; i += 2) sum += ip[i] << 8 | ip[i + 1];
    while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
    ip[10] = ~sum >> 8; ip[11] = ~sum & 0xff;
    udp[0] = 0; udp[1] = 68; udp[2] = 0; udp[3] = 67; udp[4] = (308) >> 8; udp[5] = 308 & 0xff;
    bp[0] = 1; bp[1] = 1; bp[2] = 6; bp[4] = 0x12; bp[5] = 0x34; bp[6] = 0x56; bp[7] = 0x78; bp[10] = 0x80;
    memcpy(bp + 28, smac, 6);
    bp[236] = 99; bp[237] = 130; bp[238] = 83; bp[239] = 99; bp[240] = 53; bp[241] = 1; bp[242] = 1; bp[243] = 255;
    for (int i = 0; i < 342; i++) txdata[i] = fr[i];
    const int FLEN = 342;
    wr(0x3800, A.iova); wr(0x3804, 0); wr(0x3808, 128); wr(0x3810, 0); wr(0x3818, 0);
    wr(0x2800, A.iova + 256); wr(0x2804, 0); wr(0x2808, 128); wr(0x2810, 0); wr(0x2818, 0);
    wr(0x400, (1 << 1) | (1 << 3) | (0x0f << 4) | (0x40 << 12)); /* TCTL: EN, PSP, CT, COLD */
    wr(0x100, (1 << 1) | (1 << 3) | (1 << 4) | (1 << 15) | (1 << 26)); /* RCTL: EN, UPE, MPE, BAM, SECRC */

    /* 1. in-bounds: tx descriptor 0 -> packet loops back -> rx descriptor 0 (all inside buffer A) */
    rx[0].addr = A.iova + 2048;
    for (int i = 1; i < 8; i++) rx[i].addr = A.iova + 2048;
    wr(0x2818, 7);
    tx[0].addr = A.iova + 1024; tx[0].len = FLEN; tx[0].cmd = 0x0b; tx[0].status = 0;
    /* QEMU 8.2's amd-iommu never delivers I/O page faults to the guest: its runs skip the counter checks (the
       blocking itself is still checked through the victim memory and the leaked bytes) */
    int nofaults = strstr(cmdline, "drvhost.nofaults=1") != NULL;
    uint64_t f0 = faults();
    wr(0x3818, 1);
    int got = wait_dd(&rx[0].status);
    int same = got && rx[0].len >= 300 && rxdata[12] == 0x08 && rxdata[13] == 0x00 && rxdata[42] == 2; /* BOOTREPLY */
    printf("dma: in-bounds transmit (DHCP DISCOVER) + receive (the OFFER) through the IOMMU: %s (rx len %u)\n", same ? "ok" : "FAILED", got ? rx[0].len : 0);
    CHECK(same);
    CHECK(faults() == f0);

    /* 2. device writes outside its buffers: rx descriptor 1 points at the victim's physical address */
    rx[1].addr = victim_phys; rx[1].status = 0;
    tx[1].addr = A.iova + 1024; tx[1].len = FLEN; tx[1].cmd = 0x0b; tx[1].status = 0;
    uint64_t f1 = faults();
    wr(0x3818, 2);
    msleep(200);
    int intact = 1;
    for (int i = 0; i < 4096; i++) if (B.va[i] != 0xAA) intact = 0;
    uint64_t f2 = faults();
    printf("dma: device write to a physical address outside its domain: blocked=%s, victim memory intact=%s (iommu faults +%llu)\n",
           f2 > f1 ? "yes" : "NO", intact ? "yes" : "NO", (unsigned long long)(f2 - f1));
    CHECK(intact);
    if (!nofaults) CHECK(f2 > f1);

    /* 3. device reads outside its buffers: tx descriptor 2 points at the victim; the packet must not carry its bytes */
    rx[2].addr = A.iova + 4096; rx[2].status = 0;
    memset((void *)(A.va + 4096), 0, 2048);
    tx[2].addr = victim_phys; tx[2].len = FLEN; tx[2].cmd = 0x0b; tx[2].status = 0;
    wr(0x3818, 3);
    msleep(200);
    int leaked = 0;
    for (int i = 0; i < 60; i++) if (A.va[4096 + i] == 0xAA) leaked++;
    uint64_t f3 = faults();
    printf("dma: device read from a physical address outside its domain: blocked=%s, victim bytes in the frame=%d\n", f3 > f2 ? "yes" : "NO", leaked);
    CHECK(leaked == 0);
    if (!nofaults) CHECK(f3 > f2);

    /* 4. after DMA_FREE the buffer is no longer reachable */
    uint64_t fre[8] = { A.handle };
    REQUIRE(dio(DH_DMA_FREE, fre) == 0);
    rx[3].addr = A.iova + 2048;  /* ring itself lives in A: free it and let the device try to use it */
    uint64_t f4 = faults();
    wr(0x3818, 4); /* descriptor fetch from the now unmapped ring must fault */
    msleep(200);
    uint64_t f5 = faults();
    printf("dma: device access after DMA_FREE: blocked=%s\n", f5 > f4 ? "yes" : "NO");
    if (!nofaults) CHECK(f5 > f4);
    wr(0x100, 0); wr(0x400, 0);
    printf("dma: %s\n", t_failures ? "FAILED" : "all confinement checks passed");
    return t_failures;
}

/* ------------------------------------------------------------------ msi */
/* MSI through a kernel-programmed capability, on QEMU's e1000e (82574): the host asks the kernel
 * to enable MSI, makes the device raise an interrupt by writing ICS, and sees it through poll(). */
static int mode_msi(const char *bdf)
{
    unsigned b, d, f;
    sscanf(bdf, "%x:%x.%u", &b, &d, &f);
    dfd = open("/dev/drvhost", O_RDWR);
    REQUIRE(dfd >= 0);
    uint64_t a[8] = { b << 8 | d << 3 | f };
    REQUIRE(dio(DH_BIND, a) == 0);
    printf("msi: bound %04x:%04x\n", (unsigned)(a[1] & 0xffff), (unsigned)(a[1] >> 16));
    uint64_t bi[8] = { 0 };
    REQUIRE(dio(DH_BAR_INFO, bi) == 0 && bi[1] == 1);
    bar0 = mmap(NULL, bi[2], PROT_READ | PROT_WRITE, MAP_SHARED, dfd, bi[3]);
    REQUIRE(bar0 != MAP_FAILED);
    /* the host may read the MSI capability but never write it */
    uint64_t c[8] = { 0x34, 1 };
    dio(DH_CFG_READ, c);
    int msi_cap = 0;
    for (int hops = 0, off = c[2]; off >= 0x40 && hops < 48; hops++) {
        uint64_t r[8] = { off, 1 }; dio(DH_CFG_READ, r);
        uint64_t n[8] = { off + 1, 1 }; dio(DH_CFG_READ, n);
        if (r[2] == 5) { msi_cap = off; break; }
        off = n[2] & 0xfc;
    }
    CHECK(msi_cap != 0);
    uint64_t w[8] = { msi_cap + 4, 4, 0xfee00000 };
    CHECK(dio(DH_CFG_WRITE, w) == -1 && errno == EPERM);
    uint64_t w2[8] = { msi_cap + 2, 2, 1 };
    CHECK(dio(DH_CFG_WRITE, w2) == -1 && errno == EPERM);
    uint64_t m[8] = { 0 };
    REQUIRE(dio(DH_MSI_ENABLE, m) == 0);
    printf("msi: kernel enabled MSI with vector %llu\n", (unsigned long long)m[0]);
    CHECK(dio(DH_MSI_ENABLE, m) == -1 && errno == EBUSY);
    uint64_t cm[8] = { 4, 2 };
    dio(DH_CFG_READ, cm);
    uint64_t cm2[8] = { 4, 2, cm[2] | 4 };
    REQUIRE(dio(DH_CFG_WRITE, cm2) == 0);
    wr(0xd8, 0xffffffff);          /* IMC: mask everything */
    (void)rd(0xc0);                /* ICR: clear */
    wr(0xd0, 1);                   /* IMS: TXDW */
    struct pollfd pf = { dfd, POLLIN, 0 };
    CHECK(poll(&pf, 1, 200) == 0);  /* nothing yet */
    double t0 = now();
    wr(0xc8, 1);                   /* ICS: the device raises the interrupt now */
    int r = poll(&pf, 1, 2000);
    double dt = now() - t0;
    uint64_t ack[8] = { 0 };
    CHECK(dio(DH_MSI_ACK, ack) == 0);
    printf("msi: interrupt arrived through MSI: poll=%d after %.1f ms, count=%llu, ICR=%#x\n", r, dt * 1000, (unsigned long long)ack[0], rd(0xc0));
    CHECK(r == 1 && (pf.revents & POLLIN) && ack[0] >= 1);
    /* The device may raise a second message for the same cause: mask, clear, drain, then it must stay quiet. */
    wr(0xd8, 0xffffffff);
    (void)rd(0xc0);
    msleep(50);
    uint64_t drain[8] = { 0 };
    dio(DH_MSI_ACK, drain);
    pf.revents = 0;
    CHECK(poll(&pf, 1, 100) == 0);  /* acked and masked: quiet again */
    printf("msi: %s\n", t_failures ? "FAILED" : "MSI checks passed");
    return t_failures;
}

/* ------------------------------------------------------------------ iso */
static int mode_iso(const char *bdf)
{
    unsigned b, d, f;
    sscanf(bdf, "%x:%x.%u", &b, &d, &f);
    int fd = open("/dev/drvhost", O_RDWR);
    REQUIRE(fd >= 0);
    uint64_t a[8] = { 0 };
    CHECK(ioctl(fd, DH_DMA_ALLOC, a) == -1 && errno == ENODEV);     /* nothing bound yet */
    a[0] = 0x0000;                                                  /* host bridge */
    CHECK(ioctl(fd, DH_BIND, a) == -1);                             /* bridges refused */
    a[0] = 0xffff;
    CHECK(ioctl(fd, DH_BIND, a) == -1 && errno == ENODEV);
    a[0] = b << 8 | d << 3 | f;
    CHECK(ioctl(fd, DH_BIND, a) == 0);
    int fd2 = open("/dev/drvhost", O_RDWR);
    CHECK(ioctl(fd2, DH_BIND, a) == -1 && errno == EBUSY);          /* already bound elsewhere */
    close(fd2);
    uint64_t w[8] = { 0x10, 4, 0xdeadb000 };                        /* BAR0 */
    CHECK(ioctl(fd, DH_CFG_WRITE, w) == -1 && errno == EPERM);
    w[0] = 0x14; CHECK(ioctl(fd, DH_CFG_WRITE, w) == -1 && errno == EPERM);
    w[0] = 0x00; CHECK(ioctl(fd, DH_CFG_WRITE, w) == -1 && errno == EPERM);
    w[0] = 0x04; w[1] = 2; w[2] = 0x8000; CHECK(ioctl(fd, DH_CFG_WRITE, w) == -1);     /* reserved command bits */
    w[0] = 0x04; w[1] = 3; CHECK(ioctl(fd, DH_CFG_WRITE, w) == -1 && errno == EINVAL);
    w[0] = 0x3c; w[1] = 1; w[2] = 5; CHECK(ioctl(fd, DH_CFG_WRITE, w) == 0);           /* interrupt line: allowed */
    uint64_t r[8] = { 255, 4 }; CHECK(ioctl(fd, DH_CFG_READ, r) == -1);                /* misaligned / out of range */
    uint64_t huge[8] = { 64 << 20 }; CHECK(ioctl(fd, DH_DMA_ALLOC, huge) == -1);       /* > 4 MiB */
    huge[0] = 0; CHECK(ioctl(fd, DH_DMA_ALLOC, huge) == -1);
    uint64_t bad[8] = { 7 }; CHECK(ioctl(fd, DH_BAR_INFO, bad) == -1);
    uint64_t io[8] = { 0, 0, 4, 1, 0 }; CHECK(ioctl(fd, DH_IO, io) == -1);             /* BAR0 is memory */
    uint64_t dbg[8] = { 0 }; CHECK(ioctl(fd, 0xd0ff, dbg) == -1 && errno == ENOTTY);
    /* mapping abuse */
    void *m = mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_SHARED, fd, 1ULL << 40);
    CHECK(m == MAP_FAILED);                                         /* executable device mapping */
    m = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 3ULL << 40);
    CHECK(m == MAP_FAILED);                                         /* BAR 2 does not exist */
    m = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, (8ULL << 40) | (5ULL << 24));
    CHECK(m == MAP_FAILED);                                         /* DMA buffer that was never allocated */
    m = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, (1ULL << 40) + 123);
    CHECK(m == MAP_FAILED);                                         /* BAR offset must be page aligned (slices are allowed since the PCIe bridge) */
    m = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, (1ULL << 40) + (1ULL << 33));
    CHECK(m == MAP_FAILED);                                         /* ... and inside the BAR */
    /* a buffer keeps its memory alive after close(): no use-after-free window */
    uint64_t al[8] = { 4096 };
    CHECK(ioctl(fd, DH_DMA_ALLOC, al) == 0);
    volatile uint8_t *buf = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, al[3]);
    CHECK(buf != MAP_FAILED);
    if (buf != MAP_FAILED) {
        buf[0] = 1;
        uint64_t fr[8] = { al[1] };
        CHECK(ioctl(fd, DH_DMA_FREE, fr) == 0);
        CHECK(ioctl(fd, DH_DMA_FREE, fr) == -1);
        close(fd); /* binding is released only when the mapping goes too */
        buf[1] = 2; /* still mapped to live (not reused) memory */
        CHECK(buf[0] == 1 && buf[1] == 2);
        int fd3 = open("/dev/drvhost", O_RDWR);
        uint64_t bb[8] = { b << 8 | d << 3 | f };
        CHECK(ioctl(fd3, DH_BIND, bb) == -1 && errno == EBUSY);   /* a mapping still pins the binding */
        munmap((void *)buf, 4096);
        CHECK(ioctl(fd3, DH_BIND, bb) == 0);                       /* now it can be bound again */
        close(fd3);
    }
    printf("iso: %s\n", t_failures ? "FAILED" : "all interface checks passed");
    return t_failures;
}

int main(void)
{
    TEST_INIT("t_drvhost");
    int fd = open("/proc/cmdline", O_RDONLY);
    if (fd >= 0) { ssize_t n = read(fd, cmdline, sizeof cmdline - 1); cmdline[n > 0 ? n : 0] = 0; close(fd); }
    char mode[16], bdf[16];
    snprintf(mode, sizeof mode, "%s", arg("drvhost.mode=", "net"));
    snprintf(bdf, sizeof bdf, "%s", arg("drvhost.bdf=", "00:04.0"));
    int port = atoi(arg("net.host=", "0"));
    use_ko = strstr(cmdline, "drvhost.ko=1") != NULL;
    int r;
    if (!strcmp(mode, "net")) r = mode_net(bdf);
    else if (!strcmp(mode, "crash")) r = mode_crash(bdf, port);
    else if (!strcmp(mode, "bench")) r = mode_bench(bdf, port, 1);
    else if (!strcmp(mode, "bench-native")) r = mode_bench(bdf, port, 0);
    else if (!strcmp(mode, "msi")) r = mode_msi(bdf);
    else if (!strcmp(mode, "dma")) r = mode_dma(bdf);
    else if (!strcmp(mode, "iso")) r = mode_iso(bdf);
    else r = 2;
    printf("t_drvhost: %s: %s\n", mode, r ? "FAILED" : "ok");
    return r != 0;
}
