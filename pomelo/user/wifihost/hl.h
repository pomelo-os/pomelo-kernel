/* SPDX-License-Identifier: GPL-2.0 */
/* Interface between the "kernel side" (code compiled against the Linux headers: ksvc_*.c plus the
 * Linux sources) and the "libc side" (hl_*.c, compiled against libc).  The two worlds cannot share
 * headers, so this file uses only plain C types. */
#ifndef WIFIHOST_HL_H
#define WIFIHOST_HL_H
#ifdef __KERNEL__
#include <linux/types.h>
typedef u64 uint64_t;
typedef u8 uint8_t;
#else
#include <stddef.h>
#include <stdint.h>
#endif

/* ---- libc services used by the kernel side ---- */
void *hl_malloc(size_t n);
void *hl_calloc(size_t n);
void *hl_realloc(void *p, size_t n);
void hl_free(void *p);
void *hl_map_region(size_t n); /* zeroed anonymous memory, page aligned, NULL on failure */
void hl_log(const char *s, size_t n);
void hl_abort(const char *why) __attribute__((noreturn));
uint64_t hl_mono_ns(void);
uint64_t hl_wall_ns(void);
void hl_random(void *buf, size_t n);
int hl_verbose(void);
const char *hl_param(const char *name); /* value of a "name=value" argument of the host, or NULL */
long hl_read_file(const char *path, void **out); /* whole file into malloc'd memory; <0 if missing */

/* ---- coroutines (cooperative threads of the emulated kernel) ---- */
typedef struct hl_co hl_co;
hl_co *hl_co_spawn(void (*fn)(void *), void *arg, void *user); /* becomes runnable */
hl_co *hl_co_self(void);                                       /* NULL in scheduler context */
void *hl_co_user(hl_co *c);
void hl_co_block(void);        /* give up the CPU until hl_co_wake(self) */
void hl_co_wake(hl_co *c);
void hl_co_yield(void);
size_t hl_co_count(void);
extern int hl_stop;            /* set to leave the loop */
void hl_loop_run(void);

/* ---- callbacks the libc side makes into the kernel side ---- */
void ksvc_softirqs(uint64_t now_ns);       /* run due timers, tasklets, hrtimers, RCU callbacks */
uint64_t ksvc_next_deadline_ns(void);      /* 0 = nothing pending */
void ksvc_set_current(void *user);         /* a coroutine is being entered (user = its task) */

/* ---- /dev/netproxy ---- */
int hl_np_open(void);                      /* 0 / -errno */
int hl_np_fd(void);
/* a family; returns family id or -errno; group ids to ids[] */
int hl_np_genl_register(const char *name, unsigned version, unsigned hdrsize, unsigned maxattr, const char *const *groups, unsigned ngroups, unsigned *ids);
void hl_np_genl_unregister(void);
void hl_np_reply(unsigned req_id, unsigned final, const void *buf, size_t len);
void hl_np_mcast(unsigned group, unsigned except_portid, const void *buf, size_t len);
void hl_np_unicast(unsigned portid, const void *buf, size_t len);
/* an interface; returns ifindex (>0) or -errno; the final name goes to name[16] */
int hl_np_netdev_register(char *name, const uint8_t mac[6], int wireless);
void hl_np_netdev_unregister(int ifindex);
void hl_np_set_carrier(int ifindex, int on);
int hl_np_rx(int ifindex, const void *frame, size_t len);   /* frame (with Ethernet header) to the kernel; 0 / -1 if the ring is full */
void hl_np_poll_io(int timeout_ms);        /* wait for the kernel at most this long, dispatch what arrived */
unsigned long hl_np_stat(int which);

/* callbacks from hl_np into the kernel side */
void ksvc_genl_request(unsigned req_id, unsigned family, unsigned portid, unsigned uid, unsigned gid, unsigned pid, const void *msg, size_t len);
void ksvc_genl_continue(unsigned req_id);
void ksvc_genl_abort(unsigned req_id);
void ksvc_netdev_event(int ifindex, int admin_up, int oper, int linkmode);
void ksvc_net_tx(int ifindex, const void *frame, size_t len);

/* ---- PCIe bridge (hl_pci.c over user/drvhost/pcibridge.c) ---- */
int hl_pci_open(unsigned bdf, unsigned *ids, unsigned *class_rev);
void hl_pci_close(void);
int hl_pci_fd(void);
int hl_pci_bar(int i, uint64_t *size, int *kind);
unsigned hl_pci_info(unsigned *msix_size);
void *hl_pci_map_bar(int i, uint64_t len);
int hl_pci_cfg_read(unsigned off, int size, uint32_t *v);
int hl_pci_cfg_write(unsigned off, int size, uint32_t v);
int hl_pci_find_cap(int id);
int hl_pci_find_ext_cap(int id);
int hl_pci_set_master(int on);
int hl_pci_dma_alloc(size_t len, int high, void **va, uint64_t *iova, size_t *got);
void hl_pci_dma_free(void *va, size_t len);
uint64_t hl_pci_iova_of(const void *p);
int hl_pci_msix_enable(int n);
int hl_pci_msix_disable(void);
int hl_pci_msix_mask(int v, int m);
int hl_pci_reset(void);
int hl_pci_removed(void);
void hl_pci_service(void);                 /* dispatch pending MSI-X vectors to ksvc_pci_irq() */
void ksvc_pci_irq(int vec, unsigned long count);
void ksvc_pci_removed(void);
int hl_pci_is_open(void);
int ksvc_pci_boot(const char *bdf, const char *mode); /* bind the function and run the PCI driver(s) */

const char *ksvc_first_error(void);
void ksvc_dump_state(void);
int ksvc_fw_log_get(int i, char *name, int *found, long *size, int *count);
int ksvc_boot(void);
int ksvc_boot_result(void);  /* init the kernel side: cfg80211, mac80211, the driver */
#endif
