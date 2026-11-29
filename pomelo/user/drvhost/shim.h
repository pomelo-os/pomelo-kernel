/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* Host-internal interface between shim.c, host.c and the driver. */
#ifndef HOST_H
#define HOST_H
#include <linux/shim.h>
extern int shim_fd;
struct pci_dev *shim_pdev(void);
int shim_bind(int fd, unsigned bdf);
/* One pass of timers, work items, napi polls, irq check.  Returns nonzero if something ran. */
int shim_run_once(int wait_ms);
long shim_next_timer_ms(void);
extern struct net_device *shim_netdev;
extern void (*shim_rx_hook)(struct sk_buff *);
extern int (*shim_module_init_fn)(void);
void shim_dma_stats(unsigned long *chunks, unsigned long *bytes);
struct sk_buff *shim_alloc_skb(unsigned int size);
#endif
