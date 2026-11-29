/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* User-space view of the /dev/drvhost interface (kernel: src/drivers/devhost.rs). */
#ifndef DEVHOST_ABI_H
#define DEVHOST_ABI_H
#include <stdint.h>
#define DH_BIND 0xd001
#define DH_BAR_INFO 0xd002
#define DH_CFG_READ 0xd003
#define DH_CFG_WRITE 0xd004
#define DH_DMA_ALLOC 0xd005
#define DH_DMA_FREE 0xd006
#define DH_RESET 0xd007
#define DH_IO 0xd008
#define DH_NIC_REGISTER 0xd009
#define DH_NIC_UNREGISTER 0xd00a
#define DH_FAULTS 0xd00b
#define DH_DBG_PHYS 0xd00c
#define DH_MSI_ENABLE 0xd00d
#define DH_MSI_ACK 0xd00e
#define DH_INFO 0xd010
#define DH_MSIX_ENABLE 0xd011
#define DH_MSIX_ACK 0xd012
#define DH_MSIX_MASK 0xd013
#define DH_MSIX_DISABLE 0xd014
#define DH_BAR_RW 0xd015
#define DMA_HIGH 1 /* DH_DMA_ALLOC a1: I/O address above 4 GiB */
#define DH_INFO_MSI 1
#define DH_INFO_MSIX 2
#define DH_INFO_PCIE 4
#define DH_INFO_FLR 8
#define DH_INFO_REMOVED 16
#define MSIX_MAX 16
#define RING_SLOTS 128
#define RING_SLOT 2048
#define RING_MAGIC 0x434e4950u
#define H_TX_PROD 16
#define H_TX_CONS 20
#define H_RX_PROD 32
#define H_RX_CONS 36
#define H_LINK 48
#define RING_TX 4096
#define RING_RX (RING_TX + RING_SLOTS * RING_SLOT)
#define RING_BYTES (RING_RX + RING_SLOTS * RING_SLOT)
/* One ioctl: 8 x u64 in/out. */
int dh_ioctl(int fd, unsigned req, uint64_t a[8]);
#endif
