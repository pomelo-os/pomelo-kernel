// SPDX-License-Identifier: GPL-2.0
/* Ethtool support of the e1000 driver is not part of the proof of concept: the
 * driver file e1000_ethtool.c is left out and this is its only entry point. */
#include <linux/shim.h>
struct net_device;
void e1000_set_ethtool_ops(struct net_device *netdev) { }
