/* SPDX-License-Identifier: GPL-2.0 */
/* /dev/netproxy: generic-netlink families and network interfaces for driver hosts.
 * Kernel side: src/drivers/netproxy.rs, src/net/genl.rs.  All fields little-endian. */
#ifndef NETPROXY_ABI_H
#define NETPROXY_ABI_H
#include <stdint.h>

/* ioctl argument: eight u64 words in/out, like /dev/drvhost. */
struct np_ioc { uint64_t a[8]; };

#define NP_GENL_REGISTER     0x4e500001u /* a0 = struct np_family * (in/out) */
#define NP_GENL_UNREGISTER   0x4e500002u /* drops every family of this file */
#define NP_NETDEV_REGISTER   0x4e500003u /* a0 = mac (LE 48 bit), a1 = char name[16] * (template "wlan%d" in, name out), a2 = NP_NDF_*
                                          * -> a3 = ifindex, a4 = mmap offset of the rings, a5 = ring bytes */
#define NP_NETDEV_UNREGISTER 0x4e500004u /* a0 = ifindex */
#define NP_STATS             0x4e500005u /* -> a0 pending requests (all hosts), a1 queued records, a2 queued bytes, a3 interfaces */

#define NP_NDF_WIRELESS 1u /* starts administratively down; the host is told about up/down */

#define NP_MAX_GROUPS 16
struct np_family {
	char name[24];
	uint32_t version, hdrsize, maxattr, ngroups;
	char group[NP_MAX_GROUPS][24];
	uint32_t id;                    /* out */
	uint32_t group_id[NP_MAX_GROUPS]; /* out */
};

#define NP_MAX_PAYLOAD 65536

/* read(): one record.  The buffer must hold NP_REC_HDR + NP_MAX_PAYLOAD bytes. */
#define NP_REC_REQUEST   1u /* a netlink request for a family: payload = the nlmsg */
#define NP_REC_CONTINUE  2u /* the requester read the last chunk of request req_id: send the next one */
#define NP_REC_ABORT     3u /* the requester went away: drop the dump state of req_id */
#define NP_REC_NETDEV    4u /* interface state: req_id = ifindex, family = admin up, portid = operstate, uid = linkmode */
struct np_rec {
	uint32_t kind, req_id, family, portid, uid, gid, pid, len;
	/* uint8_t payload[len]; */
};
#define NP_REC_HDR sizeof(struct np_rec)

/* write(): one or more responses back to back. */
#define NP_RSP_REPLY   1u /* payload (whole nlmsgs) to the requester of req_id; NP_RSP_F_FINAL ends the request,
                           * otherwise the kernel sends NP_REC_CONTINUE when the requester has read it */
#define NP_RSP_MCAST   2u /* payload to every socket in multicast group `group` (except portid, if non-zero) */
#define NP_RSP_UNICAST 3u /* payload to the socket bound to `portid` */
#define NP_RSP_F_FINAL 1u
struct np_rsp {
	uint32_t kind, req_id, group, flags, portid, len;
	/* uint8_t payload[len]; */
};

/* Ring layout of an interface: the same header as /dev/drvhost (devhost_abi.h). */
#endif
