/* SPDX-License-Identifier: GPL-2.0 */
/* netdev / skb / napi / ethtool-lite part of the Pomelo driver-host shim. */
#ifndef POMELO_SHIM_NET_H
#define POMELO_SHIM_NET_H

struct napi_struct;
#define NET_SKB_PAD 64
#define ETH_HLEN 14
#define ETH_ZLEN 60
#define ETH_DATA_LEN 1500
#define ETH_FRAME_LEN 1514
#define ETH_FCS_LEN 4
#define ETH_P_IP 0x0800
#define ETH_P_IPV6 0x86DD
#define ETH_P_8021Q 0x8100
#define VLAN_HLEN 4
#define VLAN_N_VID 4096
#define VLAN_VID_MASK 0x0fff
#define VLAN_ETH_HLEN 18
#define IPPROTO_TCP 6
#define IPPROTO_UDP 17

struct ethhdr { u8 h_dest[6]; u8 h_source[6]; __be16 h_proto; } __packed;
struct vlan_hdr { __be16 h_vlan_TCI; __be16 h_vlan_encapsulated_proto; };
struct iphdr { u8 ihl_ver; u8 tos; __be16 tot_len; __be16 id; __be16 frag_off; u8 ttl; u8 protocol; __sum16 check; __be32 saddr, daddr; };
struct ipv6hdr { u8 pri_ver[4]; __be16 payload_len; u8 nexthdr; u8 hop_limit; u8 saddr[16]; u8 daddr[16]; };
struct tcphdr { __be16 source, dest; __be32 seq, ack_seq; u16 flags; __be16 window; __sum16 check; __be16 urg_ptr; };
struct udphdr { __be16 source, dest, len; __sum16 check; };

/* ---- skb --------------------------------------------------------------- */
#define MAX_SKB_FRAGS 17
#define CHECKSUM_NONE 0
#define CHECKSUM_UNNECESSARY 1
#define CHECKSUM_COMPLETE 2
#define CHECKSUM_PARTIAL 3
typedef struct { struct page *page; unsigned int page_offset; unsigned int size; } skb_frag_t;
struct skb_shared_info {
	u8 nr_frags; u8 tx_flags; u16 gso_size; u16 gso_segs; u16 gso_type;
	skb_frag_t frags[MAX_SKB_FRAGS];
};
struct net_device;
struct sk_buff {
	struct sk_buff *next, *prev;
	struct net_device *dev;
	unsigned int len, data_len, truesize;
	unsigned char *head, *data, *tail, *end;
	__be16 protocol; u8 ip_summed; u8 pkt_type;
	u16 vlan_tci; u16 vlan_proto; u16 csum_start, csum_offset;
	u16 transport_header, network_header, mac_header; u8 no_fcs;
};
#define skb_shinfo(skb) ((struct skb_shared_info *)((skb)->end))
#define SKB_WITH_OVERHEAD(x) ((x) - SKB_DATA_ALIGN(sizeof(struct skb_shared_info)))
struct sk_buff *shim_alloc_skb(unsigned int size);
struct sk_buff *napi_alloc_skb(struct napi_struct *n, unsigned int len);
struct sk_buff *napi_build_skb(void *data, unsigned int frag_size);
void dev_kfree_skb(struct sk_buff *skb);
#define dev_kfree_skb_any dev_kfree_skb
#define dev_kfree_skb_irq dev_kfree_skb
#define napi_consume_skb(skb, b) dev_kfree_skb(skb)
static inline unsigned char *skb_put(struct sk_buff *s, unsigned int n) { unsigned char *t = s->tail; BUG_ON(s->tail + n > s->end); s->tail += n; s->len += n; return t; }
static inline void *skb_put_data(struct sk_buff *s, const void *d, unsigned int n) { void *p = skb_put(s, n); memcpy(p, d, n); return p; }
static inline unsigned char *skb_push(struct sk_buff *s, unsigned int n) { s->data -= n; s->len += n; BUG_ON(s->data < s->head); return s->data; }
static inline unsigned char *skb_pull(struct sk_buff *s, unsigned int n) { s->len -= n; return s->data += n; }
static inline void skb_reserve(struct sk_buff *s, int n) { s->data += n; s->tail += n; }
static inline unsigned char *skb_tail_pointer(const struct sk_buff *s) { return s->tail; }
static inline unsigned int skb_headlen(const struct sk_buff *s) { return s->len - s->data_len; }
static inline void skb_trim(struct sk_buff *s, unsigned int len) { if (s->len > len) { s->len = len; s->tail = s->data + len; } }
static inline int pskb_trim(struct sk_buff *s, unsigned int len) { skb_trim(s, len); return 0; }
static inline void *__pskb_pull_tail(struct sk_buff *s, int d) { return NULL; }
static inline int skb_is_gso(const struct sk_buff *s) { return skb_shinfo(s)->gso_size != 0; }
static inline int skb_is_gso_v6(const struct sk_buff *s) { return 0; }
static inline int skb_cow_head(struct sk_buff *s, unsigned int h) { return 0; }
static inline void skb_tx_timestamp(struct sk_buff *s) { }
static inline void skb_checksum_none_assert(struct sk_buff *s) { s->ip_summed = CHECKSUM_NONE; }
static inline int skb_transport_offset(const struct sk_buff *s) { return s->transport_header; }
static inline int skb_network_offset(const struct sk_buff *s) { return s->network_header; }
static inline int skb_checksum_start_offset(const struct sk_buff *s) { return s->csum_start; }
static inline unsigned int skb_tcp_all_headers(const struct sk_buff *s) { return 54; }
static inline struct iphdr *ip_hdr(const struct sk_buff *s) { return (struct iphdr *)(s->head + s->network_header); }
static inline struct ipv6hdr *ipv6_hdr(const struct sk_buff *s) { return (struct ipv6hdr *)(s->head + s->network_header); }
static inline struct tcphdr *tcp_hdr(const struct sk_buff *s) { return (struct tcphdr *)(s->head + s->transport_header); }
static inline unsigned int skb_frag_size(const skb_frag_t *f) { return f->size; }
static inline struct page *skb_frag_page(const skb_frag_t *f) { return f->page; }
static inline void skb_fill_page_desc(struct sk_buff *s, int i, struct page *p, int off, int size)
{ skb_frag_t *f = &skb_shinfo(s)->frags[i]; f->page = p; f->page_offset = off; f->size = size; skb_shinfo(s)->nr_frags = i + 1; }
static inline int eth_skb_pad(struct sk_buff *s) { if (s->len < ETH_ZLEN) { unsigned int n = ETH_ZLEN - s->len; memset(skb_put(s, n), 0, n); } return 0; }
static inline void tcp_v6_gso_csum_prep(struct sk_buff *s) { }
static inline __sum16 csum_tcpudp_magic(__be32 s, __be32 d, unsigned int len, u8 proto, __wsum sum) { return 0; }
static inline __wsum csum_unfold(__sum16 s) { return s; }
static inline u16 vlan_get_protocol(const struct sk_buff *s) { return s->protocol; }
#define skb_vlan_tag_present(s) ((s)->vlan_proto != 0)
#define skb_vlan_tag_get(s) ((s)->vlan_tci)
static inline void __vlan_hwaccel_put_tag(struct sk_buff *s, __be16 proto, u16 tci) { s->vlan_proto = proto; s->vlan_tci = tci; }

/* ---- net_device -------------------------------------------------------- */
#define IFF_UP 0x1
#define IFF_PROMISC 0x100
#define IFF_ALLMULTI 0x200
#define IFF_UNICAST_FLT 0x1000
#define IFF_SUPP_NOFCS 0x2000
#define IFF_DOWN 0
#define NETDEV_TX_OK 0
#define NETDEV_TX_BUSY 0x10
typedef int netdev_tx_t;
typedef u64 netdev_features_t;
#define NETIF_F_SG BIT_ULL(0)
#define NETIF_F_HW_CSUM BIT_ULL(1)
#define NETIF_F_HW_VLAN_CTAG_RX BIT_ULL(2)
#define NETIF_F_HW_VLAN_CTAG_TX BIT_ULL(3)
#define NETIF_F_HW_VLAN_CTAG_FILTER BIT_ULL(4)
#define NETIF_F_TSO BIT_ULL(5)
#define NETIF_F_RXCSUM BIT_ULL(6)
#define NETIF_F_RXALL BIT_ULL(7)
#define NETIF_F_RXFCS BIT_ULL(8)
#define NETIF_F_HIGHDMA BIT_ULL(9)
#define NETIF_MSG_DRV 0x1
#define NETIF_MSG_PROBE 0x2
#define NETIF_MSG_LINK 0x4
#define NETIF_MSG_TIMER 0x8
#define NETIF_MSG_IFDOWN 0x10
#define NETIF_MSG_IFUP 0x20
#define NETIF_MSG_RX_ERR 0x40
#define NETIF_MSG_TX_ERR 0x80
#define NETIF_MSG_TX_QUEUED 0x100
#define NETIF_MSG_INTR 0x200
#define NETIF_MSG_TX_DONE 0x400
#define NETIF_MSG_RX_STATUS 0x800
#define NETIF_MSG_PKTDATA 0x1000
#define NETIF_MSG_HW 0x2000
#define NETIF_MSG_WOL 0x4000
#define netif_msg_drv(p) ((p)->msg_enable & NETIF_MSG_DRV)
#define netif_msg_probe(p) ((p)->msg_enable & NETIF_MSG_PROBE)
#define netif_msg_link(p) ((p)->msg_enable & NETIF_MSG_LINK)
#define netif_msg_timer(p) ((p)->msg_enable & NETIF_MSG_TIMER)
#define netif_msg_ifdown(p) ((p)->msg_enable & NETIF_MSG_IFDOWN)
#define netif_msg_ifup(p) ((p)->msg_enable & NETIF_MSG_IFUP)
#define netif_msg_rx_err(p) ((p)->msg_enable & NETIF_MSG_RX_ERR)
#define netif_msg_tx_err(p) ((p)->msg_enable & NETIF_MSG_TX_ERR)
#define netif_msg_tx_queued(p) ((p)->msg_enable & NETIF_MSG_TX_QUEUED)
#define netif_msg_intr(p) ((p)->msg_enable & NETIF_MSG_INTR)
#define netif_msg_tx_done(p) ((p)->msg_enable & NETIF_MSG_TX_DONE)
#define netif_msg_rx_status(p) ((p)->msg_enable & NETIF_MSG_RX_STATUS)
#define netif_msg_pktdata(p) ((p)->msg_enable & NETIF_MSG_PKTDATA)
#define netif_msg_hw(p) ((p)->msg_enable & NETIF_MSG_HW)
#define netif_msg_wol(p) ((p)->msg_enable & NETIF_MSG_WOL)
static inline u32 netif_msg_init(int debug, int default_msg) { return debug < 0 || debug >= 32 ? default_msg : (debug ? (1u << debug) - 1 : 0); }

struct net_device_stats {
	unsigned long rx_packets, tx_packets, rx_bytes, tx_bytes, rx_errors, tx_errors, rx_dropped, tx_dropped, multicast, collisions,
		rx_length_errors, rx_over_errors, rx_crc_errors, rx_frame_errors, rx_fifo_errors, rx_missed_errors,
		tx_aborted_errors, tx_carrier_errors, tx_fifo_errors, tx_heartbeat_errors, tx_window_errors;
};
struct netdev_hw_addr { struct list_head list; u8 addr[32]; };
struct netdev_queue { int stopped; };
struct ifreq;
struct ethtool_ops;
struct napi_struct {
	struct list_head poll_list; unsigned long state; int weight;
	int (*poll)(struct napi_struct *, int); struct net_device *dev; int scheduled;
};
struct net_device_ops {
	int (*ndo_open)(struct net_device *); int (*ndo_stop)(struct net_device *);
	netdev_tx_t (*ndo_start_xmit)(struct sk_buff *, struct net_device *);
	void (*ndo_set_rx_mode)(struct net_device *);
	int (*ndo_set_mac_address)(struct net_device *, void *);
	void (*ndo_tx_timeout)(struct net_device *, unsigned int);
	int (*ndo_change_mtu)(struct net_device *, int);
	int (*ndo_eth_ioctl)(struct net_device *, struct ifreq *, int);
	int (*ndo_validate_addr)(struct net_device *);
	int (*ndo_vlan_rx_add_vid)(struct net_device *, __be16, u16);
	int (*ndo_vlan_rx_kill_vid)(struct net_device *, __be16, u16);
	void (*ndo_poll_controller)(struct net_device *);
	netdev_features_t (*ndo_fix_features)(struct net_device *, netdev_features_t);
	int (*ndo_set_features)(struct net_device *, netdev_features_t);
};
#define __LINK_STATE_START 0
#define __LINK_STATE_NOCARRIER 1
#define __LINK_STATE_PRESENT 2
struct net_device {
	char name[16]; unsigned long state; unsigned int flags, priv_flags;
	netdev_features_t features, hw_features, vlan_features;
	const struct net_device_ops *netdev_ops; const struct ethtool_ops *ethtool_ops;
	unsigned int mtu, min_mtu, max_mtu; int watchdog_timeo; unsigned char addr_len;
	unsigned char *dev_addr; unsigned char _addr[32]; unsigned char perm_addr[32];
	struct net_device_stats stats; struct netdev_queue txq; struct device *dev;
	struct list_head mc_list, uc_list; int mc_count, uc_count; int irq; int tx_queue_stopped;
	unsigned int real_num_tx_queues; void *priv_;
};
struct net_device *alloc_etherdev_mqs(int sizeof_priv, unsigned int txqs, unsigned int rxqs);
#define alloc_etherdev(sz) alloc_etherdev_mqs(sz, 1, 1)
void free_netdev(struct net_device *d);
static inline void *netdev_priv(const struct net_device *d) { return (char *)d + ALIGN(sizeof(struct net_device), 32); }
#define SET_NETDEV_DEV(n, d) ((n)->dev = (d))
int register_netdev(struct net_device *d);
void unregister_netdev(struct net_device *d);
#define eth_hw_addr_set(d, a) memcpy((d)->dev_addr, (a), ETH_ALEN)
#define eth_validate_addr NULL
static inline bool is_multicast_ether_addr(const u8 *a) { return a[0] & 1; }
static inline bool is_broadcast_ether_addr(const u8 *a) { return (a[0] & a[1] & a[2] & a[3] & a[4] & a[5]) == 0xff; }
static inline bool is_zero_ether_addr(const u8 *a) { return !(a[0] | a[1] | a[2] | a[3] | a[4] | a[5]); }
static inline bool is_valid_ether_addr(const u8 *a) { return !is_multicast_ether_addr(a) && !is_zero_ether_addr(a); }
__be16 eth_type_trans(struct sk_buff *skb, struct net_device *dev);
int netif_receive_skb(struct sk_buff *skb);
#define napi_gro_receive(n, s) netif_receive_skb(s)
struct sk_buff *napi_get_frags(struct napi_struct *n);
static inline int napi_gro_frags(struct napi_struct *n) { return 0; }
static inline void napi_free_frags(struct napi_struct *n) { }
static inline int netif_running(const struct net_device *d) { return test_bit(__LINK_STATE_START, &d->state); }
static inline int netif_carrier_ok(const struct net_device *d) { return !test_bit(__LINK_STATE_NOCARRIER, &d->state); }
void netif_carrier_on(struct net_device *d);
void netif_carrier_off(struct net_device *d);
#define netif_device_attach(d) do { } while (0)
#define netif_device_detach(d) do { } while (0)
static inline int netif_queue_stopped(const struct net_device *d) { return d->tx_queue_stopped; }
static inline void netif_start_queue(struct net_device *d) { d->tx_queue_stopped = 0; }
static inline void netif_stop_queue(struct net_device *d) { d->tx_queue_stopped = 1; }
static inline void netif_wake_queue(struct net_device *d) { d->tx_queue_stopped = 0; }
static inline void netif_tx_disable(struct net_device *d) { d->tx_queue_stopped = 1; }
static inline struct netdev_queue *netdev_get_tx_queue(const struct net_device *d, unsigned int i) { return (struct netdev_queue *)&d->txq; }
static inline int netif_xmit_stopped(const struct netdev_queue *q) { return 0; }
#define netdev_sent_queue(d, b) do { } while (0)
#define netdev_completed_queue(d, p, b) do { } while (0)
#define netdev_reset_queue(d) do { } while (0)
#define netdev_xmit_more() 0
#define netdev_uc_count(d) ((d)->uc_count)
#define netdev_mc_count(d) ((d)->mc_count)
#define netdev_for_each_uc_addr(ha, d) list_for_each_entry(ha, &(d)->uc_list, list)
#define netdev_for_each_mc_addr(ha, d) list_for_each_entry(ha, &(d)->mc_list, list)
#define NETDEV_QUEUE_TYPE_RX 0
#define NETDEV_QUEUE_TYPE_TX 1
#define netif_queue_set_napi(d, q, t, n) do { } while (0)
#define netif_napi_set_irq(n, irq) do { } while (0)
void netif_napi_add(struct net_device *d, struct napi_struct *n, int (*poll)(struct napi_struct *, int));
#define netif_napi_del(n) do { } while (0)
int napi_schedule_prep(struct napi_struct *n);
void __napi_schedule(struct napi_struct *n);
bool napi_complete_done(struct napi_struct *n, int work);
void napi_enable(struct napi_struct *n);
void napi_disable(struct napi_struct *n);
#define netdev_dbg(d, fmt, ...) do { } while (0)
#define netdev_err(d, fmt, ...) shim_log(3, "", fmt, ##__VA_ARGS__)
#define netdev_warn(d, fmt, ...) shim_log(4, "", fmt, ##__VA_ARGS__)
#define netdev_info(d, fmt, ...) shim_log(6, "", fmt, ##__VA_ARGS__)
#define netif_err(p, t, d, fmt, ...) do { if (netif_msg_##t(p)) shim_log(3, (d)->name, fmt, ##__VA_ARGS__); } while (0)
#define netif_warn(p, t, d, fmt, ...) do { if (netif_msg_##t(p)) shim_log(4, (d)->name, fmt, ##__VA_ARGS__); } while (0)
#define netif_notice(p, t, d, fmt, ...) do { if (netif_msg_##t(p)) shim_log(6, (d)->name, fmt, ##__VA_ARGS__); } while (0)
#define netif_info(p, t, d, fmt, ...) do { if (netif_msg_##t(p)) shim_log(6, (d)->name, fmt, ##__VA_ARGS__); } while (0)
#define SPEED_10 10
#define SPEED_100 100
#define SPEED_1000 1000
#define DUPLEX_HALF 0
#define DUPLEX_FULL 1
#define NET_IP_ALIGN 2
#define strscpy(d, s, n) ({ snprintf((d), (n), "%s", (s)); 0; })
dma_addr_t skb_frag_dma_map(struct device *dev, const skb_frag_t *f, size_t off, size_t n, enum dma_data_direction dir);
struct ethtool_eeprom { u32 cmd, magic, offset, len; u8 data[]; };
struct ethtool_ops {
	int (*get_eeprom_len)(struct net_device *);
	int (*get_eeprom)(struct net_device *, struct ethtool_eeprom *, u8 *);
};
#define SIOCGMIIPHY 0x8947
#define SIOCGMIIREG 0x8948
#define SIOCSMIIREG 0x8949
struct mii_ioctl_data { u16 phy_id, reg_num, val_in, val_out; };
struct ifreq { char ifr_name[16]; char ifr_ifru[24]; };
#define if_mii(rq) ((struct mii_ioctl_data *)&(rq)->ifr_ifru)
#endif
