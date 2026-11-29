// SPDX-License-Identifier: GPL-2.0
/* Kernel services part 2: sk_buff, net_device, rtnl, notifiers, Ethernet helpers and the bridge
 * to the Pomelo kernel's interface rings.  All skbs are linear (no page fragments); a path that
 * needs fragments reports it instead of corrupting memory.  Written from the documented behaviour
 * of the APIs; compiled against the real Linux headers. */
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/netdevice.h>
#include <linux/etherdevice.h>
#include <linux/skbuff.h>
#include <linux/rtnetlink.h>
#include <linux/notifier.h>
#include <linux/ethtool.h>
#include <linux/if_vlan.h>
#include <linux/inetdevice.h>
#include <net/net_namespace.h>
#include <net/netns/generic.h>
#include <net/dst.h>
#include <net/netlink.h>
#include <net/genetlink.h>
#include <net/sock.h>
#include <net/dropreason.h>
#include <net/netdev_queues.h>
#include <net/netdev_rx_queue.h>
#include <net/pkt_sched.h>
#include <linux/if_arp.h>
#include <linux/uts_namespace.h>
#include <linux/ethtool_netlink.h>
#include "hl.h"
#include "ksvc.h"

/* ---- namespaces ------------------------------------------------------------------------------ */
struct net init_net;
struct list_head net_namespace_list = LIST_HEAD_INIT(net_namespace_list);
const struct kobj_ns_type_operations net_ns_type_operations;
struct uts_namespace init_uts_ns;
static int next_pernet_id = 1;
#define MAX_PERNET 64

int register_pernet_device(struct pernet_operations *ops)
{
	if (ops->id) {
		if (next_pernet_id >= MAX_PERNET) return -ENOSPC;
		*ops->id = next_pernet_id++;
		if (ops->size) init_net.gen->ptr[*ops->id] = kzalloc(ops->size, GFP_KERNEL);
	}
	if (ops->init) {
		int r = ops->init(&init_net);
		if (r) return r;
	}
	return 0;
}
void unregister_pernet_device(struct pernet_operations *ops)
{
	if (ops->exit) ops->exit(&init_net);
	if (ops->id && ops->size) kfree(init_net.gen->ptr[*ops->id]);
}
int register_pernet_subsys(struct pernet_operations *ops) { return register_pernet_device(ops); }
void unregister_pernet_subsys(struct pernet_operations *ops) { unregister_pernet_device(ops); }
struct net *get_net_ns_by_pid(pid_t pid) { return ERR_PTR(-ESRCH); }
void __put_net(struct net *net) {}
int peernet2id(const struct net *net, struct net *peer) { return 0; }

void ksvc_net_init(void)
{
	refcount_set(&init_net.passive, 1);
	refcount_set(&init_net.ns.__ns_ref, 1);
	init_net.ifindex = 1;
	INIT_LIST_HEAD(&init_net.dev_base_head);
	INIT_LIST_HEAD(&init_net.list);
	list_add(&init_net.list, &net_namespace_list);
	init_net.gen = kzalloc(sizeof(struct net_generic) + MAX_PERNET * sizeof(void *), GFP_KERNEL);
	init_net.gen->s.len = MAX_PERNET;
	idr_init(&init_net.netns_ids);
}

/* ---- rtnl ------------------------------------------------------------------------------------ */
static DEFINE_MUTEX(rtnl_mutex);
static LIST_HEAD(net_todo_list);
void rtnl_lock(void) { mutex_lock(&rtnl_mutex); }
int rtnl_lock_killable(void) { mutex_lock(&rtnl_mutex); return 0; }
int rtnl_trylock(void) { return mutex_trylock(&rtnl_mutex); }
int rtnl_is_locked(void) { return mutex_is_locked(&rtnl_mutex); }
bool refcount_dec_and_rtnl_lock(refcount_t *r) { if (refcount_dec_and_test(r)) { rtnl_lock(); return true; } return false; }

static void netdev_run_todo(void)
{
	while (!list_empty(&net_todo_list)) {
		struct net_device *dev = list_first_entry(&net_todo_list, struct net_device, todo_list);
		list_del_init(&dev->todo_list);
		dev->reg_state = NETREG_UNREGISTERED;
		if (dev->priv_destructor) dev->priv_destructor(dev);
		if (dev->needs_free_netdev) free_netdev(dev);
	}
}
void __rtnl_unlock(void) { mutex_unlock(&rtnl_mutex); }
void rtnl_unlock(void)
{
	netdev_run_todo();
	mutex_unlock(&rtnl_mutex);
}
void rtmsg_ifinfo(int type, struct net_device *dev, unsigned int change, gfp_t flags, u32 portid, const struct nlmsghdr *nlh) {}
void rtmsg_ifinfo_newnet(int type, struct net_device *dev, unsigned int change, gfp_t flags, int *new_nsid, int new_ifindex) {}

/* ---- notifiers ------------------------------------------------------------------------------- */
static struct notifier_block *netdev_chain;
static struct notifier_block *inetaddr_chain;

static int chain_register(struct notifier_block **head, struct notifier_block *nb)
{
	while (*head && (*head)->priority >= nb->priority) head = &(*head)->next;
	nb->next = *head;
	*head = nb;
	return 0;
}
static int chain_unregister(struct notifier_block **head, struct notifier_block *nb)
{
	for (; *head; head = &(*head)->next)
		if (*head == nb) { *head = nb->next; return 0; }
	return -ENOENT;
}
static int chain_call(struct notifier_block *nb, unsigned long val, void *v)
{
	int ret = NOTIFY_DONE;
	for (; nb; nb = nb->next) {
		ret = nb->notifier_call(nb, val, v);
		if (ret & NOTIFY_STOP_MASK) break;
	}
	return ret;
}
int call_netdevice_notifiers(unsigned long val, struct net_device *dev)
{
	struct netdev_notifier_info info = { .dev = dev };
	return chain_call(netdev_chain, val, &info);
}
int call_netdevice_notifiers_info(unsigned long val, struct netdev_notifier_info *info) { return chain_call(netdev_chain, val, info); }
int register_netdevice_notifier(struct notifier_block *nb)
{
	struct net_device *dev;
	chain_register(&netdev_chain, nb);
	/* replay: the new listener learns about what already exists */
	for_each_netdev(&init_net, dev) {
		struct netdev_notifier_info info = { .dev = dev };
		nb->notifier_call(nb, NETDEV_REGISTER, &info);
		if (dev->flags & IFF_UP) nb->notifier_call(nb, NETDEV_UP, &info);
	}
	return 0;
}
int unregister_netdevice_notifier(struct notifier_block *nb) { return chain_unregister(&netdev_chain, nb); }
int register_inetaddr_notifier(struct notifier_block *nb) { return chain_register(&inetaddr_chain, nb); }
int unregister_inetaddr_notifier(struct notifier_block *nb) { return chain_unregister(&inetaddr_chain, nb); }
int register_netdevice_notifier_net(struct net *net, struct notifier_block *nb) { return register_netdevice_notifier(nb); }
int unregister_netdevice_notifier_net(struct net *net, struct notifier_block *nb) { return unregister_netdevice_notifier(nb); }

/* ---- skbuff ---------------------------------------------------------------------------------- */
static struct kmem_cache *skb_cache_dummy;

struct sk_buff *__alloc_skb(unsigned int size, gfp_t gfp, int flags, int node)
{
	struct sk_buff *skb = kzalloc(sizeof(*skb), gfp);
	if (!skb) return NULL;
	unsigned int sz = SKB_DATA_ALIGN(size);
	u8 *data = kzalloc(sz + SKB_DATA_ALIGN(sizeof(struct skb_shared_info)), gfp);
	if (!data) { kfree(skb); return NULL; }
	skb->head = data;
	skb->data = data;
	skb_reset_tail_pointer(skb);
	skb->end = skb->tail + sz;
	skb->truesize = SKB_TRUESIZE(sz);
	refcount_set(&skb->users, 1);
	skb->mac_header = (typeof(skb->mac_header))~0U;
	skb->transport_header = (typeof(skb->transport_header))~0U;
	skb->network_header = 0;
	atomic_set(&skb_shinfo(skb)->dataref, 1);
	return skb;
}
struct sk_buff *__netdev_alloc_skb(struct net_device *dev, unsigned int len, gfp_t gfp)
{
	struct sk_buff *skb = __alloc_skb(len + NET_SKB_PAD, gfp, 0, NUMA_NO_NODE);
	if (skb) {
		skb_reserve(skb, NET_SKB_PAD);
		skb->dev = dev;
	}
	return skb;
}
struct sk_buff *build_skb(void *data, unsigned int frag_size) { hl_abort("build_skb unsupported"); }

static void skb_release_data(struct sk_buff *skb)
{
	struct skb_shared_info *si = skb_shinfo(skb);
	if (atomic_dec_return(&si->dataref) > 0 && skb->cloned) return;
	if (si->frag_list) {
		struct sk_buff *l = si->frag_list;
		while (l) { struct sk_buff *n = l->next; kfree_skb(l); l = n; }
	}
	kfree(skb->head);
}
void sk_skb_reason_drop(const struct sock *sk, struct sk_buff *skb, enum skb_drop_reason reason)
{
	if (!skb_unref(skb)) return;
	if (skb->destructor) skb->destructor(skb);
	skb_release_data(skb);
	kfree(skb);
}
void __kfree_skb(struct sk_buff *skb) { sk_skb_reason_drop(NULL, skb, SKB_DROP_REASON_NOT_SPECIFIED); }
void kfree_skb_list_reason(struct sk_buff *segs, enum skb_drop_reason reason)
{
	while (segs) { struct sk_buff *n = segs->next; kfree_skb_reason(segs, reason); segs = n; }
}
void dev_kfree_skb_any_reason(struct sk_buff *skb, enum skb_drop_reason reason) { sk_skb_reason_drop(NULL, skb, reason); }
void skb_queue_purge_reason(struct sk_buff_head *list, enum skb_drop_reason reason)
{
	struct sk_buff *skb;
	while ((skb = __skb_dequeue(list)) != NULL) kfree_skb_reason(skb, reason);
}

void *skb_put(struct sk_buff *skb, unsigned int len)
{
	void *tmp = skb_tail_pointer(skb);
	SKB_LINEAR_ASSERT(skb);
	skb->tail += len;
	skb->len += len;
	if (unlikely(skb->tail > skb->end)) hl_abort("skb_put: over-run");
	return tmp;
}
void *skb_push(struct sk_buff *skb, unsigned int len)
{
	skb->data -= len;
	skb->len += len;
	if (unlikely(skb->data < skb->head)) hl_abort("skb_push: under-run");
	return skb->data;
}
void *skb_pull(struct sk_buff *skb, unsigned int len) { return skb_pull_inline(skb, len); }
void skb_trim(struct sk_buff *skb, unsigned int len)
{
	if (skb->len > len) __skb_trim(skb, len);
}
void *skb_pull_data(struct sk_buff *skb, size_t len) { return skb->len >= len ? skb_pull_inline(skb, len) : NULL; }
int ___pskb_trim(struct sk_buff *skb, unsigned int len)
{
	if (len < skb->len) { skb->len = len; skb_set_tail_pointer(skb, len); skb->data_len = 0; }
	return 0;
}
void *__pskb_pull_tail(struct sk_buff *skb, int delta)
{
	/* all our skbs are linear: reaching here means the packet is shorter than asked */
	return NULL;
}
void skb_queue_head(struct sk_buff_head *list, struct sk_buff *newsk) { __skb_queue_head(list, newsk); }
void skb_queue_tail(struct sk_buff_head *list, struct sk_buff *newsk) { __skb_queue_tail(list, newsk); }
struct sk_buff *skb_dequeue(struct sk_buff_head *list) { return __skb_dequeue(list); }
struct sk_buff *skb_dequeue_tail(struct sk_buff_head *list) { return __skb_dequeue_tail(list); }
void skb_unlink(struct sk_buff *skb, struct sk_buff_head *list) { __skb_unlink(skb, list); }
void skb_insert(struct sk_buff *old, struct sk_buff *newsk, struct sk_buff_head *list) { __skb_insert(newsk, old->prev, old, list); }
void skb_append(struct sk_buff *old, struct sk_buff *newsk, struct sk_buff_head *list) { __skb_queue_after(list, old, newsk); }
void skb_queue_head_dummy(void) {}

static void copy_skb_header(struct sk_buff *n, const struct sk_buff *o)
{
	unsigned long off = offsetof(struct sk_buff, cb);
	/* the control block and the metadata after it travel with the copy */
	memcpy(n->cb, o->cb, sizeof o->cb);
	n->dev = o->dev; n->priority = o->priority; n->protocol = o->protocol; n->queue_mapping = o->queue_mapping;
	n->mark = o->mark; n->ip_summed = o->ip_summed; n->pkt_type = o->pkt_type; n->tstamp = o->tstamp;
	n->mac_len = o->mac_len; n->csum = o->csum; n->vlan_proto = o->vlan_proto; n->vlan_tci = o->vlan_tci;
	n->sk = NULL; n->destructor = NULL;
	n->mac_header = o->mac_header; n->network_header = o->network_header; n->transport_header = o->transport_header;
	n->nohdr = 0; n->cloned = 0;
	skb_shinfo(n)->gso_size = skb_shinfo(o)->gso_size;
	skb_shinfo(n)->tx_flags = skb_shinfo(o)->tx_flags;
	(void)off;
}
/* headers are offsets here (NET_SKBUFF_DATA_USES_OFFSET), so they stay valid for a same-layout copy */

struct sk_buff *skb_clone(struct sk_buff *skb, gfp_t gfp)
{
	struct sk_buff *n = kmemdup(skb, sizeof(*skb), gfp);
	if (!n) return NULL;
	n->next = n->prev = NULL;
	n->sk = NULL;
	n->destructor = NULL;
	refcount_set(&n->users, 1);
	n->cloned = 1;
	skb->cloned = 1;
	atomic_inc(&skb_shinfo(skb)->dataref);
	return n;
}
struct sk_buff *skb_clone_sk(struct sk_buff *skb) { return skb_clone(skb, GFP_ATOMIC); }
struct sk_buff *skb_copy(const struct sk_buff *skb, gfp_t gfp)
{
	unsigned int headroom = skb_headroom(skb);
	struct sk_buff *n = __alloc_skb(headroom + skb->len, gfp, 0, NUMA_NO_NODE);
	if (!n) return NULL;
	skb_reserve(n, headroom);
	skb_put(n, skb->len);
	memcpy(n->data, skb->data, skb->len);
	copy_skb_header(n, skb);
	return n;
}
struct sk_buff *skb_copy_expand(const struct sk_buff *skb, int newheadroom, int newtailroom, gfp_t gfp)
{
	struct sk_buff *n = __alloc_skb(newheadroom + skb->len + newtailroom, gfp, 0, NUMA_NO_NODE);
	if (!n) return NULL;
	skb_reserve(n, newheadroom);
	skb_put(n, skb->len);
	memcpy(n->data, skb->data, skb->len);
	copy_skb_header(n, skb);
	/* header offsets are relative to head: shift them by the change of headroom */
	long d = newheadroom - (long)skb_headroom(skb);
	if (skb_mac_header_was_set(skb)) n->mac_header += d;
	n->network_header += d;
	if (skb_transport_header_was_set(skb)) n->transport_header += d;
	return n;
}
int pskb_expand_head(struct sk_buff *skb, int nhead, int ntail, gfp_t gfp)
{
	int size = skb_end_offset(skb) + nhead + ntail;
	u8 *data = kzalloc(SKB_DATA_ALIGN(size) + SKB_DATA_ALIGN(sizeof(struct skb_shared_info)), gfp);
	if (!data) return -ENOMEM;
	unsigned int off = skb->data - skb->head;
	memcpy(data + nhead, skb->head, skb_end_offset(skb));
	memcpy(data + SKB_DATA_ALIGN(size), skb_shinfo(skb), offsetof(struct skb_shared_info, frags));
	atomic_set(&((struct skb_shared_info *)(data + SKB_DATA_ALIGN(size)))->dataref, 1);
	if (skb->cloned) {
		if (atomic_dec_return(&skb_shinfo(skb)->dataref) <= 0) kfree(skb->head);
	} else {
		kfree(skb->head);
	}
	skb->head = data;
	skb->data = data + nhead + off;
	skb->end = SKB_DATA_ALIGN(size);
	skb->tail += nhead;
	if (skb_mac_header_was_set(skb)) skb->mac_header += nhead;
	skb->network_header += nhead;
	if (skb_transport_header_was_set(skb)) skb->transport_header += nhead;
	skb->cloned = 0;
	skb->hdr_len = 0;
	skb->nohdr = 0;
	return 0;
}
int skb_copy_bits(const struct sk_buff *skb, int offset, void *to, int len)
{
	if (offset < 0 || offset + len > (int)skb->len) return -EFAULT;
	memcpy(to, skb->data + offset, len);
	return 0;
}
int skb_ensure_writable(struct sk_buff *skb, unsigned int write_len)
{
	if (!pskb_may_pull(skb, write_len)) return -ENOMEM;
	if (!skb_cloned(skb) || skb_clone_writable(skb, write_len)) return 0;
	return pskb_expand_head(skb, 0, 0, GFP_ATOMIC);
}
int skb_checksum_help(struct sk_buff *skb) { skb->ip_summed = CHECKSUM_NONE; return 0; }
int skb_csum_hwoffload_help(struct sk_buff *skb, const netdev_features_t features) { return 0; }
struct sk_buff *__skb_gso_segment(struct sk_buff *skb, netdev_features_t features, bool tx_path) { return ERR_PTR(-EOPNOTSUPP); }
void __skb_get_hash_net(const struct net *net, struct sk_buff *skb) {}
void skb_complete_wifi_ack(struct sk_buff *skb, bool acked) { kfree_skb(skb); }
struct vlan_type_depth __vlan_get_protocol_offset(const struct sk_buff *skb, __be16 type, int mac_offset)
{
	return (struct vlan_type_depth){ .type = type, .depth = ETH_HLEN };
}
unsigned int skb_find_text_dummy;
void skb_set_owner_w(struct sk_buff *skb, struct sock *sk) {}
void sock_wfree(struct sk_buff *skb) {}
void kfree_skb_partial(struct sk_buff *skb, bool head_stolen) { kfree_skb(skb); }
struct sk_buff *skb_realloc_headroom(struct sk_buff *skb, unsigned int headroom)
{
	struct sk_buff *n = skb_copy_expand(skb, headroom, skb_tailroom(skb), GFP_ATOMIC);
	return n;
}
void *__skb_pad_dummy;
int __skb_pad(struct sk_buff *skb, int pad, bool free_on_error)
{
	if (skb_tailroom(skb) < pad && pskb_expand_head(skb, 0, pad, GFP_ATOMIC)) {
		if (free_on_error) kfree_skb(skb);
		return -ENOMEM;
	}
	memset(skb->data + skb->len, 0, pad);
	return 0;
}
void skb_trim_dummy(void) {}
bool skb_try_coalesce(struct sk_buff *to, struct sk_buff *from, bool *fragstolen, int *delta_truesize) { return false; }
void skb_headers_offset_update(struct sk_buff *skb, int off) {}
void skb_init(void) {}
struct sk_buff *napi_build_skb(void *data, unsigned int frag_size) { hl_abort("napi_build_skb unsupported"); }

/* ---- sockets used by the netlink code (just enough of struct sock) --------------------------- */
const struct dst_ops *dst_ops_dummy;
void dst_release(struct dst_entry *dst) {}
void dst_release_immediate(struct dst_entry *dst) {}
void drop_reasons_register_subsys(enum skb_drop_reason_subsys subsys, const struct drop_reason_list *list) {}
void drop_reasons_unregister_subsys(enum skb_drop_reason_subsys subsys) {}

/* ---- net_device ------------------------------------------------------------------------------ */
static LIST_HEAD(dev_list);
static int local_ifindex = 1000;
static const struct ethtool_ops default_ethtool_ops;

struct net_device *alloc_netdev_mqs(int sizeof_priv, const char *name, unsigned char name_assign_type, void (*setup)(struct net_device *), unsigned int txqs, unsigned int rxqs)
{
	struct net_device *dev = kzalloc_flex(*dev, priv, sizeof_priv, GFP_KERNEL);
	if (!dev) return NULL;
	dev->priv_len = sizeof_priv;
	refcount_set(&dev->dev_refcnt, 1);
	dev->dev_addr = dev->dev_addr_shadow;
	netdev_hw_addr_list_init_dummy:
	__hw_addr_init(&dev->uc);
	__hw_addr_init(&dev->mc);
	dev_net_set(dev, &init_net);
	dev->gso_max_size = GSO_LEGACY_MAX_SIZE;
	dev->gso_max_segs = GSO_MAX_SEGS;
	dev->upper_level = 1;
	dev->lower_level = 1;
	INIT_LIST_HEAD(&dev->napi_list);
	INIT_LIST_HEAD(&dev->unreg_list);
	INIT_LIST_HEAD(&dev->close_list);
	INIT_LIST_HEAD(&dev->link_watch_list);
	INIT_LIST_HEAD(&dev->adj_list.upper);
	INIT_LIST_HEAD(&dev->adj_list.lower);
	INIT_LIST_HEAD(&dev->ptype_all);
	INIT_LIST_HEAD(&dev->ptype_specific);
	INIT_LIST_HEAD(&dev->todo_list);
	mutex_init(&dev->lock);
	dev->priv_flags = IFF_XMIT_DST_RELEASE | IFF_XMIT_DST_RELEASE_PERM;
	setup(dev);
	if (!dev->tx_queue_len) { dev->priv_flags |= IFF_NO_QUEUE; dev->tx_queue_len = DEFAULT_TX_QUEUE_LEN; }
	dev->num_tx_queues = txqs;
	dev->real_num_tx_queues = txqs;
	dev->_tx = kcalloc(txqs, sizeof(struct netdev_queue), GFP_KERNEL);
	for (unsigned i = 0; i < txqs; i++) { dev->_tx[i].dev = dev; }
	dev->num_rx_queues = rxqs;
	dev->real_num_rx_queues = rxqs;
	dev->_rx = kcalloc(rxqs, sizeof(struct netdev_rx_queue), GFP_KERNEL);
	dev->ethtool = kzalloc(sizeof(*dev->ethtool), GFP_KERNEL);
	dev->cfg = kzalloc(sizeof(*dev->cfg), GFP_KERNEL);
	dev->cfg_pending = dev->cfg;
	dev->napi_config = kcalloc(max(txqs, rxqs), sizeof(*dev->napi_config), GFP_KERNEL);
	dev->num_napi_configs = max(txqs, rxqs);
	strscpy(dev->name, name, sizeof dev->name);
	dev->name_assign_type = name_assign_type;
	if (!dev->ethtool_ops) dev->ethtool_ops = &default_ethtool_ops;
	return dev;
}
void free_netdev(struct net_device *dev)
{
	if (dev->reg_state == NETREG_REGISTERED || dev->reg_state == NETREG_UNREGISTERING) {
		/* freed by the todo run after unregistration */
		dev->needs_free_netdev = true;
		return;
	}
	if (dev->pcpu_stat_type) kfree(dev->tstats);
	kfree(dev->_tx);
	kfree(dev->_rx);
	kfree(dev->ethtool);
	kfree(dev->cfg);
	kfree(dev->napi_config);
	kfree(dev);
}
void netdev_set_default_ethtool_ops(struct net_device *dev, const struct ethtool_ops *ops) { if (dev->ethtool_ops == &default_ethtool_ops) dev->ethtool_ops = ops; }
u32 ethtool_op_get_link(struct net_device *dev) { return netif_carrier_ok(dev); }
void ether_setup(struct net_device *dev)
{
	dev->type = ARPHRD_ETHER;
	dev->hard_header_len = ETH_HLEN;
	dev->min_header_len = ETH_HLEN;
	dev->mtu = ETH_DATA_LEN;
	dev->min_mtu = ETH_MIN_MTU;
	dev->max_mtu = ETH_DATA_LEN;
	dev->addr_len = ETH_ALEN;
	dev->tx_queue_len = DEFAULT_TX_QUEUE_LEN;
	dev->flags |= IFF_BROADCAST | IFF_MULTICAST;
	dev->priv_flags |= IFF_TX_SKB_SHARING;
	eth_broadcast_addr(dev->broadcast);
}
int eth_mac_addr(struct net_device *dev, void *p)
{
	struct sockaddr *addr = p;
	if (!is_valid_ether_addr(addr->sa_data)) return -EADDRNOTAVAIL;
	dev_addr_set(dev, addr->sa_data);
	return 0;
}
int eth_validate_addr(struct net_device *dev) { return is_valid_ether_addr(dev->dev_addr) ? 0 : -EADDRNOTAVAIL; }
__be16 eth_type_trans(struct sk_buff *skb, struct net_device *dev)
{
	const struct ethhdr *eth;
	skb->dev = dev;
	skb_reset_mac_header(skb);
	eth = (struct ethhdr *)skb->data;
	skb_pull_inline(skb, ETH_HLEN);
	if (unlikely(is_multicast_ether_addr_64bits(eth->h_dest))) {
		if (ether_addr_equal_64bits(eth->h_dest, dev->broadcast)) skb->pkt_type = PACKET_BROADCAST;
		else skb->pkt_type = PACKET_MULTICAST;
	} else if (unlikely(!ether_addr_equal_64bits(eth->h_dest, dev->dev_addr))) {
		skb->pkt_type = PACKET_OTHERHOST;
	} else {
		skb->pkt_type = PACKET_HOST;
	}
	if (eth_proto_is_802_3(eth->h_proto)) return eth->h_proto;
	return htons(ETH_P_802_2);
}
void dev_addr_mod(struct net_device *dev, unsigned int offset, const void *addr, size_t len) { memcpy(((u8 *)dev->dev_addr) + offset, addr, len); }
void __hw_addr_init(struct netdev_hw_addr_list *list) { INIT_LIST_HEAD(&list->list); list->count = 0; }
int __hw_addr_sync(struct netdev_hw_addr_list *to, struct netdev_hw_addr_list *from, int addr_len) { return 0; }
void __hw_addr_unsync(struct netdev_hw_addr_list *to, struct netdev_hw_addr_list *from, int addr_len) {}

/* A device whose Ethernet frames go to the Pomelo kernel: everything of type ARPHRD_ETHER that cfg80211 registers. */
static bool bridged(struct net_device *dev) { return dev->type == ARPHRD_ETHER && dev->ieee80211_ptr; }

struct net_device *__dev_get_by_index(struct net *net, int ifindex)
{
	struct net_device *d;
	for_each_netdev(&init_net, d) if (d->ifindex == ifindex) return d;
	return NULL;
}
struct net_device *dev_get_by_index(struct net *net, int ifindex)
{
	struct net_device *d = __dev_get_by_index(net, ifindex);
	if (d) dev_hold(d);
	return d;
}
struct net_device *__dev_get_by_name(struct net *net, const char *name)
{
	struct net_device *d;
	for_each_netdev(&init_net, d) if (!strcmp(d->name, name)) return d;
	return NULL;
}
struct net_device *dev_get_by_name(struct net *net, const char *name)
{
	struct net_device *d = __dev_get_by_name(net, name);
	if (d) dev_hold(d);
	return d;
}
int dev_alloc_name(struct net_device *dev, const char *name)
{
	char buf[IFNAMSIZ];
	char *pct = strchr(name, '%');
	if (!pct) {
		if (__dev_get_by_name(&init_net, name)) return -EEXIST;
		strscpy(dev->name, name, IFNAMSIZ);
		return 0;
	}
	for (int i = 0; i < 1000; i++) {
		snprintf(buf, sizeof buf, name, i);
		if (!__dev_get_by_name(&init_net, buf)) { strscpy(dev->name, buf, IFNAMSIZ); return i; }
	}
	return -ENFILE;
}
int dev_get_valid_name(struct net *net, struct net_device *dev, const char *name) { return dev_alloc_name(dev, name) < 0 ? -EEXIST : 0; }
int dev_change_net_namespace(struct net_device *dev, struct net *net, const char *pat) { return -EOPNOTSUPP; }
int dev_set_mac_address(struct net_device *dev, struct sockaddr_storage *ss, struct netlink_ext_ack *ex)
{
	if (!dev->netdev_ops->ndo_set_mac_address) return -EOPNOTSUPP;
	return dev->netdev_ops->ndo_set_mac_address(dev, ss);
}
void netdev_state_change(struct net_device *dev) { call_netdevice_notifiers(NETDEV_CHANGE, dev); }
void netif_carrier_on(struct net_device *dev)
{
	if (test_and_clear_bit(__LINK_STATE_NOCARRIER, &dev->state)) {
		if (bridged(dev)) hl_np_set_carrier(dev->ifindex, 1);
		netdev_state_change(dev);
	}
}
void netif_carrier_off(struct net_device *dev)
{
	if (!test_and_set_bit(__LINK_STATE_NOCARRIER, &dev->state)) {
		if (bridged(dev)) hl_np_set_carrier(dev->ifindex, 0);
		netdev_state_change(dev);
	}
}
void netif_set_tso_max_size(struct net_device *dev, unsigned int size) {}
int netif_set_real_num_tx_queues(struct net_device *dev, unsigned int n) { dev->real_num_tx_queues = n; return 0; }
void netif_tx_wake_all_queues_dummy(void) {}
void __netif_schedule(struct Qdisc *q) {}
void netif_tx_stop_all_queues_dummy(void) {}

int register_netdevice(struct net_device *dev)
{
	int r;
	if (dev->reg_state != NETREG_UNINITIALIZED) return -EINVAL;
	if (dev->netdev_ops && dev->netdev_ops->ndo_init) {
		r = dev->netdev_ops->ndo_init(dev);
		if (r) return r;
	}
	switch (dev->pcpu_stat_type) {
	case NETDEV_PCPU_STAT_LSTATS: dev->lstats = kzalloc(sizeof(struct pcpu_lstats), GFP_KERNEL); break;
	case NETDEV_PCPU_STAT_TSTATS: dev->tstats = kzalloc(sizeof(struct pcpu_sw_netstats), GFP_KERNEL); break;
	case NETDEV_PCPU_STAT_DSTATS: dev->dstats = kzalloc(sizeof(struct pcpu_dstats), GFP_KERNEL); break;
	default: break;
	}
	call_netdevice_notifiers(NETDEV_POST_INIT, dev);
	r = dev_alloc_name(dev, dev->name);
	if (r < 0) goto err;
	if (bridged(dev)) {
		/* the Pomelo kernel owns interface names and indexes; it may rename (wlan%d -> wlan0) */
		char nm[IFNAMSIZ];
		strscpy(nm, dev->name, sizeof nm);
		r = hl_np_netdev_register(nm, dev->dev_addr, 1);
		if (r < 0) { pr_err("netproxy refused interface %s: %d\n", dev->name, r); goto err; }
		dev->ifindex = r;
		strscpy(dev->name, nm, IFNAMSIZ);
	} else {
		dev->ifindex = ++local_ifindex;
	}
	dev->reg_state = NETREG_REGISTERED;
	set_bit(__LINK_STATE_PRESENT, &dev->state);
	set_bit(__LINK_STATE_NOCARRIER, &dev->state);
	list_add_tail(&dev->dev_list, &init_net.dev_base_head);
	dev_hold(dev);
	if (hl_verbose()) pr_info("netdev %s registered, ifindex %d%s\n", dev->name, dev->ifindex, bridged(dev) ? " (bridged to the kernel)" : "");
	call_netdevice_notifiers(NETDEV_REGISTER, dev);
	return 0;
err:
	if (dev->netdev_ops && dev->netdev_ops->ndo_uninit) dev->netdev_ops->ndo_uninit(dev);
	return r < 0 ? r : -EINVAL;
}
int register_netdev(struct net_device *dev)
{
	rtnl_lock();
	int r = register_netdevice(dev);
	rtnl_unlock();
	return r;
}

int dev_open(struct net_device *dev, struct netlink_ext_ack *extack)
{
	if (dev->flags & IFF_UP) return 0;
	const struct net_device_ops *ops = dev->netdev_ops;
	int r = 0;
	call_netdevice_notifiers(NETDEV_PRE_UP, dev);
	set_bit(__LINK_STATE_START, &dev->state);
	if (ops->ndo_validate_addr) r = ops->ndo_validate_addr(dev);
	if (!r && ops->ndo_open) r = ops->ndo_open(dev);
	if (r) { clear_bit(__LINK_STATE_START, &dev->state); return r; }
	dev->flags |= IFF_UP;
	call_netdevice_notifiers(NETDEV_UP, dev);
	return 0;
}
void dev_close(struct net_device *dev)
{
	if (!(dev->flags & IFF_UP)) return;
	call_netdevice_notifiers(NETDEV_GOING_DOWN, dev);
	clear_bit(__LINK_STATE_START, &dev->state);
	if (dev->netdev_ops->ndo_stop) dev->netdev_ops->ndo_stop(dev);
	dev->flags &= ~IFF_UP;
	call_netdevice_notifiers(NETDEV_DOWN, dev);
}
void dev_close_many(struct list_head *head, bool unlink)
{
	struct net_device *d, *t;
	list_for_each_entry_safe(d, t, head, close_list) { dev_close(d); if (unlink) list_del_init(&d->close_list); }
}
int dev_set_flags_dummy;

void unregister_netdevice_queue(struct net_device *dev, struct list_head *head)
{
	if (dev->reg_state != NETREG_REGISTERED) return;
	dev->reg_state = NETREG_UNREGISTERING;
	dev_close(dev);
	call_netdevice_notifiers(NETDEV_UNREGISTER, dev);
	if (bridged(dev)) hl_np_netdev_unregister(dev->ifindex);
	list_del(&dev->dev_list);
	if (dev->netdev_ops && dev->netdev_ops->ndo_uninit) dev->netdev_ops->ndo_uninit(dev);
	list_add_tail(&dev->todo_list, &net_todo_list);
	dev_put(dev);
}
void unregister_netdevice_many(struct list_head *head)
{
	struct net_device *d, *t;
	list_for_each_entry_safe(d, t, head, unreg_list) { list_del_init(&d->unreg_list); unregister_netdevice_queue(d, NULL); }
}
void unregister_netdev(struct net_device *dev)
{
	rtnl_lock();
	unregister_netdevice_queue(dev, NULL);
	rtnl_unlock();
}

/* The kernel changed the administrative state (ip link set up/down) or operstate. */
void ksvc_netdev_event(int ifindex, int admin_up, int oper, int linkmode)
{
	struct net_device *dev = __dev_get_by_index(&init_net, ifindex);
	if (!dev) return;
	dev->operstate = oper;
	dev->link_mode = linkmode;
	rtnl_lock();
	if (admin_up && !(dev->flags & IFF_UP)) {
		int r = dev_open(dev, NULL);
		if (r) pr_err("%s: cannot be brought up: %d\n", dev->name, r);
		else if (hl_verbose()) pr_info("%s: up\n", dev->name);
	} else if (!admin_up && (dev->flags & IFF_UP)) {
		dev_close(dev);
		if (hl_verbose()) pr_info("%s: down\n", dev->name);
	}
	rtnl_unlock();
}

/* ---- data path ------------------------------------------------------------------------------- */
int __dev_queue_xmit(struct sk_buff *skb, struct net_device *sb_dev)
{
	struct net_device *dev = skb->dev;
	const struct net_device_ops *ops = dev->netdev_ops;
	if (!(dev->flags & IFF_UP)) { kfree_skb(skb); return -ENETDOWN; }
	if (ops->ndo_select_queue) skb_set_queue_mapping(skb, ops->ndo_select_queue(dev, skb, sb_dev) % dev->real_num_tx_queues);
	netdev_tx_t r = ops->ndo_start_xmit(skb, dev);
	return r == NETDEV_TX_OK ? 0 : NET_XMIT_DROP;
}

/* Frame from the Pomelo kernel (its stack or an AF_PACKET socket) to the radio. */
void ksvc_net_tx(int ifindex, const void *frame, size_t len)
{
	struct net_device *dev = __dev_get_by_index(&init_net, ifindex);
	if (!dev || !(dev->flags & IFF_UP) || len < ETH_HLEN) return;
	struct sk_buff *skb = netdev_alloc_skb(dev, len + dev->needed_headroom + 64);
	if (!skb) return;
	skb_reserve(skb, dev->needed_headroom + 32);
	memcpy(skb_put(skb, len), frame, len);
	skb->protocol = ((__be16 *)((u8 *)frame + 12))[0];
	skb_reset_mac_header(skb);
	skb_reset_network_header(skb);
	skb->pkt_type = PACKET_OUTGOING;
	skb->dev = dev;
	dev->stats.tx_packets++;
	/* mac80211 expects the Ethernet header at data (it converts to 802.11 itself) */
	local_bh_disable();
	dev_queue_xmit(skb);
	local_bh_enable();
}

static int deliver_to_kernel(struct sk_buff *skb)
{
	struct net_device *dev = skb->dev;
	if (!dev || !(dev->flags & IFF_UP) || !bridged(dev)) { kfree_skb(skb); return NET_RX_DROP; }
	/* eth_type_trans() pulled the Ethernet header: it is still in front of data */
	unsigned int len = skb->len + ETH_HLEN;
	if (skb_headroom(skb) >= ETH_HLEN && len <= 1514) {
		if (hl_np_rx(dev->ifindex, skb->data - ETH_HLEN, len) == 0) {
			dev->stats.rx_packets++; dev->stats.rx_bytes += skb->len;
		} else {
			dev->stats.rx_dropped++;
		}
	} else {
		dev->stats.rx_dropped++;
	}
	consume_skb(skb);
	return NET_RX_SUCCESS;
}
int netif_receive_skb(struct sk_buff *skb) { return deliver_to_kernel(skb); }
int netif_rx(struct sk_buff *skb) { return deliver_to_kernel(skb); }
void netif_receive_skb_list(struct list_head *head)
{
	struct sk_buff *skb, *next;
	list_for_each_entry_safe(skb, next, head, list) { list_del(&skb->list); deliver_to_kernel(skb); }
}
gro_result_t gro_receive_skb(struct gro_node *gro, struct sk_buff *skb) { deliver_to_kernel(skb); return GRO_NORMAL; }

/* ---- messages about devices ------------------------------------------------------------------ */
static void ndprintk(const char *lvl, const struct net_device *dev, const char *fmt, va_list ap)
{
	char buf[256];
	int n = snprintf(buf, sizeof buf, "%s%s%s: ", lvl, dev ? netdev_name(dev) : "(null)", dev ? netdev_reg_state(dev) : "");
	vsnprintf(buf + n, sizeof buf - n, fmt, ap);
	printk("%s", buf);
}
#define NDP(name, lvl) void name(const struct net_device *dev, const char *fmt, ...) { va_list ap; va_start(ap, fmt); ndprintk(lvl, dev, fmt, ap); va_end(ap); }
NDP(netdev_err, KERN_ERR)
NDP(netdev_warn, KERN_WARNING)
NDP(netdev_notice, KERN_NOTICE)
NDP(netdev_info, KERN_INFO)
NDP(netdev_emerg, KERN_EMERG)
NDP(netdev_alert, KERN_ALERT)
NDP(netdev_crit, KERN_CRIT)
void netdev_printk(const char *level, const struct net_device *dev, const char *fmt, ...) { va_list ap; va_start(ap, fmt); ndprintk(level, dev, fmt, ap); va_end(ap); }
int netdev_refcnt_read(const struct net_device *dev) { return refcount_read(&dev->dev_refcnt); }

/* ---- NAPI: scheduled polls run from a work item on the host's coroutines ---------------------------- */
static LIST_HEAD(napi_scheduled);
static struct work_struct napi_work;
static bool napi_work_init;
static void napi_work_fn(struct work_struct *w)
{
	for (int rounds = 0; rounds < 64 && !list_empty(&napi_scheduled); rounds++) {
		struct napi_struct *n, *next;
		list_for_each_entry_safe(n, next, &napi_scheduled, poll_list) {
			int done = n->poll(n, n->weight ? n->weight : 64);
			if (done < (n->weight ? n->weight : 64) && !list_empty(&n->poll_list) && test_bit(NAPI_STATE_SCHED, &n->state)) {
				/* the poll function returned below budget without completing: do it for it, as net/core would */
				list_del_init(&n->poll_list);
				clear_bit(NAPI_STATE_SCHED, &n->state);
			}
		}
	}
	if (!list_empty(&napi_scheduled)) queue_work(system_wq, &napi_work);
}
void netif_napi_add_weight_locked(struct net_device *dev, struct napi_struct *napi, int (*poll)(struct napi_struct *, int), int weight)
{
	if (!napi_work_init) { INIT_WORK(&napi_work, napi_work_fn); napi_work_init = true; }
	memset(napi, 0, sizeof *napi);
	INIT_LIST_HEAD(&napi->poll_list);
	INIT_LIST_HEAD(&napi->dev_list);
	napi->dev = dev; napi->poll = poll; napi->weight = weight;
	set_bit(NAPI_STATE_SCHED, &napi->state);   /* disabled until napi_enable() */
	set_bit(NAPI_STATE_NPSVC, &napi->state);
	list_add_tail(&napi->dev_list, &dev->napi_list);
}
void __netif_napi_del_locked(struct napi_struct *napi) { list_del_init(&napi->poll_list); list_del_init(&napi->dev_list); }
void napi_enable(struct napi_struct *n) { clear_bit(NAPI_STATE_SCHED, &n->state); clear_bit(NAPI_STATE_NPSVC, &n->state); clear_bit(NAPI_STATE_DISABLE, &n->state); }
void napi_disable(struct napi_struct *n)
{
	set_bit(NAPI_STATE_DISABLE, &n->state);
	list_del_init(&n->poll_list);
	set_bit(NAPI_STATE_SCHED, &n->state);
	set_bit(NAPI_STATE_NPSVC, &n->state);
}
bool napi_schedule_prep(struct napi_struct *n)
{
	if (test_bit(NAPI_STATE_DISABLE, &n->state)) return false;
	return !test_and_set_bit(NAPI_STATE_SCHED, &n->state);
}
void __napi_schedule(struct napi_struct *n)
{
	list_add_tail(&n->poll_list, &napi_scheduled);
	queue_work(system_wq, &napi_work);
}
bool napi_complete_done(struct napi_struct *n, int work_done)
{
	list_del_init(&n->poll_list);
	clear_bit(NAPI_STATE_SCHED, &n->state);
	return true;
}
struct net_device *alloc_netdev_dummy(int sizeof_priv) { return alloc_netdev_mqs(sizeof_priv, "dummy#", NET_NAME_UNKNOWN, ether_setup, 1, 1); }
void netdev_rss_key_fill(void *buffer, size_t len) { for (size_t i = 0; i < len; i++) ((u8 *)buffer)[i] = 0x6d + i * 7; }
int skb_to_sgvec(struct sk_buff *skb, struct scatterlist *sg, int offset, int len)
{
	hl_abort("skb_to_sgvec: scatter-gather skb mapping is not supported by the Wi-Fi host (a TX path with fragments was reached)");
}
void ip_send_check(struct iphdr *iph)
{
	iph->check = 0;
	u32 sum = 0; const u16 *p = (const u16 *)iph;
	for (int i = 0; i < iph->ihl * 2; i++) sum += p[i];
	while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
	iph->check = ~sum;
}
