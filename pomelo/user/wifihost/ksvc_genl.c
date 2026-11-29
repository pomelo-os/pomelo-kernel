// SPDX-License-Identifier: GPL-2.0
/* Kernel services part 3: generic netlink as seen by a family implementation (nl80211, hwsim).
 * Requests arrive from the Pomelo kernel through /dev/netproxy; this file plays the part of
 * net/netlink/genetlink.c: look up the operation, check privileges, validate attributes against the
 * policy, call pre_doit/doit/post_doit or run a dump chunk by chunk, build ACKs and errors.
 * Written from the documented behaviour of the genetlink API. */
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/netdevice.h>
#include <linux/skbuff.h>
#include <linux/netlink.h>
#include <net/netlink.h>
#include <net/genetlink.h>
#include <net/sock.h>
#include <net/net_namespace.h>
#include "hl.h"
#include "ksvc.h"

#define REPLY_MAX 60000
#define DUMP_CHUNK 16384
#define MAX_FAMILIES 8
#define MAX_DUMPS 16

struct reqctx {
	unsigned req_id, portid, seq;
	unsigned uid, gid, pid;
	unsigned flags;
	size_t used;
	u8 buf[REPLY_MAX];
	struct nlmsghdr hdr;
};

static struct genl_family *families[MAX_FAMILIES];
static unsigned family_group0[MAX_FAMILIES];
static struct sock fake_sk;

struct dump_state {
	int used;
	unsigned req_id, portid, seq;
	struct genl_family *fam;
	struct netlink_callback cb;
	struct genl_dumpit_info info;
	struct nlattr **attrs;
	struct sk_buff *reqskb;
	struct nlmsghdr *nlh_copy;
	struct genl_split_ops op;
};
static struct dump_state dumps[MAX_DUMPS];

static struct reqctx *cur_req(void) { return current->journal_info; }

/* ---- sending ---------------------------------------------------------------------------------- */
static void flush_reply(struct reqctx *r, int final)
{
	hl_np_reply(r->req_id, final, r->buf, r->used);
	r->used = 0;
}
static void reply_append(struct reqctx *r, const void *data, size_t len)
{
	if (len > REPLY_MAX) return;
	if (r->used + len > REPLY_MAX) flush_reply(r, 0);
	memcpy(r->buf + r->used, data, len);
	r->used += (len + 3) & ~3u;
}

int netlink_unicast(struct sock *ssk, struct sk_buff *skb, u32 portid, int nonblock)
{
	struct reqctx *r = cur_req();
	int len = skb->len;
	if (r && portid == r->portid) reply_append(r, skb->data, skb->len);
	else hl_np_unicast(portid, skb->data, skb->len);
	consume_skb(skb);
	return len;
}
int netlink_broadcast_filtered(struct sock *ssk, struct sk_buff *skb, u32 portid, u32 group, gfp_t allocation, netlink_filter_fn filter, void *filter_data)
{
	/* `group` is the family-relative index+1 for genl users (see genlmsg_multicast_allns) */
	hl_np_mcast(group, portid, skb->data, skb->len);
	consume_skb(skb);
	return 0;
}
int netlink_broadcast(struct sock *ssk, struct sk_buff *skb, u32 portid, u32 group, gfp_t allocation)
{
	return netlink_broadcast_filtered(ssk, skb, portid, group, allocation, NULL, NULL);
}
int netlink_register_notifier(struct notifier_block *nb) { return 0; }
int netlink_unregister_notifier(struct notifier_block *nb) { return 0; }
void do_trace_netlink_extack(const char *msg) { pr_debug("netlink extack: %s\n", msg); }
bool __netlink_ns_capable(const struct netlink_skb_parms *nsp, struct user_namespace *ns, int cap) { return nsp->creds.uid.val == 0; }
bool netlink_ns_capable(const struct sk_buff *skb, struct user_namespace *ns, int cap) { return __netlink_ns_capable(&NETLINK_CB(skb), ns, cap); }
bool netlink_capable(const struct sk_buff *skb, int cap) { return __netlink_ns_capable(&NETLINK_CB(skb), NULL, cap); }
bool netlink_net_capable(const struct sk_buff *skb, int cap) { return __netlink_ns_capable(&NETLINK_CB(skb), NULL, cap); }
bool file_ns_capable_dummy;
struct sk_buff *netlink_alloc_large_skb(unsigned int size, int broadcast) { return alloc_skb(size, GFP_KERNEL); }

void *genlmsg_put(struct sk_buff *skb, u32 portid, u32 seq, const struct genl_family *family, int flags, u8 cmd)
{
	struct nlmsghdr *nlh;
	struct genlmsghdr *hdr;
	nlh = nlmsg_put(skb, portid, seq, family->id, GENL_HDRLEN + family->hdrsize, flags);
	if (!nlh) return NULL;
	hdr = nlmsg_data(nlh);
	hdr->cmd = cmd;
	hdr->version = family->version;
	hdr->reserved = 0;
	return (char *)hdr + GENL_HDRLEN;
}
int genlmsg_multicast_allns(const struct genl_family *family, struct sk_buff *skb, u32 portid, unsigned int group)
{
	if (group >= family->n_mcgrps) { kfree_skb(skb); return -EINVAL; }
	return netlink_broadcast_filtered(NULL, skb, portid, family->mcgrp_offset + group, GFP_KERNEL, NULL, NULL);
}
void genl_notify(const struct genl_family *family, struct sk_buff *skb, struct genl_info *info, u32 group, gfp_t flags)
{
	if (info && info->nlhdr && (info->nlhdr->nlmsg_flags & NLM_F_ECHO)) {
		struct sk_buff *c = skb_clone(skb, flags);
		if (c) netlink_unicast(NULL, c, info->snd_portid, 0);
	}
	genlmsg_multicast_allns(family, skb, info ? info->snd_portid : 0, group);
}
int genl_register_mc_group(struct genl_family *f, struct genl_multicast_group *g) { return -EOPNOTSUPP; }

/* ---- registration ----------------------------------------------------------------------------- */
int genl_register_family(struct genl_family *family)
{
	const char *names[16];
	unsigned ids[16];
	int slot;
	if (family->n_mcgrps > 16) return -EINVAL;
	for (slot = 0; slot < MAX_FAMILIES && families[slot]; slot++) ;
	if (slot == MAX_FAMILIES) return -ENOSPC;
	for (unsigned i = 0; i < family->n_mcgrps; i++) names[i] = family->mcgrps[i].name;
	int id = hl_np_genl_register(family->name, family->version, family->hdrsize, family->maxattr, names, family->n_mcgrps, ids);
	if (id < 0) { pr_err("genl: cannot register family %s: %d\n", family->name, id); return id; }
	family->id = id;
	family->mcgrp_offset = family->n_mcgrps ? ids[0] : 0;
	families[slot] = family;
	pr_info("genl: family %s registered, id %d, %u multicast group(s)\n", family->name, id, family->n_mcgrps);
	return 0;
}
int genl_unregister_family(const struct genl_family *family)
{
	for (int i = 0; i < MAX_FAMILIES; i++)
		if (families[i] == family) { families[i] = NULL; return 0; }
	return -ENOENT;
}
void genl_lock(void) { rtnl_lock(); }
void genl_unlock(void) { rtnl_unlock(); }
int genl_lock_done(struct netlink_callback *cb) { return 0; }

/* ---- operation lookup -------------------------------------------------------------------------- */
static int find_op(const struct genl_family *f, u8 cmd, int dump, struct genl_split_ops *out)
{
	unsigned want = dump ? GENL_CMD_CAP_DUMP : GENL_CMD_CAP_DO;
	for (unsigned i = 0; i < f->n_split_ops; i++) {
		const struct genl_split_ops *o = &f->split_ops[i];
		if (o->cmd == cmd && (o->flags & want)) { *out = *o; return 0; }
	}
	for (unsigned i = 0; i < f->n_ops; i++) {
		const struct genl_ops *o = &f->ops[i];
		if (o->cmd != cmd) continue;
		memset(out, 0, sizeof *out);
		out->cmd = o->cmd; out->internal_flags = o->internal_flags; out->flags = o->flags; out->validate = o->validate;
		out->policy = o->policy; out->maxattr = o->maxattr;
		if (dump) { if (!o->dumpit) continue; out->start = o->start; out->dumpit = o->dumpit; out->done = o->done; }
		else { if (!o->doit) continue; out->doit = o->doit; out->pre_doit = f->pre_doit; out->post_doit = f->post_doit; }
		return 0;
	}
	for (unsigned i = 0; i < f->n_small_ops; i++) {
		const struct genl_small_ops *o = &f->small_ops[i];
		if (o->cmd != cmd) continue;
		memset(out, 0, sizeof *out);
		out->cmd = o->cmd; out->internal_flags = o->internal_flags; out->flags = o->flags; out->validate = o->validate;
		if (dump) { if (!o->dumpit) continue; out->dumpit = o->dumpit; }
		else { if (!o->doit) continue; out->doit = o->doit; out->pre_doit = f->pre_doit; out->post_doit = f->post_doit; }
		return 0;
	}
	return -EOPNOTSUPP;
}

static struct sk_buff *request_skb(struct reqctx *r, const void *msg, size_t len)
{
	struct sk_buff *skb = alloc_skb(len, GFP_KERNEL);
	if (!skb) return NULL;
	memcpy(skb_put(skb, len), msg, len);
	NETLINK_CB(skb).portid = r->portid;
	NETLINK_CB(skb).creds.pid = r->pid;
	NETLINK_CB(skb).creds.uid.val = r->uid;
	NETLINK_CB(skb).creds.gid.val = r->gid;
	NETLINK_CB(skb).sk = &fake_sk;
	skb->sk = &fake_sk;
	return skb;
}

static void send_error(struct reqctx *r, const struct nlmsghdr *rq, int err, struct netlink_ext_ack *ex)
{
	/* NLMSG_ERROR: errno + the request header (capped), optionally an extended message */
	struct sk_buff *skb = alloc_skb(1024, GFP_KERNEL);
	if (!skb) return;
	struct nlmsghdr *h = nlmsg_put(skb, r->portid, rq->nlmsg_seq, NLMSG_ERROR, sizeof(struct nlmsgerr), 0);
	struct nlmsgerr *e = nlmsg_data(h);
	e->error = err;
	e->msg = *rq;
	if (ex && ex->_msg && (r->flags & 1)) {
		h->nlmsg_flags |= NLM_F_ACK_TLVS;
		nla_put_string(skb, NLMSGERR_ATTR_MSG, ex->_msg);
	}
	nlmsg_end(skb, h);
	reply_append(r, skb->data, skb->len);
	kfree_skb(skb);
}

static int attr_parse(const struct genl_family *f, const struct nlmsghdr *nlh, struct netlink_ext_ack *ex, const struct genl_split_ops *op, struct nlattr **tb)
{
	const struct nla_policy *policy = op->policy ? op->policy : f->policy;
	unsigned maxattr = op->maxattr ? op->maxattr : f->maxattr;
	unsigned validate = NL_VALIDATE_STRICT;
	if (op->validate & GENL_DONT_VALIDATE_STRICT) validate = NL_VALIDATE_LIBERAL;
	if (!maxattr) { memset(tb, 0, sizeof(*tb)); return 0; }
	return __nlmsg_parse(nlh, GENL_HDRLEN + f->hdrsize, tb, maxattr, policy, validate, ex);
}

/* ---- request execution (one coroutine per request) ----------------------------------------------- */
static void dump_chunk(struct dump_state *d, struct reqctx *r);

static void do_request(struct reqctx *r, struct genl_family *f, const void *msg, size_t len)
{
	const struct nlmsghdr *nlh = msg;
	struct netlink_ext_ack ex = {};
	struct genl_split_ops op;
	int err;
	current->journal_info = r;
	if (len < NLMSG_HDRLEN + GENL_HDRLEN + f->hdrsize) { send_error(r, nlh, -EINVAL, NULL); goto out; }
	const struct genlmsghdr *gh = nlmsg_data(nlh);
	int dump = (nlh->nlmsg_flags & NLM_F_DUMP) == NLM_F_DUMP;
	err = find_op(f, gh->cmd, dump, &op);
	if (err) { send_error(r, nlh, err, NULL); goto out; }
	if ((op.flags & GENL_ADMIN_PERM) && r->uid != 0) { send_error(r, nlh, -EPERM, NULL); goto out; }
	struct sk_buff *rskb = request_skb(r, msg, len);
	if (!rskb) { send_error(r, nlh, -ENOMEM, NULL); goto out; }
	struct nlmsghdr *own = (struct nlmsghdr *)rskb->data;
	if (!dump) {
		struct nlattr **attrs = kmalloc_array((op.maxattr ? op.maxattr : f->maxattr) + 1, sizeof(*attrs), GFP_KERNEL);
		struct genl_info info = {};
		info.snd_seq = own->nlmsg_seq;
		info.snd_portid = r->portid;
		info.family = f;
		info.nlhdr = own;
		info.genlhdr = nlmsg_data(own);
		info.attrs = attrs;
		genl_info_net_set(&info, &init_net);
		info.extack = &ex;
		err = attr_parse(f, own, &ex, &op, attrs);
		if (!err && op.pre_doit) err = op.pre_doit(&op, rskb, &info);
		if (!err) {
			err = op.doit(rskb, &info);
			if (op.post_doit) op.post_doit(&op, rskb, &info);
		}
		kfree(attrs);
		if (err) send_error(r, own, err, &ex);
		else if (own->nlmsg_flags & NLM_F_ACK) send_error(r, own, 0, &ex);
		kfree_skb(rskb);
	} else {
		int slot;
		for (slot = 0; slot < MAX_DUMPS && dumps[slot].used; slot++) ;
		if (slot == MAX_DUMPS) { send_error(r, own, -EBUSY, NULL); kfree_skb(rskb); goto out; }
		struct dump_state *d = &dumps[slot];
		memset(d, 0, sizeof *d);
		d->used = 1; d->req_id = r->req_id; d->portid = r->portid; d->seq = own->nlmsg_seq; d->fam = f; d->op = op; d->reqskb = rskb;
		d->attrs = kmalloc_array((op.maxattr ? op.maxattr : f->maxattr) + 1, sizeof(struct nlattr *), GFP_KERNEL);
		d->cb.skb = rskb; d->cb.nlh = own; d->cb.dump = op.dumpit; d->cb.done = op.done; d->cb.family = f->id;
		d->cb.extack = &ex;
		d->cb.data = &d->info;
		d->info.op = op;
		d->info.info.snd_seq = own->nlmsg_seq; d->info.info.snd_portid = r->portid; d->info.info.family = f;
		d->info.info.nlhdr = own; d->info.info.genlhdr = nlmsg_data(own); d->info.info.attrs = d->attrs;
		genl_info_net_set(&d->info.info, &init_net);
		d->info.info.extack = &ex;
		err = attr_parse(f, own, &ex, &op, d->attrs);
		if (!err && op.start) err = op.start(&d->cb);
		if (err) {
			send_error(r, own, err, &ex);
			kfree(d->attrs); kfree_skb(rskb); d->used = 0;
			goto out;
		}
		/* first chunk now; the next ones when the requester has read this one */
		dump_chunk(d, r);
	}
out:
	if (!(r->flags & 0x100)) flush_reply(r, 1); /* a parked dump continues on ksvc_genl_continue() */
}

static void dump_chunk(struct dump_state *d, struct reqctx *r)
{
	struct netlink_ext_ack ex = {};
	struct sk_buff *skb = alloc_skb(DUMP_CHUNK, GFP_KERNEL);
	if (!skb) { send_error(r, d->cb.nlh, -ENOMEM, NULL); goto finish; }
	NETLINK_CB(skb).portid = d->portid;
	NETLINK_CB(skb).sk = &fake_sk;
	skb->sk = &fake_sk;
	d->cb.extack = &ex;
	d->cb.min_dump_alloc = 0;
	int rc = d->cb.dump(skb, &d->cb);
	if (rc > 0) {
		/* more to come: this chunk now, final=0 so the kernel asks again when it has been read */
		reply_append(r, skb->data, skb->len);
		kfree_skb(skb);
		hl_np_reply(r->req_id, 0, r->buf, r->used);
		r->used = 0;
		r->flags |= 0x100; /* "parked": do not send a FINAL record after this */
		return;
	}
	if (rc < 0) {
		reply_append(r, skb->data, skb->len);
		send_error(r, d->cb.nlh, rc, &ex);
	} else {
		struct nlmsghdr *h = nlmsg_put_answer(skb, &d->cb, NLMSG_DONE, sizeof(int), NLM_F_MULTI);
		if (h) { *(int *)nlmsg_data(h) = 0; reply_append(r, skb->data, skb->len); }
	}
	kfree_skb(skb);
finish:
	if (d->cb.done) d->cb.done(&d->cb);
	kfree(d->attrs);
	kfree_skb(d->reqskb);
	d->used = 0;
}

struct run_ctx { struct reqctx *r; struct genl_family *f; void *msg; size_t len; };

static void request_main(void *arg)
{
	struct run_ctx *c = arg;
	do_request(c->r, c->f, c->msg, c->len);
	/* parked dumps keep their own state: only a finished request sends the final record (done in do_request) */
	kfree(c->msg);
	kfree(c->r);
	kfree(c);
}

void ksvc_genl_request(unsigned req_id, unsigned family, unsigned portid, unsigned uid, unsigned gid, unsigned pid, const void *msg, size_t len)
{
	struct genl_family *f = NULL;
	for (int i = 0; i < MAX_FAMILIES; i++) if (families[i] && families[i]->id == (family & 0xffff)) f = families[i];
	struct reqctx *r = kzalloc(sizeof(*r), GFP_KERNEL);
	if (!r) return;
	r->req_id = req_id; r->portid = portid; r->uid = uid; r->gid = gid; r->pid = pid; r->flags = family >> 16;
	if (!f || len < NLMSG_HDRLEN) {
		struct nlmsghdr *h = (struct nlmsghdr *)msg;
		if (len >= NLMSG_HDRLEN) send_error(r, h, -ENOENT, NULL);
		flush_reply(r, 1);
		kfree(r);
		return;
	}
	struct run_ctx *c = kmalloc(sizeof(*c), GFP_KERNEL);
	c->r = r; c->f = f; c->len = len; c->msg = kmemdup(msg, len, GFP_KERNEL);
	hl_co_spawn(request_main, c, ksvc_new_task());
}

/* The requester read a chunk: produce the next one (in its own coroutine: dump callbacks may sleep). */
struct cont_ctx { unsigned req_id; };
static void continue_main(void *arg)
{
	struct cont_ctx *cc = arg;
	for (int i = 0; i < MAX_DUMPS; i++) {
		struct dump_state *d = &dumps[i];
		if (!d->used || d->req_id != cc->req_id) continue;
		struct reqctx *r = kzalloc(sizeof(*r), GFP_KERNEL);
		r->req_id = d->req_id; r->portid = d->portid;
		current->journal_info = r;
		dump_chunk(d, r);
		if (!(r->flags & 0x100)) flush_reply(r, 1);
		kfree(r);
		break;
	}
	kfree(cc);
}
void ksvc_genl_continue(unsigned req_id)
{
	struct cont_ctx *cc = kmalloc(sizeof(*cc), GFP_KERNEL);
	cc->req_id = req_id;
	hl_co_spawn(continue_main, cc, ksvc_new_task());
}
void ksvc_genl_abort(unsigned req_id)
{
	for (int i = 0; i < MAX_DUMPS; i++) {
		struct dump_state *d = &dumps[i];
		if (d->used && d->req_id == req_id) {
			if (d->cb.done) d->cb.done(&d->cb);
			kfree(d->attrs);
			kfree_skb(d->reqskb);
			d->used = 0;
		}
	}
}
