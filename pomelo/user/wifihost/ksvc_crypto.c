// SPDX-License-Identifier: GPL-2.0
/* Kernel services part 5: a small crypto API on top of the Linux AES library (lib/crypto).
 * mac80211 asks for "ccm(aes)" (CCMP), "gcm(aes)" (GCMP, GMAC) AEAD transforms; they are served
 * by aes_ccm_*()/aes_gcm_*() of the library, which is the real Linux code.  Other algorithms
 * (the CTR mode FILS uses) are refused with -ENOENT. */
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/crypto.h>
#include <linux/scatterlist.h>
#include <linux/string.h>
#include <crypto/aead.h>
#include <crypto/skcipher.h>
#include <crypto/aes.h>
#include <crypto/aes-ccm.h>
#include <crypto/aes-gcm.h>
#include <crypto/utils.h>
#include "hl.h"
#include "ksvc.h"

struct kaead {
	struct crypto_aead base; /* first */
	int gcm;
	u8 key[32];
	unsigned keylen;
	int keyed;
	union { struct aes_ccm_key ccm; struct aes_gcm_key gcm; } k;
	int prepared_authsize;
};

struct crypto_aead *crypto_alloc_aead(const char *name, u32 type, u32 mask)
{
	int gcm;
	if (!strcmp(name, "ccm(aes)")) gcm = 0;
	else if (!strcmp(name, "gcm(aes)")) gcm = 1;
	else return ERR_PTR(-ENOENT);
	struct kaead *a = kzalloc(sizeof(*a), GFP_KERNEL);
	if (!a) return ERR_PTR(-ENOMEM);
	a->gcm = gcm;
	a->base.authsize = gcm ? 16 : 8;
	return &a->base;
}
struct crypto_skcipher *crypto_alloc_skcipher(const char *name, u32 type, u32 mask) { return ERR_PTR(-ENOENT); }
void crypto_destroy_tfm(void *mem, struct crypto_tfm *tfm) { kfree_sensitive(mem); }

int crypto_aead_setkey(struct crypto_aead *tfm, const u8 *key, unsigned int keylen)
{
	struct kaead *a = (struct kaead *)tfm;
	if (keylen != 16 && keylen != 24 && keylen != 32) return -EINVAL;
	memcpy(a->key, key, keylen);
	a->keylen = keylen;
	a->keyed = 1;
	a->prepared_authsize = 0;
	return 0;
}
int crypto_aead_setauthsize(struct crypto_aead *tfm, unsigned int authsize)
{
	struct kaead *a = (struct kaead *)tfm;
	if (authsize < 4 || authsize > 16 || (!a->gcm && (authsize & 1))) return -EINVAL;
	a->base.authsize = authsize;
	a->prepared_authsize = 0;
	return 0;
}
static int prepare(struct kaead *a)
{
	if (!a->keyed) return -ENOKEY;
	if (a->prepared_authsize == (int)a->base.authsize) return 0;
	int r = a->gcm ? aes_gcm_preparekey(&a->k.gcm, a->key, a->keylen, a->base.authsize) : aes_ccm_preparekey(&a->k.ccm, a->key, a->keylen, a->base.authsize);
	if (!r) a->prepared_authsize = a->base.authsize;
	return r;
}

/* gather/scatter between a scatterlist and a flat buffer */
static size_t sg_flat_len(struct scatterlist *sg, size_t want)
{
	size_t n = 0;
	for (; sg && n < want; sg = sg_next(sg)) n += sg->length;
	return n;
}
static void sg_gather(struct scatterlist *sg, u8 *buf, size_t len)
{
	for (; sg && len; sg = sg_next(sg)) {
		size_t n = min_t(size_t, sg->length, len);
		memcpy(buf, sg_virt(sg), n);
		buf += n; len -= n;
	}
}
static void sg_scatter(struct scatterlist *sg, const u8 *buf, size_t len)
{
	for (; sg && len; sg = sg_next(sg)) {
		size_t n = min_t(size_t, sg->length, len);
		memcpy(sg_virt(sg), buf, n);
		buf += n; len -= n;
	}
}

static int aead_crypt(struct aead_request *req, int enc)
{
	struct kaead *a = (struct kaead *)crypto_aead_reqtfm(req);
	unsigned tag = a->base.authsize, ad = req->assoclen;
	size_t datalen = enc ? req->cryptlen : req->cryptlen - tag;
	size_t total = ad + req->cryptlen + (enc ? tag : 0);
	int r = prepare(a);
	if (r) return r;
	if (!enc && req->cryptlen < tag) return -EINVAL;
	if (sg_flat_len(req->src, total - (enc ? tag : 0)) < total - (enc ? tag : 0)) return -EINVAL;
	u8 *buf = kmalloc(total + 16, GFP_ATOMIC);
	if (!buf) return -ENOMEM;
	sg_gather(req->src, buf, total - (enc ? tag : 0));
	u8 *adp = buf, *data = buf + ad, *mic = buf + ad + datalen;
	if (a->gcm) {
		if (enc) aes_gcm_encrypt(data, data, datalen, mic, adp, ad, req->iv, &a->k.gcm);
		else r = aes_gcm_decrypt(data, data, datalen, mic, adp, ad, req->iv, &a->k.gcm);
	} else {
		unsigned L = req->iv[0] + 1, nonce_len = 15 - L;
		if (enc) r = aes_ccm_encrypt(data, data, datalen, mic, adp, ad, req->iv + 1, nonce_len, &a->k.ccm);
		else r = aes_ccm_decrypt(data, data, datalen, mic, adp, ad, req->iv + 1, nonce_len, &a->k.ccm);
	}
	if (!r) sg_scatter(req->dst, buf, total - (enc ? 0 : tag));
	kfree_sensitive(buf);
	return r;
}
int crypto_aead_encrypt(struct aead_request *req) { return aead_crypt(req, 1); }
int crypto_aead_decrypt(struct aead_request *req) { return aead_crypt(req, 0); }
int crypto_skcipher_setkey(struct crypto_skcipher *tfm, const u8 *key, unsigned int keylen) { return -ENOENT; }
int crypto_skcipher_encrypt(struct skcipher_request *req) { return -ENOENT; }
int crypto_skcipher_decrypt(struct skcipher_request *req) { return -ENOENT; }

/* ---- small utilities --------------------------------------------------------------------------- */
void __crypto_xor(u8 *dst, const u8 *src1, const u8 *src2, unsigned int len) { while (len--) *dst++ = *src1++ ^ *src2++; }

u32 crc32_le(u32 crc, const void *p, size_t len)
{
	const u8 *d = p;
	while (len--) {
		crc ^= *d++;
		for (int i = 0; i < 8; i++) crc = (crc >> 1) ^ ((crc & 1) ? 0xedb88320u : 0);
	}
	return crc;
}
u32 crc32_be(u32 crc, const void *p, size_t len)
{
	const u8 *d = p;
	while (len--) {
		crc ^= (u32)*d++ << 24;
		for (int i = 0; i < 8; i++) crc = (crc << 1) ^ ((crc & 0x80000000u) ? 0x04c11db7u : 0);
	}
	return crc;
}
__wsum csum_partial(const void *buff, int len, __wsum sum)
{
	u32 s = (__force u32)sum;
	const u8 *p = buff;
	u64 acc = s;
	while (len > 1) { acc += (p[0] << 8) | p[1]; p += 2; len -= 2; }
	if (len) acc += p[0] << 8;
	while (acc >> 16) acc = (acc & 0xffff) + (acc >> 16);
	return (__force __wsum)(u32)acc;
}
