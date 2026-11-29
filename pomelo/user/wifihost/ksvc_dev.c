// SPDX-License-Identifier: GPL-2.0
/* Kernel services part 4: the (minimal) device model, platform drivers, devres, module
 * parameters and a few leaf helpers.  There is no sysfs behind this: classes and devices are
 * bookkeeping so that the Linux code finds what it registered. */
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/device.h>
#include <linux/device/faux.h>
#include <linux/device/class.h>
#include <linux/platform_device.h>
#include <linux/moduleparam.h>
#include <linux/module.h>
#include <linux/fwnode.h>
#include <linux/uaccess.h>
#include <linux/string.h>
#include <linux/ctype.h>
#include <linux/kobject.h>
#include <linux/kstrtox.h>
#include <linux/fs.h>
#include <linux/firmware.h>
#include <linux/trace_events.h>
#include <net/netlink.h>
#include <linux/skbuff.h>
#include <linux/scatterlist.h>
#include <linux/gfp.h>
#include <linux/mm.h>
#include "hl.h"
#include "ksvc.h"

struct module __this_module;

/* ---- devres ----------------------------------------------------------------------------------- */
struct devres_node { struct list_head entry; dr_release_t release; const char *name; size_t size; };
struct devres { struct devres_node node; u8 data[] __aligned(8); };

void *__devres_alloc_node(dr_release_t release, size_t size, gfp_t gfp, int nid, const char *name)
{
	struct devres *dr = kzalloc(sizeof(*dr) + size, gfp);
	if (!dr) return NULL;
	INIT_LIST_HEAD(&dr->node.entry);
	dr->node.release = release;
	dr->node.name = name;
	dr->node.size = size;
	return dr->data;
}
void devres_add(struct device *dev, void *res)
{
	struct devres *dr = container_of(res, struct devres, data);
	if (!dev->devres_head.next) INIT_LIST_HEAD(&dev->devres_head);
	list_add_tail(&dr->node.entry, &dev->devres_head);
}
void devres_free(void *res) { if (res) kfree(container_of(res, struct devres, data)); }
void devres_release_all_ksvc(struct device *dev)
{
	if (!dev->devres_head.next) return;
	while (!list_empty(&dev->devres_head)) {
		struct devres *dr = list_last_entry(&dev->devres_head, struct devres, node.entry);
		list_del(&dr->node.entry);
		if (dr->node.release) dr->node.release(dev, dr->data);
		kfree(dr);
	}
}
struct action_devres { void *data; void (*action)(void *); };
static void action_release(struct device *dev, void *res) { struct action_devres *a = res; a->action(a->data); }
int __devm_add_action(struct device *dev, void (*action)(void *), void *data, const char *name)
{
	struct action_devres *a = __devres_alloc_node(action_release, sizeof *a, GFP_KERNEL, NUMA_NO_NODE, name);
	if (!a) return -ENOMEM;
	a->data = data; a->action = action;
	devres_add(dev, a);
	return 0;
}

/* ---- devices ---------------------------------------------------------------------------------- */
void device_initialize(struct device *dev)
{
	kref_init(&dev->kobj.kref);
	INIT_LIST_HEAD(&dev->devres_head);
	INIT_LIST_HEAD(&dev->dma_pools);
	mutex_init(&dev->mutex);
	spin_lock_init(&dev->devres_lock);
	dev->kobj.state_initialized = 1;
}
int dev_set_name(struct device *dev, const char *fmt, ...)
{
	va_list ap;
	va_start(ap, fmt);
	kfree(dev->kobj.name);
	dev->kobj.name = kvasprintf(GFP_KERNEL, fmt, ap);
	va_end(ap);
	return dev->kobj.name ? 0 : -ENOMEM;
}
int device_add(struct device *dev)
{
	if (!dev->kobj.name) return -EINVAL;
	dev->kobj.state_in_sysfs = 1;
	if (hl_verbose()) pr_info("device %s%s%s added\n", dev->class ? dev->class->name : "", dev->class ? "/" : "", dev->kobj.name);
	return 0;
}
static void device_free(struct kref *k)
{
	struct device *dev = container_of(k, struct device, kobj.kref);
	if (dev->release) dev->release(dev);
	else if (dev->type && dev->type->release) dev->type->release(dev);
	else if (dev->class && dev->class->dev_release) dev->class->dev_release(dev);
	devres_release_all_ksvc(dev);
	kfree(dev->kobj.name);
}
struct device *get_device(struct device *dev) { if (dev) kref_get(&dev->kobj.kref); return dev; }
void put_device(struct device *dev) { if (dev) kref_put(&dev->kobj.kref, device_free); }
void device_del(struct device *dev) { dev->kobj.state_in_sysfs = 0; }
void device_unregister(struct device *dev) { device_del(dev); put_device(dev); }
int device_register(struct device *dev) { device_initialize(dev); return device_add(dev); }
int device_rename(struct device *dev, const char *new_name)
{
	char *n = kstrdup(new_name, GFP_KERNEL);
	if (!n) return -ENOMEM;
	kfree(dev->kobj.name);
	dev->kobj.name = n;
	return 0;
}
int device_bind_driver(struct device *dev) { return 0; }
void device_release_driver(struct device *dev) { dev->driver = NULL; }
int device_attach(struct device *dev) { return 0; }
const char *dev_driver_string(const struct device *dev) { return dev->driver ? dev->driver->name : (dev->bus ? dev->bus->name : (dev->class ? dev->class->name : "")); }
struct device *device_create(const struct class *class, struct device *parent, dev_t devt, void *drvdata, const char *fmt, ...)
{
	va_list ap;
	struct device *dev = kzalloc(sizeof(*dev), GFP_KERNEL);
	if (!dev) return ERR_PTR(-ENOMEM);
	device_initialize(dev);
	dev->class = class;
	dev->parent = parent;
	dev->devt = devt;
	dev->release = (void (*)(struct device *))kfree;
	dev_set_drvdata(dev, drvdata);
	va_start(ap, fmt);
	dev->kobj.name = kvasprintf(GFP_KERNEL, fmt, ap);
	va_end(ap);
	device_add(dev);
	return dev;
}
void device_destroy(const struct class *class, dev_t devt) {}
int class_register(const struct class *class) { return 0; }
void class_unregister(const struct class *class) {}
struct class *class_create(const char *name) { struct class *c = kzalloc(sizeof *c, GFP_KERNEL); if (c) c->name = name; return c; }
void class_destroy(const struct class *c) { kfree((void *)c); }
int __must_check device_add_group_dummy;
int device_create_file(struct device *dev, const struct device_attribute *a) { return 0; }
void device_remove_file(struct device *dev, const struct device_attribute *a) {}
int sysfs_create_group(struct kobject *k, const struct attribute_group *g) { return 0; }
void sysfs_remove_group(struct kobject *k, const struct attribute_group *g) {}
int dev_pm_set_wake_irq_dummy;
void driver_unregister_dummy(void) {}
int driver_register(struct device_driver *d) { return 0; }
void driver_unregister(struct device_driver *d) {}
int bus_register(const struct bus_type *b) { return 0; }
void bus_unregister(const struct bus_type *b) {}
int __platform_driver_register(struct platform_driver *drv, struct module *owner, const char *mod_name) { return 0; }
void platform_driver_unregister(struct platform_driver *drv) {}

struct faux_device *faux_device_create(const char *name, struct device *parent, const struct faux_device_ops *ops)
{
	struct faux_device *f = kzalloc(sizeof(*f), GFP_KERNEL);
	if (!f) return NULL;
	device_initialize(&f->dev);
	dev_set_name(&f->dev, "%s", name);
	f->dev.parent = parent;
	device_add(&f->dev);
	if (ops && ops->probe && ops->probe(f)) { kfree(f); return NULL; }
	return f;
}
struct faux_device *faux_device_create_with_groups(const char *name, struct device *parent, const struct faux_device_ops *ops, const struct attribute_group **g) { return faux_device_create(name, parent, ops); }
void faux_device_destroy(struct faux_device *f) { device_del(&f->dev); kfree(f); }

/* ---- fwnode (only used by printk's %pfw) ------------------------------------------------------- */
const char *fwnode_get_name(const struct fwnode_handle *fwnode) { return NULL; }
const char *fwnode_get_name_prefix(const struct fwnode_handle *fwnode) { return ""; }
unsigned int fwnode_count_parents(const struct fwnode_handle *fwnode) { return 0; }
struct fwnode_handle *fwnode_get_nth_parent(struct fwnode_handle *fwnode, unsigned int depth) { return NULL; }
char *file_path(struct file *file, char *buf, int buflen) { return "?"; }

/* ---- module parameters ------------------------------------------------------------------------- */
int param_set_int(const char *val, const struct kernel_param *kp) { return kstrtoint(val, 0, kp->arg); }
int param_get_int(char *buf, const struct kernel_param *kp) { return sprintf(buf, "%d", *(int *)kp->arg); }
int param_set_uint(const char *val, const struct kernel_param *kp) { return kstrtouint(val, 0, kp->arg); }
int param_get_uint(char *buf, const struct kernel_param *kp) { return sprintf(buf, "%u", *(unsigned *)kp->arg); }
int param_set_bool(const char *val, const struct kernel_param *kp)
{
	bool v;
	if (!val) v = true; else if (kstrtobool(val, &v)) return -EINVAL;
	*(bool *)kp->arg = v;
	return 0;
}
int param_get_bool(char *buf, const struct kernel_param *kp) { return sprintf(buf, "%c", *(bool *)kp->arg ? 'Y' : 'N'); }
int param_set_charp(const char *val, const struct kernel_param *kp) { *(char **)kp->arg = kstrdup(val, GFP_KERNEL); return 0; }
int param_get_charp(char *buf, const struct kernel_param *kp) { return sprintf(buf, "%s", *(char **)kp->arg ?: ""); }
void param_free_charp(void *arg) { kfree(*(char **)arg); }
const struct kernel_param_ops param_ops_int = { .set = param_set_int, .get = param_get_int };
const struct kernel_param_ops param_ops_uint = { .set = param_set_uint, .get = param_get_uint };
const struct kernel_param_ops param_ops_bool = { .flags = KERNEL_PARAM_OPS_FL_NOARG, .set = param_set_bool, .get = param_get_bool };
const struct kernel_param_ops param_ops_charp = { .set = param_set_charp, .get = param_get_charp, .free = param_free_charp };

extern const struct kernel_param __start___param[], __stop___param[];
/* Apply "name=value" (or "module.name=value") arguments of the host to the parameters of the linked-in modules. */
void ksvc_apply_params(void)
{
	for (const struct kernel_param *kp = __start___param; kp < __stop___param; kp++) {
		const char *v = hl_param(kp->name);
		if (v && kp->ops->set) {
			int r = kp->ops->set(v, kp);
			pr_info("module parameter %s=%s %s\n", kp->name, v, r ? "REJECTED" : "applied");
		}
	}
}

/* ---- leaf helpers the kernel's lib/mm/fs would provide ------------------------------------------- */
ssize_t sized_strscpy(char *dest, const char *src, size_t count)
{
	size_t n = 0;
	if (!count) return -E2BIG;
	while (n < count - 1 && src[n]) { dest[n] = src[n]; n++; }
	dest[n] = 0;
	return src[n] ? -E2BIG : (ssize_t)n;
}
char *strnchrnul(const char *s, size_t count, int c) { while (count-- && *s && *s != (char)c) s++; return (char *)s; }
void *memdup_user_nul(const void __user *src, size_t len)
{
	char *p = kmalloc(len + 1, GFP_KERNEL);
	if (!p) return ERR_PTR(-ENOMEM);
	memcpy(p, (const void *)src, len);
	p[len] = 0;
	return p;
}
unsigned long raw_copy_from_user(void *to, const void __user *from, unsigned long n) { memcpy(to, (const void *)from, n); return 0; }
unsigned long raw_copy_to_user(void __user *to, const void *from, unsigned long n) { memcpy((void *)to, from, n); return 0; }
ssize_t memory_read_from_buffer(void *to, size_t count, loff_t *ppos, const void *from, size_t available)
{
	loff_t pos = *ppos;
	if (pos < 0) return -EINVAL;
	if (pos >= (loff_t)available) return 0;
	if (count > available - pos) count = available - pos;
	memcpy(to, (const char *)from + pos, count);
	*ppos = pos + count;
	return count;
}

/* ---- messages about devices ----------------------------------------------------------------- */
static void devmsg(const char *lvl, const struct device *dev, const char *fmt, va_list ap)
{
	char b[300];
	int n = snprintf(b, sizeof b, "%s%s %s: ", lvl, dev ? dev_driver_string(dev) : "", dev && dev->kobj.name ? dev->kobj.name : "(null)");
	vsnprintf(b + n, sizeof b - n, fmt, ap);
	printk("%s", b);
}
#define DEVMSG(fn, lvl) void fn(const struct device *dev, const char *f, ...) { va_list ap; va_start(ap, f); devmsg(lvl, dev, f, ap); va_end(ap); }
DEVMSG(_dev_err, KERN_ERR) DEVMSG(_dev_warn, KERN_WARNING) DEVMSG(_dev_info, KERN_INFO) DEVMSG(_dev_notice, KERN_NOTICE) DEVMSG(_dev_crit, KERN_CRIT) DEVMSG(_dev_alert, KERN_ALERT) DEVMSG(_dev_emerg, KERN_EMERG)
void _dev_printk(const char *level, const struct device *dev, const char *f, ...) { va_list ap; va_start(ap, f); devmsg(level, dev, f, ap); va_end(ap); }
int _printk_deferred(const char *fmt, ...) { return 0; }
int sysfs_create_link(struct kobject *kobj, struct kobject *target, const char *name) { return 0; }
void sysfs_remove_link(struct kobject *kobj, const char *name) {}
void kernel_param_lock(struct module *mod) {}
void kernel_param_unlock(struct module *mod) {}
bool mutex_is_locked(struct mutex *lock) { return atomic_long_read(&lock->owner) != 0; }
int get_cmdline(struct task_struct *task, char *buffer, int buflen) { return 0; }
const struct trace_print_flags gfpflag_names[] = { { -1, NULL } };
const struct trace_print_flags pageflag_names[] = { { -1, NULL } };
const struct trace_print_flags vmaflag_names[] = { { -1, NULL } };
struct nlmsghdr *__nlmsg_put(struct sk_buff *skb, u32 portid, u32 seq, int type, int len, int flags)
{
	struct nlmsghdr *nlh;
	int size = nlmsg_msg_size(len);
	nlh = skb_put(skb, NLMSG_ALIGN(size));
	nlh->nlmsg_type = type;
	nlh->nlmsg_len = size;
	nlh->nlmsg_flags = flags;
	nlh->nlmsg_pid = portid;
	nlh->nlmsg_seq = seq;
	if (!__builtin_constant_p(size) || NLMSG_ALIGN(size) - size != 0)
		memset(nlmsg_data(nlh) + len, 0, NLMSG_ALIGN(size) - size);
	return nlh;
}

/* ---- pages, scatterlists and string leftovers ------------------------------------------------ */
unsigned long get_free_pages_noprof(gfp_t gfp, unsigned int order)
{
	size_t sz = (size_t)PAGE_SIZE << order;
	void *raw = kzalloc(sz + 2 * PAGE_SIZE, gfp);
	if (!raw) return 0;
	unsigned long a = ((unsigned long)raw + PAGE_SIZE) & ~(PAGE_SIZE - 1);
	((void **)a)[-1] = raw;
	return a;
}
void free_pages(unsigned long addr, unsigned int order) { if (addr) kfree(((void **)addr)[-1]); }
char *skip_spaces(const char *str) { while (isspace(*str)) ++str; return (char *)str; }
int is_vmalloc_or_module_addr(const void *x) { return 0; }
struct page *vmalloc_to_page(const void *addr) { return NULL; }
void sg_init_table(struct scatterlist *sgl, unsigned int nents)
{
	memset(sgl, 0, sizeof(*sgl) * nents);
	sg_init_marker(sgl, nents);
}
void sg_init_one(struct scatterlist *sg, const void *buf, unsigned int buflen)
{
	sg_init_table(sg, 1);
	sg_set_buf(sg, buf, buflen);
}

/* ---- firmware ----------------------------------------------------------------------------------- */
#define MAX_FW_LOG 64
struct fwlog { char name[80]; int found; long size; int count; };
static struct fwlog fwlog[MAX_FW_LOG];
static int nfwlog;
int ksvc_fw_log_get(int i, char *name, int *found, long *size, int *count)
{
	if (i >= nfwlog) return 0;
	strscpy(name, fwlog[i].name, 80); *found = fwlog[i].found; *size = fwlog[i].size; *count = fwlog[i].count;
	return 1;
}
static void fw_note(const char *name, int found, long size)
{
	for (int i = 0; i < nfwlog; i++)
		if (!strcmp(fwlog[i].name, name)) { fwlog[i].found = found; fwlog[i].size = size; fwlog[i].count++; return; }
	if (nfwlog < MAX_FW_LOG) { strscpy(fwlog[nfwlog].name, name, 80); fwlog[nfwlog].found = found; fwlog[nfwlog].size = size; fwlog[nfwlog].count = 1; nfwlog++; }
}
#include <linux/zstd.h>
/* linux-firmware ships blobs as NAME.zst (Fedora, Ubuntu, Debian): decompress them with the unmodified Linux zstd library */
static int fw_unzstd(const void *src, size_t n, void **out, long *outlen)
{
	zstd_frame_header hdr;
	if (zstd_get_frame_header(&hdr, src, n) != 0 || hdr.windowSize == 0 || hdr.windowSize > (1ull << 27)) return -EINVAL;
	size_t wsz = zstd_dstream_workspace_bound(hdr.windowSize);
	void *wk = hl_malloc(wsz);
	if (!wk) return -ENOMEM;
	zstd_dstream *ds = zstd_init_dstream(hdr.windowSize, wk, wsz);
	size_t cap = hdr.frameContentSize && hdr.frameContentSize != ZSTD_CONTENTSIZE_UNKNOWN ? hdr.frameContentSize + 1 : n * 4 + 4096, len = 0;
	u8 *buf = hl_malloc(cap);
	zstd_in_buffer in = { .src = src, .size = n, .pos = 0 };
	int rc = -EIO;
	while (ds && buf) {
		if (cap - len < 65536) { cap *= 2; buf = hl_realloc(buf, cap); if (!buf) break; }
		zstd_out_buffer ob = { .dst = buf + len, .size = cap - len, .pos = 0 };
		size_t r = zstd_decompress_stream(ds, &ob, &in);
		if (zstd_is_error(r)) break;
		len += ob.pos;
		if (r == 0) { rc = 0; break; }
		if (in.pos == in.size && ob.pos == 0) break;
	}
	hl_free(wk);
	if (rc || !buf) { hl_free(buf); return rc ? rc : -ENOMEM; }
	*out = buf; *outlen = len;
	return 0;
}
static int fw_load(const struct firmware **out, const char *name, int quiet)
{
	char path[240];
	void *data = NULL;
	long n;
	/* Like Linux's fallback loader: the plain name, then NAME.zst, then NAME.xz (xz: found but not decodable here) */
	snprintf(path, sizeof path, "/lib/firmware/%s", name);
	n = hl_read_file(path, &data);
	if (n < 0) {
		void *z = NULL;
		snprintf(path, sizeof path, "/lib/firmware/%s.zst", name);
		long zn = hl_read_file(path, &z);
		if (zn >= 0) {
			int r = fw_unzstd(z, zn, &data, &n);
			hl_free(z);
			if (r) { pr_err("firmware: %s: cannot decompress %s (%d)\n", name, path, r); fw_note(name, 0, 0); return -EIO; }
		} else {
			snprintf(path, sizeof path, "/lib/firmware/%s.xz", name);
			if (hl_read_file(path, &z) >= 0) { hl_free(z); pr_err("firmware: %s exists only as .xz (not supported): run `xz -d` or `zstd` it once\n", name); }
			n = -ENOENT;
		}
	}
	if (n < 0) {
		fw_note(name, 0, 0);
		if (!quiet) pr_warn("firmware: %s NOT FOUND (looked for /lib/firmware/%s{,.zst,.xz})\n", name, name);
		return -ENOENT;
	}
	struct firmware *fw = kzalloc(sizeof(*fw), GFP_KERNEL);
	fw->size = n;
	fw->data = data;
	fw->priv = data;
	fw_note(name, 1, n);
	pr_info("firmware: %s loaded (%ld bytes, %s)\n", name, n, strstr(path, ".zst") ? "from .zst" : "plain");
	*out = fw;
	return 0;
}
int request_firmware(const struct firmware **fw, const char *name, struct device *dev) { *fw = NULL; return fw_load(fw, name, 0); }
int firmware_request_nowarn(const struct firmware **fw, const char *name, struct device *dev) { *fw = NULL; return fw_load(fw, name, 1); }
int request_firmware_direct(const struct firmware **fw, const char *name, struct device *dev) { *fw = NULL; return fw_load(fw, name, 0); }
void release_firmware(const struct firmware *fw)
{
	if (fw) { hl_free(fw->priv); kfree(fw); }
}
struct fw_async { const char *name; void *context; void (*cont)(const struct firmware *, void *); };
static void fw_async_main(void *arg)
{
	struct fw_async *a = arg;
	const struct firmware *fw = NULL;
	if (fw_load(&fw, a->name, 0)) fw = NULL;
	a->cont(fw, a->context);
	kfree(a);
}
int request_firmware_nowait(struct module *module, bool uevent, const char *name, struct device *device, gfp_t gfp, void *context, void (*cont)(const struct firmware *fw, void *context))
{
	struct fw_async *a = kzalloc(sizeof(*a), gfp);
	if (!a) return -ENOMEM;
	a->name = name; a->context = context; a->cont = cont;
	hl_co_spawn(fw_async_main, a, ksvc_new_task());
	return 0;
}
