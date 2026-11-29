/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Pomelo driver-host shim: a small re-implementation of the Linux kernel
 * driver API subset that unmodified drivers (e1000) are compiled against.
 * Written from the documented behaviour of the APIs; no Linux code copied.
 * Single-threaded: all "kernel contexts" (irq handler, napi poll, timers,
 * work items) run one at a time from the host's event loop, so the locking
 * primitives only have to keep the driver's bookkeeping honest.
 */
#ifndef POMELO_SHIM_H
#define POMELO_SHIM_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <limits.h>
#include <sys/socket.h>
#include <sys/types.h>

/* ---- types and attributes ------------------------------------------- */
typedef uint8_t u8; typedef uint16_t u16; typedef uint32_t u32; typedef uint64_t u64;
typedef int8_t s8; typedef int16_t s16; typedef int32_t s32; typedef int64_t s64;
typedef uint16_t __le16; typedef uint32_t __le32; typedef uint64_t __le64;
typedef uint16_t __be16; typedef uint32_t __be32; typedef uint64_t __be64;
typedef uint16_t __sum16; typedef uint32_t __wsum;
typedef u64 dma_addr_t; typedef u64 phys_addr_t; typedef u64 resource_size_t;
typedef unsigned int gfp_t;
typedef unsigned long uintptr;
#define __iomem
#define __user
#define __force
#define __bitwise
#define __init
#define __exit
#define __initdata
#define __read_mostly
#define __maybe_unused __attribute__((unused))
#define __always_unused __attribute__((unused))
#define __aligned(x) __attribute__((aligned(x)))
#define __packed __attribute__((packed))
#define __printf(a, b) __attribute__((format(printf, a, b)))
#define __cold
#define __rcu
#define noinline __attribute__((noinline))
#define fallthrough __attribute__((fallthrough))
#define likely(x) __builtin_expect(!!(x), 1)
#define unlikely(x) __builtin_expect(!!(x), 0)
#define EXPORT_SYMBOL(x)
#define EXPORT_SYMBOL_GPL(x)
#define IS_ENABLED(x) 0
#define IS_ENABLED_(x) 0
#undef  offsetof
#define offsetof(t, m) __builtin_offsetof(t, m)
#define container_of(ptr, type, member) ((type *)((char *)(ptr) - offsetof(type, member)))
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define BUILD_BUG_ON(c) _Static_assert(!(c), "BUILD_BUG_ON")
#define BIT(n) (1UL << (n))
#define BIT_ULL(n) (1ULL << (n))
#define GENMASK(h, l) (((~0UL) << (l)) & (~0UL >> (63 - (h))))
#define ALIGN(x, a) (((x) + ((a) - 1)) & ~((__typeof__(x))(a) - 1))
#define DIV_ROUND_UP(n, d) (((n) + (d) - 1) / (d))
#define min(a, b) ({ __typeof__(a) _a = (a); __typeof__(b) _b = (b); _a < _b ? _a : _b; })
#define max(a, b) ({ __typeof__(a) _a = (a); __typeof__(b) _b = (b); _a > _b ? _a : _b; })
#define min_t(t, a, b) ((t)(a) < (t)(b) ? (t)(a) : (t)(b))
#define max_t(t, a, b) ((t)(a) > (t)(b) ? (t)(a) : (t)(b))
#define swap(a, b) do { __typeof__(a) _t = (a); (a) = (b); (b) = _t; } while (0)
#define FIELD_GET(mask, v) (((v) & (mask)) / ((mask) & -(mask)))
#define FIELD_PREP(mask, v) (((v) * ((mask) & -(mask))) & (mask))
#define WARN_ON(c) ({ int _w = !!(c); if (_w) fprintf(stderr, "WARN %s:%d\n", __FILE__, __LINE__); _w; })
#define WARN_ON_ONCE(c) WARN_ON(c)
#define BUG_ON(c) do { if (c) { fprintf(stderr, "BUG %s:%d\n", __FILE__, __LINE__); abort(); } } while (0)
#define BUG() BUG_ON(1)
#define READ_ONCE(x) (*(volatile __typeof__(x) *)&(x))
#define WRITE_ONCE(x, v) (*(volatile __typeof__(x) *)&(x) = (v))
#define smp_load_acquire(p) ({ __typeof__(*(p)) _v = __atomic_load_n((p), __ATOMIC_ACQUIRE); _v; })
#define smp_store_release(p, v) do { __atomic_store_n((p), (v), __ATOMIC_RELEASE); } while (0)
#define mb() __sync_synchronize()
#define rmb() __sync_synchronize()
#define wmb() __sync_synchronize()
#define smp_mb() __sync_synchronize()
#define smp_wmb() __sync_synchronize()
#define smp_rmb() __sync_synchronize()
#define dma_wmb() __sync_synchronize()
#define dma_rmb() __sync_synchronize()
#define smp_mb__before_atomic() __sync_synchronize()
#define smp_mb__after_atomic() __sync_synchronize()
#define barrier() __asm__ __volatile__("" ::: "memory")
#define prefetch(x) __builtin_prefetch(x)
#define prefetchw(x) __builtin_prefetch(x, 1)
#define cpu_relax() __asm__ __volatile__("pause")
#define PAGE_SHIFT 12
#define PAGE_SIZE 4096UL
#define PAGE_MASK (~(PAGE_SIZE - 1))
#define L1_CACHE_BYTES 64
#define SMP_CACHE_BYTES 64
#define HZ 250
#define NSEC_PER_SEC 1000000000L
#define BITS_PER_LONG 64
#define ETH_ALEN 6
#define NULL_ ((void *)0)

/* byte order: x86 is little endian */
#define cpu_to_le16(x) ((__le16)(x))
#define cpu_to_le32(x) ((__le32)(x))
#define cpu_to_le64(x) ((__le64)(x))
#define le16_to_cpu(x) ((u16)(x))
#define le32_to_cpu(x) ((u32)(x))
#define le64_to_cpu(x) ((u64)(x))
#define cpu_to_be16(x) ((__be16)__builtin_bswap16((u16)(x)))
#define cpu_to_be32(x) ((__be32)__builtin_bswap32((u32)(x)))
#define be16_to_cpu(x) ((u16)__builtin_bswap16((u16)(x)))
#define be32_to_cpu(x) ((u32)__builtin_bswap32((u32)(x)))
#define htons(x) cpu_to_be16(x)
#define ntohs(x) be16_to_cpu(x)
#define htonl(x) cpu_to_be32(x)
#define ntohl(x) be32_to_cpu(x)
#define swab16(x) __builtin_bswap16(x)
#define get_unaligned(p) (*(p))
#define put_unaligned(v, p) (*(p) = (v))
static inline u16 get_unaligned_be16(const void *p) { const u8 *b = p; return (u16)(b[0] << 8 | b[1]); }

/* ---- logging --------------------------------------------------------- */
#define KERN_EMERG "<0>"
#define KERN_ERR "<3>"
#define KERN_WARNING "<4>"
#define KERN_INFO "<6>"
#define KERN_DEBUG "<7>"
int shim_log(int level, const char *prefix, const char *fmt, ...) __printf(3, 4);
#define printk(fmt, ...) shim_log(6, "", fmt, ##__VA_ARGS__)
#define pr_fmt_prefix ""
#define pr_err(fmt, ...) shim_log(3, "", fmt, ##__VA_ARGS__)
#define pr_warn(fmt, ...) shim_log(4, "", fmt, ##__VA_ARGS__)
#define pr_info(fmt, ...) shim_log(6, "", fmt, ##__VA_ARGS__)
#define pr_debug(fmt, ...) do { } while (0)
#define pr_cont(fmt, ...) shim_log(6, "", fmt, ##__VA_ARGS__)
#define dev_err(d, fmt, ...) shim_log(3, "dev: ", fmt, ##__VA_ARGS__)
#define dev_warn(d, fmt, ...) shim_log(4, "dev: ", fmt, ##__VA_ARGS__)
#define dev_info(d, fmt, ...) shim_log(6, "dev: ", fmt, ##__VA_ARGS__)
#define dev_dbg(d, fmt, ...) do { } while (0)
#define net_ratelimit() 1
#define print_hex_dump(a, b, c, d, e, f, g, h) do { } while (0)
#define DUMP_PREFIX_NONE 0
#define KERN_DEBUG_ KERN_DEBUG
/* Module metadata, laid out like the real thing (.modinfo strings, __mod_pci__*_device_table
 * alias symbols, init_module/cleanup_module) so the same objects work statically linked or
 * loaded by the host's ELF module loader (module_load.c). */
#define __MODULE_INFO(tag, name, info) \
	static const char __modinfo_##tag##_##name[] __attribute__((used, section(".modinfo"), aligned(1))) = #tag "=" info
#define MODULE_AUTHOR(x) __MODULE_INFO(author, author, x)
#define MODULE_DESCRIPTION(x) __MODULE_INFO(description, description, x)
#define MODULE_LICENSE(x) __MODULE_INFO(license, license, x)
#define MODULE_VERSION(x) __MODULE_INFO(version, version, x)
#define __MODULE_STRING(x) #x
#define MODULE_DEVICE_TABLE(type, name) \
	extern __typeof__(name) __mod_##type##__##name##_device_table __attribute__((unused, alias(#name)))
#define MODULE_PARM_DESC(name, desc) __MODULE_INFO(parm, name, #name ":" desc)
struct shim_param { const char *name; int type; void *addr; unsigned int *num; };
#define SHIM_PT_int 0
#define SHIM_PT_uint 1
#define SHIM_PT_bool 2
#define SHIM_PT_array 16 /* or-ed with the element type; num = count of values given */
#define module_param(name, type, perm) \
	static const struct shim_param __param_##name __attribute__((used, section("__param"), aligned(8))) = { #name, SHIM_PT_##type, &name, NULL }
#define module_param_array_named(name, array, type, nump, perm) \
	static const struct shim_param __paramarr_##name __attribute__((used, section("__param"), aligned(8))) = { #name, SHIM_PT_array | SHIM_PT_##type, array, nump }
#define THIS_MODULE ((void *)0)
#define module_init(f) int init_module(void) __attribute__((alias(#f)))
#define module_exit(f) void cleanup_module(void) __attribute__((alias(#f)))

/* ---- lists ----------------------------------------------------------- */
struct list_head { struct list_head *next, *prev; };
#define LIST_HEAD_INIT(n) { &(n), &(n) }
#define LIST_HEAD(n) struct list_head n = LIST_HEAD_INIT(n)
static inline void INIT_LIST_HEAD(struct list_head *l) { l->next = l; l->prev = l; }
static inline void __list_add(struct list_head *n, struct list_head *p, struct list_head *x) { x->prev = n; n->next = x; n->prev = p; p->next = n; }
static inline void list_add(struct list_head *n, struct list_head *h) { __list_add(n, h, h->next); }
static inline void list_add_tail(struct list_head *n, struct list_head *h) { __list_add(n, h->prev, h); }
static inline void list_del(struct list_head *e) { e->prev->next = e->next; e->next->prev = e->prev; e->next = e->prev = NULL; }
static inline void list_del_init(struct list_head *e) { e->prev->next = e->next; e->next->prev = e->prev; INIT_LIST_HEAD(e); }
static inline int list_empty(const struct list_head *h) { return h->next == h; }
#define list_entry(p, t, m) container_of(p, t, m)
#define list_first_entry(p, t, m) list_entry((p)->next, t, m)
#define list_for_each(pos, head) for (pos = (head)->next; pos != (head); pos = pos->next)
#define list_for_each_safe(pos, n, head) for (pos = (head)->next, n = pos->next; pos != (head); pos = n, n = pos->next)
#define list_for_each_entry(pos, head, m) for (pos = list_entry((head)->next, __typeof__(*pos), m); &pos->m != (head); pos = list_entry(pos->m.next, __typeof__(*pos), m))
#define list_for_each_entry_safe(pos, n, head, m) for (pos = list_entry((head)->next, __typeof__(*pos), m), n = list_entry(pos->m.next, __typeof__(*pos), m); &pos->m != (head); pos = n, n = list_entry(n->m.next, __typeof__(*n), m))

/* ---- atomics, bitops, locks ------------------------------------------ */
typedef struct { int counter; } atomic_t;
#define ATOMIC_INIT(i) { (i) }
#define atomic_read(v) ((v)->counter)
#define atomic_set(v, i) ((v)->counter = (i))
#define atomic_inc(v) ((v)->counter++)
#define atomic_dec(v) ((v)->counter--)
#define atomic_add(i, v) ((v)->counter += (i))
#define atomic_sub(i, v) ((v)->counter -= (i))
#define atomic_dec_and_test(v) (--(v)->counter == 0)
static inline void set_bit(long nr, volatile unsigned long *a) { a[nr / 64] |= 1UL << (nr % 64); }
static inline void clear_bit(long nr, volatile unsigned long *a) { a[nr / 64] &= ~(1UL << (nr % 64)); }
static inline int test_bit(long nr, const volatile unsigned long *a) { return (a[nr / 64] >> (nr % 64)) & 1; }
static inline int test_and_set_bit(long nr, volatile unsigned long *a) { int o = test_bit(nr, a); set_bit(nr, a); return o; }
static inline int test_and_clear_bit(long nr, volatile unsigned long *a) { int o = test_bit(nr, a); clear_bit(nr, a); return o; }
#define __set_bit set_bit
#define __clear_bit clear_bit
static inline int fls(unsigned int x) { return x ? 32 - __builtin_clz(x) : 0; }
static inline unsigned long find_next_bit(const unsigned long *a, unsigned long size, unsigned long off)
{ for (; off < size; off++) if (test_bit(off, a)) return off; return size; }
#define for_each_set_bit(b, a, size) for ((b) = find_next_bit((a), (size), 0); (b) < (size); (b) = find_next_bit((a), (size), (b) + 1))
#define DECLARE_BITMAP(n, bits) unsigned long n[((bits) + 63) / 64]
#define BITS_TO_LONGS(n) (((n) + 63) / 64)

typedef struct { int locked; } spinlock_t;
#define DEFINE_SPINLOCK(x) spinlock_t x = { 0 }
#define spin_lock_init(l) ((l)->locked = 0)
#define spin_lock(l) do { BUG_ON((l)->locked); (l)->locked = 1; } while (0)
#define spin_unlock(l) ((l)->locked = 0)
#define spin_lock_irqsave(l, f) do { (void)(f); spin_lock(l); } while (0)
#define spin_unlock_irqrestore(l, f) do { (void)(f); spin_unlock(l); } while (0)
#define spin_lock_bh(l) spin_lock(l)
#define spin_unlock_bh(l) spin_unlock(l)
#define local_irq_save(f) ((f) = 0)
#define local_irq_restore(f) ((void)(f))
struct mutex { int locked; };
#define DEFINE_MUTEX(x) struct mutex x = { 0 }
#define mutex_init(m) ((m)->locked = 0)
#define mutex_lock(m) ((m)->locked = 1)
#define mutex_unlock(m) ((m)->locked = 0)
#define rtnl_lock() do { } while (0)
#define rtnl_unlock() do { } while (0)
#define rcu_read_lock() do { } while (0)
#define rcu_read_unlock() do { } while (0)
static inline int in_interrupt(void) { return 0; }
#define might_sleep() do { } while (0)
#define cond_resched() do { } while (0)
#define capable(x) 1
#define CAP_NET_ADMIN 12

/* ---- time ------------------------------------------------------------ */
u64 shim_now_ns(void);
unsigned long shim_jiffies(void);
#define jiffies shim_jiffies()
#define time_after(a, b) ((long)((b) - (a)) < 0)
#define time_before(a, b) time_after(b, a)
#define time_after_eq(a, b) ((long)((a) - (b)) >= 0)
#define msecs_to_jiffies(m) (((unsigned long)(m) * HZ + 999) / 1000)
#define jiffies_to_msecs(j) ((unsigned long)(j) * 1000 / HZ)
#define round_jiffies(j) (j)
#define round_jiffies_relative(j) (j)
void shim_udelay(unsigned long us);
void shim_msleep(unsigned int ms);
#define udelay(x) shim_udelay(x)
#define mdelay(x) shim_udelay((x) * 1000UL)
#define ndelay(x) shim_udelay(1)
#define msleep(x) shim_msleep(x)
#define usleep_range(a, b) shim_udelay(a)

/* timers */
struct timer_list { unsigned long expires; void (*function)(struct timer_list *); struct list_head entry; int pending; };
void timer_setup(struct timer_list *t, void (*fn)(struct timer_list *), unsigned int flags);
#define from_timer(var, callback_timer, timer_fieldname) container_of(callback_timer, __typeof__(*var), timer_fieldname)
int mod_timer(struct timer_list *t, unsigned long expires);
int del_timer(struct timer_list *t);
int del_timer_sync(struct timer_list *t);
#define timer_delete_sync del_timer_sync
#define timer_pending(t) ((t)->pending)
struct work_struct { void (*func)(struct work_struct *); struct list_head entry; int pending; };
struct delayed_work { struct work_struct work; struct timer_list timer; };
#define INIT_WORK(w, f) do { (w)->func = (f); INIT_LIST_HEAD(&(w)->entry); (w)->pending = 0; } while (0)
void shim_delayed_work_init(struct delayed_work *w, void (*f)(struct work_struct *));
#define INIT_DELAYED_WORK(w, f) shim_delayed_work_init((w), (f))
#define to_delayed_work(w) container_of(w, struct delayed_work, work)
int schedule_work(struct work_struct *w);
int schedule_delayed_work(struct delayed_work *w, unsigned long delay);
int cancel_work_sync(struct work_struct *w);
int cancel_delayed_work_sync(struct delayed_work *w);
#define cancel_delayed_work cancel_delayed_work_sync
#define flush_scheduled_work() do { } while (0)

/* ---- memory ---------------------------------------------------------- */
#define GFP_KERNEL 0u
#define GFP_ATOMIC 1u
#define GFP_DMA 2u
#define __GFP_ZERO 4u
#define __GFP_NOWARN 8u
#define __GFP_COMP 16u
#define __GFP_DIRECT_RECLAIM 32u
void *kmalloc(size_t n, gfp_t f);
void *kzalloc(size_t n, gfp_t f);
void *kcalloc(size_t n, size_t sz, gfp_t f);
void kfree(const void *p);
#define kmalloc_array(n, s, f) kcalloc(n, s, f)
#define kzalloc_objs(type, n, ...) ((type *)kcalloc((n), sizeof(type), GFP_KERNEL))
#define kzalloc_obj(type, ...) ((type *)kzalloc(sizeof(type), GFP_KERNEL))
#define vzalloc(n) kzalloc(n, GFP_KERNEL)
#define vmalloc(n) kzalloc(n, GFP_KERNEL)
#define vfree(p) kfree(p)
#define kvfree(p) kfree(p)
#define phys_to_virt(x) ((void *)(uintptr_t)(x))
struct page { void *addr; int refs; };
struct page *alloc_page(gfp_t f);
#define page_address(p) ((p)->addr)
void put_page(struct page *p);
#define get_page(p) ((p)->refs++)
#define page_to_phys(p) ((phys_addr_t)(uintptr_t)(p)->addr)
void *netdev_alloc_frag(unsigned int sz);
void skb_free_frag(void *p);
#define SKB_DATA_ALIGN(x) ALIGN(x, SMP_CACHE_BYTES)

/* ---- struct device, pci ---------------------------------------------- */
struct device;
struct dev_pm_ops { int (*suspend)(struct device *); int (*resume)(struct device *); };
#define DEFINE_SIMPLE_DEV_PM_OPS(name, s, r) const struct dev_pm_ops name = { .suspend = s, .resume = r }
#define pm_sleep_ptr(x) (x)
struct device_driver { const char *name; const struct dev_pm_ops *pm; };
struct device { void *driver_data; const char *name; void *host; };
#define dev_get_drvdata(d) ((d)->driver_data)
#define dev_set_drvdata(d, v) ((d)->driver_data = (v))
#define device_set_wakeup_enable(d, e) (0)
#define device_may_wakeup(d) (0)
#define DMA_BIT_MASK(n) (((n) == 64) ? ~0ULL : ((1ULL << (n)) - 1))
enum dma_data_direction { DMA_BIDIRECTIONAL = 0, DMA_TO_DEVICE = 1, DMA_FROM_DEVICE = 2, DMA_NONE = 3 };

#define PCI_ANY_ID (~0)
#define PCI_VENDOR_ID_INTEL 0x8086
#define PCI_VENDOR_ID_VMWARE 0x15ad
#define PCI_STD_NUM_BARS 6
#define PCI_COMMAND 0x04
#define PCI_COMMAND_INVALIDATE 0x10
#define PCI_COMMAND_MASTER 0x04
#define PCI_COMMAND_MEMORY 0x02
#define PCI_COMMAND_IO 0x01
#define PCI_EX_NO_SNOOP_ALL 0
#define PCI_EX_82566_SNOOP_ALL 0
#define PCI_EX_LINK_STATUS 0x12
#define PCI_EX_LINK_WIDTH_MASK 0x3f0
#define PCI_EX_LINK_WIDTH_SHIFT 4
#define IORESOURCE_IO 0x100
#define IORESOURCE_MEM 0x200
#define PCI_DEVICE(v, d) .vendor = (v), .device = (d), .subvendor = PCI_ANY_ID, .subdevice = PCI_ANY_ID
struct pci_device_id { u32 vendor, device, subvendor, subdevice, class, class_mask; unsigned long driver_data; };
struct resource { resource_size_t start, end; unsigned long flags; };
struct pci_bus { int number; };
typedef int pci_power_t;
#define PCI_D0 0
#define PCI_D3hot 3
typedef enum { PCI_ERS_RESULT_NONE = 1, PCI_ERS_RESULT_CAN_RECOVER, PCI_ERS_RESULT_NEED_RESET, PCI_ERS_RESULT_DISCONNECT, PCI_ERS_RESULT_RECOVERED } pci_ers_result_t;
typedef enum { pci_channel_io_normal = 1, pci_channel_io_frozen, pci_channel_io_perm_failure } pci_channel_state_t;
struct pci_dev {
	u16 vendor, device, subsystem_vendor, subsystem_device;
	u8 revision; unsigned int devfn; int irq; u32 class;
	struct pci_bus *bus_; struct pci_bus busobj;
	struct device dev;
	struct resource resource[6];
	int current_state;
	void *shim;
};
struct pci_error_handlers {
	pci_ers_result_t (*error_detected)(struct pci_dev *, pci_channel_state_t);
	pci_ers_result_t (*slot_reset)(struct pci_dev *);
	void (*resume)(struct pci_dev *);
};
struct pci_driver {
	const char *name; const struct pci_device_id *id_table;
	int (*probe)(struct pci_dev *, const struct pci_device_id *);
	void (*remove)(struct pci_dev *);
	struct device_driver driver;
	void (*shutdown)(struct pci_dev *);
	const struct pci_error_handlers *err_handler;
};
#define to_pci_dev(d) container_of(d, struct pci_dev, dev)
#define pci_resource_start(p, i) ((p)->resource[i].start)
#define pci_resource_end(p, i) ((p)->resource[i].end)
#define pci_resource_len(p, i) ((p)->resource[i].end ? ((p)->resource[i].end - (p)->resource[i].start + 1) : 0)
#define pci_resource_flags(p, i) ((p)->resource[i].flags)
#define pci_name(p) shim_pci_name(p)
const char *shim_pci_name(struct pci_dev *p);
int pci_register_driver(struct pci_driver *d);
void pci_unregister_driver(struct pci_driver *d);
int pci_enable_device(struct pci_dev *p);
int pci_enable_device_mem(struct pci_dev *p);
void pci_disable_device(struct pci_dev *p);
void pci_set_master(struct pci_dev *p);
int pci_select_bars(struct pci_dev *p, unsigned long flags);
int pci_request_selected_regions(struct pci_dev *p, int bars, const char *name);
void pci_release_selected_regions(struct pci_dev *p, int bars);
void __iomem *pci_ioremap_bar(struct pci_dev *p, int bar);
void __iomem *ioremap(phys_addr_t a, size_t n);
void iounmap(void __iomem *a);
int pci_read_config_word(struct pci_dev *p, int off, u16 *v);
int pci_read_config_dword(struct pci_dev *p, int off, u32 *v);
int pci_read_config_byte(struct pci_dev *p, int off, u8 *v);
int pci_write_config_word(struct pci_dev *p, int off, u16 v);
int pci_write_config_dword(struct pci_dev *p, int off, u32 v);
int pci_write_config_byte(struct pci_dev *p, int off, u8 v);
#define pci_save_state(p) (0)
#define pci_restore_state(p) ((void)0)
#define pci_set_power_state(p, s) (0)
#define pci_enable_wake(p, s, e) (0)
#define pci_wake_from_d3(p, e) (0)
#define pci_set_mwi(p) (0)
#define pci_clear_mwi(p) ((void)0)
#define pci_channel_offline(p) 0
#define pcix_get_mmrbc(p) (-EINVAL)
#define pcix_set_mmrbc(p, v) (-EINVAL)
#define pci_set_drvdata(p, v) ((p)->dev.driver_data = (v))
#define pci_get_drvdata(p) ((p)->dev.driver_data)
#define pci_dev_put(p) do { } while (0)
#define pci_disable_link_state(p, s) (0)
#define pci_find_capability(p, c) (0)
#define pci_pme_active(p, e) do { } while (0)

/* io: BARs are mapped uncached by the kernel; plain volatile accesses */
/* MMIO accessors are single plain mov instructions on purpose: a compiler may turn a
 * volatile load into an SSE movd, which a hypervisor cannot emulate on an MMIO page. */
static inline u8 readb(const volatile void __iomem *a) { u8 v; __asm__ __volatile__("movb %1,%0" : "=q"(v) : "m"(*(const volatile u8 *)a) : "memory"); return v; }
static inline u16 readw(const volatile void __iomem *a) { u16 v; __asm__ __volatile__("movw %1,%0" : "=r"(v) : "m"(*(const volatile u16 *)a) : "memory"); return v; }
static inline u32 readl(const volatile void __iomem *a) { u32 v; __asm__ __volatile__("movl %1,%0" : "=r"(v) : "m"(*(const volatile u32 *)a) : "memory"); return v; }
static inline void writeb(u8 v, volatile void __iomem *a) { __asm__ __volatile__("movb %0,%1" : : "q"(v), "m"(*(volatile u8 *)a) : "memory"); }
static inline void writew(u16 v, volatile void __iomem *a) { __asm__ __volatile__("movw %0,%1" : : "r"(v), "m"(*(volatile u16 *)a) : "memory"); }
static inline void writel(u32 v, volatile void __iomem *a) { __asm__ __volatile__("movl %0,%1" : : "r"(v), "m"(*(volatile u32 *)a) : "memory"); }
#define readl_relaxed readl
#define writel_relaxed writel
void shim_outl(u32 v, unsigned long port);
u32 shim_inl(unsigned long port);
#define outl(v, p) shim_outl(v, p)
#define inl(p) shim_inl(p)
#define iowrite16_rep(a, d, c) ((void)0)
#define ioread16_rep(a, d, c) ((void)0)

int pci_enable_msi(struct pci_dev *p);
void pci_disable_msi(struct pci_dev *p);
/* interrupts */
typedef enum { IRQ_NONE = 0, IRQ_HANDLED = 1 } irqreturn_t;
typedef irqreturn_t (*irq_handler_t)(int, void *);
#define IRQF_SHARED 0x80
int request_irq(unsigned int irq, irq_handler_t h, unsigned long flags, const char *name, void *dev);
void free_irq(unsigned int irq, void *dev);
void enable_irq(unsigned int irq);
void disable_irq(unsigned int irq);
void synchronize_irq(unsigned int irq);
#define disable_hardirq(irq) disable_irq(irq)

/* dma */
int dma_set_mask_and_coherent(struct device *d, u64 mask);
void *dma_alloc_coherent(struct device *d, size_t n, dma_addr_t *h, gfp_t f);
void dma_free_coherent(struct device *d, size_t n, void *p, dma_addr_t h);
dma_addr_t dma_map_single(struct device *d, void *p, size_t n, enum dma_data_direction dir);
void dma_unmap_single(struct device *d, dma_addr_t a, size_t n, enum dma_data_direction dir);
dma_addr_t dma_map_page(struct device *d, struct page *pg, size_t off, size_t n, enum dma_data_direction dir);
void dma_unmap_page(struct device *d, dma_addr_t a, size_t n, enum dma_data_direction dir);
void dma_sync_single_for_cpu(struct device *d, dma_addr_t a, size_t n, enum dma_data_direction dir);
void dma_sync_single_for_device(struct device *d, dma_addr_t a, size_t n, enum dma_data_direction dir);
int dma_mapping_error(struct device *d, dma_addr_t a);
#define dma_unmap_len(p, f) ((p)->f)
#define dma_unmap_addr(p, f) ((p)->f)

/* reboot notifiers etc. */
extern int system_state;
#define SYSTEM_POWER_OFF 4
#define register_reboot_notifier(x) (0)
#define unregister_reboot_notifier(x) (0)

#include <linux/shim_net.h>
#endif
