// SPDX-License-Identifier: GPL-2.0
/* Kernel services for the Wi-Fi host, part 1: memory, printk, time, timers, tasklets, workqueues,
 * wait queues, mutexes, RCU, scheduling.  Compiled against the real Linux headers (arch/um flavour,
 * uniprocessor, no preemption); everything blocking runs on the cooperative coroutines of hl_sched.c.
 * Written from the documented behaviour of these APIs, not copied from the kernel. */
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <linux/workqueue.h>
#include <linux/timer.h>
#include <linux/hrtimer.h>
#include <linux/interrupt.h>
#include <linux/mutex.h>
#include <linux/wait.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/jiffies.h>
#include <linux/ktime.h>
#include <linux/irq_work.h>
#include <linux/random.h>
#include <linux/cpuhotplug.h>
#include <linux/timekeeping.h>
#include <linux/string.h>
#include <linux/ctype.h>
#include <linux/cpumask.h>
#include <linux/percpu.h>
#include "hl.h"
#include "ksvc.h"

/* ---- UML leftovers the headers reference ---------------------------------------------------- */
struct task_struct *cpu_tasks[NR_CPUS];
unsigned long task_size = ~0ul;
unsigned long uml_physmem;
void block_signals(void) {}
void unblock_signals(void) {}
int um_get_signals(void) { return 1; }
int um_set_signals(int enable) { return 1; }

/* ---- printk --------------------------------------------------------------------------------- */
int ksvc_loglevel = 4;
static char logbuf[1024];
static char first_error[200];
const char *ksvc_first_error(void) { return first_error; }

int _printk(const char *fmt, ...)
{
	va_list ap;
	int level = 6, n;
	va_start(ap, fmt);
	n = vsnprintf(logbuf, sizeof logbuf - 1, fmt, ap);
	va_end(ap);
	char *s = logbuf;
	if (s[0] == '\001' && s[1] >= '0' && s[1] <= '7') { level = s[1] - '0'; s += 2; }
	else if (s[0] == '\001') s += 2;
	if (n >= (int)sizeof logbuf - 1) n = sizeof logbuf - 2;
	n = strlen(s);
	if (level <= 3 && !first_error[0]) strscpy(first_error, s, sizeof first_error);
	if (level > ksvc_loglevel && !hl_verbose()) return n;
	if (n == 0 || s[n - 1] != '\n') { s[n++] = '\n'; s[n] = 0; }
	hl_log(s, n);
	return n;
}
EXPORT_SYMBOL(_printk);

int __printk_ratelimit(const char *f) { return 1; }
int net_ratelimit(void) { return 1; }
void dump_stack(void) {}
void __warn_printk(const char *fmt, ...)
{
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(logbuf, sizeof logbuf, fmt, ap);
	va_end(ap);
	hl_log(logbuf, strlen(logbuf));
}
void warn_slowpath_fmt(const char *file, int line, unsigned taint, const char *fmt, ...)
{
	char b[200];
	int n = snprintf(b, sizeof b, "WARNING at %s:%d: ", file, line);
	hl_log(b, n);
	if (fmt) {
		va_list ap;
		va_start(ap, fmt);
		n = vsnprintf(b, sizeof b, fmt, ap);
		va_end(ap);
		hl_log(b, n);
	}
	hl_log("\n", 1);
}
void warn_slowpath_null(const char *file, int line) { warn_slowpath_fmt(file, line, 0, NULL); }
void __warn(const char *file, int line, void *caller, unsigned taint, struct pt_regs *regs, struct warn_args *args) { warn_slowpath_fmt(file, line, 0, NULL); }
void __stack_chk_fail(void) { hl_abort("stack protector"); }
void panic(const char *fmt, ...)
{
	char b[200];
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(b, sizeof b, fmt, ap);
	va_end(ap);
	hl_abort(b);
}
void __bad_unaligned_access_size(void) { hl_abort("bad unaligned access"); }

/* ---- memory --------------------------------------------------------------------------------- */
struct kmem_cache {
	unsigned int size;
	void (*ctor)(void *);
};
static struct kmem_cache dummy_caches[KMALLOC_SHIFT_HIGH + 2];
struct kmem_cache *kmalloc_caches[NR_KMALLOC_TYPES][KMALLOC_SHIFT_HIGH + 1];
unsigned long ksvc_mem_in_use;

static void *kz(size_t n, gfp_t flags)
{
	void *p = hl_calloc(n ? n : 1); /* always zeroed: cheaper than tracking __GFP_ZERO, and safe */
	return p;
}

void *__kmalloc_noprof(size_t size, gfp_t flags) { return kz(size, flags); }
void *__kmalloc_node_noprof(size_t size, gfp_t flags, int node) { return kz(size, flags); }
void *__kmalloc_large_noprof(size_t size, gfp_t flags) { return kz(size, flags); }
void *__kmalloc_cache_noprof(struct kmem_cache *s, gfp_t flags, size_t size) { return kz(size, flags); }
void *__kvmalloc_node_noprof(size_t size, unsigned long align, gfp_t flags, int node) { return kz(size, flags); }
void *vmalloc_noprof(unsigned long size) { return kz(size, 0); }
void *vzalloc_noprof(unsigned long size) { return kz(size, 0); }
void *kvrealloc_node_align_noprof(const void *p, size_t newsz, unsigned long align, gfp_t flags, int node)
{
	return hl_realloc((void *)p, newsz); /* the tail is not zeroed: callers of kvrealloc overwrite it */
}
void kfree(const void *p) { if (p) hl_free((void *)p); }
void kvfree(const void *p) { if (p) hl_free((void *)p); }
void kvfree_atomic(const void *p) { if (p) hl_free((void *)p); }
void vfree(const void *p) { if (p) hl_free((void *)p); }
void kfree_sensitive(const void *p)
{
	if (p) {
		/* sizes are not tracked: the allocator zeroes on reuse, wipe what we can know nothing about */
		hl_free((void *)p);
	}
}
void *krealloc_node_align_noprof(const void *p, size_t sz, unsigned long align, gfp_t flags, int nid) { return hl_realloc((void *)p, sz); }
void *kmemdup_noprof(const void *src, size_t len, gfp_t gfp)
{
	void *p = kz(len, gfp);
	if (p) memcpy(p, src, len);
	return p;
}
void *kmemdup_array(const void *src, size_t n, size_t size, gfp_t gfp) { return kmemdup_noprof(src, n * size, gfp); }
char *kstrdup(const char *s, gfp_t gfp)
{
	if (!s) return NULL;
	return kmemdup_noprof(s, strlen(s) + 1, gfp);
}
char *kstrndup(const char *s, size_t max, gfp_t gfp)
{
	if (!s) return NULL;
	size_t n = strnlen(s, max);
	char *p = kz(n + 1, gfp);
	if (p) memcpy(p, s, n);
	return p;
}
const char *kstrdup_const(const char *s, gfp_t gfp) { return kstrdup(s, gfp); }
void kfree_const(const void *p) { kfree(p); }
char *kasprintf(gfp_t gfp, const char *fmt, ...)
{
	va_list ap, ap2;
	va_start(ap, fmt);
	va_copy(ap2, ap);
	int n = vsnprintf(NULL, 0, fmt, ap);
	va_end(ap);
	char *p = kz(n + 1, gfp);
	if (p) vsnprintf(p, n + 1, fmt, ap2);
	va_end(ap2);
	return p;
}
char *kvasprintf(gfp_t gfp, const char *fmt, va_list ap)
{
	va_list ap2;
	va_copy(ap2, ap);
	int n = vsnprintf(NULL, 0, fmt, ap);
	char *p = kz(n + 1, gfp);
	if (p) vsnprintf(p, n + 1, fmt, ap2);
	va_end(ap2);
	return p;
}
const char *kvasprintf_const(gfp_t gfp, const char *fmt, va_list ap) { return kvasprintf(gfp, fmt, ap); }
void *__devm_kzalloc_dummy;

struct kmem_cache *__kmem_cache_create_args(const char *name, unsigned int size, struct kmem_cache_args *args, slab_flags_t flags)
{
	struct kmem_cache *c = hl_calloc(sizeof *c);
	if (c) { c->size = size; c->ctor = args ? args->ctor : NULL; }
	return c;
}
void kmem_cache_destroy(struct kmem_cache *s) { hl_free(s); }
void *kmem_cache_alloc_noprof(struct kmem_cache *s, gfp_t flags)
{
	void *p = kz(s->size, flags);
	if (p && s->ctor) s->ctor(p);
	return p;
}
void *kmem_cache_alloc_lru_noprof(struct kmem_cache *s, struct list_lru *lru, gfp_t flags) { return kmem_cache_alloc_noprof(s, flags); }
void kmem_cache_free(struct kmem_cache *s, void *p) { kfree(p); }
unsigned int kmem_cache_size(struct kmem_cache *s) { return s->size; }

void *pcpu_alloc_noprof(size_t size, size_t align, bool reserved, gfp_t gfp) { return kz(size, gfp); }
void free_percpu(void __percpu *p) { kfree((void *)p); }

/* struct page emulation (iwlwifi/rtw89 receive into whole pages): a 64 MiB region of the host's own memory, one fake `struct page` per
 * 4 KiB, laid out so that the real headers' page_address()/virt_to_page() arithmetic (flat memory model, PAGE_OFFSET 0) round-trips. */
#define PG_REGION_PAGES 16384
static struct page *pg_arr;
static unsigned char *pg_base;
static unsigned char pg_used[PG_REGION_PAGES];   /* 0 free, else order+1 at the head page, 255 inside an allocation */
struct page *mem_map;
static void pg_init(void)
{
	pg_base = hl_map_region((size_t)PG_REGION_PAGES * 4096);
	if (!pg_base) hl_abort("page emulation: cannot reserve the page region");
	pg_arr = hl_calloc(sizeof(struct page) * PG_REGION_PAGES);
	mem_map = pg_arr - ((unsigned long)pg_base >> 12);   /* page_to_pfn(&pg_arr[i]) == (pg_base >> 12) + i */
}
void *page_address(const struct page *page) { return (void *)((unsigned long)(page - mem_map) << 12); }
struct page *virt_to_page(const void *x) { return mem_map + ((unsigned long)x >> 12); }
void ksvc_pages_init(void) { if (!pg_base) pg_init(); }
struct page *alloc_pages_node_noprof(int nid, gfp_t gfp, unsigned int order)
{
	if (!pg_base) pg_init();
	unsigned n = 1u << order;
	for (unsigned i = 0; i + n <= PG_REGION_PAGES; i += n) {
		unsigned k;
		for (k = 0; k < n && !pg_used[i + k]; k++) ;
		if (k < n) continue;
		pg_used[i] = order + 1;
		for (k = 1; k < n; k++) pg_used[i + k] = 255;
		struct page *p = &pg_arr[i];
		memset(p, 0, sizeof *p);
		atomic_set(&p->_refcount, 1);
		set_page_private(p, order);
		if (gfp & __GFP_ZERO) memset(pg_base + (size_t)i * 4096, 0, (size_t)n * 4096);
		return p;
	}
	pr_err("alloc_pages(order %u): page region exhausted\n", order);
	return NULL;
}
static void pg_release(struct page *p)
{
	unsigned i = p - pg_arr, order = page_private(p), n = 1u << order;
	for (unsigned k = 0; k < n; k++) pg_used[i + k] = 0;
}
void __free_pages(struct page *p, unsigned int order) { if (p && atomic_dec_and_test(&p->_refcount)) pg_release(p); }
void __folio_put(struct folio *folio) { pg_release(&folio->page); }
unsigned long get_free_pages_noprof(gfp_t gfp, unsigned int order) { struct page *p = alloc_pages_node_noprof(0, gfp, order); return p ? (unsigned long)page_address(p) : 0; }
void free_pages(unsigned long addr, unsigned int order) { if (addr) __free_pages(mem_map + (addr >> 12), order); }

/* ---- random --------------------------------------------------------------------------------- */
void get_random_bytes(void *buf, size_t n) { hl_random(buf, n); }
u8 get_random_u8(void) { u8 v; hl_random(&v, 1); return v; }
u16 get_random_u16(void) { u16 v; hl_random(&v, 2); return v; }
u32 get_random_u32(void) { u32 v; hl_random(&v, 4); return v; }
u64 get_random_u64(void) { u64 v; hl_random(&v, 8); return v; }
u32 __get_random_u32_below(u32 ceil) { return ceil ? get_random_u32() % ceil : 0; }
int execute_with_initialized_rng(struct notifier_block *nb) { return 0; }

/* ---- time ----------------------------------------------------------------------------------- */
#define INITIAL_JIFFIES_NS 0
unsigned long volatile jiffies;
u64 jiffies_64;
static u64 boot_ns;
static ktime_t cur_ns;
static void tick_time(void)
{
	u64 n = hl_mono_ns();
	if (!boot_ns) boot_ns = n;
	cur_ns = n;
	jiffies = (n - boot_ns) / (1000000000ull / HZ) + INITIAL_JIFFIES;
}
ktime_t ktime_get(void) { return hl_mono_ns(); }
time64_t ktime_get_seconds(void) { return hl_mono_ns() / 1000000000ull; }
time64_t ktime_get_real_seconds(void) { return hl_wall_ns() / 1000000000ull; }
ktime_t ktime_get_with_offset(enum tk_offsets offs) { return offs == TK_OFFS_REAL ? hl_wall_ns() : hl_mono_ns(); }
ktime_t ktime_get_coarse_with_offset(enum tk_offsets offs) { return ktime_get_with_offset(offs); }
u64 ktime_get_boot_fast_ns(void) { return hl_mono_ns(); }
void ktime_get_real_ts64(struct timespec64 *ts) { u64 n = hl_wall_ns(); ts->tv_sec = n / 1000000000ull; ts->tv_nsec = n % 1000000000ull; }
void ktime_get_ts64(struct timespec64 *ts) { u64 n = hl_mono_ns(); ts->tv_sec = n / 1000000000ull; ts->tv_nsec = n % 1000000000ull; }
u64 ktime_get_mono_fast_ns(void) { return hl_mono_ns(); }
unsigned long __msecs_to_jiffies(const unsigned int m) { return (m + 1000 / HZ - 1) / (1000 / HZ); }
unsigned long __usecs_to_jiffies(const unsigned int u) { return ((u64)u * HZ + 999999) / 1000000; }
unsigned long msecs_to_jiffies_ksvc(unsigned m) { return __msecs_to_jiffies(m); }
unsigned long round_jiffies(unsigned long j) { return j; }
unsigned long round_jiffies_relative(unsigned long j) { return j; }
unsigned long round_jiffies_up(unsigned long j) { return j; }
unsigned long round_jiffies_up_relative(unsigned long j) { return j; }
void time64_to_tm(time64_t totalsecs, int offset, struct tm *result)
{
	long days, rem, y;
	int yday, mon;
	totalsecs += offset;
	days = totalsecs / 86400;
	rem = totalsecs % 86400;
	if (rem < 0) { rem += 86400; days--; }
	result->tm_hour = rem / 3600;
	rem %= 3600;
	result->tm_min = rem / 60;
	result->tm_sec = rem % 60;
	result->tm_wday = (4 + days) % 7;
	if (result->tm_wday < 0) result->tm_wday += 7;
	y = 1970;
	while (days < 0 || days >= (((y % 4 == 0 && y % 100 != 0) || y % 400 == 0) ? 366 : 365)) {
		long yg = y + days / 365 - (days % 365 < 0);
		days -= (yg - y) * 365 + ((yg - 1) / 4 - (yg - 1) / 100 + (yg - 1) / 400) - ((y - 1) / 4 - (y - 1) / 100 + (y - 1) / 400);
		y = yg;
	}
	result->tm_year = y - 1900;
	yday = days;
	result->tm_yday = yday;
	static const int ml[2][12] = { { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 }, { 31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 } };
	int leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
	for (mon = 0; mon < 11 && yday >= ml[leap][mon]; mon++) yday -= ml[leap][mon];
	result->tm_mon = mon;
	result->tm_mday = yday + 1;
}

/* ---- scheduling, tasks ---------------------------------------------------------------------- */
struct ktask {
	struct task_struct t; /* first: current points here */
	hl_co *co;
	void *ip[5];            /* where it last called schedule() (diagnostics: `kill -USR1`) */
	struct mutex *waiting_on;
	struct ktask *all_next;
};
static struct ktask *all_tasks;
static struct ktask sched_task;

struct task_struct *ksvc_new_task(void)
{
	struct ktask *k = hl_calloc(sizeof *k);
	k->t.__state = TASK_RUNNING;
	k->all_next = all_tasks;
	all_tasks = k;
	return &k->t;
}

void ksvc_set_current(void *user)
{
	cpu_tasks[0] = user ? (struct task_struct *)user : &sched_task.t;
	tick_time();
}

static struct ktask *cur_ktask(void) { return (struct ktask *)cpu_tasks[0]; }

void schedule(void)
{
	struct ktask *k = cur_ktask();
	if (!hl_co_self()) {
		pr_warn("schedule() called from softirq context ignored\n");
		return;
	}
	k->co = hl_co_self();   /* so that wake_task() can find the coroutine to resume (blocking primitives were never used before PCI drivers) */
	if (READ_ONCE(k->t.__state) == TASK_RUNNING) {
		hl_co_yield();
	} else {
		k->ip[0] = __builtin_return_address(0);
		k->ip[1] = __builtin_frame_address(1) ? __builtin_return_address(1) : NULL;
		k->ip[2] = __builtin_frame_address(2) ? __builtin_return_address(2) : NULL;
		hl_co_block();
		k->ip[0] = NULL;
	}
	tick_time();
}
int __cond_resched(void) { if (hl_co_self()) hl_co_yield(); return 0; }

static void wake_task(struct task_struct *t)
{
	struct ktask *k = (struct ktask *)t;
	WRITE_ONCE(t->__state, TASK_RUNNING);
	if (k->co) hl_co_wake(k->co);
}
int try_to_wake_up(struct task_struct *p, unsigned int state, int wake_flags)
{
	if (READ_ONCE(p->__state) & state) { wake_task(p); return 1; }
	return 0;
}
int wake_up_process(struct task_struct *p) { return try_to_wake_up(p, TASK_NORMAL, 0); }

/* ---- wait queues ---------------------------------------------------------------------------- */
void __init_waitqueue_head(struct wait_queue_head *wq_head, const char *name, struct lock_class_key *key)
{
	spin_lock_init(&wq_head->lock);
	INIT_LIST_HEAD(&wq_head->head);
}
int default_wake_function(struct wait_queue_entry *wq_entry, unsigned mode, int flags, void *key)
{
	return try_to_wake_up(wq_entry->private, mode, flags);
}
int autoremove_wake_function(struct wait_queue_entry *wq_entry, unsigned mode, int sync, void *key)
{
	int ret = default_wake_function(wq_entry, mode, sync, key);
	if (ret) list_del_init_careful(&wq_entry->entry);
	return ret;
}
void init_wait_entry(struct wait_queue_entry *wq_entry, int flags)
{
	wq_entry->flags = flags;
	wq_entry->private = current;
	wq_entry->func = autoremove_wake_function;
	INIT_LIST_HEAD(&wq_entry->entry);
}
int __wake_up(struct wait_queue_head *wq_head, unsigned int mode, int nr_exclusive, void *key)
{
	int woken = 0;
	struct wait_queue_entry *cur, *next;
	list_for_each_entry_safe(cur, next, &wq_head->head, entry) {
		unsigned flags = cur->flags;
		if (cur->func(cur, mode, 0, key)) { woken++; if ((flags & WQ_FLAG_EXCLUSIVE) && !--nr_exclusive) break; }
	}
	return woken;
}
void __wake_up_sync(struct wait_queue_head *wq_head, unsigned int mode) { __wake_up(wq_head, mode, 1, NULL); }
void __wake_up_locked(struct wait_queue_head *wq_head, unsigned int mode, int nr) { __wake_up(wq_head, mode, nr, NULL); }
void add_wait_queue(struct wait_queue_head *wq_head, struct wait_queue_entry *wq_entry) { wq_entry->flags &= ~WQ_FLAG_EXCLUSIVE; list_add(&wq_entry->entry, &wq_head->head); }
void add_wait_queue_exclusive(struct wait_queue_head *wq_head, struct wait_queue_entry *wq_entry) { wq_entry->flags |= WQ_FLAG_EXCLUSIVE; list_add_tail(&wq_entry->entry, &wq_head->head); }
void remove_wait_queue(struct wait_queue_head *wq_head, struct wait_queue_entry *wq_entry) { list_del(&wq_entry->entry); }
long prepare_to_wait_event(struct wait_queue_head *wq_head, struct wait_queue_entry *wq_entry, int state)
{
	if (list_empty(&wq_entry->entry)) {
		if (wq_entry->flags & WQ_FLAG_EXCLUSIVE) list_add_tail(&wq_entry->entry, &wq_head->head);
		else list_add(&wq_entry->entry, &wq_head->head);
	}
	set_current_state(state);
	return 0;
}
void prepare_to_wait(struct wait_queue_head *wq_head, struct wait_queue_entry *wq_entry, int state) { prepare_to_wait_event(wq_head, wq_entry, state); }
void finish_wait(struct wait_queue_head *wq_head, struct wait_queue_entry *wq_entry)
{
	__set_current_state(TASK_RUNNING);
	if (!list_empty(&wq_entry->entry)) list_del_init(&wq_entry->entry);
}

/* ---- timers --------------------------------------------------------------------------------- */
static HLIST_HEAD(timers);

void timer_init_key(struct timer_list *timer, void (*func)(struct timer_list *), unsigned int flags, const char *name, struct lock_class_key *key)
{
	timer->entry.next = NULL;
	timer->entry.pprev = NULL;
	timer->function = func;
	timer->flags = flags;
	timer->expires = 0;
}
static int timer_del(struct timer_list *t)
{
	if (!timer_pending(t)) return 0;
	hlist_del_init(&t->entry);
	return 1;
}
int mod_timer(struct timer_list *t, unsigned long expires)
{
	int was = timer_del(t);
	t->expires = expires;
	hlist_add_head(&t->entry, &timers);
	return was;
}
int mod_timer_pending(struct timer_list *t, unsigned long expires) { return timer_pending(t) ? mod_timer(t, expires) : 0; }
int timer_delete(struct timer_list *t) { return timer_del(t); }
int timer_delete_sync(struct timer_list *t) { return timer_del(t); }
int timer_shutdown_sync(struct timer_list *t) { return timer_del(t); }
int timer_shutdown(struct timer_list *t) { return timer_del(t); }
void add_timer(struct timer_list *t) { mod_timer(t, t->expires); }
int try_to_del_timer_sync(struct timer_list *t) { return timer_del(t); }

static void run_timers_inner(void)
{
	for (int guard = 0; guard < 1000; guard++) {
		struct timer_list *t;
		struct hlist_node *n;
		struct timer_list *due = NULL;
		hlist_for_each_entry_safe(t, n, &timers, entry) {
			if (time_after_eq(jiffies, t->expires) && (!due || time_before(t->expires, due->expires))) due = t;
		}
		if (!due) return;
		hlist_del_init(&due->entry);
		due->function(due);
	}
}

static void run_timers(void)
{
	preempt_count_add(SOFTIRQ_OFFSET);
	run_timers_inner();
	preempt_count_sub(SOFTIRQ_OFFSET);
}

/* ---- hrtimers ------------------------------------------------------------------------------- */
#define MAX_HRT 4096
static struct hrtimer *hrt[MAX_HRT];
static int nhrt;

void hrtimer_setup(struct hrtimer *t, enum hrtimer_restart (*fn)(struct hrtimer *), clockid_t clock, enum hrtimer_mode mode)
{
	memset(t, 0, sizeof *t);
	t->function = fn;
	t->is_rel = !(mode & HRTIMER_MODE_ABS);
	t->is_soft = !!(mode & HRTIMER_MODE_SOFT);
}
static void hrt_del(struct hrtimer *t)
{
	for (int i = 0; i < nhrt; i++)
		if (hrt[i] == t) { hrt[i] = hrt[--nhrt]; break; }
	t->is_queued = false;
}
void hrtimer_start_range_ns(struct hrtimer *t, ktime_t tim, u64 delta_ns, const enum hrtimer_mode mode)
{
	if (t->is_queued) hrt_del(t);
	if (!(mode & HRTIMER_MODE_ABS)) tim += hl_mono_ns();
	t->_softexpires = tim;
	t->node.expires = tim;
	if (nhrt >= MAX_HRT) hl_abort("too many hrtimers");
	hrt[nhrt++] = t;
	t->is_queued = true;
}
int hrtimer_cancel(struct hrtimer *t)
{
	int was = t->is_queued;
	if (was) hrt_del(t);
	return was;
}
int hrtimer_try_to_cancel(struct hrtimer *t) { return hrtimer_cancel(t); }
bool hrtimer_active(const struct hrtimer *t) { return t->is_queued; }
ktime_t hrtimer_cb_get_time(const struct hrtimer *t) { return hl_mono_ns(); }
u64 hrtimer_forward(struct hrtimer *t, ktime_t now, ktime_t interval)
{
	u64 n = 0;
	if (now >= t->node.expires) {
		n = (now - t->node.expires) / interval + 1;
		t->node.expires += n * interval;
		t->_softexpires = t->node.expires;
	}
	return n;
}
static void run_hrtimers_inner(u64 now)
{
	for (int guard = 0; guard < 10000; guard++) {
		struct hrtimer *due = NULL;
		for (int i = 0; i < nhrt; i++)
			if (hrt[i]->_softexpires <= (ktime_t)now && (!due || hrt[i]->_softexpires < due->_softexpires)) due = hrt[i];
		if (!due) return;
		hrt_del(due);
		if (due->function(due) == HRTIMER_RESTART && !due->is_queued) {
			hrt[nhrt++] = due;
			due->is_queued = true;
		}
	}
}

static void run_hrtimers(u64 now)
{
	preempt_count_add(SOFTIRQ_OFFSET);
	run_hrtimers_inner(now);
	preempt_count_sub(SOFTIRQ_OFFSET);
}

/* ---- tasklets, irq_work, softirq stubs ------------------------------------------------------- */
static struct tasklet_struct *tl_head, *tl_tail;
void tasklet_setup(struct tasklet_struct *t, void (*cb)(struct tasklet_struct *))
{
	t->next = NULL; t->state = 0; atomic_set(&t->count, 0); t->use_callback = true; t->callback = cb; t->data = 0;
}
void tasklet_init(struct tasklet_struct *t, void (*func)(unsigned long), unsigned long data)
{
	t->next = NULL; t->state = 0; atomic_set(&t->count, 0); t->use_callback = false; t->func = func; t->data = data;
}
void __tasklet_schedule(struct tasklet_struct *t)
{
	t->next = NULL;
	if (tl_tail) tl_tail->next = t; else tl_head = t;
	tl_tail = t;
}
void __tasklet_hi_schedule(struct tasklet_struct *t) { __tasklet_schedule(t); }
void tasklet_kill(struct tasklet_struct *t)
{
	/* run it now if it is still queued, so the caller may free the structure */
	if (test_bit(TASKLET_STATE_SCHED, &t->state)) {
		struct tasklet_struct **pp = &tl_head, *prev = NULL;
		while (*pp && *pp != t) { prev = *pp; pp = &(*pp)->next; }
		if (*pp) {
			*pp = t->next;
			if (tl_tail == t) tl_tail = prev;
		}
		clear_bit(TASKLET_STATE_SCHED, &t->state);
	}
}
static int run_tasklets(void)
{
	int ran = 0;
	preempt_count_add(SOFTIRQ_OFFSET); /* the Linux code asserts it runs in softirq context */
	struct tasklet_struct *head = tl_head;
	tl_head = tl_tail = NULL;
	while (head) {
		struct tasklet_struct *t = head;
		head = t->next;
		t->next = NULL;
		clear_bit(TASKLET_STATE_SCHED, &t->state);
		if (atomic_read(&t->count)) {
			if (!test_and_set_bit(TASKLET_STATE_SCHED, &t->state)) __tasklet_schedule(t);
			continue;
		}
		if (t->use_callback) t->callback(t); else t->func(t->data);
		ran = 1;
	}
	preempt_count_sub(SOFTIRQ_OFFSET);
	return ran;
}
void __local_bh_enable_ip(unsigned long ip, unsigned int cnt) { preempt_count_sub(cnt); }
void local_bh_enable_ksvc(void) {}
void raise_softirq(unsigned nr) {}

static struct llist_head irqw = { NULL };
static struct irq_work *irqw_list;
bool irq_work_queue(struct irq_work *work)
{
	if (atomic_read(&work->node.a_flags) & IRQ_WORK_PENDING) return false;
	atomic_or(IRQ_WORK_PENDING, &work->node.a_flags);
	work->node.llist.next = (struct llist_node *)irqw_list;
	irqw_list = work;
	return true;
}
bool irq_work_sync_dummy;
void irq_work_sync(struct irq_work *work) {}
static int run_irq_work(void)
{
	int ran = 0;
	while (irqw_list) {
		struct irq_work *w = irqw_list;
		irqw_list = (struct irq_work *)w->node.llist.next;
		atomic_andnot(IRQ_WORK_PENDING, &w->node.a_flags);
		w->func(w);
		ran = 1;
	}
	return ran;
}

int __cpuhp_setup_state(enum cpuhp_state state, const char *name, bool invoke, int (*startup)(unsigned int), int (*teardown)(unsigned int), bool multi) { return 0; }

/* ---- RCU (tiny, uniprocessor: no reader can be preempted) ------------------------------------ */
struct rcu_cb { struct rcu_head *head; rcu_callback_t func; void *kvfree; struct rcu_cb *next; };
static struct rcu_cb *rcu_head_cb, *rcu_tail_cb;
static void rcu_queue(struct rcu_head *h, rcu_callback_t f, void *kv)
{
	struct rcu_cb *c = hl_calloc(sizeof *c);
	c->head = h; c->func = f; c->kvfree = kv;
	if (rcu_tail_cb) rcu_tail_cb->next = c; else rcu_head_cb = c;
	rcu_tail_cb = c;
}
void call_rcu(struct rcu_head *head, rcu_callback_t func) { rcu_queue(head, func, NULL); }
void kvfree_call_rcu(struct kvfree_rcu_head *head, void *ptr) { rcu_queue(NULL, NULL, ptr); }
static int run_rcu(void)
{
	int ran = 0;
	while (rcu_head_cb) {
		struct rcu_cb *c = rcu_head_cb;
		rcu_head_cb = c->next;
		if (!rcu_head_cb) rcu_tail_cb = NULL;
		if (c->func) c->func(c->head); else kvfree(c->kvfree);
		hl_free(c);
		ran = 1;
	}
	return ran;
}
void synchronize_rcu(void) {}
void synchronize_net(void) {}
void rcu_barrier(void) { run_rcu(); }
void rcu_sched_clock_irq(int u) {}

/* ---- workqueues ----------------------------------------------------------------------------- */
struct workqueue_struct {
	char name[32];
	unsigned flags;
	int ordered;
	int running;
	struct list_head pending;
	struct list_head node;
	int draining;
};
#define WORK_FLAGS_MASK ((1UL << WORK_STRUCT_FLAG_BITS) - 1)
static LIST_HEAD(all_wqs);
static struct list_head running_works = LIST_HEAD_INIT(running_works);
struct run_item { struct list_head l; struct work_struct *w; struct workqueue_struct *wq; };
static DECLARE_WAIT_QUEUE_HEAD(work_done);

static struct workqueue_struct *new_wq(const char *name, unsigned flags, int ordered)
{
	struct workqueue_struct *wq = hl_calloc(sizeof *wq);
	strlcpy(wq->name, name, sizeof wq->name);
	wq->flags = flags;
	wq->ordered = ordered;
	INIT_LIST_HEAD(&wq->pending);
	list_add_tail(&wq->node, &all_wqs);
	return wq;
}
struct workqueue_struct *system_wq, *system_percpu_wq, *system_dfl_wq, *system_highpri_wq, *system_long_wq, *system_unbound_wq, *system_freezable_wq, *system_power_efficient_wq, *system_freezable_power_efficient_wq, *system_bh_wq, *system_bh_highpri_wq, *system_nrt_wq;

void ksvc_wq_init(void)
{
	system_wq = system_percpu_wq = new_wq("events", 0, 0);
	system_dfl_wq = system_unbound_wq = new_wq("events_dfl", 0, 0);
	system_highpri_wq = new_wq("events_highpri", 0, 0);
	system_long_wq = new_wq("events_long", 0, 0);
	system_freezable_wq = new_wq("events_freezable", 0, 0);
	system_power_efficient_wq = system_freezable_power_efficient_wq = new_wq("events_power_efficient", 0, 0);
	system_bh_wq = system_bh_highpri_wq = new_wq("events_bh", 0, 0);
}

struct workqueue_struct *alloc_workqueue_noprof(const char *fmt, unsigned int flags, int max_active, ...)
{
	char name[32];
	va_list ap;
	va_start(ap, max_active);
	vsnprintf(name, sizeof name, fmt, ap);
	va_end(ap);
	return new_wq(name, flags, (flags & __WQ_ORDERED) || max_active == 1);
}
void destroy_workqueue(struct workqueue_struct *wq)
{
	__flush_workqueue(wq);
	list_del(&wq->node);
	hl_free(wq);
}

static void wake_loop_dummy(void) {}

bool queue_work_on(int cpu, struct workqueue_struct *wq, struct work_struct *work)
{
	if (test_and_set_bit(WORK_STRUCT_PENDING_BIT, work_data_bits(work))) return false;
	if (!wq) wq = system_wq;
	/* remember the queue in the work's data word (the real kernel keeps a pointer there too) */
	work->data.counter = (work->data.counter & WORK_FLAGS_MASK) | (unsigned long)wq;
	list_add_tail(&work->entry, &wq->pending);
	return true;
}
bool queue_work_node(int node, struct workqueue_struct *wq, struct work_struct *work) { return queue_work_on(0, wq, work); }

static struct workqueue_struct *work_wq(struct work_struct *w) { return (struct workqueue_struct *)(w->data.counter & ~WORK_FLAGS_MASK); }

static int work_is_running(struct work_struct *w)
{
	struct run_item *r;
	list_for_each_entry(r, &running_works, l)
		if (r->w == w) return 1;
	return 0;
}

static void work_runner(void *arg)
{
	struct run_item *r = arg;
	struct work_struct *w = r->w;
	work_func_t f = w->func;
	clear_bit(WORK_STRUCT_PENDING_BIT, work_data_bits(w));
	f(w);
	list_del(&r->l);
	r->wq->running--;
	hl_free(r);
	__wake_up(&work_done, TASK_NORMAL, 0, NULL);
}

/* Start work items: ordered queues one at a time, others without limit (each in its own coroutine). */
static int start_works(void)
{
	int started = 0;
	struct workqueue_struct *wq;
	list_for_each_entry(wq, &all_wqs, node) {
		while (!list_empty(&wq->pending) && (!wq->ordered || wq->running == 0)) {
			struct work_struct *w = list_first_entry(&wq->pending, struct work_struct, entry);
			list_del_init(&w->entry);
			struct run_item *r = hl_calloc(sizeof *r);
			r->w = w; r->wq = wq;
			list_add_tail(&r->l, &running_works);
			wq->running++;
			if (!hl_co_spawn(work_runner, r, ksvc_new_task_co(r))) hl_abort("out of coroutines");
			started = 1;
		}
	}
	return started;
}

bool cancel_work(struct work_struct *work)
{
	if (!test_bit(WORK_STRUCT_PENDING_BIT, work_data_bits(work))) return false;
	if (!list_empty(&work->entry)) {
		list_del_init(&work->entry);
		clear_bit(WORK_STRUCT_PENDING_BIT, work_data_bits(work));
		return true;
	}
	return false;
}
bool flush_work(struct work_struct *work)
{
	int waited = 0;
	while (test_bit(WORK_STRUCT_PENDING_BIT, work_data_bits(work)) || work_is_running(work)) {
		if (!hl_co_self()) return waited;
		wait_event(work_done, !test_bit(WORK_STRUCT_PENDING_BIT, work_data_bits(work)) && !work_is_running(work));
		waited = 1;
	}
	return waited;
}
bool cancel_work_sync(struct work_struct *work)
{
	bool r = cancel_work(work);
	flush_work(work);
	return r;
}
void __flush_workqueue(struct workqueue_struct *wq)
{
	if (!hl_co_self()) return;
	wait_event(work_done, list_empty(&wq->pending) && wq->running == 0);
}
void flush_scheduled_work_ksvc(void) {}

void delayed_work_timer_fn(struct timer_list *t)
{
	struct delayed_work *dw = container_of(t, struct delayed_work, timer);
	queue_work_on(dw->cpu, dw->wq, &dw->work);
}
bool queue_delayed_work_on(int cpu, struct workqueue_struct *wq, struct delayed_work *dwork, unsigned long delay)
{
	struct work_struct *work = &dwork->work;
	if (test_bit(WORK_STRUCT_PENDING_BIT, work_data_bits(work))) return false;
	dwork->wq = wq ? wq : system_wq;
	dwork->cpu = cpu;
	if (!delay) return queue_work_on(cpu, dwork->wq, work);
	/* "pending" while the timer runs, as in the real kernel */
	set_bit(WORK_STRUCT_PENDING_BIT, work_data_bits(work));
	dwork->timer.expires = jiffies + delay;
	mod_timer(&dwork->timer, jiffies + delay);
	return true;
}
bool mod_delayed_work_on(int cpu, struct workqueue_struct *wq, struct delayed_work *dwork, unsigned long delay)
{
	bool was = test_bit(WORK_STRUCT_PENDING_BIT, work_data_bits(&dwork->work));
	if (was) {
		timer_delete(&dwork->timer);
		if (!list_empty(&dwork->work.entry)) list_del_init(&dwork->work.entry);
		clear_bit(WORK_STRUCT_PENDING_BIT, work_data_bits(&dwork->work));
	}
	queue_delayed_work_on(cpu, wq, dwork, delay);
	return was;
}
bool cancel_delayed_work(struct delayed_work *dwork)
{
	bool was = test_bit(WORK_STRUCT_PENDING_BIT, work_data_bits(&dwork->work));
	if (!was) return false;
	if (timer_delete(&dwork->timer) || !list_empty(&dwork->work.entry)) {
		list_del_init(&dwork->work.entry);
		clear_bit(WORK_STRUCT_PENDING_BIT, work_data_bits(&dwork->work));
		return true;
	}
	return false;
}
bool cancel_delayed_work_sync(struct delayed_work *dwork)
{
	bool r = cancel_delayed_work(dwork);
	flush_work(&dwork->work);
	return r;
}
bool flush_delayed_work(struct delayed_work *dwork)
{
	if (timer_delete(&dwork->timer)) {
		clear_bit(WORK_STRUCT_PENDING_BIT, work_data_bits(&dwork->work));
		queue_work_on(dwork->cpu, dwork->wq, &dwork->work);
	}
	return flush_work(&dwork->work);
}
bool schedule_work_ksvc(struct work_struct *w) { return queue_work_on(0, system_wq, w); }
void ksvc_wq_unused(void) { wake_loop_dummy(); }

/* ---- mutexes -------------------------------------------------------------------------------- */
void mutex_init_generic(struct mutex *lock)
{
	atomic_long_set(&lock->owner, 0);
	raw_spin_lock_init(&lock->wait_lock);
}
struct mwait { struct list_head l; struct task_struct *t; struct mutex *m; };
static LIST_HEAD(mutex_waiters);
void mutex_lock(struct mutex *lock)
{
	struct task_struct *me = current;
	while (atomic_long_read(&lock->owner)) {
		if (atomic_long_read(&lock->owner) == (long)me) hl_abort("mutex_lock: recursive locking");
		if (!hl_co_self()) hl_abort("mutex_lock: contended mutex taken from softirq context");
		cur_ktask()->waiting_on = lock;
		struct mwait w = { .t = me, .m = lock };
		list_add_tail(&w.l, &mutex_waiters);
		set_current_state(TASK_UNINTERRUPTIBLE);
		if (atomic_long_read(&lock->owner)) schedule();
		__set_current_state(TASK_RUNNING);
		list_del_init(&w.l);
	}
	cur_ktask()->waiting_on = NULL;
	atomic_long_set(&lock->owner, (long)me);
}
int mutex_trylock(struct mutex *lock)
{
	if (atomic_long_read(&lock->owner)) return 0;
	atomic_long_set(&lock->owner, (long)current);
	return 1;
}
int mutex_lock_interruptible(struct mutex *lock) { mutex_lock(lock); return 0; }
int mutex_lock_killable(struct mutex *lock) { mutex_lock(lock); return 0; }
void mutex_unlock(struct mutex *lock)
{
	atomic_long_set(&lock->owner, 0);
	struct mwait *w;
	list_for_each_entry(w, &mutex_waiters, l)
		if (w->m == lock) { wake_task(w->t); break; }
}

/* ---- completions (PCI drivers wait for firmware and interrupts with them) ------------------------ */
#include <linux/completion.h>
#include <linux/swait.h>
void __init_swait_queue_head(struct swait_queue_head *q, const char *name, struct lock_class_key *key)
{
	raw_spin_lock_init(&q->lock);
	INIT_LIST_HEAD(&q->task_list);
}
struct cwait { struct list_head l; struct completion *c; struct task_struct *t; };
static LIST_HEAD(completion_waiters);
static void completion_wake(struct completion *x)
{
	struct cwait *w;
	list_for_each_entry(w, &completion_waiters, l)
		if (w->c == x) wake_task(w->t);
}
void complete(struct completion *x) { if (x->done != UINT_MAX) x->done++; completion_wake(x); }
void complete_all(struct completion *x) { x->done = UINT_MAX; completion_wake(x); }
bool completion_done(struct completion *x) { return x->done != 0; }
bool try_wait_for_completion(struct completion *x)
{
	if (!x->done) return false;
	if (x->done != UINT_MAX) x->done--;
	return true;
}
static unsigned long completion_wait(struct completion *x, long timeout)
{
	unsigned long expire = jiffies + timeout;
	while (!x->done) {
		if (!hl_co_self()) hl_abort("wait_for_completion from softirq context");
		if (timeout != MAX_SCHEDULE_TIMEOUT && time_after_eq(jiffies, expire)) return 0;
		struct cwait w = { .c = x, .t = current };
		list_add_tail(&w.l, &completion_waiters);
		set_current_state(TASK_UNINTERRUPTIBLE);
		if (!x->done) {
			if (timeout == MAX_SCHEDULE_TIMEOUT) schedule();
			else schedule_timeout(expire - jiffies);
		}
		__set_current_state(TASK_RUNNING);
		list_del_init(&w.l);
	}
	if (x->done != UINT_MAX) x->done--;
	if (timeout == MAX_SCHEDULE_TIMEOUT) return 1;
	long left = expire - jiffies;
	return left > 0 ? left : 1;
}
void wait_for_completion(struct completion *x) { completion_wait(x, MAX_SCHEDULE_TIMEOUT); }
void wait_for_completion_io(struct completion *x) { completion_wait(x, MAX_SCHEDULE_TIMEOUT); }
int wait_for_completion_interruptible(struct completion *x) { completion_wait(x, MAX_SCHEDULE_TIMEOUT); return 0; }
int wait_for_completion_killable(struct completion *x) { completion_wait(x, MAX_SCHEDULE_TIMEOUT); return 0; }
unsigned long wait_for_completion_timeout(struct completion *x, unsigned long timeout) { return completion_wait(x, timeout); }
unsigned long wait_for_completion_io_timeout(struct completion *x, unsigned long timeout) { return completion_wait(x, timeout); }
long wait_for_completion_interruptible_timeout(struct completion *x, unsigned long timeout) { return completion_wait(x, timeout); }
long wait_for_completion_killable_timeout(struct completion *x, unsigned long timeout) { return completion_wait(x, timeout); }
bool is_vmalloc_addr(const void *x) { return false; }

/* rw semaphores / completions are cheap on a cooperative UP system */
void __init_rwsem(struct rw_semaphore *sem, const char *name, struct lock_class_key *key) { atomic_long_set(&sem->count, 0); }

/* ---- sleeping ------------------------------------------------------------------------------- */
struct sleep_timer { struct timer_list t; struct task_struct *task; };
static void sleep_fn(struct timer_list *t)
{
	struct sleep_timer *s = container_of(t, struct sleep_timer, t);
	wake_task(s->task);
}
signed long schedule_timeout(signed long timeout)
{
	if (timeout == MAX_SCHEDULE_TIMEOUT) { schedule(); return timeout; }
	if (timeout < 0) { __set_current_state(TASK_RUNNING); return 0; }
	unsigned long expire = jiffies + timeout;
	struct sleep_timer s;
	s.task = current;
	timer_init_key(&s.t, sleep_fn, 0, "sleep", NULL);
	mod_timer(&s.t, expire);
	schedule();
	timer_delete(&s.t);
	__set_current_state(TASK_RUNNING);
	signed long left = expire - jiffies;
	return left > 0 ? left : 0;
}
signed long schedule_timeout_interruptible(signed long t) { __set_current_state(TASK_INTERRUPTIBLE); return schedule_timeout(t); }
signed long schedule_timeout_uninterruptible(signed long t) { __set_current_state(TASK_UNINTERRUPTIBLE); return schedule_timeout(t); }
void msleep(unsigned int msecs) { __set_current_state(TASK_UNINTERRUPTIBLE); schedule_timeout(__msecs_to_jiffies(msecs) + 1); }
unsigned long msleep_interruptible(unsigned int msecs) { msleep(msecs); return 0; }
void usleep_range_state(unsigned long min, unsigned long max, unsigned int state) { __set_current_state(state); schedule_timeout(__usecs_to_jiffies(min) + 1); }
void __udelay(unsigned long usecs) {}
void __const_udelay(unsigned long x) {}
void __ndelay(unsigned long x) {}
void __delay(unsigned long x) {}

/* ---- the softirq/tick entry point called by the main loop ----------------------------------- */
static struct ktask *co_tasks_unused;
void *ksvc_new_task_co(void *r)
{
	struct task_struct *t = ksvc_new_task();
	return t;
}

void ksvc_softirqs(uint64_t now)
{
	tick_time();
	for (int i = 0; i < 16; i++) {
		int did = 0;
		run_timers();
		run_hrtimers(now);
		did |= run_tasklets();
		did |= run_irq_work();
		did |= start_works();
		did |= run_rcu();
		if (!did) break;
	}
}

uint64_t ksvc_next_deadline_ns(void)
{
	uint64_t best = 0;
	struct timer_list *t;
	if (tl_head || irqw_list || rcu_head_cb) return 1;
	struct workqueue_struct *wq;
	list_for_each_entry(wq, &all_wqs, node)
		if (!list_empty(&wq->pending) && (!wq->ordered || wq->running == 0)) return 1;
	hlist_for_each_entry(t, &timers, entry) {
		uint64_t ns = boot_ns + (uint64_t)(t->expires - INITIAL_JIFFIES) * (1000000000ull / HZ);
		if (!best || ns < best) best = ns;
	}
	for (int i = 0; i < nhrt; i++) {
		uint64_t ns = hrt[i]->_softexpires;
		if (!best || ns < best) best = ns;
	}
	return best;
}

/* kill -USR1: who sleeps where (addresses: map with `nm -n wifihost`). */
void ksvc_dump_state(void)
{
	char b[200];
	int n = 0;
	for (struct ktask *k = all_tasks; k; k = k->all_next) {
		if (!k->ip[0]) continue;
		n++;
		int l = snprintf(b, sizeof b, "task %p blocked at %p <- %p <- %p%s", k, k->ip[0], k->ip[1], k->ip[2], k->waiting_on ? " (on a mutex" : "");
		if (k->waiting_on) l += snprintf(b + l, sizeof b - l, ", owner task %p)", (void *)atomic_long_read(&k->waiting_on->owner));
		pr_err("%s\n", b);
	}
	pr_err("%d blocked task(s)\n", n);
}
