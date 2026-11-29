// SPDX-License-Identifier: GPL-2.0
/* Wi-Fi driver host: cfg80211 + nl80211 + mac80211 + a driver (here mac80211_hwsim) from the
 * unmodified Linux sources, in one process, talking to the Pomelo kernel through /dev/netproxy. */
#define _GNU_SOURCE
#include "hl.h"
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <execinfo.h>
#include <sys/stat.h>
#include <sys/mman.h>

static int verbose;
int hl_last_timeout;
extern volatile unsigned long hl_loop_ticks;
static char **params;
static int nparams;

int hl_verbose(void) { return verbose; }
void *hl_malloc(size_t n) { return malloc(n); }
void *hl_calloc(size_t n) { return calloc(1, n); }
void *hl_realloc(void *p, size_t n) { return realloc(p, n); }
void hl_free(void *p) { free(p); }
void *hl_map_region(size_t n) { void *p = mmap(NULL, n, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0); return p == MAP_FAILED ? NULL : p; }
void hl_log(const char *s, size_t n)
{
	static int logfd = -2;
	static size_t logged;
	if (write(2, s, n)) {}
	if (logfd == -2) { mkdir("/run", 0755); mkdir("/run/wifihost", 0755); logfd = open("/run/wifihost/log", O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644); }
	if (logfd >= 0 && logged < (1u << 20)) { if (write(logfd, s, n)) {} logged += n; }
}
void hl_abort(const char *why)
{
	fprintf(stderr, "wifihost: FATAL: %s\n", why);
	abort();
}
uint64_t hl_mono_ns(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (uint64_t)t.tv_sec * 1000000000ull + t.tv_nsec; }
uint64_t hl_wall_ns(void) { struct timespec t; clock_gettime(CLOCK_REALTIME, &t); return (uint64_t)t.tv_sec * 1000000000ull + t.tv_nsec; }
void hl_random(void *buf, size_t n)
{
	int fd = open("/dev/urandom", O_RDONLY);
	size_t got = 0;
	while (fd >= 0 && got < n) { ssize_t r = read(fd, (char *)buf + got, n - got); if (r <= 0) break; got += r; }
	if (fd >= 0) close(fd);
	for (; got < n; got++) ((unsigned char *)buf)[got] = rand();
}

const char *hl_param(const char *name)
{
	size_t l = strlen(name);
	for (int i = 0; i < nparams; i++)
		if (!strncmp(params[i], name, l) && params[i][l] == '=') return params[i] + l + 1;
	return NULL;
}

long hl_read_file(const char *path, void **out)
{
	FILE *f = fopen(path, "rb");
	if (!f) return -errno;
	fseek(f, 0, SEEK_END);
	long n = ftell(f);
	fseek(f, 0, SEEK_SET);
	void *b = malloc(n ? n : 1);
	if (!b || (long)fread(b, 1, n, f) != n) { fclose(f); free(b); return -EIO; }
	fclose(f);
	*out = b;
	return n;
}

/* /run/wifihost/status: what `drvhost-diag` prints about this host (also the first thing to send back
 * when something does not work on real hardware). */
static uint64_t started_ns;
static void write_status(const char *stage)
{
	mkdir("/run", 0755);
	mkdir("/run/wifihost", 0755);
	FILE *f = fopen("/run/wifihost/status.tmp", "w");
	if (!f) return;
	fprintf(f, "wifihost: %s, up %llu s, %zu coroutine(s)\n", stage, (unsigned long long)((hl_mono_ns() - started_ns) / 1000000000ull), hl_co_count());
	fprintf(f, "verbose: %d, loop passes %lu, last poll timeout %d ms\n", verbose, hl_loop_ticks, hl_last_timeout);
	fprintf(f, "bus: none (simulated radio, no PCI function bound); MMIO accesses: n/a; IRQ mode: n/a\n");
	fprintf(f, "netproxy: %lu genl requests, %lu frames to the radio, %lu frames to the kernel, %lu dropped (ring full)\n", hl_np_stat(0), hl_np_stat(1), hl_np_stat(2), hl_np_stat(3));
	const char *e = ksvc_first_error();
	fprintf(f, "first error: %s\n", e && e[0] ? e : "(none)");
	char name[80]; int found, count; long size;
	for (int i = 0; ksvc_fw_log_get(i, name, &found, &size, &count); i++)
		fprintf(f, "firmware: %-40s %s%s (requested %d times)\n", name, found ? "found, " : "MISSING in /lib/firmware", found ? (snprintf(name, 20, "%ld bytes", size), name) : "", count);
	fclose(f);
	rename("/run/wifihost/status.tmp", "/run/wifihost/status");
}
volatile unsigned long hl_loop_ticks;
static unsigned long wd_last;
/* Watchdog: if the main loop made no progress for two alarm periods, say where it is stuck. */
static void on_alarm(int sig)
{
	if (hl_loop_ticks == wd_last) {
		void *bt[30];
		int fd = open("/run/wifihost/log", O_WRONLY | O_APPEND);
		if (fd < 0) fd = 2;
		if (write(fd, "wifihost: WATCHDOG: the main loop is stuck, backtrace:\n", 55)) {}
		backtrace_symbols_fd(bt, backtrace(bt, 30), fd);
	}
	wd_last = hl_loop_ticks;
	alarm(2);
}
static volatile int dump_req;
static void on_usr1(int sig)
{
	void *bt[30];
	dump_req = 1;
	if (write(2, "wifihost: SIGUSR1 backtrace\n", 28)) {}
	backtrace_symbols_fd(bt, backtrace(bt, 30), 2);
}
void hl_status_tick(void)
{
	if (dump_req) { dump_req = 0; ksvc_dump_state(); }
	static uint64_t last;
	uint64_t now = hl_mono_ns();
	if (now - last < 1000000000ull) return;
	last = now;
	write_status("running");
}

static void on_term(int sig) { (void)sig; hl_stop = 1; }

/* A crash of the host is the most useful diagnostic there is: print where, then die. */
static void on_crash(int sig, siginfo_t *si, void *ctx)
{
	void *bt[40];
	char msg[96];
	int n = snprintf(msg, sizeof msg, "wifihost: CRASH signal %d at address %p\n", sig, si->si_addr);
	if (write(2, msg, n)) {}
	n = backtrace(bt, 40);
	backtrace_symbols_fd(bt, n, 2);
	_exit(139);
}

int main(int argc, char **argv)
{
	int i = 1;
	for (; i < argc; i++) {
		if (!strcmp(argv[i], "-v")) verbose = 1;
		else if (strchr(argv[i], '=')) { params = argv + i; nparams = argc - i; break; }
		else { fprintf(stderr, "usage: wifihost [-v] [name=value ...]  (radios=N, ...)\n"); return 2; }
	}
	if (hl_param("verbose")) verbose = 1;
	{ /* kernel command line: drvhost.verbose=1 */
		FILE *c = fopen("/proc/cmdline", "r");
		char line[2048] = "";
		if (c) { if (fgets(line, sizeof line, c)) {} fclose(c); }
		if (strstr(line, "drvhost.verbose=1")) verbose = 1;
	}
	started_ns = hl_mono_ns();
	setvbuf(stderr, NULL, _IOLBF, 0);
	signal(SIGTERM, on_term);
	signal(SIGINT, on_term);
	signal(SIGUSR1, on_usr1);
	signal(SIGALRM, on_alarm);
	alarm(2);
	signal(SIGPIPE, SIG_IGN);
	struct sigaction sa = { .sa_sigaction = on_crash, .sa_flags = SA_SIGINFO };
	sigaction(SIGSEGV, &sa, NULL); sigaction(SIGBUS, &sa, NULL); sigaction(SIGILL, &sa, NULL); sigaction(SIGFPE, &sa, NULL); sigaction(SIGABRT, &sa, NULL);
	int r = hl_np_open();
	if (r < 0 && !hl_param("pcitest")) { fprintf(stderr, "wifihost: cannot open /dev/netproxy: %s\n", strerror(-r)); return 1; }
	fprintf(stderr, hl_param("pcitest") ? "wifihost: starting the PCI shim self-test (no Wi-Fi stack)\n" : hl_param("driver") ? "wifihost: starting (cfg80211 + mac80211 from Linux 7.3.5, driver: iwlwifi/iwlmvm on a PCIe function)\n" : "wifihost: starting (cfg80211 + mac80211 from Linux 7.3.5, driver: mac80211_hwsim)\n");
	r = ksvc_boot();
	if (r) { fprintf(stderr, "wifihost: boot failed: %d\n", r); return 1; }
	hl_loop_run();
	write_status("stopped");
	fprintf(stderr, "wifihost: stopping\n");
	if (hl_param("pcitest")) { hl_pci_close(); return ksvc_boot_result() ? 1 : 0; }
	return 0;
}
