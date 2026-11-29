// SPDX-License-Identifier: GPL-2.0
/* Start-up of the emulated kernel: services, then the modules in dependency order. */
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/module.h>
#include "hl.h"
#include "ksvc.h"

extern int cfg80211_mod_init(void);
extern int mac80211_mod_init(void);
extern int hwsim_mod_init(void);
extern void ksvc_net_init(void);
extern void ksvc_apply_params(void);
extern void radix_tree_init(void);
extern void ksvc_pages_init(void);

static int boot_result = -1;

extern int brdrv_run(void);
/* present only in the wifihost-iwl build (unmodified iwlwifi + iwlmvm); weak so the hwsim build links without them */
extern int iwlwifi_mod_init(void) __attribute__((weak));
extern int iwlmvm_mod_init(void) __attribute__((weak));
extern void ksvc_pci_stats(char *out, size_t n);
extern void hl_stop_loop(void);

/* wifihost pcitest=BB:DD.F: bring up only the PCI shim and run the self-test driver (no cfg80211) */
static void pcitest_main(void *arg)
{
	const char *bdf = arg;
	int r = ksvc_pci_boot(bdf, "pcitest");
	if (!r) r = brdrv_run();
	pr_info("pcihost: %s\n", r ? "pcitest FAILED" : "pcitest done");
	boot_result = r ? r : 0;
	hl_stop = 1;
}

/* wifihost driver=iwlwifi pci=BB:DD.F [oneshot=1]: the real Intel driver on the PCIe bridge */
static void iwl_main(void *arg)
{
	int r;
	const char *bdf = hl_param("pci");
	pr_info("wifihost: initialising cfg80211\n");
	if ((r = cfg80211_mod_init())) { pr_err("cfg80211 init failed: %d\n", r); boot_result = r; return; }
	pr_info("wifihost: initialising mac80211\n");
	if ((r = mac80211_mod_init())) { pr_err("mac80211 init failed: %d\n", r); boot_result = r; return; }
	if (bdf && (r = ksvc_pci_boot(bdf, "iwlwifi"))) { pr_err("cannot bind %s: %d\n", bdf, r); boot_result = r; return; }
	if (!iwlwifi_mod_init || !iwlmvm_mod_init) { pr_err("this wifihost was built without iwlwifi (use wifihost-iwl)\n"); boot_result = -ENOSYS; return; }
	pr_info("wifihost: initialising iwlwifi (core + PCIe transport)\n");
	if ((r = iwlwifi_mod_init())) { pr_err("iwlwifi init failed: %d\n", r); boot_result = r; return; }
	pr_info("wifihost: initialising iwlmvm (op mode)\n");
	if ((r = iwlmvm_mod_init())) { pr_err("iwlmvm init failed: %d\n", r); boot_result = r; return; }
	boot_result = 0;
	char st[300];
	ksvc_pci_stats(st, sizeof st);
	pr_info("wifihost: iwlwifi ready; %s\n", st);
	if (hl_param("oneshot")) hl_stop = 1;
}

static void boot_main(void *arg)
{
	int r;
	pr_info("wifihost: initialising cfg80211\n");
	r = cfg80211_mod_init();
	if (r) { pr_err("cfg80211 init failed: %d\n", r); boot_result = r; return; }
	pr_info("wifihost: initialising mac80211\n");
	r = mac80211_mod_init();
	if (r) { pr_err("mac80211 init failed: %d\n", r); boot_result = r; return; }
	pr_info("wifihost: initialising mac80211_hwsim\n");
	r = hwsim_mod_init();
	if (r) { pr_err("mac80211_hwsim init failed: %d\n", r); boot_result = r; return; }
	boot_result = 0;
	pr_info("wifihost: ready\n");
}

int ksvc_boot_result(void) { return boot_result; }

int ksvc_boot(void)
{
	ksvc_set_current(NULL);
	ksvc_wq_init();
	ksvc_pages_init();
	radix_tree_init();
	ksvc_net_init();
	ksvc_apply_params();
	const char *drv = hl_param("driver");
	if (drv && !strcmp(drv, "iwlwifi")) { hl_co_spawn(iwl_main, NULL, ksvc_new_task()); return 0; }
	if (hl_param("pcitest")) { hl_co_spawn(pcitest_main, (void *)hl_param("pcitest"), ksvc_new_task()); return 0; }
	hl_co_spawn(boot_main, NULL, ksvc_new_task());
	return 0;
}
