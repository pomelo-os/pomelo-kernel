// SPDX-License-Identifier: GPL-2.0
/* Symbols whose real definitions live in configuration-dependent code (power management) that is
 * not part of this build.  No headers on purpose: the signatures must not matter. */
void cfg80211_report_wowlan_wakeup(void) {}
int drv_suspend(void *local, void *wowlan) { return 1; }
void ieee80211_mgd_quiesce(void *sdata) {}
