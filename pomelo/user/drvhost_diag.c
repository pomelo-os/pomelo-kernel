// SPDX-License-Identifier: GPL-2.0
/* drvhost-diag: what to send back when Wi-Fi does not work.  Prints the PCI functions that look like
 * Wi-Fi/Ethernet hardware and which Linux driver would serve them, the state of the Wi-Fi driver host
 * (/run/wifihost/status), the kernel's netproxy counters, firmware files present, interfaces and the
 * kernel command line options that matter.  Everything about real chips is UNTESTED ON REAL HARDWARE. */
#define _GNU_SOURCE
#include <dirent.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>
#include "drvhost/netproxy_abi.h"

struct id { unsigned vendor, device; const char *chip, *driver, *fw; };
/* The common laptop Wi-Fi chips by PCI id (not exhaustive: a missing id only means "not in this table"). */
static const struct id ids[] = {
	{ 0x8086, 0x2723, "Intel Wi-Fi 6 AX200", "iwlwifi (pcie, mvm)", "iwlwifi-cc-a0-*.ucode" },
	{ 0x8086, 0x2725, "Intel Wi-Fi 6E AX210", "iwlwifi (pcie, mvm/mld)", "iwlwifi-ty-a0-gf-a0-*.ucode" },
	{ 0x8086, 0x2726, "Intel Wi-Fi 6E AX211", "iwlwifi", "iwlwifi-so-a0-*.ucode" },
	{ 0x8086, 0x51f0, "Intel Wi-Fi 6E AX211", "iwlwifi", "iwlwifi-so-a0-gf-a0-*.ucode" },
	{ 0x8086, 0x51f1, "Intel Wi-Fi 6E AX211", "iwlwifi", "iwlwifi-so-a0-gf-a0-*.ucode" },
	{ 0x8086, 0x7e40, "Intel Wi-Fi 6E AX211 (Meteor Lake)", "iwlwifi", "iwlwifi-so-a0-gf-a0-*.ucode" },
	{ 0x8086, 0xa0f0, "Intel Wi-Fi 6 AX201", "iwlwifi", "iwlwifi-QuZ-a0-hr-b0-*.ucode / iwlwifi-so-a0-hr-b0-*.ucode" },
	{ 0x8086, 0x43f0, "Intel Wi-Fi 6 AX201", "iwlwifi", "iwlwifi-QuZ-a0-hr-b0-*.ucode" },
	{ 0x8086, 0x02f0, "Intel Wi-Fi 6 AX201 (Comet Lake)", "iwlwifi", "iwlwifi-QuZ-a0-hr-b0-*.ucode" },
	{ 0x8086, 0x34f0, "Intel Wireless-AC 9560 (CNVi)", "iwlwifi", "iwlwifi-9260-th-b0-jf-b0-*.ucode" },
	{ 0x8086, 0x9df0, "Intel Wireless-AC 9560", "iwlwifi", "iwlwifi-9000-pu-b0-jf-b0-*.ucode" },
	{ 0x8086, 0x272b, "Intel Wi-Fi 7 BE200", "iwlwifi (mld)", "iwlwifi-gl-c0-fm-c0-*.ucode" },
	{ 0x8086, 0x7740, "Intel Wi-Fi 7 BE200/BE201", "iwlwifi (mld)", "iwlwifi-bz-b0-*.ucode" },
	{ 0x10ec, 0xc822, "Realtek RTL8822CE", "rtw88 (8822ce)", "rtw88/rtw8822c_fw.bin" },
	{ 0x10ec, 0xc821, "Realtek RTL8821CE", "rtw88 (8821ce)", "rtw88/rtw8821c_fw.bin" },
	{ 0x10ec, 0xd723, "Realtek RTL8723DE", "rtw88 (8723de)", "rtw88/rtw8723d_fw.bin" },
	{ 0x10ec, 0x8852, "Realtek RTL8852AE (Wi-Fi 6)", "rtw89 (8852ae)", "rtw89/rtw8852a_fw.bin" },
	{ 0x10ec, 0xb852, "Realtek RTL8852BE (Wi-Fi 6)", "rtw89 (8852be)", "rtw89/rtw8852b_fw.bin" },
	{ 0x10ec, 0xc852, "Realtek RTL8852CE (Wi-Fi 6E)", "rtw89 (8852ce)", "rtw89/rtw8852c_fw.bin" },
	{ 0x10ec, 0xb85b, "Realtek RTL8852BE-VT", "rtw89", "rtw89/rtw8852b_fw.bin" },
	{ 0x10ec, 0x8922, "Realtek RTL8922AE (Wi-Fi 7)", "rtw89 (8922ae)", "rtw89/rtw8922a_fw.bin" },
	{ 0x168c, 0x0030, "Qualcomm Atheros AR93xx", "ath9k", "(none: firmware in ROM)" },
	{ 0x168c, 0x0032, "Qualcomm Atheros AR9485", "ath9k", "(none)" },
	{ 0x168c, 0x003c, "Qualcomm Atheros QCA986x/988x", "ath10k_pci", "ath10k/QCA988X/hw2.0/firmware-*.bin" },
	{ 0x168c, 0x003e, "Qualcomm Atheros QCA6174", "ath10k_pci", "ath10k/QCA6174/hw3.0/firmware-*.bin" },
	{ 0x168c, 0x0042, "Qualcomm Atheros QCA9377", "ath10k_pci", "ath10k/QCA9377/hw1.0/firmware-*.bin" },
	{ 0x17cb, 0x1103, "Qualcomm WCN6855 (Wi-Fi 6E)", "ath11k_pci", "ath11k/WCN6855/hw2.1/*.bin" },
	{ 0x17cb, 0x1101, "Qualcomm QCN9074", "ath11k_pci", "ath11k/QCN9074/hw1.0/*.bin" },
	{ 0x17cb, 0x1107, "Qualcomm WCN7850 (Wi-Fi 7)", "ath12k_pci", "ath12k/WCN7850/hw2.0/*.bin" },
	{ 0x14c3, 0x7961, "MediaTek MT7921 (Wi-Fi 6)", "mt7921e (mt76)", "mediatek/WIFI_RAM_CODE_MT7961_1.bin" },
	{ 0x14c3, 0x0608, "MediaTek MT7921K", "mt7921e (mt76)", "mediatek/WIFI_RAM_CODE_MT7961_1.bin" },
	{ 0x14c3, 0x0616, "MediaTek MT7922 (Wi-Fi 6E)", "mt7921e (mt76)", "mediatek/WIFI_RAM_CODE_MT7922_1.bin" },
	{ 0x14c3, 0x7902, "MediaTek MT7902", "mt7921e (mt76)", "mediatek/WIFI_RAM_CODE_MT7902_1.bin" },
	{ 0x14c3, 0x7925, "MediaTek MT7925 (Wi-Fi 7)", "mt7925e (mt76)", "mediatek/mt7925/WIFI_RAM_CODE_MT7925_1_1.bin" },
	{ 0x14e4, 0x43a0, "Broadcom BCM4360", "brcmfmac / wl (not planned)", "brcm/*.bin" },
};

static int rd(const char *path, char *buf, size_t n)
{
	int fd = open(path, O_RDONLY);
	if (fd < 0) return -1;
	ssize_t r = read(fd, buf, n - 1);
	close(fd);
	if (r < 0) return -1;
	buf[r] = 0;
	while (r > 0 && (buf[r - 1] == '\n' || buf[r - 1] == ' ')) buf[--r] = 0;
	return 0;
}
static void cat(const char *path, const char *indent)
{
	FILE *f = fopen(path, "r");
	char l[512];
	if (!f) { printf("%s(%s: not present)\n", indent, path); return; }
	while (fgets(l, sizeof l, f)) printf("%s%s", indent, l);
	fclose(f);
}

int main(void)
{
	char b[512];
	printf("== drvhost-diag (Wi-Fi support is UNTESTED ON REAL HARDWARE; only the simulated radio was verified)\n");
	if (!rd("/proc/cmdline", b, sizeof b)) printf("kernel command line: %s\n", b);
	if (!rd("/proc/version", b, sizeof b)) printf("kernel: %s\n", b);
	printf("\n== PCI functions (class, id, matching Linux driver)\n");
	DIR *d = opendir("/sys/bus/pci/devices");
	int seen = 0;
	for (struct dirent *e; d && (e = readdir(d));) {
		if (e->d_name[0] == '.') continue;
		char p[300], v[32], dv[32], cl[32];
		snprintf(p, sizeof p, "/sys/bus/pci/devices/%s/vendor", e->d_name);
		if (rd(p, v, sizeof v)) continue;
		snprintf(p, sizeof p, "/sys/bus/pci/devices/%s/device", e->d_name);
		rd(p, dv, sizeof dv);
		snprintf(p, sizeof p, "/sys/bus/pci/devices/%s/class", e->d_name);
		rd(p, cl, sizeof cl);
		unsigned vendor = strtoul(v, 0, 16), device = strtoul(dv, 0, 16), cls = strtoul(cl, 0, 16);
		/* 0x0280xx = other network controller (Wi-Fi), 0x0200xx = Ethernet */
		if ((cls >> 16) != 0x02 && (cls >> 8) != 0x0d11 && (cls >> 8) != 0x0d40) continue;
		seen++;
		const struct id *m = NULL;
		for (unsigned i = 0; i < sizeof ids / sizeof ids[0]; i++) if (ids[i].vendor == vendor && ids[i].device == device) m = &ids[i];
		printf("%s  class %06x  %04x:%04x  %s\n", e->d_name, cls, vendor, device, m ? m->chip : "(not in the Wi-Fi table)");
		if (m) printf("      driver family: %s; firmware wanted in /lib/firmware: %s\n", m->driver, m->fw);
	}
	if (d) closedir(d);
	if (!seen) printf("(no network-class PCI function found; are /sys/bus/pci and the kernel PCI scan available?)\n");
	printf("\n== driver host state\n");
	cat("/run/wifihost/status", "  ");
	int fd = open("/dev/netproxy", O_RDWR);
	if (fd >= 0) {
		struct np_ioc io = { { 0 } };
		if (ioctl(fd, NP_STATS, &io) == 0)
			printf("  kernel netproxy: %llu open genl request(s), %llu queued record(s) for this opener, %llu bytes, %llu interface(s) of this opener\n", (unsigned long long)io.a[0], (unsigned long long)io.a[1], (unsigned long long)io.a[2], (unsigned long long)io.a[3]);
		close(fd);
	} else printf("  /dev/netproxy cannot be opened (not root, or the kernel has no netproxy)\n");
	printf("\n== firmware present in /lib/firmware (top level and one level down)\n");
	d = opendir("/lib/firmware");
	int nfw = 0;
	for (struct dirent *e; d && (e = readdir(d));) {
		if (e->d_name[0] == '.') continue;
		printf("  %s%s\n", e->d_name, e->d_type == DT_DIR ? "/" : "");
		if (++nfw > 60) { printf("  ...\n"); break; }
	}
	if (d) closedir(d); else printf("  /lib/firmware does not exist (copy the files your chip needs there; see README-wifi.md)\n");
	printf("\n== network interfaces\n");
	cat("/proc/net/dev", "  ");
	printf("\n== log of the driver host (last lines)\n");
	cat("/run/wifihost/log", "  ");
	printf("\n== how to use this\n  iw dev            list interfaces\n  iw dev wlan0 scan scan\n  wpa_supplicant -i wlan0 -c /etc/wpa_supplicant.conf\n  send back: this output, `dmesg`, and /run/wifihost/log (start the host with drvhost.verbose=1 on the kernel command line for more)\n");
	return 0;
}
