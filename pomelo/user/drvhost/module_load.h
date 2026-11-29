/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
#ifndef MODULE_LOAD_H
#define MODULE_LOAD_H
#include <linux/shim.h>
struct ksym { const char *name; void *addr; };
extern const struct ksym shim_ksyms[];
extern const unsigned shim_nksyms;
struct loaded_module {
	int (*init)(void); void (*exit)(void);
	const char *license, *description;
	unsigned nparm_doc, nparams, nids, nreloc, nimported;
	struct shim_param *params;
	const struct pci_device_id *ids;
	unsigned long size; void *base;
};
int module_load(const char *path, struct loaded_module *m);
int module_matches(const struct loaded_module *m, const struct pci_dev *p);
int module_set_param(const struct shim_param *params, unsigned n, const char *name, const char *value);
#endif
