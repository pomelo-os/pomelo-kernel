// SPDX-License-Identifier: GPL-2.0
/*
 * Loader for prebuilt Linux-style kernel modules (ELF64 ET_REL, x86-64) inside the
 * driver host: lays the sections out in memory near the host binary (so 32-bit
 * relocations reach), resolves undefined symbols against the shim's export table,
 * applies RELA relocations, reads .modinfo / the PCI id table / module parameters,
 * and hands back init_module/cleanup_module.  Written from the ELF and x86-64 psABI
 * specifications and from the documented module layout; no Linux code is copied.
 */
#include <linux/shim.h>
#include "shim.h"
#include "module_load.h"
#include <elf.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#define MODULE_BASE 0x20000000ul /* within +-2 GiB of the non-PIE host image */
#define MAX_SECTIONS 256

static int err(const char *what, const char *detail)
{
	fprintf(stderr, "module: %s%s%s\n", what, detail ? ": " : "", detail ? detail : "");
	return -ENOEXEC;
}

static void *ksym_lookup(const char *name)
{
	for (unsigned i = 0; i < shim_nksyms; i++)
		if (!strcmp(shim_ksyms[i].name, name)) return shim_ksyms[i].addr;
	return NULL;
}

int module_load(const char *path, struct loaded_module *m)
{
	memset(m, 0, sizeof *m);
	int fd = open(path, O_RDONLY);
	if (fd < 0) return err("cannot open", path);
	struct stat st;
	fstat(fd, &st);
	u8 *img = mmap(NULL, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
	close(fd);
	if (img == MAP_FAILED) return err("cannot read", path);
	size_t fsz = st.st_size;
	Elf64_Ehdr *eh = (Elf64_Ehdr *)img;
	if (fsz < sizeof *eh || memcmp(eh->e_ident, ELFMAG, 4) || eh->e_ident[EI_CLASS] != ELFCLASS64 || eh->e_type != ET_REL || eh->e_machine != EM_X86_64)
		return err("not an x86-64 relocatable ELF object", path);
	if (eh->e_shoff == 0 || eh->e_shentsize != sizeof(Elf64_Shdr) || eh->e_shnum >= MAX_SECTIONS || eh->e_shoff + (u64)eh->e_shnum * sizeof(Elf64_Shdr) > fsz)
		return err("bad section table", NULL);
	Elf64_Shdr *sh = (Elf64_Shdr *)(img + eh->e_shoff);
	for (int i = 0; i < eh->e_shnum; i++)
		if (sh[i].sh_type != SHT_NOBITS && (sh[i].sh_offset > fsz || sh[i].sh_size > fsz - sh[i].sh_offset)) return err("section outside the file", NULL);
	if (eh->e_shstrndx >= eh->e_shnum) return err("bad string table", NULL);
	const char *shstr = (const char *)img + sh[eh->e_shstrndx].sh_offset;

	/* the symbol table */
	Elf64_Sym *syms = NULL; const char *strtab = NULL; unsigned nsyms = 0;
	for (int i = 0; i < eh->e_shnum; i++)
		if (sh[i].sh_type == SHT_SYMTAB) {
			syms = (Elf64_Sym *)(img + sh[i].sh_offset); nsyms = sh[i].sh_size / sizeof(Elf64_Sym);
			if (sh[i].sh_link >= eh->e_shnum) return err("bad symbol string table", NULL);
			strtab = (const char *)img + sh[sh[i].sh_link].sh_offset;
		}
	if (!syms) return err("no symbol table", NULL);

	/* layout: executable sections first, then data; COMMON symbols at the end */
	u64 off[MAX_SECTIONS]; u64 total = 0, text_end = 0;
	for (int pass = 0; pass < 2; pass++) {
		for (int i = 1; i < eh->e_shnum; i++) {
			if (!(sh[i].sh_flags & SHF_ALLOC) || !strcmp(shstr + sh[i].sh_name, ".eh_frame")) { if (pass == 0) off[i] = ~0ull; continue; }
			int exec = !!(sh[i].sh_flags & SHF_EXECINSTR);
			if (exec != (pass == 0)) continue;
			u64 al = sh[i].sh_addralign ? sh[i].sh_addralign : 1;
			total = (total + al - 1) & ~(al - 1);
			off[i] = total; total += sh[i].sh_size;
		}
		if (pass == 0) { total = (total + 4095) & ~4095ull; text_end = total; }
	}
	u64 common_off = (total + 63) & ~63ull;
	total = common_off;
	u64 *sym_common = calloc(nsyms, sizeof(u64));
	for (unsigned i = 0; i < nsyms; i++)
		if (syms[i].st_shndx == SHN_COMMON) {
			u64 al = syms[i].st_value ? syms[i].st_value : 8;
			total = (total + al - 1) & ~(al - 1);
			sym_common[i] = total; total += syms[i].st_size;
		}
	total = (total + 4095) & ~4095ull;
	if (total == 0 || total > (64u << 20)) return err("implausible module size", NULL);
	u8 *base = mmap((void *)MODULE_BASE, total, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
	if (base == MAP_FAILED || (u64)base != MODULE_BASE) return err("cannot reserve module memory near the host image", NULL);
	for (int i = 1; i < eh->e_shnum; i++) {
		if (!(sh[i].sh_flags & SHF_ALLOC) || off[i] == ~0ull) continue;
		if (sh[i].sh_type != SHT_NOBITS) memcpy(base + off[i], img + sh[i].sh_offset, sh[i].sh_size);
	}

	/* symbol addresses */
	u64 *addr = calloc(nsyms, sizeof(u64));
	int unresolved = 0, imported = 0;
	for (unsigned i = 1; i < nsyms; i++) {
		Elf64_Sym *s = &syms[i];
		const char *name = strtab + s->st_name;
		if (s->st_shndx == SHN_UNDEF) {
			void *a = ksym_lookup(name);
			if (!a && ELF64_ST_BIND(s->st_info) != STB_WEAK) { fprintf(stderr, "module: unresolved symbol %s\n", name); unresolved++; }
			addr[i] = (u64)a; imported++;
		} else if (s->st_shndx == SHN_ABS) addr[i] = s->st_value;
		else if (s->st_shndx == SHN_COMMON) addr[i] = (u64)base + sym_common[i];
		else if (s->st_shndx < eh->e_shnum && off[s->st_shndx] != ~0ull) addr[i] = (u64)base + off[s->st_shndx] + s->st_value;
	}
	if (unresolved) return err("module needs symbols the shim does not export", NULL);

	/* relocations */
	unsigned nreloc = 0;
	for (int i = 1; i < eh->e_shnum; i++) {
		if (sh[i].sh_type != SHT_RELA) continue;
		int tgt = sh[i].sh_info;
		if (tgt >= eh->e_shnum || off[tgt] == ~0ull || !(sh[tgt].sh_flags & SHF_ALLOC)) continue;
		Elf64_Rela *r = (Elf64_Rela *)(img + sh[i].sh_offset);
		for (unsigned k = 0; k < sh[i].sh_size / sizeof *r; k++) {
			unsigned si = ELF64_R_SYM(r[k].r_info), type = ELF64_R_TYPE(r[k].r_info);
			if (si >= nsyms || r[k].r_offset + 8 > sh[tgt].sh_size + 8) return err("bad relocation", NULL);
			u8 *where = base + off[tgt] + r[k].r_offset;
			u64 S = addr[si], P = (u64)where; s64 A = r[k].r_addend;
			switch (type) {
			case R_X86_64_NONE: break;
			case R_X86_64_64: *(u64 *)where = S + A; break;
			case R_X86_64_PC32: case R_X86_64_PLT32: {
				s64 v = (s64)(S + A - P);
				if (v != (s32)v) return err("relocation out of range (PC32)", strtab + syms[si].st_name);
				*(s32 *)where = (s32)v; break; }
			case R_X86_64_32: { u64 v = S + A; if (v != (u32)v) return err("relocation out of range (32)", NULL); *(u32 *)where = v; break; }
			case R_X86_64_32S: { s64 v = S + A; if (v != (s32)v) return err("relocation out of range (32S)", NULL); *(s32 *)where = v; break; }
			default: fprintf(stderr, "module: unsupported relocation type %u\n", type); return -ENOEXEC;
			}
			nreloc++;
		}
	}
	/* W^X: code becomes read+execute, data stays read+write */
	if (text_end && mprotect(base, text_end, PROT_READ | PROT_EXEC)) return err("mprotect failed", NULL);

	/* modinfo, ids, parameters, entry points */
	for (int i = 1; i < eh->e_shnum; i++) {
		const char *n = shstr + sh[i].sh_name;
		if (!strcmp(n, ".modinfo")) {
			const char *p = (const char *)img + sh[i].sh_offset, *e = p + sh[i].sh_size;
			while (p < e) {
				size_t l = strnlen(p, e - p);
				if (!strncmp(p, "license=", 8)) m->license = p + 8;
				else if (!strncmp(p, "description=", 12)) m->description = p + 12;
				else if (!strncmp(p, "parm=", 5)) m->nparm_doc++;
				p += l + 1;
			}
		} else if (!strcmp(n, "__param")) {
			m->params = (struct shim_param *)(base + off[i]); m->nparams = sh[i].sh_size / sizeof(struct shim_param);
		}
	}
	for (unsigned i = 1; i < nsyms; i++) {
		const char *name = strtab + syms[i].st_name;
		if (!strcmp(name, "init_module")) m->init = (int (*)(void))addr[i];
		else if (!strcmp(name, "cleanup_module")) m->exit = (void (*)(void))addr[i];
		else if (!strncmp(name, "__mod_pci__", 11) && m->nids == 0) {
			m->ids = (const struct pci_device_id *)addr[i];
			m->nids = syms[i].st_size / sizeof(struct pci_device_id);
			if (m->nids) m->nids--; /* the zero terminator */
		}
	}
	m->size = total; m->nreloc = nreloc; m->nimported = imported; m->base = base;
	if (!m->init) return err("module has no init_module", NULL);
	return 0;
}

int module_matches(const struct loaded_module *m, const struct pci_dev *p)
{
	for (unsigned i = 0; i < m->nids; i++) {
		const struct pci_device_id *id = &m->ids[i];
		if (id->vendor == p->vendor && id->device == p->device &&
		    (id->subvendor == (u32)PCI_ANY_ID || id->subvendor == p->subsystem_vendor) &&
		    (id->subdevice == (u32)PCI_ANY_ID || id->subdevice == p->subsystem_device)) return 1;
	}
	return 0;
}

/* name=value on the command line, applied to the module's (or the static driver's) parameters */
int module_set_param(const struct shim_param *params, unsigned n, const char *name, const char *value)
{
	for (unsigned i = 0; i < n; i++)
		if (!strcmp(params[i].name, name)) {
			if (params[i].type & SHIM_PT_array) {
				/* comma separated values, one per device */
				int *arr = params[i].addr; unsigned n = 0; const char *p = value;
				while (*p && n < 8) {
					char *e; long v = strtol(p, &e, 0);
					if (e == p) return -EINVAL;
					arr[n++] = (int)v; p = *e == ',' ? e + 1 : e;
					if (*e && *e != ',') return -EINVAL;
				}
				if (params[i].num) *params[i].num = n;
				return 0;
			}
			char *e; long v = strtol(value, &e, 0);
			if (*e) return -EINVAL;
			if ((params[i].type & 15) == SHIM_PT_bool) *(bool *)params[i].addr = v != 0;
			else *(int *)params[i].addr = (int)v;
			return 0;
		}
	return -ENOENT;
}
