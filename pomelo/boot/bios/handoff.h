/* C mirror of src/arch/handoff.rs (the kernel validates version and size; tools/check-handoff.sh
 * compares these offsets with what rustc computes). */
#ifndef HANDOFF_H
#define HANDOFF_H
typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64 __attribute__((aligned(8)));

#define HO_MAGIC 0x313046454c4d4f50ULL
#define HO_VERSION 1
#define MEM_TYPE_POMELO_BOOT 0x8000504dU
#define CMDLINE_MAX 512
#define FB_NONE 0
#define FB_RGBX 1
#define FB_BGRX 2
#define FB_MASK 3
#define CMDLINE_FILE 1

struct fbinfo {
    u64 base, size;
    u32 width, height, stride_px, format;
    u32 red_mask, green_mask, blue_mask, reserved_mask;
};

struct bootdisk {
    u32 valid, partition_number;
    u64 start_lba, size_lba;
    u32 signature_type, _pad;
    u8 signature[16];
};

struct handoff {
    u64 magic;
    u32 version, size;
    u64 kernel_phys_base, kernel_size;
    u64 mmap, mmap_size, mmap_desc_size;
    u32 mmap_desc_version, _pad0;
    u64 chunk_base, chunk_size;
    u32 cmdline_source, cmdline_len;
    u8 cmdline[CMDLINE_MAX];
    u64 acpi_rsdp;
    u32 acpi_revision, exit_attempts;
    u64 smbios_table;
    u32 smbios_len;
    u8 smbios_major, smbios_minor;
    u16 _pad2;
    struct fbinfo fb;
    struct bootdisk boot_disk;
    int secure_boot, setup_mode;
    u64 system_table, esrt;
    u32 fw_revision, uefi_revision;
    u8 fw_vendor[64];
};

_Static_assert(sizeof(struct handoff) == 824, "handoff size");
_Static_assert(__builtin_offsetof(struct handoff, cmdline) == 88, "cmdline");
_Static_assert(__builtin_offsetof(struct handoff, acpi_rsdp) == 600, "acpi_rsdp");
_Static_assert(__builtin_offsetof(struct handoff, smbios_table) == 616, "smbios");
_Static_assert(__builtin_offsetof(struct handoff, fb) == 632, "fb");
_Static_assert(__builtin_offsetof(struct handoff, boot_disk) == 680, "boot_disk");
_Static_assert(__builtin_offsetof(struct handoff, secure_boot) == 728, "secure_boot");
_Static_assert(__builtin_offsetof(struct handoff, system_table) == 736, "system_table");
_Static_assert(__builtin_offsetof(struct handoff, fw_vendor) == 760, "fw_vendor");
#endif
