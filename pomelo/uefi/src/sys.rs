// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! The few UEFI definitions the loader needs, written from the UEFI
//! specification (no external crates: the trusted code base stays in-tree).
//!
//! Only the prefix of each table that is used is declared; the layouts are
//! the specification's, and unused slots are plain `usize` placeholders.

use core::ffi::c_void;

pub type Handle = *mut c_void;
pub type Status = usize;

pub const SUCCESS: Status = 0;
const ERROR_BIT: Status = 1 << 63;
pub const INVALID_PARAMETER: Status = ERROR_BIT | 2;
pub const BUFFER_TOO_SMALL: Status = ERROR_BIT | 5;
pub const NOT_FOUND: Status = ERROR_BIT | 14;
pub const SECURITY_VIOLATION: Status = ERROR_BIT | 26;

pub fn is_error(s: Status) -> bool {
    s & ERROR_BIT != 0
}

#[repr(C)]
#[derive(Clone, Copy, PartialEq)]
pub struct Guid(pub u32, pub u16, pub u16, pub [u8; 8]);

pub const LOADED_IMAGE_PROTOCOL: Guid =
    Guid(0x5b1b31a1, 0x9562, 0x11d2, [0x8e, 0x3f, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b]);
pub const DEVICE_PATH_PROTOCOL: Guid =
    Guid(0x09576e91, 0x6d3f, 0x11d2, [0x8e, 0x39, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b]);
pub const SIMPLE_FILE_SYSTEM_PROTOCOL: Guid =
    Guid(0x964e5b22, 0x6459, 0x11d2, [0x8e, 0x39, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b]);
pub const FILE_INFO: Guid = Guid(0x09576e92, 0x6d3f, 0x11d2, [0x8e, 0x39, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b]);
pub const GRAPHICS_OUTPUT_PROTOCOL: Guid =
    Guid(0x9042a9de, 0x23dc, 0x4a38, [0x96, 0xfb, 0x7a, 0xde, 0xd0, 0x80, 0x51, 0x6a]);
pub const ACPI_20_TABLE: Guid = Guid(0x8868e871, 0xe4f1, 0x11d1, [0xbc, 0x22, 0x00, 0x80, 0xc7, 0x3c, 0x16, 0x81]);
pub const ACPI_10_TABLE: Guid = Guid(0xeb9d2d30, 0x2d88, 0x11d3, [0x9a, 0x16, 0x00, 0x90, 0x27, 0x3f, 0xc1, 0x4d]);
pub const SMBIOS_TABLE: Guid = Guid(0xeb9d2d31, 0x2d88, 0x11d3, [0x9a, 0x16, 0x00, 0x90, 0x27, 0x3f, 0xc1, 0x4d]);
pub const SMBIOS3_TABLE: Guid = Guid(0xf2fd1544, 0x9794, 0x4a2c, [0x99, 0x2e, 0xe5, 0xbb, 0xcf, 0x20, 0xe3, 0x94]);
pub const ESRT_TABLE: Guid = Guid(0xb122a263, 0x3661, 0x4f68, [0x99, 0x29, 0x78, 0xf8, 0xb0, 0xd6, 0x21, 0x80]);
/// shim's vendor GUID: the ShimLock protocol and the MokListRT / MokSBState variables.
pub const SHIM_LOCK: Guid = Guid(0x605dab50, 0xe046, 0x4300, [0xab, 0xb6, 0x3d, 0xd8, 0x10, 0xdd, 0x8b, 0x23]);
/// EFI_IMAGE_SECURITY_DATABASE_GUID: where db and dbx live.
pub const IMAGE_SECURITY_DATABASE: Guid = Guid(0xd719b2cb, 0x3d3a, 0x4596, [0xa3, 0xbc, 0xda, 0xd0, 0x0e, 0x67, 0x65, 0x6f]);
pub const GLOBAL_VARIABLE: Guid = Guid(0x8be4df61, 0x93ca, 0x11d2, [0xaa, 0x0d, 0x00, 0xe0, 0x98, 0x03, 0x2b, 0x8c]);

/// `EFI_ALLOCATE_TYPE`
pub const ALLOCATE_ANY_PAGES: u32 = 0;
pub const ALLOCATE_MAX_ADDRESS: u32 = 1;
/// `EFI_MEMORY_TYPE` values the loader uses.
pub const LOADER_DATA: u32 = 2;
/// `EFI_LOCATE_SEARCH_TYPE`: ByProtocol
pub const BY_PROTOCOL: u32 = 2;

#[repr(C)]
pub struct TableHeader {
    pub signature: u64,
    pub revision: u32,
    pub header_size: u32,
    pub crc32: u32,
    pub reserved: u32,
}

#[repr(C)]
pub struct ConfigurationTable {
    pub guid: Guid,
    pub table: *mut c_void,
}

#[repr(C)]
pub struct SystemTable {
    pub hdr: TableHeader,
    pub firmware_vendor: *const u16,
    pub firmware_revision: u32,
    pub console_in_handle: Handle,
    pub con_in: *mut SimpleTextInput,
    pub console_out_handle: Handle,
    pub con_out: *mut SimpleTextOutput,
    pub standard_error_handle: Handle,
    pub std_err: *mut c_void,
    pub runtime_services: *mut RuntimeServices,
    pub boot_services: *mut BootServices,
    pub number_of_table_entries: usize,
    pub configuration_table: *const ConfigurationTable,
}

#[repr(C)]
pub struct InputKey {
    pub scan_code: u16,
    pub unicode_char: u16,
}

#[repr(C)]
pub struct SimpleTextInput {
    pub reset: unsafe extern "efiapi" fn(*mut SimpleTextInput, bool) -> Status,
    pub read_key_stroke: unsafe extern "efiapi" fn(*mut SimpleTextInput, *mut InputKey) -> Status,
}

#[repr(C)]
pub struct SimpleTextOutput {
    pub reset: usize,
    pub output_string: unsafe extern "efiapi" fn(*mut SimpleTextOutput, *const u16) -> Status,
}

#[repr(C)]
pub struct RuntimeServices {
    pub hdr: TableHeader,
    /// GetTime .. ConvertPointer
    pub unused: [usize; 6],
    pub get_variable:
        unsafe extern "efiapi" fn(name: *const u16, guid: *const Guid, attrs: *mut u32, size: *mut usize, data: *mut u8) -> Status,
    pub get_next_variable_name: usize,
    pub set_variable:
        unsafe extern "efiapi" fn(name: *const u16, guid: *const Guid, attrs: u32, size: usize, data: *const u8) -> Status,
    pub get_next_high_monotonic_count: usize,
    pub reset_system: unsafe extern "efiapi" fn(kind: u32, status: Status, size: usize, data: *const u8) -> !,
}

#[allow(dead_code)]
pub const VAR_NV_BS_RT: u32 = 0x7;
/// NON_VOLATILE | BOOTSERVICE_ACCESS | RUNTIME_ACCESS | TIME_BASED_AUTHENTICATED_WRITE_ACCESS
pub const VAR_NV_BS_RT_AUTH: u32 = 0x27;
pub const RESET_COLD: u32 = 0;

#[repr(C)]
pub struct BootServices {
    pub hdr: TableHeader,
    pub raise_tpl: usize,
    pub restore_tpl: usize,
    pub allocate_pages: unsafe extern "efiapi" fn(kind: u32, mem_type: u32, pages: usize, addr: *mut u64) -> Status,
    pub free_pages: unsafe extern "efiapi" fn(addr: u64, pages: usize) -> Status,
    pub get_memory_map: unsafe extern "efiapi" fn(
        size: *mut usize,
        map: *mut u8,
        key: *mut usize,
        desc_size: *mut usize,
        desc_version: *mut u32,
    ) -> Status,
    pub allocate_pool: usize,
    pub free_pool: unsafe extern "efiapi" fn(*mut u8) -> Status,
    /// CreateEvent .. CheckEvent
    pub events: [usize; 6],
    /// Install/Reinstall/UninstallProtocolInterface
    pub interfaces: [usize; 3],
    pub handle_protocol: unsafe extern "efiapi" fn(Handle, *const Guid, *mut *mut c_void) -> Status,
    /// Reserved, RegisterProtocolNotify, LocateHandle, LocateDevicePath, InstallConfigurationTable
    pub unused1: [usize; 5],
    /// LoadImage, StartImage, Exit, UnloadImage
    pub image_services: [usize; 4],
    pub exit_boot_services: unsafe extern "efiapi" fn(Handle, usize) -> Status,
    pub get_next_monotonic_count: usize,
    /// Stall(microseconds)
    pub stall: unsafe extern "efiapi" fn(usize) -> Status,
    pub set_watchdog_timer: unsafe extern "efiapi" fn(timeout: usize, code: u64, size: usize, data: *const u16) -> Status,
    /// ConnectController, DisconnectController
    pub unused3: [usize; 2],
    /// OpenProtocol, CloseProtocol, OpenProtocolInformation, ProtocolsPerHandle
    pub unused4: [usize; 4],
    pub locate_handle_buffer: unsafe extern "efiapi" fn(
        search: u32,
        guid: *const Guid,
        key: *mut c_void,
        count: *mut usize,
        buffer: *mut *mut Handle,
    ) -> Status,
    pub locate_protocol: unsafe extern "efiapi" fn(*const Guid, *mut c_void, *mut *mut c_void) -> Status,
}

#[repr(C)]
pub struct LoadedImage {
    pub revision: u32,
    pub parent: Handle,
    pub system_table: *mut SystemTable,
    pub device_handle: Handle,
    pub file_path: *mut c_void,
    pub reserved: *mut c_void,
    pub load_options_size: u32,
    pub load_options: *const u8,
    pub image_base: *mut c_void,
    pub image_size: u64,
}

#[repr(C)]
pub struct SimpleFileSystem {
    pub revision: u64,
    pub open_volume: unsafe extern "efiapi" fn(*mut SimpleFileSystem, *mut *mut File) -> Status,
}

pub const FILE_MODE_READ: u64 = 1;
pub const FILE_MODE_RW: u64 = 3;
pub const FILE_MODE_CREATE_RW: u64 = 3 | (1 << 63);

#[repr(C)]
pub struct File {
    pub revision: u64,
    pub open: unsafe extern "efiapi" fn(*mut File, *mut *mut File, *const u16, mode: u64, attrs: u64) -> Status,
    pub close: unsafe extern "efiapi" fn(*mut File) -> Status,
    pub delete: unsafe extern "efiapi" fn(*mut File) -> Status,
    pub read: unsafe extern "efiapi" fn(*mut File, *mut usize, *mut u8) -> Status,
    pub write: unsafe extern "efiapi" fn(*mut File, *mut usize, *const u8) -> Status,
    pub get_position: usize,
    pub set_position: unsafe extern "efiapi" fn(*mut File, u64) -> Status,
    pub get_info: unsafe extern "efiapi" fn(*mut File, *const Guid, *mut usize, *mut u8) -> Status,
    pub set_info: usize,
    pub flush: unsafe extern "efiapi" fn(*mut File) -> Status,
}

#[repr(C)]
pub struct GopModeInfo {
    pub version: u32,
    pub width: u32,
    pub height: u32,
    pub pixel_format: u32,
    pub red_mask: u32,
    pub green_mask: u32,
    pub blue_mask: u32,
    pub reserved_mask: u32,
    pub pixels_per_scan_line: u32,
}

#[repr(C)]
pub struct GopMode {
    pub max_mode: u32,
    pub mode: u32,
    pub info: *const GopModeInfo,
    pub size_of_info: usize,
    pub frame_buffer_base: u64,
    pub frame_buffer_size: usize,
}

#[repr(C)]
pub struct GraphicsOutput {
    pub query_mode: usize,
    pub set_mode: usize,
    pub blt: usize,
    pub mode: *const GopMode,
}

pub const GOP_RGBX: u32 = 0;
pub const GOP_BGRX: u32 = 1;
#[allow(dead_code)]
pub const GOP_BITMASK: u32 = 2;
pub const GOP_BLT_ONLY: u32 = 3;
