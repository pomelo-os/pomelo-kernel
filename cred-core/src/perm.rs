// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! File permission-bit evaluation and the protected-directory rules.

pub const S_IFMT: u32 = 0o170000;
pub const S_IFDIR: u32 = 0o040000;
pub const S_IFREG: u32 = 0o100000;
pub const S_IFIFO: u32 = 0o010000;
pub const S_ISUID: u32 = 0o4000;
pub const S_ISGID: u32 = 0o2000;
pub const S_ISVTX: u32 = 0o1000;

/// The permission class that applies to `uid`/`gid` for a file owned by `fuid`/`fgid` with `mode`:
/// 3 bits (4 read, 2 write, 1 execute).  `in_group`: the caller is a member of `fgid` through its supplementary groups.
#[inline]
pub fn class_bits(mode: u32, uid: u32, gid: u32, in_group: impl FnOnce() -> bool, fuid: u32, fgid: u32) -> u32 {
    if uid == fuid {
        (mode >> 6) & 7
    } else if gid == fgid || in_group() {
        (mode >> 3) & 7
    } else {
        mode & 7
    }
}

/// Which bits may the capabilities DAC_OVERRIDE / DAC_READ_SEARCH grant on top of `class_bits`?
/// Returns the extra bits (to OR into the class).  Execute is only granted if some execute bit is set (or for directories).
pub fn dac_extra(mode: u32, dac_override: bool, dac_read_search: bool) -> u32 {
    let is_dir = mode & S_IFMT == S_IFDIR;
    let mut x = 0;
    if dac_override {
        x |= 6;
        if is_dir || mode & 0o111 != 0 {
            x |= 1;
        }
    }
    if dac_read_search {
        x |= 4;
        if is_dir {
            x |= 1;
        }
    }
    x
}

/// Sticky directory rule: in a directory with the sticky bit only the owner of the file, the owner of the directory or a
/// process with CAP_FOWNER may remove or rename an entry.  `true` = allowed.
#[inline]
pub fn sticky_allows_remove(dir_mode: u32, dir_uid: u32, file_uid: u32, caller_fsuid: u32, fowner: bool) -> bool {
    dir_mode & S_ISVTX == 0 || fowner || caller_fsuid == file_uid || caller_fsuid == dir_uid
}

/// A sticky directory that anybody can write to (the /tmp shape).
#[inline]
pub fn sticky_world_writable(dir_mode: u32) -> bool {
    dir_mode & (S_ISVTX | 0o002) == (S_ISVTX | 0o002)
}

/// protected_symlinks: following a symlink that lives in a sticky world-writable directory is only allowed when the link
/// belongs to the follower or to the directory's owner.  `true` = allowed.
#[inline]
pub fn symlink_follow_allowed(dir_mode: u32, dir_uid: u32, link_uid: u32, follower_fsuid: u32) -> bool {
    !sticky_world_writable(dir_mode) || link_uid == follower_fsuid || link_uid == dir_uid
}

/// protected_hardlinks: a process without CAP_FOWNER may only hard-link a regular file it owns, or one it can both read
/// and write, that is neither setuid nor setgid-and-group-executable.  `can_rw`: caller has read and write permission.
pub fn hardlink_allowed(mode: u32, file_uid: u32, caller_fsuid: u32, can_rw: bool, fowner: bool) -> bool {
    if fowner || file_uid == caller_fsuid {
        return true;
    }
    if mode & S_IFMT != S_IFREG || mode & S_ISUID != 0 || (mode & (S_ISGID | 0o010)) == (S_ISGID | 0o010) {
        return false;
    }
    can_rw
}

/// protected_fifos / protected_regular: `open(O_CREAT)` of an EXISTING fifo / regular file in a sticky world-writable
/// directory is refused unless the file belongs to the opener or the directory's owner.  `true` = allowed.
pub fn creat_existing_allowed(dir_mode: u32, dir_uid: u32, file_mode: u32, file_uid: u32, opener_fsuid: u32) -> bool {
    let ty = file_mode & S_IFMT;
    if ty != S_IFREG && ty != S_IFIFO {
        return true;
    }
    !sticky_world_writable(dir_mode) || file_uid == opener_fsuid || file_uid == dir_uid
}

/// The mode after a write by a process without CAP_FSETID (or chown): setuid is cleared, setgid only if group-executable.
#[inline]
pub fn mode_after_write(mode: u32) -> u32 {
    let mut m = mode & !S_ISUID;
    if m & 0o010 != 0 {
        m &= !S_ISGID;
    }
    m
}

/// chmod by a process without CAP_FSETID that is not in the file's group: the setgid bit is silently dropped.
#[inline]
pub fn chmod_mode(new_mode: u32, caller_in_group: bool, fsetid: bool) -> u32 {
    if !caller_in_group && !fsetid { new_mode & !S_ISGID } else { new_mode }
}
