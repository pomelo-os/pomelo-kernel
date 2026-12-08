use cred_core::acct::*;
use cred_core::caps::*;
use cred_core::perm::*;

#[test]
fn capset_rules() {
    let r = Caps::ROOT;
    assert!(capset_ok(&r, 0, 0, 0).is_ok());
    // cannot gain
    let low = Caps { permitted: Cap::Kill.bit(), effective: Cap::Kill.bit(), inheritable: 0, bounding: CAP_ALL };
    assert!(capset_ok(&low, 0, Cap::Kill.bit() | Cap::Chown.bit(), 0).is_err());
    // effective within permitted
    assert!(capset_ok(&low, Cap::Chown.bit(), Cap::Kill.bit(), 0).is_err());
    assert!(capset_ok(&low, Cap::Kill.bit(), Cap::Kill.bit(), 0).is_ok());
    // inheritable needs SETPCAP for bits outside permitted
    assert!(capset_ok(&low, 0, 0, Cap::Chown.bit()).is_err());
    assert!(capset_ok(&low, 0, 0, Cap::Kill.bit()).is_ok());
    // bounding limits inheritable even with SETPCAP
    let mut b = Caps::ROOT;
    b.bounding &= !Cap::Chown.bit();
    assert!(capset_ok(&b, 0, CAP_ALL, Cap::Chown.bit()).is_err());
}

#[test]
fn setuid_transitions() {
    let c = Caps::ROOT;
    // all ids -> 1000: everything lost
    let d = after_setuid(&c, (0, 0, 0), (1000, 1000, 1000), false);
    assert_eq!((d.permitted, d.effective), (0, 0));
    // keepcaps: permitted kept, effective cleared (euid left 0)
    let k = after_setuid(&c, (0, 0, 0), (1000, 1000, 1000), true);
    assert_eq!(k.permitted, CAP_ALL);
    assert_eq!(k.effective, 0);
    // only euid dropped: permitted kept (a later seteuid(0) restores)
    let e = after_setuid(&c, (0, 0, 0), (0, 1000, 0), false);
    assert_eq!((e.permitted, e.effective), (CAP_ALL, 0));
    let back = after_setuid(&e, (0, 1000, 0), (0, 0, 0), false);
    assert_eq!(back.effective, CAP_ALL);
    // ordinary user changes nothing
    let u = Caps::NONE;
    assert_eq!(after_setuid(&u, (1000, 1000, 1000), (1000, 1001, 1000), false), u);
}

#[test]
fn exec_transition() {
    let c = Caps::ROOT;
    assert_eq!(after_exec(&c, 0, 0, false).effective, CAP_ALL);
    // non-root: nothing
    let n = after_exec(&c, 1000, 1000, false);
    assert_eq!((n.permitted, n.effective), (0, 0));
    // setuid-root program run by uid 1000 gets the bounding set...
    let s = after_exec(&Caps::NONE, 1000, 0, false);
    assert_eq!(s.permitted, CAP_ALL);
    // ... but not with no_new_privs
    let s = after_exec(&Caps::NONE, 1000, 0, true);
    assert_eq!(s.permitted, 0);
    // a dropped bounding bit stays dropped
    let mut b = Caps::ROOT;
    b.bounding &= !Cap::SysAdmin.bit();
    assert_eq!(after_exec(&b, 0, 0, false).permitted & Cap::SysAdmin.bit(), 0);
}

#[test]
fn bset() {
    let r = bset_drop(&Caps::ROOT, Cap::SysAdmin as u32).unwrap();
    assert_eq!(r.bounding & Cap::SysAdmin.bit(), 0);
    assert!(bset_drop(&Caps::NONE, 3).is_err());
    assert!(bset_drop(&Caps::ROOT, 99).is_err());
}

#[test]
fn class() {
    // rw-r----- owner 10 group 20
    let m = S_IFREG | 0o640;
    assert_eq!(class_bits(m, 10, 5, || false, 10, 20), 6);
    assert_eq!(class_bits(m, 11, 20, || false, 10, 20), 4);
    assert_eq!(class_bits(m, 11, 5, || true, 10, 20), 4);
    assert_eq!(class_bits(m, 11, 5, || false, 10, 20), 0);
    // owner class wins even if it is more restrictive than other
    assert_eq!(class_bits(S_IFREG | 0o077, 10, 5, || false, 10, 20), 0);
    assert_eq!(dac_extra(m, true, false), 6);
    assert_eq!(dac_extra(S_IFREG | 0o711, true, false), 7);
    assert_eq!(dac_extra(S_IFDIR | 0o000, true, false), 7);
    assert_eq!(dac_extra(m, false, true), 4);
}

#[test]
fn sticky_and_protected() {
    let tmp = S_IFDIR | 0o1777;
    assert!(!sticky_allows_remove(tmp, 0, 1000, 1001, false));
    assert!(sticky_allows_remove(tmp, 0, 1000, 1000, false));
    assert!(sticky_allows_remove(tmp, 0, 1000, 0, false)); // dir owner
    assert!(sticky_allows_remove(tmp, 0, 1000, 1001, true));
    assert!(sticky_allows_remove(S_IFDIR | 0o777, 0, 1000, 1001, false));
    // symlinks
    assert!(!symlink_follow_allowed(tmp, 0, 1001, 1000));
    assert!(symlink_follow_allowed(tmp, 0, 1000, 1000));
    assert!(symlink_follow_allowed(tmp, 0, 0, 1000));
    assert!(symlink_follow_allowed(S_IFDIR | 0o755, 0, 1001, 1000));
    // hardlinks
    assert!(hardlink_allowed(S_IFREG | 0o644, 1000, 1000, false, false));
    assert!(!hardlink_allowed(S_IFREG | 0o644, 0, 1000, false, false));
    assert!(hardlink_allowed(S_IFREG | 0o666, 0, 1000, true, false));
    assert!(!hardlink_allowed(S_IFREG | 0o4755, 0, 1000, true, false));
    assert!(!hardlink_allowed(S_IFREG | 0o2755, 0, 1000, true, false));
    assert!(!hardlink_allowed(S_IFIFO | 0o666, 0, 1000, true, false));
    assert!(hardlink_allowed(S_IFREG | 0o4755, 0, 1000, false, true));
    // fifos/regular
    assert!(!creat_existing_allowed(tmp, 0, S_IFREG | 0o666, 1001, 1000));
    assert!(creat_existing_allowed(tmp, 0, S_IFREG | 0o666, 1000, 1000));
    assert!(creat_existing_allowed(tmp, 0, S_IFDIR | 0o666, 1001, 1000));
    // setuid clearing
    assert_eq!(mode_after_write(S_IFREG | 0o6755), S_IFREG | 0o0755);
    assert_eq!(mode_after_write(S_IFREG | 0o2644), S_IFREG | 0o2644); // setgid without group-exec: kept
    assert_eq!(chmod_mode(0o2755, false, false), 0o755);
    assert_eq!(chmod_mode(0o2755, true, false), 0o2755);
}

#[test]
fn accounting() {
    let t = Table::new();
    for i in 0..5 {
        assert!(t.charge(1000, Kind::Pipe, 5), "{i}");
    }
    assert!(!t.charge(1000, Kind::Pipe, 5));
    assert_eq!(t.count(1000, Kind::Pipe), 5);
    // other uid and kind unaffected
    assert!(t.charge(1001, Kind::Pipe, 5));
    assert!(t.charge(1000, Kind::Sock, 5));
    t.uncharge(1000, Kind::Pipe, 2);
    assert_eq!(t.count(1000, Kind::Pipe), 3);
    // saturating
    t.uncharge(1000, Kind::Pipe, 100);
    assert_eq!(t.count(1000, Kind::Pipe), 0);
    // unlimited
    for _ in 0..100 {
        assert!(t.charge(0, Kind::Proc, u32::MAX));
    }
    assert_eq!(t.count(0, Kind::Proc), 100);
    // table overflow shares one row: still limited
    let t = Table::new();
    for u in 0..200u32 {
        let _ = t.charge(5000 + u, Kind::Sock, 10);
    }
    assert!(!t.charge(99999, Kind::Sock, 10) || t.count(99999, Kind::Sock) <= 10);
    let _ = t.charge(u32::MAX, Kind::Sock, 10);
}
