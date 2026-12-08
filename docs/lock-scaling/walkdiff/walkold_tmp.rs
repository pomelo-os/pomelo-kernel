// Differential harness for the new path walker (docs/lock-scaling/SCALING.md, "Implemented", step 1): the OLD fs::resolve (copied from the tree before the change),
// run next to the new one by the /proc/walkdiff node.  NOT part of the kernel build: copy to pomelo/arm64/src/fs/, add `pub mod walkold_tmp;` to fs/mod.rs and the
// node of walkdiff_hook.txt, build, run `ktest p-walkdiff` as init (utest/ktest_heap.rs).
use super::*;
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;
use alloc::sync::Arc;
/// The root directory of the calling process (`chroot`), a normalised global path.
fn jail_path() -> String {
    crate::sched::try_cur().map(|t| String::from(&*t.proc.fs().lock().root)).unwrap_or_else(|| String::from("/"))
}

type Stack = Vec<(String, Arc<Inode>)>;

/// Walk `full` starting from (`stack`, its last inode).  `depth`: the number of entries of `stack` that are the root
/// (`..` never goes above it); an absolute `full` starts at the root again.
fn walk(root_stack: &Stack, root_inode: &Arc<Inode>, start: Stack, full: &str, follow: bool, perm: bool) -> Result<(Stack, Arc<Inode>, bool), Errno> {
    let trailing_slash = full.ends_with('/');
    let depth = root_stack.len();
    let mut work: VecDeque<String> = full.split('/').filter(|s| !s.is_empty()).map(String::from).collect();
    let mut stack = if full.starts_with('/') { root_stack.clone() } else { start };
    let mut cur = stack.last().map(|(_, i)| i.clone()).unwrap_or_else(|| root_inode.clone());
    let mut links = 0;
    while let Some(name) = work.pop_front() {
        if name == "." {
            continue;
        }
        if name == ".." {
            if stack.len() > depth {
                stack.pop();
            }
            cur = stack.last().map(|(_, i)| i.clone()).unwrap_or_else(|| root_inode.clone());
            continue;
        }
        if name.len() > 255 {
            return Err(ENAMETOOLONG);
        }
        if !cur.is_dir() {
            return Err(ENOTDIR);
        }
        if perm && !crate::cred::search_ok(&cur) {
            return Err(EACCES); // no search (x) permission on a directory of the path
        }
        let child = cur.child(&name)?.ok_or(ENOENT)?;
        let child = cross(child);
        let last = work.iter().all(|s| s == "." || s.is_empty());
        if let Kind::Symlink(t) = &child.kind {
            if !last || follow || trailing_slash {
                if perm {
                    crate::cred::symlink_follow_ok(&cur, &child)?; // protected_symlinks
                }
                links += 1;
                if links > MAX_SYMLINKS {
                    return Err(ELOOP);
                }
                if t.starts_with('/') {
                    stack = root_stack.clone();
                    cur = root_inode.clone();
                }
                for c in t.split('/').filter(|s| !s.is_empty()).rev() {
                    work.push_front(String::from(c));
                }
                continue;
            }
        }
        stack.push((name, child.clone()));
        cur = child;
    }
    Ok((stack, cur, trailing_slash))
}

/// Resolve `path` (relative to the directory path `base`, a global path).  `follow`: follow a symlink in the last
/// component.  A process that called `chroot` cannot name anything above its root: absolute paths and absolute
/// symlinks start there and `..` stops there.  The returned path is global (jail prefix included).
pub fn resolve_old(base: &str, path: &str, follow: bool) -> Result<Resolved, Errno> {
    if path.is_empty() {
        return Err(ENOENT);
    }
    if path.len() > 4096 {
        return Err(ENAMETOOLONG);
    }
    let global_root = cross(root());
    let jail = jail_path();
    let (jstack, jinode) = if jail == "/" {
        (Vec::new(), global_root.clone())
    } else {
        let (st, cur, _) = walk(&Vec::new(), &global_root, Vec::new(), &jail, true, false)?;
        (st, cur)
    };
    // Relative names start at `base`, which is a global path: find it under the root first.
    let (start, full) = if path.starts_with('/') {
        (Vec::new(), String::from(path))
    } else {
        let rel = if jail == "/" {
            Some(base)
        } else if base == jail {
            Some("/")
        } else {
            base.strip_prefix(jail.as_str()).filter(|r| r.starts_with('/'))
        };
        match rel {
            Some(r) => {
                let (st, _, _) = walk(&jstack, &jinode, Vec::new(), r, true, false)?;
                (st, String::from(path))
            }
            None => (jstack.clone(), String::from(path)), // cwd outside the jail: start at the jail root
        }
    };
    let (stack, cur, trailing_slash) = walk(&jstack, &jinode, start, &full, follow, true)?;
    let mut p = String::new();
    for (n, _) in &stack {
        p.push('/');
        p.push_str(n);
    }
    if p.is_empty() {
        p.push('/');
    }
    if trailing_slash && !cur.is_dir() {
        return Err(ENOTDIR);
    }
    Ok(Resolved { inode: cur, path: p })
}


pub static HIST: [core::sync::atomic::AtomicU64; 64] = [const { core::sync::atomic::AtomicU64::new(0) }; 64];
pub fn compare(base: &str, path: &str, follow: bool) -> Option<String> {
    let a = resolve_old(base, path, follow);
    HIST[match &a { Ok(_) => 0, Err(e) => (e.0 as usize).min(63) }].fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    let b = super::resolve(base, path, follow);
    let c = super::resolve_inode(base, path, follow);
    let same = match (&a, &b) {
        (Ok(x), Ok(y)) => (Arc::ptr_eq(&x.inode, &y.inode) || x.path.starts_with("/proc")) && x.path == y.path,
        (Err(x), Err(y)) => x == y,
        _ => false,
    };
    let same_c = match (&a, &c) {
        (Ok(x), Ok(y)) => Arc::ptr_eq(&x.inode, y) || x.path.starts_with("/proc"),
        (Err(x), Err(y)) => x == y,
        _ => false,
    };
    if same && same_c { None } else {
        Some(alloc::format!("DIFF base={base:?} path={path:?} follow={follow}: old={:?} new={:?} inode_only={:?}", a.as_ref().map(|r| (r.inode.ino, r.path.clone())).map_err(|e| e.0), b.as_ref().map(|r| (r.inode.ino, r.path.clone())).map_err(|e| e.0), c.as_ref().map(|r| r.ino).map_err(|e| e.0)))
    }
}
