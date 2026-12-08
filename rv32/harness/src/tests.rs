mod fuse;
mod fuzz;
mod squash;
use alloc::vec::Vec;
pub type T = (&'static str, fn());
pub fn all() -> Vec<T> {
    let mut v: Vec<T> = Vec::new();
    v.push(("baseline_empty", || {}));
    v.push(("usize_is_32", || assert_eq!(core::mem::size_of::<usize>(), 4)));
    fuse::add(&mut v);
    fuzz::add(&mut v);
    squash::add(&mut v);
    v
}
