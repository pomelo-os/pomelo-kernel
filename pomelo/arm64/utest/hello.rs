fn main() {
    println!("hello from EL0 (std, static musl)");
    let v: Vec<u64> = (0..10).collect();
    println!("sum = {}", v.iter().sum::<u64>());
}
