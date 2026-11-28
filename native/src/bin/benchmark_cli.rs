use std::{env, path::PathBuf};
fn main() -> anyhow::Result<()> {
    let args: Vec<String> = env::args().collect();
    let n = args.get(1).and_then(|s|s.parse::<usize>().ok()).unwrap_or(300);
    let dir = args.get(2).map(PathBuf::from).unwrap_or_else(||PathBuf::from("./bench_output"));
    println!("{}",safemeet_bench::run_benchmark(n,&dir)?);
    Ok(())
}
