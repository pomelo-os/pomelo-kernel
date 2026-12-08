// SPDX-License-Identifier: GPL-2.0-only
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let rd = |p: &str| std::fs::read(p).map_err(|e| format!("{p}: {e}"));
    match esp_mkimage::run(&args, &rd) {
        Ok(o) => {
            for w in &o.warnings {
                eprintln!("warning: {w}");
            }
            for (p, d) in &o.files {
                if let Err(e) = std::fs::write(p, d) {
                    eprintln!("{p}: {e}");
                    return ExitCode::from(1);
                }
            }
            print!("{}", o.text);
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::from(2)
        }
    }
}
