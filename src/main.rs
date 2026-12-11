#![allow(dead_code)]

use std::process;

mod cli;
mod commands;
mod core;
mod presets;

fn main() {
    // MOBHOOK=0 only skips the hooks themselves (handled by the dispatchers,
    // `mobhook hook-run` and the generated scripts); the CLI always runs so
    // that `init`, `doctor` and friends never silently do nothing.
    if let Err(e) = cli::run() {
        eprintln!("Error: {e:#}");
        process::exit(1);
    }
}
