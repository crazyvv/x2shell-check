//! Standalone entry point for the Windows-only local assessment package.
#![cfg_attr(test, allow(irrefutable_let_patterns))]

#[cfg(not(windows))]
compile_error!("The standalone NemesIIS local checker requires Windows.");

use clap::{Parser, Subcommand};

mod nemes_local;

#[derive(Parser)]
#[command(
    name = "x2shell-check",
    version,
    about = "Windows 本机安全自查 / Windows local security check"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// NemesIIS 本机自查与双语报告 / Local NemesIIS check and bilingual reports
    NemesLocal(nemes_local::Options),
}

fn main() {
    let Command::NemesLocal(options) = Cli::parse().command;
    std::process::exit(nemes_local::run(options));
}
