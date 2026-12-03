use clap::Parser;

#[derive(Parser)]
#[command(name = "pqc-anything", version)]
struct Cli {}

fn main() {
    Cli::parse();
}
