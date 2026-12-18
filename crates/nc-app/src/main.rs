//! NetChronos CLI and local HTTP/WebSocket server binary (`netchronos`).

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.len() <= 1 {
        eprintln!("Usage: netchronos <replay <file.pcap> | serve>");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
