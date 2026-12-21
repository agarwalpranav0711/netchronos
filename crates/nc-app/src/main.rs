//! NetChronos CLI and local HTTP/WebSocket server binary (`netchronos`).

use nc_engine::capture::PcapReader;
use nc_parse::{IgnoredProto, ParseCounters, ParseError, TruncatedAt, parse_packet};
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [cmd, path] if cmd == "replay" => match run_replay(path) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        _ => {
            eprintln!("Usage: netchronos replay <file.pcap>");
            ExitCode::FAILURE
        }
    }
}

fn run_replay(path: &str) -> Result<(), String> {
    let mut reader = PcapReader::open(path).map_err(|e| format!("failed to open {path}: {e}"))?;
    let hdr = *reader.header();
    let link_type = hdr.link_type;
    let mut counters = ParseCounters::default();

    while let Some(pkt) = reader
        .next_packet()
        .map_err(|e| format!("failed reading packet in {path}: {e}"))?
    {
        let outcome = parse_packet(pkt.ts_us, pkt.wire_len, link_type, pkt.data);
        counters.record(&outcome);
    }

    println!("file: {path}");
    println!(
        "pcap: {:?} ({}) link_type={:?} (DLT={}) snaplen={}",
        hdr.endianness,
        if hdr.nanosecond { "ns" } else { "us" },
        hdr.link_type,
        hdr.network_raw,
        hdr.snaplen
    );
    println!("packets_read:  {}", counters.total_read);
    println!("parsed:        {}", counters.parsed_ok);
    println!("clock_clamped: {}", reader.clock_clamped());
    println!("ignored:      {}", counters.ignored_total());
    for (idx, count) in counters.ignored.iter().enumerate() {
        if *count > 0 {
            let name = IgnoredProto::NAMES.get(idx).copied().unwrap_or("unknown");
            println!("  ignored.{name}: {count}");
        }
    }
    println!("truncated:    {}", counters.truncated_total());
    for (idx, count) in counters.truncated.iter().enumerate() {
        if *count > 0 {
            let name = TruncatedAt::NAMES.get(idx).copied().unwrap_or("unknown");
            println!("  truncated.{name}: {count}");
        }
    }
    println!("malformed:    {}", counters.malformed_total());
    for (idx, count) in counters.malformed.iter().enumerate() {
        if *count > 0 {
            let name = ParseError::NAMES.get(idx).copied().unwrap_or("unknown");
            println!("  malformed.{name}: {count}");
        }
    }

    Ok(())
}
