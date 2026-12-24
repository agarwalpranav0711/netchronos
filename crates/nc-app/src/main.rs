//! NetChronos CLI and local HTTP server binary (`netchronos`).

mod ncb1;
mod server;

use crate::server::{AppState, build_router};
use nc_engine::capture::PcapReader;
use nc_engine::pipeline::{PipelineConfig, spawn_replay_pipeline};
use nc_parse::{IgnoredProto, ParseCounters, ParseError, TruncatedAt, parse_packet};
use serde::Deserialize;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use tokio::net::TcpListener;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("replay") if args.len() == 2 => match run_replay(&args[1]) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        Some("serve") => match parse_serve_args(&args[1..]).and_then(run_serve) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        Some("bench-check") if args.len() == 3 => match run_bench_check(&args[1], &args[2]) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        _ => {
            eprintln!("Usage:");
            eprintln!("  netchronos replay <file.pcap>");
            eprintln!(
                "  netchronos serve --pcap <file.pcap> [--port 7420] [--ui-dir web/dist] [--store <path.nchr>]"
            );
            eprintln!("  netchronos bench-check <file.pcap> <truth.json>");
            ExitCode::FAILURE
        }
    }
}

struct ServeArgs {
    pcap: PathBuf,
    port: Option<u16>,
    ui_dir: Option<PathBuf>,
    store: Option<PathBuf>,
}

fn parse_serve_args(rest: &[String]) -> Result<ServeArgs, String> {
    let mut pcap: Option<PathBuf> = None;
    let mut port: Option<u16> = None;
    let mut ui_dir: Option<PathBuf> = Some(PathBuf::from("web/dist"));
    let mut store: Option<PathBuf> = None;

    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--pcap" => {
                i += 1;
                let val = rest.get(i).ok_or("--pcap requires a value")?;
                pcap = Some(PathBuf::from(val));
            }
            "--port" => {
                i += 1;
                let val = rest.get(i).ok_or("--port requires a value")?;
                port = Some(
                    val.parse::<u16>()
                        .map_err(|_| format!("invalid port '{val}'"))?,
                );
            }
            "--ui-dir" => {
                i += 1;
                let val = rest.get(i).ok_or("--ui-dir requires a value")?;
                ui_dir = if val == "none" {
                    None
                } else {
                    Some(PathBuf::from(val))
                };
            }
            "--store" => {
                i += 1;
                let val = rest.get(i).ok_or("--store requires a value")?;
                store = Some(PathBuf::from(val));
            }
            other => return Err(format!("unknown flag '{other}'")),
        }
        i += 1;
    }

    let pcap = pcap.ok_or("missing required --pcap <file.pcap>")?;
    Ok(ServeArgs {
        pcap,
        port,
        ui_dir,
        store,
    })
}

fn run_serve(args: ServeArgs) -> Result<(), String> {
    let temp_store = args.store.is_none();
    let store_path = args.store.unwrap_or_else(|| {
        std::env::temp_dir().join(format!("netchronos_serve_{}.nchr", std::process::id()))
    });

    let mut pipeline = spawn_replay_pipeline(PipelineConfig::for_replay(
        args.pcap.clone(),
        store_path.clone(),
    ))?;

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .map_err(|e| format!("failed creating tokio runtime: {e}"))?;

    let res = rt.block_on(async {
        let listener = bind_local_port(args.port).await?;
        let bound_port = listener
            .local_addr()
            .map_err(|e| format!("failed reading local addr: {e}"))?
            .port();
        let ui_dir = args.ui_dir.filter(|d| d.exists());
        println!(
            "NetChronos serving {} on http://127.0.0.1:{bound_port}",
            args.pcap.display()
        );
        if let Some(dir) = &ui_dir {
            println!("UI directory: {}", dir.display());
        } else {
            println!("UI directory: none (API-only mode)");
        }

        let state = AppState {
            snapshot: Arc::clone(&pipeline.snapshot),
            bound_port,
        };
        let app = build_router(state, ui_dir);

        axum::serve(listener, app)
            .with_graceful_shutdown(shutdown_signal())
            .await
            .map_err(|e| format!("server failed: {e}"))?;
        Ok::<(), String>(())
    });

    let _ = pipeline.wait();
    if temp_store {
        let _ = std::fs::remove_file(&store_path);
    }
    res
}

async fn bind_local_port(explicit: Option<u16>) -> Result<TcpListener, String> {
    if let Some(port) = explicit {
        let addr: SocketAddr = ([127, 0, 0, 1], port).into();
        return TcpListener::bind(addr)
            .await
            .map_err(|e| format!("failed binding 127.0.0.1:{port}: {e}"));
    }
    for port in 7420..=7440 {
        let addr: SocketAddr = ([127, 0, 0, 1], port).into();
        if let Ok(listener) = TcpListener::bind(addr).await {
            return Ok(listener);
        }
    }
    Err("no available port in 127.0.0.1:7420..=7440".to_string())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut sig) = signal(SignalKind::terminate()) {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

#[derive(Deserialize)]
struct TruthFile {
    total_packets: u64,
    total_bytes: u64,
    buckets: Vec<TruthBucket>,
}

#[derive(Deserialize)]
struct TruthBucket {
    ts_us: u64,
    packets: u32,
    bytes: u64,
    syn: u32,
    rst: u32,
    peak_1ms_pps: u32,
}

fn run_bench_check(pcap_path: &str, truth_path: &str) -> Result<(), String> {
    let truth_raw = std::fs::read_to_string(truth_path)
        .map_err(|e| format!("failed reading {truth_path}: {e}"))?;
    let truth: TruthFile =
        serde_json::from_str(&truth_raw).map_err(|e| format!("invalid truth JSON: {e}"))?;

    let store_path = std::env::temp_dir().join(format!(
        "netchronos_bench_check_{}.nchr",
        std::process::id()
    ));
    let mut handle = spawn_replay_pipeline(PipelineConfig::for_replay(
        PathBuf::from(pcap_path),
        store_path.clone(),
    ))?;
    let snap = handle.wait()?;
    let _ = std::fs::remove_file(&store_path);

    if let Some(err) = &snap.error {
        return Err(format!("pipeline failed: {err}"));
    }
    if snap.counters.parsed_ok != truth.total_packets {
        return Err(format!(
            "parsed_ok mismatch: {} != expected {}",
            snap.counters.parsed_ok, truth.total_packets
        ));
    }
    let total_bytes: u64 = snap.buckets.iter().map(|b| b.bytes).sum();
    if total_bytes != truth.total_bytes {
        return Err(format!(
            "total_bytes mismatch: {total_bytes} != expected {}",
            truth.total_bytes
        ));
    }
    if snap.buckets.len() != truth.buckets.len() {
        return Err(format!(
            "bucket count mismatch: {} != expected {}",
            snap.buckets.len(),
            truth.buckets.len()
        ));
    }

    for (idx, (got, exp)) in snap.buckets.iter().zip(truth.buckets.iter()).enumerate() {
        if got.ts_us != exp.ts_us
            || got.packets != exp.packets
            || got.bytes != exp.bytes
            || got.syn != exp.syn
            || got.rst != exp.rst
            || got.peak_1ms_pps != exp.peak_1ms_pps
        {
            return Err(format!(
                "bucket {idx} mismatch: got=({},{},{},{},{},{}) exp=({},{},{},{},{},{})",
                got.ts_us,
                got.packets,
                got.bytes,
                got.syn,
                got.rst,
                got.peak_1ms_pps,
                exp.ts_us,
                exp.packets,
                exp.bytes,
                exp.syn,
                exp.rst,
                exp.peak_1ms_pps
            ));
        }
    }

    println!(
        "bench-check PASS: {} buckets, {} packets, {} bytes, {} blocks ({} bytes on disk), retries={}",
        snap.buckets.len(),
        snap.counters.parsed_ok,
        total_bytes,
        snap.blocks.len(),
        snap.bytes_on_disk,
        snap.ring_full_retries,
    );
    Ok(())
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
