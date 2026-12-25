//! NetChronos CLI and local HTTP server binary (`netchronos`).

mod ncb1;
mod ncp1;
mod pcap_export;
mod server;

use crate::server::{AppState, build_router};
use nc_engine::anonymize::AnonymizeMode;
use nc_engine::capture::PcapReader;
use nc_engine::flow::FlowTable;
use nc_engine::live_capture::validate_live_interface;
use nc_engine::pipeline::{PipelineConfig, spawn_replay_pipeline};
use nc_engine::store::{BlockBuilder, SegmentReader, SegmentWriter, WriteOptions};
use nc_parse::{
    IgnoredProto, PacketMeta, ParseCounters, ParseError, ParseOutcome, TcpOpts, TruncatedAt,
    parse_packet, parse_packet_full,
};
use serde::Deserialize;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Instant;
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
        Some("record") => match parse_record_args(&args[1..]).and_then(run_record) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        Some("bench-ingest") if args.len() >= 2 => {
            match parse_bench_ingest_args(&args[1..]).and_then(run_bench_ingest) {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("error: {err}");
                    ExitCode::FAILURE
                }
            }
        }
        Some("bench-check") if args.len() == 3 => match run_bench_check(&args[1], &args[2]) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        Some("bench-ablation") if args.len() >= 2 => match run_bench_ablation(&args[1..]) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        Some("bench-queries") if args.len() == 2 => match run_bench_queries(&args[1]) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        Some("bench-flows-500k") => match run_bench_flows_500k() {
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
                "  netchronos serve --pcap <file.pcap> [--port 7420] [--ui-dir web/dist] [--store <path.nchr>] [--anonymize off|prefix|unlink] [--max-disk-bytes N] [--max-age S]"
            );
            eprintln!(
                "  netchronos record --iface <lo|veth*> [--port 7420] [--ui-dir web/dist] [--store <path.nchr>] [--anonymize off|prefix|unlink] [--max-disk-bytes N] [--max-age S]"
            );
            eprintln!("  netchronos bench-ingest <file.pcap> [--runs 5]");
            eprintln!("  netchronos bench-check <file.pcap> <truth.json>");
            eprintln!("  netchronos bench-ablation <file1.pcap> [<file2.pcap> ...]");
            eprintln!("  netchronos bench-queries <file.pcap>");
            eprintln!("  netchronos bench-flows-500k");
            ExitCode::FAILURE
        }
    }
}

struct ServeArgs {
    pcap: PathBuf,
    port: Option<u16>,
    ui_dir: Option<PathBuf>,
    store: Option<PathBuf>,
    anonymize: AnonymizeMode,
    max_disk_bytes: u64,
    max_age_secs: u64,
}

fn parse_serve_args(rest: &[String]) -> Result<ServeArgs, String> {
    let mut pcap: Option<PathBuf> = None;
    let mut port: Option<u16> = None;
    let mut ui_dir: Option<PathBuf> = Some(PathBuf::from("web/dist"));
    let mut store: Option<PathBuf> = None;
    let mut anonymize = AnonymizeMode::Off;
    let mut max_disk_bytes: u64 = 2 * 1024 * 1024 * 1024;
    let mut max_age_secs: u64 = 24 * 3600;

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
            "--anonymize" => {
                i += 1;
                let val = rest.get(i).ok_or("--anonymize requires a value")?;
                anonymize = AnonymizeMode::parse(val)?;
            }
            "--max-disk-bytes" => {
                i += 1;
                let val = rest.get(i).ok_or("--max-disk-bytes requires a value")?;
                max_disk_bytes = val
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --max-disk-bytes '{val}'"))?;
            }
            "--max-age" => {
                i += 1;
                let val = rest.get(i).ok_or("--max-age requires a value")?;
                max_age_secs = val
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --max-age '{val}'"))?;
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
        anonymize,
        max_disk_bytes,
        max_age_secs,
    })
}

fn run_serve(args: ServeArgs) -> Result<(), String> {
    let temp_store = args.store.is_none();
    let store_path = args.store.unwrap_or_else(|| {
        std::env::temp_dir().join(format!("netchronos_serve_{}.nchr", std::process::id()))
    });

    let mut cfg = PipelineConfig::for_replay(args.pcap.clone(), store_path.clone());
    cfg.anonymize = args.anonymize;
    cfg.max_disk_bytes = args.max_disk_bytes;
    cfg.max_age_secs = args.max_age_secs;
    let mut pipeline = spawn_replay_pipeline(cfg)?;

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
            "NetChronos serving {} on http://127.0.0.1:{bound_port} (anonymize={})",
            args.pcap.display(),
            args.anonymize.as_str()
        );
        if let Some(dir) = &ui_dir {
            println!("UI directory: {}", dir.display());
        } else {
            println!("UI directory: none (API-only mode)");
        }

        let state = AppState::new(Arc::clone(&pipeline.snapshot), bound_port);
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
        let _ = std::fs::remove_file(store_path.with_extension("nagg"));
        let _ = std::fs::remove_file(store_path.with_extension("nflw"));
        let _ = std::fs::remove_file(store_path.with_extension("ninc"));
    }
    res
}

#[cfg_attr(not(feature = "live-capture"), allow(dead_code))]
struct RecordArgs {
    iface: String,
    port: Option<u16>,
    ui_dir: Option<PathBuf>,
    store: Option<PathBuf>,
    anonymize: AnonymizeMode,
    max_disk_bytes: u64,
    max_age_secs: u64,
}

fn parse_record_args(rest: &[String]) -> Result<RecordArgs, String> {
    let mut iface: Option<String> = None;
    let mut port: Option<u16> = None;
    let mut ui_dir: Option<PathBuf> = Some(PathBuf::from("web/dist"));
    let mut store: Option<PathBuf> = None;
    let mut anonymize = AnonymizeMode::Off;
    let mut max_disk_bytes: u64 = 2 * 1024 * 1024 * 1024;
    let mut max_age_secs: u64 = 24 * 3600;

    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--iface" => {
                i += 1;
                let val = rest.get(i).ok_or("--iface requires a value")?;
                iface = Some(val.clone());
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
            "--anonymize" => {
                i += 1;
                let val = rest.get(i).ok_or("--anonymize requires a value")?;
                anonymize = AnonymizeMode::parse(val)?;
            }
            "--max-disk-bytes" => {
                i += 1;
                let val = rest.get(i).ok_or("--max-disk-bytes requires a value")?;
                max_disk_bytes = val
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --max-disk-bytes '{val}'"))?;
            }
            "--max-age" => {
                i += 1;
                let val = rest.get(i).ok_or("--max-age requires a value")?;
                max_age_secs = val
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --max-age '{val}'"))?;
            }
            other => return Err(format!("unknown flag '{other}'")),
        }
        i += 1;
    }

    let iface = iface.ok_or("missing required --iface <lo|veth*>")?;
    validate_live_interface(&iface)?;
    Ok(RecordArgs {
        iface,
        port,
        ui_dir,
        store,
        anonymize,
        max_disk_bytes,
        max_age_secs,
    })
}

#[cfg(not(feature = "live-capture"))]
fn run_record(args: RecordArgs) -> Result<(), String> {
    let _ = args;
    Err(
        "live capture requires rebuilding with --features live-capture (and libpcap-dev installed)"
            .into(),
    )
}

#[cfg(feature = "live-capture")]
fn run_record(args: RecordArgs) -> Result<(), String> {
    use nc_engine::live_capture::{LiveConfig, spawn_live_pipeline};
    use std::sync::atomic::{AtomicBool, Ordering};

    let temp_store = args.store.is_none();
    let dir = std::env::temp_dir().join(format!("netchronos_live_{}", std::process::id()));
    let store_path = args.store.unwrap_or_else(|| dir.join("live.nchr"));
    let stop = Arc::new(AtomicBool::new(false));
    let mut cfg = LiveConfig::new(args.iface.clone(), store_path.clone(), Arc::clone(&stop));
    cfg.anonymize = args.anonymize;
    cfg.max_disk_bytes = args.max_disk_bytes;
    cfg.max_age_secs = args.max_age_secs;

    let mut pipeline = spawn_live_pipeline(cfg)?;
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
            "NetChronos LIVE capture on iface={} -> http://127.0.0.1:{bound_port} (anonymize={})",
            args.iface,
            args.anonymize.as_str()
        );
        let state = AppState::new(Arc::clone(&pipeline.snapshot), bound_port);
        let app = build_router(state, ui_dir);

        axum::serve(listener, app)
            .with_graceful_shutdown(shutdown_signal())
            .await
            .map_err(|e| format!("server failed: {e}"))?;
        Ok::<(), String>(())
    });

    stop.store(true, Ordering::Release);
    let _ = pipeline.wait();
    if temp_store {
        let _ = std::fs::remove_dir_all(&dir);
    }
    res
}

struct BenchIngestArgs {
    pcap: PathBuf,
    runs: usize,
}

fn parse_bench_ingest_args(rest: &[String]) -> Result<BenchIngestArgs, String> {
    let pcap = PathBuf::from(rest.first().ok_or("bench-ingest requires <file.pcap>")?);
    let mut runs = 5usize;
    let mut i = 1;
    while i < rest.len() {
        if rest[i] == "--runs" {
            i += 1;
            let val = rest.get(i).ok_or("--runs requires a value")?;
            runs = val
                .parse::<usize>()
                .map_err(|_| format!("invalid --runs '{val}'"))?
                .max(1);
        } else {
            return Err(format!("unknown flag '{}'", rest[i]));
        }
        i += 1;
    }
    Ok(BenchIngestArgs { pcap, runs })
}

fn read_smaps_rss_kib() -> (Option<u64>, Option<u64>) {
    #[cfg(target_os = "linux")]
    {
        if let Ok(txt) = std::fs::read_to_string("/proc/self/smaps_rollup") {
            let mut anon = None;
            let mut file = None;
            for line in txt.lines() {
                if let Some(rest) = line.strip_prefix("Rss:") {
                    let _ = rest;
                } else if let Some(rest) = line.strip_prefix("Anonymous:") {
                    anon = rest
                        .split_whitespace()
                        .next()
                        .and_then(|s| s.parse::<u64>().ok());
                } else if let Some(rest) = line.strip_prefix("Shared_Clean:") {
                    let v = rest
                        .split_whitespace()
                        .next()
                        .and_then(|s| s.parse::<u64>().ok())
                        .unwrap_or(0);
                    file = Some(file.unwrap_or(0) + v);
                } else if let Some(rest) = line.strip_prefix("Private_Clean:") {
                    let v = rest
                        .split_whitespace()
                        .next()
                        .and_then(|s| s.parse::<u64>().ok())
                        .unwrap_or(0);
                    file = Some(file.unwrap_or(0) + v);
                }
            }
            return (anon, file);
        }
    }
    (None, None)
}

fn run_bench_ingest(args: BenchIngestArgs) -> Result<(), String> {
    let pcap_bytes = std::fs::metadata(&args.pcap)
        .map_err(|e| format!("failed stating {}: {e}", args.pcap.display()))?
        .len();
    let mut ms_samples = Vec::with_capacity(args.runs);
    let mut last_parsed = 0u64;
    let mut last_bytes_disk = 0u64;
    let mut last_blocks = 0usize;

    for r in 0..args.runs {
        let store_path =
            std::env::temp_dir().join(format!("nc_bench_ingest_{}_{r}.nchr", std::process::id()));
        let t0 = Instant::now();
        let mut h = spawn_replay_pipeline(PipelineConfig::for_replay(
            args.pcap.clone(),
            store_path.clone(),
        ))?;
        let snap = h.wait()?;
        let dt_ms = t0.elapsed().as_secs_f64() * 1000.0;
        if let Some(err) = &snap.error {
            return Err(err.clone());
        }
        last_parsed = snap.counters.parsed_ok;
        last_bytes_disk = snap.bytes_on_disk;
        last_blocks = snap.blocks.len();
        ms_samples.push(dt_ms);

        let _ = std::fs::remove_file(&store_path);
        let _ = std::fs::remove_file(store_path.with_extension("nagg"));
        let _ = std::fs::remove_file(store_path.with_extension("nflw"));
        let _ = std::fs::remove_file(store_path.with_extension("ninc"));
    }

    ms_samples.sort_by(f64::total_cmp);
    let min_ms = ms_samples[0];
    let med_ms = ms_samples[ms_samples.len() / 2];
    let max_ms = ms_samples[ms_samples.len() - 1];
    let med_pps = (last_parsed as f64) / (med_ms / 1000.0);
    let med_mbs = (pcap_bytes as f64 / 1_000_000.0) / (med_ms / 1000.0);
    let b_per_pkt = (last_bytes_disk as f64) / (last_parsed.max(1) as f64);
    let (rss_anon_kib, rss_file_kib) = read_smaps_rss_kib();

    println!(
        "bench-ingest {} (runs={}): parsed={} pcap_bytes={} blocks={} store_bytes={} ({:.2} B/pkt) | elapsed median={:.2} ms min={:.2} ms max={:.2} ms | throughput={:.0} pps ({:.2} MB/s) | smaps_rollup RssAnon={} KiB RssFile={} KiB",
        args.pcap.display(),
        args.runs,
        last_parsed,
        pcap_bytes,
        last_blocks,
        last_bytes_disk,
        b_per_pkt,
        med_ms,
        min_ms,
        max_ms,
        med_pps,
        med_mbs,
        rss_anon_kib.map_or("N/A".to_string(), |v| v.to_string()),
        rss_file_kib.map_or("N/A".to_string(), |v| v.to_string()),
    );
    Ok(())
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
    let _ = std::fs::remove_file(store_path.with_extension("nagg"));
    let _ = std::fs::remove_file(store_path.with_extension("nflw"));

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

fn run_bench_ablation(paths: &[String]) -> Result<(), String> {
    println!(
        "PacketMeta::size_of = {} bytes (raw 18-col uncompressed row = 50 bytes)",
        size_of::<PacketMeta>()
    );
    for path in paths {
        let mut reader = PcapReader::open(path).map_err(|e| format!("open {path}: {e}"))?;
        let lt = reader.header().link_type;
        let mut flow_table = FlowTable::new();
        let mut rows: Vec<(PacketMeta, u32, u8)> = Vec::new();
        while let Some(pkt) = reader
            .next_packet()
            .map_err(|e| format!("read {path}: {e}"))?
        {
            let mut dns = None;
            let mut opts = TcpOpts::default();
            if let ParseOutcome::Parsed(meta) =
                parse_packet_full(pkt.ts_us, pkt.wire_len, lt, pkt.data, &mut dns, &mut opts)
            {
                let out = flow_table.process(&meta, &opts);
                rows.push((meta, out.flow_id, out.derived_flags));
            }
        }
        let n = rows.len();
        let raw_struct_bytes = (n * size_of::<PacketMeta>()) as f64;
        println!("\n=== Dataset: {path} (parsed_packets={n}) ===");
        println!(
            "  raw PacketMeta:   {:.2} B/pkt ({} bytes total)",
            size_of::<PacketMeta>() as f64,
            n * size_of::<PacketMeta>()
        );

        for &(label, opts) in &[
            (
                "uncompressed v0-eq (Raw)",
                WriteOptions {
                    enable_encodings: false,
                    enable_lz4: false,
                    file_flags: 0,
                },
            ),
            (
                "v1 encodings only",
                WriteOptions {
                    enable_encodings: true,
                    enable_lz4: false,
                    file_flags: 0,
                },
            ),
            (
                "v1 + lz4_flex",
                WriteOptions {
                    enable_encodings: true,
                    enable_lz4: true,
                    file_flags: 0,
                },
            ),
        ] {
            let store_path =
                std::env::temp_dir().join(format!("nc_ablation_{}.nchr", std::process::id()));
            let t_enc = Instant::now();
            let mut writer = SegmentWriter::create_with_options(&store_path, opts)
                .map_err(|e| format!("create store: {e}"))?;
            let mut builder = BlockBuilder::new();
            for &(ref meta, fid, df) in &rows {
                if builder.push(meta, fid, df) {
                    writer
                        .flush_block(&mut builder)
                        .map_err(|e| e.to_string())?;
                }
            }
            writer
                .flush_block(&mut builder)
                .map_err(|e| e.to_string())?;
            let entries = writer.seal().map_err(|e| e.to_string())?;
            let disk_bytes = writer.bytes_on_disk();
            drop(writer);
            let enc_s = t_enc.elapsed().as_secs_f64();

            let t_dec = Instant::now();
            let seg_reader = SegmentReader::open(&store_path).map_err(|e| e.to_string())?;
            let mut dec_pkts = 0u64;
            for entry in seg_reader.blocks() {
                let blk = seg_reader.read_block(entry).map_err(|e| e.to_string())?;
                dec_pkts += u64::from(blk.packet_count);
            }
            let dec_s = t_dec.elapsed().as_secs_f64();
            let _ = std::fs::remove_file(&store_path);
            if dec_pkts != n as u64 {
                return Err(format!("decoded {dec_pkts} != {n}"));
            }

            let enc_mb_s = (raw_struct_bytes / (1024.0 * 1024.0)) / enc_s.max(1e-6);
            let dec_mb_s = (raw_struct_bytes / (1024.0 * 1024.0)) / dec_s.max(1e-6);
            println!(
                "  {label:<24}: {:.2} B/pkt ({} B total, {} blocks) | encode {:.1} MB/s ({:.1} ms) | decode {:.1} MB/s ({:.1} ms)",
                disk_bytes as f64 / n.max(1) as f64,
                disk_bytes,
                entries.len(),
                enc_mb_s,
                enc_s * 1000.0,
                dec_mb_s,
                dec_s * 1000.0,
            );
        }
    }
    Ok(())
}

fn run_bench_queries(pcap_path: &str) -> Result<(), String> {
    use nc_engine::filter::FilterAst;
    use nc_engine::rollup::RESOLUTIONS_US;

    let store_path = std::env::temp_dir().join(format!(
        "netchronos_bench_queries_{}.nchr",
        std::process::id()
    ));
    let mut handle = spawn_replay_pipeline(PipelineConfig::for_replay(
        PathBuf::from(pcap_path),
        store_path.clone(),
    ))?;
    let t_ingest = Instant::now();
    let snap = handle.wait()?;
    let ingest_ms = t_ingest.elapsed().as_secs_f64() * 1000.0;
    if let Some(err) = &snap.error {
        return Err(err.clone());
    }
    let min_ts = snap.min_ts_us.ok_or("empty capture")?;
    let max_ts = snap.max_ts_us.ok_or("empty capture")?;
    let reader = snap.reader.as_ref().ok_or("missing reader")?;

    println!(
        "ingest: {} parsed pkts ({} flows, {} evictions) -> {:.1} ms ({} blocks, {} B on disk) | writer batch p99={:.3} ms max={:.3} ms",
        snap.counters.parsed_ok,
        snap.active_flows,
        snap.flow_evictions,
        ingest_ms,
        snap.blocks.len(),
        snap.bytes_on_disk,
        snap.p99_batch_us as f64 / 1000.0,
        snap.max_batch_us as f64 / 1000.0,
    );

    for res_us in [RESOLUTIONS_US[0], RESOLUTIONS_US[1], RESOLUTIONS_US[3]] {
        let mut samples = Vec::with_capacity(21);
        for _ in 0..21 {
            let t0 = Instant::now();
            let all = snap.pyramid.buckets_for_res(res_us).unwrap_or(&[]);
            let window_end = (min_ts + 4_000_000).min(max_ts);
            let s = all.partition_point(|b| b.ts_us < min_ts);
            let e = all.partition_point(|b| b.ts_us <= window_end);
            let frame = ncb1::encode_ncb1(&all[s..e.min(s + 4_000)], min_ts, res_us, 0, max_ts + 1)
                .map_err(|er| er.to_string())?;
            std::hint::black_box(frame);
            samples.push(t0.elapsed().as_secs_f64() * 1000.0);
        }
        samples.sort_by(f64::total_cmp);
        println!(
            "buckets res={}us: median={:.3} ms (p95={:.3} ms)",
            res_us,
            samples[samples.len() / 2],
            samples[(samples.len() * 95) / 100]
        );
    }

    let mid_t0 = min_ts + (max_ts.saturating_sub(min_ts) / 3);
    let empty_flt = FilterAst::empty();
    let retx_flt = FilterAst::parse("retransmit=true").map_err(|e| e.to_string())?;

    let mut cold_ms = Vec::with_capacity(11);
    for _ in 0..11 {
        reader.clear_cache();
        let t0 = Instant::now();
        let res = reader
            .scan_ast_cursor_with_cancel(mid_t0, max_ts, &empty_flt, None, 2_000, || false)
            .map_err(|e| e.to_string())?;
        let enc = ncp1::encode_ncp1(
            &res.rows,
            mid_t0,
            res.has_more,
            res.next_cursor_ts_us,
            res.next_cursor_seq,
            res.scanned_blocks,
        )
        .map_err(|e| e.to_string())?;
        std::hint::black_box(enc);
        cold_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
    }
    cold_ms.sort_by(f64::total_cmp);

    let mut warm_ms = Vec::with_capacity(21);
    for _ in 0..21 {
        let t0 = Instant::now();
        let res = reader
            .scan_ast_cursor_with_cancel(mid_t0, max_ts, &empty_flt, None, 2_000, || false)
            .map_err(|e| e.to_string())?;
        let enc = ncp1::encode_ncp1(
            &res.rows,
            mid_t0,
            res.has_more,
            res.next_cursor_ts_us,
            res.next_cursor_seq,
            res.scanned_blocks,
        )
        .map_err(|e| e.to_string())?;
        std::hint::black_box(enc);
        warm_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
    }
    warm_ms.sort_by(f64::total_cmp);

    reader.clear_cache();
    let t_retx_cold = Instant::now();
    let retx_res = reader
        .scan_ast_cursor_with_cancel(min_ts, max_ts, &retx_flt, None, 2_000, || false)
        .map_err(|e| e.to_string())?;
    let retx_cold_ms = t_retx_cold.elapsed().as_secs_f64() * 1000.0;

    reader.clear_cache();
    let t_full_cold = Instant::now();
    let full_rows = reader
        .scan_ast_cursor_with_cancel(min_ts, max_ts, &empty_flt, None, usize::MAX, || false)
        .map_err(|e| e.to_string())?;
    let full_cold_ms = t_full_cold.elapsed().as_secs_f64() * 1000.0;

    println!(
        "packets(limit=2000) LRU-cold/Guest-warm(Host-warm): median={:.3} ms | LRU-warm: median={:.3} ms | filter(retransmit=true, {} rows, {} blk)={:.3} ms | full_scan({} rows, {} blk) LRU-cold={:.3} ms",
        cold_ms[cold_ms.len() / 2],
        warm_ms[warm_ms.len() / 2],
        retx_res.rows.len(),
        retx_res.scanned_blocks,
        retx_cold_ms,
        full_rows.rows.len(),
        full_rows.scanned_blocks,
        full_cold_ms
    );

    let _ = std::fs::remove_file(&store_path);
    let _ = std::fs::remove_file(store_path.with_extension("nagg"));
    let _ = std::fs::remove_file(store_path.with_extension("nflw"));
    Ok(())
}

fn run_bench_flows_500k() -> Result<(), String> {
    use nc_engine::filter::FilterAst;
    use nc_engine::flow::{FlowSummary, NormalizedFlowKey};
    use nc_engine::flow_store::{FlowIndex, FlowSort};

    let n = 500_000u32;
    let mut flows = Vec::with_capacity(n as usize);
    for i in 0..n {
        let t0 = 1_766_534_400_000_000u64 + u64::from(i) * 100;
        flows.push(FlowSummary {
            flow_id: i + 1,
            key: NormalizedFlowKey {
                addr_lo: 0xC633_6401,
                addr_hi: 0xCB00_7101 + (i % 1024),
                port_lo: 10000 + (i % 50000) as u16,
                port_hi: 443,
                proto: 6,
            },
            first_ts_us: t0,
            last_ts_us: t0 + 1_000,
            syn_ts_us: None,
            synack_ts_us: None,
            synack_seq: 0,
            packets: [10 + (i % 50), 5],
            bytes: [u64::from((i * 131) % 90_000), 500],
            retx_packets: [i % 7, 0],
            retx_bytes: [u64::from(i % 7) * 100, 0],
            ooo_packets: [0, 0],
            dup_acks: [0, 0],
            rsts: 0,
            seen_dirs: 3,
            saw_fin: false,
            handshake_completed: false,
            capture_gap: false,
            handshake_retx: false,
            irtt_us: None,
            syn_to_synack_us: None,
            synack_to_ack_us: None,
            srtt_us: None,
            rttvar_us: 0.0,
            rtt_max_us: 100 + (i % 500),
        });
    }

    let t_build = Instant::now();
    let idx = FlowIndex::build(flows);
    let build_ms = t_build.elapsed().as_secs_f64() * 1000.0;

    let flt = FilterAst::empty();
    let mut win_samples = Vec::with_capacity(21);
    for _ in 0..21 {
        let t0 = Instant::now();
        let top = idx.query_top(
            1_766_534_425_000_000,
            1_766_534_430_000_000,
            &flt,
            FlowSort::Bytes,
            50,
        );
        std::hint::black_box(top);
        win_samples.push(t0.elapsed().as_secs_f64() * 1000.0);
    }
    win_samples.sort_by(f64::total_cmp);

    let mut full_samples = Vec::with_capacity(11);
    for _ in 0..11 {
        let t0 = Instant::now();
        let top = idx.query_top(0, u64::MAX, &flt, FlowSort::Bytes, 50);
        std::hint::black_box(top);
        full_samples.push(t0.elapsed().as_secs_f64() * 1000.0);
    }
    full_samples.sort_by(f64::total_cmp);

    println!(
        "flows_500k build={:.2} ms | 5s_window_top50 median={:.3} ms (p95={:.3} ms) | full_500k_top50 median={:.3} ms",
        build_ms,
        win_samples[win_samples.len() / 2],
        win_samples[(win_samples.len() * 95) / 100],
        full_samples[full_samples.len() / 2],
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
