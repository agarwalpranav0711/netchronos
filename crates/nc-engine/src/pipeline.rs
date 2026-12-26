//! Two-thread OS pipeline (`replay/capture -> nc-ring -> parse + store + rollup`).
//!
//! Runs completely outside any async runtime (`std::thread::Builder`). Publishes
//! immutable snapshots via `arc_swap::ArcSwap` so HTTP handlers never contend with
//! packet ingest or disk writes.

use crate::anonymize::{AnonymizeMode, IpAnonymizer};
use crate::capture::PcapReader;
use crate::detect::{CaptureVisibility, DetectEngine, DetectorConfig, IncidentRecord, write_ninc};
use crate::flow::{FlowSummary, FlowTable};
use crate::flow_store::{FlowIndex, FlowSegmentWriter};
use crate::rollup::{Bucket1s, MultiResPyramid, MultiResRollup, write_nagg};
use crate::store::{
    BlockBuilder, BlockIndexEntry, FILE_FLAG_IP_ANONYMIZED, MultiSegmentReader, SegmentReader,
    SegmentWriter, WriteOptions,
};
use arc_swap::ArcSwap;
use nc_parse::{LinkType, ParseCounters, ParseOutcome, TcpOpts, parse_packet_full};
use nc_ring::{DEFAULT_RING_CAPACITY, DEFAULT_SNAPLEN, PacketSlot, channel};
use std::io::{Cursor, Read};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// Policy when the `nc-ring` SPSC buffer is full.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FullPolicy {
    /// Offline `.pcap` replay must never drop: spin/yield until space opens.
    Block,
    /// Future live capture drops excess frames cleanly and counts `ring_drops`.
    Drop,
}

/// Configuration for an offline `.pcap` replay ingestion pipeline.
#[derive(Debug, Clone)]
pub struct PipelineConfig {
    pub pcap_path: PathBuf,
    pub store_path: PathBuf,
    pub ring_capacity: usize,
    pub full_policy: FullPolicy,
    pub anonymize: AnonymizeMode,
    pub max_disk_bytes: u64,
    pub max_age_secs: u64,
}

impl PipelineConfig {
    pub fn for_replay(pcap_path: PathBuf, store_path: PathBuf) -> Self {
        Self {
            pcap_path,
            store_path,
            ring_capacity: DEFAULT_RING_CAPACITY,
            full_policy: FullPolicy::Block,
            anonymize: AnonymizeMode::Off,
            max_disk_bytes: 2 * 1024 * 1024 * 1024,
            max_age_secs: 24 * 3600,
        }
    }
}

/// Read-only consistent view served to `/api/v1/*` handlers without locking the writer.
#[derive(Debug, Clone)]
pub struct StoreSnapshot {
    pub mode: &'static str,
    pub done: bool,
    pub anonymized: bool,
    pub anonymize_mode: &'static str,
    pub counters: ParseCounters,
    pub clock_clamped: u64,
    pub ring_full_retries: u64,
    pub ring_drops: u64,
    pub kernel_drops: u64,
    pub blocks: Vec<BlockIndexEntry>,
    pub bytes_on_disk: u64,
    pub buckets: Vec<Bucket1s>,
    pub pyramid: Arc<MultiResPyramid>,
    pub active_flows: usize,
    pub flow_evictions: u64,
    pub flows: Vec<FlowSummary>,
    pub flow_index_cell: Arc<OnceLock<FlowIndex>>,
    pub incidents: Vec<IncidentRecord>,
    pub detector_mode: CaptureVisibility,
    pub detector_warmed_up: bool,
    pub max_batch_us: u64,
    pub p99_batch_us: u64,
    pub reader: Option<Arc<MultiSegmentReader>>,
    pub nagg_path: Option<PathBuf>,
    pub nflw_path: Option<PathBuf>,
    pub ninc_path: Option<PathBuf>,
    pub min_ts_us: Option<u64>,
    pub max_ts_us: Option<u64>,
    pub sealed_before_ts_us: u64,
    pub error: Option<String>,
}

impl StoreSnapshot {
    /// Lazily builds and caches the sorted/prefix-max [`FlowIndex`] without mutating or copying on queries.
    pub fn flow_index(&self) -> &FlowIndex {
        self.flow_index_cell
            .get_or_init(|| FlowIndex::build(self.flows.clone()))
    }
}

impl Default for StoreSnapshot {
    fn default() -> Self {
        Self {
            mode: "replay",
            done: false,
            anonymized: false,
            anonymize_mode: "off",
            counters: ParseCounters::default(),
            clock_clamped: 0,
            ring_full_retries: 0,
            ring_drops: 0,
            kernel_drops: 0,
            blocks: Vec::new(),
            bytes_on_disk: 0,
            buckets: Vec::new(),
            pyramid: Arc::new(MultiResPyramid::default()),
            active_flows: 0,
            flow_evictions: 0,
            flows: Vec::new(),
            flow_index_cell: Arc::new(OnceLock::new()),
            incidents: Vec::new(),
            detector_mode: CaptureVisibility::Bidirectional,
            detector_warmed_up: false,
            max_batch_us: 0,
            p99_batch_us: 0,
            reader: None,
            nagg_path: None,
            nflw_path: None,
            ninc_path: None,
            min_ts_us: None,
            max_ts_us: None,
            sealed_before_ts_us: 0,
            error: None,
        }
    }
}

/// Handle to a running (or completed) two-thread ingest pipeline.
pub struct PipelineHandle {
    pub snapshot: Arc<ArcSwap<StoreSnapshot>>,
    pub store_path: PathBuf,
    capture_thread: Option<JoinHandle<()>>,
    writer_thread: Option<JoinHandle<()>>,
}

impl PipelineHandle {
    pub fn from_parts(
        snapshot: Arc<ArcSwap<StoreSnapshot>>,
        store_path: PathBuf,
        capture_thread: JoinHandle<()>,
        writer_thread: JoinHandle<()>,
    ) -> Self {
        Self {
            snapshot,
            store_path,
            capture_thread: Some(capture_thread),
            writer_thread: Some(writer_thread),
        }
    }

    /// Joins both worker threads and returns the final published `StoreSnapshot`.
    pub fn wait(&mut self) -> Result<Arc<StoreSnapshot>, String> {
        if let Some(h) = self.capture_thread.take() {
            h.join()
                .map_err(|_| "capture thread panicked".to_string())?;
        }
        if let Some(h) = self.writer_thread.take() {
            h.join().map_err(|_| "writer thread panicked".to_string())?;
        }
        Ok(self.snapshot.load_full())
    }
}

impl Drop for PipelineHandle {
    fn drop(&mut self) {
        if let Some(h) = self.capture_thread.take() {
            let _ = h.join();
        }
        if let Some(h) = self.writer_thread.take() {
            let _ = h.join();
        }
    }
}

struct ProducerMeta {
    eof: AtomicBool,
    clock_clamped: AtomicU64,
    ring_full_retries: AtomicU64,
    ring_drops: AtomicU64,
}

/// Spawns dedicated `nc-replay` (producer) and `nc-writer` (consumer) OS threads from a file path.
pub fn spawn_replay_pipeline(cfg: PipelineConfig) -> Result<PipelineHandle, String> {
    let pcap_path = cfg.pcap_path.clone();
    spawn_stream_pipeline(
        move || {
            PcapReader::open(&pcap_path)
                .map_err(|e| format!("failed to open {}: {e}", pcap_path.display()))
        },
        "replay",
        cfg,
    )
}

/// Spawns the full two-thread pipeline reading an in-memory `.pcap` stream (used by `netchronos demo`).
pub fn spawn_memory_pcap_pipeline(
    pcap_bytes: Vec<u8>,
    mode_label: &'static str,
    cfg: PipelineConfig,
) -> Result<PipelineHandle, String> {
    spawn_stream_pipeline(
        move || {
            PcapReader::from_reader(Cursor::new(pcap_bytes))
                .map_err(|e| format!("failed reading embedded demo stream: {e}"))
        },
        mode_label,
        cfg,
    )
}

fn spawn_stream_pipeline<R, F>(
    open_reader: F,
    mode_label: &'static str,
    cfg: PipelineConfig,
) -> Result<PipelineHandle, String>
where
    R: Read + Send + 'static,
    F: FnOnce() -> Result<PcapReader<R>, String> + Send + 'static,
{
    let cap = cfg.ring_capacity.max(2);
    let (mut producer, mut consumer) = channel::<PacketSlot>(cap);
    let initial = StoreSnapshot {
        mode: mode_label,
        ..StoreSnapshot::default()
    };
    let snapshot = Arc::new(ArcSwap::from_pointee(initial));
    let prod_meta = Arc::new(ProducerMeta {
        eof: AtomicBool::new(false),
        clock_clamped: AtomicU64::new(0),
        ring_full_retries: AtomicU64::new(0),
        ring_drops: AtomicU64::new(0),
    });

    let snap_cap = Arc::clone(&snapshot);
    let meta_cap = Arc::clone(&prod_meta);
    let full_policy = cfg.full_policy;

    let capture_thread = thread::Builder::new()
        .name("nc-replay".into())
        .spawn(move || {
            let res: Result<(), String> = (|| {
                let mut reader = open_reader()?;
                let dlt_u16 = reader.header().network_raw as u16;
                let mut retries = 0u64;
                let mut drops = 0u64;

                while let Some(pkt) = reader
                    .next_packet()
                    .map_err(|e| format!("failed reading pcap packet: {e}"))?
                {
                    let copy_len = pkt.data.len().min(DEFAULT_SNAPLEN);
                    let mut pushed = false;
                    loop {
                        let write_res = producer.try_write_with(|slot| {
                            let dst = slot.write(PacketSlot {
                                ts_us: pkt.ts_us,
                                wire_len: pkt.wire_len,
                                cap_len: copy_len as u16,
                                link_type: dlt_u16,
                                data: [0u8; DEFAULT_SNAPLEN],
                            });
                            dst.data[..copy_len].copy_from_slice(&pkt.data[..copy_len]);
                        });
                        match write_res {
                            Ok(()) => {
                                pushed = true;
                                break;
                            }
                            Err(_) if full_policy == FullPolicy::Block => {
                                retries = retries.saturating_add(1);
                                if retries & 0x3F == 0 {
                                    thread::yield_now();
                                } else {
                                    std::hint::spin_loop();
                                }
                            }
                            Err(_) => {
                                drops = drops.saturating_add(1);
                                break;
                            }
                        }
                    }
                    let _ = pushed;
                }

                meta_cap
                    .clock_clamped
                    .store(reader.clock_clamped(), Ordering::Relaxed);
                meta_cap.ring_full_retries.store(retries, Ordering::Relaxed);
                meta_cap.ring_drops.store(drops, Ordering::Relaxed);
                Ok(())
            })();

            if let Err(err) = res {
                let mut snap = (*snap_cap.load_full()).clone();
                snap.error = Some(err);
                snap.done = true;
                snap_cap.store(Arc::new(snap));
            }
            meta_cap.eof.store(true, Ordering::Release);
        })
        .map_err(|e| format!("failed spawning capture thread: {e}"))?;

    let snap_w = Arc::clone(&snapshot);
    let meta_w = Arc::clone(&prod_meta);
    let store_path = cfg.store_path.clone();
    let anonymize_mode = cfg.anonymize;
    let max_disk_bytes = cfg.max_disk_bytes;

    let writer_thread = thread::Builder::new()
        .name("nc-writer".into())
        .spawn(move || {
            struct WriterState {
                writer: SegmentWriter,
                flow_writer: FlowSegmentWriter,
                builder: BlockBuilder,
                rollup: MultiResRollup,
                flow_table: FlowTable,
                detect: DetectEngine,
                anonymizer: IpAnonymizer,
                max_disk_bytes: u64,
                counters: ParseCounters,
                min_ts_us: Option<u64>,
                max_ts_us: Option<u64>,
                since_publish: usize,
                writer_err: Option<String>,
            }

            impl WriterState {
                fn handle_slot(&mut self, slot: &PacketSlot) {
                    let cap_len = (slot.cap_len as usize).min(DEFAULT_SNAPLEN);
                    let lt = LinkType::from_pcap_dlt(slot.link_type as u32)
                        .unwrap_or(LinkType::Ethernet);
                    let mut dns_out = None;
                    let mut tcp_opts = TcpOpts::default();
                    let outcome = parse_packet_full(
                        slot.ts_us,
                        slot.wire_len,
                        lt,
                        &slot.data[..cap_len],
                        &mut dns_out,
                        &mut tcp_opts,
                    );
                    self.counters.record(&outcome);
                    if let ParseOutcome::Parsed(mut meta) = outcome {
                        if self.anonymizer.mode().is_active() {
                            meta.src_ip = self.anonymizer.anonymize_ipv4(meta.src_ip);
                            meta.dst_ip = self.anonymizer.anonymize_ipv4(meta.dst_ip);
                        }
                        self.min_ts_us =
                            Some(self.min_ts_us.map_or(meta.ts_us, |m| m.min(meta.ts_us)));
                        self.max_ts_us =
                            Some(self.max_ts_us.map_or(meta.ts_us, |m| m.max(meta.ts_us)));
                        let flow = self.flow_table.process(&meta, &tcp_opts);
                        let evicted = self.flow_table.drain_archived();
                        if !evicted.is_empty()
                            && let Err(e) = self.flow_writer.write_batch(&evicted)
                        {
                            self.writer_err = Some(e.to_string());
                        }
                        self.rollup
                            .push(&meta, flow.derived_flags, flow.rtt_sample_us);
                        self.detect.push_packet(&meta, &flow);
                        if self.builder.push(&meta, flow.flow_id, flow.derived_flags) {
                            if self.max_disk_bytes > 0
                                && self.writer.bytes_on_disk() >= self.max_disk_bytes
                            {
                                self.writer_err = Some(format!(
                                    "segment reached --max-disk-bytes budget ({})",
                                    self.max_disk_bytes
                                ));
                            } else if let Err(e) = self.writer.flush_block(&mut self.builder) {
                                self.writer_err = Some(e.to_string());
                            }
                        }
                    }
                    self.since_publish += 1;
                }
            }

            let nagg_path = store_path.with_extension("nagg");
            let nflw_path = store_path.with_extension("nflw");
            let ninc_path = store_path.with_extension("ninc");

            let res: Result<(), String> = (|| {
                let write_opts = WriteOptions {
                    file_flags: if anonymize_mode.is_active() {
                        FILE_FLAG_IP_ANONYMIZED
                    } else {
                        0
                    },
                    ..WriteOptions::default()
                };
                let mut state = WriterState {
                    writer: SegmentWriter::create_with_options(&store_path, write_opts)
                        .map_err(|e| format!("failed creating {}: {e}", store_path.display()))?,
                    flow_writer: FlowSegmentWriter::create(&nflw_path)
                        .map_err(|e| format!("failed creating {}: {e}", nflw_path.display()))?,
                    builder: BlockBuilder::new(),
                    rollup: MultiResRollup::new(),
                    flow_table: FlowTable::new(),
                    detect: DetectEngine::new(DetectorConfig::default()),
                    anonymizer: IpAnonymizer::new_ephemeral(anonymize_mode),
                    max_disk_bytes,
                    counters: ParseCounters::default(),
                    min_ts_us: None,
                    max_ts_us: None,
                    since_publish: 0,
                    writer_err: None,
                };

                let mut last_publish = Instant::now();
                let mut batch_us_samples: Vec<u64> = Vec::with_capacity(4096);
                let mut max_batch_us: u64 = 0;

                loop {
                    let eof = meta_w.eof.load(Ordering::Acquire);
                    let batch_t0 = Instant::now();
                    let drained = consumer.drain_batch(64, |slot| state.handle_slot(slot));
                    if drained > 0 {
                        let us = batch_t0.elapsed().as_micros().min(u128::from(u64::MAX)) as u64;
                        max_batch_us = max_batch_us.max(us);
                        if batch_us_samples.len() < 8192 {
                            batch_us_samples.push(us);
                        }
                    }
                    if let Some(err) = state.writer_err.take() {
                        return Err(err);
                    }
                    if state.since_publish >= 16_384
                        || (state.since_publish > 0
                            && last_publish.elapsed() >= Duration::from_millis(250))
                    {
                        state.since_publish = 0;
                        last_publish = Instant::now();
                        let buckets_1s = state.rollup.snapshot_1s();
                        let pyr = Arc::new(MultiResPyramid {
                            res_1s: buckets_1s.clone(),
                            ..MultiResPyramid::default()
                        });
                        snap_w.store(Arc::new(StoreSnapshot {
                            mode: mode_label,
                            done: false,
                            anonymized: anonymize_mode.is_active(),
                            anonymize_mode: anonymize_mode.as_str(),
                            counters: state.counters.clone(),
                            clock_clamped: meta_w.clock_clamped.load(Ordering::Relaxed),
                            ring_full_retries: meta_w.ring_full_retries.load(Ordering::Relaxed),
                            ring_drops: meta_w.ring_drops.load(Ordering::Relaxed),
                            kernel_drops: 0,
                            blocks: state.writer.blocks().to_vec(),
                            bytes_on_disk: state.writer.bytes_on_disk(),
                            buckets: buckets_1s,
                            pyramid: pyr,
                            active_flows: state.flow_table.active_flows(),
                            flow_evictions: state.flow_table.evictions(),
                            flows: Vec::new(),
                            flow_index_cell: Arc::new(OnceLock::new()),
                            incidents: state.detect.snapshot_incidents(),
                            detector_mode: state.detect.capture_mode(),
                            detector_warmed_up: state.detect.warmed_up(),
                            max_batch_us,
                            p99_batch_us: 0,
                            reader: None,
                            nagg_path: Some(nagg_path.clone()),
                            nflw_path: Some(nflw_path.clone()),
                            ninc_path: Some(ninc_path.clone()),
                            min_ts_us: state.min_ts_us,
                            max_ts_us: state.max_ts_us,
                            sealed_before_ts_us: state
                                .writer
                                .blocks()
                                .last()
                                .map_or(0, |b| b.ts_max.saturating_add(1)),
                            error: None,
                        }));
                    }
                    if eof && drained == 0 {
                        while consumer.drain_batch(64, |slot| state.handle_slot(slot)) > 0 {}
                        if let Some(err) = state.writer_err.take() {
                            return Err(err);
                        }
                        break;
                    }
                    if drained == 0 {
                        thread::yield_now();
                    }
                }

                state
                    .writer
                    .flush_block(&mut state.builder)
                    .map_err(|e| format!("failed flushing final block: {e}"))?;
                state
                    .writer
                    .sync_data()
                    .map_err(|e| format!("failed syncing store: {e}"))?;

                let remaining_flows = state.flow_table.drain_active_and_archived();
                state
                    .flow_writer
                    .write_batch(&remaining_flows)
                    .map_err(|e| format!("failed flushing .nflw flows: {e}"))?;
                state
                    .flow_writer
                    .finish()
                    .map_err(|e| format!("failed sealing .nflw: {e}"))?;

                let blocks = state.writer.blocks().to_vec();
                let bytes_on_disk = state.writer.bytes_on_disk();
                let pyramid = state.rollup.finish();
                write_nagg(&nagg_path, &pyramid)
                    .map_err(|e| format!("failed writing .nagg: {e}"))?;
                let detector_mode = state.detect.capture_mode();
                let detector_warmed_up = state.detect.warmed_up();
                let incidents = state.detect.finish();
                write_ninc(&ninc_path, &incidents, detector_mode, detector_warmed_up)
                    .map_err(|e| format!("failed writing .ninc: {e}"))?;
                let buckets = pyramid.res_1s.clone();
                let pyramid = Arc::new(pyramid);
                let active_flows = state.flow_table.active_flows();
                let flow_evictions = state.flow_table.evictions();
                let flows = if remaining_flows.len() <= 131_072 {
                    remaining_flows
                } else {
                    crate::flow_store::read_nflw(&nflw_path).unwrap_or(remaining_flows)
                };
                let flow_index_cell = Arc::new(OnceLock::new());
                let _ = flow_index_cell.set(FlowIndex::build(flows.clone()));
                let p99_batch_us = if batch_us_samples.is_empty() {
                    0
                } else {
                    batch_us_samples.sort_unstable();
                    batch_us_samples[((batch_us_samples.len() - 1) * 99) / 100]
                };
                let reader = if bytes_on_disk > 0 {
                    SegmentReader::open(&store_path)
                        .ok()
                        .map(|r| Arc::new(MultiSegmentReader::new(vec![Arc::new(r)])))
                } else {
                    None
                };
                let prev_err = snap_w.load().error.clone();
                let sealed_before_ts_us = state.max_ts_us.map_or(0, |t| t.saturating_add(1));

                snap_w.store(Arc::new(StoreSnapshot {
                    mode: mode_label,
                    done: true,
                    anonymized: anonymize_mode.is_active(),
                    anonymize_mode: anonymize_mode.as_str(),
                    counters: state.counters,
                    clock_clamped: meta_w.clock_clamped.load(Ordering::Relaxed),
                    ring_full_retries: meta_w.ring_full_retries.load(Ordering::Relaxed),
                    ring_drops: meta_w.ring_drops.load(Ordering::Relaxed),
                    kernel_drops: 0,
                    blocks,
                    bytes_on_disk,
                    buckets,
                    pyramid,
                    active_flows,
                    flow_evictions,
                    flows,
                    flow_index_cell,
                    incidents,
                    detector_mode,
                    detector_warmed_up,
                    max_batch_us,
                    p99_batch_us,
                    reader,
                    nagg_path: Some(nagg_path.clone()),
                    nflw_path: Some(nflw_path.clone()),
                    ninc_path: Some(ninc_path.clone()),
                    min_ts_us: state.min_ts_us,
                    max_ts_us: state.max_ts_us,
                    sealed_before_ts_us,
                    error: prev_err,
                }));
                Ok(())
            })();

            if let Err(err) = res {
                let mut snap = (*snap_w.load_full()).clone();
                snap.error = Some(err);
                snap.done = true;
                snap_w.store(Arc::new(snap));
            }
        })
        .map_err(|e| format!("failed spawning writer thread: {e}"))?;

    Ok(PipelineHandle {
        snapshot,
        store_path: cfg.store_path,
        capture_thread: Some(capture_thread),
        writer_thread: Some(writer_thread),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::SegmentReader;
    use nc_parse::parse_packet;
    use std::path::Path;

    fn repo_path(rel: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(rel)
    }

    #[test]
    fn pipeline_matches_direct_replay_and_writes_readable_store() {
        let pcap_path = repo_path("testdata/synth_mixed.pcap");
        let store_path =
            std::env::temp_dir().join(format!("nc_pipeline_test_{}.nchr", std::process::id()));

        let mut handle = spawn_replay_pipeline(PipelineConfig {
            pcap_path: pcap_path.clone(),
            store_path: store_path.clone(),
            ring_capacity: 4, // tiny ring to force FullPolicy::Block retries!
            full_policy: FullPolicy::Block,
            ..PipelineConfig::for_replay(pcap_path.clone(), store_path.clone())
        })
        .unwrap();
        let snap = handle.wait().unwrap();
        assert!(snap.done);
        assert!(snap.error.is_none(), "unexpected error: {:?}", snap.error);

        // Compare directly against single-thread PcapReader + nc_parse
        let mut reader = PcapReader::open(&pcap_path).unwrap();
        let lt = reader.header().link_type;
        let mut direct_counters = ParseCounters::default();
        let mut direct_wire_bytes = 0u64;
        while let Some(pkt) = reader.next_packet().unwrap() {
            let out = parse_packet(pkt.ts_us, pkt.wire_len, lt, pkt.data);
            direct_counters.record(&out);
            if let ParseOutcome::Parsed(m) = out {
                direct_wire_bytes += m.wire_len as u64;
            }
        }

        assert_eq!(snap.counters.total_read, direct_counters.total_read);
        assert_eq!(snap.counters.parsed_ok, direct_counters.parsed_ok);
        assert_eq!(snap.counters.ignored, direct_counters.ignored);
        assert_eq!(snap.counters.truncated, direct_counters.truncated);
        assert_eq!(snap.counters.malformed, direct_counters.malformed);

        let bucket_pkts: u64 = snap.buckets.iter().map(|b| b.packets as u64).sum();
        let bucket_bytes: u64 = snap.buckets.iter().map(|b| b.bytes).sum();
        assert_eq!(bucket_pkts, snap.counters.parsed_ok);
        assert_eq!(bucket_bytes, direct_wire_bytes);

        let seg_reader = SegmentReader::open(&store_path).unwrap();
        assert_eq!(snap.blocks.len(), 1);
        let block = seg_reader.read_block(&snap.blocks[0]).unwrap();
        assert_eq!(block.packet_count as u64, snap.counters.parsed_ok);

        let _ = std::fs::remove_file(&store_path);
        let _ = std::fs::remove_file(store_path.with_extension("nagg"));
        let _ = std::fs::remove_file(store_path.with_extension("nflw"));
        let _ = std::fs::remove_file(store_path.with_extension("ninc"));
    }

    #[test]
    fn pipeline_handles_generated_midsize_pcap_with_exact_parity() {
        use std::io::Write;
        let base_dir = std::env::temp_dir();
        let pid = std::process::id();
        let pcap_path = base_dir.join(format!("nc_midsize_{pid}.pcap"));
        let store_path = base_dir.join(format!("nc_midsize_{pid}.nchr"));

        // Minimal valid 60B Ethernet+IPv4+TCP SYN frame
        let mut frame = [0u8; 60];
        frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        frame[14] = 0x45;
        frame[16..18].copy_from_slice(&40u16.to_be_bytes());
        frame[22] = 64;
        frame[23] = 6; // TCP
        frame[26..30].copy_from_slice(&[192, 0, 2, 10]);
        frame[30..34].copy_from_slice(&[198, 51, 100, 20]);
        frame[34..36].copy_from_slice(&12345u16.to_be_bytes());
        frame[36..38].copy_from_slice(&80u16.to_be_bytes());
        frame[46] = 0x50;
        frame[47] = 0x02; // SYN

        let total = 10_000usize;
        {
            let mut f = std::fs::File::create(&pcap_path).unwrap();
            f.write_all(&0xA1B2_C3D4u32.to_le_bytes()).unwrap();
            f.write_all(&2u16.to_le_bytes()).unwrap();
            f.write_all(&4u16.to_le_bytes()).unwrap();
            f.write_all(&0i32.to_le_bytes()).unwrap();
            f.write_all(&0u32.to_le_bytes()).unwrap();
            f.write_all(&240u32.to_le_bytes()).unwrap();
            f.write_all(&1u32.to_le_bytes()).unwrap();
            for i in 0..total {
                let sec = 1_766_534_400u32 + (i / 1_000) as u32;
                let usec = ((i % 1_000) * 1_000) as u32;
                f.write_all(&sec.to_le_bytes()).unwrap();
                f.write_all(&usec.to_le_bytes()).unwrap();
                f.write_all(&(frame.len() as u32).to_le_bytes()).unwrap();
                f.write_all(&(frame.len() as u32).to_le_bytes()).unwrap();
                f.write_all(&frame).unwrap();
            }
        }

        let mut handle = spawn_replay_pipeline(PipelineConfig {
            pcap_path: pcap_path.clone(),
            store_path: store_path.clone(),
            ring_capacity: 512,
            full_policy: FullPolicy::Block,
            ..PipelineConfig::for_replay(pcap_path.clone(), store_path.clone())
        })
        .unwrap();
        let snap = handle.wait().unwrap();
        assert!(snap.done);
        assert!(snap.error.is_none());
        assert_eq!(snap.counters.total_read, total as u64);
        assert_eq!(snap.counters.parsed_ok, total as u64);
        assert_eq!(snap.buckets.len(), 10);
        assert_eq!(
            snap.buckets.iter().map(|b| b.packets as u64).sum::<u64>(),
            total as u64
        );
        assert_eq!(
            snap.buckets.iter().map(|b| b.syn as u64).sum::<u64>(),
            total as u64
        );

        let _ = std::fs::remove_file(&pcap_path);
        let _ = std::fs::remove_file(&store_path);
        let _ = std::fs::remove_file(store_path.with_extension("nagg"));
        let _ = std::fs::remove_file(store_path.with_extension("nflw"));
        let _ = std::fs::remove_file(store_path.with_extension("ninc"));
    }
}
