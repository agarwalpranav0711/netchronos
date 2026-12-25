//! Optional libpcap live capture pipeline (`--features live-capture`, `D05` + `D20`).
//!
//! Default builds and CI leave `live-capture` disabled so Windows/Linux test suites require no
//! `libpcap-dev`. When enabled, [`validate_live_interface`] restricts capture strictly to virtual
//! loopback or `veth*`/`nc_veth*` lab interfaces and refuses physical/wireless NICs.

#[cfg(any(target_os = "linux", feature = "live-capture"))]
use std::path::Path;

/// Enforces `D20` safety policy: only explicit `lo`, `veth*`, or `nc_veth*` virtual interfaces allowed.
pub fn validate_live_interface(iface: &str) -> Result<(), String> {
    let trimmed = iface.trim();
    if trimmed.is_empty() {
        return Err("--iface requires a non-empty interface name (lo | veth* | nc_veth*)".into());
    }
    let allowed_name =
        trimmed == "lo" || trimmed.starts_with("veth") || trimmed.starts_with("nc_veth");
    if !allowed_name {
        return Err(format!(
            "interface '{trimmed}' refused: live capture only permits 'lo', 'veth*', or 'nc_veth*'"
        ));
    }
    #[cfg(target_os = "linux")]
    {
        let sys_dev = Path::new("/sys/class/net").join(trimmed).join("device");
        let sys_wifi = Path::new("/sys/class/net").join(trimmed).join("wireless");
        if sys_dev.exists() || sys_wifi.exists() {
            return Err(format!(
                "interface '{trimmed}' refused: backed by a physical/wireless device in sysfs"
            ));
        }
    }
    Ok(())
}

#[cfg(feature = "live-capture")]
mod imp {
    use super::validate_live_interface;
    use crate::anonymize::{AnonymizeMode, IpAnonymizer};
    use crate::detect::{DetectEngine, DetectorConfig, write_ninc};
    use crate::flow::FlowTable;
    use crate::flow_store::{FlowIndex, FlowSegmentWriter};
    use crate::pipeline::{PipelineHandle, StoreSnapshot};
    use crate::rollup::{MultiResPyramid, MultiResRollup, write_nagg};
    use crate::store::{FILE_FLAG_IP_ANONYMIZED, MultiSegmentWriter, RotationConfig, WriteOptions};
    use arc_swap::ArcSwap;
    use nc_parse::{LinkType, ParseCounters, ParseOutcome, TcpOpts, parse_packet_full};
    use nc_ring::{DEFAULT_RING_CAPACITY, DEFAULT_SNAPLEN, PacketSlot, channel};
    use pcap::Capture;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, OnceLock};
    use std::thread;
    use std::time::{Duration, Instant};

    /// Configuration for `netchronos record --iface <lo|veth*>`.
    #[derive(Debug, Clone)]
    pub struct LiveConfig {
        pub iface: String,
        pub store_path: PathBuf,
        pub ring_capacity: usize,
        pub anonymize: AnonymizeMode,
        pub max_disk_bytes: u64,
        pub max_age_secs: u64,
        pub stop: Arc<AtomicBool>,
    }

    impl LiveConfig {
        pub fn new(iface: String, store_path: PathBuf, stop: Arc<AtomicBool>) -> Self {
            Self {
                iface,
                store_path,
                ring_capacity: DEFAULT_RING_CAPACITY,
                anonymize: AnonymizeMode::Off,
                max_disk_bytes: 2 * 1024 * 1024 * 1024,
                max_age_secs: 24 * 3600,
                stop,
            }
        }
    }

    struct LiveProducerMeta {
        eof: AtomicBool,
        clock_clamped: AtomicU64,
        ring_drops: AtomicU64,
        kernel_drops: AtomicU64,
    }

    pub fn spawn_live_pipeline(cfg: LiveConfig) -> Result<PipelineHandle, String> {
        validate_live_interface(&cfg.iface)?;
        let cap = cfg.ring_capacity.max(2);
        let (mut producer, mut consumer) = channel::<PacketSlot>(cap);
        let initial = StoreSnapshot {
            mode: "live",
            done: false,
            anonymized: cfg.anonymize.is_active(),
            anonymize_mode: cfg.anonymize.as_str(),
            ..StoreSnapshot::default()
        };
        let snapshot = Arc::new(ArcSwap::from_pointee(initial));
        let meta_shared = Arc::new(LiveProducerMeta {
            eof: AtomicBool::new(false),
            clock_clamped: AtomicU64::new(0),
            ring_drops: AtomicU64::new(0),
            kernel_drops: AtomicU64::new(0),
        });

        let snap_cap = Arc::clone(&snapshot);
        let meta_cap = Arc::clone(&meta_shared);
        let iface = cfg.iface.clone();
        let stop_flag = Arc::clone(&cfg.stop);

        let capture_thread = thread::Builder::new()
            .name("nc-live-cap".into())
            .spawn(move || {
                let res: Result<(), String> = (|| {
                    let inactive = Capture::from_device(iface.as_str())
                        .map_err(|e| format!("pcap from_device({iface}) failed: {e}"))?;
                    let mut handle = inactive
                        .promisc(false)
                        .immediate_mode(false)
                        .timeout(25)
                        .buffer_size(16 * 1024 * 1024)
                        .snaplen(DEFAULT_SNAPLEN as i32)
                        .open()
                        .map_err(|e| format!("pcap open({iface}) failed: {e}"))?;

                    let dlt_raw = handle.get_datalink().0 as u32;
                    let mut prev_ts_us = 0u64;
                    let mut clamped = 0u64;
                    let mut ring_drops = 0u64;
                    let mut prev_ps_drop = 0u32;
                    let mut prev_ps_ifdrop = 0u32;
                    let mut stats_init = false;
                    let mut kdrops_total = 0u64;
                    let mut last_stats_poll = Instant::now();

                    while !stop_flag.load(Ordering::Acquire) {
                        let mut poll_stats_now = false;
                        {
                            match handle.next_packet() {
                                Ok(pkt) => {
                                    let sec = pkt.header.ts.tv_sec.max(0) as u64;
                                    let usec = pkt.header.ts.tv_usec.max(0) as u64;
                                    let raw_ts = sec
                                        .saturating_mul(1_000_000)
                                        .saturating_add(usec.min(999_999));
                                    let ts_us = if raw_ts < prev_ts_us {
                                        clamped = clamped.saturating_add(1);
                                        prev_ts_us
                                    } else {
                                        prev_ts_us = raw_ts;
                                        raw_ts
                                    };
                                    let copy_len = pkt.data.len().min(DEFAULT_SNAPLEN);
                                    let wire_len = pkt.header.len;
                                    let write_res = producer.try_write_with(|slot| {
                                        let dst = slot.write(PacketSlot {
                                            ts_us,
                                            wire_len,
                                            cap_len: copy_len as u16,
                                            link_type: dlt_raw as u16,
                                            data: [0u8; DEFAULT_SNAPLEN],
                                        });
                                        dst.data[..copy_len].copy_from_slice(&pkt.data[..copy_len]);
                                    });
                                    if write_res.is_err() {
                                        ring_drops = ring_drops.saturating_add(1);
                                    }
                                    if last_stats_poll.elapsed() >= Duration::from_millis(250) {
                                        poll_stats_now = true;
                                    }
                                }
                                Err(pcap::Error::TimeoutExpired) => {
                                    poll_stats_now = true;
                                }
                                Err(e) => {
                                    return Err(format!("pcap next_packet error: {e}"));
                                }
                            }
                        } // `pkt` borrow dropped before calling handle.stats()

                        if poll_stats_now {
                            last_stats_poll = Instant::now();
                            if let Ok(st) = handle.stats() {
                                if !stats_init {
                                    prev_ps_drop = st.dropped;
                                    prev_ps_ifdrop = st.if_dropped;
                                    stats_init = true;
                                } else {
                                    let d1 = st.dropped.wrapping_sub(prev_ps_drop);
                                    let d2 = st.if_dropped.wrapping_sub(prev_ps_ifdrop);
                                    prev_ps_drop = st.dropped;
                                    prev_ps_ifdrop = st.if_dropped;
                                    kdrops_total = kdrops_total
                                        .saturating_add(u64::from(d1))
                                        .saturating_add(u64::from(d2));
                                    meta_cap.kernel_drops.store(kdrops_total, Ordering::Relaxed);
                                }
                            }
                            meta_cap.clock_clamped.store(clamped, Ordering::Relaxed);
                            meta_cap.ring_drops.store(ring_drops, Ordering::Relaxed);
                        }
                    }

                    meta_cap.clock_clamped.store(clamped, Ordering::Relaxed);
                    meta_cap.ring_drops.store(ring_drops, Ordering::Relaxed);
                    meta_cap.kernel_drops.store(kdrops_total, Ordering::Relaxed);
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
            .map_err(|e| format!("failed spawning live capture thread: {e}"))?;

        let snap_w = Arc::clone(&snapshot);
        let meta_w = Arc::clone(&meta_shared);
        let store_path = cfg.store_path.clone();
        let anonymize_mode = cfg.anonymize;

        let writer_thread = thread::Builder::new()
            .name("nc-live-writer".into())
            .spawn(move || {
                let nagg_path = store_path.with_extension("nagg");
                let nflw_path = store_path.with_extension("nflw");
                let ninc_path = store_path.with_extension("ninc");
                let seg_dir = store_path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."))
                    .to_path_buf();
                let seg_stem = store_path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("netchronos_live")
                    .to_string();

                let res: Result<(), String> = (|| {
                    let rot_cfg = RotationConfig {
                        max_segment_bytes: 256 * 1024 * 1024,
                        max_segment_age_us: 5_000_000,
                        max_disk_bytes: cfg.max_disk_bytes,
                        max_age_secs: cfg.max_age_secs,
                        write_options: WriteOptions {
                            file_flags: if anonymize_mode.is_active() {
                                FILE_FLAG_IP_ANONYMIZED
                            } else {
                                0
                            },
                            ..WriteOptions::default()
                        },
                    };

                    let mut seg_writer = MultiSegmentWriter::new(&seg_dir, &seg_stem, rot_cfg)
                        .map_err(|e| format!("failed creating live segments: {e}"))?;
                    let mut flow_writer = FlowSegmentWriter::create(&nflw_path)
                        .map_err(|e| format!("failed creating {}: {e}", nflw_path.display()))?;
                    let mut rollup = MultiResRollup::new();
                    let mut flow_table = FlowTable::new();
                    let mut detect = DetectEngine::new(DetectorConfig::default());
                    let anonymizer = IpAnonymizer::new_ephemeral(anonymize_mode);
                    let mut counters = ParseCounters::default();
                    let mut min_ts_us: Option<u64> = None;
                    let mut max_ts_us: Option<u64> = None;
                    let mut prev_total_drops = 0u64;
                    let mut last_flush = Instant::now();
                    let mut last_publish = Instant::now();
                    let mut since_publish = 0usize;

                    loop {
                        let eof = meta_w.eof.load(Ordering::Acquire);
                        let mut batch_err: Option<String> = None;
                        let drained = consumer.drain_batch(64, |slot| {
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
                            counters.record(&outcome);
                            if let ParseOutcome::Parsed(mut meta) = outcome {
                                if anonymizer.mode().is_active() {
                                    meta.src_ip = anonymizer.anonymize_ipv4(meta.src_ip);
                                    meta.dst_ip = anonymizer.anonymize_ipv4(meta.dst_ip);
                                }
                                min_ts_us =
                                    Some(min_ts_us.map_or(meta.ts_us, |m| m.min(meta.ts_us)));
                                max_ts_us =
                                    Some(max_ts_us.map_or(meta.ts_us, |m| m.max(meta.ts_us)));
                                let flow = flow_table.process(&meta, &tcp_opts);
                                let evicted = flow_table.drain_archived();
                                if !evicted.is_empty()
                                    && let Err(e) = flow_writer.write_batch(&evicted)
                                {
                                    batch_err = Some(e.to_string());
                                }
                                rollup.push(&meta, flow.derived_flags, flow.rtt_sample_us);
                                detect.push_packet(&meta, &flow);
                                if let Err(e) =
                                    seg_writer.push(&meta, flow.flow_id, flow.derived_flags)
                                {
                                    batch_err = Some(e.to_string());
                                }
                            }
                            since_publish += 1;
                        });
                        if let Some(err) = batch_err {
                            return Err(err);
                        }

                        // Feed ring + kernel drop deltas into CaptureDrop detector
                        let rdrops = meta_w.ring_drops.load(Ordering::Relaxed);
                        let kdrops = meta_w.kernel_drops.load(Ordering::Relaxed);
                        let tot_drops = rdrops.saturating_add(kdrops);
                        if tot_drops > prev_total_drops {
                            let delta =
                                (tot_drops - prev_total_drops).min(u64::from(u32::MAX)) as u32;
                            prev_total_drops = tot_drops;
                            if let Some(ts) = max_ts_us {
                                detect.push_drops(ts, delta);
                            }
                        }

                        let flush_due = seg_writer.has_pending_data()
                            && last_flush.elapsed() >= Duration::from_secs(5);
                        if flush_due {
                            seg_writer
                                .rotate(max_ts_us.unwrap_or(0))
                                .map_err(|e| format!("live rotate failed: {e}"))?;
                            last_flush = Instant::now();
                        }

                        if flush_due
                            || since_publish >= 4096
                            || last_publish.elapsed() >= Duration::from_millis(500)
                        {
                            since_publish = 0;
                            last_publish = Instant::now();
                            let buckets_1s = rollup.snapshot_1s();
                            let pyr = Arc::new(MultiResPyramid {
                                res_1s: buckets_1s.clone(),
                                ..MultiResPyramid::default()
                            });
                            let reader = if seg_writer.sealed_segments().is_empty() {
                                None
                            } else {
                                Some(Arc::new(seg_writer.current_multi_reader()))
                            };
                            let sealed_before = seg_writer
                                .sealed_segments()
                                .back()
                                .map_or(0, |s| s.ts_max.saturating_add(1));

                            snap_w.store(Arc::new(StoreSnapshot {
                                mode: "live",
                                done: false,
                                anonymized: anonymize_mode.is_active(),
                                anonymize_mode: anonymize_mode.as_str(),
                                counters: counters.clone(),
                                clock_clamped: meta_w.clock_clamped.load(Ordering::Relaxed),
                                ring_full_retries: 0,
                                ring_drops: rdrops,
                                kernel_drops: kdrops,
                                blocks: seg_writer.all_blocks(),
                                bytes_on_disk: seg_writer.total_disk_bytes(),
                                buckets: buckets_1s,
                                pyramid: pyr,
                                active_flows: flow_table.active_flows(),
                                flow_evictions: flow_table.evictions(),
                                flows: Vec::new(),
                                flow_index_cell: Arc::new(OnceLock::new()),
                                incidents: detect.snapshot_incidents(),
                                detector_mode: detect.capture_mode(),
                                detector_warmed_up: detect.warmed_up(),
                                max_batch_us: 0,
                                p99_batch_us: 0,
                                reader,
                                nagg_path: Some(nagg_path.clone()),
                                nflw_path: Some(nflw_path.clone()),
                                ninc_path: Some(ninc_path.clone()),
                                min_ts_us,
                                max_ts_us,
                                sealed_before_ts_us: sealed_before,
                                error: None,
                            }));
                        }

                        if eof && drained == 0 {
                            break;
                        }
                        if drained == 0 {
                            thread::sleep(Duration::from_millis(10));
                        }
                    }

                    let multi_reader = seg_writer
                        .finish(max_ts_us.unwrap_or(0))
                        .map_err(|e| format!("failed sealing live segments: {e}"))?;
                    let mut all_blocks = Vec::new();
                    for seg in multi_reader.segments() {
                        all_blocks.extend_from_slice(seg.blocks());
                    }

                    let remaining_flows = flow_table.drain_active_and_archived();
                    flow_writer
                        .write_batch(&remaining_flows)
                        .map_err(|e| format!("failed writing .nflw: {e}"))?;
                    flow_writer
                        .finish()
                        .map_err(|e| format!("failed sealing .nflw: {e}"))?;

                    let pyramid = rollup.finish();
                    write_nagg(&nagg_path, &pyramid)
                        .map_err(|e| format!("failed writing .nagg: {e}"))?;
                    let detector_mode = detect.capture_mode();
                    let detector_warmed_up = detect.warmed_up();
                    let incidents = detect.finish();
                    write_ninc(&ninc_path, &incidents, detector_mode, detector_warmed_up)
                        .map_err(|e| format!("failed writing .ninc: {e}"))?;

                    let flow_index_cell = Arc::new(OnceLock::new());
                    let _ = flow_index_cell.set(FlowIndex::build(remaining_flows.clone()));
                    let buckets = pyramid.res_1s.clone();
                    let bytes_on_disk: u64 = all_blocks
                        .iter()
                        .map(|b| u64::from(b.block_total_bytes))
                        .sum();

                    snap_w.store(Arc::new(StoreSnapshot {
                        mode: "live",
                        done: true,
                        anonymized: anonymize_mode.is_active(),
                        anonymize_mode: anonymize_mode.as_str(),
                        counters,
                        clock_clamped: meta_w.clock_clamped.load(Ordering::Relaxed),
                        ring_full_retries: 0,
                        ring_drops: meta_w.ring_drops.load(Ordering::Relaxed),
                        kernel_drops: meta_w.kernel_drops.load(Ordering::Relaxed),
                        blocks: all_blocks,
                        bytes_on_disk,
                        buckets,
                        pyramid: Arc::new(pyramid),
                        active_flows: flow_table.active_flows(),
                        flow_evictions: flow_table.evictions(),
                        flows: remaining_flows,
                        flow_index_cell,
                        incidents,
                        detector_mode,
                        detector_warmed_up,
                        max_batch_us: 0,
                        p99_batch_us: 0,
                        reader: Some(Arc::new(multi_reader)),
                        nagg_path: Some(nagg_path),
                        nflw_path: Some(nflw_path),
                        ninc_path: Some(ninc_path),
                        min_ts_us,
                        max_ts_us,
                        sealed_before_ts_us: max_ts_us.map_or(0, |t| t.saturating_add(1)),
                        error: snap_w.load().error.clone(),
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
            .map_err(|e| format!("failed spawning live writer thread: {e}"))?;

        Ok(PipelineHandle::from_parts(
            snapshot,
            cfg.store_path,
            capture_thread,
            writer_thread,
        ))
    }
}

#[cfg(feature = "live-capture")]
pub use imp::{LiveConfig, spawn_live_pipeline};

#[cfg(test)]
mod tests {
    use super::validate_live_interface;

    #[test]
    fn live_interface_guard_blocks_physical_interfaces() {
        assert!(validate_live_interface("lo").is_ok());
        assert!(validate_live_interface("veth0").is_ok());
        assert!(validate_live_interface("nc_veth_s").is_ok());
        assert!(validate_live_interface("").is_err());
        assert!(validate_live_interface("eth0").is_err());
        assert!(validate_live_interface("wlan0").is_err());
        assert!(validate_live_interface("enp0s3").is_err());
    }
}
