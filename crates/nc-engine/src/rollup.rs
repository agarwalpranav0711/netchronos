//! Sparse epoch-aligned 1-second time-series rollups (`Day 6–8`).
//!
//! Tracks `packets`, wire `bytes`, TCP `syn` (`SYN && !ACK`), TCP `rst` (`RST`),
//! `retx` (`RETX | FAST_RETX | SPURIOUS`), Karn-clean RTT (`min/max/sum/count` + `p50/p99`),
//! and `peak_1ms_pps` via a reused `[u32; 1000]` sub-bucket array without per-packet allocation.

use crate::flow::derived_flags;
use nc_parse::PacketMeta;

const US_PER_SEC: u64 = 1_000_000;
const US_PER_MS: u64 = 1_000;

/// One non-empty epoch-aligned 1-second rollup bucket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bucket1s {
    /// Epoch-aligned start timestamp of this 1 s bucket in microseconds (`sec * 1_000_000`).
    pub ts_us: u64,
    /// Total on-wire bytes across parsed packets in this second.
    pub bytes: u64,
    /// Total parsed packets in this second.
    pub packets: u32,
    /// TCP `SYN` packets with `ACK` clear (`flags & 0x12 == 0x02`).
    pub syn: u32,
    /// TCP `RST` packets (`flags & 0x04 != 0`).
    pub rst: u32,
    /// TCP retransmissions (`RETX | FAST_RETX | SPURIOUS`).
    pub retx: u32,
    /// Median Karn-clean RTT in microseconds (`0` if `rtt_count == 0`).
    pub rtt_p50_us: u32,
    /// 99th-percentile Karn-clean RTT in microseconds (`0` if `rtt_count == 0`).
    pub rtt_p99_us: u32,
    /// Minimum Karn-clean RTT in microseconds (`u32::MAX` when `rtt_count == 0`).
    pub rtt_min_us: u32,
    /// Maximum Karn-clean RTT in microseconds (`0` when `rtt_count == 0`).
    pub rtt_max_us: u32,
    /// Sum of Karn-clean RTT samples in microseconds.
    pub rtt_sum_us: u64,
    /// Number of Karn-clean RTT samples in this second.
    pub rtt_count: u32,
    /// Ring + kernel drop count (`0` in replay).
    pub drops: u32,
    /// Peak 1 ms instantaneous rate (`max_1ms_count.saturating_mul(1_000)` packets/s).
    pub peak_1ms_pps: u32,
}

impl Bucket1s {
    const fn new_for_sec(sec: u64) -> Self {
        Self {
            ts_us: sec * US_PER_SEC,
            bytes: 0,
            packets: 0,
            syn: 0,
            rst: 0,
            retx: 0,
            rtt_p50_us: 0,
            rtt_p99_us: 0,
            rtt_min_us: u32::MAX,
            rtt_max_us: 0,
            rtt_sum_us: 0,
            rtt_count: 0,
            drops: 0,
            peak_1ms_pps: 0,
        }
    }
}

/// Accumulates parsed packets into sparse epoch-aligned 1-second buckets.
pub struct Rollup1s {
    completed: Vec<Bucket1s>,
    active_sec: Option<u64>,
    active: Bucket1s,
    ms_scratch: [u32; 1000],
    rtt_samples: Vec<u32>,
}

impl Default for Rollup1s {
    fn default() -> Self {
        Self::new()
    }
}

impl Rollup1s {
    pub fn new() -> Self {
        Self {
            completed: Vec::new(),
            active_sec: None,
            active: Bucket1s::new_for_sec(0),
            ms_scratch: [0u32; 1000],
            rtt_samples: Vec::with_capacity(256),
        }
    }

    /// Incorporates one `PacketMeta` + derived flow outputs into the 1-second rollup.
    pub fn push(&mut self, meta: &PacketMeta, derived: u8, rtt_sample_us: Option<u32>) {
        let sec = meta.ts_us / US_PER_SEC;
        let is_tcp = meta.proto == 6;
        let is_syn_only = is_tcp && (meta.tcp_flags & 0x02 != 0) && (meta.tcp_flags & 0x10 == 0);
        let is_rst = is_tcp && (meta.tcp_flags & 0x04 != 0);
        let is_retx = (derived & derived_flags::ANY_RETX_MASK) != 0;

        match self.active_sec {
            None => {
                self.active_sec = Some(sec);
                self.active = Bucket1s::new_for_sec(sec);
                self.ms_scratch.fill(0);
                self.rtt_samples.clear();
                self.accumulate_active(meta, is_syn_only, is_rst, is_retx, rtt_sample_us);
            }
            Some(cur) if sec == cur => {
                self.accumulate_active(meta, is_syn_only, is_rst, is_retx, rtt_sample_us);
            }
            Some(cur) if sec > cur => {
                self.seal_active();
                self.active_sec = Some(sec);
                self.active = Bucket1s::new_for_sec(sec);
                self.ms_scratch.fill(0);
                self.rtt_samples.clear();
                self.accumulate_active(meta, is_syn_only, is_rst, is_retx, rtt_sample_us);
            }
            Some(_) => {
                let target_ts = sec * US_PER_SEC;
                match self.completed.binary_search_by_key(&target_ts, |b| b.ts_us) {
                    Ok(idx) => {
                        let b = &mut self.completed[idx];
                        b.packets = b.packets.saturating_add(1);
                        b.bytes = b.bytes.saturating_add(meta.wire_len as u64);
                        if is_syn_only {
                            b.syn = b.syn.saturating_add(1);
                        }
                        if is_rst {
                            b.rst = b.rst.saturating_add(1);
                        }
                        if is_retx {
                            b.retx = b.retx.saturating_add(1);
                        }
                        if let Some(rtt) = rtt_sample_us {
                            b.rtt_min_us = b.rtt_min_us.min(rtt);
                            b.rtt_max_us = b.rtt_max_us.max(rtt);
                            b.rtt_sum_us = b.rtt_sum_us.saturating_add(u64::from(rtt));
                            b.rtt_count = b.rtt_count.saturating_add(1);
                        }
                    }
                    Err(idx) => {
                        let mut b = Bucket1s::new_for_sec(sec);
                        b.packets = 1;
                        b.bytes = meta.wire_len as u64;
                        b.syn = u32::from(is_syn_only);
                        b.rst = u32::from(is_rst);
                        b.retx = u32::from(is_retx);
                        if let Some(rtt) = rtt_sample_us {
                            b.rtt_min_us = rtt;
                            b.rtt_max_us = rtt;
                            b.rtt_sum_us = u64::from(rtt);
                            b.rtt_count = 1;
                            b.rtt_p50_us = rtt;
                            b.rtt_p99_us = rtt;
                        }
                        b.peak_1ms_pps = 1_000;
                        self.completed.insert(idx, b);
                    }
                }
            }
        }
    }

    fn accumulate_active(
        &mut self,
        meta: &PacketMeta,
        is_syn_only: bool,
        is_rst: bool,
        is_retx: bool,
        rtt_sample_us: Option<u32>,
    ) {
        self.active.packets = self.active.packets.saturating_add(1);
        self.active.bytes = self.active.bytes.saturating_add(meta.wire_len as u64);
        if is_syn_only {
            self.active.syn = self.active.syn.saturating_add(1);
        }
        if is_rst {
            self.active.rst = self.active.rst.saturating_add(1);
        }
        if is_retx {
            self.active.retx = self.active.retx.saturating_add(1);
        }
        if let Some(rtt) = rtt_sample_us {
            self.active.rtt_min_us = self.active.rtt_min_us.min(rtt);
            self.active.rtt_max_us = self.active.rtt_max_us.max(rtt);
            self.active.rtt_sum_us = self.active.rtt_sum_us.saturating_add(u64::from(rtt));
            self.active.rtt_count = self.active.rtt_count.saturating_add(1);
            if self.rtt_samples.len() < 65_536 {
                self.rtt_samples.push(rtt);
            }
        }
        let ms_idx = ((meta.ts_us % US_PER_SEC) / US_PER_MS) as usize;
        let slot = &mut self.ms_scratch[ms_idx];
        *slot = slot.saturating_add(1);
    }

    fn seal_active(&mut self) {
        if self.active.packets > 0 {
            let max_1ms = self.ms_scratch.iter().copied().max().unwrap_or(0);
            self.active.peak_1ms_pps = max_1ms.saturating_mul(1_000);
            if !self.rtt_samples.is_empty() {
                self.rtt_samples.sort_unstable();
                let n = self.rtt_samples.len();
                self.active.rtt_p50_us = self.rtt_samples[n / 2];
                self.active.rtt_p99_us = self.rtt_samples[((n - 1) * 99) / 100];
            }
            self.completed.push(self.active);
        }
        self.rtt_samples.clear();
    }

    /// Returns a cloned snapshot of all non-empty buckets so far, including the live second.
    pub fn snapshot_buckets(&self) -> Vec<Bucket1s> {
        let mut out = self.completed.clone();
        if self.active_sec.is_some() && self.active.packets > 0 {
            let mut active_copy = self.active;
            let max_1ms = self.ms_scratch.iter().copied().max().unwrap_or(0);
            active_copy.peak_1ms_pps = max_1ms.saturating_mul(1_000);
            if !self.rtt_samples.is_empty() {
                let mut sorted = self.rtt_samples.clone();
                sorted.sort_unstable();
                let n = sorted.len();
                active_copy.rtt_p50_us = sorted[n / 2];
                active_copy.rtt_p99_us = sorted[((n - 1) * 99) / 100];
            }
            out.push(active_copy);
        }
        out
    }

    /// Finalizes the active second and consumes the accumulator into all non-empty buckets.
    pub fn finish(mut self) -> Vec<Bucket1s> {
        self.seal_active();
        self.active_sec = None;
        self.completed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn computes_sparse_buckets_and_peak_1ms_pps_and_retx_rtt() {
        let mut r = Rollup1s::new();
        for i in 0..3u64 {
            r.push(
                &PacketMeta {
                    ts_us: 10 * US_PER_SEC + 250_000 + i * 100,
                    wire_len: 100,
                    proto: 6,
                    tcp_flags: if i == 0 { 0x02 } else { 0x12 },
                    ..PacketMeta::default()
                },
                if i == 2 { derived_flags::RETX } else { 0 },
                if i == 1 { Some(1_200) } else { None },
            );
        }
        r.push(
            &PacketMeta {
                ts_us: 12 * US_PER_SEC + 5_000,
                wire_len: 64,
                proto: 6,
                tcp_flags: 0x14,
                ..PacketMeta::default()
            },
            0,
            None,
        );

        let buckets = r.finish();
        assert_eq!(buckets.len(), 2);
        assert_eq!(buckets[0].ts_us, 10 * US_PER_SEC);
        assert_eq!(buckets[0].packets, 3);
        assert_eq!(buckets[0].bytes, 300);
        assert_eq!(buckets[0].syn, 1);
        assert_eq!(buckets[0].retx, 1);
        assert_eq!(buckets[0].rtt_p50_us, 1_200);
        assert_eq!(buckets[0].rtt_p99_us, 1_200);
        assert_eq!(buckets[0].peak_1ms_pps, 3_000);

        assert_eq!(buckets[1].ts_us, 12 * US_PER_SEC);
        assert_eq!(buckets[1].packets, 1);
        assert_eq!(buckets[1].rst, 1);
        assert_eq!(buckets[1].peak_1ms_pps, 1_000);
    }

    proptest! {
        #[test]
        fn rollup_preserves_total_packets_and_wire_bytes(
            deltas_us in prop::collection::vec(0u64..2_500_000, 1..500),
            wire_lens in prop::collection::vec(60u32..1514, 1..500),
            flags in prop::collection::vec(0u8..=0x3f, 1..500),
        ) {
            let n = deltas_us.len().min(wire_lens.len()).min(flags.len());
            let mut rollup = Rollup1s::new();
            let mut ts = 1_766_534_400_000_000u64;
            let mut expected_bytes = 0u64;
            let mut expected_syn = 0u32;
            let mut expected_rst = 0u32;

            for i in 0..n {
                ts = ts.saturating_add(deltas_us[i]);
                let wl = wire_lens[i];
                let fl = flags[i];
                expected_bytes += wl as u64;
                if (fl & 0x02 != 0) && (fl & 0x10 == 0) {
                    expected_syn += 1;
                }
                if fl & 0x04 != 0 {
                    expected_rst += 1;
                }
                rollup.push(
                    &PacketMeta {
                        ts_us: ts,
                        wire_len: wl,
                        proto: 6,
                        tcp_flags: fl,
                        ..PacketMeta::default()
                    },
                    0,
                    None,
                );
            }

            let buckets = rollup.finish();
            let sum_pkts: u64 = buckets.iter().map(|b| b.packets as u64).sum();
            let sum_bytes: u64 = buckets.iter().map(|b| b.bytes).sum();
            let sum_syn: u32 = buckets.iter().map(|b| b.syn).sum();
            let sum_rst: u32 = buckets.iter().map(|b| b.rst).sum();

            prop_assert_eq!(sum_pkts, n as u64);
            prop_assert_eq!(sum_bytes, expected_bytes);
            prop_assert_eq!(sum_syn, expected_syn);
            prop_assert_eq!(sum_rst, expected_rst);
            for w in buckets.windows(2) {
                prop_assert!(w[0].ts_us < w[1].ts_us);
            }
        }
    }
}
