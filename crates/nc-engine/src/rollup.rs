//! Sparse epoch-aligned 1-second time-series rollups (`Day 6` walking skeleton).
//!
//! Tracks `packets`, wire `bytes`, TCP `syn` (`SYN && !ACK`), TCP `rst` (`RST`), and
//! `peak_1ms_pps` (instantaneous peak pps over any 1 ms sub-window inside the second,
//! computed with a reused `[u32; 1000]` array without per-packet allocation).
//! `retx`, `rtt_p50_us`, `rtt_p99_us`, and `drops` remain `0` until Day 9+ (`nc-flow`/`nc-detect`).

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
    /// TCP retransmissions (`0` in Week 1).
    pub retx: u32,
    /// Median RTT in microseconds (`0` in Week 1).
    pub rtt_p50_us: u32,
    /// 99th-percentile RTT in microseconds (`0` in Week 1).
    pub rtt_p99_us: u32,
    /// Ring + kernel drop count (`0` in Week 1).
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
        }
    }

    /// Incorporates one `PacketMeta` into the 1-second rollup (no heap allocation per packet).
    pub fn push(&mut self, meta: &PacketMeta) {
        let sec = meta.ts_us / US_PER_SEC;
        let is_tcp = meta.proto == 6;
        let is_syn_only = is_tcp && (meta.tcp_flags & 0x02 != 0) && (meta.tcp_flags & 0x10 == 0);
        let is_rst = is_tcp && (meta.tcp_flags & 0x04 != 0);

        match self.active_sec {
            None => {
                self.active_sec = Some(sec);
                self.active = Bucket1s::new_for_sec(sec);
                self.ms_scratch.fill(0);
                self.accumulate_active(meta, is_syn_only, is_rst);
            }
            Some(cur) if sec == cur => {
                self.accumulate_active(meta, is_syn_only, is_rst);
            }
            Some(cur) if sec > cur => {
                self.seal_active();
                self.active_sec = Some(sec);
                self.active = Bucket1s::new_for_sec(sec);
                self.ms_scratch.fill(0);
                self.accumulate_active(meta, is_syn_only, is_rst);
            }
            Some(_) => {
                // Defensive fallback if called directly with out-of-order timestamps;
                // ingest path clamps timestamps monotonically before `Rollup1s`.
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
                    }
                    Err(idx) => {
                        let mut b = Bucket1s::new_for_sec(sec);
                        b.packets = 1;
                        b.bytes = meta.wire_len as u64;
                        b.syn = u32::from(is_syn_only);
                        b.rst = u32::from(is_rst);
                        b.peak_1ms_pps = 1_000;
                        self.completed.insert(idx, b);
                    }
                }
            }
        }
    }

    fn accumulate_active(&mut self, meta: &PacketMeta, is_syn_only: bool, is_rst: bool) {
        self.active.packets = self.active.packets.saturating_add(1);
        self.active.bytes = self.active.bytes.saturating_add(meta.wire_len as u64);
        if is_syn_only {
            self.active.syn = self.active.syn.saturating_add(1);
        }
        if is_rst {
            self.active.rst = self.active.rst.saturating_add(1);
        }
        let ms_idx = ((meta.ts_us % US_PER_SEC) / US_PER_MS) as usize;
        let slot = &mut self.ms_scratch[ms_idx];
        *slot = slot.saturating_add(1);
    }

    fn seal_active(&mut self) {
        if self.active.packets > 0 {
            let max_1ms = self.ms_scratch.iter().copied().max().unwrap_or(0);
            self.active.peak_1ms_pps = max_1ms.saturating_mul(1_000);
            self.completed.push(self.active);
        }
    }

    /// Returns a cloned snapshot of all non-empty buckets so far, including the live second.
    pub fn snapshot_buckets(&self) -> Vec<Bucket1s> {
        let mut out = self.completed.clone();
        if self.active_sec.is_some() && self.active.packets > 0 {
            let mut active_copy = self.active;
            let max_1ms = self.ms_scratch.iter().copied().max().unwrap_or(0);
            active_copy.peak_1ms_pps = max_1ms.saturating_mul(1_000);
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
    fn computes_sparse_buckets_and_peak_1ms_pps() {
        let mut r = Rollup1s::new();
        // Second 10: 3 packets in ms 250 -> peak_1ms_pps = 3_000, 1 SYN-only
        for i in 0..3u64 {
            r.push(&PacketMeta {
                ts_us: 10 * US_PER_SEC + 250_000 + i * 100,
                wire_len: 100,
                proto: 6,
                tcp_flags: if i == 0 { 0x02 } else { 0x12 }, // SYN vs SYN-ACK
                ..PacketMeta::default()
            });
        }
        // Skip second 11 (sparse: omitted), jump to second 12 with 1 RST
        r.push(&PacketMeta {
            ts_us: 12 * US_PER_SEC + 5_000,
            wire_len: 64,
            proto: 6,
            tcp_flags: 0x14, // RST+ACK
            ..PacketMeta::default()
        });

        let buckets = r.finish();
        assert_eq!(buckets.len(), 2);
        assert_eq!(buckets[0].ts_us, 10 * US_PER_SEC);
        assert_eq!(buckets[0].packets, 3);
        assert_eq!(buckets[0].bytes, 300);
        assert_eq!(buckets[0].syn, 1);
        assert_eq!(buckets[0].rst, 0);
        assert_eq!(buckets[0].peak_1ms_pps, 3_000);

        assert_eq!(buckets[1].ts_us, 12 * US_PER_SEC);
        assert_eq!(buckets[1].packets, 1);
        assert_eq!(buckets[1].bytes, 64);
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
                rollup.push(&PacketMeta {
                    ts_us: ts,
                    wire_len: wl,
                    proto: 6,
                    tcp_flags: fl,
                    ..PacketMeta::default()
                });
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
